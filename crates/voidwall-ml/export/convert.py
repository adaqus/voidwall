"""Builds Voidwall's default ONNX graphs from the models' PyTorch weights.

Each graph holds two attention paths, chosen by the input length:

- Dense (`DENSE_LIMIT` tokens or fewer): every layer scores all n x n pairs.
- Band (longer): a local layer splits the queries into blocks of `BLOCK` tokens, and
  each block scores only its own keys and those of its two neighbor blocks. A global
  layer attends over the full sequence, as on the dense path.

Both paths compute the function of the Hugging Face model. Each residual `Add` +
`LayerNormalization` becomes ONNX Runtime's `SkipLayerNormalization`, and bards-v2 is
also quantized to INT8.

The output bytes are pinned: run this with the Python packages of requirements.txt.

Usage:

    python -I convert.py --wolf-weights <model.safetensors> --wolf-config <config.json> \
        --bards-weights <model.safetensors> --bards-config <config.json> --out <dir>

`--paths <dir>` also keeps each output's one-path graphs, which export.py compares
the output with.
"""

import argparse
import hashlib
import pathlib
import tempfile

import onnx
import torch
from onnx import TensorProto, helper, numpy_helper
from onnxruntime.quantization import QuantType, quantize_dynamic
from safetensors.torch import load_file
from torch import nn
from transformers import (
    ModernBertConfig,
    ModernBertForSequenceClassification,
    ModernBertForTokenClassification,
)
from transformers.models.modernbert.modeling_modernbert import apply_rotary_pos_emb

# The longest input of the dense path. Above it the band path is faster.
DENSE_LIMIT = 448
# The query block of the band path. A block sees itself and one block on each side, so
# it must be at least the local layers' half window (`config.sliding_window`).
BLOCK = 64
OPSET = 17
INPUTS = ("input_ids", "attention_mask")


def load_model(model_class, config_path, weights_path):
    config = ModernBertConfig.from_json_file(str(config_path))
    assert config.sliding_window <= BLOCK, "a block does not cover the local window"
    model = model_class(config)
    model.load_state_dict(load_file(str(weights_path)), strict=True)
    return model.eval()


def additive_mask(allowed, dtype):
    """0 where `allowed`, else the most negative number, as Hugging Face masks."""
    zero = torch.zeros((), dtype=dtype)
    return torch.where(allowed, zero, torch.finfo(dtype).min)


def attend(q, k, v, bias, scale):
    scores = torch.matmul(q, k.transpose(-1, -2)) * scale + bias
    return torch.matmul(torch.softmax(scores, dim=-1), v)


def dense_attention(q, k, v, key_mask, window, scale):
    """`q`, `k`, `v`: [batch, heads, n, head_dim]; `key_mask`: [batch, n] of bool.
    `window` is None for a global layer."""
    allowed = key_mask[:, None, None, :]
    if window is not None:
        positions = torch.arange(q.shape[2])
        allowed = allowed & ((positions[:, None] - positions[None, :]).abs() <= window)
    return attend(q, k, v, additive_mask(allowed, q.dtype), scale)


def neighbor_blocks(x, dim):
    """`x` holds blocks at `dim` and their tokens at `dim + 1`. Returns each block
    joined with the block before and after it; a missing neighbor is zero."""
    blocks = x.shape[dim]
    zero = torch.zeros_like(x.narrow(dim, 0, 1))
    before = torch.cat((zero, x.narrow(dim, 0, blocks - 1)), dim)
    after = torch.cat((x.narrow(dim, 1, blocks - 1), zero), dim)
    return torch.cat((before, x, after), dim + 1)


def band_attention(q, k, v, key_mask, window, scale):
    """The same result as `dense_attention` of a local layer, without the n x n
    scores."""
    batch, heads, n, head_dim = q.shape
    pad = (BLOCK - n % BLOCK) % BLOCK
    zeros = q.new_zeros((batch, heads, pad, head_dim))
    q, k, v = (
        torch.cat((x, zeros), 2).reshape(batch, heads, -1, BLOCK, head_dim)
        for x in (q, k, v)
    )
    key_mask = torch.cat((key_mask, key_mask.new_zeros((batch, pad))), 1)
    keys = neighbor_blocks(key_mask.reshape(batch, -1, BLOCK), 1)
    # A query's offset in its block against a key's offset from that block's start.
    query_at = torch.arange(BLOCK)
    key_at = torch.arange(3 * BLOCK) - BLOCK
    near = (key_at[None, :] - query_at[:, None]).abs() <= window
    allowed = keys[:, None, :, None, :] & near
    out = attend(
        q, neighbor_blocks(k, 2), neighbor_blocks(v, 2), additive_mask(allowed, q.dtype), scale
    )
    return out.permute(0, 2, 3, 1, 4).reshape(batch, -1, heads, head_dim)[:, :n].permute(0, 2, 1, 3)


def layer_forward(layer, hidden, key_mask, position_embeddings, band):
    attn = layer.attn
    batch, n, width = hidden.shape
    qkv = attn.Wqkv(layer.attn_norm(hidden)).reshape(batch, n, 3, -1, attn.head_dim)
    q, k, v = (x.transpose(1, 2) for x in qkv.unbind(dim=2))
    q, k = apply_rotary_pos_emb(q, k, *position_embeddings)
    window = None if layer.attention_type == "full_attention" else layer.config.sliding_window
    attention = band_attention if band and window is not None else dense_attention
    out = attention(q, k, v, key_mask, window, attn.head_dim**-0.5)
    hidden = hidden + attn.Wo(out.transpose(1, 2).reshape(batch, n, width))
    return hidden + layer.mlp(layer.mlp_norm(hidden))


class OnePath(nn.Module):
    """A ModernBERT classifier with one attention path fixed, for export."""

    def __init__(self, model, band):
        super().__init__()
        self.m = model
        self.band = band

    def forward(self, input_ids, attention_mask):
        encoder = self.m.model
        hidden = encoder.embeddings(input_ids=input_ids)
        positions = torch.arange(input_ids.shape[1]).unsqueeze(0)
        embeddings = {
            kind: encoder.rotary_emb(hidden, positions, kind)
            for kind in sorted(set(self.m.config.layer_types))
        }
        key_mask = attention_mask != 0
        for layer in encoder.layers:
            hidden = layer_forward(
                layer, hidden, key_mask, embeddings[layer.attention_type], self.band
            )
        hidden = encoder.final_norm(hidden)
        if isinstance(self.m, ModernBertForSequenceClassification):
            if self.m.config.classifier_pooling == "cls":
                hidden = hidden[:, 0]
            else:
                mask = attention_mask.unsqueeze(-1)
                hidden = (hidden * mask).sum(dim=1) / mask.sum(dim=1)
        return self.m.classifier(self.m.head(hidden))


def export(module, path, sequence_axis):
    """Exports one path. `sequence_axis` names the graph's length dimension."""
    ids = torch.ones((1, 100), dtype=torch.long)
    axes = {name: {0: "batch", 1: sequence_axis} for name in INPUTS}
    axes["logits"] = {0: "batch"}
    if isinstance(module.m, ModernBertForTokenClassification):
        axes["logits"][1] = sequence_axis
    with torch.no_grad():
        torch.onnx.export(
            module,
            (ids, ids),
            str(path),
            input_names=list(INPUTS),
            output_names=["logits"],
            dynamic_axes=axes,
            opset_version=OPSET,
            dynamo=False,
        )


def quantize(source, target):
    """The settings that reproduce bards-v2's own `model_quantized.onnx`."""
    quantize_dynamic(
        str(source),
        str(target),
        per_channel=False,
        reduce_range=False,
        weight_type=QuantType.QInt8,
        op_types_to_quantize=["MatMul", "Gather"],
    )


def fuse_skip_layer_norm(model):
    """Replaces each `LayerNormalization` of a sum of two computed tensors with
    `SkipLayerNormalization`, which also returns that sum for its other readers."""
    graph = model.graph
    constants = {
        node.output[0]: node.attribute[0].t for node in graph.node if node.op_type == "Constant"
    }
    stored = {t.name for t in graph.initializer} | constants.keys()
    adds = {
        node.output[0]: node
        for node in graph.node
        if node.op_type == "Add" and not stored.intersection(node.input)
    }
    fused, removed, dropped = {}, set(), set()
    for node in graph.node:
        if node.op_type == "LayerNormalization" and node.input[0] in adds:
            add = adds[node.input[0]]
            # The exporter writes the missing bias as a constant of zeros, placed after
            # the `Add`. The fused node takes no bias.
            _, scale, *bias = node.input
            assert not any(numpy_helper.to_array(constants[b]).any() for b in bias), node.name
            dropped.update(bias)
            attributes = {a.name: helper.get_attribute_value(a) for a in node.attribute}
            # Stands where the `Add` stood, so every reader of the sum still follows it.
            # The fused op normalizes the last axis only, and takes no `axis`.
            assert attributes.get("axis", -1) == -1, node.name
            fused[add.output[0]] = helper.make_node(
                "SkipLayerNormalization",
                [*add.input, scale],
                [node.output[0], "", "", add.output[0]],
                name=node.name,
                domain="com.microsoft",
                epsilon=attributes["epsilon"],
            )
            removed.add(node.output[0])
    nodes = [
        fused.get(node.output[0], node)
        for node in graph.node
        if not (node.op_type == "LayerNormalization" and node.output[0] in removed)
    ]
    read = {name for node in nodes for name in node.input}
    nodes = [node for node in nodes if node.output[0] not in dropped - read]
    del graph.node[:]
    graph.node.extend(nodes)
    model.opset_import.append(helper.make_opsetid("com.microsoft", 1))


def merge(dense, band):
    """One model that runs `dense` up to `DENSE_LIMIT` tokens and `band` above it.
    Equal initializers are stored once, all of them at the top level, where
    `voidwall-ml` shares them between sessions. So is the `Gather` from the embedding
    table, which is where `voidwall-ml` looks for it."""
    merged = onnx.ModelProto()
    by_content = {}
    initializers = merged.graph.initializer

    def branch(model, prefix):
        graph = model.graph
        names = {name: name for name in INPUTS}
        for tensor in graph.initializer:
            own, tensor.name = tensor.name, ""
            key = hashlib.sha256(tensor.SerializeToString(deterministic=True)).digest()
            if key not in by_content:
                taken = {other.name for other in initializers}
                by_content[key] = f"{prefix}/{own}" if own in taken else own
                tensor.name = by_content[key]
                initializers.add().CopyFrom(tensor)
            names[own] = by_content[key]
        # The kept tensors are in `initializers`; drop the model's own copy.
        del graph.initializer[:]
        nodes = []
        for node in graph.node:
            assert not any(a.type in (a.GRAPH, a.GRAPHS) for a in node.attribute), node.name
            copy = onnx.NodeProto()
            copy.CopyFrom(node)
            copy.name = f"{prefix}{node.name}"
            copy.input[:] = [names[i] if i else "" for i in node.input]
            for index, output in enumerate(node.output):
                if output:
                    names[output] = copy.output[index] = f"{prefix}/{output}"
            nodes.append(copy)
        return nodes, names["logits"]

    branches = [branch(dense, "dense"), branch(band, "band")]

    # The two branches read the embedding table the same way, so one `Gather` serves both.
    gathers = []
    for nodes, _ in branches:
        (gather,) = [n for n in nodes if n.op_type == "Gather" and "input_ids" in n.input]
        nodes.remove(gather)
        gathers.append(gather)
    shared, other = gathers
    assert list(shared.input) == list(other.input), "the branches read different tables"
    shared.name = shared.name.removeprefix("dense")
    name = shared.output[0].removeprefix("dense/")
    for (nodes, _), gather in zip(branches, gathers):
        replaced = shared.output[0] if gather is shared else gather.output[0]
        for node in nodes:
            node.input[:] = [name if i == replaced else i for i in node.input]
    shared.output[0] = name

    output = dense.graph.output[0]
    subgraphs = []
    for (nodes, logits), label in zip(branches, ("dense", "band")):
        value = onnx.ValueInfoProto()
        value.CopyFrom(output)
        value.name = logits
        subgraphs.append(helper.make_graph(nodes, label, [], [value]))

    length = [
        helper.make_node("Shape", ["input_ids"], ["path/shape"], name="path/Shape"),
        helper.make_node("Gather", ["path/shape", "path/axis"], ["path/length"], name="path/Gather"),
        helper.make_node(
            "LessOrEqual", ["path/length", "path/limit"], ["path/is_dense"], name="path/LessOrEqual"
        ),
    ]
    initializers.extend(
        [
            helper.make_tensor("path/axis", TensorProto.INT64, [], [1]),
            helper.make_tensor("path/limit", TensorProto.INT64, [], [DENSE_LIMIT]),
        ]
    )
    choose = helper.make_node(
        "If",
        ["path/is_dense"],
        ["logits"],
        name="path/If",
        then_branch=subgraphs[0],
        else_branch=subgraphs[1],
    )

    # Everything of the dense model but its graph's content, which is built here.
    for field in ("ir_version", "producer_name", "producer_version", "model_version"):
        setattr(merged, field, getattr(dense, field))
    merged.opset_import.extend(dense.opset_import)
    merged.graph.name = dense.graph.name
    merged.graph.input.extend(dense.graph.input)
    merged.graph.output.extend(dense.graph.output)
    merged.graph.node.extend([shared, *length, choose])
    return merged


def build(paths, target, keep=None):
    """Writes the merged graph of the dense and band exports at `paths`."""
    models = [onnx.load(str(path)) for path in paths]
    for model, label in zip(models, ("dense", "band")):
        fuse_skip_layer_norm(model)
        if keep:
            onnx.save(model, str(keep / f"{target.stem}.{label}.onnx"))
    onnx.save(merge(*models), str(target))
    onnx.checker.check_model(str(target))


def export_paths(model, sequence_axis, work):
    """The dense and the band export of `model`, in that order."""
    paths = []
    for label, band in (("dense", False), ("band", True)):
        paths.append(work / f"{label}.onnx")
        export(OnePath(model, band), paths[-1], sequence_axis)
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    for name in ("wolf-weights", "wolf-config", "bards-weights", "bards-config", "out"):
        parser.add_argument(f"--{name}", required=True, type=pathlib.Path)
    parser.add_argument("--paths", type=pathlib.Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    if args.paths:
        args.paths.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as work:
        work = pathlib.Path(work)
        wolf = load_model(
            ModernBertForSequenceClassification, args.wolf_config, args.wolf_weights
        )
        paths = export_paths(wolf, "sequence", work)
        del wolf
        build(paths, args.out / "wolf-small-model.onnx", args.paths)

        bards = load_model(
            ModernBertForTokenClassification, args.bards_config, args.bards_weights
        )
        paths = export_paths(bards, "seq", work)
        del bards
        build(paths, args.out / "bards-v2-model.onnx", args.paths)
        quantized = [path.with_suffix(".int8.onnx") for path in paths]
        for source, target in zip(paths, quantized):
            quantize(source, target)
        build(quantized, args.out / "bards-v2-model_quantized.onnx", args.paths)


if __name__ == "__main__":
    main()
