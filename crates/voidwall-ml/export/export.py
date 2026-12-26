"""The checks of `docker/ctl export-models` on the conversion (convert.py).

Each subcommand is one step. It exits with a non-zero status and names what failed.

    notice         no source repository holds a NOTICE file
    quantization   convert.py's settings reproduce bards-v2's own INT8 graph
    check          the converted graphs
    latency        the converted graphs against the original ones (never fails)

The graphs directories hold the three files of `GRAPHS`.
"""

import argparse
import json
import pathlib
import re
import statistics
import sys
import tempfile
import time
import urllib.request

import numpy as np
import onnx
import onnxruntime as ort
import torch
from onnx import TensorProto, numpy_helper
from tokenizers import Tokenizer
from torch import nn

HERE = pathlib.Path(__file__).resolve().parent
# `-I` leaves the script's directory off the path.
sys.path[:0] = [str(HERE), str(HERE.parent / "parity")]

import convert  # noqa: E402
import reference  # noqa: E402

WOLF = "wolf-small-model.onnx"
BARDS = "bards-v2-model.onnx"
BARDS_INT8 = "bards-v2-model_quantized.onnx"
GRAPHS = (WOLF, BARDS, BARDS_INT8)
# The parity texts, fp32 graph, and class of each model.
MODELS = {
    "wolf-small": ("texts.jsonl", WOLF, convert.ModernBertForSequenceClassification),
    "bards-v2": ("token-texts.jsonl", BARDS, convert.ModernBertForTokenClassification),
}
# The nodes of one attention path: the top-level nodes plus one branch of the `If`.
PATH_NODES = {"SkipLayerNormalization": 44, "LayerNormalization": 2}
QUANTIZED_LINEARS = 90
LOGIT_LIMIT = 5e-3


def fail(message):
    sys.exit(f"export-models: {message}")


def notice(repositories):
    """`repositories` holds `repository@revision` entries."""
    for entry in repositories:
        repository, revision = entry.split("@")
        url = f"https://huggingface.co/api/models/{repository}/revision/{revision}"
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                files = [sibling["rfilename"] for sibling in json.load(response)["siblings"]]
            assert files, "the list is empty"
        except Exception as error:
            fail(f"cannot read the file list of {repository}: {error!r}")
        for name in files:
            if re.fullmatch(r"notice(\..*)?", name.rsplit("/", 1)[-1], re.IGNORECASE):
                fail(f"{repository} holds {name}; its text must ship with the converted graph")
        print(f"export-models: {repository} holds no NOTICE file")


def quantized_tensors(path):
    """The quantized weights, scales, and zero points of a graph, by name."""
    return {
        tensor.name: numpy_helper.to_array(tensor)
        for tensor in onnx.load(str(path)).graph.initializer
        if tensor.name.endswith(("_quantized", "_scale", "_zero_point"))
    }


def quantization(originals):
    with tempfile.TemporaryDirectory() as work:
        # The quantizer writes a file beside its input, and `originals` is read-only.
        source, ours = pathlib.Path(work) / BARDS, pathlib.Path(work) / BARDS_INT8
        source.symlink_to(originals / BARDS)
        convert.quantize(source, ours)
        ours = quantized_tensors(ours)
    theirs = quantized_tensors(originals / BARDS_INT8)
    if not theirs:
        fail("the original INT8 graph has no quantized initializer")
    for name in sorted(ours.keys() | theirs.keys()):
        a, b = ours.get(name), theirs.get(name)
        if a is None or b is None or a.dtype != b.dtype or not np.array_equal(a, b):
            fail(f"the quantization settings do not reproduce initializer {name}")
    print(f"export-models: the settings reproduce all {len(theirs)} quantized initializers")


def session(model, threads=0):
    """A CPU session with the graph options of a `voidwall-ml` worker."""
    options = ort.SessionOptions()
    options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    options.intra_op_num_threads = threads
    options.add_session_config_entry("session.intra_op.allow_spinning", "0")
    return ort.InferenceSession(str(model), options, providers=["CPUExecutionProvider"])


def constant_size(node):
    value = onnx.helper.get_attribute_value(node.attribute[0])
    if isinstance(value, TensorProto):
        return numpy_helper.to_array(value).nbytes
    return 8 * len(value) if isinstance(value, list) else 8


def check_weights(name, label, branch):
    """No weight is in an `If` branch: only the band mask and the zero biases of the
    `LayerNormalization` nodes may be large there."""
    if branch.initializer:
        fail(f"{name}: branch {label} holds initializer {branch.initializer[0].name}")
    biases = {n.input[2] for n in branch.node if n.op_type == "LayerNormalization" and n.input[2:]}
    for node in branch.node:
        if node.op_type != "Constant" or constant_size(node) < 1024:
            continue
        value = numpy_helper.to_array(node.attribute[0].t)
        is_mask = value.dtype == bool and value.shape[-2:] == (convert.BLOCK, 3 * convert.BLOCK)
        is_bias = node.output[0] in biases and not value.any()
        if not (is_mask or is_bias):
            fail(f"{name}: branch {label} holds the weight {node.output[0]}")


def check_nodes(graphs, name):
    """The node counts and weight placement of the converted graph `name`."""
    graph = onnx.load(str(graphs / name)).graph
    ifs = [node for node in graph.node if node.op_type == "If"]
    if len(ifs) != 1:
        fail(f"{name}: {len(ifs)} `If` nodes, expected 1")
    tables = {tensor.name: tensor.data_type for tensor in graph.initializer}
    for attribute in ifs[0].attribute:
        label, branch = attribute.name.removesuffix("_branch"), attribute.g
        path = {"then": "dense", "else": "band"}[label]
        check_weights(name, path, branch)
        nodes = [*graph.node, *branch.node]
        expected = dict(PATH_NODES)
        if name == BARDS_INT8:
            expected["MatMulInteger"] = QUANTIZED_LINEARS
        for op, count in expected.items():
            found = sum(node.op_type == op for node in nodes)
            if found != count:
                fail(f"{name}: the {path} path holds {found} {op} nodes, expected {count}")
        if name == BARDS_INT8:
            quantized = [
                node
                for node in nodes
                if node.op_type == "Gather"
                and "input_ids" in node.input
                and tables.get(node.input[0]) in (TensorProto.UINT8, TensorProto.INT8)
            ]
            if len(quantized) != 1:
                fail(f"{name}: the {path} path has no quantized embedding Gather")


class Inputs:
    """The inputs of one model: its parity texts, and inputs of chosen lengths."""

    def __init__(self, model, tokenizer, window):
        """`window` is the guard's `(max_tokens, overlap_tokens)`."""
        self.window, overlap = window
        texts = MODELS[model][0]
        self.tokenizer = Tokenizer.from_file(str(tokenizer))
        self.tokenizer.no_truncation()
        self.tokenizer.no_padding()
        self.special = self.tokenizer.num_special_tokens_to_add(False)
        units = [text for _, text, _ in reference.unit_texts(HERE.parent / "parity" / texts)]
        # Enough text for the longest input.
        self.text = " ".join(units)
        while self.count(self.text) < self.window:
            self.text += " " + self.text
        size = self.window - self.special
        self.parity = [
            self.ids(text, start, min(start + size, self.count(text)))
            for text in units
            for start in reference.window_starts(self.count(text), size, size - overlap)
        ]

    def count(self, text):
        return len(self.tokenizer.encode(text, add_special_tokens=False).ids)

    def ids(self, text, start, end):
        return reference.window_ids(self.tokenizer, text, start, end)

    def of_length(self, n, masked=0):
        """`n` tokens, the last `masked` of them padding."""
        ids = self.ids(self.text, 0, n - self.special)
        assert len(ids) == n, f"made {len(ids)} tokens, wanted {n}"
        return feed(ids, masked)


def feed(ids, masked=0):
    return {
        "input_ids": np.array([ids], dtype=np.int64),
        "attention_mask": np.array([[1] * (len(ids) - masked) + [0] * masked], dtype=np.int64),
    }


def window_pair(value):
    max_tokens, overlap = value.split(",")
    return int(max_tokens), int(overlap)


def check_logits(model, inputs, original, converted):
    limit = convert.DENSE_LIMIT
    cases = [feed(ids) for ids in inputs.parity]
    cases += [inputs.of_length(n) for n in (inputs.window, 40, 100, limit, limit + 1)]
    cases.append(inputs.of_length(inputs.window, masked=50))
    a, b = session(original), session(converted)
    largest = 0.0
    for case in cases:
        (x,), (y,) = a.run(None, case), b.run(None, case)
        difference = np.abs(x - y)
        # A token classifier: the logits of masked tokens do not count.
        if difference.ndim == 3:
            difference = difference[case["attention_mask"] != 0]
        largest = np.maximum(largest, difference.max())
    print(f"export-models: {model}: largest logit difference {largest:.2e} on {len(cases)} inputs")
    # `not <=`, so that a NaN fails.
    if not largest <= LOGIT_LIMIT:
        fail(f"{model}: a logit differs by {largest:.2e}, more than {LOGIT_LIMIT}")


def check_threshold(model, inputs, graphs, paths, name):
    """The merged graph takes the dense path at `DENSE_LIMIT` tokens and the band
    path above it."""
    merged = session(graphs / name)
    stem = pathlib.Path(name).stem
    for n, path in ((convert.DENSE_LIMIT, "dense"), (convert.DENSE_LIMIT + 1, "band")):
        case = inputs.of_length(n)
        (x,), (y,) = merged.run(None, case), session(paths / f"{stem}.{path}.onnx").run(None, case)
        if x.tobytes() != y.tobytes():
            fail(f"{model}: {name} at {n} tokens does not give the {path} path's logits")


class OneLayer(nn.Module):
    """One attention layer on the band path, as convert.py computes it."""

    def __init__(self, encoder, layer):
        super().__init__()
        self.rotary = encoder.rotary_emb
        self.layer = layer

    def forward(self, hidden, attention_mask):
        positions = torch.arange(hidden.shape[1]).unsqueeze(0)
        embeddings = self.rotary(hidden, positions, self.layer.attention_type)
        return convert.layer_forward(self.layer, hidden, attention_mask != 0, embeddings, True)


def layer_session(encoder, layer, hidden, work):
    path = pathlib.Path(work) / "layer.onnx"
    mask = np.ones(hidden.shape[:2], dtype=np.int64)
    with torch.no_grad():
        torch.onnx.export(
            OneLayer(encoder, layer),
            (torch.from_numpy(hidden), torch.from_numpy(mask)),
            str(path),
            input_names=["hidden", "attention_mask"],
            opset_version=convert.OPSET,
            dynamo=False,
        )
    run = session(path)
    return lambda x: run.run(None, {"hidden": x, "attention_mask": mask})[0]


def check_layers(model, module):
    """A local layer attends within its half window only, a global one everywhere."""
    encoder, width = module.model, module.config.hidden_size
    random = np.random.default_rng(0)
    hidden = random.standard_normal((1, 512, width), dtype=np.float32)

    def changed(at):
        out = hidden.copy()
        out[:, at] = random.standard_normal(out[:, at].shape, dtype=np.float32)
        return out

    query, window = 255, 64
    far = np.abs(np.arange(512) - query) > window
    for index, layer in enumerate(encoder.layers):
        if layer.attention_type != "full_attention":
            break
    with tempfile.TemporaryDirectory() as work:
        run = layer_session(encoder, layer, hidden, work)
        base = run(hidden)[0, query]
        if not np.array_equal(run(changed(far))[0, query], base):
            fail(f"{model}: local layer {index} reads keys more than {window} positions away")
        if np.array_equal(run(changed([query + window]))[0, query], base):
            fail(f"{model}: local layer {index} does not read the key {window} positions away")
        for index, layer in enumerate(encoder.layers):
            if layer.attention_type == "full_attention":
                break
        run = layer_session(encoder, layer, hidden, work)
        if np.array_equal(run(changed([511]))[0, 0], run(hidden)[0, 0]):
            fail(f"{model}: global layer {index} does not attend over the full sequence")


def check(args):
    for name in GRAPHS:
        check_nodes(args.graphs, name)
    weights = {"wolf-small": args.wolf_weights, "bards-v2": args.bards_weights}
    configs = {"wolf-small": args.wolf_config, "bards-v2": args.bards_config}
    tokenizers = {"wolf-small": args.wolf_tokenizer, "bards-v2": args.bards_tokenizer}
    windows = {"wolf-small": args.wolf_window, "bards-v2": args.bards_window}
    for model, (_, name, model_class) in MODELS.items():
        inputs = Inputs(model, tokenizers[model], windows[model])
        check_logits(model, inputs, args.originals / name, args.graphs / name)
        check_layers(model, convert.load_model(model_class, configs[model], weights[model]))
        check_threshold(model, inputs, args.graphs, args.paths, name)
        if model == "bards-v2":
            check_threshold(model, inputs, args.graphs, args.paths, BARDS_INT8)
    print("export-models: the node, weight, logit, and attention path checks pass")


def median_ms(run, case):
    for _ in range(3):
        run.run(None, case)
    times = []
    for _ in range(20):
        start = time.perf_counter()
        run.run(None, case)
        times.append(time.perf_counter() - start)
    return 1000 * statistics.median(times)


def latency(args):
    tokenizers = {"wolf-small": args.wolf_tokenizer, "bards-v2": args.bards_tokenizer}
    windows = {"wolf-small": args.wolf_window, "bards-v2": args.bards_window}
    print("\n| Model | Tokens | Original (ms) | Converted (ms) | Change |")
    print("|---|---|---|---|---|")
    for model, name in (("wolf-small", WOLF), ("bards-v2", BARDS_INT8)):
        inputs = Inputs(model, tokenizers[model], windows[model])
        old = session(args.originals / name, threads=3)
        new = session(args.graphs / name, threads=3)
        for n in (16, 128, inputs.window):
            case = inputs.of_length(n)
            a, b = median_ms(old, case), median_ms(new, case)
            print(f"| {model} | {n} | {a:.1f} | {b:.1f} | {100 * (b / a - 1):+.0f}% |")
    print()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    steps = parser.add_subparsers(dest="step", required=True)
    steps.add_parser("notice").add_argument("repositories", nargs="+")
    steps.add_parser("quantization").add_argument("--originals", required=True, type=pathlib.Path)
    for step, names in (
        ("check", ("originals", "graphs", "paths", "wolf-weights", "wolf-config",
                   "wolf-tokenizer", "bards-weights", "bards-config", "bards-tokenizer")),
        ("latency", ("originals", "graphs", "wolf-tokenizer", "bards-tokenizer")),
    ):
        sub = steps.add_parser(step)
        for name in names:
            sub.add_argument(f"--{name}", required=True, type=pathlib.Path)
        for name in ("wolf-window", "bards-window"):
            sub.add_argument(f"--{name}", required=True, type=window_pair)
    args = parser.parse_args()
    if args.step == "notice":
        notice(args.repositories)
    elif args.step == "quantization":
        quantization(args.originals)
    else:
        {"check": check, "latency": latency}[args.step](args)


if __name__ == "__main__":
    main()
