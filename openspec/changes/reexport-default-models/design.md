## Context

See proposal.md (Why) for the problem. Facts that shape the approach:

- Both default models are ModernBERT encoders with 22 layers. Every third layer uses
  global attention. The other 14 use local attention: a key counts only when it is at
  most 64 positions from the query.
- Today's exports compute attention as `MatMul(QKᵀ)` → `Add(mask)` → `Softmax` →
  `MatMul(V)`, with a full n×n mask in the local layers. ONNX Runtime 1.28.0 at level 3
  does not fuse it.
- ONNX Runtime 1.28.0 fuses `Add` + `LayerNormalization` only when the `Add` has one
  consumer. In ModernBERT the residual `Add` has two, so 44 of the 46 `LayerNormalization`
  nodes run the plain kernel. On `[1, 512, 768]` with 1 thread it takes 1360 µs, and
  `SkipLayerNormalization` takes 293 µs.
- In bards-v2's INT8 graph, the linear layers (90 `MatMulInteger`) and the embedding
  `Gather` are quantized, per-tensor, with uint8 activations and int8 weights. The
  attention `MatMul`s stay fp32.
- `voidwall-ml` finds the embedding table through a `Gather` node at the top level of the
  graph that reads `input_ids` from an initializer. It checks the tokenizer against it.
- `crates/voidwall-ml/parity/` already holds a pinned Python environment, a text set
  (`texts.jsonl`, `token-texts.jsonl`), and a PyTorch reference. `docker/ctl parity`
  runs it.
- A spike (2026-12-18 to 2026-12-22, throwaway scripts) measured the design below on an
  AMD Ryzen 5 7600X with the `voidwall-ml` session options and 3 intra-op threads:
  - Model latency against today: −4% to −5% at 16 tokens, −5% to −11% at 128 tokens,
    −14% for bards-v2 at 512 tokens, and −34% for wolf-small at 2048 tokens.
  - A replay of a real 19-turn chat through the proxy: −22% in total, with the verdict
    cache on or off, and the same verdicts.
  - ONNX Runtime's `MultiHeadAttention` and `RotaryEmbedding` ops gave no gain: with
    them, bards-v2 was slower than with standard ops.
  - The conversion gave the same bytes, for every intermediate and output file, on the
    developer host and on three GitHub runners (two AVX-512, one AVX2 only), with the
    same pinned packages. It took 82 to 106 s and about 6.4 GB of RAM.

## Goals / Non-Goals

**Goals:**

- One pinned, reproducible conversion makes the shipped graphs at build time.
- One command checks a conversion and prints the pins for it.
- The new graphs run in today's `voidwall-ml` worker with no code change in the worker.

**Non-Goals:**

- No graph rewrite at load time, and no support for graphs that operators mount.
- No change to the tokenizers, the configs, the labels, or the classifier heads.
- No new CI job.

## Decisions

### D1. The tool changes the PyTorch module before the export

The conversion loads `ModernBertForSequenceClassification` (wolf-small) or
`ModernBertForTokenClassification` (bards-v2) from `model.safetensors`. It replaces the
model forward and the attention forward of each layer, then runs `torch.onnx.export`
(the TorchScript exporter, opset 17), once for each attention path of D2.

- *Alternative: export as today, then edit the attention subgraph.* Rejected, because the
  match breaks when the exporter changes.

### D2. One graph, two attention paths, chosen by the input length

- **Dense path (448 tokens or fewer).** Every layer computes attention as today. A local
  layer adds the exact ±64 mask and the padding mask to the n×n scores.
- **Band path (more than 448 tokens).** A local layer pads the sequence to a multiple of
  64 and splits the queries into 64-token blocks. Each block takes its keys and values
  from its own block and its two neighbour blocks (192 keys) and adds a bias that holds
  the exact ±64 mask and the padding mask. A global layer attends over the full sequence,
  as on the dense path. All ops are standard ONNX ops.
- The two exports are merged into one graph. A top-level `If` on the sequence length
  runs one path. Initializers with equal content are stored once, so the file has the
  size of one export.
- Every weight of 1 KiB or more is an initializer of the top-level graph, and the branches
  read it from there. `voidwall-ml` shares and strips top-level initializers only, so a
  weight inside a branch would be copied into every session.
- The embedding `Gather` moves out of both branches to the top level, so `voidwall-ml`
  finds the embedding table as it does today.
- Both paths compute the same function. The threshold changes speed only. 448 is where
  the band path became faster than the dense path in the spike, for both models.

Alternatives:

- *ONNX Runtime's `MultiHeadAttention` and `RotaryEmbedding`.* Rejected: the spike
  measured no gain.
- *The band path at every length.* Rejected: it is up to 53% slower at 16 tokens, which
  breaks the no-slowdown target.
- *Two graph files and a length switch in `voidwall-ml`.* Rejected: it changes the
  worker, and a guard config names one model file.

### D3. Each residual Add + LayerNorm becomes SkipLayerNormalization

After the export, and after the quantization of bards-v2, the conversion replaces each
`LayerNormalization` whose input is an `Add` of two computed tensors with
`com.microsoft.SkipLayerNormalization`. The `Add`'s inputs become the op's input and
skip. Its sum, which other nodes read, comes from the op's fourth output. The two
`LayerNormalization` nodes without such an `Add` (after the embedding and in the
classifier head) stay. The rewrite runs on each branch before the merge.

The quantization does not see the change, so D4 holds for the quantized linear layers.
The fp32 logits move by up to 2.1e-3 on bards-v2 (no token label changes in the spike)
and by 3.7e-5 on wolf-small. The logit limit is 5e-3 (D6).

### D4. bards-v2 is quantized with settings proven to reproduce today's file

The conversion calls `onnxruntime.quantization.quantize_dynamic` with
`per_channel=False`, `reduce_range=False`, `weight_type=QInt8`, and the op types that
today's file quantizes (`MatMul`, `Gather`), once for each branch. `docker/ctl
export-models` quantizes the original fp32 `onnx/model.onnx` with the same settings and
checks that every quantized weight, scale, and zero point equals the initializer of the
same name in today's `model_quantized.onnx`. If one differs, it fails. The spike found
them equal.

### D5. fetch-models.sh converts at build time, pinned by output hash

- The conversion is `crates/voidwall-ml/export/convert.py`. Its packages are pinned with
  hashes in `crates/voidwall-ml/export/requirements.txt` (torch CPU, transformers, onnx,
  onnxruntime 1.28.0, and their dependencies). It runs in a `python:3.14` image pinned
  by digest. The host needs Docker only. The versions are the ones of the spike, because
  its byte-identity and precision results hold for them only: Python 3.14.4, torch
  2.15.0+cpu, transformers 5.24.0, and onnx 1.24.0. The CPU build of torch comes from
  `https://download.pytorch.org/whl/cpu`, as in `docker/ctl parity`; the PyPI build is a
  different one. The container mounts `crates/voidwall-ml/export/` read-only.
- Dependabot does not cover `export/requirements.txt`. An update can change the output
  bytes, so a person changes the packages and the pins together.
- `docker/fetch-models.sh` pins, for each model, the revision and SHA-256 of
  `model.safetensors` and `config.json`, and the SHA-256 of each output:
  `models/wolf-small/model.onnx`, `models/bards-v2/onnx/model_quantized.onnx`, and the
  fp32 bards-v2 graph `.cache/convert/bards-v2-model.onnx` for the parity check. The
  tokenizers, the configs, and `wolf-small/LICENSE` still come from Hugging Face, and the
  script still writes `bards-v2/LICENSE`.
- The verified sources stay in `.cache/convert/src/<model>/`. `docker/ctl parity` and
  `docker/ctl export-models` use the same files and read the same pins from
  `docker/fetch-models.sh`, so each source has one download and one pin. A source that is
  missing there or does not match its pin is downloaded.
- `docker/fetch-models.sh --inputs` gets and checks every pinned file that is not a
  conversion output (the sources, the tokenizers, and the configs), and stops before the
  conversion. It never deletes or writes a converted graph, and it does not copy the
  notices. `docker/ctl export-models` and `docker/ctl parity` use it, so they do not
  depend on the output pins for these files. The bards-v2 `config.json` has one copy, in
  `models/bards-v2/`, and the conversion reads it there.
- When every output exists with its pinned hash, the script does not convert. Otherwise
  it first deletes each output that does not match its pin. Then it gets the sources,
  checks them, and runs the conversion into a temporary directory. A failed download, a
  wrong source, no Docker, or a conversion that stops early (for example, too little
  memory) ends the script with a non-zero status and the name of the step. It then writes
  no output, and the old graph is already gone. It moves the outputs to their real
  names only when all three match their pins. Otherwise it writes none of them and stops
  with a non-zero status and the name of each file that does not match. So an old graph
  never stays under the path of a failed one. An output that already matched stays.
- On every run that succeeds, with or without a conversion, but not with `--inputs`, the
  script copies the notices
  `crates/voidwall-ml/export/notices/wolf-small-MODIFICATIONS` and
  `.../bards-v2-MODIFICATIONS` to `models/wolf-small/MODIFICATIONS` and
  `models/bards-v2/MODIFICATIONS`. Each notice names the original repository and revision,
  lists the changes, and states that Voidwall made them, as Apache-2.0 §4(b) requires.
- **Release cache.** GitHub lets a run read caches of its own ref and of the default
  branch only. Today `release.yml` saves the cache on the tag, so no later tag can read
  it: v0.11.0, v0.12.0, and v0.13.0 each saved the same key. The fix has three parts:
  - `ci.yml` gets a cache step and a `docker/fetch-models.sh` step in its `check` job,
    for `refs/heads/main` only. It converts on `main` once per change of the script. Later
    runs on `main` restore the cache, which also keeps it from expiring after 7 days
    without use.
  - `ci.yml` restores and saves with the separate `actions/cache/restore` and
    `actions/cache/save` steps, and saves directly after the fetch. The combined action
    saves only when the whole job succeeds, so a failed test would lose the conversion.
    The save step runs only when the restore step had no exact hit, and it uses that step's
    `cache-primary-key` output. It must not compute the key again: a file written into
    `export/` during the conversion would change it, and no later run would find the cache.
    `release.yml` only restores, because a cache saved on a tag helps no other run.
  - Both workflows cache `models/` and `.cache/convert/bards-v2-model.onnx`, with the same
    path list and the same key, made from `docker/fetch-models.sh` and
    `crates/voidwall-ml/export/**`. The digest of the Python image is in
    `docker/fetch-models.sh`. GitHub matches a cache
    by key and path list. Without the second path, one output is always missing and every
    run converts.

  So a change to the outputs, the conversion, or its packages changes the key. `main`
  then converts, and a stale pin fails there, before a release. The script checks every
  restored file. A failure of Hugging Face, PyPI, or the PyTorch package index during
  such a conversion turns `main` red; this is accepted. CI on a pull request does not
  convert: the author runs `docker/ctl export-models`, and `main` catches a wrong pin
  before a release. A release without a cache hit converts, which needs Hugging Face,
  PyPI, the PyTorch package index, and the Python image; this is accepted.
  - *Alternative: cache on the tag only, with both paths.* Rejected: every new tag would
    still convert.

### D6. docker/ctl export-models checks a conversion and prints its pins

The command runs `crates/voidwall-ml/export/export.py` in the container of D5, and the
`voidwall-ml` load checks (step 6) on the host. It runs when someone changes the tool, the
packages, or the source revisions. In order:

1. It lists the files of each source repository at the pinned revision. If one holds a
   `NOTICE` file, with or without an extension and in any letter case, it fails and writes
   no graph. It also fails when it cannot read a list, so the check is never skipped
   silently.
2. It runs `docker/fetch-models.sh --inputs` for the sources, tokenizers, and configs. It
   downloads the original graphs (wolf-small `onnx/onnx_fp32/model.onnx`, bards-v2
   `onnx/model.onnx` and `onnx/model_quantized.onnx`) into `.cache/convert/original/` and
   checks each against its SHA-256. These three pins are in `docker/ctl`.
3. It runs the D4 check.
4. It runs the conversion into a temporary directory. The command deletes that directory
   when it ends, so a failed check leaves no converted graph of that run on disk. The
   graphs in `models/` come from `docker/fetch-models.sh` only, and the command does not
   touch them. Then it counts the nodes of each attention path, which is the top-level
   nodes plus one branch of the `If`: 44 `SkipLayerNormalization` and 2
   `LayerNormalization` in every graph, and in the INT8 graph also 90 quantized linear
   layers and a quantized embedding `Gather`. A wrong count fails the command, which names
   the graph and the path. No other repeatable check looks at the quantization of the
   converted INT8 graph: D4 checks the settings on the original graph, and the parity
   INT8 check compares a file with itself. It also checks where the weights are: an `If`
   branch holds no initializer, and no `Constant` of 1 KiB or more other than the band mask
   and the zero biases of the two `LayerNormalization` nodes. A weight in a branch fails the
   command, which names the graph, the branch, and the tensor.
5. It compares the logits of each new fp32 graph with the original fp32 graph. A
   difference larger than 5e-3 fails the command, which names the model and the largest
   difference. The inputs are the parity text set plus, per model:
   - a max-window input (2048 or 512 tokens);
   - an input shorter than 64 tokens, and one whose length is not a multiple of 64;
   - inputs of 448 and 449 tokens, so both paths run;
   - an input longer than 448 tokens with zeros at the end of `attention_mask`, so the
     band path applies the padding mask. A token classifier's logits are compared at the
     unmasked tokens only.

   It also checks the two attention paths. These comparisons are needed because the 5e-3
   limit can pass a wrong threshold or a wrong band:
   - one local and one global layer, each exported alone by the conversion's code, at 512
     tokens: the local layer's output for query 255 does not change when the keys more
     than 64 positions from it change, and does change when key 319 changes. The global
     layer's output for query 0 changes when the key at position 511 changes;
   - each converted graph against a graph that holds one path only: bit-identical logits
     to the dense graph at 448 tokens, and to the band graph at 449 tokens.

   A failure names the model and the check.
6. It runs the `voidwall-ml` load checks on the new graphs with the settings of
   `docker/voidwall.toml`. The entry point is a new ignored test, `converted_models_load`,
   in `crates/voidwall-ml/src/load.rs`. `docker/ctl` gives it the file paths and the
   settings through environment variables, as it does for the parity tests.
7. It times the shipped new graphs and the original Hugging Face graphs at 16 tokens, 128
   tokens, and the max window, with the `voidwall-ml` session options (level 3,
   spinning off) and 3 intra-op threads: median of 20 runs after 3 warm-ups. The timing
   does not change the exit status.
8. Only when every check passed, it prints the SHA-256 of each output, to paste into
   `docker/fetch-models.sh`.

### D7. Consumers of the new files

- `Dockerfile.voidwall` copies `models/`, so the image carries the converted graphs and
  the `MODIFICATIONS` files at today's paths.
- `docker/ctl parity`: wolf-small uses `models/wolf-small/model.onnx`. bards-v2 uses
  `models/bards-v2/onnx/model_quantized.onnx` for the INT8 check and
  `.cache/convert/bards-v2-model.onnx` for the fp32 check, in place of Hugging Face's
  `onnx/model.onnx`. Both come from `docker/fetch-models.sh`, with their pins. The PyTorch
  reference loads the sources in `.cache/convert/src/` (D5), not a second
  copy in `.cache/parity/`.
- `crates/voidwall-eval/injection-fp/run.py` pins one wolf-small `model.onnx` hash for all
  releases. The hash becomes part of each release's entry: today's hash for the releases
  it lists now, and the converted graph's hash for a release that ships it.

## Risks / Trade-offs

- [A package, the base image, or the source revision changes] → The next conversion gives
  other bytes, and `docker/fetch-models.sh` fails on the pin.
  CI on `main` converts after such a change, because the cache key covers it (D5). A
  checkout whose outputs still match does not convert, so it does not see the change. Run
  `docker/ctl export-models` and set the new pins. Every shipped file matches its pin.
- [A developer host without Docker or with less than about 7 GB of RAM cannot convert]
  → The build already needs Docker. The conversion runs once per
  checkout and pin change.
- [The parity fp32 check allows 2e-4 on pooled probabilities] → The spike measured at most
  1.1e-4 on per-token probabilities against the original ONNX
  graph, not against PyTorch. The original itself differs from PyTorch by up to 1.41e-4
  (`crates/voidwall-ml/parity/README.md`), so the worst-case sum, 2.5e-4, is over the
  limit. Task 1.4 compares the converted graphs with PyTorch before the later work starts.
  If it or parity fails, the change fails (Migration Plan); neither tolerance changes
  silently.
- [The Rust-linked ONNX Runtime lacks `SkipLayerNormalization`] → Not expected: it is a
  CPU contrib op, and the image already runs contrib ops (`DynamicQuantizeMatMul`). The
  load checks of D6 and the parity check would fail.
- [A later ONNX Runtime fuses the pattern itself] → Part of the gain becomes free; the
  graphs stay correct.
- [The threshold 448 was measured on one AVX-512 host] → Speed only: both paths give the
  same results.
- [The INT8 graph rounds differently from today's, and no full eval gates it] → The
  quantization settings are proven to reproduce today's file (D4), parity keeps its
  thresholds, and a one-time AI4Privacy check before this change found F1 within
  ±0.02 pp (`measurement-notes.md`). A later change can add eval tooling.
- [The Python timing does not match the Rust worker] → Same ONNX Runtime version and
  session options. The manual integration test (workflow step 8) times `/v1/scan` on the
  new image as a cross-check.
- [Two branches in one graph can raise the memory of each session] → Not measured in the
  spike. Task 1.6 measures it early, because today's 3.7 GiB is close to the limit, and
  task 4.2 measures the final image, both as `docs/hardware.md` states it. More
  than 4 GiB after load, the figure that page gives for the default config, fails the
  change. Below the limit, the page gets the new figures if they differ.

## Migration Plan

1. Run `docker/ctl export-models` and set the printed pins in `docker/fetch-models.sh`.
2. Run `docker/ctl parity`, and the manual integration test (workflow step 8) on an image
   built from `models/`.
3. After the merge, check with `gh cache list` that the cache is on `refs/heads/main`.
4. Ship in the next `vX.Y.Z`. An operator who mounts models is not affected. Check in the
   release run that it restores the cache and does not convert.

If `docker/ctl parity` fails in step 2, or the image needs more than 4 GiB after load, the
change fails: the pins in
`docker/fetch-models.sh` go back, as in Rollback, and the image keeps today's models.

Rollback: restore the Hugging Face URLs and pins in `docker/fetch-models.sh` and
`docker/ctl`, and the cache steps in the two workflows.
