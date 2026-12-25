## Why

The two default models, wolf-small (`prompt_injection`) and bards-v2 (`pii_ml`), are
ModernBERT encoders. Their ONNX exports run slower than they need to, for two reasons:

- **Attention.** In 14 of the 22 layers, a token attends only to tokens at most 64
  positions away, but the graph computes the full n×n score matrix and masks most of it
  away. A profile on one AVX-512 VNNI host shows that attention takes more than 42% of
  wolf-small's kernel time at 2048 tokens.
- **LayerNorm.** ONNX Runtime 1.28.0 fuses `Add` + `LayerNormalization` into its fast
  `SkipLayerNormalization` kernel only when the `Add` has one consumer. In ModernBERT the
  residual `Add` also feeds the next residual, so the slow plain kernel runs. It takes
  about 13% of bards-v2's kernel time at 512 tokens.

## What Changes

- A conversion tool in this repo builds both default ONNX graphs from each model's
  original `model.safetensors`, with these graph changes:
  - **Banded local attention for long inputs.** For an input longer than 448 tokens, in
    the local layers each 64-token block of queries attends only to keys in its own block
    and its two neighbour blocks. For an input of 448 tokens or fewer, the local layers
    compute dense attention, as today. Both paths apply the exact ±64 mask and use
    standard ONNX ops. One graph holds both paths and chooses by the input length.
  - **Fused LayerNorm.** Each residual `Add` + `LayerNormalization` becomes ONNX
    Runtime's `SkipLayerNormalization` op.
- bards-v2 is quantized again with today's scheme, unchanged: dynamic, per-tensor,
  uint8 activations and int8 weights. wolf-small stays fp32.
- `docker/fetch-models.sh` runs the conversion at build time, in a Python container
  pinned by digest with pinned packages, and checks each output against a pinned
  SHA-256. It downloads the `model.safetensors` sources, pinned by revision and SHA-256,
  in place of today's ONNX files. It converts only when an output is missing or does not
  match its pin, so each checkout converts once per pin change. No models release is
  published.
- CI on `main` runs `docker/fetch-models.sh` and caches the three converted graphs,
  also when a later CI step fails. A
  release tag restores that cache, so a release does not convert again. Today each tag
  saves its own cache, which no other tag can read. When no cache is found, the release
  converts, and needs Hugging Face, PyPI, the PyTorch package index
  (`download.pytorch.org`), and the Python image.
- A `docker/ctl export-models` command, used when the pins change, runs the conversion
  and checks it before it prints the new output pins:
  - the logits of each new fp32 graph are within 5e-3 of the original fp32 export;
  - today's quantization settings reproduce today's INT8 bards-v2 graph;
  - no pinned source repository holds a `NOTICE` file;
  - each attention path of the new graphs holds the expected quantized and fused nodes;
  - the new graphs pass the `voidwall-ml` load checks;
  - a failed check leaves no converted graph of that run on disk;
  - the latency of the new and the original graphs is printed.
- Each converted model ships its `LICENSE` and a notice that states what was modified.
- `docker/ctl parity` runs on the converted files, with today's thresholds unchanged.
  The conversion, `export-models`, and parity share one download of each source file.

Measured before this change (spike, 2026-12-18 to 2026-12-22; recorded in
`measurement-notes.md`, not gates):

- Latency, ONNX Runtime 1.28.0, 3 intra-op threads, AMD Ryzen 5 7600X: wolf-small −34%
  at 2048 tokens; bards-v2 −14% at 512 tokens; −4% to −11% at 16, 40, and 128 tokens.
  No length got slower.
- A replay of a real 19-turn chat through the proxy: −22% total latency, with the verdict
  cache on and off, and the same verdicts on all 228 requests.
- The conversion gives identical bytes on the developer host and on three GitHub runners,
  one of them AVX2-only.
- Precision: wolf-small logits move by at most 3.7e-5, with no decision change. bards-v2
  INT8 on 5998 AI4Privacy rows and 900 windows of 512 tokens: F1 changes by −0.02 pp and
  +0.01 pp.

No new evaluation tooling and no accuracy acceptance run are part of this change. The
checks that guard each conversion are the ones `docker/ctl export-models` and
`docker/ctl parity` run. This change has one more gate, measured once: the new image uses
at most 4 GiB of memory after load, with the default config.

Not in scope: a new quantization scheme for bards-v2, INT8 for wolf-small, ONNX Runtime's
fused attention and rotary embedding ops, and an accuracy check on AVX2-only CPUs.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `distribution`: the default ONNX files are converted at build time from the models'
  original weights, pinned by output SHA-256. Each model ships a modification notice.
    Adds `docker/ctl export-models` with its checks, and a cache of the converted graphs
  that releases reuse.
- `model-runtime`: the parity runner uses the converted files (fp32 wolf-small, fp32
  and INT8 bards-v2), not the Hugging Face ONNX files. The INT8 rounding
  figures in the spec are marked as measured on the original graph. Parity itself runs on
  the host, but the conversion it can start runs in a container.

## Impact

- New: the conversion and check tool in `crates/voidwall-ml/export/` with its pinned
  Python packages and the two modification notices, and `docker/ctl export-models`.
- Changed: `docker/fetch-models.sh` (it now needs Docker and, during a conversion, about
  7 GB of RAM and a 1.7 GB download), `docker/ctl` (parity), `Dockerfile.voidwall`,
  and the model cache in `.github/workflows/ci.yml` and `release.yml`.
- Changed: `crates/voidwall-eval/injection-fp/run.py` expects the wolf-small hash of each
  release, because releases after this change ship another file.
- New ignored Rust test in `crates/voidwall-ml/src/load.rs`, which runs the load checks for
  `export-models`.
- Docs: `docs/guards/model-guards.md` says where the default models come from, and
  `DEVELOPMENT.md` lists the new command. `docs/hardware.md` gets new memory and
  speed figures if they change.
- No change to the configuration, the guard behavior contract, the model input and
  output contract, or the paths inside the image.
- The image's default models change, so verdicts can change within the agreed bounds.
