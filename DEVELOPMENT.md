# Development

This file covers building, testing, and running Voidwall from source. For what Voidwall
does, see [README.md](README.md). For the rules a pull request must follow, see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Requirements

Only Linux on x86-64 is supported. The CPU must be x86-64-v3 or later (Intel Haswell or
later, any AMD Ryzen); the binary refuses to start below it.

### Build and Test

You need these to run `cargo check`, `cargo test`, and `cargo clippy`.

| Tool | Why |
|---|---|
| Rust, latest stable, with `clippy` | Edition 2024 workspace. CI uses the latest stable toolchain |
| C and C++ compiler (`gcc`/`g++` or `clang`) | `vectorscan-rs-sys`, `onig_sys`, `tikv-jemalloc-sys` compile C/C++ code |
| `cmake` | Builds Vectorscan from source |
| Boost headers (`libboost-dev`) | Vectorscan build |
| `patch` | Vectorscan build applies patches |
| `pkg-config`, OpenSSL headers (`libssl-dev`) | `native-tls`, used by test HTTP clients |
| `gh` 2.49 or later, logged in or with `GH_TOKEN` | `docker/fetch-ort.sh` verifies the ONNX Runtime build attestation |
| `curl`, `xz`, `tar`, `sha256sum` | `docker/fetch-ort.sh` downloads, checks, and unpacks ONNX Runtime |

On Ubuntu or Debian:

```bash
sudo apt-get install -y build-essential cmake libboost-dev patch pkg-config libssl-dev \
    curl xz-utils
```

Install `gh` from <https://cli.github.com>, then run `gh auth login`.

Fetch the verified ONNX Runtime archive once, before the first build. Every build links
it, and a build without it fails:

```bash
docker/fetch-ort.sh
cargo test --workspace
```

Some tests compare checked-in documentation with the code:

- `docs/openapi.json` is generated from the HTTP API handlers. After you change a route, a
  request type, or a response type, regenerate it with
  `UPDATE_OPENAPI=1 cargo test -p voidwall --lib openapi` and commit the result.
- `docs/configuration.md` must list every configuration key, and
  `docs/guards/pii-regex.md` every built-in PII kind. When a test fails, its message names
  the rows to add or remove. The PII kind test prints the whole table to paste in.

### Release Build and Docker Image

`docker/ctl compile` builds the release binary, runs the license gate, and writes the
crate notices. `docker/ctl start` also starts the dev stack.

| Tool | Why |
|---|---|
| `cargo-deny` | License gate (`deny.toml`). Also runs in CI |
| `cargo-about` | Generates the crate license notices (`about.toml`) |
| Docker with the Compose plugin | Builds the image and starts the dev stack |

```bash
cargo install --locked cargo-deny
cargo install --locked --features cli cargo-about
```

### Optional, Per Task

| Tool | Needed when |
|---|---|
| [k6](https://grafana.com/docs/k6/latest/set-up/install-k6/) | Load and soak tests (`crates/voidwall/benches/`, `docker/ctl soak`) |
| Python 3 | Generating load-test payloads (`benches/generate_payloads.py`) |
| Python 3 with `crates/voidwall-ml/parity/requirements.txt` | Model parity checks against the Python reference. See `crates/voidwall-ml/parity/README.md` |
| `protoc` | Regenerating `src/onnx_proto.rs` with `crates/voidwall-ml/scripts/gen-onnx-proto.sh`. Normal builds do not need it |
| `qemu-user` (`qemu-x86_64`) | Manual check of the CPU floor: run the binary with `-cpu Nehalem` and see it exit 1 |
| [OpenSpec](https://github.com/Fission-AI/OpenSpec) CLI (Node.js) | Proposing, validating, and archiving changes under `openspec/` |
| [`committed`](https://github.com/crate-ci/committed) | The commit message hook. CI runs it on every push and pull request |
| [`git-cliff`](https://git-cliff.org) (`cargo install --locked git-cliff`) | Cutting a release with `docker/ctl release`. See [Releasing](#releasing) |

### Commit Message Hook

The hook checks each commit message against `committed.toml` before Git records the
commit. [CONTRIBUTING.md](CONTRIBUTING.md#commit-messages) gives the rules. Enable it once
per clone:

```bash
cargo install --locked committed
git config core.hooksPath .githooks
```

## `docker/ctl` Commands

| Command | Does |
|---|---|
| `docker/ctl compile` | Fetches ONNX Runtime, runs the license gate, writes the notices, and builds the release binaries |
| `docker/ctl fetch_models` | Runs `docker/fetch-models.sh`, which makes the dev stack's model files in `models/` and verifies their SHA-256. It downloads the tokenizers, configs, and licenses, and converts the ONNX graphs from each model's PyTorch weights (`crates/voidwall-ml/export/`). It skips files that already match, so it converts only when a graph is missing or does not match its pin. It needs `curl` and `sha256sum`. A conversion also needs Docker, about 7 GB of RAM, a 1.7 GB download of weights into `.cache/convert/`, the pinned Python image (about 1.1 GB), and access to PyPI and the PyTorch package index. A conversion is not tested with rootless Docker. `models/wolf-small/` holds Wolf Defender Prompt-Injection Detector Small v2 (fp32, about 600 MB) for `[guards.prompt_injection]`. `models/bards-v2/` holds bards.ai's EU PII anonimization multilang v2 (INT8, about 340 MB) for `[guards.pii_ml]`, and a `LICENSE` the script writes, because the model repository has none. Each has a `MODIFICATIONS` notice. About 940 MB in all |
| `docker/ctl export-models` | Converts the default models, checks the result against the original ONNX graphs and PyTorch, times it, and prints the SHA-256 pins for `docker/fetch-models.sh`. Run it after a change to the conversion, its packages, or a model revision. It does not change the graphs in `models/`. It needs what a conversion needs (see `fetch_models`), what `cargo test` needs, and about 2 GB more download for the original graphs |
| `docker/ctl start [CONFIG]` | Runs `compile` and `fetch_models`, then starts Voidwall, the echo server, Prometheus, and Grafana. Voidwall reads `CONFIG`, a path from the current directory (default `docker/voidwall.toml`) |
| `docker/ctl stop` | Stops all containers |
| `docker/ctl start_echo_server` | Builds and starts only the echo server, from `tools/echo-server/` |
| `docker/ctl soak` | Runs the k6 soak test against the running stack. Set `DURATION` (default `30m`), `PEAK_VUS` (default `100`), and `CYCLES` (default `1`) |
| `docker/ctl ai4p-eval` | Scores the regex PII engine against AI4Privacy openpii300k and prints recall, precision, F1, and F2. Needs no running stack. Fetches the dataset into `.cache/ai4privacy/` and skips cached files. Set `AI4P_LANG` (`en`, `nl`, `fr`, `de`, `it`, `es`, or the English name; default all six, about 630 MB on the first run), `DATASET` (a local JSONL file or directory; fetches nothing), `MAX_ROWS` (default all), and `SUPPORTED_ONLY=1` (leave out labels Voidwall has no kind for) |
| `docker/ctl piimb-eval` | Scores the regex PII engine on the four English tasks of the PII Masking Benchmark (piimb) with the benchmark's own metric code, and prints character-level F2, F1, precision, and recall per task and their average. Needs `python3` 3.11 or later and no running stack. Fetches the test data and the metric code into `.cache/piimb/<revision>/` and installs pinned Python packages into `.cache/piimb/venv`, skipping what is cached. Set `PIIMB_REVISION` (benchmark revision; default the pinned commit; a branch name is fetched once and not refreshed, so delete `.cache/piimb/<name>/` to refresh it) and `PIIMB_TASK` (`ai4privacy-en`, `gretel`, `nemotron-pii`, or `privy`: one task only, not a full benchmark result) |
| `docker/ctl injection-fp-eval [VERSION...]` | Measures how often a prompt-injection model flags benign and attack prompts, plain and encoded, on the published release images, and prints the tables as Markdown on stdout (progress on stderr). Needs Docker and `python3` 3.11 or later, and no running stack. `VERSION...` names the releases to run and to show (default every release `crates/voidwall-eval/injection-fp/run.py` pins). Fetches the pinned datasets (and, with `IFP_MODEL=horizon-base`, the Horizon model, 1.3 GB) into `.cache/injection-fp/data/` and installs pinned pyarrow into `.cache/injection-fp/venv`, skipping what is cached; keeps the verdicts in `.cache/injection-fp/results/` and reuses those that came from the same corpus, model, config and image. Set `IFP_MODEL` (`wolf-small`, default, or `horizon-base`), `IFP_BROWSESAFE` (BrowseSafe-Bench pages per label; default `150`, `0` skips them), `IFP_WORKERS` (requests in flight; default `6`), and `IFP_RERUN=1` (measure again instead of reusing). See [crates/voidwall-eval/injection-fp/README.md](crates/voidwall-eval/injection-fp/README.md) |
| `docker/ctl release` | Cuts a release from `main`. See [Releasing](#releasing) |
| `docker/ctl parity` | Runs the parity checks of wolf-small (`text_classifier`) and bards v2 (`token_classifier`): makes a new Python reference for each with `crates/voidwall-ml/parity/reference.py`, then runs the ignored Rust parity test against both, and the INT8 check of bards v2 against a plain ONNX Runtime session. Exits 0 only when all of them pass. Needs `python3` 3.11 or later and no running stack. Runs `docker/fetch-models.sh`, so it needs Docker when it must convert (see `fetch_models`). It tests the converted graphs, and makes the reference from the PyTorch weights in `.cache/convert/src/`, which it downloads if they are missing. Installs `crates/voidwall-ml/parity/requirements.txt` into `.cache/parity/venv` with CPU `torch`, skipping what is cached. Set `PARITY_MAX_TOKENS` (default `2048` for wolf-small, `512` for bards v2) and `PARITY_OVERLAP` (default `64` and `128`); each overrides both models |

### Dev Stack Ports

`docker/ctl start` runs the PII guard, the `prompt_injection` model guard, and the
`pii_ml` model guard, with `docker/voidwall.toml`. It mounts its own config and its copies
of the models from `models/` over those in the image.

| Service | URL | Notes |
|---|---|---|
| Reverse proxy | `http://localhost:8082` | Sends every path to the bundled echo server |
| HTTP API | `http://localhost:8083` | `POST /v1/scan` and `POST /beta/litellm_basic_guardrail_api` |
| Admin server | `http://localhost:9090` | `/metrics`, `/healthz`, `/readyz` |
| Echo server | `http://localhost:8090` | Upstream for the reverse proxy |
| Prometheus | `http://localhost:9091` | Scrapes the admin server |
| Grafana | `http://localhost:3000` | Dashboards are set up. No login |

## Releasing

Run `docker/ctl release` on `main`. It refuses, and changes nothing, when the tree is not
clean, `main` is behind or has diverged from `origin/main`, or the tag exists. Otherwise
`git-cliff` (`cliff.toml`) computes the next version from the Conventional Commits since
the last `v*` tag, or `0.1.0` for the first release. The script writes the version to
`[workspace.package]`, `Cargo.lock`, and `docs/openapi.json`, writes `CHANGELOG.md`, commits
`chore(release): <version>`, and tags `v<version>`. It pushes both only after you answer
`y`.

The tag push starts `.github/workflows/release.yml`: the CI checks, the image build, and
`docker/smoke-test.sh`. When they pass, it pushes `ghcr.io/adaqus/voidwall` as `X.Y.Z`,
`X.Y`, and `latest`, attests the build provenance, and creates the GitHub Release with
the version's section of `CHANGELOG.md`. Start the workflow by hand for a dry run: it
builds and smoke-tests the image and publishes nothing.

To smoke-test a local build:

```bash
docker/ctl compile && docker/fetch-models.sh
docker build -f docker/Dockerfile.voidwall -t voidwall:smoke .
docker/smoke-test.sh voidwall:smoke 0.1.0   # the workspace version
```
