# Project Instructions

Voidwall is an AI guardrails proxy and API that inspects HTTP traffic
and acts on what it finds. A guard reports findings; the engine merges them. A detection
blocks the message with a fixed 403 naming the kinds that were found — there is no
action to choose. Personally identifiable information (PII) and prompt injection are the
classes of finding it detects today, and each further class arrives as another guard.

## Communication

Be concise and use simple words. Keep explanations short unless the user asks for detail.

## Before Coding

- State assumptions. Ask when material requirements are unclear.
- Present meaningful alternatives instead of silently choosing one.
- Prefer the simplest correct approach.
- Define a verifiable outcome before implementation.

## Changes

- Touch only what the task requires.
- Do not refactor unrelated code.
- Match the existing style.
- Remove only dead code created by the current change.
- Do not revert or modify changes made by someone else.
- Do not commit finished work, propose commit message when it's time to commit.
- A commit message you write follows `CONTRIBUTING.md#commit-messages`.

For multi-step work, state a brief plan with a verification check for each step.

## Project Layout

- Architecture and rationale: `ARCHITECTURE.md`
- Built behavior: `openspec/specs/`
- Active work: `openspec/changes/`
- Unbuilt work: `docs/dev/backlog.md`
- Load testing: `docs/dev/load-testing.md`
- Grafana dashboard: read `docker/grafana/AGENTS.md` before editing `docker/grafana/`
- User documentation: read `docs/AGENTS.md` before editing `docs/`. After a change a user
  can see, and after a release, run the `docs-sync` skill

Start coding agents from the workspace root. Commands below assume that location.

The Cargo workspace has four members:

- `crates/voidwall/`: binary package `voidwall`. Integration tests, k6 load tests, and
  benchmark scripts live under `crates/voidwall/tests/` and `crates/voidwall/benches/`.
- `crates/voidwall-pii/`: detection library. Read `crates/voidwall-pii/AGENTS.md` before editing anything
  under this crate.
- `crates/voidwall-ml/`: ONNX Runtime integration and model adapters. It cannot depend on
  `voidwall`.
- `crates/voidwall-eval/`: binary `ai4privacy-eval`, which scores `voidwall-pii` against the
  AI4Privacy dataset, and binary `piimb-spans`, which writes its spans for the PII Masking
  Benchmark. It depends on `voidwall-pii` only and is not in the image. Run them with
  `docker/ctl ai4p-eval` and `docker/ctl piimb-eval`.

Proxy documentation lives under `docs/`.

## Platform

Only Linux is supported. Do not add platform-conditional code for other operating systems.

The Docker image also runs in Docker Desktop on Windows with the WSL 2 backend
(`docs/windows.md`). That needs no Windows code: the binary still runs on Linux, inside
the WSL 2 virtual machine. `install/windows.ps1` automates the setup on Windows. It runs
Docker, winget, and HTTP requests only, and works with Windows PowerShell 5.1.

The minimum CPU is x86-64-v3 (Intel Haswell or later, any AMD Ryzen), set by the linked
ONNX Runtime. The binary checks it from `.preinit_array` in `crates/voidwall/src/main.rs`,
before any static constructor runs, and refuses to start below it. Keep that check in the
binary crate.

## Distribution

Voidwall ships as a Docker image that starts the guardrails proxy out of the box. The image
carries the configuration and the model artifacts every shipped guard needs, so an operator
runs the service without supplying either.

The image ships the default models only. Using any other model, including one a community
member added support for, means the operator mounts it as a volume (for example in
docker-compose) and points a guard at it. A pull request never adds model artifacts to the
image; an adapter it adds ships in the binary.

## Writing code in Rust

Always use Rust's type system to make undesired states (e.g. invalid configuration, code dependencies)
irrepresentable.

## Build

Run commands from the workspace root. Before the first build, fetch the verified ONNX
Runtime archive once; it needs `gh` 2.49 or later, logged in or with `GH_TOKEN`, and `xz`.
`.cargo/config.toml` links every build against it, and a build without it fails:

```bash
docker/fetch-ort.sh
cargo check --workspace
cargo test --workspace
cargo test -p voidwall <name>
cargo test -p voidwall-pii <name>
cargo test -p voidwall-ml <name>
cargo clippy --workspace --all-targets
cargo deny check licenses
```

`docker/ctl compile` builds the release binary for the image. It also runs the license
gate (`deny.toml`) and generates the crate notices with `cargo-about` (`about.toml`). Install
the tools with `cargo install --locked cargo-deny` and
`cargo install --locked --features cli cargo-about`. Vendored license texts for ONNX
Runtime, pyke's build, Eigen, Oniguruma, and the WHATWG HTML named character reference
list live in `licenses/`.

Treat Clippy warnings as errors. The workspace uses Rust edition 2024.

## Architecture

One binary provides two independently enabled modes that share one detection engine, plus
an admin server that always runs:

- Reverse proxy on `:8082`
- REST API on `:8083`
- Admin server on `:9090`

The forward proxy (`:8084`) is not built. `forward_proxy.rs` is empty, and validation
rejects `forward_proxy.enabled = true`.

Configuration is TOML loaded with `--config` or `VOIDWALL_CONFIG`.

Main modules: `config`, `engine`, `scanner`, `reverse_proxy`, `forward_proxy`,
`http_api`, `admin`, `metrics`, `tls`, and `error`.

## Detection Engine

`engine` holds the detection contract. A handler decodes a message into `Unit`s — one per
body, URL path, query string, and scanned header value — and calls `Engine::guard`.

A `Guard` is one detection concern: `name`, `interest`, `detect`. It returns `Finding`s and
does nothing else. It never blocks the message, changes it, or writes a metric. A guard
owns whatever it needs to detect; the regex PII guard owns the `ScannerPool`, which is
reachable from nowhere else.

- Add a detector by adding a guard, never by branching inside a handler.
- `name()` returns the name configuration gave the guard. It reaches finding
  records and can reach a metric label, so the set of names is bounded by startup
  configuration, never by request content. A name is never taken from a request,
  a response, or a detected value.
- A guard declares its interest; the `Engine` applies it. A guard no selected unit
  interests is not called.
- For a request, a guard whose `reads_scan_view` is true (its `scan_view` setting) is
  passed the scan view of its units, built in `Engine::guard`. The engine maps its spans
  back to raw bytes. Never normalize in a handler or inside a guard.
- Findings come back in canonical order — unit, span start, span end, guard, kind, with
  span-less findings last — so arrival order is invisible and a kind list is stable.
- The engine short-circuits for a block and nothing else. A guard still running is
  abandoned. A caller that reports rather than blocks waits for every guard it calls.
  The exception is the verdict cache: a guard whose verdicts for all its units are kept
  is not called.
- The findings a guard returns for one unit depend only on that unit's content and the
  guard's startup configuration, never on other units, the route, or time. The verdict
  cache relies on this rule. A guard that breaks it gets wrong verdicts from the cache,
  with no error.
- Shutdown is `Drop`-only. `Engine::shutdown` releases the guards and then logs.

## Detection Safety

These rules are mandatory. They cover every value a guard detects, whatever its class.
PII and prompt injection are the classes that exist today; nothing below is scoped to
them.

- Never log a detected value. Log kind names and match counts only.
- Never expose a detected value in metrics. Labels use kind names only.
- Never include a detected value in an error response. A 403 lists kinds, not matched text.
- Drop request and response body buffers promptly after scanning.

## Match Resolution

The regex PII guard passes every `Scanner::mark_piis(_structured)` result through
`voidwall_pii::resolve_overlaps`, once per unit, before it returns a finding. The proxy uses
only the resolved, non-overlapping set:

- The `pii` guard's share of `/v1/scan` `matches_count` equals `resolve_overlaps(raw).len()`.
- API and 403 `kinds` lists derive from the resolved set. The exception is a block by
  the verdict cache's kept findings: its `kinds` come from the kept findings only.
- `voidwall_pii_detections_total{pii_kind=...}` increments once per kind in the resolved
  match set.
- The same value at different byte offsets remains separate PII instances.

The policy lives in `crates/voidwall-pii/src/overlap.rs` and `crates/voidwall-pii/AGENTS.md`. Do not
reimplement it in the proxy.

Resolution is scoped to a kind vocabulary, and it runs once. A vocabulary is the set of
kinds one guard produces. Two guards that report a kind of the same name, such as the
regex guard's `PERSON_NAME` and a model's `PERSON_NAME`, do not share a vocabulary: the
engine merges their findings and resolves nothing between them. The kind appears once in
a `kinds` list, and each guard's findings count toward `matches_count`.

`resolve_overlaps` is a greedy pairwise pass, so resolving each guard's findings and then
resolving the union is not the same as resolving the union. Each guard resolves its own
findings, and the engine adds nothing. If two guards are ever built to produce one
vocabulary, move resolution to the engine over their union and delete the per-guard pass.
Never run both.

## Threading

The PII scanner is CPU-bound and must not run on the Tokio async runtime. `ScannerPool`,
inside the regex PII guard, spawns dedicated OS threads, each owning one
`voidwall_pii::Scanner`. A bounded channel carries requests and `tokio::sync::oneshot` carries
responses. Never call `voidwall_pii::Scanner` directly from an async context.

A guard's `detect` is `async` but does almost no work of its own: it hands the units to
its own workers and awaits the reply. Keep it that way. One exception: a `detect` that is
a single linear-time literal scan of its units may run inline, as the `hidden_context`
guard's does. A detector that costs more stays on its own threads.

## Errors

- Use the unified `Error` enum from `error.rs` for fallible proxy operations.
- Scanner failures and limit violations follow the configured `on_error` policy:
  `fail_open` or `fail_close`. `fail_close` is the default, so an operator who writes no
  `on_error` gets blocking.
- A blocking error answers the status that names the party at fault: 413 for an oversize
  body, 400 for a body that does not parse as its declared content type, 422 for content
  that parses but that Voidwall cannot inspect, 500 for a scanner failure. 502 is reserved for a failure of the upstream itself, and 504 for an upstream
  exchange that outlives `upstream_timeout_secs`. One exception: a response-side block on
  an `openai-chat` route answers 400, although the upstream sent the content.
- A 500 body is fixed and never carries failure details. Write the details to the log.
- Always increment `voidwall_errors_total` with the outcome.
- Propagate proxy and I/O errors with context instead of turning all failures into generic
  500 responses.

## Configuration

- Validation runs at startup and invalid configuration prevents startup.
- A per-route scan override fully replaces the defaults. It does not merge.
- New fields require validation and unit tests for valid and invalid values.

## Metrics

- Metric families live in `crates/voidwall/src/metrics.rs`.
- A change that adds, renames, or removes a metric family, changes its labels or
  buckets, or changes what it measures also updates
  `docker/grafana/dashboards/voidwall.json` in the same change. Read
  `docker/grafana/AGENTS.md` first.
- Check every panel that queries the family: its query, legend, and description.

## Testing

- Put unit tests in the same file under `#[cfg(test)] mod tests`.
- Prefer `#[test_case]` where it removes duplicated test code.
- Integration tests under `crates/voidwall/tests/` start real servers and make real HTTP
  requests.
- Load tests live in `crates/voidwall/benches/`; see `docs/dev/load-testing.md`.

## Outcomes

A detection blocks. Unless explicitly stated otherwise, the proxy answers a fixed 403
carrying an `error` field and a sorted `kinds` array, and short-circuits forwarding. A
reverse proxy route with `format = "openai-chat"` answers a fixed 400 in the OpenAI error
shape instead, with `code` `content_filter` and the same `kinds`, in both directions. The
status, the body, and the response headers are not configurable. There is no redact action, no header action, and no `warn`
action, and nothing anywhere rewrites a message.

`reverse_proxy.request.scan` and `reverse_proxy.response.scan` turn inspection on or off
for one direction; both default to true. Detection and blocked metrics increment whenever
the corresponding event occurs.

If actions return, define them against guards and finding kinds rather than directions.
Do not reintroduce a per-direction action list.

## OpenSpec

`openspec/specs/` states built behavior. `openspec/changes/` holds work in progress. A
spec must describe behavior that is built and tested. Unbuilt work belongs in
`docs/dev/backlog.md` until a change starts.

Use OpenSpec when any of these apply:

- The change alters observable behavior such as an endpoint, config field, action, metric,
  error code, or detector output.
- The change touches more than one crate.
- The change is one step of a planned engine tier and it ships code.
- The change implements a feature listed in `docs/dev/backlog.md`.
- A decision must be recorded for later work.
- The change cannot be reviewed in one diff.

Do not use OpenSpec when any of these apply:

- A bug fix restores behavior already specified.
- A country or language is added through the `add-pii` skill. That skill is the spec.
- A performance change preserves the match set.
- Work affects only documentation, research, or evaluation datasets.
- The work takes about an hour and one diff shows all of it.

The test is: would somebody disagree about what done means? If yes, write a proposal.

Workflow:

1. Use the `openspec-propose` workflow to create `proposal.md`, `design.md`, `tasks.md`,
   and spec deltas.
2. Run `openspec validate <name> --strict`.
3. Review the change with the `proposal-review` skill. Look for gaps and inconsistencies
   in the scenarios and the design. Fix the findings with the `openspec-update-change`
   workflow, then review again. Do not start step 4 until the user accepts the review.
4. Use the `openspec-apply-change` workflow. Mark tasks only in the change's `tasks.md`.
5. Run workspace tests and Clippy.
6. Use the `docs-sync` workflow to update the user docs in `docs/`.
7. Review the diff against the spec deltas. Claude Code runs `/code-review high`; other
   agents use the `voidwall-review` skill.
8. Perform manual integration tests the way end users would use the feature. Summarize
   how you've tested and what is an outcome.
9. Run `openspec archive <name>` to merge deltas into the main specs.

Rules:

- A tracked change lives in `openspec/changes/<name>/`.
- Do not edit `openspec/specs/` by hand. `openspec archive` writes it, and the
  `openspec-sync-specs` workflow can write it before archive when a change lands in parts.
- Verify implementation against the change's spec deltas and then `ARCHITECTURE.md`.
- In proposal.md, design.md and changes/ write only stuff explicitly agreed on - do not
  infer requirements that seem implicit - in such case ask whether your suspicion is correct.
