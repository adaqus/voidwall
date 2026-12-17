# Step 1 — engine cache (about 800 lines; one PR)

## 1. Configuration (`crates/voidwall/src/config.rs`, design D7)

- [x] 1.1 Add the top-level `[verdict_cache]` section: `enabled` (default `true`) and `max_size_mib` as a range type from 1 to 2^44 − 1 (default 64) that rejects 0, 2^44, a negative number and a string at parse; `deny_unknown_fields`. Verify: `#[test_case]` unit tests for every scenario of "The verdict cache is a top-level section" pass with `cargo test -p voidwall config`.

## 2. Cache module (`crates/voidwall/src/engine/verdict_cache.rs`, design D3, D4, D6)

- [x] 2.1 Add `quick_cache` and `blake3` to the `voidwall` crate. Verify: `cargo deny check licenses` passes.
- [x] 2.2 Key: BLAKE3-256 over the length-prefixed encoding of D3. Verify: unit tests show that a change to the unit kind, the bytes, an edit, a fragment's `context`, `value`, `escapes` or `view` (including a character re-written as a JSON `\u` escape), or the fragment count changes the key; and that a change to the `UnitId`, every fragment `offset` moved by the same amount (`escapes` and `view` unchanged, as their positions are relative to the value), or the header name does not.
- [x] 2.2a The key is never logged, put in a metric, or returned (design D3). Verify: the key type implements no `Display`, its `Debug` prints no hash bytes, and no log call, metric label or response in the diff takes a key; the scenario "A miss and a hit leave no key behind" is covered by a test that captures the logs of a miss and a hit.
- [x] 2.3 Entry: `(guard index, findings)` pairs per unit; a stored finding holds kind, confidence and a span relative to the unit or to its fragment; nothing else. Store and restore with rebasing onto a new `UnitId` and new fragment offsets. Store spans in raw coordinates, after `map_spans`; a hit is not mapped again. Verify: unit tests round-trip a plain span, a structured span after the message moved in the document, a span-less finding, and a span from a guard that reads the scan view of a unit holding a removed character; the entry type has no field that holds content.
- [x] 2.4 `VerdictCache` over `quick_cache::sync::Cache` with a byte weigher and capacity `max_size_mib × 2^20`: one read per unit, one insert per unit that merges kept and new pairs. Verify: a unit test with a 1 MiB cache fed more than 1 MiB of distinct entries shows the weight stays within capacity and an early entry is evicted.

## 3. Engine wiring (`crates/voidwall/src/engine/mod.rs`, design D1, D2, D5)

- [x] 3.1 `Engine` owns `Option<VerdictCache>`; build it from config where the engine is built. Verify: `cargo check --workspace`.
- [x] 3.2 In `Engine::guard`, for a request only: key the planned units, read the cache, split each guard's units into hits and misses, return early when the kept findings block under the `BlockPolicy`, build the views for the units that some guard still scans, and run each guard on its misses only (skip a guard with none). Verify: engine unit tests with a counting fake guard — a full hit calls no guard; a partial hit calls a guard for its missing units only; a second guard on another selection is called for the shared unit; kept findings that block return before any guard is called, with their kinds; a kept block re-sent with a new unit of another kind returns the kept kinds only; a kept finding of a guard that the selection does not hold neither blocks nor is returned, and the selected guard is called; under `BlockPolicy::Never` kept and new findings merge in canonical order; a response is never looked up.
- [x] 3.3 Keep verdicts per D5: a guard's `Ok` stores every unit it was given, empty ones included; an `Err` stores nothing; after a block, returned guards keep and abandoned ones do not; one insert per unit at the end. Verify: engine unit tests for each of these cases, including a guard that errors under `fail_open` and is called again on the same units, and one that errors on unit C and is called for C and a new unit D on the next request.
- [x] 3.4 With the cache off, `Engine::guard` behaves as before. Verify: the existing engine tests pass unchanged with the cache off, and one test with the cache on shows the same results for the existing first-scan cases.

## 4. Guard contract (design D9)

- [x] 4.1 Add the rule "a guard's findings for one unit depend only on that unit and its startup configuration" to `ARCHITECTURE.md` and to the Detection Engine section of `CLAUDE.md`, and describe the cache stage in `ARCHITECTURE.md` § 3. Change the four statements listed in design D9: `CLAUDE.md` "waits for every guard", the `CLAUDE.md` Match Resolution `kinds` rule, `ARCHITECTURE.md` § 3 "calls every guard whose declared interest matches", and the views of `ARCHITECTURE.md` § 3 step 5. Verify: the text names the verdict cache as the reason, `ARCHITECTURE.md` shows the stage between planning and fan-out, and each of the four statements names its cache exception.
- [x] 4.2 Step 1 gate. Verify: `cargo test --workspace` and `cargo clippy --workspace --all-targets` pass with no warnings.

# Step 2 — metrics, proof and docs (about 450 lines; one PR)

## 5. Metric (`crates/voidwall/src/metrics.rs`, design D8)

- [x] 5.1 Register `voidwall_verdict_cache_lookups_total{guard, mode, route, result}` (no `direction`). `Engine::guard` returns the hit and miss counts per guard in `ScanResult` for each request unit and interested guard, misses counted when a kept block stops the message; each request-side handler increments the family with its mode and route where it increments `voidwall_decoded_runs_total`. Verify: engine unit tests for the counts of "A repeated request", for "A miss before a block by kept findings", for a response, and for the cache off; a metrics unit test for the four labels; the integration tests of 6.1–6.3 read the labels of "A repeated request" and "/v1/scan lookups".
- [x] 5.2 Check that `voidwall_decoded_runs_total` counts no run in a unit fully answered from the cache. Verify: unit or integration tests for "A unit answered from the verdict cache is not counted", "A unit that only some guards scan again", and "A block by kept findings decodes nothing".
- [x] 5.3 Update `docker/grafana/dashboards/voidwall.json` after reading `docker/grafana/AGENTS.md`: add a panel for the hit ratio by guard, and say in the decoded runs panel description that cached units are not decoded. Check every panel that queries `voidwall_decoded_runs_total`. Verify: the dashboard JSON parses, and the new panel shows data in the dev stack (`docker/ctl start`) after a repeated request.

## 6. Integration and load tests

- [x] 6.1 Reverse proxy, `openai-chat` route with a model guard (test fixtures) and the `pii` guard: the same request twice; a later turn that adds a message; a re-sent blocked message plus a new one (400 `content_filter` with `error.kinds` `["EMAIL"]`); whitespace changed (hits); a character re-written as a JSON `\u` escape (misses); a message moved to another index (misses); the same response twice (no lookup); a streamed response (no lookup); `enabled = false` (no lookup). Check hits and misses through the lookups metric; that no guard runs on a kept block is checked in 3.2, because the metric counts those misses too. Verify: `cargo test -p voidwall --test openai_chat_proxy_integration` passes.
- [x] 6.2 `/v1/scan` with the same body twice (same response, hits), and twice with `direction=response` (no lookup). Verify: `cargo test -p voidwall --test http_api_integration` passes.
- [x] 6.3 LiteLLM: the request side sent twice hits; the response side never looks up. Verify: `cargo test -p voidwall --test litellm_guardrail_integration` passes.
- [x] 6.4 Add a k6 scenario in `crates/voidwall/benches/` that sends conversations growing by one turn, and document it in `docs/dev/load-testing.md`. Run it with the cache on and off on the dev stack. Verify: the results (p50/p95 latency, CPU, RSS, hit ratio) are written to `measurement-notes.md` in this change; RSS growth stays near `max_size_mib`.
  - Done on 2026-12-16; results in `measurement-notes.md`. RSS stays bounded but settles at about 1.6 times `max_size_mib` (104 MiB for 64); the user accepted that, and the docs say so.

## 7. Docs

- [x] 7.1 Run the `docs-sync` workflow: the `[verdict_cache]` section in the configuration reference, the new metric in the metrics reference, and the changed meaning of `voidwall_decoded_runs_total`. Verify: `docs-sync` reports no page left out of date.
- [x] 7.2 In `docs/dev/backlog.md`, cut item 1.18 down to the Redis part, which stays unbuilt. Keep in it the rule that a unit below a size limit is not cached, marked as Redis only (design D7). Verify: no part of 1.18 that this change builds is left in the backlog, and the size-limit rule names Redis.

## 8. Final checks

- [x] 8.1 Verify: `cargo test --workspace` and `cargo clippy --workspace --all-targets` pass with no warnings; `cargo deny check licenses` passes.
- [x] 8.2 Review the diff against the spec deltas per `REVIEW.md`. Verify: each finding is fixed or answered.
  - `/code-review high` on 2026-12-16 found three nits. Fixed: the configuration page intro now names the kept-block exception; the cache key is now keyed with a random per-cache secret (user decision; design D3 updated). Answered: 6.4 is done with the 1.6 times memory figure documented (user decision).
- [x] 8.3 Manual test as an end user: run the image with an `openai-chat` route, hold a five-turn chat, and read the lookups metric and the request duration after each turn. Verify: a summary of what was done and seen is written under this task.
  - Done on 2026-12-16 with the release binary in `ubuntu:26.04` (the `debian:trixie-slim` image cannot run a binary built on this glibc 2.43 host; see `measurement-notes.md`), the dev guards (`pii`, `invisible_text`, `pii_ml`, `prompt_injection`) and an `openai-chat` route to the echo server. A five-turn chat, sent whole on each turn, as a client does:

    | Turn | Messages | Hits | Misses | Duration (client / metric) |
    |---|---|---|---|---|
    | 1 | 2 | 0 | 10 | 31.4 / 30.9 ms |
    | 2 | 4 | 10 | 8 | 27.1 / 26.6 ms |
    | 3 | 6 | 18 | 8 | 28.4 / 27.9 ms |
    | 4 | 8 | 26 | 8 | 29.9 / 29.4 ms |
    | 5 | 10 | 34 | 8 | 29.1 / 28.6 ms |

    From turn 2 on, each turn misses only its two new messages (2 units × 4 guards) and every older unit is a hit, so the duration stays flat. The same chat with `enabled = false` took 34.6, 56.1, 82.8, 111.5 and 137.4 ms, and `/metrics` had no `voidwall_verdict_cache_lookups_total` sample. Every answer was 200.
