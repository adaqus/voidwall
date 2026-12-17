## Why

Agent and chat clients re-send the whole conversation on each turn, so every guard scans
the same messages again and again (backlog item 1.18). The model guards are the costly
part of a scan, and almost all of their work on a long conversation is repeated work. The
user decided on 2026-12-15 to build this cache before the L1 gate.

## What Changes

- A new in-process verdict cache inside the engine. For each request unit a guard scans
  to completion, the engine keeps that guard's findings, under a hash of the unit's
  content. When a later request carries a unit with the same content, the engine uses the
  kept findings and does not call the guard for that unit.
- **Request direction only.** A response unit, a streamed response, `/v1/scan` with
  `direction=response` and the LiteLLM response side are never looked up or stored. A
  model reply that the client sends back in the next request is scanned once there, as a
  request unit, and is then found in the cache on later turns.
- When the kept findings of a message already block, the engine blocks without calling
  any guard. Only the findings of the guards that the message selects count. The block (the 403, or the 400 on an `openai-chat` route) then lists only
  the kept kinds, which can be fewer than a full scan
  would find: a new unit in that message is not scanned (accepted). A guard that fails or
  is abandoned stores nothing for that request.
- The key is the BLAKE3 hash, keyed with a random secret made at startup, of the unit kind and content. For a structured unit, the
  content is each fragment's JSON path (exactly as written, array indices included) and
  value as written in the body, JSON escapes included, not its byte position in the
  document. So a message at the same index hits when
  other parts of the body change, and a message that moves to another index misses.
- An entry holds no unit content and no detected value: only the kinds, spans and
  confidences of the findings. The key is never logged, put in a metric, or returned in a
  response.
- No expiry. The cache lives as long as the process: guards and models are fixed at
  startup, so an entry cannot become wrong. A restart empties it.
- New top-level config section `[verdict_cache]` with `enabled` (default `true`) and
  `max_size_mib` (default 64, at least 1, and at most the largest value whose size in
  bytes fits in 64 bits). When the cache is full, it evicts entries.
- Every guard is cached, whatever it costs to run.
- New metric `voidwall_verdict_cache_lookups_total{guard, mode, route, result}`, with `result` set to
  `hit` or `miss`, and a Grafana panel for it.
- **Changed meaning** (accepted): `voidwall_decoded_runs_total` counts runs only in units
  that some guard scans. A unit whose verdicts all come from the cache is not decoded, so
  its runs are not counted.
- A new rule in the guard contract (`ARCHITECTURE.md`, `CLAUDE.md`): the findings a guard
  returns for one unit depend only on that unit and the guard's startup configuration.

## Capabilities

### New Capabilities

- `verdict-cache`: which units are cached, what the key covers, when a kept verdict is
  used, what a failed or abandoned guard stores, eviction, lifetime, what an entry may
  hold, and that the key is never exposed.

### Modified Capabilities

- `configuration`: the `[verdict_cache]` section, its defaults and its validation.
- `metrics`: the new lookups family (eleven families instead of ten), and the changed
  meaning of `voidwall_decoded_runs_total`.

## Impact

- Code: `crates/voidwall/src/engine/` (a new `verdict_cache.rs`, `Engine::guard` in
  `mod.rs`), `config.rs`, `metrics.rs`, and the place in `main.rs` that builds the engine.
  Each request-side handler records the lookup counts that the scan result carries,
  where it records decoded runs; no other handler change.
- New dependencies: `quick_cache` (MIT) and `blake3` (Apache-2.0 option).
- Memory: up to `max_size_mib` more per process, 64 MiB by default.
- Hit rate depends on unit shape. An `openai-chat` route and the LiteLLM request side make
  one unit per message, so they gain the most. A generic body is one unit, so it hits only
  when the whole body repeats. Headers, path and query hit when their value repeats.
- Side channel (accepted for now, from backlog 1.18): a caller who shares the proxy can
  tell from the response time whether another caller sent the same text before. The cache
  is not scoped by route or tenant.
- Dashboard: `docker/grafana/dashboards/voidwall.json` (new panel; description of the
  decoded runs panel).
- Docs: the configuration reference, the metrics reference, `ARCHITECTURE.md`,
  `CLAUDE.md`, `docs/dev/load-testing.md`, and `docs/dev/backlog.md` (cut 1.18 down to
  its Redis part, which stays unbuilt).
- Work is about 1,250 lines in two steps: the engine cache (about 800), then the metric,
  integration tests, load test and docs (about 450).
