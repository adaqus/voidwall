# Load Testing Design

## Goal

Measure the proxy's overhead on the HTTP hot path: added latency and maximum
throughput across modes, body sizes, and concurrency levels. Results
should be reproducible and comparable across commits.

---

## Infrastructure

### Upstream Echo Server

A minimal axum server in `tools/echo-server/`, a crate outside the Cargo
workspace with its own `Cargo.lock` and `Dockerfile`, so the Voidwall build and
image never contain it. It should:

- Accept any method on any path
- Return the request body as-is with 200
- Add no artificial latency
- Be single-purpose — no PII scanning, no logging under load

This keeps the upstream out of the measurement. A real backend would add its
own latency, masking proxy overhead.

### Load Generator

**k6** — scriptable, supports constant-rate and ramping scenarios, outputs
percentile summaries and CSV/JSON for post-processing.

Alternative: **wrk2** for simpler constant-rate tests with accurate latency
histograms. Both can be used; k6 is primary for scripted scenarios, wrk2 for
quick spot-checks.

### Test Payloads

Pre-generated JSON files in `benches/payloads/`:

| File | Size | Content |
|------|------|---------|
| `clean_small.json` | ~100 B | No PII |
| `clean_medium.json` | ~10 KB | No PII |
| `clean_large.json` | ~1 MB | No PII |
| `pii_small.json` | ~100 B | 1-2 PII instances (email, SSN) |
| `pii_medium.json` | ~10 KB | ~10 PII instances mixed across text |
| `pii_large.json` | ~1 MB | ~100 PII instances |
| `pii_nested.json` | ~800 B | 4-5 levels deep; KeywordContext keywords mid-path (`request.user.phone.primary`, `accounts[i].holder.name.first`) |
| `pii_table.csv` | ~9 KB | Header + 100 rows; columns include `first_name`, `last_name`, `phone`, `dob`, `email`, `ssn` |

Clean payloads isolate parsing/proxying overhead from scanner work. PII
payloads measure the full pipeline including detection and action execution.

A script (`benches/generate_payloads.py` or similar) generates these
deterministically so results are reproducible.

---

## Test Scenarios

Each scenario is a k6 script in `benches/k6/`. All scenarios collect: request
rate (req/s), latency percentiles (p50, p95, p99, max), error rate.

### 1. Baseline — Proxy Overhead

**What it measures**: raw cost of proxying without PII scanning.

Setup: reverse proxy mode, single route, `scan = true`, clean payloads
(no PII detected, scanner runs but finds nothing).

| Variable | Values |
|----------|--------|
| Body size | 100 B, 10 KB, 1 MB |
| Concurrency | 10, 50, 200 |

Compare against direct-to-echo-server (no proxy) to isolate added latency.

### 2. Body Size Scaling

**What it measures**: how throughput degrades with body size.

Setup: reverse proxy mode, `scan = true`, clean payloads. A detection blocks at
the proxy, so a PII payload would leave the forward path unmeasured.

| Variable | Values |
|----------|--------|
| Body size | 100 B, 1 KB, 10 KB, 100 KB, 1 MB |
| Concurrency | 50 |

Expect roughly linear degradation. Identifies if there's an unexpected cliff
(e.g., buffer copy overhead at large sizes).

### 3. Concurrency Scaling

**What it measures**: throughput and tail latency under increasing load.

Setup: reverse proxy mode, `scan = false`, 10 KB clean payload.

| Variable | Values |
|----------|--------|
| Concurrency | 1, 10, 50, 100, 200, 500 |

Identifies saturation point and tail latency behavior. Look for p99 spikes
that indicate queueing.

### 4. Scanner Thread Scaling

**What it measures**: effect of `scanner_threads` config on throughput.

Setup: reverse proxy mode, `scan = true`, 10 KB clean payload,
concurrency 200.

| Variable | Values |
|----------|--------|
| `scanner_threads` | 1, 2, 4, 8 |

Identifies the diminishing-returns point for scanner parallelism.

### 5. Mode Comparison

**What it measures**: overhead differences between proxy modes.

Setup: same 10 KB clean payload, `scan = true`, concurrency 50.

| Mode | Notes |
|------|-------|
| Reverse proxy | Route to echo server |
| Forward proxy | Not built yet. Forward to echo server once it is |
| REST API | `POST /v1/scan` (no upstream forwarding) |

REST API should be fastest (no upstream hop). Forward proxy may be slightly
slower due to URI parsing and TLS origination (if HTTPS destination).

### 6. Structured Scanning

**What it measures**: cost of body parsing + path/column-context detection
on bodies whose detection depends on structure rather than nearby plain text.

Setup: reverse proxy mode, `reverse_proxy_scan_on.toml`, concurrency 50. PII
payloads answer 403 after parsing, which is the parse cost this measures; numbers
are not comparable with runs taken before block became the only outcome.

| Variable | Values |
|----------|--------|
| `PAYLOAD` | `json` (4-5 level nested), `csv` (100 rows) |

The JSON exercises mid-path keyword cases (e.g. `request.user.phone.primary`,
`accounts[i].holder.name.first`) to ensure KeywordContextDetector has to look
beyond the leaf segment. The CSV exercises header-as-context detection over
many rows.

### 7. Sustained Load (Soak)

**What it measures**: memory leaks, GC pauses, file descriptor exhaustion.

Setup: reverse proxy mode, `scan = true`, 10 KB clean payload, constant
rate at 80% of measured max throughput, duration: 30 minutes.

Monitor via admin `/metrics` endpoint:
- RSS memory (from `process_resident_memory_bytes` if exposed, or external `ps`)
- Open file descriptors
- `voidwall_errors_total` — should stay at 0
- Latency p99 — should stay stable, not drift upward

### 8. Growing Chat (Verdict Cache)

**What it measures**: what the verdict cache saves on a chat that a client sends again,
whole, on each turn, and how much memory the cache adds.

Setup: the dev stack (`docker/ctl start`) with its default guards, including the model
guards, and an `openai-chat` route on `/v1/chat/completions`. Two configs differ only in
`[verdict_cache]`: `growing_chat_cache_on.toml` and `growing_chat_cache_off.toml`. Each
virtual user sends a chat that grows by one user turn and one assistant turn per request,
up to `MAX_TURNS`, and then starts a new chat with new text. The messages hold no PII
and no injection, so every request is forwarded.

```bash
docker/ctl start crates/voidwall/benches/configs/growing_chat_cache_on.toml
k6 run crates/voidwall/benches/k6/growing_chat.js
docker/ctl stop
docker/ctl start crates/voidwall/benches/configs/growing_chat_cache_off.toml
k6 run crates/voidwall/benches/k6/growing_chat.js
```

Read for each run:
- p50 and p95 of `growing_chat_latency`
- CPU and RSS of the `voidwall` container (`docker stats`)
- The hit ratio, which the script prints at the end from
  `voidwall_verdict_cache_lookups_total`. With the cache off it prints `n/a`.

The RSS of the cache-on run should grow by no more than about
`verdict_cache.max_size_mib` over the cache-off run.

---

## Running

### One-off

```bash
# Terminal 1: echo server
cargo run --release --manifest-path tools/echo-server/Cargo.toml

# Terminal 2: proxy under test
cargo run --release --bin voidwall -- --config benches/configs/reverse_proxy_scan_off.toml

# Terminal 3: load test
k6 run benches/k6/baseline.js
```

### Automated

A script (`benches/run.sh`) that:

1. Builds release binaries
2. Starts echo server, waits for healthcheck
3. For each scenario config + k6 script:
   a. Starts proxy with the scenario's config
   b. Waits for `/readyz`
   c. Runs k6, saves JSON output to `benches/results/<scenario>_<timestamp>.json`
   d. Stops proxy
4. Stops echo server
5. Prints summary table (req/s and p99 for each scenario)

### Test Configs

TOML files in `benches/configs/`, one per scenario variant:

```
benches/configs/reverse_proxy_scan_on.toml
benches/configs/reverse_proxy_scan_off.toml
benches/configs/http_api.toml
benches/configs/scanner_threads_1.toml
benches/configs/scanner_threads_2.toml
benches/configs/scanner_threads_4.toml
benches/configs/scanner_threads_8.toml
benches/configs/growing_chat_cache_on.toml
benches/configs/growing_chat_cache_off.toml
```

---

## Success Criteria

Not fixed numbers — these depend on hardware. Instead, define relative targets:

| Metric | Target |
|--------|--------|
| Proxy overhead (no PII) | < 1 ms added p99 latency at 10 KB body |
| Blocked request | Faster than a forwarded one (no upstream hop) |
| Scanning on vs off | < 20% throughput reduction |
| Soak test memory | No upward trend over 30 min |
| Soak test p99 | No upward trend over 30 min |

Absolute numbers are recorded per-run and compared across commits. A CI job
could flag regressions (> 10% throughput drop or > 20% p99 increase vs
baseline commit).
