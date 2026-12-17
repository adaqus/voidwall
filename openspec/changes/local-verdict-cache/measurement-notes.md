# Verdict cache measurements (task 6.4)

Measured on 2026-12-16 with `crates/voidwall/benches/k6/growing_chat.js` against the dev
stack (echo server, Prometheus, Grafana from `docker/docker-compose.yml`).

## Setup note

The image of `docker/ctl start` did not start on this host: the host builds against
glibc 2.43 (Ubuntu 26.04), and `debian:trixie-slim` has 2.41. The release binary ran
instead in `ubuntu:26.04` on the compose network under the name `voidwall`, with the same
config, model mounts and ports as the compose service. This problem does not come from
this change.

## Run 1: model guards (configs `growing_chat_cache_on.toml` / `_off.toml`)

The dev guards: `pii`, `invisible_text`, `pii_ml` and `prompt_injection`. 8 virtual
users, 2 minutes, `MAX_TURNS` 10. Both runs saturate the CPU, because each user sends its
next request as soon as the last one returns.

| | Cache on | Cache off |
|---|---|---|
| p50 latency | 237 ms | 1.20 s |
| p95 latency | 311 ms | 2.22 s |
| Throughput | 33.6 req/s | 6.5 req/s |
| CPU (avg, `docker stats`) | ≈1070 % | ≈1079 % |
| RSS max | 1911 MiB | 1916 MiB |
| Hit ratio | 0.834 | n/a (no samples) |

These runs stored about 7,700 distinct units, far below the 64 MiB capacity, so the RSS
of the two runs is the same.

## Run 2: filling the cache (regex guards only)

To fill 64 MiB, the model guards were removed from a copy of the config (`pii` and
`invisible_text` stay), so that misses cost little. 32 users, 6 minutes, `MAX_TURNS` 50.
About 2.15 million distinct units were stored, which is several times the capacity
(about 400,000 entries at the estimated 168 bytes each).

| | Cache on | Cache off |
|---|---|---|
| p50 latency | 5.4 ms | 6.7 ms |
| p95 latency | 12.2 ms | 14.1 ms |
| Throughput | 3018 req/s | 2643 req/s |
| RSS at start | 253 MiB | 252 MiB |
| RSS plateau | ≈394 MiB (flat from about 90 s) | ≈290 MiB (flat) |
| Hit ratio | 0.962 | n/a |

The cache memory is bounded: RSS stops growing when the cache is full, and it stays flat
through 4.5 minutes of eviction. But the cache costs about 104 MiB of RSS for
`max_size_mib = 64`, about 1.6 times the estimate. The weigher counts the entry fields
and a fixed overhead. It does not count the allocator overhead of each allocation (the
entry `Arc`, its verdict list, and one `Arc<[KeptFinding]>` per guard, even when empty),
and it does not count the cache's own table.

Decision (user, 2026-12-16): about 1.6 times is accepted, and the weigher stays as it is.
`docs/hardware.md` and the `max_size_mib` row of `docs/configuration.md` tell operators to
plan for about 1.6 times `max_size_mib`.

## Grafana (task 5.3)

After run 1, the "Verdict Cache Hit Ratio" panel query, sent through Grafana's
`/api/ds/query`, returned one series per guard: `invisible_text` 0.842, `pii` 0.842,
`pii_ml` 0.827, `prompt_injection` 0.827.

## Replay of a real Claude Code session (2026-12-16)

A past Claude Code session on this host (32 human turns) was turned into an OpenAI chat:
each human prompt is a user message, and the assistant's text blocks up to the next
prompt are one assistant message (tool calls and results left out). Of the 13 sessions
with at least 10 turns, this one had the longest prefix that the dev guards let pass:
19 turns, 38 messages, 62 000 characters. Later turns hold a test card number, and the
other sessions hold e-mail addresses, Eircodes, injection examples or invisible
characters, all of which block.

Turn k sends every message up to the k-th user message, one request at a time, through
the `openai-chat` route of `growing_chat_cache_on.toml` / `_off.toml` (dev guards with
both model guards, echo upstream, release binary in `ubuntu:26.04`). Each config ran 3
times, each in a fresh process; the table gives the median client time. The spread
between runs is under 4 % (see `replay-claude-session.csv`).

| Turn | Messages | History chars | New chars | Cache off | Cache on | Speedup |
|---|---|---|---|---|---|---|
| 1 | 2 | 152 | 152 | 36 ms | 37 ms | 1.0× |
| 2 | 4 | 2 074 | 1 922 | 0.99 s | 0.95 s | 1.0× |
| 3 | 6 | 6 470 | 4 396 | 2.40 s | 1.43 s | 1.7× |
| 4 | 8 | 13 166 | 6 696 | 4.91 s | 2.76 s | 1.8× |
| 5 | 10 | 21 597 | 8 431 | 10.30 s | 5.88 s | 1.8× |
| 6 | 12 | 25 212 | 3 615 | 11.31 s | 1.43 s | 7.9× |
| 7 | 14 | 29 073 | 3 861 | 12.52 s | 1.44 s | 8.7× |
| 8 | 16 | 33 539 | 4 466 | 13.54 s | 1.82 s | 7.4× |
| 9 | 18 | 39 883 | 6 344 | 15.76 s | 2.44 s | 6.5× |
| 10 | 20 | 41 667 | 1 784 | 16.15 s | 0.40 s | 40× |
| 11 | 22 | 45 991 | 4 324 | 17.44 s | 1.44 s | 12× |
| 12 | 24 | 48 565 | 2 574 | 18.41 s | 0.92 s | 20× |
| 13 | 26 | 50 354 | 1 789 | 18.78 s | 0.40 s | 47× |
| 14 | 28 | 51 430 | 1 076 | 19.01 s | 0.20 s | 95× |
| 15 | 30 | 52 914 | 1 484 | 19.20 s | 0.27 s | 72× |
| 16 | 32 | 54 265 | 1 351 | 19.48 s | 0.29 s | 67× |
| 17 | 34 | 55 869 | 1 604 | 19.87 s | 0.40 s | 50× |
| 18 | 36 | 58 193 | 2 324 | 20.83 s | 0.94 s | 22× |
| 19 | 38 | 61 993 | 3 800 | 22.26 s | 1.42 s | 16× |

With the cache on, every turn from turn 2 missed exactly 8 lookups (2 new messages × 4
guards) and hit all the rest. Its latency follows the size of the new turn, not the
history. With the cache off, latency follows the whole history: the sum over 19 turns is
263 s off against 25 s on.


### Token counts of the replayed turns

With the cache on, a turn scans only its new messages: the assistant reply to the
previous turn and the new user prompt, each one unit. Tokens were counted with the
`tokenizers` crate at the workspace version (0.23.2) and the guards' own
`tokenizer.json` files, without special tokens; each window adds 2. Both models share
one 256 000-token vocabulary and gave the same count for every message. The one
difference was the reply of turn 5. `wolf-small/tokenizer.json` sets truncation at 2 049
tokens, but Voidwall loads tokenizers with truncation off (`voidwall-ml/src/load.rs`), so
the untruncated count, 2 475, is the one the guard sees.

Windows follow `voidwall-ml/src/run.rs`: window = `max_tokens` − 2 special tokens, stride
= window − overlap, and n tokens take 1 + ⌈(n − window) / stride⌉ windows when n is
larger than the window. The last window is aligned to the end of the text, so every
window but a lone short one is full. `prompt_injection`: `max_tokens` 2 048, overlap 64,
window 2 046. `pii_ml`: `max_tokens` 512, overlap 128, window 510. The window columns
are for the reply. Every user prompt fits in one window of each model, except turn 8's
(521 tokens), which takes 2 `pii_ml` windows.

| Turn | New reply bytes | Reply tokens | New user tokens | `prompt_injection` windows | `pii_ml` windows | Cache on |
|---|---|---|---|---|---|---|
| 1 | – (system 9 tokens) | – | 26 | 1 + 1 | 1 + 1 | 37 ms |
| 2 | 1 746 | 514 | 38 | 1 | 2 | 951 ms |
| 3 | 4 403 | 1 087 | 5 | 1 | 3 | 1 430 ms |
| 4 | 6 714 | 1 932 | 20 | 1 | 5 | 2 763 ms |
| **5** | 8 487 | **2 475** | 18 | **2** | **7** | **5 883 ms** |
| 6 | 3 476 | 949 | 33 | 1 | 3 | 1 430 ms |
| 7 | 3 785 | 1 060 | 24 | 1 | 3 | 1 438 ms |
| 8 | 2 282 | 561 | 521 | 1 | 2 | 1 817 ms |
| 9 | 6 289 | 1 729 | 33 | 1 | 5 | 2 438 ms |
| 10 | 1 763 | 453 | 3 | 1 | 1 | 400 ms |
| 11 | 4 069 | 1 010 | 72 | 1 | 3 | 1 441 ms |
| 12 | 2 521 | 632 | 10 | 1 | 2 | 924 ms |
| 13 | 1 758 | 456 | 10 | 1 | 1 | 402 ms |
| 14 | 977 | 249 | 24 | 1 | 1 | 199 ms |
| 15 | 1 352 | 317 | 35 | 1 | 1 | 267 ms |
| 16 | 1 322 | 354 | 6 | 1 | 1 | 290 ms |
| 17 | 1 538 | 445 | 20 | 1 | 1 | 397 ms |
| 18 | 2 201 | 542 | 33 | 1 | 2 | 935 ms |
| 19 | 3 650 | 991 | 37 | 1 | 3 | 1 419 ms |

What the counts show:

- Settled: turn 5's reply (2 475 tokens) is the only one larger than the 2 046-token
  window of `prompt_injection`, so it is the only turn where that guard runs 2 windows.
  Turn 4's reply (1 932 tokens) still fits in one.
- Inferred from the timing, not traced: the engine runs the guards at the same time, so
  a turn costs about as much as its slowest guard. On most turns that is `pii_ml`, at
  about 475 ms per full 510-token window: every 3-window turn (3, 6, 7, 11, 19) took
  1.42–1.44 s. On turns 4 and 5 it is `prompt_injection`: one nearly full window took
  about 2.8 s, and two full windows about 5.9 s.
- The rise of the cache-on latency up to turn 5 comes from longer replies and from
  turn 5 crossing the injection window. It does not come from older messages, which
  were all cache hits.
