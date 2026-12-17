## Context

See proposal.md for the motivation. `Engine::guard` (`crates/voidwall/src/engine/mod.rs`)
takes the units of one message, plans which guards want which units, builds the scan view
and the decoded view for a request, fans the guards out, short-circuits on a block, and
returns the findings in canonical order. A guard's `detect` returns one `Result` for all
its units, so the engine cannot tell which units a failed guard finished.

Facts this design rests on:

- A route selects guards and headers only. It cannot change a guard's settings, and there
  is no config reload. So within one process, a guard's index in the engine identifies
  everything that decides its output.
- An `openai-chat` request and a LiteLLM request side become one structured unit per
  message. A generic body is one unit.
- A span never crosses two fragments of a structured unit (`unit_text.rs`: each fragment
  value is its own segment).
- `OwnedContextFragment.offset` is absolute in the raw document. The positions in its
  `escapes` and `view` maps are relative to the fragment's value
  (`OwnedContextFragment::raw_range` in `structured/mod.rs`), so they do not change when
  the fragment moves in the document.

## Goals / Non-Goals

**Goals:**

- A guard is not called for a request unit whose verdict from that guard is kept.
- The outcome of a message, and every counter except the decoded runs and the new lookups,
  is the same whether a verdict comes from the cache or from the guard. The one exception
  is a kept block, which answers before the new units are scanned (D5).
- Memory is bounded by one setting.

**Non-Goals:**

- The distributed (Redis) cache from backlog 1.18. Its key version, keyed hash, and
  minimum unit size are not built here.
- The response direction (decision D2).
- Scoping the cache by route or tenant against the timing side channel.
- Coalescing two concurrent misses for the same unit into one scan.
- Storing entries ahead of time for a reply when the response passes.

## Decisions

### D1. The cache is an engine stage, not a guard and not in a handler

`Engine` owns an `Option<VerdictCache>` (`None` when `enabled = false`). `Engine::guard`
uses it between planning and fan-out:

```
plans (interest) ─► request? ─no──────────────────────────────► scan as today
                       │yes
             key each planned unit ─► one cache read per unit
                       │
        ┌──────────────┴──────────────┐
   kept findings, rebased       per guard: units without
   to this message's units      a kept verdict from that guard
        │                             │
   policy blocks? ─yes─► return   build views for those units only
        │no                           ▼
        │                        fan out ─► guard Ok: keep its findings for each
        │                                   of its units, empty sets included
        │                                   guard Err or abandoned: keep nothing
        └─────────► merge ─► canonical order ─► ScanResult
                                  │
                       one cache write per unit with new verdicts
```

- Rejected: a cache in each handler. It would repeat the same code at four call sites and
  break the rule that a handler never branches on detection.
- Rejected: a wrapper around each guard. It reads the cache once per guard instead of
  once per unit, and it cannot skip building views or block before fan-out.

The stage sits after the interest filter, not in front of it as backlog 1.18 first said: a
verdict belongs to one guard, so a guard that no unit interests is never looked up.

### D2. Request direction only

The re-sent part of a conversation is in requests. A response finding cannot stand in for
the same text inside the next request: the guards read other views of it (no
hidden-Unicode rules or base64 and hex runs in a response), the unit has another shape and
JSON path, the route may select other guards for responses, and the client may
re-serialize the text. A streamed response is scanned as growing text, so it would never
hit and would only fill the cache. The reply is scanned once as a request unit on the next
turn, and hits after that.

### D3. Key: keyed BLAKE3-256 over a canonical encoding of the unit

The hash input is a length-prefixed encoding of:

- the `UnitKind`;
- for `PlainText`: the bytes and the edit map;
- for `Structured`: the fragment count, then for each fragment in document order its
  `context`, its `value`, and its `escapes` and `view` maps as they are. Their positions
  are already relative to the value (Context), so they need no change.

It leaves out the `UnitId`, the fragment `offset`, the route, and the header name (no
guard reads it). This answers the backlog 1.18 question whether a unit's `label` is part
of the key: `Unit` no longer has a `label`, and of the two key paths it carried, the
header name is out of the key and the JSON path (the fragment `context`) is in it. The
JSON path stays exactly as written (user decision), so
`messages[3].content` and `messages[4].content` are different keys. The `escapes` map is
in the key because a stored span is a raw offset, so a value re-sent with another JSON
escape form, such as `A` for `A`, is a different key.

- Why a cryptographic hash: with a 64-bit hash such as `foldhash`, an attacker can make a
  harmful unit whose hash equals that of a clean one, and get the clean verdict. A
  BLAKE3-256 collision is not practical.
- Why keyed: `REVIEW.md` says a PII value never enters a cache key. An unkeyed hash of a
  short unit, such as a header that holds only an SSN, can be found from the key by
  hashing every candidate, by anyone who reads the process memory. So the hash is keyed
  with a random 32-byte secret from the operating system (`getrandom`), made once per
  cache when the engine is built and held only in memory (user decision, 2026-12-16,
  after the code review). It costs nothing per lookup. A failure to get the secret stops
  the start. A shared store needs a secret that all replicas share, which is a
  Redis-step decision.
- Why no version part: config and models live as long as the process, and so does the
  cache. A shared store outlives a restart, so it will need one.

The key never leaves the cache: the engine does not log it, put it in a metric, or return
it in a response (user decision). The `Debug` output of the key and of the secret prints
no byte of either.

The engine hashes the planned units inline, on the request's task, as it builds the views
today: one linear pass over each unit. No guard work moves onto the async runtime, so the
Threading rule (`CLAUDE.md`) is unchanged.

### D4. Entry: grouped by unit, findings without content

`key → Arc<UnitEntry>`, where `UnitEntry` holds `(guard index, findings)` pairs, as backlog
1.18 decided, so the layout maps onto a Redis hash per unit. A stored finding holds its
kind, its confidence, and its span: for a plain unit, relative to the unit; for a
structured unit, as a fragment index and an offset inside that fragment. A span is stored
in raw coordinates, after `map_spans` has run on the guard's batch, and a kept finding is
not mapped again on a hit. On a hit, the
engine sets the finding's `UnitId` and the guard name, and rebases a structured span onto
the new fragment's `offset`. A span-less finding needs no rebasing.

Writes: at the end of `Engine::guard`, one insert per unit that has new verdicts, holding
the kept pairs read at the start plus the new ones. Two concurrent requests can overwrite
each other's additions; the lost verdict is only a later miss.

- Rejected: key `(unit hash, guard)`. It has no read-modify-write race, but it needs one
  lookup per pair and does not match the agreed layout.

### D5. What is stored, and when

- A guard that returns `Ok` stores a verdict for every unit it was given, the empty ones
  too. An empty verdict is the most common hit.
- A guard that returns `Err` stores nothing: the engine cannot tell which units it
  finished. The `on_error` outcome of that request is not affected.
- After a block, the guards that already returned keep their verdicts (backlog 1.18,
  option A). An abandoned guard stores nothing.
- When the kept findings of a message block under the caller's `BlockPolicy`, the engine
  returns them without building views or calling a guard. Only the kept findings of a
  guard that this message selects and that is interested in the unit count; an entry's
  findings from any other guard are neither used nor returned. Its `kinds` come from those
  findings only, so they can be fewer than a full scan would give: a new unit in the same
  message is not scanned, and its kinds are neither listed nor counted (user decision).
  Only the reverse proxy blocks (`BlockPolicy::AnyFinding`); `/v1/scan` and LiteLLM pass
  `BlockPolicy::Never` and always scan every miss. The rule that a 403 `kinds` list
  derives from the resolved set gets this exception.

### D6. `quick_cache`, weighted by bytes, no TTL

`quick_cache::sync::Cache` with a weighter that estimates the bytes of an entry (key,
entry header, and each stored finding including its kind name). Capacity is
`max_size_mib × 2^20`. The cache is built through `OptionsBuilder` without
`estimated_items_capacity`. The library uses that estimate only to choose the shard count,
and without it falls back to the byte capacity, so from 1 MiB up the default shard count
holds. Shards start empty, so no `max_size_mib` reserves memory at start.

| Option | Policy | Why not chosen |
| --- | --- | --- |
| `quick_cache` (chosen) | S3-FIFO-like, weighted, sharded | — |
| `moka` | W-TinyLFU, TTL/TTI | As good a policy; more dependencies; its main extra is TTL, which this design does not need |
| `lru` + `Mutex` | LRU | One lock on the request path; a burst of one-time units evicts live conversations |

S3-FIFO fits the traffic: a new message is seen once and then on every later turn, and
many units are seen once only (the last turn, non-chat requests). Its small probation
queue keeps one-time units from pushing out live conversations.

No TTL: an entry cannot go stale within a process (Context), and an entry holds no
content, so expiry protects no data. If the side channel is addressed later, a TTL is one
way to narrow it.

### D7. Configuration

```toml
[verdict_cache]
enabled = true     # default
max_size_mib = 64   # default; at least 1
```

`max_size_mib` is a range type from 1 to 2^44 − 1, the largest value whose size in bytes
(`max_size_mib × 2^20`) fits in a `u64` (user decision: no lower ceiling). A value out of
range is rejected when the file is parsed, as `upstream_timeout_secs` is. The section
denies unknown fields. 64 MiB holds a few hundred
thousand units at a typical entry size; the load test (task 6.4) reports the real figure.

Rejected settings: `ttl_secs` (D6), `min_unit_bytes` (a lookup in memory costs less than
any scan; it matters only for Redis), per-route or per-guard switches (no use case),
shard count (the library default is enough), direction (fixed by D2).

Every guard is cached, whatever it costs to run (user decision). Backlog 1.18's exclusion
of "the result of a cheap guard" is dropped, for the local cache and for Redis. Backlog
1.18's rule that a unit below a size limit is not cached applies to Redis only: the local
cache keeps every unit, and the rule stays in the Redis part of the backlog item.

### D8. Metrics

`voidwall_verdict_cache_lookups_total{guard, mode, route, result}` increments once for each
pair of a request unit and a selected guard interested in it, with `result="hit"` when the
entry holds that guard's verdict and `result="miss"` otherwise. It counts the lookup, so a
miss counts even when a kept block then stops the message before the guard runs. Nothing
increments when the cache is off. `guard`, `mode` and `route` follow the existing rules.
There is no `direction` label: only requests are cached, so it would always be `request`
(user decision). The family describes the engine as a whole, so it names no class.

`Engine::guard` knows no mode or route. It returns the hit and miss counts per guard in
the `ScanResult`, and each request-side handler increments the family with its mode and
route, where it already increments `voidwall_decoded_runs_total` (user decision).

A kept finding increments the detection and blocked families exactly as a fresh one does.

`voidwall_decoded_runs_total`: the views are built only for units that some guard scans,
so runs in a unit whose verdicts all come from the cache are not counted (user decision).
In a unit that some guards still scan, only the views those guards read are built, so
only the runs those views keep count. A block by kept findings builds no view (D5), so no
run of that request counts.

### D9. A new rule in the guard contract

Add to `ARCHITECTURE.md` and the Detection Engine section of `CLAUDE.md`: the findings a
guard returns for one unit depend only on that unit's content and the guard's startup
configuration, never on other units, the route, or time. All four guards follow it today
(the regex guard resolves overlaps per unit). A guard that breaks it would get wrong
verdicts from the cache without any error.

Four existing statements change with the cache, in the same edit:

- `CLAUDE.md` Detection Engine, "A caller that reports rather than blocks waits for every
  guard": it waits for every guard it calls; a guard whose verdicts are all kept is not
  called.
- `CLAUDE.md` Match Resolution, "API and 403 `kinds` lists derive from the resolved set":
  except a kept block, whose `kinds` come from the kept findings (D5).
- `ARCHITECTURE.md` § 3, the engine "calls every guard whose declared interest matches": it
  calls such a guard for its units without a kept verdict.
- `ARCHITECTURE.md` § 3 step 5, the engine builds each view "of the units that a guard
  reading it selected": it builds them for those units without a kept verdict, and builds
  none when kept findings block.

The built specs need no delta for the `kinds` lists. The fixed 403 (`reverse-proxy`) and
the 400 (`openai-chat-proxy`) list the kinds that were detected, and a guard abandoned by a
block already leaves its kinds out. The `verdict-cache` requirement "Kept findings that
block stop the message before any guard runs" states the exception for a block by kept
findings.

The `reverse-proxy` requirement "The URL path, the query, and listed headers are
scannable" needs no delta either. A kept verdict is the result of an earlier scan of the
same content, and a block already leaves units unscanned when it abandons a guard. A block
by kept findings leaves the new units unscanned in the same way.

## Risks / Trade-offs

- [A model score near the threshold can differ slightly between runs] → The first stored
  verdict is used until eviction or restart. Accepted.
- [A bug in the key encoding returns a wrong verdict, and a missed block is the cost] →
  Unit tests for each field of the encoding (each one changes the key; the offset does
  not); integration tests send real messages twice and compare outcomes.
- [Timing side channel across callers] → Accepted for now (proposal Impact).
- [Lost update between concurrent writes for one unit] → Only a later miss.
- [A guard returns one result for all its units, so one unit that makes it fail stops
  caching for that guard] → Under `fail_open`, once such a unit is in a conversation, the
  guard is called for it and for each new message on every turn, and stores none of
  them. The outcome is the same as without the cache; only the gain is lost for that
  guard in that conversation.
- [The decoded runs panel drops when the cache is on] → The panel description says so.
- [Memory] → Bounded by `max_size_mib`; the weigher is an estimate, so the load test
  checks RSS against it.

## Migration Plan

The cache is on by default. Operators need no change; one who wants the old behavior sets
`enabled = false`. Rollback is that setting or the previous image.
