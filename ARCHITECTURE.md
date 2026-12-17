# Voidwall — Architecture

This document holds the shape of the system and the reasons behind it. It does not
state behaviour.

| You want | Read |
|---|---|
| What the system does today | `openspec/specs/<capability>/spec.md` |
| Work in flight | `openspec/changes/` |
| Work not started | `docs/dev/backlog.md` |

---

## 1. What this is

An HTTP proxy and REST API that inspects traffic and acts on what it finds. A guard
reports findings and the engine merges them. A detection blocks the message with a
fixed 403 naming the kinds that were found; there is no action to choose. The
detection is always recorded as a metric, whether the message is blocked or reported
on.

Personally identifiable information and prompt injection are the classes of finding it
detects today. Each further class arrives as another guard behind the same contract. A
model-backed guard (§ 4.8) runs an ONNX classifier over the units its surface admits.

It is not an ingress controller. It sits in front of one, or beside one, or replaces
one in a small deployment.

The detection library is a separate crate and can be used on its own.

---

## 2. Shape

```
                    Single Binary / Container
  ┌─────────────────────────────────────────────────────────┐
  │                                                         │
  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  │
  │  │ Reverse Proxy│  │ Forward      │  │ HTTP API     │  │
  │  │ HTTP :8082   │  │ Proxy        │  │ HTTP :8083   │  │
  │  │              │  │ :8084        │  │              │  │
  │  │              │  │  [NOT BUILT] │  │              │  │
  │  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  │
  │         │                 │                  │          │
  │         └────────┬────────┴──────────────────┘          │
  │                  │                                      │
  │          ┌───────▼────────┐                             │
  │          │Detection Engine│  interest → cache → fan out │
  │          └───────┬────────┘                             │
  │                  │                                      │
  │          ┌───────▼────────┐                             │
  │          │ Regex PII Guard│  pool + resolve_overlaps    │
  │          └───────┬────────┘                             │
  │                  │                                      │
  │          ┌───────▼────────┐                             │
  │          │ Block or pass  │  detected ⇒ 403, or 400     │
  │          └───────┬────────┘                             │
  │                  │                                      │
  │          ┌───────▼────────┐                             │
  │          │ Metrics        │                             │
  │          └────────────────┘                             │
  │                                                         │
  │  ┌────────────────────────────────────────────┐        │
  │  │ Admin                         HTTP :9090   │        │
  │  │ /metrics  /healthz  /readyz                │        │
  │  └────────────────────────────────────────────┘        │
  │                                                         │
  │  ┌────────────────────────────────────────────┐        │
  │  │ Ingress Controller Integration  [DEFERRED] │        │
  │  └────────────────────────────────────────────┘        │
  └─────────────────────────────────────────────────────────┘
```

One binary. Two traffic modes, each enabled on its own, plus the admin server, which always
runs. They share one detection engine. The forward proxy is not built, and validation rejects
it.

### Why the ports are separate

The data plane and the admin surface bind different ports. In Kubernetes they become
two Services with independent NetworkPolicies, so metrics and probes never ride the
same path as customer traffic.

The admin port binds the loopback interface by default. Kubelet reaches a pod
directly for its probes, so that works with no external exposure. An operator moves it
to `0.0.0.0` only when Prometheus scrapes from another pod, and then restricts it with
a NetworkPolicy.

### HTTP API routes

The HTTP API listener serves two routes, each behind its own switch:

- `POST /v1/scan` (`http_api.scan.enabled`): the raw body is the content, parsed by its
  `Content-Type`.
- `POST /beta/litellm_basic_guardrail_api` (`http_api.litellm.enabled`): LiteLLM's
  Generic Guardrail API. `structured::litellm` decodes the payload, and
  `structured::chat_completions` selects the fields of the Chat Completions messages,
  tools, and tool calls to scan. Each top-level entry becomes one body unit.

Both default to true. `http_api.enabled` starts the listener, and enabling it with every
route off fails validation. A route that is off does not exist, so it answers 404. Both
routes report and never block, and they share the metric and error helpers.

### Reverse proxy route formats

A route without `format` scans each body by its content type, as § 3 states. A route with
`format = "openai-chat"` decodes OpenAI Chat Completions instead: `structured::openai_chat`
parses the request and the response, and `structured::chat_completions` holds every field
rule. Each message, tool, choice, and kept top-level field becomes one body unit, and a
top-level key the tables do not list is scanned. The route ignores `content_types`.

The format also decides the shape of every answer on the route. `reverse_proxy` builds
each answer through one `answer` and one `block` function, so no path can answer the
route in the flat shape. A detection answers 400 in the OpenAI error shape, and each error
keeps its status with an OpenAI-shaped body. The 404 for an unmatched path is outside every
route and stays plain.

The response content type is read before the body. A body that is neither JSON nor a
`text/event-stream` is unscannable and follows `on_error`; under `fail_open` it streams
through unbuffered.

Each distinct upstream has one pooling client, in `reverse_proxy::UpstreamClients`.
`server::run` builds them before the reverse proxy listener binds, because they read every
`upstream_ca_path`: a bundle that does not load stops the start. An `https` upstream gets
rustls on the aws-lc-rs provider, which offers post-quantum key exchange first, the system
roots plus the route's bundle, and ALPN `h2` and `http/1.1`. An `http` upstream gets plain
HTTP/1.1. Verification has no off switch, and a
TLS failure is an upstream failure: 502 and `reason="upstream_error"`. Validation makes
the routes of one upstream agree on the bundle, so the upstream string alone keys the
client.

A `text/event-stream` response is scanned as a stream, whatever the request said about
`stream`. `structured::sse` frames the events and keeps each one's raw bytes;
`structured::openai_chat_stream` joins the text of each choice and field, keyed by the path
the field has under `choices[].message`, and reads it by the same field rules. The route's
`stream` key picks the mode:

- `holdback` (the default): the window in `reverse_proxy::holdback` keeps
  `stream_holdback_bytes` of each joined text back, scans every `stream_scan_bytes` of new
  text with `stream_context_bytes` of sent text before it, and releases whole upstream
  events, unchanged and in order, once a scan clears them. A finding that ends in the last
  2 bytes waits for more text; a finding without a span waits one scan. A text closes when
  its choice sends text for another field or tool call, or sends `finish_reason`: it is
  scanned as at the end and released whole, and it opens again if more text comes. The
  status and headers wait for the first release, so a stop before it answers as a
  buffered response does. After it, a stop sends one `data:` event with the same error
  body and closes, without `[DONE]`.
- `buffer`: the whole stream is read, scanned once, and then sent as the exact upstream
  bytes or answered with the 400.

The proxy does not decompress. A stream with a `Content-Encoding` other than `identity`
is unscannable in both modes and follows `on_error`.

For a stream, `upstream_timeout_secs` bounds only the wait for the headers. Each read of
the body runs under `stream_idle_timeout_secs`, and the body counts against
`max_body_size`; both stop the stream whatever `on_error` says.

### Modules

`config`, `engine`, `scanner`, `reverse_proxy`, `forward_proxy`, `http_api`,
`admin`, `metrics`, `structured`, `tls`, `validate`, `error`.

`engine` holds the detection contract: the units a message decodes into, the findings a
guard returns, the `Guard` trait, and the `Engine` that runs the guards. Each guard owns
whatever it needs to detect — the regex PII guard owns the scanner pool, and the
`hidden_context` guard owns its compiled markers. The `invisible_text` guard owns
nothing. `engine::scan_view` builds the scan view of a request unit, and
`engine::decode` decodes the base64, base64url and hex runs of a request body for both
views (§ 4.10). `engine::verdict_cache` keeps each guard's findings for a request unit,
so a unit sent again is not scanned again (§ 3, step 5).

`forward_proxy` and `tls` are empty files. See § 7.

---

## 3. The request path

1. The listener accepts the request and matches a route by the longest path prefix.
2. The handler buffers the body, up to the configured limit.
3. The body is classified by content type. JSON, CSV, and TSV are parsed into
   context-value fragments. Everything else stays flat text. On a route with
   `format = "openai-chat"` the body is decoded as Chat Completions instead (§ 2).
4. The handler builds the units — one for the body, one for the URL path, one for the
   query string, one per scanned header — and hands them to the detection engine.
5. The engine applies each selected guard's declared interest. Then, for a request with
   the verdict cache on, it keys each planned unit and reads the cache once per unit. A
   kept verdict of a guard replaces the call of that guard for that unit, and its kept
   findings join the result. When the kept findings block, the engine returns them, and
   builds no view and calls no guard. A response is never looked up.
   For a request, the engine builds the scan view of the units without a kept verdict
   that a guard reading it selected, and the decoded view of the units without a kept
   verdict that the other guards selected; both
   start by decoding the percent-encoding and HTML entities of each body unit. For a
   response, it builds one decoded set, with that decoding of the body units only, and
   every guard reads it (§ 4.10). It calls every guard whose declared interest matches a
   selected unit, for its units without a kept verdict from the verdict cache, each with
   the view it reads, awaits them, maps every span to raw bytes,
   and merges what they return and the kept findings into one canonically ordered
   finding set, with the count of decoded runs. A guard that returns without an error
   keeps a verdict for each unit it was given, and the engine writes the new verdicts to
   the cache once per unit. A guard that fails or is abandoned keeps none.
6. Inside the regex PII guard, a scanner thread runs the detector chain and reduces its
   raw matches with `pii::resolve_overlaps` before returning them as findings. The
   detectors keep one decoding step of their own on what they read, in both directions:
   they remove U+200B to U+200D. They do not decode percent-encoding or HTML entities;
   the engine did that in step 5, for body units only.
7. A detection counts its kinds, counts the block, and answers 403 with those kind
   names, or 400 in the OpenAI error shape on an `openai-chat` route. Nothing anywhere on this path rewrites a message, with the one header of step 8.
8. With no detection, the proxy forwards to the upstream unchanged, with one exception:
   when `response.scan` is true, it sends `Accept-Encoding: identity` in place of the
   client's value. The proxy does not decompress, so a compressed body that the route
   would scan is unscannable content.
9. The response travels the same path in the other direction, when `response.scan` is
   true. A `text/event-stream` on an `openai-chat` route is scanned as it arrives instead
   of buffered whole, in hold-back or buffer mode (§ 2).

Each stage has one job, and the boundary between stages is a plain data type. That is
why a stage can change without touching the rest.

---

## 4. Decisions

### 4.1 The scanner never runs on the async runtime

The PII scan is CPU-bound. It costs tens to hundreds of microseconds per request and
it does not yield.

Running it on the tokio runtime would block a worker thread for the whole scan, and
tokio sizes its pool for work that yields. Under load the runtime would stall on
scanning while sockets sat unread.

So `ScannerPool` spawns its own OS threads with `std::thread::spawn`. Each thread owns
one `pii::Scanner`. A bounded channel carries requests in, and a
`tokio::sync::oneshot` carries each reply back. The pool lives inside the regex PII
guard and is reachable from nowhere else, so a guard's threading is the guard's own
business.

The channel is bounded on purpose. A full channel blocks the caller on the tokio
blocking pool for a short timeout, then fails. That pushes backpressure up to the HTTP
layer instead of growing an unbounded queue in front of a saturated CPU.

Each thread owns its own scanner because the Vectorscan scratch space is not
shareable. That is also why the scanner is per-thread while the name gazetteer is not:
the gazetteer is immutable, so one memory-mapped copy serves every thread.

The pool has no explicit shutdown. It sits behind a boxed guard, so no caller can
reclaim it to shut it down; `Drop` closes the channel and joins every thread, and
`Engine::shutdown` logs only after the guards are released.

There is one exception. A `detect` that is a single linear-time literal scan of its units
may run inline, on the runtime. The `hidden_context` guard does this: one
case-insensitive regex of escaped literals, with no backtracking, costs about a
millisecond on a body near `max_body_size`. The `invisible_text` guard does it too: one
pass over the characters of each unit, skipped at the byte level when no byte can start
a tag character or a variation selector. A worker thread would add a channel round
trip and a thread to save less than that. A detector that costs more stays on its own
threads.

The scan view and the decoded view (§ 4.10) are not guards and also run on the runtime,
as unit building and the JSON parse do. Each is one linear pass. ASCII text costs one
byte scan for the normalization, and text with no candidate run one byte scan for the
decoding.

### 4.2 One resolved match set, everywhere

Detectors overlap. A national identity number can sit inside a longer digit run that
another pattern also matches. Left alone, one value would be counted twice, listed
twice, and reported twice.

The regex PII guard therefore passes every detector result through
`pii::resolve_overlaps`, once per unit, before it returns a finding. Every number the
proxy publishes — the match count, the kind list, the Prometheus counter — derives from
that resolved set.

The policy itself lives in the library, in `crates/voidwall-pii/src/overlap.rs`. The proxy does
not reimplement it, and must not.

Resolution is scoped to a kind vocabulary, not to a message, and it runs once. A
vocabulary is the set of kinds one guard produces, so a guard is always the only
producer of its own. Two guards that report a kind of the same name — the regex guard's
`PERSON_NAME` and a model's `PERSON_NAME` — do not share a vocabulary. The engine merges
their findings and resolves nothing between them: the kind appears once in a `kinds`
list, and each guard's findings count toward the match count. Every detection blocks
with the same answer, so a value two guards both found changes counts, never the
outcome.

`resolve_overlaps` is a greedy pairwise pass, so resolving each guard's findings and
then resolving the union is not the same as resolving the union. Each guard resolves its
own findings, and the engine adds nothing. If two guards are ever built to produce one
vocabulary, resolution moves to the engine over their union and the per-guard pass goes
away. Never both.

The same value at two distinct byte offsets stays two matches. Those are two separate
instances of PII, not a duplicate.

### 4.3 One engine, and a guard is one detection concern

Detection classes differ in everything except their output. A regex chain, a dictionary
lookup, and a model share no input shape, no cost class, and no threading model. What
each one does share is that it reports where something was found, and nothing more.

The seam is a **guard**: `name`, `interest`, `detect`. A guard returns findings and
does nothing else — it does not block the message, change it, or write a metric. One
`Engine` owns the guards and the stage order: select the units, drop the guards no unit
interests, fan out, merge, sort. A handler calls `Engine::guard` and acts on what comes
back.

The trait is defined in `voidwall`, not in a detection crate, because `voidwall-pii` cannot
depend on the binary crate and the tiers after it will not share one input shape. Each
guard adapts one detection crate to the contract.

The findings a guard returns for one unit depend only on that unit's content and the
guard's startup configuration, never on other units, the route, or time. The verdict
cache (§ 3, step 5) relies on this rule: it keeps a guard's findings for a request unit
and uses them in place of the guard when the same unit comes again. All four guards
follow the rule; the regex PII guard resolves overlaps per unit. A guard that breaks it
gets wrong verdicts from the cache, with no error.

Three consequences worth stating:

- **Output order is canonical, not arrival order.** Findings sort by unit, span start,
  span end, guard, then kind, with span-less findings last, and the kind list is a
  sorted set. Which guard finished first is invisible.
- **The fan-out polls, it does not spawn.** A guard future mostly awaits its own
  worker's reply, so spawning would buy no parallelism and cost a `'static` bound on
  everything the future borrows. `FuturesUnordered` lets a guard borrow the shared
  units instead of cloning them.
- **The engine short-circuits for a block and nothing else.** A blocked message is not
  going anywhere, so the remaining findings cannot change the outcome; a guard still
  running is abandoned and its findings do not appear. A caller that reports rather
  than blocks needs
  the full set, so it waits. An abandoned model guard cancels its run when its future
  is dropped: ONNX Runtime stops at the next graph node, a queued job is skipped, and
  the worker takes the next job. A cancelled run is not a failure and is not counted.

Nothing rewrites a message. A guard reads the units it was handed and reports spans; no
stage downstream turns those spans into replacement bytes. The one header value the
proxy sets, `Accept-Encoding: identity` with `response.scan` on, does not depend on a
finding. That is not only a policy
choice — an abandoned guard's worker may still hold a clone of the shared units, so
exclusive access to the content is never guaranteed anyway.

### 4.4 Structured bodies are parsed before they are scanned

Much PII is only recognizable next to a keyword: a bare seven-digit number is nothing,
but `phone: 555-1234` is a phone number.

In a JSON document the keyword and the value are separated by structure, not by
adjacency. Flat scanning of `{"phone_number": "555-1234"}` never sees them together.

So the proxy flattens the document into context-value fragments, then hands each one
to the library with its key path. The library synthesizes `"{context}: {value}"` and
runs the ordinary keyword pipeline. No detection logic changes.

The key-path walk exists because the separator pattern between a keyword and a value
accepts only a narrow character class. Any alphabetic segment sitting between them
breaks the match, so `data.user.phone_number` needs several attempts, each exposing a
different segment next to the separator. The common case resolves on the first.

Fragment offsets are document-absolute, so a span from one fragment is directly
comparable with a span from another. Overlap resolution and the resolved match count
are defined over those spans, so fragment-local offsets would make two unrelated values
look like they overlap.

A decoder that keeps some fields and skips others, such as the Chat Completions one
behind `format = "openai-chat"` and the LiteLLM route, walks the parsed document and
records one decision per string leaf. It pairs the decisions with the flattener's
fragments by position, not by key path. A key path does not escape `.` or `[` inside a
key, so matching by path could take one key for another and drop a value unscanned. A
leaf count that differs between the two walks is a scanner failure.

### 4.5 Names need a dictionary, not a pattern

Keyword-gated regex has poor recall on values drawn from a finite vocabulary. Person
names are the case: recall sat between 12% and 38%. There is no format to match,
because a name is not generated, it is chosen from a list.

`DictionaryDetector` looks a candidate up in a finite-state transducer built offline
from public-domain sources. The cost is proportional to the text length and
independent of the dictionary size, which is what makes the approach viable at
microsecond scale.

A hit means "known name form", not "person here". `Rose`, `Will`, and `May` are names
and ordinary words. The build marks those forms, and a marked form fires only when
cheap evidence promotes it: mid-sentence capitalisation, an adjacent given and surname
pair, or a nearby honorific.

The residual call — is `will` a name here or a verb — is genuine disambiguation. A
lookup cannot make it. That is deferred, not solved.

The gazetteer carries no per-language flag. `Anna` and `Thomas` belong to many
languages at once, so a language bit would be ambiguous and usually wrong.

The detector runs last in the chain. Order does not change `mark_piis`, because the
proxy resolves the union anyway. It matters for `has_piis`, which short-circuits: the
cheap single-pass detectors should get first look, and the tokenisation-heavy one
should be skipped when something cheaper already matched.

### 4.6 An invalid config stops the start

There is no "skip the bad entries and carry on" mode.

Silently dropping a declared PII definition weakens detection without telling anyone.
The operator believes they are covered and they are not. A hard failure at startup is
loud, and it is caught before deployment by the `--validate` flag, which runs the
whole pipeline offline, including Vectorscan compilation.

For the same reason a route names the guards that run for it rather than overriding a
table of settings. `guards` is a list of names: an absent list takes every enabled
guard, and an empty list takes none. There is nothing to merge, so the effective
configuration is not a function of two places and the operator reading the route sees
what they will get.

Nearly every configuration table carries `deny_unknown_fields`, so a key the schema does
not define fails the start and names itself. A misspelled key that is silently ignored
gives the operator a setting they believe is active and is not, which is the same
failure as a dropped PII definition.

`[builtin_guards]` is the one deliberate exception. A key there names a guard rather
than a setting, so an unknown one is captured and rejected in semantic validation, which
can say "unknown built-in guard 'jailbreak'" and list the guards the build has. A schema
error would only say the field is unknown.

### 4.7 A guard's surface is four booleans, and the route decides what exists

Every guard except `hidden_context` and `invisible_text` carries a `surface` —
`url_path`, `query_params`, `body`, `headers` — which is the configuration form of its
`Interest`. It is per guard,
not global, so two enabled guards may want different parts of the same message, and a
unit kind no selected guard admits is never built.

An `Interest` also holds the directions a guard inspects, and the engine is told the
direction of each scan. The `pii` guard and every model guard inspect both directions.
The `hidden_context` guard inspects the response body only: a marker is planted in the
request, so a request scan would block every call. Its interest is fixed in code, so its
section has no `surface`, and no setting changes a guard's directions. The
`invisible_text` guard is the reverse: its interest is fixed to every unit kind of a
request, so a route that selects it builds the path, query string and header units of
every request. A selection keeps
each guard's interest whole rather than merging them, so a guard that wants request
headers and one that wants response bodies together build neither a request body nor a
response header.

`headers` is a boolean rather than a list of header names, and that split is the point.
Which headers carry sensitive values is a property of the traffic, not of a detector, so
the *route* names the headers that become units at all. The guard's boolean then says
only whether it wants the ones that exist. Putting the list in the guard would make the
effective set a function of two places, and the engine could not enforce it anyway — a
unit carries its kind, not a header name.

A surface that disables all four describes a guard that can never be called, so it fails
the start.

The two guard kinds carry different defaults. A built-in guard defaults every target on:
a regex pass over a URL is nearly free and an email in a path is a real hit. A model
guard defaults to the body alone, because each unit it admits costs one model execution,
so a default of path plus query plus body would turn one request into three. They are
therefore separate types rather than one type with two default sets — a serde default on
the *field* would not change the inner per-field defaults, so a half-written model guard
surface would silently take the built-in's.

### 4.8 A model guard owns its model

A guard an operator configures is declared under `[guards.<name>]`. That one section
carries the adapter, the artifacts, `max_tokens`, the labels, the thresholds, and the
surface; a `token_classifier` also carries `config_path` and may carry `validate_as`, and
any model guard may carry `class`. There is no model section and no model reference, which makes "one guard owns
one model" structural rather than a rule: a guard's model is not addressable from
anywhere else. That is the same move `[builtin_guards.pii]` makes for the
second-PII-instance question.

`adapter` names a code path the build ships. It owns the runtime, the preprocessing, the
tensor contract, the output interpretation, and whether findings carry spans.
Configuration picks one by name and overrides none of it, so an unknown adapter is a
schema failure rather than a rule — the build fixes the set, so the schema can state it.
Nothing names a runtime: ONNX is the only one, so the key could only be written wrong.

`labels` names the kinds a guard reports. It may not be empty and may not name one kind
twice. `text_classifier` takes exactly one label, and it names class 1 of the model's two
outputs, not output position 0: every candidate injection model has a 2-logit head with
the attack class at 1, and the ONNX file carries no class names to check that against, so
the docs and the parity harness carry the class order. `token_classifier` takes any
number of labels, each an entity type of the model under the model's own name; a span of a
type absent from `labels` gives no finding. `text_multilabel_classifier` is
rejected at startup until its run side is built. `thresholds` has no default, because the build has no evaluated number for an
arbitrary model; a label absent from it reports nothing, and that absence is the only
detection-layer off switch. A threshold key absent from `labels` is rejected, so a
misspelling is an error rather than a silently disabled kind. A label itself is not
checked against a vocabulary: there is no closed set of finding kinds to check against.
Nor is a `token_classifier` label checked against the model's types, which only the
model's `config.json` names: `--validate` reads no artifact, so a label the model lacks
loads and reports nothing.

`config_path` names the model's `config.json`, whose `id2label` is the token classifier's
label list: a model has dozens of labels, and listing them in order by hand is easy to get
wrong. A `token_classifier` requires it and a `text_classifier` refuses it.
`[guards.<name>.validate_as]` maps a label to PII kind names, and a span of that label is
kept only when the validator of some pattern of some named kind accepts its text. The
validators are the regex guard's own, reachable by kind through
`voidwall_pii::validate_as`, which walks the same pattern tables the detectors compile, so
a pattern added later is covered with no extra step. Validators stay per pattern in
`voidwall-pii`; the engine never validates, because it does not hold span text and regex
validation must run before `resolve_overlaps`. A key absent from `labels`, an empty list,
a name that is not a kind, or a kind whose every pattern accepts any value (it would keep
every span) fails the start. A failed validation drops the span without a trace.
`class = "pii"` is a closed enum, absent by default, declared rather than derived from the
adapter, since a token classifier may find secrets as well as PII; it is meant only to
choose the metric families that count the guard.

Each section builds one `ModelGuard` (`engine/model.rs`) at startup. It loads its model
into `threads` workers — default the CPUs divided by the number of model guards, at least
1; a total above the CPU count only warns — and gives each worker its own OS thread, the
same pool shape as `ScannerPool`. For a `text_classifier`, a unit's score at or above the
label's threshold is one span-less finding with the score as its confidence. For a
`token_classifier`, each decoded span whose type has a threshold at or below its
confidence, and that passes the label's `validate_as`, is one finding with a byte span of
the unit and the span's confidence; a threshold of 0 keeps every span of its label.

The guard scores one text per unit: plain text decoded lossily, so one invalid byte cannot
hide a unit, and a JSON body's values joined with newlines in document order. API-aware
decoders replace that join in the decoder phases. `UnitText` (`engine/unit_text.rs`)
builds that text with a map back to the unit's bytes: a U+FFFD maps to the invalid bytes
it replaced, and a fragment's characters to their document-absolute range. Each join is a
hard boundary (`voidwall_ml::Boundaries`, sorted by construction) that the decoder never
merges across, so every span lies in one fragment and maps to one contiguous byte range,
directly comparable with a regex span. Running the model once per fragment would also keep
spans apart, but would pay windows per fragment.

A model guard failure is an `Error::Inference` (500 under `fail_close`,
`reason="inference_failure"`); a unit past the window limit is an `Error::WindowLimit`
(413, body `tokenized content too long to scan`, `reason="window_limit"`). The error,
not the handler, names its status and reason, so no handler branches on a guard.

Loading takes seconds per guard, so `server::run` binds the admin server first, builds the
engine on the blocking pool, and binds the data plane only after every guard has loaded:
`/healthz` answers throughout, `/readyz` answers 503 until the data plane is up, and a
load failure or a listener that cannot bind exits non-zero with no partial start.
`--validate` stays offline and loads no model. The `voidwall_pii_*` metric families count
the findings of the PII guards: the `pii` guard and every guard with `class = "pii"`. The
set of their names (`PiiGuards` in `metrics.rs`) is built once from configuration, and
every increment of a PII family asks it, so a kind two PII guards report counts once.

### 4.9 No authentication

The HTTP API authenticates nobody. Access control belongs to the deployment: an
authenticating gateway in front, and network-level isolation around it.

Building a second credential system inside a data-plane component adds a key
distribution problem and a new attack surface, to duplicate what every deployment
already has.

For the same reason the HTTP API listener sends no CORS header: a wildcard
`Access-Control-Allow-Origin` on a listener that authenticates nobody would let any
page on the internet post bodies to it, so cross-origin permission belongs to the
gateway that supplies the authentication.

### 4.10 A guard reads the scan view or the decoded view, and a span still names raw bytes

An LLM reads text through invisible and decorative Unicode: a soft hyphen inside a
number, a backspace after a decoy letter, a full-width or underlined address, a sentence
in Unicode tag characters or in variation selectors. A guard that reads the characters
as sent misses them.

So the engine builds a **scan view** of each request unit: six ordered steps remove
characters that carry no content, apply backspaces, decode tag and variation-selector
runs, fold full width, remove ZWJ and ZWNJ between ASCII, and remove decorative marks
(spec `hidden-unicode-normalization`). It runs in `Engine::guard`, not in a handler, so
every request entry point gets it and a new one cannot forget it. A structured unit gets
the view of each fragment value after its JSON escapes are decoded; its key paths are
not normalized. The forwarded message never changes.

An LLM also reads percent-encoding and HTML entities. So, in every body unit of both
directions, the engine first decodes them (`engine/web_decode.rs`, spec
`encoded-content-decoding`); call it P. One pass looks for `%` and `&`, and text with
neither is not copied. A maximal run of `%xx` triplets is decoded when its bytes are
valid UTF-8, and stays raw otherwise; `+` is not decoded. A numeric entity decodes to
any Unicode scalar value, and a named entity uses the full WHATWG list, generated into
`web_decode/entities.rs` by `crates/voidwall/scripts/gen-entities.py`; every entity
needs its `;`. `&nGt;` and `&nLt;` keep their first character only, so P never makes a
text longer, and `&nbsp;`, the number 160 and `&hyphen;` keep the ASCII result that the
old detector step gave them. P decodes one layer: its output is not decoded again. The
URL path, the query string and header values are not decoded, in either direction; that
loss is accepted (backlog 1.17). In a structured unit P runs on each fragment value
after its JSON escapes; the key path is not decoded.

An LLM also reads base64 and hex. So, in a request body, the engine decodes the runs of
these encodings (spec `encoded-content-decoding`): one pass with a byte table finds the
maximal runs of the base64 alphabet, a run of 15 or more characters (22 for hex) is
decoded, hex first, and the result is kept only when it is Latin text: valid UTF-8, no
control character, and 95% or more ASCII, Latin or Common after normalization. A
JWT-shaped token is not decoded, so the `JWT` kind still matches. One layer is decoded.
The URL path, the query string, header values and responses are not decoded.

So a request has two views, and P is the first step of both:

```text
decoded view: JSON escapes → P → base64/hex runs → P on each kept run's text
scan view:    JSON escapes → P → normalize → base64/hex runs → P, then normalize, on each kept run's text
```

The **decoded view** has nothing normalized. The scan view normalizes the P result,
decodes the runs of that, and normalizes each decoded text; so base64 written in
full-width or tag characters is decoded there only, and a hidden character written as
`%C2%AD` or `&shy;` is normalized. P is computed once for a unit that both views need.
Because P runs before the run search, base64 written with `%2F` or with numeric entities
is found; the keep test still reads a run's text before P. A C0 control that P produced
is removed in the scan view, and a backspace that P produced deletes nothing. One keep
decision serves both views, and a run that both keep counts once in
`voidwall_decoded_runs_total`; the engine returns the count in the result and the
handler writes the metric.

Which view a guard reads is its own setting, `scan_view`, answered through
`Guard::reads_scan_view`. The `pii` guard and a `token_classifier` read the scan view by
default; a `text_classifier` reads the decoded view by default, because the injection
model already flags most of the Unicode tricks and also flags benign text that uses them.
The engine builds each view's unit set beside the raw one only when a planned guard reads
that view and it changes one of its units, and hands each guard the set it reads. A
response has one decoded set: each selected body unit with P applied and no other
change, built only when P changes a unit. Every guard reads it, whatever
`reads_scan_view` says, because in a response the two views are the same. A response is
never normalized and gets no base64 or hex run decoded (part 2d, backlog 1.12); its
header units stay raw. Every response entry point gets it because it lives in
`Engine::guard`: the reverse proxy, buffered and per stream scan window, `/v1/scan` with
`direction=response`, and the LiteLLM response side. The `hidden_context` guard decodes
its markers with P once at startup, so an encoded marker matches the decoded body. Each
stream scan window is decoded on its own and no open percent run or entity is held back,
so an encoded value longer than about the hold-back plus one scan step can be released
in part before it is found (spec `openai-chat-streaming`; the hold-back is part 2e,
backlog 1.16).

A view unit carries an edit map: a sparse list of edits, the same type as the JSON escape
map. A kept run is one edit. Each character that P decodes is its own edit, so a finding
names exactly the raw bytes of its characters and not the percent run around it; an
entity that gives two characters is one edit. The decoded view's map is
`compose(P, runs)`, and the scan view's is `compose(compose(P, normalize), runs)`, merged
into one map at build time. P on a kept run's text needs no map, because a character
inside a run maps to the whole run. `map_spans` maps each finding through the set its
guard read: through the view's edits and then the escape map. A removed character at the
edge of a finding is outside its span; a finding inside a decoded tag, selector, base64
or hex run spans the whole run. The view is never longer than its
input and the map keeps order, so overlap resolution inside a guard is unaffected; two
findings inside one run map to the same raw range and stay two.

The regex detectors keep one decoding step of their own after the view
(`decode_for_detection`): they remove U+200B to U+200D, in both directions; the step
stays until part 2d. They no longer decode percent-encoding or entities, so
`voidwall-eval`, which uses `voidwall-pii` without the engine, reads them raw. P is not
counted in `voidwall_decoded_runs_total`.

The **`invisible_text` guard** covers the guards that read the decoded view. It reports,
with the kind `INVISIBLE_TEXT`, a request unit that holds a tag character outside an
emoji flag sequence, or a variation selector that follows no letter, number, punctuation
mark or symbol. It reads the decoded view itself, so it also finds such characters inside
a kept base64 or hex run, or written with P in a body, and it decodes no tag or selector.
It shares the flag rule with the view, so the two cannot drift apart. Other invisible
characters are not reported, because benign Persian, emoji and German text use them.

---

## 5. Crates

Today:

| Crate | Holds |
|---|---|
| `crates/voidwall-pii` | the detector chain, `PiiKind`, `resolve_overlaps`, the gazetteer, and validation by kind: `validate_as`, `has_validator` |
| `crates/voidwall-ml` | `AdapterKind`, the CPU floor check, the linked ONNX Runtime, and the model load: `LoadSettings`, trait `Adapter`, `load()` → `Workers`, N classifier `Worker`s or N `TokenWorker`s; `Worker::score` → one unit score, `TokenWorker::spans` → typed, trimmed byte spans with confidences, either one or a `RunError`, stoppable through a `Cancel`. The `test-fixtures` feature exposes tiny fixture models to other crates' tests |
| `crates/voidwall` | HTTP, config, metrics, the binary |
| `crates/voidwall-eval` | `ai4privacy-eval`: scores `voidwall-pii` against AI4Privacy openpii300k, through `docker/ctl ai4p-eval`. `piimb-spans`: writes its spans for the PII Masking Benchmark, which `docker/ctl piimb-eval` scores with the benchmark's own metric code. Depends on `voidwall-pii` only; not in the image |

Read `crates/voidwall-pii/AGENTS.md` before editing the library. Vectorscan, the detector
chain, the keyword patterns, and the overlap policy all have rules there.

Planned:

| Crate | Holds |
|---|---|
| `voidwall-pii` | today's detector chain, plus the verdict types and the L1 gate |
| `voidwall-ml` | the ONNX Runtime integration and the adapters |
| `voidwall` | the proxy |

`voidwall-pii` is one detection tier beside `voidwall-ml`, not a foundation under it.
It carries a tier name for that reason: nothing in it is a base layer for the model
crate, and a name suggesting otherwise would misdescribe the dependency.

`voidwall_ml::load(&LoadSettings)` turns one model guard's model into N workers. Each
worker owns one ONNX Runtime session with the guard's intra-op threads, spinning off, and
the worker thread is one of them; `voidwall`'s model guard owns the worker threads and
their channels, as the PII guard owns `ScannerPool`'s.
The N sessions share one copy of the weights: the `.onnx` file is memory-mapped and decoded
once without copying its weight bytes, each initializer is copied once into a tensor every
session takes as an override, and one `PrepackedWeights` container holds the packed copies
for all N. ONNX Runtime parses a copy of the graph whose initializers of 1 KiB or more carry
no data, staged with an empty placeholder in a private temp directory (`TMPDIR`) for the
length of the load, so creating a session does not copy the weights again. A weight that
feeds only constant nodes keeps its data in that graph: ONNX Runtime's constant folding
reads it from the graph, not from the shared copy (PIGuard keeps 55.6 MiB of 701 MiB this
way; Wolf keeps none). Measured on a
256 MiB fixture with 4 sessions: 1.03× the weights kept, 2.00× at the startup peak, half of
which is mapped file pages the kernel can drop. The sessions load in parallel after the
first. A load returns only after the tensor contract, the tokenizer-against-embedding
check, and one smoke inference per session have passed, so a model that loads also runs.

`Worker::score(text, &Cancel)` scores one unit. It tokenizes with the model's `tokenizer.json`
(truncation and padding in the file do not apply) and cuts the tokens into overlapping
windows: the window is `max_tokens` minus the special tokens the tokenizer adds, the
overlap is `overlap_tokens` (default `min(128, max_tokens / 2)`, at most `max_tokens / 2`),
and the last window ends at the last token. Each window gets the special tokens, is padded
to N under attention mask 0 when the model fixes the sequence dimension at N, and runs
alone at batch size 1. The adapter turns a window's logits into a score (`text_classifier`:
`softmax[1]`), and the unit score is the highest window score. A unit that needs more than
`ceil(max_body_size / stride)` windows fails with `RunError::WindowLimit` before any
inference runs; a failed inference, a wrong output shape, or a non-finite logit fails
with the matching `RunError`, never a score. No `RunError` carries the unit's text.
A `Cancel` stops a run from another thread: the run checks it before it tokenizes and
before each window, and its `RunOptions` terminate flag stops an inference in progress at
the next graph node. A cancelled run returns `RunError::Cancelled`, which the model guard
treats as "nobody waits", never as a failure.

`load()` returns classifier workers or token workers, chosen by the adapter, so a guard
cannot call `score` on a token model: the wrong pairing does not compile. A
`token_classifier` load reads `id2label` from `config_path` (`O` once; `B-`, `I-`, `S-` or
no prefix) and requires an output `[1, n, labels]`. `TokenWorker::spans(text, &Boundaries,
&Cancel)` runs the same windows, keeps each token's softmax pooled per entity type with its
byte offsets, and decodes words with the fixed decoder ported from bards.ai's
`pii_detector.py` steps 1–5 (`decode.rs`): probabilities summed at each token's first
non-whitespace character across windows, words split and edge-trimmed, each word labelled
by its mean pooled argmax, neighbouring words of one type merged when only
` , - / . ( )` stands between them and the second's start probability is below 0.5. A
span's confidence is the mean of its words' winning probabilities, and every span is
trimmed of whitespace, `, . ; : ! ?` and quotes at both edges and `) ] }` at its end. No
configuration tunes the decoder; a model that needs another gets another named adapter.
Offsets are bytes, never characters. A blank text runs no inference.
`crates/voidwall-ml/parity/` checks the scores and the token spans against Python `tokenizers` and PyTorch on
real models; it needs model files, so it runs by hand, not in CI. An INT8 worker is checked
against a plain ONNX Runtime session of its own file, bit for bit, not against Python: the
ONNX Runtime build Voidwall links and the Python wheel round some fp32 operations apart, and
dynamic quantization turns that into whole quantization steps.

A model cannot follow the detector lifecycle: a `Detector` is built per `Scanner`, and a
`Scanner` is built per OS thread. A multi-gigabyte model cannot be built per thread. The
cost classes differ by six orders of magnitude, and the deadline logic has to see them
apart. So a model tier never joins the `Scanner` chain; the proxy orders the steps itself.

The reason the model code is a crate rather than a module of `voidwall` is the
dependency boundary. `voidwall-ml` cannot depend on `voidwall`, so an adapter cannot
reach the engine, metrics, HTTP, or configuration internals: it can only load a model
and return scores. `voidwall` turns scores into findings. A module could import any
sibling, and only review would stop it. This matters most for adapters contributed from
outside the project.

---

## 6. Platform

The binary runs on Linux only. Do not add platform-conditional code for another operating
system.

The Docker image also runs in Docker Desktop on Windows with the WSL 2 backend
(`docs/windows.md`). That needs no Windows code: the binary runs on Linux, inside the WSL 2
virtual machine. `install/windows.ps1` sets it up.

Rust edition 2024. Vectorscan is a native dependency.

ONNX Runtime 1.28.0 is linked statically from pyke's prebuilt archive. `docker/fetch-ort.sh`
checks its SHA-256 and its build attestation before Cargo sees it, and
`.cargo/config.toml` points every build at the verified copy with downloads turned off.

The minimum CPU is x86-64-v3 (Intel Haswell or later, any AMD Ryzen). ONNX Runtime's static
constructors run AVX code before `main`, so the binary checks the CPU from its
`.preinit_array`, which runs first, and refuses to start with a message naming the missing
features. Without that, a CPU without AVX dies with SIGILL (exit 132) and no log line.

---

## 7. Not built

These appear in the config schema or the module list. None of them runs.
`docs/dev/backlog.md` holds the work.

| Item | State | Why it waits |
|---|---|---|
| Forward proxy mode | `forward_proxy.rs` is empty. `ForwardProxyConfig` parses, and validation rejects `forward_proxy.enabled = true`. | The reverse proxy and the API cover the current deployments. Egress inspection is a larger design than the config schema implies, and its shape is still being settled. |
| TLS termination | `tls.rs` is empty. `TlsConfig` parses, and validation rejects `tls.enabled = true`. | Deployments terminate TLS at the ingress or the load balancer. |
| Forward proxy TLS interception | Not started. Needs the forward proxy first. | Certificate generation and distribution is a large surface. It only pays off with the egress case. |
| Ingress controller integration | Never started. | It needs an ext_proc or external-auth implementation per controller. Standalone modes came first. |
| Checksum validation toggle | Not started. `PiiGuardConfig` has no `validate` field. Do not confuse it with the `--validate <path>` CLI flag, which is unrelated and does work. | It is an evaluation aid only. It disables every validator scanner-wide and inflates false positives. |

Container hardening is guidance, not enforcement. `docker/Dockerfile.voidwall` runs as
root and sets no security context. The Kubernetes settings below are what a deployment
should apply:

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65534
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities:
    drop: [ALL]
```

---

## 8. Known limits of the PII tier

These bound what the regex PII guard and its detector chain can find. They are not
limits of the engine or of the guard contract.

- **Name recall is capped by the gazetteer.** An out-of-vocabulary, foreign, or novel
  name is missed. Growing the dictionary raises recall and does nothing for precision.
- **Name precision is capped by homographs.** English female names and verb-names leak
  when the cheap gates fail. This axis does not improve with a larger dictionary. It
  needs a contextual model, and no lookup substitutes for one.
- **The capitalisation gate weakens per language.** German capitalises every noun.
- **The keyword automaton is near a size threshold.** Adding another country's keyword
  list can regress clean throughput. Check before adding one.
- **Structured CSV scanning is the slow path.** Scanning runs per cell, so a
  name-dense CSV pays a fixed per-cell cost. Measured, not yet optimised.
