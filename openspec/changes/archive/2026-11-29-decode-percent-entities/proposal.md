## Why

An LLM reads `%40` as `@` and `&shy;` as a soft hyphen, but today only the regex PII
detectors in `voidwall-pii` decode percent-encoding and HTML entities, and they do it
after the scan view is built. So a hidden character written as `%C2%AD` or `&shy;` is
never normalized, and the model guards never see the decoded text. This change is part 2a
of Phase 2 of the encoded-content plan (backlog item 1.14).

Backlog 1.14 also says that `&shy;` is "decoded after the view was built". That is wrong:
today a numeric entity decodes only to U+0020–U+007E (and 160 to a space), and only 15
names decode, so `&shy;` and `&#173;` are never decoded at all.

## What Changes

- The engine decodes URL percent-encoding and HTML entities in **body units only**: a
  plain body, and each value of a structured body (JSON, CSV, openai-chat) after its JSON
  escapes are decoded. The key path is not decoded. A value that a decoder skips as
  `encoded_data` stays skipped.
- **Both directions.** A request body and a response body are decoded, at every entry
  point: the reverse proxy on any route format, `/v1/scan` with either `direction`, and
  both sides of the LiteLLM guardrail route. A response body gets this decoding only: no
  hidden-Unicode rules and no base64 or hex runs (those stay in backlog 1.12, part 2d).
- **BREAKING** (accepted regression): the URL path, the query string and header values
  are not decoded, and the regex detectors stop decoding them. A value such as
  `?email=a%40b.com` that the `pii` guard finds today passes. Backlog 1.17 tracks it.
- Percent-encoding: a `%` and two hex digits. A run of such triplets is decoded to bytes.
  When the bytes are valid UTF-8 the run is decoded; when they are not, that run stays as
  it is and the other runs of the unit still decode. Today one bad run leaves the whole
  unit undecoded. `+` is not decoded to a space.
- HTML entities: `&#DD;`, `&#xHH;` and `&#XHH;` decode to any Unicode scalar value, with
  any number of leading zeros; a surrogate or a value above U+10FFFF stays as it is. A
  named entity uses the full WHATWG list, except that `&nGt;` and `&nLt;` decode to their
  first character only, so the view is never longer than its input. `&nbsp;`, the
  numeric entity for 160 and `&hyphen;` keep today's ASCII results (a space, a space and
  `-`), so no value that `main` finds through them is lost. A `;` is required
  for every entity, so `&#64` and `&amp` stay as they are.
- One layer: the output of percent and entity decoding is not decoded again, so `%2540`
  becomes `%40` and `&amp;#64;` becomes `&#64;`.
- A control character that this decoding produces is removed in the scan view, and a
  decoded backspace deletes nothing.
- The two views stay. In the request scan view the order is: JSON escapes, percent and
  entities, hidden-Unicode normalization, base64 and hex runs, then percent and entities
  and normalization on each decoded run text. The decoded view (guards with
  `scan_view = false`, and `invisible_text`) is: JSON escapes, percent and entities,
  base64 and hex runs, then percent and entities on each decoded run text, with no
  Unicode rules.
- So a hidden character written as `%C2%AD` or `&shy;` in a body is now normalized,
  `invisible_text` reports tag characters written as entities in a request body, and
  `hidden_context` finds a marker written with entities or percent-encoding in a response
  body. Each `hidden_context` marker is also decoded at startup by the same rules, so a
  marker configured as `acme%20canary` matches; the marker checks use the decoded form.
- Streams: each scan window is decoded on its own. Known limits: an encoded value or
  marker whose raw text is longer than about `stream_holdback_bytes` plus
  `stream_scan_bytes` can have its first bytes released before the scan that finds it,
  and a percent run or entity cut at the end of the received text stays raw in that scan.
  The hold-back of open runs is part 2e (backlog 1.16).
- A span maps back to raw bytes character by character: each decoded character is its own
  edit, so a finding names exactly the raw bytes of its characters.
- `voidwall-pii`: `decode_for_detection` loses its percent and entity steps. It keeps
  only the removal of U+200B to U+200D until part 2d. The effect on `ai4privacy-eval`
  and `piimb-eval` is measured, not prevented.
- Metrics: percent and entity decoding is not counted in `voidwall_decoded_runs_total`.
  No new metric family. No new configuration field.
- Not in this change: decoding outside a body (backlog 1.17), the hidden-Unicode rules
  and base64 or hex for responses (part 2d), nested and glued runs (part 2c), and runs
  that cross stream scan windows (part 2e).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `encoded-content-decoding`: percent-encoding and HTML entities in body units of both
  directions, their place in the two views, their span rule, and the decoded view of a
  response.
- `hidden-unicode-normalization`: the scan view of a body is built after percent and
  entity decoding; the regex detectors keep only the U+200B–U+200D step; a response body
  is read through its decoded view.
- `guard-configuration`: every guard, the model guards and the `pii` guard included,
  reads the decoded view of a response body, whatever its `scan_view`.
- `invisible-text-guard`: the guard reads tag characters and selectors written as
  entities or percent-encoding in a request body.
- `metrics`: `voidwall_decoded_runs_total` does not count percent or entity decoding.
- `hidden-context-guard`: the guard reads the decoded view of a response body, so a
  marker written with entities or percent-encoding matches; markers are decoded at
  startup and validated in their decoded form; the stream rule holds for plain text.
- `openai-chat-streaming`: the known limits of decoding in a scan window.
- `distribution`: the image ships the CC BY 4.0 attribution of the WHATWG entity list.

## Impact

- Code: `crates/voidwall/src/engine/` (a new decoder module beside `decode.rs`, the view
  builders in `mod.rs` and `decode.rs`, the response direction in `Engine::guard`),
  `crates/voidwall-pii/src/normalize.rs` and the tests of its callers
  (`hyperscan_detector.rs`, `keyword_context_detector.rs`, `user_detector.rs`,
  `scanner.rs`).
- Custom PII rules (`user_detector.rs`) use the same step, so they also lose percent and
  entity decoding outside a body, and get it in a body from the engine.
- The WHATWG entity list is new data in the repository: a table generated from
  `entities.json`, committed with its generator script, with its CC BY 4.0 attribution in
  `licenses/` and in the image. No new crate.
- Every guard that reads a body, the model guards included, now reads decoded percent
  and entity text in both directions. Benign text can now block when its decoded form
  holds what a guard reports.
- Docs: `docs/guards/`, `docs/api-reference.md`, `ARCHITECTURE.md` (§ 3 steps 5 and 6,
  § 4.10), `docs/dev/backlog.md` (1.12, 1.16, and remove 1.14 at archive).
- The forwarded message never changes.
