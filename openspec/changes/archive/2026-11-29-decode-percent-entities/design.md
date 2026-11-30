## Context

See `proposal.md` for the motivation. The user agreed every decision below. No open
question is left: the last one (entities that today decode to ASCII, and the decoy with
an encoded backspace) was answered on 2026-11-26 by D4a and D6a.

Current state after `decode-base64-hex` (part 2b):

- `decode_for_detection` in `crates/voidwall-pii/src/normalize.rs` is called by the
  regex detectors (`hyperscan_detector.rs`, `keyword_context_detector.rs`) and by custom
  rules (`user_detector.rs`). It runs on every unit, in both directions, after the engine
  built the view. It removes U+200B to U+200D, decodes each maximal `%xx` run with the
  `percent-encoding` crate, and decodes entities: a numeric entity only to U+0020–U+007E
  (and 160 to a space), and only 15 names (`nbsp`, `quot`, `amp`, `lt`, `gt`, `period`,
  `commat`, `colon`, `num`, `plus`, `comma`, `lpar`, `rpar`, `sol`, `hyphen`). So `&shy;`
  and `&#173;` are never decoded. When the result is not valid UTF-8 it gives up on the
  whole text (`normalize.rs:179`), so one bad `%C3` leaves every other `%40` undecoded.
  The offset map holds one entry per output byte.
- The other detectors of `voidwall-pii` (dictionary names, IP addresses and the rest)
  and the model guards never decode percent-encoding or entities.
- `Engine::guard` builds a decoded set and a scan set for a request only
  (`unit_set`, `unit_view`). A response has no view: every guard reads the raw units.
- A view unit carries one `EditMap`. The scan view composes the normalize map with the
  run-decode map with `EditMap::compose`. `compose` is exact as long as no edit of the
  first map with a result of more than one byte crosses an edge of an edit of the second
  map. `map_spans` maps a span through the view map, then the JSON escape map.
- Every view is never longer than its input, and the span and order arguments of 1a and
  2b rely on it.
- `voidwall_decoded_runs_total` counts kept base64, base64url and hex runs of a request.
- A stream on an `openai-chat` route is scanned in windows (`holdback.rs`). The tail of
  2 bytes (`TAIL_BYTES`, `holdback.rs:62`) assumes that the next byte or two after a
  match decide whether it stands.
- The image copies `licenses/` to `/usr/share/doc/voidwall/`.

## Goals / Non-Goals

**Goals:**

- Every guard that reads a body, in either direction, reads percent-encoding and entities
  decoded, through the view it reads.
- A hidden character written as `%C2%AD` or `&shy;` in a request body is normalized.
- A span names the raw bytes of each decoded character, not of the whole percent run.
- Text with no `%` and no `&` costs one byte scan and no copy.
- Acceptance (agreed, Q7 of the plan): throughput within 10% of the `main` baseline on
  `crates/voidwall/benches/` and on new percent and entity payloads; on the benign
  corpora, no new block unless the user decides it is correct.

**Non-Goals:**

- Decoding outside a body (backlog 1.17), and `+` as a space there.
- The hidden-Unicode rules, base64 and hex for responses (part 2d, backlog 1.12).
- Nested and glued runs (part 2c), runs and open percent or entity sequences across
  stream scan windows (part 2e).
- The U+200B–U+200D step of `decode_for_detection`: it stays until part 2d.
- Keeping the scores of `ai4privacy-eval` and `piimb-eval`: they are measured only.
- A configuration field or any other setting for this decoding (agreed).

## Decisions

### D1. Body units only, both directions (agreed)

The engine decodes percent-encoding and entities in units of `UnitKind::Body` only: a
plain body, and each fragment value of a structured body after its JSON escapes. Path,
query and header units are not decoded, in either direction. With D7 this removes the
decoding the regex detectors give these units today; the user accepted this loss
(backlog 1.17).

### D2. A new decoder module (agreed)

A new module `crates/voidwall/src/engine/web_decode.rs` next to
`decode.rs`. Its one entry point takes bytes and returns the decoded bytes and their
`EditMap`, or `None` when nothing decodes. One pass looks for the bytes `%` and `&`;
text with neither is not copied. Bytes that are not valid UTF-8 are copied unchanged.

The percent part may use the `percent-encoding` crate that `voidwall` already depends
on, or a small hex table; no new crate is needed for it.

### D3. Percent runs decode run by run (agreed)

A run is a maximal sequence of `%` + two hex digits, either case. Its bytes replace the
run only when they are valid UTF-8; otherwise the run stays raw and the pass goes on, so
other runs of the unit still decode. `+` is never decoded.

*Alternative:* decode the valid UTF-8 prefix of a bad run. Rejected by the agreed rule:
the run is the unit of the decision.

### D4. Entities (agreed)

- Numeric: `&#` decimal digits `;`, or `&#x`/`&#X` hex digits `;`. Any number of leading
  zeros is accepted. The value decides, not the digit count: after the zeros, a value that
  is a Unicode scalar value (at most U+10FFFF, not a surrogate) decodes to that character,
  any plane; any other value stays raw, also a value past 32 bits (`&#4294967360;` must
  not wrap to `@`). `&#0;`, noncharacters and the C1 range decode to their own character;
  the WHATWG remap of 128–159 to Windows-1252 characters is not applied.
- Named: the full WHATWG list of named character references. A name matches as the list
  writes it, with its case (agreed: the list itself is case-sensitive, `&AMP;` and
  `&amp;` are two entries). The list also has about 100 legacy names that browsers accept
  without `;`; here every entity needs its `;`, so `&amp` stays raw.
- `&nGt;` and `&nLt;` decode to U+226B and U+226A only, without their second character
  U+20D2. They are the only names whose UTF-8 (6 bytes) is longer than the entity (5
  bytes), so with this rule a decoded text is never longer than its input, and the
  existing order and span arguments hold.
- The longest name is 31 characters, so the lookup reads a bounded number of bytes after
  each `&`.
- The table is generated from WHATWG's `entities.json` and committed with its generator
  script. The list is CC BY 4.0 data, so its attribution goes into `licenses/`, which the
  image already copies to `/usr/share/doc/voidwall/`. No new crate.

### D4a. Three entities keep today's ASCII result (agreed 2026-11-26, after task 5.2)

`&nbsp;` decodes to a space U+0020, the numeric entity for 160 (`&#160;`, `&#xA0;`, any
leading zeros) decodes to a space, and `&hyphen;` decodes to `-`. These are exactly the
entities whose result in the old `voidwall-pii` step differs from WHATWG. Every other
entity follows WHATWG and D4: `&NonBreakingSpace;` stays U+00A0, and `&dash;` and
`&#8208;` stay U+2010. All three results are shorter than their entity, so the view still
never grows.

Why (from `measurement-notes.md`, task 5.2):

- With U+00A0 and U+2010, the `pii` guard lost values that `main` finds: `sort code` and
  `alien number` keywords and PL phone and PL IBAN values written with `&nbsp;`, and a
  US_SSN and a sort code written with `&hyphen;`. Keeping the old results leaves no
  detection regression against `main`.
- 8 bench rows missed the 10% limit (−38% to −40%, `pctent` medium and large), because
  `&nbsp;` made the decoded text non-ASCII.

A raw U+00A0 or U+2010 also misses on `main`. Folding those characters belongs to part 1b
(homoglyphs), not here.

### D5. One edit per decoded character (agreed)

Each decoded character is its own edit: a character of n UTF-8 bytes from a percent run
is `(view, n, raw, 3n)`, and an entity is `(view, len, raw, entity_len)`. A span start
inside the result maps to the first raw byte of the character's encoding, and a span end
to its last, so a finding names exactly its own raw bytes. `%3A%20` before a fully
encoded email stays outside its span.

Why this mostly composes: the scan view's normalize edits act on whole characters, and
the run search acts on ASCII bytes, so a one-character edit never crosses an edge of a
later edit, and `EditMap::compose` stays exact.

The exception is an entity that decodes to two characters (agreed: such an entity is
one edit). The list has 93 of them; their second characters include U+0338, U+20D2,
U+20E5, U+FE00, U+0331, U+0333, U+200A and `j`. Two places can cross such an edit:

- the normalization can remove the second character (step 6 removes a combining mark
  after printable ASCII, for example U+20D2 or U+0338 after `<`, `=` or `>`);
- the run search can end a run inside it: `&bne;` is `=` and U+20E5, so its `=` can be
  the padding of a base64 run, and the run edge falls inside the entity edit. So the
  crossing happens in `compose(P, runs)` too, not only in the scan view.

A test pins that a span over such an entity names the whole entity, for `&bne;` after a
run, one U+0338 entity and one U+FE00 entity. If `compose` gets it wrong, `compose`
merges the crossing edits into one edit, which gives that span.

*Alternative:* one edit per run, as 2b does for base64. Rejected (agreed): a percent run
can hold the text around a value, so the span would grow.

### D6. Order in the two request views (agreed)

```text
decoded view: JSON escapes → P → base64/hex runs → P on each kept run's text
scan view:    JSON escapes → P → normalize → base64/hex runs → P, then normalize, on each kept run's text
```

P is the percent and entity decoding. Both views start with the same P result, so it is
computed once for a unit that both sets need (agreed). The view map is
`compose(P, runs)` for the decoded view and `compose(compose(P, normalize), runs)` for the
scan view, stored where the view map is stored today (`edits` of a plain unit, `view` of
a fragment). `map_spans` does not change.

P on a kept run's text needs no map of its own: a character inside a run maps to the whole
run (spec "A span in a decoded run names the whole encoded run"). In `decode.rs` this is a
change of the text that a kept run inserts: `P(decoded)` in the decoded view and
`normalize(P(decoded))` in the scan view.

Because P runs before the run search, base64 with its `/` written as `%2F` is found and
decoded, as is base64 written with numeric entities.

**One layer (agreed).** The output of P is not decoded by P again. Only the text of a
kept run gets P once more, as above. So `%2540` → `%40`, `&amp;#64;` → `&#64;`,
`%26#64;` → `&#64;` and `&#37;40` → `%40`, and each result stays. Nested encodings belong
to part 2c.

**Keep test (agreed).** The keep test of a base64 or hex run reads the run's decoded text
before P, as in 2b, so a run is kept or not exactly as in 2b and the 2b measurements
stand. Known limits: a base64 run of ASCII entities that stand for non-Latin text is
kept, and becomes non-Latin only after P; and `%01` passes the control test and becomes
U+0001 after P, which the scan view then removes (D6a).

### D6a. Controls that P produces (agreed)

In the scan view, a C0 control character that P produced is removed like a raw one (1a
step 2 removes every C0 control other than tab, line feed and carriage return). A
backspace that P produced is removed and never deletes the character before it, so
`%08%08%08` or `&#8;` after a value cannot erase it. A raw backspace, and one that a JSON
escape stands for, keep the 1a rule. Tab, line feed and carriage return that P produced
are kept, as raw ones are (agreed).

The normalizer needs to know which controls came from P:

- in step 2 of the scan view (P on the raw text), the P map tells it, since every P edit
  is one character;
- in step 4 (P on a kept run's text), P has no map, but none is needed: the keep test
  already rejects a run whose decoded text holds a C0 control other than tab, line feed
  and carriage return, so every such control in a kept run's text came from P.

The decoded view has no Unicode rules, so it keeps every decoded control as it is.

Known limit (agreed 2026-11-26): because a decoded backspace deletes nothing, a decoy
letter before `%08` or `&#8;` stays in the scan view, so a value broken by the decoy stays
broken (task 5.2: a card number with a decoy and `&#8;` is found neither on `main` nor
here). A raw backspace keeps the 1a rule and removes the decoy.

### D7. `voidwall-pii` keeps the zero-width step only (agreed)

`decode_for_detection` loses its percent and entity steps and keeps the removal of
U+200B to U+200D; its doc comment is updated to say so. Its offset map stays
as it is. The `percent-encoding` dependency of `voidwall-pii` is removed when nothing
uses it (agreed). Unit tests in `voidwall-pii` that expect percent or entity
decoding change to expect the raw text, and each body case that the engine now covers
gets a test in `web_decode.rs` or in the engine.

`ai4privacy-eval` and `piimb-eval` call `voidwall-pii` without the engine, so they lose
the decoding. Their scores are measured before and after, and the difference is
recorded; it is not prevented (agreed).

### D8. The response direction has one decoded set (agreed)

For a response, `Engine::guard` builds one unit set: each body unit that a planned guard
selected, with P applied, and no other change. Every guard reads it, whatever
`reads_scan_view()` returns, because in a response the two views are the same. It is not
built when P changes no unit. Non-body response units (scanned response headers) stay
raw. This applies to every response entry point because it lives in `Engine::guard`:
the reverse proxy (buffered bodies and stream scan windows), `/v1/scan` with
`direction=response`, and the LiteLLM response side.

The `hidden_context` guard reads response bodies, so it also reads this set and finds a
marker written with entities or percent-encoding (agreed).

### D8a. Markers are decoded at startup (agreed)

The guard decodes each configured marker once, at startup, with the same P function
(`web_decode.rs`), and builds its case-insensitive regex from the decoded markers. So
`acme%20canary` or `R&amp;D-key` in the configuration matches the decoded response body,
which holds `acme canary` or `R&D-key` whichever way the upstream wrote it. A marker with
no `%` triplet and no entity, such as `R&D-key`, does not change.

The empty check and the longest-match check run on the decoded marker: it must not be
empty (P always leaves at least one character per encoding, so a non-empty marker stays
non-empty), and the check against `stream_holdback_bytes` uses the decoded marker, since
that is what a window must hold (agreed). The duplicate check stays on the markers as
configured (agreed): two markers equal only after decoding, such as `acme%20canary` and
`ACME canary`, both pass and match the same text. Comparing decoded forms was rejected,
because it would stop an existing configuration with such a pair from starting.
The decoded marker is held only inside the guard and is never logged or quoted, like the
marker. Custom PII patterns do not change: the library already matched them on decoded
body text.

The rule "every guard, whatever `scan_view`" holds until part 2d gives responses the two
views; 2d changes it (noted in backlog 1.12).

### D9. No metric (agreed)

Percent and entity decoding is not counted in `voidwall_decoded_runs_total`, and no new
family is added. `DecodedRuns` and `count_runs` do not change. A run counts once across
both views by its start in the text that both views decode runs in; with P in front of
both views that start must still be the same in both (`KeptRun.start` in P coordinates
for both, or mapped to raw for both), so one test covers `%40 ` before a kept run read by
both views. The Grafana dashboard does not change; the decoded-runs panel description is
checked.

### D10. The decoder runs on the async runtime (agreed)

Same reasoning as 1a and 2b: unit building already runs there and the pass is linear.
Responses now get a copy for every body with a `%` or `&` that decodes, which is new cost
on HTML answers. The bench decides (10% limit). If task 5.1 misses the limit, bodies above
a size limit move to `spawn_blocking`.

### D11. Streams: recorded limits, no hold-back (agreed)

Each scan window of a stream is decoded on its own (D8). 2a holds back no open percent
run or entity. Two known limits follow, stated in `openai-chat-streaming`:

1. An encoded value, or a `hidden_context` marker written encoded, whose raw text is
   longer than about `stream_holdback_bytes` plus `stream_scan_bytes` can have its first
   bytes released before the scan that finds it: the hold-back covers the decoded length
   of a plain value, not the raw length of an encoded one. When the raw text is longer
   than one whole scan window (about `stream_context_bytes` plus
   `stream_holdback_bytes` plus the new text of that scan), it is never decoded whole and
   can be released unscanned. Numeric entities with leading zeros can make one character
   any length. The hold-back guarantee of `openai-chat-streaming` and `hidden-context-guard`
   is therefore stated for text with no percent-encoding and no entity (agreed; fixed in
   part 2e).
2. A percent run or an entity cut at the end of the received text stays raw in that
   scan. That breaks the assumption of the 2-byte tail that the next byte decides: a
   match that the decoded character would turn into a non-match can end outside the tail
   and stop the stream.

The hold-back of open percent runs and entities goes to backlog 1.16 (part 2e), next to
base64 and hex runs.

## Risks / Trade-offs

- [A value in a query string, a path or a header that the `pii` guard finds today through
  `%40` or `&#64;` now passes] → Accepted by the user (backlog 1.17). Custom rules lose
  the same decoding there.
- [Benign text with URLs or HTML entities now blocks, because its decoded form holds what
  a guard reports] → Expected for real values. Measured on the Phase 0 corpus, the 2a
  variant corpus and BrowseSafe-Bench benign HTML; every new block is decided with the
  user.
- [The prompt-injection model now reads decoded HTML and URLs, in both directions, which
  can change its scores] → Measured on the same corpora.
- [Entities that decode to a non-ASCII space or dash hide a value from the regex
  detectors] → D4a keeps the old ASCII result for `&nbsp;`, 160 and `&hyphen;`. Other
  entities for U+00A0 or U+2010 miss as a raw character does on `main` (part 1b).
- [The decoded view keeps U+00A0, the soft hyphen, U+200B and U+2062, so the injection
  model scores some attack rows just under its threshold; and some attack rows lost a
  block that the obfuscation alone used to cause] → Accepted by the user after task 5.2
  (9 and 111 rows).
- [Benign prompts hidden as tag-character entities now block as `INVISIBLE_TEXT`] →
  Decided as correct by the user after task 5.2 (56 rows).
- [The eval scores drop where AI4Privacy or PIIMB text holds `%xx` or entities] → Measured
  and recorded (D7).
- [Streams] → D11, known limits.
- [The keep test reads the run before P] → D6, known limits.
- [The WHATWG list is about 2,200 names] → A static table; its size in the binary is
  measured.
- [A two-character entity can cross a normalize edit or a run edge] → D5, with tests.

## Migration Plan

No configuration or data migration. Rollback is a revert of the change. The forwarded
message never changes. The dashboard does not change.

## Open Questions

None. The last one was answered on 2026-11-26 after task 5.2: D4a for `&nbsp;`, the
numeric entity for 160 and `&hyphen;`, and the known limit in D6a for the decoy with
`%08` or `&#8;`.
