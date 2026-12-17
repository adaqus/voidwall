## Purpose

The verdict cache keeps each guard's findings for a request unit, so that a guard is not
called again for content that a client re-sends, such as the earlier turns of a chat.

## ADDED Requirements

### Requirement: A kept verdict replaces the guard call for the same request unit

When the verdict cache is on, the engine SHALL keep, for each request unit that a guard
scans and returns without an error, that guard's findings for that unit. When a later
request carries a unit with the same content, and the same guard is selected and
interested in it, the engine SHALL use the kept findings and SHALL NOT call the guard for
that unit. When the kept findings do not block, the outcome of the message (its status,
`kinds`, `matches_count`, guard breakdown, and the detection and blocked metrics) SHALL be
the same as when the guard runs. This SHALL hold for the reverse proxy, `/v1/scan`, and
the LiteLLM request side. Every guard SHALL be cached, whatever it costs to run.

#### Scenario: The same openai-chat request twice

- **WHEN** an `openai-chat` route with a model guard receives the same request twice
- **THEN** the second request does not call the model guard and gets the same response as
  the first

#### Scenario: A later turn re-sends earlier messages

- **WHEN** an `openai-chat` request has messages A and B, and the next request has
  messages A, B and C
- **THEN** the second request calls each guard for message C only

#### Scenario: A kept detection is still counted

- **WHEN** a request body holding an email address placeholder is sent twice on a route
  without `format` that selects the `pii` guard
- **THEN** both requests get the 403 with `kinds` `["EMAIL"]`, and
  `voidwall_detections_total` and `voidwall_blocked_total` increment for each

#### Scenario: /v1/scan reports the same result

- **WHEN** `/v1/scan` is called twice with the same body
- **THEN** both responses are the same, and the second does not call the guards

#### Scenario: The LiteLLM request side twice

- **WHEN** the LiteLLM guardrail route receives the same request-side texts twice
- **THEN** both responses are the same, and the second does not call the guards

#### Scenario: Another guard on another route

- **WHEN** a unit was scanned on a route that selects guard A, and the same unit then
  arrives on a route that selects guards A and B
- **THEN** the second request calls B for that unit and does not call A

### Requirement: The key is the unit's content, not its position

The engine SHALL key a verdict by the unit's kind and content. For a structured unit, the
content SHALL be each value as written in the body, JSON escapes included, with its JSON
path exactly as written, array indices included, in document order. The byte position of
a value in the body SHALL NOT be part of the key.
The header name of a header unit SHALL NOT be part of the key.

#### Scenario: Whitespace between fields changes

- **WHEN** an `openai-chat` request is sent again with the same messages but different
  whitespace between JSON fields
- **THEN** each message unit uses its kept verdicts

#### Scenario: A message moves to another index

- **WHEN** a message sent at `messages[3]` is sent again at `messages[2]`
- **THEN** the guards are called for it again

#### Scenario: One character changes

- **WHEN** a message is sent again with one character changed
- **THEN** the guards are called for it again

#### Scenario: A character written as a JSON escape

- **WHEN** a message is sent again with one of its characters written as a JSON `\u`
  escape instead of the character itself
- **THEN** the guards are called for it again

### Requirement: Only the request direction is cached

The engine SHALL NOT look up or keep a verdict for a response unit. This SHALL cover a
reverse proxy response, a streamed response, `/v1/scan` with `direction=response`, and the
LiteLLM response side.

#### Scenario: The same response twice

- **WHEN** an upstream returns the same response body to two requests
- **THEN** the guards are called for the response both times

#### Scenario: The same streamed response twice

- **WHEN** an upstream streams the same response to two requests
- **THEN** the guards are called for the stream both times, and no lookup is counted

#### Scenario: The LiteLLM response side twice

- **WHEN** the LiteLLM guardrail route receives the same response-side texts twice
- **THEN** the guards are called both times, and no lookup is counted

#### Scenario: /v1/scan with direction=response

- **WHEN** `/v1/scan` with `direction=response` is called twice with the same body
- **THEN** the guards are called both times and no lookup is counted

### Requirement: Kept findings that block stop the message before any guard runs

When the kept findings of a request's units block under the caller's policy, the engine
SHALL return them without calling any guard for that request. Only the kept findings of a
guard that the request selects and that is interested in the unit SHALL count; the
engine SHALL neither use nor return a kept finding of any other guard. The `kinds` SHALL
come from those kept findings only. A unit of that request without a kept verdict SHALL NOT be
scanned, and its kinds SHALL NOT be listed or counted. The engine SHALL build no scan view
and no decoded view for that request.

#### Scenario: A kept detection blocks a longer conversation

- **WHEN** an `openai-chat` route blocked a message holding an email address placeholder,
  and the next request re-sends it with one new message
- **THEN** the proxy answers 400 with `error.code` `content_filter` and `error.kinds`
  `["EMAIL"]`, and no guard is called

#### Scenario: A kept block leaves out the kinds of a new message

- **WHEN** an `openai-chat` route that selects only the `pii` guard blocked a message
  holding an email address placeholder, and the next request re-sends it with a new
  message holding a phone number placeholder
- **THEN** the proxy answers 400 with `error.code` `content_filter` and `error.kinds`
  `["EMAIL"]`, and `voidwall_pii_detections_total` does not increment with
  `pii_kind="PHONE_NUMBER"`

#### Scenario: A kept finding of a guard the route does not select

- **WHEN** guard A blocked a unit on a route that selects A, and the same unit then
  arrives on a route that selects only guard B
- **THEN** A's kept finding does not block the request, and B is called for that unit

### Requirement: A failed or abandoned guard keeps no verdict

A guard that returns an error SHALL keep no verdict for any unit of that request. A guard
abandoned because the message was blocked SHALL keep no verdict. A guard that returned
before the block SHALL keep its verdicts.

#### Scenario: A guard error

- **WHEN** a guard returns an error for a request under `fail_open`, and the same request
  is sent again
- **THEN** the guard is called again for each unit

#### Scenario: A failing message in a conversation

- **WHEN** a guard returns an error for a request that carries message C under
  `fail_open`, and the next request re-sends C with a new message D
- **THEN** the guard is called for C and for D

#### Scenario: A guard abandoned by a block

- **WHEN** guard A blocks a request while guard B is still running, and a later request
  on a route that selects only B carries the same unit
- **THEN** B is called for that unit

### Requirement: An entry holds no content and the key is never exposed

A cache entry SHALL hold no unit content and no detected value. It SHALL hold only the
hash of the unit, and for each guard the kinds, spans and confidences of its findings.
The engine SHALL NOT log a key, put it in a metric, or return it in a response.

#### Scenario: A kept finding

- **WHEN** a guard's verdict holding a finding is kept
- **THEN** the entry holds the finding's kind and span, and not the matched text

#### Scenario: A miss and a hit leave no key behind

- **WHEN** a request unit misses the cache, and a later request with the same unit hits
- **THEN** no log line, metric sample, or response body of either request carries the
  unit's key

### Requirement: The cache is bounded and lives as long as the process

The cache SHALL hold at most `max_size_mib` MiB of entries, as the engine estimates them,
and SHALL evict entries to stay within it. An entry SHALL NOT expire with time. A restart
SHALL start with an empty cache.

#### Scenario: A full cache evicts

- **WHEN** a cache of 1 MiB receives more than 1 MiB of entries for distinct units
- **THEN** its estimated size stays at or below 1 MiB, and an evicted unit is scanned
  again when it comes back

#### Scenario: After a restart

- **WHEN** the proxy restarts and receives a request it answered before the restart
- **THEN** the guards are called for every unit

### Requirement: The cache can be turned off

When `verdict_cache.enabled` is `false`, the engine SHALL call every selected and
interested guard for every unit, and SHALL count no lookup.

#### Scenario: The cache is off

- **WHEN** `enabled = false` and the same request is sent twice
- **THEN** the guards are called both times and
  `voidwall_verdict_cache_lookups_total` has no sample
