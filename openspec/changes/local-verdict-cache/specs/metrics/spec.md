## RENAMED Requirements

- FROM: `### Requirement: The proxy publishes ten application metrics`
- TO: `### Requirement: The proxy publishes eleven application metrics`

## MODIFIED Requirements

### Requirement: The proxy publishes eleven application metrics

The proxy SHALL register these metric families:

- `voidwall_pii_detections_total`, a counter labelled `pii_kind`, `mode`, `route`, and
  `direction`.
- `voidwall_pii_blocked_total`, a counter labelled `mode`, `route`, and `direction`.
- `voidwall_detections_total`, a counter labelled `guard`, `mode`, `route`, and
  `direction`.
- `voidwall_blocked_total`, a counter labelled `mode`, `route`, and `direction`.
- `voidwall_requests_total`, a counter labelled `mode`, `route`, `method`, and
  `status`.
- `voidwall_request_duration_seconds`, a histogram labelled `mode` and `route`.
- `voidwall_errors_total`, a counter labelled `outcome` and `reason`.
- `voidwall_unscanned_total`, a counter labelled `mode`, `route`, `direction`, and
  `reason`.
- `voidwall_streams_cut_total`, a counter labelled `mode`, `route`, and `reason`.
- `voidwall_decoded_runs_total`, a counter labelled `mode`, `route`, `direction`, and
  `encoding`.
- `voidwall_verdict_cache_lookups_total`, a counter labelled `guard`, `mode`, `route`, and
  `result`.

A family that counts one class of findings SHALL carry that class in its name, and SHALL
count every guard of that class: the `pii` guard and every guard with `class = "pii"`. A
family that describes the engine as a whole SHALL NOT name a class.

#### Scenario: Prometheus scrapes a running proxy

- **WHEN** a client scrapes the admin metrics endpoint
- **THEN** the response carries these eleven families with these label sets

#### Scenario: A retired family is absent

- **WHEN** a client scrapes the admin metrics endpoint
- **THEN** no family named `voidwall_specialization_errors_total` or
  `voidwall_pii_redacted_total` appears

#### Scenario: The guard families carry no kind label

- **WHEN** the proxy increments `voidwall_detections_total` or `voidwall_blocked_total`
- **THEN** the sample carries no `pii_kind` label and no other kind label

### Requirement: Decoded runs are counted by encoding

`voidwall_decoded_runs_total` SHALL increment once for each encoded run of a message that
the `encoded-content-decoding` capability keeps. A run that both the scan view and the
decoded view keep SHALL count once. A run that is not kept SHALL NOT count. A run in a
unit that no guard scans, because every verdict for that unit comes from the verdict
cache, SHALL NOT count. In a unit that some guards scan and the others answer from the
verdict cache, only the runs kept by the views of the guards that scan it SHALL count. A
run in a request whose kept findings block it before any guard runs SHALL NOT count, since
no view is built for that request.
The percent-encoding and the HTML entities that the
`encoded-content-decoding` capability decodes SHALL NOT count, in either direction, and no
other metric family counts them. Its `encoding` label SHALL be drawn from a fixed set:
`base64`, `base64url` or `hex`. The `mode`, `route`, and `direction` labels SHALL follow
the rules of "Metric label values are drawn from fixed sets". Apart from a block by kept
findings, the counter SHALL increment whether or not the message is then blocked.

#### Scenario: Two runs in one request

- **WHEN** a reverse proxy request body holds one base64 run and one hex run that are
  both kept
- **THEN** `voidwall_decoded_runs_total` increments by one with `encoding="base64"` and by
  one with `encoding="hex"`, both with `mode="reverse_proxy"` and `direction="request"`

#### Scenario: A run read by both views

- **WHEN** a request body holds one base64 run that is kept, and the route selects the
  `pii` guard and a `text_classifier` guard
- **THEN** `voidwall_decoded_runs_total` increments by one

#### Scenario: A run that is not kept

- **WHEN** a request body holds a base64 run that decodes to bytes that are not valid
  UTF-8
- **THEN** `voidwall_decoded_runs_total` does not increment

#### Scenario: /v1/scan decodes a run

- **WHEN** `/v1/scan` is called and the body holds one kept base64url run
- **THEN** `voidwall_decoded_runs_total` increments by one with `mode="http_api"`,
  `route="global"`, `direction="request"`, and `encoding="base64url"`

#### Scenario: The LiteLLM request side decodes a run

- **WHEN** the LiteLLM guardrail route receives request-side texts that hold one kept
  base64 run
- **THEN** `voidwall_decoded_runs_total` increments by one with `mode="http_api"`,
  `route="global"`, `direction="request"`, and `encoding="base64"`

#### Scenario: A response is not counted

- **WHEN** a response body holds a base64 run that would be kept in a request
- **THEN** `voidwall_decoded_runs_total` does not increment

#### Scenario: Percent-encoding and entities are not counted

- **WHEN** a request body, or a response body, holds an email placeholder with its `@`
  written as `%40`, another with its `@` written as `&#64;`, and no base64, base64url or
  hex run
- **THEN** `voidwall_decoded_runs_total` does not increment

#### Scenario: A unit answered from the verdict cache is not counted

- **WHEN** the same request body with one kept base64 run is sent twice with the verdict
  cache on
- **THEN** `voidwall_decoded_runs_total` increments by one for the first request and does
  not increment for the second

#### Scenario: A unit that only some guards scan again

- **WHEN** a request body with one base64 run that both views keep is sent with the
  verdict cache on to a route that selects only the `pii` guard reading the scan view,
  and then to a route that selects that `pii` guard and a `text_classifier` guard
  reading the decoded view
- **THEN** `voidwall_decoded_runs_total` increments by one for each request

#### Scenario: A block by kept findings decodes nothing

- **WHEN** an `openai-chat` route blocked a message holding an email address placeholder
  with the verdict cache on, and the next request re-sends it with a new message that
  holds one kept base64 run
- **THEN** the second request is blocked, and `voidwall_decoded_runs_total` does not
  increment for it

## ADDED Requirements

### Requirement: Verdict cache lookups are counted by guard, mode, route and result

`voidwall_verdict_cache_lookups_total` SHALL increment once for each pair of a request
unit and a selected guard interested in that unit, when the verdict cache is on. Its
`result` label SHALL be `hit` when the cache holds that guard's verdict for the unit, and
`miss` otherwise. A miss SHALL count even when kept findings block the message before the
guard runs. The `guard`, `mode`, and `route` labels SHALL follow the rules of "Metric label
values are drawn from fixed sets". The family SHALL carry no `direction` label. The counter SHALL NOT increment for a response unit or when the cache is
off.

#### Scenario: A repeated request

- **WHEN** an `openai-chat` request whose only scanned fields are two messages is sent
  twice on a route that selects one guard whose surface is the body
- **THEN** the first request adds 2 with `result="miss"` and the second adds 2 with
  `result="hit"`, all with that guard's name, `mode="reverse_proxy"`, and the route's path
  prefix as `route`

#### Scenario: /v1/scan lookups

- **WHEN** `/v1/scan` is called with a body that one selected guard scans
- **THEN** the counter increments with that guard's name, `mode="http_api"`, and
  `route="global"`

#### Scenario: A miss before a block by kept findings

- **WHEN** an `openai-chat` route that selects only the `pii` guard blocked a message
  holding an email address placeholder, and the next request re-sends it with one new
  message
- **THEN** the second request adds 1 with `result="hit"` and 1 with `result="miss"`, and
  the guard is not called

#### Scenario: A response

- **WHEN** a response body is scanned
- **THEN** `voidwall_verdict_cache_lookups_total` does not increment
