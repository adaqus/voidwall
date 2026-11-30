## MODIFIED Requirements

### Requirement: Decoded runs are counted by encoding

`voidwall_decoded_runs_total` SHALL increment once for each encoded run of a message that
the `encoded-content-decoding` capability keeps. A run that both the scan view and the
decoded view keep SHALL count once. A run that is not kept SHALL NOT count. The
percent-encoding and the HTML entities that the `encoded-content-decoding` capability
decodes SHALL NOT count, in either direction, and no other metric family counts them. Its
`encoding` label SHALL be drawn from a fixed set: `base64`, `base64url` or `hex`. The
`mode`, `route`, and `direction` labels SHALL follow the rules of "Metric label values are
drawn from fixed sets". The counter SHALL increment whether or not the message is then
blocked.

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
