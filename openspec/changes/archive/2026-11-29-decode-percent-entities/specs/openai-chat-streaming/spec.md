## MODIFIED Requirements

### Requirement: Hold-back mode forwards an event only after a scan clears it

In hold-back mode the proxy SHALL scan each joined text again when at least
`stream_scan_bytes` of new text have arrived since its last scan, and when the stream
ends. Each scan SHALL cover the text not yet released plus up to `stream_context_bytes`
of released text before it.

After a scan, the proxy SHALL release text up to `stream_holdback_bytes` before the end
of the received text, and SHALL NOT release a byte at or after the start of a finding
that waits for more text. An event SHALL reach the client only when every event before
it has reached the client and every text byte it carries is released. An event SHALL be
forwarded whole.

Each scan window is a response body for the `encoded-content-decoding` capability, so its
percent-encoding and HTML entities are decoded in that window only. No open percent run
or entity is held back, so two known limits follow, for an encoded value and for a
`hidden_context` marker written encoded:

- when its raw text is longer than about `stream_holdback_bytes` plus `stream_scan_bytes`,
  its first bytes can be released before the scan that finds it;
- when its raw text is longer than one scan window (about `stream_context_bytes` plus
  `stream_holdback_bytes` plus the new text of that scan), it is never decoded whole and
  can be released unscanned.

A numeric entity with leading zeros can make one character that long. The rule that no
byte of a value inside the hold-back reaches the client holds for a value whose text
holds no percent-encoding and no HTML entity.

#### Scenario: A short reply

- **WHEN** a clean stream carries less text than `stream_holdback_bytes`
- **THEN** no body byte reaches the client before the choice sends `finish_reason` or
  the upstream ends the stream, and then the client receives every byte

#### Scenario: A value inside the hold-back

- **WHEN** the client has received some events and an email placeholder, written plainly
  with no percent-encoding and no HTML entity, arrives after them
- **THEN** no byte of the placeholder reaches the client

#### Scenario: A keyword before the value

- **WHEN** a keyword-gated value arrives less than `stream_context_bytes` after its
  keyword, and the keyword is already released
- **THEN** the proxy stops the stream

#### Scenario: An entity longer than a scan window

- **WHEN** a stream sends its text in small events, and holds an email placeholder whose
  `@` is written as a numeric entity with so many leading zeros that it is longer than
  `stream_context_bytes`, `stream_holdback_bytes` and `stream_scan_bytes` together
- **THEN** no scan decodes the entity, and the client receives the whole stream (a known
  limit)

#### Scenario: An entity longer than the hold-back

- **WHEN** a stream sends its text in small events, and holds an email placeholder whose
  `@` is written as a numeric entity with leading zeros that make it longer than
  `stream_holdback_bytes` and `stream_scan_bytes` together, and shorter than
  `stream_context_bytes`
- **THEN** the proxy stops the stream, and the client has already received the first
  bytes of the entity (a known limit)

### Requirement: A finding at the end of the received text waits

While the stream has not ended and the text is open, a finding with a span that ends
within the tail of the received text SHALL NOT stop the stream in that scan. The tail SHALL be the last
2 bytes of the received text. The proxy SHALL scan the text again, and the
finding SHALL stop the stream when a later scan reports it outside the tail, or when the
stream ends.

The tail assumes that the bytes right after a match decide whether it stands. A percent
run or an HTML entity cut at the end of the received text breaks this: its first bytes
stay raw in that scan, so a match that the decoded character would turn into a non-match
can end outside the tail and stop the stream. This is a known limit.

#### Scenario: A value that is not complete yet

- **WHEN** a joined text ends with the first digits of a longer number, those digits
  alone match a kind, and the next chunk completes a number that matches no kind
- **THEN** the client receives the whole stream

#### Scenario: A value at the end of the stream

- **WHEN** a stream ends with an email placeholder as its last text
- **THEN** the proxy stops the stream

#### Scenario: An entity cut at the end of the received text

- **WHEN** a scan sees a joined text that ends with the first digits of a longer number,
  which alone match a kind, followed by `&#5`, and the next chunk completes `&#53;` and
  more digits, so that the whole number matches no kind
- **THEN** the proxy stops the stream (a known limit: the cut entity stays raw in that
  scan, so the match ends outside the tail)

