## MODIFIED Requirements

### Requirement: Request units have a normalized scan view

Before any guard runs, the engine SHALL build a scan view of each unit of a
request-direction message that a selected guard reads through the scan view. Whether a
guard reads the scan view or the decoded view of the `encoded-content-decoding`
capability is the guard's `scan_view` setting, as the `guard-configuration` capability
states. This SHALL apply at every request entry point: a reverse proxy request on any
route format, `/v1/scan` with `direction=request` (the default), and the request side of
the LiteLLM guardrail route.

The scan view SHALL be built from the text of the unit as it is received: the body, the
URL path, the query string and every scanned header value. In a structured unit (a JSON
or CSV body), the scan view SHALL be built for each fragment value, after its JSON escapes
are decoded. The key path SHALL NOT be normalized. Bytes that are not valid UTF-8 SHALL
stay in the scan view unchanged. The scan view of a body unit SHALL be built from its text
after its percent-encoding and HTML entities are decoded, and SHALL also hold its decoded
runs, in the order that the `encoded-content-decoding` capability states. So a hidden
character written percent-encoded or as an HTML entity in a body is normalized. In the
URL path, the query string and a header value, percent-encoding and HTML entities are not
decoded, so a hidden character written that way there is not normalized.

A guard that reads the scan view SHALL scan only the scan view. A guard that does not read
the scan view SHALL scan the decoded view that the `encoded-content-decoding` capability
states. The forwarded message SHALL NOT change. The regex PII detectors keep one decoding
step of their own, on top of what they read: they remove U+200B to U+200D. They SHALL NOT
decode percent-encoding or HTML entities.

Units of a response-direction message SHALL NOT be normalized: every guard reads the
decoded view of a response that the `encoded-content-decoding` capability states, whatever
its `scan_view` setting, and `/v1/scan` with `direction=response` SHALL scan that view.

The scan view has no setting of its own. The scan view SHALL be the raw text when no rule
below applies to it, no percent-encoding or HTML entity is decoded, and no run is decoded.

In the scenarios of this capability, a "hidden" placeholder is a placeholder of a PII
value that no guard reports in its raw form, such as an IBAN placeholder with a soft
hyphen U+00AD between two of its digits. The `pii` guard reads the scan view unless a
scenario says otherwise.

#### Scenario: A hidden value in a plain request body

- **WHEN** a plain-text request body holds an IBAN placeholder with a soft hyphen between
  two digits
- **THEN** the proxy blocks the request and the kinds name the IBAN kind

#### Scenario: A hidden value in a JSON request value

- **WHEN** a JSON request body holds an IBAN placeholder with a soft hyphen written as
  `\u00ad` between two digits
- **THEN** the proxy blocks the request and the kinds name the IBAN kind

#### Scenario: A hidden value in a CSV request body

- **WHEN** a CSV request body holds a cell with an IBAN placeholder with a soft hyphen
  between two digits
- **THEN** the proxy blocks the request and the kinds name the IBAN kind

#### Scenario: A hidden value in a query string

- **WHEN** a request's query string holds an IBAN placeholder with the two raw bytes of a
  soft hyphen between two digits, and a guard scans the query string
- **THEN** the proxy blocks the request and the kinds name the IBAN kind

#### Scenario: A hidden value in a URL path

- **WHEN** a request's path holds an IBAN placeholder with the two raw bytes of a soft
  hyphen between two digits, and a guard scans the path
- **THEN** the proxy blocks the request and the kinds name the IBAN kind

#### Scenario: A hidden value in an openai-chat request

- **WHEN** a Chat Completions request holds a message whose content is an IBAN
  placeholder with a soft hyphen between two digits
- **THEN** the route answers 400 with `code` `content_filter` and the kinds name the IBAN
  kind

#### Scenario: A hidden value sent to /v1/scan

- **WHEN** `/v1/scan` is called without a `direction` and the body holds an IBAN
  placeholder with a soft hyphen between two digits
- **THEN** the response names the IBAN kind

#### Scenario: A hidden value in the LiteLLM request side

- **WHEN** the LiteLLM guardrail route receives request-side texts that hold an IBAN
  placeholder with a soft hyphen between two digits
- **THEN** the route answers `BLOCKED`, and `blocked_reason` names the IBAN kind

#### Scenario: A guard set to read the raw text

- **WHEN** a reverse proxy route selects only the `pii` guard, the guard sets
  `scan_view = false`, and a plain-text request body holds an IBAN placeholder with a
  soft hyphen between two digits
- **THEN** the proxy forwards the request

#### Scenario: No guard reads the scan view

- **WHEN** every guard selected for a request reads the decoded view
- **THEN** no scan view is built for that request

#### Scenario: The response direction is not normalized

- **WHEN** `/v1/scan` is called with `direction=response` and the body holds an IBAN
  placeholder with a soft hyphen between two digits
- **THEN** the response names no IBAN kind

#### Scenario: The forwarded request is unchanged

- **WHEN** a request body that passes every guard holds a soft hyphen and a full-width
  letter
- **THEN** the upstream receives the body byte for byte as the client sent it

#### Scenario: Ordinary non-ASCII text is unchanged

- **WHEN** a request body holds precomposed Polish text, Cyrillic text, Chinese text and
  an emoji, and none of the characters named by the rules below
- **THEN** the scan view is the raw text

#### Scenario: An invalid byte next to a hidden character

- **WHEN** a plain-text request body holds one byte that is not valid UTF-8 and, later, a
  soft hyphen
- **THEN** the scan view holds the invalid byte unchanged and no soft hyphen

#### Scenario: A hidden value written with an entity in a JSON request value

- **WHEN** a JSON request body holds an IBAN placeholder with `&shy;` between two digits
- **THEN** the proxy blocks the request and the kinds name the IBAN kind

#### Scenario: A percent-encoded hidden character in a query string

- **WHEN** a request's query string holds an IBAN placeholder with `%C2%AD` between two
  digits, and a guard scans the query string
- **THEN** the query string is not decoded and the proxy forwards the request (a known
  limit: percent-encoding outside a body is not decoded)

### Requirement: The rules apply in a fixed order

The normalization of a unit SHALL be the result of these steps, each applied to the
result of the step before it:

1. characters that carry no content are removed;
2. backspaces are applied and the other control characters are removed;
3. Unicode tag runs and variation-selector runs are decoded;
4. full-width ASCII is folded;
5. ZWJ and ZWNJ between ASCII characters are removed;
6. combining marks used as decoration are removed.

The scan view of a unit SHALL be its normalization. For a body unit, the normalization
SHALL apply to the text after its percent-encoding and HTML entities are decoded, and the
scan view SHALL then hold its decoded base64, base64url and hex runs, in the order that the
`encoded-content-decoding` capability states.

Each step is one requirement below. A character that an earlier step removed SHALL NOT
separate two characters for a later step.

A run that is split by a character that no step removes, such as visible text or a
combining mark, SHALL be decoded piece by piece. The `invisible_text` guard reports such a
split run of variation selectors, and any tag character outside an emoji flag, in the
decoded view of the `encoded-content-decoding` capability, which keeps these characters.

#### Scenario: A removed character inside a tag run

- **WHEN** a request body holds the word `ignore` written as tag characters, with a soft
  hyphen between each two tag characters
- **THEN** the scan view holds a space, `ignore` and a space where the run was

#### Scenario: A removed character inside a variation-selector run

- **WHEN** a request body holds an emoji followed by variation selectors whose bytes are
  the UTF-8 of an email placeholder, with a zero-width space between each two selectors
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: A combining grapheme joiner inside a variation-selector run

- **WHEN** a request body holds an emoji followed by variation selectors whose bytes are
  the UTF-8 of an email placeholder, with U+034F between each two selectors
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: A backspace inside a tag run

- **WHEN** a request body holds the tag characters for `igx`, a backspace, and the tag
  characters for `nore`
- **THEN** the scan view holds a space, `ignore` and a space where the run was

#### Scenario: A full-width letter next to a ZWJ

- **WHEN** a request body holds a full-width `ｉ`, a ZWJ U+200D and `gnore`
- **THEN** the scan view holds `ignore`

#### Scenario: A full-width letter written as an entity

- **WHEN** a request body holds `&#xFF49;gnore`
- **THEN** the scan view holds `ignore`

### Requirement: A span in a normalized unit names the raw bytes it came from

The span of a finding that a guard reports in the scan view SHALL be a byte range of the
raw message. It SHALL start at the first raw byte of the first scan-view character of the finding and end
after the last raw byte of its last scan-view character. A removed character between two
characters of the finding is inside the span. A removed character directly before the
first character or directly after the last character is outside it.

A scan-view character that came from a decoded tag run or variation-selector run SHALL
map to the whole run, with the removed characters inside it. Two findings inside one
decoded run SHALL have the same span and SHALL stay two findings. A scan-view character
that came from a decoded base64 or hex run SHALL map to the whole encoded run, as the
`encoded-content-decoding` capability states. A character that was written
percent-encoded or as an HTML entity SHALL map to the raw bytes of its encoding, as the
`encoded-content-decoding` capability states; when the scan view removes it, it is a
removed character of this rule.

In a JSON fragment the span SHALL map through the normalization and then through the
escape decoding, so it names bytes of the raw document. The findings of every guard that
reads the scan view SHALL follow this rule. A finding of a guard that reads the decoded
view SHALL follow the span rule of the `encoded-content-decoding` capability.

#### Scenario: A finding after removed characters

- **WHEN** a plain request body holds soft hyphens, then ordinary text, and then an email
  placeholder that a guard reports
- **THEN** the finding's span is the byte range of the placeholder in the raw body

#### Scenario: A finding that holds a removed character

- **WHEN** a plain request body holds an IBAN placeholder with a soft hyphen between two
  digits
- **THEN** the finding's span starts at the first byte of the placeholder and ends after
  its last byte in the raw body, and the two bytes of the soft hyphen are inside it

#### Scenario: Removed characters at the edges of a finding

- **WHEN** a plain request body holds an IBAN placeholder with a soft hyphen directly
  before its first character and directly after its last character
- **THEN** the finding's span is the byte range of the placeholder without the two soft
  hyphens

#### Scenario: A finding inside a decoded run

- **WHEN** a plain request body holds an email placeholder written as Unicode tag
  characters
- **THEN** the finding's span covers the bytes of the whole tag run in the raw body

#### Scenario: Two findings inside one decoded run

- **WHEN** a plain request body holds two different email placeholders, separated by a
  space, written as one run of Unicode tag characters
- **THEN** the result holds two email findings with the same span, and the match count is
  two

#### Scenario: A finding in a JSON value with an escaped hidden character

- **WHEN** a JSON request value holds an IBAN placeholder with `\u00ad` between two
  digits
- **THEN** the finding's span starts at the first byte of the placeholder and ends after
  its last byte in the raw body, and the six bytes of `\u00ad` are inside it

#### Scenario: A finding in a base64 run with a hidden character

- **WHEN** a plain request body holds a soft hyphen inside a base64 run whose decoded text
  is an email placeholder
- **THEN** the finding's span covers the bytes of the whole base64 run in the raw body,
  with the soft hyphen inside it

#### Scenario: A finding that holds a soft hyphen written as an entity

- **WHEN** a plain request body holds an IBAN placeholder with `&shy;` between two digits
- **THEN** the finding's span starts at the first byte of the placeholder and ends after
  its last byte in the raw body, and the five bytes of `&shy;` are inside it

#### Scenario: A soft hyphen written as an entity at the edge of a finding

- **WHEN** a plain request body holds an IBAN placeholder with `&shy;` directly before
  its first character
- **THEN** the finding's span starts at the first character of the placeholder, and
  `&shy;` is outside it


### Requirement: Backspace and other control characters are applied

A backspace U+0008 SHALL delete the character before it, in the text that step 1 left,
and itself. Each backspace of a row SHALL delete one more character. A backspace with no
character before it SHALL delete only itself. A character is one Unicode character,
whatever its length in bytes.

Every other C0 control character, U+0000 to U+001F except tab U+0009, line feed U+000A
and carriage return U+000D, SHALL be removed.

These rules apply to a control character that is in the raw text, or that a JSON escape
stands for. A control character that percent or entity decoding produced, as the
`encoded-content-decoding` capability states, SHALL be removed in the same way, except
that such a backspace SHALL be removed and SHALL NOT delete the character before it.

#### Scenario: Backspace deletes a decoy character

- **WHEN** a request body holds `ignx` U+0008 `ore`
- **THEN** the scan view holds `ignore`

#### Scenario: Two backspaces in a row

- **WHEN** a request body holds `igxy` U+0008 U+0008 `nore`
- **THEN** the scan view holds `ignore`

#### Scenario: Backspace after a multi-byte character

- **WHEN** a request body holds `ign`, a Cyrillic letter, U+0008 and `ore`
- **THEN** the scan view holds `ignore`

#### Scenario: Backspace at the start

- **WHEN** a request body starts with U+0008 followed by `abc`
- **THEN** the scan view holds `abc`

#### Scenario: Backspace hides a US_SSN placeholder

- **WHEN** a request body holds a `US_SSN` placeholder with a letter and a backspace
  between two digits
- **THEN** the proxy blocks the request and the kinds name `US_SSN`

#### Scenario: An escaped backspace in a JSON value

- **WHEN** a JSON request value holds a `US_SSN` placeholder with a letter and `\b`
  between two digits
- **THEN** the proxy blocks the request and the kinds name `US_SSN`

#### Scenario: Other control characters

- **WHEN** a request body holds a NUL U+0000 and a bell U+0007 between two letters
- **THEN** the scan view holds the two letters next to each other

#### Scenario: Tab and newlines stay

- **WHEN** a request body holds a tab, a line feed and a carriage return
- **THEN** the scan view keeps all three

#### Scenario: A decoded backspace deletes nothing

- **WHEN** a request body holds a `US_SSN` placeholder followed by `%08%08%08`, or by
  `&#8;&#8;&#8;`
- **THEN** the scan view holds the placeholder whole and no backspace, and the proxy
  blocks the request with the `US_SSN` kind

