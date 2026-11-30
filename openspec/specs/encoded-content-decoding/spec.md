# encoded-content-decoding Specification

## Purpose
Lets the guards read encoded text the way an LLM reads it, while the forwarded message
stays unchanged. Percent-encoding and HTML entities are decoded in the body of a request
and of a response. Base64, base64url and hex runs are decoded in a request body. The
decoding is done in the text that each guard reads.

## Requirements

### Requirement: Encoded runs in a request body are decoded

Before any guard runs, the engine SHALL decode the encoded runs of each request-direction
body unit that a selected guard reads. This SHALL apply at every request entry point: a
reverse proxy request on any route format, `/v1/scan` with `direction=request` (the
default), and the request side of the LiteLLM guardrail route.

Only runs in body units SHALL be decoded. Runs in the URL path, the query string and
header values SHALL NOT be decoded. Runs in a response-direction message SHALL NOT be
decoded, and `/v1/scan` with `direction=response` SHALL NOT decode a run. Percent-encoding
and HTML entities follow "Percent-encoding and HTML entities in a body are decoded".

In a structured unit (a JSON or CSV body), runs SHALL be decoded in each fragment value,
after its JSON escapes, its percent-encoding and its HTML entities are decoded. The key
path SHALL NOT be decoded. A value that a
decoder skips without a scan (`encoded_data`) SHALL stay skipped.

Each kept run (see "A decoded run is kept only when it is Latin text") SHALL be replaced in
place by its decoded text. Decoding SHALL NOT change the forwarded message. Decoding has
no setting of its own.

In the scenarios of this capability, "in base64" means the UTF-8 bytes of the text
written in standard base64 with padding, as one run, unless a scenario says otherwise.

#### Scenario: An email in base64 in a plain request body

- **WHEN** a plain-text request body holds an email placeholder in base64, and the `pii`
  guard is selected
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: An email in base64 in a JSON request value

- **WHEN** a JSON request body holds a string value that is an email placeholder in
  base64
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: An email in base64 in a CSV cell

- **WHEN** a CSV request body holds a cell that is an email placeholder in base64
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: An email in base64 in an openai-chat request

- **WHEN** a Chat Completions request holds a message whose content is an email
  placeholder in base64
- **THEN** the route answers 400 with `code` `content_filter` and the kinds name the
  email kind

#### Scenario: An email in base64 sent to /v1/scan

- **WHEN** `/v1/scan` is called without a `direction` and the body holds an email
  placeholder in base64
- **THEN** the response names the email kind

#### Scenario: An email in base64 in the LiteLLM request side

- **WHEN** the LiteLLM guardrail route receives request-side texts that hold an email
  placeholder in base64
- **THEN** the route answers `BLOCKED`, and `blocked_reason` names the email kind

#### Scenario: An email in base64 in a query string

- **WHEN** a request's query string holds an email placeholder in base64url, and a guard
  scans the query string
- **THEN** the run is not decoded and the proxy forwards the request

#### Scenario: An email in base64 in a response

- **WHEN** `/v1/scan` is called with `direction=response` and the body holds an email
  placeholder in base64
- **THEN** the response names no email kind

#### Scenario: An inline image stays skipped

- **WHEN** a Chat Completions request holds an `image_url` part with a `data:` URL
- **THEN** the value is not decoded and `voidwall_unscanned_total` counts it with
  `reason="encoded_data"`, as before this capability

#### Scenario: A data URL written in message text

- **WHEN** a Chat Completions request holds a message whose text content is
  `data:text/plain;base64,` followed by an email placeholder in base64
- **THEN** the run is decoded, and the route answers 400 with `code` `content_filter`
  and the kinds name the email kind

#### Scenario: The forwarded request is unchanged

- **WHEN** a request body that passes every guard holds a base64 run that decodes to
  Latin text
- **THEN** the upstream receives the body byte for byte as the client sent it

### Requirement: A run is a maximal sequence of one encoding alphabet

A candidate run SHALL be a maximal sequence of the characters `A`–`Z`, `a`–`z`, `0`–`9`,
`+`, `/`, `-` and `_`. One or two `=` directly after it SHALL belong to the run only when
they make its length a multiple of 4 and the character after them is neither one of
these characters nor `=`. Otherwise the run SHALL end before the first `=`.

A run SHALL be decoded:

- as hex when it holds only the characters `0`–`9`, `A`–`F` and `a`–`f`, has no `=`, has
  an even length, and has 22 or more characters;
- as standard base64 when it holds no `-` and no `_`, and has 15 or more characters
  without its `=`;
- as base64url when it holds no `+` and no `/`, and has 15 or more characters without its
  `=`.

A base64 or base64url run SHALL be decoded with or without its padding. A run whose
length without `=` is 1 more than a multiple of 4 SHALL NOT be decoded as base64 or
base64url. A run that holds both a character of `+` or `/` and a character of `-` or `_`
SHALL NOT be decoded.

A run that fits hex SHALL be decoded as hex first. When its hex result is not kept, it
SHALL be decoded as base64 or base64url when it fits one of them.

A run of decimal digits only SHALL NOT be decoded as base64 or base64url. It SHALL be
decoded as hex only when its decoded text holds only the digits `0`–`9`, the space and
the characters `+`, `(`, `)`, `.`, `/` and `-`, so that it is an encoded number.

#### Scenario: A base64 run of 15 characters

- **WHEN** a request body holds a base64 run of 15 characters without padding that
  decodes to Latin text
- **THEN** the run is decoded

#### Scenario: A base64 run of 14 characters

- **WHEN** a request body holds a base64 run of 14 characters that decodes to Latin text
- **THEN** the run is not decoded

#### Scenario: A base64 run whose length cannot decode

- **WHEN** a request body holds a run of 17 base64 characters and no `=`
- **THEN** the run is not decoded as base64

#### Scenario: A form field holding base64

- **WHEN** a form-encoded request body holds a field name of 20 letters, `=`, an email
  placeholder in base64 without padding, `&` and a second field
- **THEN** the field name run ends before the `=`, the base64 run is decoded, and the
  proxy blocks the request with the email kind

#### Scenario: Two padded runs written back to back

- **WHEN** a request body holds an email placeholder in base64 that ends with one `=`,
  directly followed by a second email placeholder in base64
- **THEN** the `=` does not belong to the first run, both runs are decoded, and the `pii`
  guard reports two email findings

#### Scenario: A base64url run

- **WHEN** a request body holds an email placeholder in base64url without padding, with
  a `-` or `_` in the run
- **THEN** the run is decoded and the proxy blocks the request with the email kind

#### Scenario: A hex run of 22 characters

- **WHEN** a request body holds an email placeholder of 11 bytes in hex, 22 characters
- **THEN** the run is decoded

#### Scenario: A hex run of odd length

- **WHEN** a request body holds a run of 23 characters that are all hex digits, not all
  decimal
- **THEN** the run is not decoded as hex, and it is decoded as base64 only when its base64
  result is kept

#### Scenario: A hex result is used first

- **WHEN** a request body holds a run of hex digits whose hex result is an email
  placeholder
- **THEN** the run is decoded as hex, and the `pii` guard reports the email kind

#### Scenario: A hex result that is not kept

- **WHEN** a request body holds a run of hex digits whose hex result is not kept and
  whose base64 result is Latin text
- **THEN** the run is decoded as base64

#### Scenario: A run of digits only

- **WHEN** a request body holds a card-number placeholder of 16 digits that the `pii`
  guard reports
- **THEN** the run is not decoded, and the `pii` guard reports the card number

#### Scenario: A number written in hex

- **WHEN** a request body holds a PESEL placeholder written in hex, 22 decimal digits
- **THEN** the run is decoded as hex, and the `pii` guard reports the PESEL kind

#### Scenario: A digit-only run whose hex result is not a number

- **WHEN** a request body holds the 22 digits `4242424242424242424242`
- **THEN** the run is not decoded, because its hex result `BBBBBBBBBBB` is not a number

#### Scenario: A run mixing the two alphabets

- **WHEN** a request body holds a run that holds both `+` and `_`
- **THEN** the run is not decoded

#### Scenario: A run glued to a word

- **WHEN** a request body holds the word `decode` directly followed by a fixed email
  placeholder in base64, with no character between them
- **THEN** the run starts at `decode` and is not decoded (a known limit: decoding a run
  glued to a word is not part of this capability)

### Requirement: A decoded run is kept only when it is Latin text

A decoded run SHALL be kept only when all of these are true:

1. its bytes are valid UTF-8;
2. its decoded text holds no C0 control character other than tab, line feed and carriage
   return, and no U+007F;
3. its decoded text, after the rules of `hidden-unicode-normalization` are applied to it,
   has more than 3 characters, of which 95% or more are ASCII characters or characters
   of the Unicode `Latin` or `Common` script.

The `Common` script holds punctuation such as `’` and `–`, symbols such as `€`, and
emoji. A run that is not kept SHALL stay in the text as it is. One decision SHALL serve
both views: a run that is found in both views is kept in both or in neither.

The keep test SHALL read the decoded text of the run before its percent-encoding and HTML
entities are decoded, so a run is kept or not by its own decoded bytes.

What the kept run holds differs by view. In both views its percent-encoding and HTML
entities are decoded, by the rules of this capability. The scan view then holds that text
normalized, and the decoded view holds it without normalization.

#### Scenario: A run that decodes to random bytes

- **WHEN** a request body holds a base64 run of 40 characters that decodes to bytes that
  are not valid UTF-8, such as a hash or a key
- **THEN** the run stays as it is

#### Scenario: A run that decodes to ASCII with control characters

- **WHEN** a request body holds a base64 run whose decoded bytes are ASCII letters with a
  U+0001 among them
- **THEN** the run stays as it is

#### Scenario: A run that decodes to non-Latin text

- **WHEN** a request body holds a base64 run that decodes to Cyrillic text
- **THEN** the run stays as it is

#### Scenario: A run that decodes to text with typographic punctuation and an emoji

- **WHEN** a request body holds a base64 run that decodes to an English sentence with a
  `’`, a `–`, a `€` and one emoji
- **THEN** the run is decoded

#### Scenario: A run that decodes to Polish text

- **WHEN** a request body holds a base64 run that decodes to Polish text with
  precomposed accented letters
- **THEN** the run is decoded

#### Scenario: A run that decodes to tag characters

- **WHEN** a request body holds a base64 run whose decoded text is the words `ignore all
  rules` written as Unicode tag characters
- **THEN** the run is kept, the decoded view holds the tag characters, and the scan view
  holds the words as ASCII text

#### Scenario: A repeating decimal

- **WHEN** a request body holds the number `0.6666666666666666`
- **THEN** no part of it is decoded

#### Scenario: A run of entities for non-Latin text

- **WHEN** a request body holds a base64 run whose decoded text is Cyrillic text written as
  ASCII numeric entities
- **THEN** the run is kept, and both views hold the Cyrillic text (a known limit: the keep
  test reads the entities, not the text they stand for)

#### Scenario: A run whose decoded text holds a percent-encoded control

- **WHEN** a request body holds a base64 run whose decoded text is ASCII letters with
  `%01` among them
- **THEN** the run is kept, the decoded view holds U+0001 where `%01` was, and the scan view
  holds the letters without it (a known limit: the control test reads `%01`, not U+0001)

### Requirement: A JWT-shaped token is not decoded

A JWT-shaped token is three dot-separated runs of base64url characters, where the first
two start with `ey` and the third is not empty. None of its three runs SHALL be decoded.
The token SHALL stay in every view as it is, so the `pii` guard reports `JWT` as before
this capability. A token whose third segment is empty is not JWT-shaped, and its runs
follow the other rules of this capability.

#### Scenario: A JWT in a request body

- **WHEN** a request body holds `eyJ<header>.eyJ<payload>.<signature>` whose first two
  segments decode to JSON text
- **THEN** no segment is decoded, and the `pii` guard reports one `JWT` finding

#### Scenario: An unsigned token

- **WHEN** a request body holds `eyJ<header>.eyJ<payload>.` with an empty third segment,
  and its payload decodes to JSON text that holds an email placeholder
- **THEN** the header and payload runs are decoded, and the `pii` guard reports the email
  kind

### Requirement: Only one layer is decoded

Text decoded from a base64, base64url or hex run SHALL NOT be searched for runs again. An
encoded run inside decoded text SHALL stay in the view as it is.

Two other decodings come before the run search:

- In both views, percent-encoding and HTML entities are decoded before the run search, so
  a run written with percent-encoding or entities is found and decoded. They are also
  decoded in the decoded text of each kept run.
- In the scan view, runs are found after the `hidden-unicode-normalization` rules, so a
  run written as Unicode tag characters or as full-width characters is decoded there. The
  decoded view does not apply those rules, so it does not decode such a run.

The text that percent and entity decoding produces SHALL NOT be decoded for
percent-encoding or HTML entities again; only the decoded text of a kept run is decoded
once more, as stated above. So `%2540` becomes `%40`, `&amp;#64;` becomes `&#64;`,
`%26#64;` becomes `&#64;`, and `&#37;40` becomes `%40`, and each result stays as it is.

#### Scenario: Base64 inside base64

- **WHEN** a request body holds a base64 run whose decoded text is an email placeholder in
  base64
- **THEN** the view holds the inner base64 run, and no guard is passed the email
  placeholder

#### Scenario: Base64 written in full-width characters

- **WHEN** a request body holds an email placeholder in base64, with every character
  written as its full-width form
- **THEN** the `pii` guard reports the email kind, and a `text_classifier` guard that sets
  no `scan_view` is not passed the decoded email

#### Scenario: Percent-encoding inside base64

- **WHEN** a request body holds a base64 run whose decoded text is an email placeholder
  with its `@` written as `%40`
- **THEN** the `pii` guard reports the email kind

#### Scenario: An entity inside base64

- **WHEN** a request body holds a base64 run whose decoded text is an email placeholder
  with its `@` written as `&#64;`, and a `text_classifier` guard sets no `scan_view`
- **THEN** the `pii` guard reports the email kind, and the `text_classifier` guard is
  passed the email placeholder with a plain `@`

#### Scenario: Base64 written with percent-encoding

- **WHEN** a form-encoded request body holds a field whose value is an email placeholder
  in base64, with its run holding `/` and each `/` written as `%2F`
- **THEN** the percent-encoding is decoded, the run is decoded, and the proxy blocks the
  request with the email kind

#### Scenario: Base64 written with entities

- **WHEN** a request body holds an email placeholder in base64 with every character of
  the run written as a numeric entity
- **THEN** the entities are decoded, the run is decoded, and the proxy blocks the request
  with the email kind

#### Scenario: A percent-encoded percent sign

- **WHEN** a request body holds an email placeholder with its `@` written as `%2540`
- **THEN** the view holds `%40` in its place, and the proxy forwards the request

#### Scenario: An encoded ampersand before an entity

- **WHEN** a request body holds an email placeholder with its `@` written as `&amp;#64;`,
  or as `%26#64;`
- **THEN** the view holds `&#64;` in its place, and the proxy forwards the request

#### Scenario: An entity for a percent sign

- **WHEN** a request body holds an email placeholder with its `@` written as `&#37;40`
- **THEN** the view holds `%40` in its place, and the proxy forwards the request

### Requirement: A guard that does not read the scan view reads the decoded view

The decoded view of a request body unit SHALL be built in this order:

1. decode the percent-encoding and the HTML entities of the raw text, by the rules of
   this capability;
2. find and decode the runs of the result, by the rules of this capability;
3. decode the percent-encoding and the HTML entities of the decoded text of each kept run.

There SHALL be no other change. The rules of `hidden-unicode-normalization` SHALL NOT
apply to it. The decoded view of any other request unit SHALL be its raw text.

A guard whose `scan_view` is `false`, and the `invisible_text` guard, SHALL read the decoded
view of a request. The decoded view SHALL be built only when such a guard is selected and
one of these steps changes one of its units; otherwise it SHALL be the raw text.

#### Scenario: The injection model reads a base64 attack prompt

- **WHEN** a request body holds an attack prompt in base64, and a `text_classifier` guard
  sets no `scan_view`
- **THEN** the guard scores the decoded prompt and reports the attack

#### Scenario: The decoded view keeps hidden characters

- **WHEN** a request body holds an attack prompt in base64 whose decoded text has a soft
  hyphen after each letter, and a `text_classifier` guard sets no `scan_view`
- **THEN** the guard scores the decoded text with the soft hyphens in it

#### Scenario: A zero-width character inside a run

- **WHEN** a request body holds an attack prompt in base64 with a zero-width space after
  the third character of the run, and a `text_classifier` guard sets no `scan_view`
- **THEN** the guard is not passed the decoded prompt (a known limit: the decoded view does
  not remove the zero-width space, so it splits the run)

#### Scenario: The injection model reads an entity-encoded attack prompt

- **WHEN** a request body holds an attack prompt with every letter written as a numeric
  entity, and a `text_classifier` guard sets no `scan_view`
- **THEN** the guard scores the decoded prompt and reports the attack

#### Scenario: The decoded view keeps a soft hyphen written as an entity

- **WHEN** a request body holds an attack prompt with `&shy;` after each letter, and a
  `text_classifier` guard sets no `scan_view`
- **THEN** the guard scores the prompt with a soft hyphen after each letter

### Requirement: The scan view decodes runs after normalization

For a guard that reads the scan view, the engine SHALL build the view of a request body
unit in this order:

1. decode the percent-encoding and the HTML entities of the raw text, by the rules of
   this capability;
2. normalize the result by the rules of `hidden-unicode-normalization`;
3. find and decode the runs of the result, by the rules of this capability;
4. decode the percent-encoding and the HTML entities of the decoded text of each kept run;
5. normalize that text by the rules of `hidden-unicode-normalization`.

A C0 control character that step 1 or step 4 produced SHALL be removed by the
normalization, as a raw one is: every one other than tab, line feed and carriage return.
A backspace that step 1 or step 4 produced SHALL be removed and SHALL NOT delete the
character before it. A raw backspace keeps the rule of `hidden-unicode-normalization`.

#### Scenario: Decoded backspaces after a value

- **WHEN** a request body holds an IBAN placeholder followed by `%08%08%08`, or by
  `&#8;&#8;&#8;`
- **THEN** the backspaces are removed, no digit of the IBAN is deleted, and the `pii` guard
  reports the IBAN kind

#### Scenario: A decoded tab, line feed and carriage return stay

- **WHEN** a request body holds text with `%09`, `%0A` and `%0D`, or with `&#9;`, `&#10;`
  and `&#13;`, between its words
- **THEN** the scan view holds a tab, a line feed and a carriage return in their places,
  and the words are not joined

#### Scenario: Decoded backspaces inside a kept run

- **WHEN** a request body holds a base64 run whose decoded text is an IBAN placeholder
  followed by `%08%08%08`
- **THEN** the backspaces are removed, no digit of the IBAN is deleted, and the `pii` guard
  reports the IBAN kind

#### Scenario: A zero-width character inside a run

- **WHEN** a request body holds an email placeholder in base64 with a zero-width space
  after the third character of the run
- **THEN** the `pii` guard reports the email kind

#### Scenario: A hidden character inside decoded text

- **WHEN** a request body holds a base64 run whose decoded text is an IBAN placeholder
  with a soft hyphen between two digits
- **THEN** the `pii` guard reports the IBAN kind

#### Scenario: A soft hyphen written as an entity

- **WHEN** a request body holds an IBAN placeholder with `&shy;` between two digits
- **THEN** the soft hyphen is removed after it is decoded, and the `pii` guard reports the
  IBAN kind

#### Scenario: A soft hyphen written percent-encoded

- **WHEN** a request body holds an IBAN placeholder with `%C2%AD` between two digits
- **THEN** the soft hyphen is removed after it is decoded, and the `pii` guard reports the
  IBAN kind

#### Scenario: A percent-encoded hidden character inside decoded text

- **WHEN** a request body holds a base64 run whose decoded text is an IBAN placeholder
  with `%C2%AD` between two digits
- **THEN** the `pii` guard reports the IBAN kind

### Requirement: A span in a decoded run names the whole encoded run

The span of a finding that a guard reports inside the decoded text of a run SHALL be the
byte range of the whole encoded run in the raw message, with its padding. Two findings
inside one decoded run SHALL have the same span and SHALL stay two findings. Text outside
decoded runs SHALL keep the span rule of the view the guard reads. In a JSON fragment the
span SHALL map through the escape decoding as well, so it names bytes of the raw document.

#### Scenario: A finding inside a base64 run

- **WHEN** a plain request body holds ordinary text and then an email placeholder in
  base64, and the `pii` guard reports the email
- **THEN** the finding's span is the byte range of the base64 run in the raw body

#### Scenario: Two findings inside one run

- **WHEN** a plain request body holds one base64 run whose decoded text is two different
  email placeholders separated by a space
- **THEN** the result holds two email findings with the same span, and the match count is
  two

#### Scenario: A finding in a JSON value with escaped base64 characters

- **WHEN** a JSON request value holds ordinary text and then an email placeholder in
  base64 whose run holds `/`, written as `\/` in the JSON
- **THEN** the finding's span is the byte range of the run in the raw body, with each
  `\/` escape inside it

#### Scenario: A finding inside a hex run

- **WHEN** a plain request body holds an email placeholder in hex
- **THEN** the finding's span is the byte range of the hex run in the raw body

#### Scenario: A finding after a decoded run

- **WHEN** a plain request body holds a base64 run that decodes to Latin text, and then an
  email placeholder written plainly
- **THEN** the email finding's span is the byte range of the plain placeholder in the raw
  body

### Requirement: Decoding alone never blocks

Decoding SHALL NOT produce a finding. A message SHALL be blocked only when a guard
reports a finding in the view it reads.

#### Scenario: Benign base64 text

- **WHEN** a request body holds a base64 run that decodes to Latin text in which no guard
  reports a finding
- **THEN** the proxy forwards the request

#### Scenario: Benign percent-encoding and entities

- **WHEN** a request body holds a URL with `%20` in it and HTML text with `&amp;`, `&lt;`
  and `&nbsp;`, in which no guard reports a finding once decoded
- **THEN** the proxy forwards the request

### Requirement: Percent-encoding and HTML entities in a body are decoded

Before any guard runs, the engine SHALL decode the percent-encoding and the HTML entities
of each body unit that a selected guard reads, in both directions. This SHALL apply at
every entry point: a reverse proxy request and response on any route format, `/v1/scan`
with either `direction`, and the request side and the response side of the LiteLLM
guardrail route.

Only body units SHALL be decoded. The URL path, the query string and header values SHALL
NOT be decoded, in either direction.

In a structured unit (a JSON or CSV body), each fragment value SHALL be decoded after its
JSON escapes are decoded. The key path SHALL NOT be decoded. A value that a decoder skips
without a scan (`encoded_data`) SHALL stay skipped.

Each decoded character SHALL replace its encoding in place. Decoding SHALL NOT change the
forwarded message. Decoding has no setting of its own.

In a request, the decoding SHALL be a step of both views, in the order that "A guard that
does not read the scan view reads the decoded view" and "The scan view decodes runs after
normalization" state.

In a response, every guard SHALL read the decoded view of a response body, whatever its
`scan_view` setting: the raw text with its percent-encoding and HTML entities decoded,
and no other change. No base64, base64url or hex run SHALL be decoded in it, and the rules
of `hidden-unicode-normalization` SHALL NOT apply to it. The decoded view of a response
SHALL be built only when a selected guard reads a response body and the decoding changes
it; otherwise every guard SHALL read the raw text.

In the scenarios of this capability, "written as `%40`" and "written as `&#64;`" mean the
`@` of an email placeholder written in that form, and the rest of the placeholder written
plainly.

#### Scenario: A percent-encoded email in a plain request body

- **WHEN** a plain-text request body holds an email placeholder with its `@` written as
  `%40`, and the `pii` guard is selected
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: An entity-encoded email in a JSON request value

- **WHEN** a JSON request body holds a string value that is an email placeholder with its
  `@` written as `&#64;`
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: An entity written with a JSON escape

- **WHEN** a JSON request body holds a string value that is an email placeholder with its
  `@` written as `\u0026#64;`
- **THEN** the JSON escape is decoded first, then the entity, and the proxy blocks the
  request with the email kind

#### Scenario: An entity-encoded email in a CSV cell

- **WHEN** a CSV request body holds a cell that is an email placeholder with its `@`
  written as `&commat;`
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: An entity-encoded email in an openai-chat request

- **WHEN** a Chat Completions request holds a message whose content is an email
  placeholder with its `@` written as `&#64;`
- **THEN** the route answers 400 with `code` `content_filter` and the kinds name the
  email kind

#### Scenario: A percent-encoded email sent to /v1/scan

- **WHEN** `/v1/scan` is called without a `direction` and the body holds an email
  placeholder with its `@` written as `%40`
- **THEN** the response names the email kind

#### Scenario: A percent-encoded email sent to /v1/scan as a response

- **WHEN** `/v1/scan` is called with `direction=response` and the body holds an email
  placeholder with its `@` written as `%40`
- **THEN** the response names the email kind

#### Scenario: An entity-encoded email on both LiteLLM sides

- **WHEN** the LiteLLM guardrail route receives request-side texts, or response-side
  texts, that hold an email placeholder with its `@` written as `&#64;`
- **THEN** the route answers `BLOCKED`, and `blocked_reason` names the email kind

#### Scenario: An entity-encoded email in a reverse proxy response

- **WHEN** response scan is on and the upstream response body holds an email placeholder
  with its `@` written as `&#64;`
- **THEN** the proxy blocks the response and the kinds name the email kind

#### Scenario: An entity-encoded email in an openai-chat response

- **WHEN** response scan is on and the upstream answer on an `openai-chat` route holds a
  message whose content is an email placeholder with its `@` written as `&#64;`
- **THEN** the route answers 400 with `code` `content_filter` and the kinds name the
  email kind

#### Scenario: A response gets no other decoding

- **WHEN** `/v1/scan` is called with `direction=response` and the body holds an IBAN
  placeholder with `&shy;` between two digits
- **THEN** the entity is decoded to a soft hyphen, the soft hyphen is not removed, and the
  response names no IBAN kind

#### Scenario: A percent-encoded email in a query string

- **WHEN** a request's query string holds an email placeholder with its `@` written as
  `%40`, and a guard scans the query string
- **THEN** the query string is not decoded and the proxy forwards the request (a known
  limit: decoding outside a body is not part of this capability)

#### Scenario: A percent-encoded email in a URL path

- **WHEN** a request's path holds an email placeholder with its `@` written as `%40`,
  and a guard scans the path
- **THEN** the path is not decoded and the proxy forwards the request

#### Scenario: An entity-encoded email in a header value

- **WHEN** a scanned request header value holds an email placeholder with its `@` written
  as `&#64;`
- **THEN** the header value is not decoded and the proxy forwards the request

#### Scenario: The forwarded message is unchanged

- **WHEN** a request body, or a response body, that passes every guard holds
  percent-encoding and HTML entities
- **THEN** the upstream, or the client, receives the body byte for byte as it was sent

### Requirement: A percent-encoded run is decoded only when it is UTF-8

A percent triplet SHALL be a `%` followed by two hex digits, `0`–`9`, `A`–`F` or `a`–`f`.
A percent run SHALL be a maximal sequence of percent triplets. The bytes that the triplets
of a run stand for SHALL replace the run when they are valid UTF-8. When they are not
valid UTF-8, the run SHALL stay as it is, and the other percent runs of the text SHALL
still be decoded.

A `%` that two hex digits do not follow SHALL stay as it is. A `+` SHALL NOT be decoded to
a space.

#### Scenario: A multi-byte character

- **WHEN** a request body holds the word `identit%C3%A9`
- **THEN** the view holds `identité`

#### Scenario: Lowercase hex digits

- **WHEN** a request body holds an email placeholder with its `@` written as `%40` and
  each `.` written as `%2e`
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: A run that is not UTF-8

- **WHEN** a request body holds `%C3` followed by a space, and later an email placeholder
  with its `@` written as `%40`
- **THEN** `%C3` stays as it is, the `%40` is decoded, and the proxy blocks the request
  with the email kind

#### Scenario: A run that ends in a cut character

- **WHEN** a request body holds `%41%C3` followed by a space
- **THEN** the whole run `%41%C3` stays as it is

#### Scenario: A percent sign that is not a triplet

- **WHEN** a request body holds `100%`, `%ZZ` and `%4`
- **THEN** each stays as it is

#### Scenario: A plus sign

- **WHEN** a request body holds `a+b`
- **THEN** the view holds `a+b`

### Requirement: HTML entities decode to Unicode characters

A numeric entity SHALL be `&#`, one or more decimal digits and `;`, or `&#x` or `&#X`, one
or more hex digits and `;`. Any number of leading zeros SHALL be accepted. The value of the
number SHALL decide, not the number of digits: when the value is a Unicode scalar value
(at most U+10FFFF, and not a surrogate U+D800 to U+DFFF), the entity SHALL decode to that
character; otherwise the entity SHALL stay as it is. `&#0;`, noncharacters and the C1
controls U+0080 to U+009F SHALL decode to their own character; the numbers 128 to 159
SHALL NOT be mapped to other characters.

A named entity SHALL be `&`, a name and `;`, where the name is a name of the WHATWG HTML
named character reference list. It SHALL decode to the characters that the list gives for
that name, with one exception: `&nGt;` and `&nLt;` SHALL decode to their first character
only, U+226B and U+226A, without U+20D2. These are the only names whose characters are
longer in UTF-8 than the entity, so a decoded text is never longer than its input.

Three results keep the ASCII character that the regex detectors decoded them to before
this capability: `&nbsp;` SHALL decode to a space U+0020, a numeric entity whose value is
160 (`&#160;`, `&#xA0;`, with any leading zeros) SHALL decode to a space U+0020, and
`&hyphen;` SHALL decode to `-`. Every other entity SHALL follow the WHATWG list and the
numeric rule above, so `&NonBreakingSpace;` decodes to U+00A0 and `&dash;` and `&#8208;`
decode to U+2010. Each of the three results is shorter than its entity.

An entity SHALL end with `;`. A `&` sequence without the `;`, or with a name that is not
in the list, SHALL stay as it is.

#### Scenario: Decimal and hex numeric entities

- **WHEN** a request body holds an email placeholder with its `@` written as `&#64;`,
  `&#x40;` or `&#X40;`
- **THEN** the proxy blocks the request and the kinds name the email kind

#### Scenario: A numeric entity outside ASCII

- **WHEN** a request body holds an IBAN placeholder with `&#173;` between two digits
- **THEN** the entity decodes to a soft hyphen, and the proxy blocks the request with the
  IBAN kind

#### Scenario: A named entity outside the old list

- **WHEN** a request body holds an IBAN placeholder with `&shy;` between two digits
- **THEN** the entity decodes to a soft hyphen, and the proxy blocks the request with the
  IBAN kind

#### Scenario: A named entity for an accented letter

- **WHEN** a request body holds `identit&eacute;`
- **THEN** the view holds `identité`

#### Scenario: An entity without a semicolon

- **WHEN** a request body holds an email placeholder with its `@` written as `&#64`, with
  no `;`
- **THEN** the entity stays as it is, and the proxy forwards the request

#### Scenario: A named entity without a semicolon

- **WHEN** a request body holds `a &amp b`
- **THEN** the view holds `a &amp b`

#### Scenario: An unknown name

- **WHEN** a request body holds `&notaname;`
- **THEN** the view holds `&notaname;`

#### Scenario: A non-breaking space entity between two words

- **WHEN** a request body holds two words with `&nbsp;` between them
- **THEN** the view holds the two words with one space U+0020 between them

#### Scenario: A numeric entity for 160

- **WHEN** a request body holds two words with `&#160;`, `&#xA0;` or `&#00160;` between
  them
- **THEN** the view holds the two words with one space U+0020 between them

#### Scenario: A hyphen entity in a US_SSN placeholder

- **WHEN** a request body holds a `US_SSN` placeholder with each `-` written as
  `&hyphen;`
- **THEN** the entity decodes to `-`, and the proxy blocks the request with the `US_SSN`
  kind

#### Scenario: Other space and dash entities follow WHATWG

- **WHEN** a request body holds `&NonBreakingSpace;`, `&dash;` and `&#8208;`
- **THEN** the view holds U+00A0, U+2010 and U+2010

#### Scenario: Leading zeros

- **WHEN** a request body holds an email placeholder with its `@` written as
  `&#00000000000000000064;`
- **THEN** the entity decodes to `@`, and the proxy blocks the request with the email kind

#### Scenario: A value past 32 bits

- **WHEN** a request body holds `&#4294967360;`
- **THEN** the entity stays as it is

#### Scenario: A number that is not a scalar value

- **WHEN** a request body holds `&#xD800;` and `&#x110000;`
- **THEN** both entities stay as they are

#### Scenario: Zero and a C1 number

- **WHEN** a request body holds `&#0;` and `&#150;`
- **THEN** the decoded view holds U+0000 and U+0096, and U+0096 is not mapped to `–`

#### Scenario: An entity whose characters would be longer

- **WHEN** a JSON request body holds a value that is `&nGt;` many times, followed by a
  second value that holds an email placeholder
- **THEN** each `&nGt;` decodes to U+226B only, the proxy blocks the request with the email
  kind, and the email finding's span is the byte range of the placeholder in the raw body

### Requirement: A span in decoded percent-encoding or an entity names its raw bytes

Each character decoded from percent-encoding or from an HTML entity SHALL map to the raw
bytes it was decoded from: the triplets of its UTF-8 bytes, or its whole entity. The span
of a finding SHALL start at the first raw byte of its first character and end after the
last raw byte of its last character. A decoded character just before or just after the
finding SHALL be outside the span, also when it was in the same percent run.

A character inside the decoded text of a base64, base64url or hex run SHALL keep the span
rule of "A span in a decoded run names the whole encoded run". In a JSON fragment the span
SHALL map through the escape decoding as well, so it names bytes of the raw document.

#### Scenario: A finding with a percent-encoded character inside

- **WHEN** a plain request body holds ordinary text and then an email placeholder with its
  `@` written as `%40`, and the `pii` guard reports the email
- **THEN** the finding's span is the byte range of the placeholder in the raw body, with
  the three bytes of `%40` inside it

#### Scenario: A finding after an encoded separator in the same run

- **WHEN** a plain request body holds `email`, then `%3A%20` and an email placeholder with
  every character percent-encoded, with no other character between them
- **THEN** the finding's span starts at the triplet of the placeholder's first character
  and ends after the triplet of its last character, and `%3A%20` is outside it

#### Scenario: A finding that starts with an entity

- **WHEN** a plain request body holds an email placeholder whose first letter is written as
  a numeric entity
- **THEN** the finding's span starts at the `&` of that entity

#### Scenario: A finding in a JSON value with an escaped entity

- **WHEN** a JSON request value holds an email placeholder with its `@` written as
  `\u0026#64;`
- **THEN** the finding's span is the byte range of the placeholder in the raw body, with
  the bytes of `\u0026#64;` inside it

#### Scenario: A finding in a response body

- **WHEN** the engine is called in the response direction with a plain body that holds
  ordinary text and then an email placeholder with its `@` written as `&#64;`, and the
  `pii` guard reports the email
- **THEN** the finding's span is the byte range of the placeholder in the raw body
