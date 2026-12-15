## Purpose

States how a guard is declared, enabled, given a scan surface, and selected per route,
and how configuration distinguishes a guard that ships with Voidwall from one an
operator configures.

## Requirements

### Requirement: A built-in guard is declared in its own section

A guard that ships with Voidwall SHALL be declared under `[builtin_guards.<name>]`,
where `<name>` is drawn from a fixed set the build defines. `pii`, `hidden_context` and
`invisible_text` SHALL be the only names in that set. A built-in guard SHALL NOT carry a
`type` field: its section key identifies it.

A built-in guard SHALL be a singleton. The section shape SHALL admit one instance per
name, so two instances of one built-in guard SHALL NOT be expressible.

#### Scenario: The built-in PII guard is declared

- **WHEN** the config holds a `[builtin_guards.pii]` table
- **THEN** the proxy builds the regex PII guard from it

#### Scenario: The built-in hidden context guard is declared

- **WHEN** the config holds a `[builtin_guards.hidden_context]` table with one marker
- **THEN** the proxy builds the `hidden_context` guard from it

#### Scenario: The built-in invisible text guard is declared

- **WHEN** the config holds an empty `[builtin_guards.invisible_text]` table
- **THEN** the proxy builds the `invisible_text` guard from it

#### Scenario: An unknown built-in name

- **WHEN** the config holds a `[builtin_guards.jailbreak]` table
- **THEN** validation fails naming the unknown built-in guard

#### Scenario: A built-in guard carries a type field

- **WHEN** `[builtin_guards.pii]` sets `type`
- **THEN** the schema rejects the file

### Requirement: A built-in guard section is enabled unless it says otherwise

`enabled` SHALL default to true when the guard's section is present. `enabled = false`
SHALL build no guard and SHALL load none of its resources. An absent section SHALL build
no guard.

An operator who writes a guard section therefore gets a guard that runs. Disabling one
SHALL be explicit.

#### Scenario: Section present without the enabled key

- **WHEN** `[builtin_guards.pii]` names countries and languages but omits `enabled`
- **THEN** the guard is built and inspects traffic

#### Scenario: Section present and disabled

- **WHEN** `[builtin_guards.pii]` sets `enabled = false`
- **THEN** no scanner thread starts and no gazetteer is loaded

#### Scenario: Section absent

- **WHEN** the config holds no `[builtin_guards.pii]` table
- **THEN** no PII guard is built

### Requirement: Built-in guard names are reserved

A name in the built-in set SHALL NOT be taken by a configured guard. Validation SHALL
reject a collision, naming the reserved name, so that one flat name space identifies
every guard a route can select.

#### Scenario: A configured guard takes a reserved name

- **WHEN** the config declares a guard named `pii` outside `[builtin_guards]`
- **THEN** validation fails naming `pii` as reserved

### Requirement: A guard declares its scan surface

Each guard except `hidden_context` and `invisible_text` SHALL carry a `surface` table
holding `url_path`, `query_params`, `body`, and `headers`. The surface SHALL be the
configuration form of the guard's declared interest: the engine SHALL pass a guard only
the units its surface admits.

The surface SHALL be per guard, not global. A unit kind no enabled guard admits SHALL
NOT be built. A built-in guard's surface SHALL default `url_path`, `query_params`, `body`,
and `headers` to true.

`headers` SHALL be a boolean and SHALL NOT be a list of header names. Which header values a
message is decoded into is a property of the traffic rather than of a detector, so the set
SHALL be declared per route — see "A route names the headers it exposes to detection". The
guard's boolean SHALL decide only whether that guard sees the header units the route built.

A surface that disables every target SHALL fail validation, because it describes a guard
that can never be called.

The `hidden_context` guard's interest SHALL be fixed to the response body. Its section
SHALL NOT accept a `surface` key.

The `invisible_text` guard's interest SHALL be fixed to every unit kind of a request: the
URL path, the query string, the body, and every header value the route named. Its section
SHALL NOT accept a `surface` key. A route that selects it therefore builds every one of
these units for a request.

#### Scenario: Default surface

- **WHEN** a built-in guard section omits `surface`
- **THEN** the guard inspects the URL path, the query string, the body, and every header
  value the route named

#### Scenario: A target is disabled for one guard

- **WHEN** a guard sets `surface.body = false`
- **THEN** that guard is not called with the body unit

#### Scenario: One guard declines header units and another admits them

- **WHEN** a route names a header, one selected guard sets `surface.headers = false`, and
  another selected guard admits them
- **THEN** that header value is decoded into a unit, the admitting guard is called with
  it, and the declining guard is not

#### Scenario: Every selected guard declines header units

- **WHEN** a route names a header and every guard it selected sets
  `surface.headers = false`
- **THEN** that header value is never decoded into a unit, because a unit kind no
  selected guard admits is not built

#### Scenario: The invisible text guard admits header units

- **WHEN** a route names a header, selects `invisible_text`, and every other guard it
  selected sets `surface.headers = false`
- **THEN** that header value is decoded into a unit on a request, and only the
  `invisible_text` guard is called with it

#### Scenario: The surface names a header

- **WHEN** a guard sets `surface.headers` to a list of header names
- **THEN** the schema rejects the file

#### Scenario: Every target is disabled

- **WHEN** a guard disables `url_path`, `query_params`, `body`, and `headers`
- **THEN** validation fails naming the guard

#### Scenario: The hidden context guard sets a surface

- **WHEN** `[builtin_guards.hidden_context]` sets `surface`
- **THEN** the schema rejects the file

#### Scenario: The invisible text guard sets a surface

- **WHEN** `[builtin_guards.invisible_text]` sets `surface`
- **THEN** the schema rejects the file

### Requirement: A route names the headers it exposes to detection

A reverse proxy route MAY carry `headers`, a list of header names, defaulting to empty.
A named header's value SHALL be decoded into a unit in both directions, and every guard
selected for that route SHALL see it. A header the route does not name SHALL NOT be
decoded into a unit at all.

The list SHALL belong to the route and SHALL NOT be set per guard or globally, so one
place answers which of a route's headers detection reads.

#### Scenario: Route names a header

- **WHEN** a route sets `headers = ["authorization"]` and a request carries that header
- **THEN** that header value is scanned and no other header is

#### Scenario: Route names no header

- **WHEN** a route declares no `headers` key
- **THEN** no header unit is built for that route

#### Scenario: A route that selects no guard names headers

- **WHEN** a route sets `guards = []` and names a header
- **THEN** no guard runs, so the header value is not inspected

### Requirement: A route selects guards by name

A reverse proxy route MAY carry `guards`, a list of guard names. The named guards SHALL
run for that route and no other guard SHALL. A route without `guards` SHALL use every
enabled guard. `guards = []` SHALL select none, which SHALL leave that route's traffic
uninspected.

A name in `guards` that matches no enabled guard SHALL fail validation.

#### Scenario: Route names a guard

- **WHEN** a route sets `guards = ["pii"]`
- **THEN** the PII guard runs for that route

#### Scenario: Route omits the list

- **WHEN** a route declares no `guards` key
- **THEN** every enabled guard runs for that route

#### Scenario: Route opts out

- **WHEN** a route sets `guards = []`
- **THEN** no guard runs and the message is forwarded uninspected

#### Scenario: Route names an unknown guard

- **WHEN** a route sets `guards = ["injection"]` and no such guard is enabled
- **THEN** validation fails naming the unknown guard

### Requirement: No enabled guard warns rather than stops the start

When configuration enables no guard, the proxy SHALL log one warning at startup and
SHALL continue. It SHALL NOT refuse to start. This matches the modes, where a config
that enables nothing starts and serves nothing.

#### Scenario: Every guard is disabled

- **WHEN** the config enables a proxy mode and no guard
- **THEN** the proxy starts, logs a warning that no guard is enabled, and forwards
  traffic uninspected

### Requirement: Countries without International warn rather than stop the start

When the `pii` guard is enabled, `builtin_guards.pii.countries` lists at least one
country but not `International`, and `detect` is not set, the proxy SHALL log one
warning at startup and SHALL continue. The warning SHALL name, once each and in sorted
order:

- every built-in kind whose country is `International`, except a kind that `ignore`
  lists and except `CUSTOM`;
- the label of every `[[builtin_guards.pii.custom]]` entry whose `country` is
  `International`.

The proxy SHALL NOT log the warning when `countries` is empty or absent, when it lists
`International`, when `detect` is set, when the `pii` guard is disabled, or when the
warning would name nothing. Validate mode SHALL NOT log it.

#### Scenario: Countries omit International

- **WHEN** the `pii` guard sets `countries = ["Us"]`
- **THEN** the proxy starts and logs one warning that names `EMAIL`, `CREDIT_CARD`,
  `IBAN`, and `IP_ADDRESS`, and does not name `US_SSN` or `CUSTOM`

#### Scenario: An ignored kind is not named

- **WHEN** the `pii` guard sets `countries = ["Us"]` and `ignore = ["Email"]`
- **THEN** the warning does not name `EMAIL` and names `IBAN`

#### Scenario: A custom rule of International is named

- **WHEN** the `pii` guard sets `countries = ["Us"]`, one custom rule has no `country`,
  and another sets `country = "Us"`
- **THEN** the warning names the first rule's label and not the second one's

#### Scenario: Every country is selected

- **WHEN** the `pii` guard omits `countries` or sets `countries = []`
- **THEN** the proxy logs no such warning

#### Scenario: International is listed

- **WHEN** the `pii` guard sets `countries = ["International", "Us"]`
- **THEN** the proxy logs no such warning

#### Scenario: detect names the kinds

- **WHEN** the `pii` guard sets `countries = ["Us"]` and `detect = ["UsSsn"]`
- **THEN** the proxy logs no such warning

#### Scenario: The guard is disabled

- **WHEN** the `pii` section sets `countries = ["Us"]` and `enabled = false`
- **THEN** the proxy logs no such warning

#### Scenario: Validate mode

- **WHEN** the proxy runs `--validate` on a config whose `pii` guard sets
  `countries = ["Us"]`
- **THEN** it prints the success line and logs no such warning

### Requirement: A model-backed guard is declared in its own named section

A guard an operator configures SHALL be declared under `[guards.<name>]`, where `<name>`
is operator-supplied. The section SHALL carry everything one guard needs to run one model:
`adapter`, `model_path`, `tokenizer_path`, `max_tokens`, `labels`, and `thresholds`. It
MAY carry `threads`, `intra_op_threads`, `overlap_tokens`, `class`, and, for `token_classifier`, `validate_as`.
A `token_classifier` section SHALL carry `config_path`, the model's `config.json`; a
`text_classifier` section SHALL NOT carry `config_path`.

There SHALL be no separate model section and no model reference. One guard SHALL own one
model, so two guards SHALL NOT be able to name one configured model.

`max_tokens` SHALL be the longest input the adapter feeds the model, and SHALL be at
least 10. A window smaller than that holds the adapter's special tokens and little else,
so it describes a guard configured to judge nothing. An input past `max_tokens` SHALL be
split into overlapping windows, as the `model-runtime` capability states.

`adapter` SHALL name a code path the build ships. It SHALL own the runtime, the
preprocessing behaviour, the tensor contract, the output interpretation, and whether the
guard's findings carry spans. Configuration SHALL NOT name a runtime and SHALL NOT
override an adapter's contract.

#### Scenario: A model guard is declared

- **WHEN** the config holds a `[guards.injection]` table naming an adapter, a model path,
  a tokenizer path, `max_tokens`, `labels`, and thresholds
- **THEN** the file loads and the guard is known by the name `injection`

#### Scenario: The token window is too small to judge anything

- **WHEN** a guard sets `max_tokens` below 10
- **THEN** validation fails naming the guard and the minimum

#### Scenario: Two guards name the same artifacts

- **WHEN** two `[guards.<name>]` sections carry the same `model_path`
- **THEN** the file loads, because each guard owns its own model and loading the artifacts
  twice is the operator's choice

#### Scenario: A model guard names a runtime

- **WHEN** a `[guards.<name>]` section sets `runtime`
- **THEN** the schema rejects the file

#### Scenario: A token classifier omits its config

- **WHEN** a `token_classifier` guard sets no `config_path`
- **THEN** validation fails naming the guard and `config_path`

#### Scenario: A text classifier names a config

- **WHEN** a `text_classifier` guard sets `config_path`
- **THEN** validation fails naming the guard and `config_path`

### Requirement: A threshold is required for every kind that reports

`thresholds` SHALL map a finding kind to the minimum score a detection must reach before
it becomes a finding. A threshold SHALL have no default, because the build has no
evaluated number for an arbitrary model.

A kind listed in `labels` and absent from `thresholds` SHALL produce no finding. That
absence SHALL be the only way configuration disables a kind the model emits.

A `thresholds` key absent from `labels` SHALL fail validation, so a misspelled kind is an
error rather than a silently disabled one.

#### Scenario: A label carries a threshold

- **WHEN** a guard lists `PROMPT_INJECTION` in `labels` and sets its threshold to 0.90
- **THEN** a detection scoring at or above 0.90 becomes a finding of that kind

#### Scenario: A label carries no threshold

- **WHEN** a guard lists `HATE_SPEECH` in `labels` and sets no threshold for it
- **THEN** that guard reports no `HATE_SPEECH` finding

#### Scenario: A threshold names an undeclared kind

- **WHEN** a guard sets a threshold for a kind absent from `labels`
- **THEN** validation fails naming the kind

### Requirement: A model guard's surface defaults to the body alone

A `[guards.<name>]` section's `surface` SHALL default `body` to true and SHALL default
`url_path`, `query_params`, and `headers` to false. Each unit a model guard admits SHALL
cost one model execution, so a default that admits the path and the query would turn one
message into three.

This default SHALL be separate from the built-in guard default. A partially written model
guard surface SHALL take the model guard defaults for the keys it omits.

#### Scenario: A model guard omits its surface

- **WHEN** a `[guards.<name>]` section declares no `surface`
- **THEN** that guard sees the body and no other unit

#### Scenario: A model guard names one extra target

- **WHEN** a model guard sets `surface.url_path = true` and sets no other surface key
- **THEN** that guard sees the body and the URL path, and does not see the query string or
  any header value

### Requirement: A guard name is operator-supplied and bounded by configuration

A guard SHALL carry a name that configuration supplies rather than a fixed string the
build defines. The set of guard names SHALL be fixed when configuration is loaded, so
it SHALL NOT grow with traffic.

A guard name SHALL NOT be derived from a request, a response, or any detected value.

A guard name SHALL be ASCII, SHALL hold only the characters `a-z`, `A-Z`, `0-9`, `_`, and
`-`, SHALL NOT be empty, and SHALL NOT exceed 64 characters. The name reaches finding
records and may reach a metric label, so its shape SHALL be bounded as well as its set.

#### Scenario: A finding names its guard

- **WHEN** a guard reports a finding
- **THEN** the finding names the guard by its configured name

#### Scenario: A guard name never comes from traffic

- **WHEN** the proxy scans a message
- **THEN** no guard name is taken from the message, its headers, or a matched value

#### Scenario: A guard name holds a character outside the set

- **WHEN** the config declares a guard named `injection.v2`
- **THEN** validation fails naming the guard

#### Scenario: A guard name is too long

- **WHEN** the config declares a guard whose name exceeds 64 characters
- **THEN** validation fails naming the limit

### Requirement: Labels name the finding kinds a guard reports

`labels` SHALL declare every finding kind the guard can report.

For `text_classifier`, `labels` SHALL hold exactly one entry. That entry SHALL name class
1 of the model's two outputs, the class whose `softmax` score the adapter reports. It
SHALL NOT name output position 0.

For `token_classifier`, `labels` SHALL hold the entity types of the model that the guard
reports, under the model's own type names. A span of a type absent from `labels` SHALL give
no finding.

A label SHALL NOT be checked against a vocabulary of finding kinds, nor against the types a
model's `config.json` declares. The build has no closed set of kinds, so a label is
whatever the operator writes.

`labels` SHALL NOT be empty, because a guard that declares no label can report nothing.
Its entries SHALL be distinct.

#### Scenario: A text classifier declares its kind

- **WHEN** a `text_classifier` guard sets `labels = ["PROMPT_INJECTION"]`
- **THEN** the file loads, and a finding of that guard is of kind `PROMPT_INJECTION`,
  scored from class 1

#### Scenario: A multi-capability guard declares two kinds

- **WHEN** a `text_classifier` guard sets `labels = ["PROMPT_INJECTION", "HATE_SPEECH"]`
- **THEN** validation fails naming the guard and stating that `text_classifier` takes
  exactly one label, because no built adapter reports two kinds

#### Scenario: A token classifier declares several kinds

- **WHEN** a `token_classifier` guard sets `labels = ["PERSON_NAME", "PHONE_NUMBER"]`
- **THEN** the file loads, and the guard reports spans of those two types only

#### Scenario: A label names a kind the build has never heard of

- **WHEN** a guard lists a label matching no kind any shipped detector reports
- **THEN** the file loads, because the build has no closed set to check it against

#### Scenario: A token classifier label the model does not have

- **WHEN** a `token_classifier` guard lists a label that no entry of the model's `id2label`
  carries
- **THEN** the guard loads and reports nothing of that label

#### Scenario: The labels list is empty

- **WHEN** a guard sets `labels = []`
- **THEN** validation fails naming the guard

#### Scenario: A label is listed twice

- **WHEN** a guard sets `labels = ["PROMPT_INJECTION", "PROMPT_INJECTION"]`
- **THEN** validation fails naming the guard and the repeated label

### Requirement: A configured model guard runs

Each valid `[guards.<name>]` section SHALL build one model guard at startup. The guard
SHALL load its model before the proxy serves traffic, and SHALL inspect every unit its
surface admits on every route that selects it.

#### Scenario: A route selects a model guard

- **WHEN** a route sets `guards = ["pii", "injection"]`, `injection` is a configured model
  guard, and a request body scores at or above its threshold
- **THEN** the proxy answers 403 naming the guard's kind

#### Scenario: A route omits the guard list

- **WHEN** a route declares no `guards` key and a model guard is configured
- **THEN** that model guard inspects the route's traffic

### Requirement: A model guard reports one finding per unit and kind

A `text_classifier` guard SHALL score each unit it is given. When a unit's score is at or
above the threshold of the guard's label, the guard SHALL report exactly one finding of that
kind for that unit. The finding SHALL carry no span and SHALL carry the unit score as its
confidence. A unit scoring below the threshold SHALL give no finding.

A `token_classifier` guard SHALL report one finding for each span whose type is in `labels`,
whose label has a threshold, whose confidence is at or above that threshold, and that passes
the label's `validate_as` when it has one. The finding SHALL carry the span as a byte range
of the unit, and the span's confidence. A threshold of 0 SHALL let every span of its label
through.

#### Scenario: A unit scores above the threshold

- **WHEN** a guard's threshold is 0.90 and a unit scores 0.97
- **THEN** the guard reports one finding of its kind for that unit, with no span

#### Scenario: A unit scores exactly the threshold

- **WHEN** a guard's threshold is 0.90 and a unit scores 0.90
- **THEN** the guard reports one finding

#### Scenario: Two units score above the threshold

- **WHEN** a guard sets `surface.url_path = true`, and the body and the URL path of one
  request each score above the threshold
- **THEN** the guard reports two findings, one per unit

#### Scenario: A unit scores below the threshold

- **WHEN** a guard's threshold is 0.90 and a unit scores 0.40
- **THEN** the guard reports no finding for that unit

#### Scenario: A token classifier finds two values

- **WHEN** a `token_classifier` guard with thresholds of 0.4 decodes two spans of reported
  types in one unit, with confidences 0.8 and 0.5
- **THEN** the guard reports two findings, each with its span and confidence

#### Scenario: A span below its label's threshold

- **WHEN** a `token_classifier` guard's `PERSON_NAME` threshold is 0.4 and a `PERSON_NAME`
  span has confidence 0.3
- **THEN** the guard reports no finding for that span

#### Scenario: A threshold of zero

- **WHEN** a `token_classifier` guard sets the threshold of `IP_ADDRESS` to 0.0
- **THEN** every `IP_ADDRESS` span the decoder returns becomes a finding, unless its
  `validate_as` drops it

### Requirement: A model guard scores the text of a unit

A model guard SHALL score one text per unit. For a plain-text unit, the text SHALL be the
unit's bytes decoded as UTF-8, with every invalid byte sequence replaced by U+FFFD. For a
unit parsed into fragments (a JSON body), the text SHALL be the fragments' decoded values
in document order, joined with a newline; keys SHALL NOT be part of it.

In the request direction, when the guard reads the scan view (`scan_view`, see "A guard
chooses the scan view or the decoded view"), the bytes of a plain-text unit and the values
of a fragment SHALL be those of the scan view that the `hidden-unicode-normalization`
capability builds. Otherwise they SHALL be those of the decoded view that the
`encoded-content-decoding` capability builds. In the response direction they SHALL be
those of the decoded view of a response that the `encoded-content-decoding` capability
builds: the raw text, with the percent-encoding and the HTML entities of a body decoded.

The span of a `token_classifier` finding SHALL name the unit's bytes:
- in a plain-text unit, the byte range the span's characters were decoded from; a
  U+FFFD maps to the invalid bytes it replaced;
- in a unit parsed into fragments, the document-absolute byte range that the span's
  characters were decoded from inside one fragment value; a character from an escape
  sequence maps to the whole sequence.

When the guard reads the scan view, the span SHALL name bytes of the raw unit, by the
span rule of `hidden-unicode-normalization`. When it reads the decoded view, of a request
or of a response, the span SHALL name bytes of the raw unit, by the span rule of
`encoded-content-decoding`.

The newline that joins two fragments SHALL be a boundary no span crosses: words on its two
sides SHALL NOT merge.

#### Scenario: A plain-text unit holds an invalid byte

- **WHEN** a request body holds an attack prompt and one byte that is not valid UTF-8
- **THEN** the guard scores the decoded text and reports the attack

#### Scenario: A JSON body

- **WHEN** a JSON request body holds an attack prompt as one string value among others
- **THEN** the guard scores the values joined with newlines and reports one finding for
  the body

#### Scenario: An escaped attack prompt in a JSON body

- **WHEN** a JSON request body holds an attack prompt with every character written as a
  `\uXXXX` escape
- **THEN** the guard scores the decoded prompt and reports the attack

#### Scenario: A text classifier reads the raw text by default

- **WHEN** a request body holds an attack prompt with a soft hyphen after each letter,
  and a `text_classifier` guard sets no `scan_view`
- **THEN** the guard scores the text with the soft hyphens in it

#### Scenario: A text classifier reads a base64 prompt by default

- **WHEN** a request body holds an attack prompt in base64, and a `text_classifier` guard
  sets no `scan_view`
- **THEN** the guard scores the decoded prompt and reports the attack

#### Scenario: A text classifier set to read the scan view

- **WHEN** a request body holds an attack prompt with a soft hyphen after each letter,
  and a `text_classifier` guard sets `scan_view = true`
- **THEN** the guard scores the scan view, which holds the prompt without soft hyphens,
  and reports the attack

#### Scenario: A token classifier reads the scan view by default

- **WHEN** a request body holds a name with a soft hyphen between two of its letters,
  and a `token_classifier` guard sets no `scan_view`
- **THEN** the guard scores the scan view and reports the name

#### Scenario: The response direction

- **WHEN** a response body holds a name with a soft hyphen between two of its letters,
  and a `token_classifier` guard sets no `scan_view`
- **THEN** the guard scores the decoded view of the response, which is not normalized, with
  the soft hyphen in it

#### Scenario: A span after an invalid byte

- **WHEN** a plain-text body holds one invalid byte before a value a `token_classifier`
  guard reports
- **THEN** the finding's span is the byte range of that value in the body

#### Scenario: A span in a JSON value

- **WHEN** a JSON body holds a value that a `token_classifier` guard reports, inside its
  second string value
- **THEN** the finding's span is the value's document-absolute byte range in the body

#### Scenario: A span in a JSON value with escaped non-ASCII

- **WHEN** a JSON body holds a name that a `token_classifier` guard reports, with its
  non-ASCII letters written as `\uXXXX` escapes
- **THEN** the guard reports the name, and the finding's span is the byte range of the
  escaped name in the raw body

#### Scenario: A span after removed characters in a request

- **WHEN** a plain-text request body holds soft hyphens, then ordinary text, and then a
  name that a `token_classifier` guard reports through the scan view
- **THEN** the finding's span is the byte range of the name in the raw body

#### Scenario: Two values of one type in neighbouring fragments

- **WHEN** one JSON string ends with a name and the next JSON string starts with a name
- **THEN** the guard reports two spans, one inside each value

#### Scenario: A name written with an entity in a response

- **WHEN** a response body holds a name whose first letter is written as a numeric
  entity, and a `token_classifier` guard sets no `scan_view`
- **THEN** the guard scores the text with the letter decoded and reports the name, and the
  finding's span starts at the `&` of the entity

### Requirement: A model guard runs on its own worker threads

A model guard SHALL run its model on dedicated OS threads, never on the async runtime.
Each thread SHALL own one loaded worker. `threads` SHALL set the number of threads.

When `threads` is absent, the count SHALL be the available parallelism divided by the
number of configured model guards, rounded down, and at least 1. The PII scanner threads
SHALL NOT reduce it.

When the sum of every model guard's thread count is above the available parallelism, the
proxy SHALL log one warning at startup naming the sum and the CPU count, and SHALL
continue.

#### Scenario: Threads are set

- **WHEN** a model guard sets `threads = 3`
- **THEN** that guard loads 3 workers on 3 threads

#### Scenario: Threads are absent with two model guards

- **WHEN** the available parallelism is 8, two model guards are configured, and neither
  sets `threads`
- **THEN** each guard runs 4 threads

#### Scenario: More model guards than CPUs

- **WHEN** the available parallelism is 2, three model guards are configured, and none
  sets `threads`
- **THEN** each guard runs 1 thread, and the proxy logs a warning that the total of 3 is
  above 2 CPUs

#### Scenario: The total is above the CPU count

- **WHEN** the available parallelism is 4 and one model guard sets `threads = 6`
- **THEN** the proxy logs one warning naming 6 and 4, and starts

### Requirement: A model guard sets the overlap between windows

`overlap_tokens` SHALL set how many tokens neighbouring windows of one unit share. When it
is absent, the overlap SHALL be `min(128, max_tokens / 2)`. When it is set, it SHALL be at
most `max_tokens / 2`.

#### Scenario: Overlap is absent

- **WHEN** a model guard with `max_tokens = 512` omits `overlap_tokens`
- **THEN** its windows overlap by 128 tokens

#### Scenario: Overlap is set

- **WHEN** a model guard with `max_tokens = 512` sets `overlap_tokens = 64`
- **THEN** its windows overlap by 64 tokens

### Requirement: A token classifier guard validates a label's spans as PII kinds

`[guards.<name>.validate_as]` SHALL map a label to a list of PII kind names. A span of that
label SHALL pass when the validator of any pattern of any named kind accepts the span's
text, and a span that passes none SHALL give no finding. The span checked SHALL be the
trimmed span. A label absent from `validate_as` SHALL NOT be validated.

Validation SHALL fail at startup, naming the guard, when:
- a `validate_as` key is absent from `labels`;
- a listed name is not a PII kind;
- a listed kind has no validator other than one that accepts every value;
- a list is empty;
- a `text_classifier` guard sets `validate_as`.

A failed validation SHALL NOT log, count, or return the span's text.

#### Scenario: A card number fails its checksum

- **WHEN** a guard sets `validate_as.PAYMENT_CARD = ["CREDIT_CARD"]` and a `PAYMENT_CARD`
  span holds a placeholder number that fails the Luhn check
- **THEN** the guard reports no finding for that span

#### Scenario: A card number passes its checksum

- **WHEN** the same guard decodes a `PAYMENT_CARD` span that passes the Luhn check
- **THEN** the guard reports the finding

#### Scenario: Any listed kind may accept

- **WHEN** a label lists two kinds, and only the second kind's validator accepts a span
- **THEN** the span passes

#### Scenario: A validate_as key is not a label

- **WHEN** a guard sets `validate_as` for a label absent from `labels`
- **THEN** validation fails naming the guard and the label

#### Scenario: An unknown kind

- **WHEN** a guard lists a name that is not a PII kind in `validate_as`
- **THEN** validation fails naming the guard and the name

#### Scenario: A kind that accepts everything

- **WHEN** a guard lists a kind all of whose patterns accept every value
- **THEN** validation fails naming the guard and the kind

#### Scenario: An empty list

- **WHEN** a guard sets a `validate_as` label to `[]`
- **THEN** validation fails naming the guard and the label

### Requirement: A model guard declares its finding class

A `[guards.<name>]` section MAY set `class`. Its only value SHALL be `"pii"`, and any other
value SHALL fail the schema. When `class` is absent, the guard SHALL have no class. The
class SHALL change only which metric families count the guard's findings, as the `metrics`
capability states. It SHALL NOT change detection or the outcome.

#### Scenario: A PII model guard

- **WHEN** a model guard sets `class = "pii"`
- **THEN** the file loads and the guard's findings count in the PII metric families

#### Scenario: An unknown class

- **WHEN** a model guard sets `class = "toxicity"`
- **THEN** the schema rejects the file

#### Scenario: No class

- **WHEN** a model guard sets no `class`
- **THEN** the guard's findings count in no PII metric family

### Requirement: A guard inspects the directions its kind fixes

Each guard SHALL be passed units of the directions it inspects and no other. The `pii`
guard and every model guard SHALL inspect both requests and responses. The
`hidden_context` guard SHALL inspect responses only. The `invisible_text` guard SHALL
inspect requests only. No setting SHALL change a guard's directions.

#### Scenario: A request on a route selecting both built-in guards

- **WHEN** a route selects `pii` and `hidden_context` and a request holds an email
  placeholder and a marker
- **THEN** the `pii` guard is called with the request units, the `hidden_context` guard
  is not called, and the request is blocked with `kinds` `["EMAIL"]`

#### Scenario: A response on the same route

- **WHEN** the upstream response on that route holds a marker and no PII
- **THEN** both guards are called with the response body, and the response is blocked
  with `kinds` `["HIDDEN_CONTEXT"]`

#### Scenario: A response on a route selecting the invisible text guard

- **WHEN** a route selects `invisible_text` and the upstream response holds a tag run
- **THEN** the `invisible_text` guard is not called and the response is forwarded

### Requirement: A guard chooses the scan view or the decoded view

The `[builtin_guards.pii]` section and every `[guards.<name>]` section MAY set
`scan_view`, a boolean. It SHALL decide whether the guard reads a request unit through
the scan view that the `hidden-unicode-normalization` capability builds (`true`) or
through the decoded view that the `encoded-content-decoding` capability builds (`false`).
The defaults SHALL be:

- `true` for the `pii` guard;
- `true` for a model guard with `adapter = "token_classifier"`;
- `false` for a model guard with `adapter = "text_classifier"`.

`scan_view` SHALL change only what the guard reads in the request direction. In the
response direction every guard SHALL read the decoded view of a response that the
`encoded-content-decoding` capability builds, whatever its `scan_view`. It SHALL NOT
change the guard's directions, its surface, or how its findings block. A value that is not
a boolean SHALL fail the schema. The `hidden_context` and `invisible_text` sections SHALL
NOT accept `scan_view`.

#### Scenario: Defaults of the shipped guards

- **WHEN** the config declares the `pii` guard, a `text_classifier` guard and a
  `token_classifier` guard, and none sets `scan_view`
- **THEN** the `pii` guard and the `token_classifier` guard read the scan view of a
  request, and the `text_classifier` guard reads its decoded view

#### Scenario: A text classifier set to read the scan view

- **WHEN** a `text_classifier` guard sets `scan_view = true`
- **THEN** the file loads and the guard reads the scan view of a request

#### Scenario: The pii guard set to read the raw text

- **WHEN** `[builtin_guards.pii]` sets `scan_view = false`
- **THEN** the file loads and the guard reads the decoded view of a request

#### Scenario: The pii guard set to read the decoded view finds base64

- **WHEN** `[builtin_guards.pii]` sets `scan_view = false`, and a request body holds an
  email placeholder in base64
- **THEN** the guard reports the email kind

#### Scenario: A value that is not a boolean

- **WHEN** a model guard sets `scan_view = "yes"`
- **THEN** the schema rejects the file

#### Scenario: The pii guard reads the raw text of a response

- **WHEN** `[builtin_guards.pii]` sets `scan_view = true`, and a response body holds an
  IBAN placeholder with a soft hyphen between two digits
- **THEN** the guard reads the decoded view of the response, which is not normalized, and
  reports no IBAN

#### Scenario: The pii guard reads entities decoded in a response

- **WHEN** `[builtin_guards.pii]` sets `scan_view = true`, or `scan_view = false`, and a
  response body holds an email placeholder with its `@` written as `&#64;`
- **THEN** the guard reports the email kind

#### Scenario: The hidden context guard sets scan_view

- **WHEN** `[builtin_guards.hidden_context]` sets `scan_view = true`
- **THEN** the schema rejects the file

### Requirement: A model guard sets the intra-op threads of its sessions

`intra_op_threads` SHALL set the intra-op thread count of every worker session of the
model guard. It SHALL be an integer of at least 1, with no upper limit; `0` SHALL fail
validation at startup with an error that names the guard and the key.

When `intra_op_threads` is absent, the count SHALL be half the guard's CPU share, rounded
down, and at least 1. The CPU share SHALL be the available parallelism divided by the
number of configured model guards, rounded down, and at least 1.

`intra_op_threads` and `threads` SHALL be independent: neither one's value SHALL change
the other's default. The startup warning about the sum of model guard threads SHALL count
`threads` only, never `intra_op_threads`.

#### Scenario: Intra-op threads are set

- **WHEN** a model guard sets `intra_op_threads = 2`
- **THEN** each of its worker sessions runs on 2 intra-op threads

#### Scenario: Intra-op threads are absent with two model guards

- **WHEN** the available parallelism is 12, two model guards are configured, and neither
  sets `intra_op_threads`
- **THEN** each guard's sessions run on 3 intra-op threads

#### Scenario: A small CPU share keeps one intra-op thread

- **WHEN** the available parallelism is 4, two model guards are configured, and neither
  sets `intra_op_threads`
- **THEN** each guard's sessions run on 1 intra-op thread

#### Scenario: Setting threads does not change the intra-op default

- **WHEN** the available parallelism is 12, one model guard is configured with
  `threads = 2`, and it does not set `intra_op_threads`
- **THEN** the guard runs 2 workers, each on 6 intra-op threads

#### Scenario: Setting intra-op threads does not change the threads default

- **WHEN** the available parallelism is 12, one model guard is configured with
  `intra_op_threads = 2`, and it does not set `threads`
- **THEN** the guard runs 12 workers, each on 2 intra-op threads

#### Scenario: Zero intra-op threads fail validation

- **WHEN** a model guard sets `intra_op_threads = 0`
- **THEN** startup fails with an error naming `guards.<name>.intra_op_threads`

#### Scenario: Intra-op threads do not count toward the thread warning

- **WHEN** the available parallelism is 4 and one model guard sets `threads = 4` and
  `intra_op_threads = 4`
- **THEN** the proxy logs no warning about the model guard thread total, and starts
