## ADDED Requirements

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

## MODIFIED Requirements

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
