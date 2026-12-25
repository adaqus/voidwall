## MODIFIED Requirements

### Requirement: An INT8 worker computes what a plain session computes

A check SHALL run every window of the token classifier parity text set through a
`token_classifier` worker of the INT8 PII model, and through a plain ONNX Runtime session
of the same file with the worker's session options and no shared or prepacked weights.
Every logit of the worker SHALL equal the plain session's, bit for bit.

The INT8 worker SHALL NOT be checked against Python. The ONNX Runtime build Voidwall links
and the Python wheel of the same version round some fp32 operations apart, and dynamic
quantization turns such a difference into a full quantization step: with the original
Hugging Face INT8 graph, on the parity text set, pooled probabilities differed by up to
0.276 and 1 of 78 spans differed.

#### Scenario: The INT8 PII model matches a plain session

- **WHEN** the check runs on `onnx/model_quantized.onnx` of the PII model
- **THEN** every logit of every window equals the plain session's

### Requirement: The parity runner is docker/ctl parity

`docker/ctl parity` SHALL run the parity check for the wolf-small model and for the PII model
`bardsai/eu-pii-anonimization-multilang-v2` from start to end, with no manual step: for each
model it SHALL get the model files, make the Python reference, and run the ignored Rust
parity test against that reference. It SHALL also run the INT8 check of the PII model. It
SHALL exit with status zero only when the parity tests of both models and the INT8 check
pass. The reference and the checks SHALL run on
the host, not in a container. When a converted graph is missing or does not match its pin,
`docker/fetch-models.sh` makes it in a container first. The runner SHALL check no other
model.

#### Scenario: The check passes

- **WHEN** `docker/ctl parity` runs on a host that meets its requirements, the workers of
  both models match their references, and the INT8 worker matches its plain session
- **THEN** the command prints the parity test results and exits with status zero

#### Scenario: The check fails

- **WHEN** `docker/ctl parity` runs and the parity test of either model, or the INT8 check,
  fails
- **THEN** the command exits with a non-zero status

### Requirement: The parity runner uses pinned model files

The runner SHALL use the wolf-small files at revision
`bcab2eff97bcabd7227849639e2d0d7a61b46c92` only. It SHALL get `model.onnx` and
`tokenizer.json` through `docker/fetch-models.sh`, so `model.onnx` is the converted fp32
graph. It SHALL use the `config.json` and `model.safetensors` that the conversion uses, in
`.cache/convert/src/`, with the SHA-256 that `docker/fetch-models.sh` pins, and SHALL
download a file that is missing there or does not match. It SHALL verify each file against
its pinned SHA-256 before it uses the file. A file whose SHA-256 is not the pinned value
SHALL stop the run with a non-zero exit status, before the reference is made.

#### Scenario: A downloaded file does not match its pin

- **WHEN** a fetched `config.json` or `model.safetensors` has a SHA-256 that is not its
  pinned value
- **THEN** the run stops with a non-zero exit status, names the file, and makes no
  reference

#### Scenario: The sources are already there

- **WHEN** `docker/ctl parity` runs and `.cache/convert/src/` holds the `model.safetensors`
  of both models with their pinned SHA-256
- **THEN** the run downloads neither file again

#### Scenario: The parity check runs on the converted graph

- **WHEN** `docker/ctl parity` runs the wolf-small check
- **THEN** the Rust worker loads the converted fp32 graph, and the thresholds are the ones
  this capability already states

### Requirement: The parity runner uses pinned files of the PII model

The runner SHALL use the PII model at revision `5e61416e77675881185767fc0c67759d48b35592`
only. It SHALL get the INT8 `onnx/model_quantized.onnx`, `tokenizer.json`, `config.json`,
and the fp32 graph `.cache/convert/bards-v2-model.onnx` through `docker/fetch-models.sh`,
so both graphs are the converted ones. It SHALL use the `model.safetensors` that
the conversion uses, in `.cache/convert/src/`, with the SHA-256 that
`docker/fetch-models.sh` pins, and SHALL download it when it is missing there or does not
match. It SHALL verify every file against a pinned SHA-256
before it uses the file. A file whose SHA-256 is not the pinned value SHALL stop the run
with a non-zero exit status, before any reference is made.

#### Scenario: A PII model file does not match its pin

- **WHEN** a fetched file of the PII model has a SHA-256 that is not its pinned value
- **THEN** the run stops with a non-zero exit status, names the file, and makes no reference

#### Scenario: The PII checks run on the converted graphs

- **WHEN** `docker/ctl parity` runs the PII model checks
- **THEN** the fp32 parity test loads the converted fp32 graph, the INT8 check loads the
  converted INT8 graph, and the thresholds are the ones this capability already states
