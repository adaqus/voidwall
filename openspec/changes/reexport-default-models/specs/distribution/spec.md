## MODIFIED Requirements

### Requirement: The image ships the default models and their licenses

The image SHALL ship these files under `/opt/voidwall/models/`. Each file except
`bards-v2/LICENSE` and the two `MODIFICATIONS` files SHALL have the SHA-256 hash that
`docker/fetch-models.sh` pins for it:

- `wolf-small/model.onnx`, `wolf-small/tokenizer.json`, `wolf-small/LICENSE`, and
  `wolf-small/MODIFICATIONS`
- `bards-v2/onnx/model_quantized.onnx`, `bards-v2/tokenizer.json`,
  `bards-v2/config.json`, `bards-v2/LICENSE`, and `bards-v2/MODIFICATIONS`

`wolf-small/model.onnx` and `bards-v2/onnx/model_quantized.onnx` SHALL be the converted
graphs that `docker/fetch-models.sh` makes. Each `MODIFICATIONS` file SHALL be the notice
for that model in `crates/voidwall-ml/export/notices/`. It SHALL name the original
repository and revision, state that Voidwall changed the model's ONNX graph, and say
what was changed. The tokenizer and config files, and `wolf-small/LICENSE`, SHALL come
from the model's original Hugging Face repository at the pinned revision.
`bards-v2/LICENSE` SHALL be the file that `docker/fetch-models.sh` writes.

#### Scenario: The model files are in the image

- **WHEN** the image is built
- **THEN** each file above exists under `/opt/voidwall/models/`, each pinned file has the
  hash that `docker/fetch-models.sh` pins for it, `bards-v2/LICENSE` is the file that
  script writes, and each `MODIFICATIONS` file equals the notice for that model in
  `crates/voidwall-ml/export/notices/`

## ADDED Requirements

### Requirement: The default models are converted at build time

`docker/fetch-models.sh` SHALL make `models/wolf-small/model.onnx`,
`models/bards-v2/onnx/model_quantized.onnx`, and the fp32 bards-v2 graph
`.cache/convert/bards-v2-model.onnx` by converting each model's original
`model.safetensors`. It SHALL get that file and the model's `config.json` at the
revision it pins for the model, and it SHALL check each against a pinned SHA-256 before
it uses it. The conversion SHALL run in a container image pinned by digest, with Python
packages pinned by hash. The script SHALL check each output against a pinned SHA-256.
Before it converts, the script SHALL delete each output that does not match its pin. When a
download, a source check, or the conversion fails, the script SHALL exit with a non-zero
status, name the step, and write no output. When a converted output does not match its
pin, the script SHALL exit with a non-zero status,
name the file, leave no file under that output's path, and write no other output of that
conversion. When every output exists with its pinned SHA-256, the script SHALL NOT convert.
The script SHALL copy the two `MODIFICATIONS` notices into `models/` on every run that
succeeds, with or without a conversion. With the option `--inputs`, the script SHALL only
get and check the pinned files that are not converted graphs; it SHALL NOT convert, and
SHALL NOT delete or write a converted graph or a notice.

The bards-v2 graph in `models/` SHALL be quantized with the scheme of the original INT8 graph:
dynamic, per-tensor, uint8 activations and int8 weights. The wolf-small graph SHALL be fp32.

A converted graph SHALL choose its attention path by the input's sequence length. For 448
tokens or fewer, each layer SHALL compute attention over the full sequence, and a local
layer SHALL mask every key more than 64 positions from the query. For more
than 448 tokens, a local layer SHALL split the queries into 64-token blocks, and each
block SHALL compute attention scores only against the keys of its own block and its two
neighbour blocks, with the same mask. A global layer SHALL attend over the full sequence
on both paths.

In a converted graph, each `LayerNormalization` whose input is the sum of two computed
tensors SHALL be ONNX Runtime's `SkipLayerNormalization`. The graph SHALL read
`input_ids` with a top-level `Gather` from the embedding table, as the original does.
Every weight of 1 KiB or more SHALL be an initializer of the top-level graph, not of an
`If` branch.

A converted graph SHALL keep the inputs and outputs of the original graph: the same
names, element types, and dynamic sequence axis.

#### Scenario: A fetch converts the models

- **WHEN** `docker/fetch-models.sh` runs and the converted graphs are missing
- **THEN** it downloads the pinned `model.safetensors` and `config.json` of both models,
  converts them, and writes the three graphs, each with its pinned SHA-256

#### Scenario: The converted graphs are already there

- **WHEN** `docker/fetch-models.sh` runs and the three graphs exist with their pinned
  SHA-256
- **THEN** it does not download the sources and does not convert, and the two
  `MODIFICATIONS` files in `models/` equal the notices in
  `crates/voidwall-ml/export/notices/`

#### Scenario: A converted graph does not match its pin

- **WHEN** the conversion writes a graph whose SHA-256 is not its pinned value
- **THEN** the script exits with a non-zero status, names the file, and no file exists
  under that graph's path, also when an older graph was there before the run

#### Scenario: One of the converted graphs does not match its pin

- **WHEN** no converted graph exists, and the conversion writes two graphs that match
  their pins and one that does not
- **THEN** the script exits with a non-zero status, and none of the three graphs exists
  under its path

#### Scenario: A source file does not match its pin

- **WHEN** a downloaded `model.safetensors` or `config.json` has a SHA-256 that is not its
  pinned value
- **THEN** the script exits with a non-zero status, names the file, and converts nothing

#### Scenario: The conversion does not finish

- **WHEN** an old graph that does not match its pin is in `models/`, and a source download
  fails or the conversion container stops before it ends
- **THEN** the script exits with a non-zero status, names the step, writes no output, and
  the old graph no longer exists

#### Scenario: A local layer attends within its band only

- **WHEN** one local attention layer of a converted graph, exported alone, runs on 512
  tokens, and the keys more than 64 positions from query 255 change
- **THEN** the layer's output for query 255 does not change

#### Scenario: A global layer attends over the full sequence

- **WHEN** one global attention layer of a converted graph, exported alone, runs on 512
  tokens, and the key at position 511 changes
- **THEN** the layer's output for query 0 changes

#### Scenario: The input length chooses the path

- **WHEN** a converted graph of either model runs on inputs of 448 and of 449 tokens
- **THEN** the logits at 448 tokens equal, bit for bit, those of a graph that holds the
  dense path only, and the logits at 449 tokens equal, bit for bit, those of a graph that
  holds the band path only

#### Scenario: The large weights are at the top level

- **WHEN** a converted graph is read
- **THEN** every weight of 1 KiB or more is an initializer of the top-level graph, and no
  `If` branch holds one

#### Scenario: The input contract is kept

- **WHEN** a converted graph is loaded by the `voidwall-ml` load checks with the settings
  of `docker/voidwall.toml`
- **THEN** the checks pass, as they do for the original graph

### Requirement: Releases reuse the converted graphs

CI on `main` SHALL run `docker/fetch-models.sh` and save the three converted graphs in a
cache directly after it, before a later step can fail. The cache key SHALL change when
`docker/fetch-models.sh` or a file in `crates/voidwall-ml/export/` changes in the
repository, and a conversion SHALL NOT change it. The release
workflow SHALL restore that cache before it runs `docker/fetch-models.sh`. When there is
no such cache, the release SHALL convert.

#### Scenario: A release finds the cache

- **WHEN** a CI run on `main` has saved the graphs, and a tag with the same
  `docker/fetch-models.sh` and `crates/voidwall-ml/export/` starts a release
- **THEN** the release run restores the three graphs and does not convert

#### Scenario: A later CI step fails

- **WHEN** `docker/fetch-models.sh` succeeds on `main` and a later step of the job fails
- **THEN** the cache holds the three graphs

#### Scenario: The conversion tool changes

- **WHEN** a file in `crates/voidwall-ml/export/` changes on `main` and the output pins do
  not
- **THEN** the CI run on `main` converts again, and fails when an output does not match its
  pin

### Requirement: export-models checks a conversion before it prints pins

`docker/ctl export-models` SHALL run the conversion and check it. It SHALL get the pinned
sources, tokenizers, and configs also when the output pins in `docker/fetch-models.sh` are
out of date. It SHALL print the
SHA-256 of each converted graph only when every check passed. It SHALL fail with a
non-zero exit status, print no pins, and leave on disk no converted graph that this run
made, when:

- a source repository holds a `NOTICE` file at the pinned revision, with or without a file
  extension and in any letter case, or its list of files cannot be read; the message SHALL
  name the repository, and no graph SHALL be written;
- a downloaded source or original graph (wolf-small `onnx/onnx_fp32/model.onnx`,
  bards-v2 `onnx/model.onnx` and `onnx/model_quantized.onnx`, at the pinned revision)
  has a SHA-256 that is not its pinned value; the message SHALL name the file;
- quantizing the original fp32 bards-v2 graph with the conversion's settings gives a
  quantized weight, scale, or zero point that differs from the initializer of the same
  name in the original INT8 graph; the message SHALL name the initializer;
- an attention path of a converted graph (the top-level nodes plus one branch of the `If`)
  does not hold 44 `SkipLayerNormalization` and 2 `LayerNormalization` nodes, or a path of
  the INT8 bards-v2 graph does not hold 90 quantized linear layers and a quantized
  embedding `Gather`; the message SHALL name the graph and the path;
- a logit of a converted fp32 graph differs from the original fp32 graph's by more than
  5e-3, on the parity text set plus, per model, an input of the max window (2048 tokens
  for wolf-small, 512 for bards-v2), an input shorter than 64 tokens, an input whose
  length is not a multiple of 64, inputs of 448 and 449 tokens, and an input longer than
  448 tokens with zeros at the end of `attention_mask`; the message SHALL name the model
  and the largest difference. For a token classifier, the logits of masked tokens SHALL
  NOT count. This check SHALL NOT apply to the INT8
  bards-v2 graph;
- a converted graph fails the `voidwall-ml` load checks; the message SHALL name the graph;
- one local or global attention layer, exported alone, does not behave as the two layer
  scenarios of this delta state; the message SHALL name the model and the layer;
- the logits of a converted graph at 448 tokens are not bit-identical to those of the dense
  path alone, or at 449 tokens to those of the band path alone; the message SHALL name the
  model and the input length;
- an `If` branch of a converted graph holds a weight of 1 KiB or more; the message SHALL
  name the graph and the tensor.

#### Scenario: Every check passes

- **WHEN** `docker/ctl export-models` runs and every check passes
- **THEN** it prints the largest logit difference for each model and the SHA-256 of each
  converted graph, and exits with status zero

#### Scenario: The output pins are out of date

- **WHEN** `docker/ctl export-models` runs on a clean checkout, the output pins in
  `docker/fetch-models.sh` do not match the conversion, and every check passes
- **THEN** it prints the SHA-256 of each converted graph and exits with status zero

#### Scenario: A path of a converted graph is not quantized or fused as expected

- **WHEN** one path of the INT8 bards-v2 graph holds 89 quantized linear layers, or one path
  of a converted graph holds 43 `SkipLayerNormalization` nodes
- **THEN** the command exits with a non-zero status, names the graph and the path, and
  prints no pins

#### Scenario: A source repository holds a NOTICE file

- **WHEN** the repository of wolf-small or bards-v2 holds a `NOTICE` file at the pinned
  revision
- **THEN** the command exits with a non-zero status, names the repository, writes no
  graph, and prints no pins

#### Scenario: The file list of a source repository cannot be read

- **WHEN** the request for the file list of a source repository fails or does not return a
  file list
- **THEN** the command exits with a non-zero status, names the repository, writes no
  graph, and prints no pins

#### Scenario: Graphs in models/ are not touched

- **WHEN** `docker/ctl export-models` runs and `models/` holds graphs that do not match the
  output pins
- **THEN** those graphs are unchanged after the run

#### Scenario: An original graph does not match its pin

- **WHEN** a downloaded original graph has a SHA-256 that is not its pinned value
- **THEN** the command exits with a non-zero status, names the file, and prints no pins

#### Scenario: The quantization settings do not reproduce the original INT8 graph

- **WHEN** a quantized weight, scale, or zero point of the re-quantized original bards-v2
  graph differs from the original INT8 graph
- **THEN** the command exits with a non-zero status, names the initializer, and prints no
  pins

#### Scenario: A logit is outside the tolerance

- **WHEN** one logit of the converted fp32 bards-v2 graph differs from the original's by
  0.006
- **THEN** the command exits with a non-zero status, names bards-v2 and the difference,
  prints no pins, and leaves on
  disk no converted graph that this run made

#### Scenario: A converted graph fails the load checks

- **WHEN** a converted graph fails the `voidwall-ml` load checks
- **THEN** the command exits with a non-zero status, names the graph, prints no pins, and
  leaves on
  disk no converted graph that this run made

#### Scenario: A padded input on the band path

- **WHEN** a converted fp32 graph runs on an input longer than 448 tokens with zeros at
  the end of `attention_mask`
- **THEN** every logit, for a token classifier every logit of an unmasked token, is within
  5e-3 of the original's

#### Scenario: Short and unaligned inputs

- **WHEN** a converted fp32 graph runs on an input shorter than 64 tokens and on an input
  whose length is not a multiple of 64
- **THEN** every logit is within 5e-3 of the original's

### Requirement: export-models measures the latency of the new graphs

`docker/ctl export-models` SHALL time each shipped converted graph (fp32 wolf-small, INT8
bards-v2) against the model's original Hugging Face graph at the pinned revision. It
SHALL use the session options of `voidwall-ml` (graph optimization level 3, intra-op
spinning off) with 3 intra-op threads. It SHALL time 16 tokens, 128 tokens, and the
model's max window. It SHALL print the median of 20 runs for each graph and length, and
the change in percent. The latency SHALL NOT change the exit status.

#### Scenario: The latency is printed

- **WHEN** the command finishes its checks
- **THEN** it prints, for each model and for 16, 128, and max-window tokens, the old
  median, the new median, and the change in percent
