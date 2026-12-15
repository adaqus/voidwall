## MODIFIED Requirements

### Requirement: A model loads as N sessions that share one copy of the weights

Loading a model SHALL produce the requested number of workers, N. A worker count of 0
SHALL NOT be expressible in a load request. Each worker
SHALL own one ONNX Runtime session with the intra-op thread count the load request
names, the CPU execution provider, and graph optimization level 3. An intra-op thread
count of 0 SHALL NOT be expressible in a load request. For the same input, a worker's
output SHALL NOT depend on its intra-op thread count. The model file SHALL be read once per load, and every
weight it holds SHALL be given to all N sessions from that one read, so the N sessions
share one copy of the weights and one copy of the packed weights. The graph each session
parses SHALL carry no data for any weight of 1 KiB or more, except a weight that feeds a
node whose inputs are all weights or outputs of such nodes, which ONNX Runtime evaluates
once at load from the graph itself; ONNX Runtime SHALL get every other weight of 1 KiB or
more only from the shared copy, so creating a session SHALL NOT copy it. That graph
SHALL be written to a private directory under the process temp directory (`TMPDIR`, else
`/tmp`) for the length of the load and removed when the load ends; when it cannot be
written, the load SHALL fail with an error that names the temp directory. The first session
SHALL load and pass the tensor checks alone; the other N−1 sessions SHALL then load in
parallel. The operator SHALL supply an ordinary `.onnx` file; no converted format
SHALL be needed.

#### Scenario: A good model loads N workers

- **WHEN** a model that passes every load check is loaded with N = 3
- **THEN** the load returns 3 workers

#### Scenario: Every weight in the file is shared

- **WHEN** a model is loaded
- **THEN** every weight the model file holds is given to each session from the single read
  of the file

#### Scenario: The temp directory is not writable

- **WHEN** the weight-free graph cannot be written under the temp directory
- **THEN** the load fails with an error naming that directory

#### Scenario: Sessions parse a graph without the large weights

- **WHEN** a model with a weight of 1 KiB or more is loaded
- **THEN** the graph handed to each session holds no data for that weight, and the
  session's output equals the output of the unmodified model

#### Scenario: A weight that only feeds constant nodes stays in the graph

- **WHEN** a model has a weight of 1 KiB or more whose only path into the graph is a node
  whose inputs are all weights
- **THEN** the graph handed to each session keeps that weight's data, and the load succeeds

#### Scenario: Each session runs the requested intra-op threads

- **WHEN** a model is loaded with N = 2 and an intra-op thread count of 3
- **THEN** each of the 2 sessions runs inference on 3 intra-op threads

#### Scenario: The intra-op thread count does not change the output

- **WHEN** a fixture model is loaded once with 1 and once with 3 intra-op threads, and
  both workers score the same input
- **THEN** every output of the worker at 3 intra-op threads equals the output of the
  worker at 1, bit for bit
