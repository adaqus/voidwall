## Why

Each model guard worker runs its ONNX Runtime session on one intra-op thread. One message
is one job on one worker, so a long message scores its windows one after another on one
core. On a 12-CPU host with the two default model guards, a ~10 KB message waits about
8 s for its verdict while other cores stand idle.

A pool of the same worker count, where each session has more intra-op threads and spinning
is off, cut that wait by about 30 % in a measurement with mixed message sizes. Short
messages were as fast as today, at moderate load and at overload. Fewer workers with more
threads each were rejected: short messages waited seconds behind long ones.

## What Changes

- New optional field `guards.<name>.intra_op_threads`: the intra-op threads of each worker
  session of that model guard. An integer, at least 1, with no upper limit.
- Default when absent: half the guard's CPU share, at least 1. The CPU share is the CPU
  count divided by the number of model guards, at least 1, the same share `threads`
  already defaults to. On 12 CPUs with two model guards, the default is 3.
- `intra_op_threads` and `threads` are independent. Neither one's default depends on the
  other's value.
- The `threads` default does not change.
- Intra-op thread spinning is always off in every worker session. It is not configurable.
- The startup warning about model guard threads above the CPU count still counts workers
  only. Intra-op threads are not added to it.
- The `model guard loaded` startup log line gains an `intra_op_threads` field next to
  `threads`.
- The model job queue size does not change.
- The graph optimization level does not change.
- **Behavior change for operators:** with the default config on a host with a CPU share of
  4 or more, each worker session now uses more than one thread. CPU use per message rises
  and the latency of a long message falls. Scores do not change.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `model-runtime`: a load takes the intra-op thread count of its sessions, instead of
  one intra-op thread. Spinning off is a session option in design.md, not a spec
  requirement: no test can observe it from outside the session.
- `guard-configuration`: a model guard sets `intra_op_threads`, with its default,
  validation, and its relation to `threads` and to the thread-count warning. The list of
  optional model guard keys gains `intra_op_threads`.

## Impact

- `crates/voidwall-ml`: `LoadSettings` gains the intra-op thread count; `session_options`
  in `load.rs` sets it and turns intra-op spinning off.
- `crates/voidwall`: `ModelGuardConfig` gains `intra_op_threads`, with validation and an
  effective-value function next to `effective_model_threads`; `Engine::from_config` and
  `ModelGuard::new` pass the value to the load.
- Config files: a commented `intra_op_threads` line in `docker/voidwall.toml` and
  `docker/voidwall-image.toml`.
- User docs: `docs/configuration.md` and `docs/hardware.md`, through the `docs-sync`
  workflow.
- `ARCHITECTURE.md`: the model runtime section no longer says one intra-op thread.
- No new dependency, metric, endpoint, or error code.
