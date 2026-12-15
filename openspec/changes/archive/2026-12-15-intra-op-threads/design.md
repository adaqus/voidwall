## Context

- `session_options` in `crates/voidwall-ml/src/load.rs` builds every worker session with
  `with_intra_threads(1)` and graph optimization level 3. `plain_session`, the test-only
  reference session, uses the same options.
- `LoadSettings.workers` is a `NonZeroUsize`. `ModelGuardConfig.threads` is an
  `Option<usize>` with a validation rule, so the error can name the guard.
  `AppConfig::effective_model_threads` gives the worker count from the CPU share.
- `Engine::from_config` passes the worker count to `ModelGuard::new`, which builds
  `LoadSettings`.
- The ONNX Runtime environment uses no global thread pool, so each session owns its own
  intra-op pool.
- One message is one job on one worker; its windows run in sequence. The job queue holds
  `workers × 4` jobs.

Measurements behind the decisions were taken with the ORT 1.28.0 Python wheel on a
Ryzen 5 7600X (6 cores, 12 logical CPUs), with Wolf-small FP32 and bards v2 INT8 loaded
at once. A long message is Wolf 2 × 2048 tokens and bards 6 × 512 tokens. A short
message is 128 tokens. Load was Poisson arrivals, 20 % long, 90 s per run.

## Goals / Non-Goals

**Goals:**

- Lower the latency of a long message with the default config, without slowing short
  messages or lowering throughput.

**Non-Goals:**

- Graph optimization level stays fixed at level 3.
- No setting for spinning, inter-op threads, or other session options.
- No change to how many workers a guard runs, or to the job queue.

## Decisions

### D1. Default: today's worker count, plus half the CPU share as intra-op threads

Request latency in ms (p50 / p95), 12 CPUs, two model guards (CPU share 6 each):

| W × I, spinning | 0.4 req/s long | 0.4 req/s short | 0.8 req/s long | 0.8 req/s short |
|---|---|---|---|---|
| 6 × 1 (before) | 8252 / 10176 | 103 / 274 | 8933 / 17451 | 119 / 7210 |
| 2 × 3, on | 5347 / 7773 | 63 / 4087 | 5503 / 12193 | 95 / 8622 |
| 1 × 6, on | 3886 / 6352 | 209 / 5020 | 4708 / 11638 | 1822 / 9557 |
| 6 × 2, off | 6316 / 8226 | 62 / 238 | — | — |
| **6 × 3, off** | **5871 / 7887** | **67 / 287** | **6563 / 16592** | **147 / 5220** |
| 6 × 6, off | 5866 / 8206 | 72 / 324 | — | — |

- Chosen: keep W at the CPU share and set I to half the share. Long-message p50 falls by
  about 30 %, and short messages are unchanged within noise.
- Rejected: fewer, wider workers (2 × 3, 1 × 6). When every lane holds a long message, a
  short message waits seconds behind it.
- Rejected: I equal to the full share (6 × 6). It gave no gain over 6 × 3 and runs twice
  as many threads.
- Rejected: I derived from W (`share ÷ threads`). It couples the two fields; the spec keeps
  them independent.

Each run had 14 long and 27 short messages and ran once, so differences under about 15 %
are noise.

### D2. Spinning is always off, as a fixed session option

- With D1, a guard runs W × I threads on W × I ÷ 2 cores' worth of share, so threads
  outnumber cores by design. A spinning thread holds a core that another worker needs.
- Measured at 0.4 req/s, 6 × 3: long p50 6518 ms with spinning on, 5871 ms off. In a
  uniform burst with 6 × 6, spinning on was 20 % slower.
- `session_options` calls `with_intra_op_spinning(false)` for every session. With one
  intra-op thread there is no pool, so the option has no effect there.
- Rejected: a config field. No measured case needed spinning on.
- Rejected: turning spinning on only when threads fit the cores. The gain was under 5 %,
  for one more rule.
- It is not a spec requirement: no test can observe it from outside the session.

### D3. Types: `NonZeroUsize` in the load, `Option<usize>` with a rule in the config

- `LoadSettings` gains `intra_op_threads: NonZeroUsize`, like `workers`, so a load request
  cannot hold 0.
- `ModelGuardConfig` gains `intra_op_threads: Option<usize>`, validated like `threads`:
  `0` fails with `guards.<name>.intra_op_threads: must be >= 1`. A rule, not
  `NonZeroUsize`, so the error names the guard; the same reason `threads` gives.
- `AppConfig::effective_model_intra_op_threads(name, cpus) -> NonZeroUsize` sits next to
  `effective_model_threads`. Both read the CPU share from one private helper, so the share
  rule lives in one place.
- `session_options` takes the intra-op count. `plain_session` takes the intra-op count of
  the `LoadSettings` its worker was loaded with, so it keeps "the worker's session
  options" that the INT8 check in `model-runtime` requires. The parity loads set 1.

### D4. The thread warning counts workers only

Threads outnumber cores by design (D1), so counting intra-op threads would warn on every
default config. `warn_on_model_thread_total` and `model_thread_total` do not change.

### D5. How the intra-op count is tested

- The spec scenario "each session runs the requested intra-op threads" is checked in a
  test binary of its own in `crates/voidwall-ml/tests/`, using the `test-fixtures`
  feature. One test in one binary means no other test thread runs at the same time. It
  loads N = 2 at 1 intra-op thread and counts how much `/proc/self/task` grows, then
  does the same at 3, and asserts the difference between the two growths. A thread that
  the load or the smoke inference starts for another reason appears in both counts and
  cancels out. An ORT session's intra-op pool starts I − 1 threads, because the calling
  thread is the I-th, so the difference is 2 × (3 − 1) − 2 × (1 − 1) = 4.
- Config scenarios are unit tests in `config.rs` with `#[test_case]`, on
  `effective_model_intra_op_threads` with a given CPU count.
- Score equality: a worker test in `load.rs` loads a fixture model at 1 and at 3
  intra-op threads and compares the two workers' outputs, bit for bit. On the real
  models, one run of `docker/ctl parity` with the parity loads at 3 intra-op threads
  confirms both still match their references; the INT8 plain session follows to 3 with
  them (D3). That edit is local and is not kept.

### D6. The startup log names the intra-op count

`ModelGuard::new` logs `model guard loaded` with `guard`, `threads`, and `elapsed_ms`. It
gains `intra_op_threads`, the effective value, so an operator sees the default without
reading the code. No spec covers this log line today, and this change adds none.

## Risks / Trade-offs

- [More CPU per message] → Intra-op threads use about 2× the CPU time of one thread for a
  ~3× shorter run. On a host that also runs other work, Voidwall takes more CPU while
  busy. An operator sets `intra_op_threads = 1` to get the old behavior.
- [Many-core hosts] → On 32 or more CPUs the default gives 8 or more intra-op threads,
  which was not measured. On 6 cores, 12 threads were slower than 6.
- [Measured in Python, shipped in Rust] → The numbers come from the Python wheel, not
  pyke's build. Task 4.3 repeats the mixed-size check on the real binary.
- [A very large `intra_op_threads`] → Validation sets no upper limit, by decision. What
  ONNX Runtime does with a count it cannot serve is not checked and has no scenario; an
  error it returns fails the session load, and so startup, like any load error today.
- [ORT starts a different number of pool threads] → If the thread-count test in D5 finds
  another count, the test asserts the observed ORT rule. The rule then goes into this
  design before the test is kept.

## Verification results

- Thread count (D5): ORT starts I − 1 pool threads per session, as stated. The two
  growths differ by 4.
- Parity (task 4.1, 2026-12-15), all three parity loads at 3 intra-op threads, a local
  edit since reverted: wolf-small max score delta 2.15e-6 over 21 units; bards-v2 max
  probability delta 1.41e-4 over 30 units, 78 spans; bards-v2 INT8 logits bit-identical
  to a plain session at the same count over 37 windows. Both pass.
- Mixed-size check (task 4.3, 2026-12-15), 12 CPUs, image config, two model guards at 6
  workers each; Poisson 0.4 requests per second for 90 s with one fixed seed, 20 %
  ~9.5 KB and 80 % ~500 B messages to `/v1/scan`, after a short warm-up. The release
  binary ran on the host, not in the image: the host's glibc is newer than the image's,
  so a binary built here does not start in the image. The binary, config, and models are
  the same.

  | Run | Long n | Long p50 / p95 | Short n | Short p50 / p95 |
  |---|---|---|---|---|
  | `intra_op_threads = 1` | 4 | 7938 / 7955 ms | 30 | 102 / 140 ms |
  | Default (3) | 4 | 5136 / 5523 ms | 30 | 59 / 150 ms |

  Long p50 drops 35 %. Short p95 rises 7 %, inside the 15 % limit. Four long messages
  is a small sample.

## Open Questions

- Whether a cap on the default intra-op count is needed on many-core hosts. Answering it
  needs a many-core host; it does not change the field, its validation, or the tasks.
