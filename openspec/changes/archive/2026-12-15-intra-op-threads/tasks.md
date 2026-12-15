## 1. Tests first

- [x] 1.1 In `config.rs`, add `#[test_case]` tests for `effective_model_intra_op_threads`
  and `effective_model_threads`: 12 CPUs and two guards give 3 intra-op threads; 4 CPUs
  and two guards give 1; 12 CPUs, one guard with `threads = 2` gives 2 workers and 6
  intra-op threads; 12 CPUs, one guard with `intra_op_threads = 2` gives 12 workers and 2
  intra-op threads; a set value of 2 gives 2. Verify: they fail to compile or fail for the
  missing function
- [x] 1.2 In `config.rs`, add a test that `intra_op_threads = 0` fails with an error
  naming `guards.<name>.intra_op_threads`, and a test that a positive value parses.
  Verify: both fail before 2.2
- [x] 1.3 In `config.rs`, add a test that 4 CPUs with one guard at `threads = 4` and
  `intra_op_threads = 4` gives a model thread total of 4. Verify: it fails to parse before
  2.2
- [x] 1.4 Add a test binary of its own in `crates/voidwall-ml/tests/` (design D5) that
  loads a fixture model with N = 2 at 1 and then at 3 intra-op threads, measures how much
  `/proc/self/task` grows for each load, and checks that the growths differ by 4.
  Verify: it fails to compile before 2.1

## 2. Implementation

- [x] 2.1 In `voidwall-ml`, add `intra_op_threads: NonZeroUsize` to `LoadSettings`; make
  `session_options` take it, set it with `with_intra_threads`, and call
  `with_intra_op_spinning(false)`; make `plain_session` take the intra-op count of its
  worker's `LoadSettings`; set 1 in the parity loads and update every other
  `LoadSettings` literal (design D2, D3). Verify: `cargo test -p voidwall-ml` passes,
  with 1.4
- [x] 2.2 In `config.rs`, add `ModelGuardConfig.intra_op_threads`, its `>= 1` rule in
  `validate_model_guards`, and `effective_model_intra_op_threads`; move the CPU-share rule
  into one private helper used by both effective functions (design D3). Verify: 1.1–1.3
  pass
- [x] 2.3 Pass the effective value from `Engine::from_config` through `ModelGuard::new`
  into `LoadSettings`, and add `intra_op_threads` to the `model guard loaded` log line
  (design D6). Verify: `cargo test -p voidwall model` passes
- [x] 2.4 In `load.rs`, add a worker test that loads a fixture model at 1 and at 3
  intra-op threads and checks that both workers give the same output for the same input,
  bit for bit (design D5). Verify: it passes

## 3. Config files and architecture

- [x] 3.1 Add a commented `# intra_op_threads = 3` line, with its default, under the
  `threads` line of each model guard in `docker/voidwall.toml` and
  `docker/voidwall-image.toml`. Verify: `cargo test -p voidwall --test image_config` passes
- [x] 3.2 In `ARCHITECTURE.md`, replace "Each worker owns one ONNX Runtime session with one
  intra-op thread, so a worker serves one OS thread" with: each worker owns one session
  with the guard's intra-op threads, spinning off, and the worker thread is one of them.
  Verify: `grep -n "one intra-op thread" ARCHITECTURE.md` finds nothing

## 4. Verification

- [x] 4.1 With the parity loads at 3 intra-op threads as a local edit, run
  `docker/ctl parity`, record the result in design.md, and revert the edit. Verify: both
  models match their references, and the INT8 worker matches its plain session
- [x] 4.2 Run `cargo test --workspace` and `cargo clippy --workspace --all-targets`.
  Verify: no failures, no warnings
- [x] 4.3 Repeat the mixed-size check with the release binary on the host and the image
  config, with the model paths and listen addresses changed for the host (a binary built
  on this host needs a newer glibc than the image has, so it does not start in the image): once
  with `intra_op_threads = 1` on both model guards, once with the default. Send for 90 s
  at 0.4 requests per second, 20 % ~10 KB messages and 80 % ~500 B messages, and record
  p50 and p95 of each size in design.md. Verify: with the default, long-message p50 is
  below the 1-thread run's, and short-message p95 is not more than 15 % above it
- [x] 4.4 Run the `docs-sync` workflow for `docs/configuration.md` and `docs/hardware.md`.
  Verify: `docs/configuration.md` lists `guards.<name>.intra_op_threads` with its default
  and `>= 1` rule
- [x] 4.5 Run `openspec validate intra-op-threads --strict`. Verify: valid
- [x] 4.6 Review the diff against the spec deltas per REVIEW.md. Verify: every finding is
  fixed or answered
