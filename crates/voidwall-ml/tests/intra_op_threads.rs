//! The intra-op thread count of every worker session.
//!
//! One test in a binary of its own: no other test thread starts or stops
//! while it counts the threads of the process.

use std::num::NonZeroUsize;
use std::path::Path;

use voidwall_ml::fixtures::{Fixture, ROWS, runtime, write_tokenizer};
use voidwall_ml::{AdapterKind, LoadSettings, Workers, load};

const WORKERS: usize = 2;

fn settings(dir: &Path, intra_op_threads: usize) -> LoadSettings {
    LoadSettings {
        adapter: AdapterKind::TextClassifier,
        model_path: Fixture::default().write(dir),
        tokenizer_path: write_tokenizer(dir, ROWS as u32 - 1),
        config_path: None,
        max_tokens: 16,
        overlap_tokens: None,
        max_body_size: NonZeroUsize::new(1 << 20).unwrap(),
        workers: NonZeroUsize::new(WORKERS).unwrap(),
        intra_op_threads: NonZeroUsize::new(intra_op_threads).unwrap(),
    }
}

fn os_threads() -> usize {
    std::fs::read_dir("/proc/self/task")
        .expect("read /proc/self/task")
        .count()
}

/// How many OS threads a load of `WORKERS` sessions at `intra_op_threads`
/// leaves running while its workers are alive.
fn growth(dir: &Path, intra_op_threads: usize) -> (usize, Workers) {
    let before = os_threads();
    let workers = load(runtime(), &settings(dir, intra_op_threads)).expect("load");
    (os_threads() - before, workers)
}

/// ONNX Runtime starts `I - 1` pool threads per session: the calling thread
/// is the I-th. A thread that the load starts for another reason appears in
/// both growths and cancels out.
#[test]
fn each_session_runs_the_requested_intra_op_threads() {
    runtime();
    let dir_one = tempfile::tempdir().unwrap();
    let dir_three = tempfile::tempdir().unwrap();
    // Warm-up load: anything started once per process starts here.
    drop(load(runtime(), &settings(dir_one.path(), 1)).expect("load"));

    let (one, _one_workers) = growth(dir_one.path(), 1);
    let (three, _three_workers) = growth(dir_three.path(), 3);

    assert_eq!(
        three - one,
        WORKERS * (3 - 1),
        "growth at 1: {one}, at 3: {three}"
    );
}
