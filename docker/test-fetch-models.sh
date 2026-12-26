#!/usr/bin/env bash
#
# Tests what docker/fetch-models.sh does with converted graphs: which it
# converts and installs, and what a failure leaves behind. It runs a copy of the
# script in a temporary project, with a fake conversion and a fake curl, so it
# needs no Docker and no network.
#
# Usage:
#   docker/test-fetch-models.sh
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT

GRAPHS=(
    models/wolf-small/model.onnx
    models/bards-v2/onnx/model_quantized.onnx
    .cache/convert/bards-v2-model.onnx
)

# Runs the script's `main` with three fake graphs, each pinned to the content
# the fake conversion writes. $1 is bash that overrides more of the script, and
# $2 is the option of `main`, if any. Sets $status and $output.
run() {
    status=0
    output="$(PATH="$ROOT/bin:$PATH" bash -c '
        source "$1/docker/fetch-models.sh"
        pin() { echo "new $1" | sha256sum | cut -d" " -f1; }
        CONVERTED=(
            "wolf|$WOLF_DIR/model.onnx|$(pin wolf)"
            "int8|$BARDS_DIR/onnx/model_quantized.onnx|$(pin int8)"
            "fp32|$CONVERT_DIR/bards-v2-model.onnx|$(pin fp32)"
        )
        convert_python() {
            echo run >>"$PROJECT_DIR/conversions"
            local out="${@: -1}" name
            mkdir -p "$out"
            for name in wolf int8 fp32; do echo "new $name" >"$out/$name"; done
        }
        fetch_model_files() { mkdir -p "$WOLF_DIR" "$BARDS_DIR"; }
        fetch_sources() { :; }
        eval "$2"
        main ${3:+"$3"}
    ' bash "$PROJECT" "${1:-}" "${2:-}" 2>&1)" || status=$?
}

# A project with the script and the two notices, and nothing fetched.
new_project() {
    PROJECT="$(mktemp -d "$ROOT/project.XXXXXX")"
    mkdir -p "$PROJECT/docker" "$PROJECT/crates/voidwall-ml/export/notices"
    cp "$SCRIPT_DIR/fetch-models.sh" "$PROJECT/docker/"
    echo wolf-notice >"$PROJECT/crates/voidwall-ml/export/notices/wolf-small-MODIFICATIONS"
    echo bards-notice >"$PROJECT/crates/voidwall-ml/export/notices/bards-v2-MODIFICATIONS"
}

fail() {
    printf 'test-fetch-models: FAIL: %s\n%s\n' "$1" "${output:-}" >&2
    exit 1
}

expect_success() { [[ "$status" -eq 0 ]] || fail "$1: exit $status"; }

expect_failure() {
    [[ "$status" -ne 0 ]] || fail "$1: exit 0"
    [[ "$output" == *"$2"* ]] || fail "$1: the output does not say '$2'"
}

# Each graph, in the order of GRAPHS, must hold the given line; `-` is no file.
expect_graphs() {
    local what="$1" i actual
    shift
    for i in "${!GRAPHS[@]}"; do
        actual="$(cat "$PROJECT/${GRAPHS[$i]}" 2>/dev/null || echo -)"
        [[ "$actual" == "$1" ]] || fail "$what: ${GRAPHS[$i]} is '$actual', not '$1'"
        shift
    done
    [[ -z "$(find "$PROJECT" -name 'fetch.*' -o -name '*.part')" ]] \
        || fail "$what: a work directory or a partial file is left"
}

conversions() { cat "$PROJECT/conversions" 2>/dev/null | wc -l; }

mkdir "$ROOT/bin"
# Writes wrong content to the `-o` file, or fails like `curl -f` on a 404.
cat >"$ROOT/bin/curl" <<'EOF'
#!/usr/bin/env bash
while [[ "$1" != "-o" ]]; do shift; done
echo partial >"$2"
exit "${CURL_EXIT:-0}"
EOF
chmod +x "$ROOT/bin/curl"

new_project
run
expect_success "clean checkout"
expect_graphs "clean checkout" "new wolf" "new int8" "new fp32"
[[ "$(cat "$PROJECT/models/wolf-small/MODIFICATIONS")" == wolf-notice ]] \
    || fail "clean checkout: no wolf-small notice"
[[ "$(cat "$PROJECT/models/bards-v2/MODIFICATIONS")" == bards-notice ]] \
    || fail "clean checkout: no bards-v2 notice"

echo changed >"$PROJECT/crates/voidwall-ml/export/notices/wolf-small-MODIFICATIONS"
run 'fetch_sources() { exit 3; }'
expect_success "second run"
[[ "$(conversions)" -eq 1 ]] || fail "second run: it converted again"
[[ "$(cat "$PROJECT/models/wolf-small/MODIFICATIONS")" == changed ]] \
    || fail "second run: the changed notice was not copied"

echo old >"$PROJECT/${GRAPHS[1]}"
run
expect_success "one stale graph"
expect_graphs "one stale graph" "new wolf" "new int8" "new fp32"
[[ "$(conversions)" -eq 2 ]] || fail "one stale graph: no conversion"

# The pin of the last graph is wrong, so the two that match are not written.
new_project
mkdir -p "$PROJECT/.cache/convert"
echo old >"$PROJECT/${GRAPHS[2]}"
run 'CONVERTED[2]="fp32|$CONVERT_DIR/bards-v2-model.onnx|0000"'
expect_failure "wrong output pin" "SHA-256 mismatch for ${GRAPHS[2]}"
expect_graphs "wrong output pin" - - -

# The real fetch of the sources, against the fake curl.
real_sources='eval "$(sed -n "/^fetch_sources() {/,/^}/p" "$PROJECT_DIR/docker/fetch-models.sh")"'

new_project
mkdir -p "$PROJECT/models/wolf-small"
echo old >"$PROJECT/${GRAPHS[0]}"
run "$real_sources"
expect_failure "wrong source hash" "SHA-256 mismatch for .cache/convert/src/"
expect_graphs "wrong source hash" - - -
[[ "$(conversions)" -eq 0 ]] || fail "wrong source hash: it converted"

mkdir -p "$PROJECT/models/wolf-small"
echo old >"$PROJECT/${GRAPHS[0]}"
CURL_EXIT=22 run "$real_sources"
expect_failure "failed download" "download failed for .cache/convert/src/"
expect_graphs "failed download" - - -

# A killed container: half-written graphs in the work directory, exit 137.
new_project
mkdir -p "$PROJECT/models/wolf-small"
echo old >"$PROJECT/${GRAPHS[0]}"
run 'convert_python() { mkdir -p "${@: -1}"; echo half >"${@: -1}/wolf"; return 137; }'
expect_failure "killed conversion" "the conversion failed"
expect_graphs "killed conversion" - - -

# --inputs gets the files and leaves graphs and notices alone, stale ones too.
new_project
recorded='fetch_model_files() { mkdir -p "$WOLF_DIR"; echo model >>"$PROJECT_DIR/fetched"; }
    fetch_sources() { echo sources >>"$PROJECT_DIR/fetched"; }'
mkdir -p "$PROJECT/models/wolf-small"
echo old >"$PROJECT/${GRAPHS[0]}"
echo old >"$PROJECT/models/wolf-small/MODIFICATIONS"
run "$recorded" --inputs
expect_success "--inputs"
expect_graphs "--inputs" old - -
[[ "$(cat "$PROJECT/fetched")" == $'model\nsources' ]] \
    || fail "--inputs: it did not get the model files and the sources"
[[ "$(conversions)" -eq 0 ]] || fail "--inputs: it converted"
[[ "$(cat "$PROJECT/models/wolf-small/MODIFICATIONS")" == old ]] \
    || fail "--inputs: it wrote a notice"
[[ ! -e "$PROJECT/models/bards-v2/MODIFICATIONS" ]] || fail "--inputs: it wrote a notice"

echo "test-fetch-models: all checks passed"
