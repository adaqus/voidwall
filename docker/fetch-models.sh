#!/usr/bin/env bash
#
# Fetches the default models and verifies each file. The files land in
# `models/`, which is gitignored. The image build copies them in, and the dev
# stack mounts its own copies over them.
#
# The ONNX graphs are not downloaded. They are converted here from each model's
# model.safetensors and config.json (crates/voidwall-ml/export/), in a pinned
# Python image, when one is missing or does not match its pin. Each converted
# graph has a pinned SHA-256, and each model gets a MODIFICATIONS notice.
#
# Pinned to Wolf Defender Prompt-Injection Detector Small v2, revision
# bcab2eff97bcabd7227849639e2d0d7a61b46c92: an fp32 graph, the tokenizer, and
# the repository's Apache-2.0 LICENSE. Its `l2/` directory is GPL-3.0-only or
# commercial and is never fetched.
#
# Pinned to bards.ai's EU PII anonimization multilang v2, revision
# 5e61416e77675881185767fc0c67759d48b35592: an INT8 graph, the tokenizer, and
# config.json (the source of id2label). The model card declares Apache-2.0, but
# the repository has no LICENSE file, so this script writes one: the source and
# revision, then the Apache-2.0 text of this repository's LICENSE, which is
# checked against the canonical text first. The fp32 graph goes to
# .cache/convert/ for the parity check.
#
# Both repositories are public, so no Hugging Face token is needed.
#
# The sources of the conversion stay in .cache/convert/src/, except the bards v2
# config.json, which has its one copy in models/bards-v2/.
#
# Needs: curl and sha256sum. A conversion also needs docker, about 7 GB of RAM,
# and a 1.7 GB download.
#
# Usage:
#   docker/fetch-models.sh              # fetch, verify, and convert (skips
#                                       # matching files)
#   docker/fetch-models.sh --inputs     # the conversion's sources, tokenizers,
#                                       # configs, and licenses; no ONNX graph
#
# docker/ctl sources this file for the pins and the functions.
#
set -euo pipefail

WOLF_REPO="patronus-studio/wolf-defender-prompt-injection-small"
WOLF_REVISION="bcab2eff97bcabd7227849639e2d0d7a61b46c92"
WOLF_URL="https://huggingface.co/$WOLF_REPO/resolve/$WOLF_REVISION"

BARDS_REPO="bardsai/eu-pii-anonimization-multilang-v2"
BARDS_REVISION="5e61416e77675881185767fc0c67759d48b35592"
BARDS_URL="https://huggingface.co/$BARDS_REPO/resolve/$BARDS_REVISION"

# The SHA-256 of the canonical Apache License 2.0 text, as apache.org serves it.
APACHE_2_SHA256="cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
MODELS_DIR="$PROJECT_DIR/models"
WOLF_DIR="$MODELS_DIR/wolf-small"
BARDS_DIR="$MODELS_DIR/bards-v2"
CONVERT_DIR="$PROJECT_DIR/.cache/convert"
SOURCES_DIR="$CONVERT_DIR/src"
EXPORT_DIR="$PROJECT_DIR/crates/voidwall-ml/export"

# The conversion runs in this image, with the packages of
# export/requirements.txt. The output bytes depend on both.
CONVERT_IMAGE="python:3.14.4@sha256:4a15376f41633421c86c2dda11809afb72b9fa945f6b731e1dffc143e373fc5f"

# One entry per converted graph: the name convert.py gives it, its path here, and
# the SHA-256 that `docker/ctl export-models` prints.
CONVERTED=(
    "wolf-small-model.onnx|$WOLF_DIR/model.onnx|19e451dd6388cb7fc6e610c4d1d0dbc6507997c667f8d86fa54cc191cbbf1bf7"
    "bards-v2-model_quantized.onnx|$BARDS_DIR/onnx/model_quantized.onnx|0ee1028ae341666f42332910cf3e06809336180fcc362bad5be85b5de6b8a2f1"
    "bards-v2-model.onnx|$CONVERT_DIR/bards-v2-model.onnx|8b27664597563856ecfe84e424d2559b413df3d1de177163eb1a611e8af72818"
)

die() {
    echo "fetch-models: $*" >&2
    exit 1
}

sha256() {
    sha256sum "$1" | cut -d' ' -f1
}

# Whether FILE exists with the SHA-256 EXPECTED.
matches() {
    [[ -f "$1" && "$(sha256 "$1")" == "$2" ]]
}

# Downloads URL to DEST unless DEST already has the pinned hash. The download
# is renamed to DEST only after its hash matches, so a failed one never leaves a
# partial file under the real name. The partial file is beside DEST, so the
# rename is atomic; .dockerignore keeps it out of the image.
fetch() {
    local url="$1" dest="$2" expected="$3"
    local name="${dest#"$PROJECT_DIR"/}"

    if matches "$dest" "$expected"; then
        echo "fetch-models: $name already verified"
        return
    fi

    echo "fetch-models: downloading $name..."
    mkdir -p "$(dirname "$dest")"
    # A subshell, so its trap removes the partial file also on an interrupt and
    # leaves the caller's trap in place.
    (
        part="$dest.$$.part"
        trap 'rm -f "$part"' EXIT
        curl -sSfL --retry 3 -o "$part" "$url" || die "download failed for $name"
        actual="$(sha256 "$part")"
        [[ "$actual" == "$expected" ]] \
            || die "SHA-256 mismatch for $name: expected $expected, got $actual"
        mv "$part" "$dest"
    )
    echo "fetch-models: $name verified"
}

# Runs a script of export/ in the pinned image: convert_python WORK ARGS...
# WORK is the only directory the script can write. It also holds the venv, which
# the first run in that directory makes.
convert_python() {
    local work="$1"
    shift
    command -v docker >/dev/null || die "the conversion needs docker"
    mkdir -p "$CONVERT_DIR" "$MODELS_DIR"
    docker run --rm --init --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -v "$PROJECT_DIR/crates/voidwall-ml:$PROJECT_DIR/crates/voidwall-ml:ro" \
        -v "$CONVERT_DIR:$CONVERT_DIR:ro" \
        -v "$MODELS_DIR:$MODELS_DIR:ro" \
        -v "$work:$work" \
        "$CONVERT_IMAGE" bash -c '
            set -e
            venv="$1" requirements="$2"
            shift 2
            if [ ! -e "$venv/.installed" ]; then
                echo "Installing the conversion packages..."
                python -m venv "$venv"
                "$venv/bin/pip" install --quiet --disable-pip-version-check \
                    --require-hashes -r "$requirements"
                touch "$venv/.installed"
            fi
            exec "$venv/bin/python" -I "$@"
        ' bash "$work/venv" "$EXPORT_DIR/requirements.txt" "$@"
}

# Every pinned file that is not an ONNX graph.
fetch_inputs() {
    fetch_model_files
    fetch_sources
}

# The downloaded and written files that ship beside the graphs.
fetch_model_files() {
    fetch "$WOLF_URL/tokenizer.json" "$WOLF_DIR/tokenizer.json" \
        "7e426c3929b44e6ab4c931770b5f22b913280633f5a1c67c81e9ad64decef55c"
    fetch "$WOLF_URL/LICENSE" "$WOLF_DIR/LICENSE" \
        "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"

    fetch "$BARDS_URL/tokenizer.json" "$BARDS_DIR/tokenizer.json" \
        "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f"
    fetch "$BARDS_URL/config.json" "$BARDS_DIR/config.json" \
        "94805ed3a9b851a0a5c49d85c4e2dada1fe57d84838cfca8cddfca5aa53acffa"

    write_bards_license
}

# What only a conversion reads, apart from the bards v2 config.json above.
fetch_sources() {
    fetch "$WOLF_URL/config.json" "$SOURCES_DIR/wolf-small/config.json" \
        "b5bfba7b100b4b1aa361e8160e5593695164d81ca09b47f3b26561332b520218"
    fetch "$WOLF_URL/model.safetensors" "$SOURCES_DIR/wolf-small/model.safetensors" \
        "88574ea37b2aaff38468194c544a5918b5e160fb9ee630bb11bba0aa3f533cf9"
    fetch "$BARDS_URL/model.safetensors" "$SOURCES_DIR/bards-v2/model.safetensors" \
        "523c77eee36814d45065bce31867c119a70bf54d9269eac743aed5e988a29623"
}

# The model's LICENSE: written, never downloaded, and replaced only when it differs.
write_bards_license() {
    [[ "$(sha256 "$PROJECT_DIR/LICENSE")" == "$APACHE_2_SHA256" ]] \
        || die "LICENSE is not the Apache-2.0 text; cannot write models/bards-v2/LICENSE"
    local text
    text="$(
        echo "Source: https://huggingface.co/$BARDS_REPO"
        echo "Revision: $BARDS_REVISION"
        echo "License: Apache-2.0, as declared by the model card. The repository has no"
        echo "LICENSE file; the text below is the Apache License 2.0."
        echo
        cat "$PROJECT_DIR/LICENSE"
    )"
    mkdir -p "$BARDS_DIR"
    if printf '%s\n' "$text" | cmp -s - "$BARDS_DIR/LICENSE"; then
        echo "fetch-models: models/bards-v2/LICENSE up to date"
    else
        printf '%s\n' "$text" > "$BARDS_DIR/LICENSE.$$.part"
        mv "$BARDS_DIR/LICENSE.$$.part" "$BARDS_DIR/LICENSE"
        echo "fetch-models: models/bards-v2/LICENSE written"
    fi
}

# Converts the models and installs the graphs of the given CONVERTED entries,
# all of them or, when one does not match its pin, none. A subshell, so its trap
# removes the work directory and leaves the caller's trap in place.
convert() (
    fetch_sources
    mkdir -p "$CONVERT_DIR"
    work="$(mktemp -d "$CONVERT_DIR/fetch.XXXXXX")"
    trap 'rm -rf "$work"' EXIT

    echo "fetch-models: converting the models..."
    convert_python "$work" "$EXPORT_DIR/convert.py" \
        --wolf-weights "$SOURCES_DIR/wolf-small/model.safetensors" \
        --wolf-config "$SOURCES_DIR/wolf-small/config.json" \
        --bards-weights "$SOURCES_DIR/bards-v2/model.safetensors" \
        --bards-config "$BARDS_DIR/config.json" \
        --out "$work/graphs" \
        || die "the conversion failed"

    wrong=""
    for entry in "$@"; do
        IFS='|' read -r name dest pin <<<"$entry"
        actual="$(sha256 "$work/graphs/$name")"
        if [[ "$actual" != "$pin" ]]; then
            echo "fetch-models: SHA-256 mismatch for ${dest#"$PROJECT_DIR"/}:" \
                "expected $pin, got $actual" >&2
            wrong=1
        fi
    done
    [[ -z "$wrong" ]] || die "the conversion wrote no graph"

    for entry in "$@"; do
        IFS='|' read -r name dest pin <<<"$entry"
        mkdir -p "$(dirname "$dest")"
        mv "$work/graphs/$name" "$dest"
        echo "fetch-models: ${dest#"$PROJECT_DIR"/} converted and verified"
    done
)

# Everything the image ships, and the fp32 bards v2 graph.
fetch_all() {
    local entry name dest pin stale=()
    # A stale graph goes first, so no later failure leaves it under its path.
    for entry in "${CONVERTED[@]}"; do
        IFS='|' read -r name dest pin <<<"$entry"
        if matches "$dest" "$pin"; then
            echo "fetch-models: ${dest#"$PROJECT_DIR"/} already verified"
        else
            rm -f "$dest"
            stale+=("$entry")
        fi
    done
    fetch_model_files
    if ((${#stale[@]})); then
        convert "${stale[@]}"
    fi
    cp "$EXPORT_DIR/notices/wolf-small-MODIFICATIONS" "$WOLF_DIR/MODIFICATIONS"
    cp "$EXPORT_DIR/notices/bards-v2-MODIFICATIONS" "$BARDS_DIR/MODIFICATIONS"
}

main() {
    case "$*" in
        "") fetch_all ;;
        --inputs) fetch_inputs ;;
        *) die "usage: docker/fetch-models.sh [--inputs]" ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
