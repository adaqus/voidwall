# distribution Specification

## Purpose
States what the Voidwall image ships besides the binary: the default models and their
licenses, a default configuration, and the license notices of everything linked into it.
It also states how a dependency license that is not allowed is stopped, how the image
names its version, and how a release is cut and published.

## Requirements

### Requirement: The image ships the license notices of what the binary links

The image SHALL ship, under `/usr/share/doc/voidwall/`:

- the license and copyright text of every third-party Rust crate linked into the
  `voidwall` binary, in one generated notices file
- ONNX Runtime's `LICENSE` and `ThirdPartyNotices.txt` from tag v1.28.0, unchanged
- the Apache-2.0 license text of `pykeio/ort-artifacts`, whose build patches are compiled
  into the ONNX Runtime archive
- a pointer to Eigen's upstream source, because Eigen inside ONNX Runtime is MPL-2.0
- the CC BY 4.0 attribution and the BSD 3-Clause license text of the WHATWG HTML named
  character reference list, which the binary carries as a table generated from that list

The crate notices file SHALL be generated from `Cargo.lock` at build time, so it cannot
drift from the crates that are linked.

#### Scenario: The notices are in the image

- **WHEN** the image is built
- **THEN** `/usr/share/doc/voidwall/` holds the crate notices file, ONNX Runtime's `LICENSE`
  and `ThirdPartyNotices.txt`, the pyke Apache-2.0 text, the Eigen source pointer, and the
  WHATWG CC BY 4.0 attribution and BSD 3-Clause license text

#### Scenario: A new crate is added

- **WHEN** a dependency is added to the workspace and the image is rebuilt
- **THEN** the generated crate notices file contains that crate's license text

### Requirement: A dependency under a license that is not allowed fails the build

The release build and CI SHALL run a license check over every crate in the dependency
graph. A crate whose license is not on the allowlist SHALL fail the check, and the build
SHALL stop. The allowlist SHALL NOT block MIT or Apache-2.0, so either remains open for
Voidwall's own license.

#### Scenario: Every license is allowed

- **WHEN** the license check runs on the current dependency graph
- **THEN** it passes

#### Scenario: A license is not allowed

- **WHEN** a crate's license is not on the allowlist
- **THEN** the license check fails and names the crate and its license

### Requirement: The image ships Oniguruma's license

The image SHALL ship Oniguruma's `COPYING` file, unchanged from the copy bundled in the
`onig_sys` crate version that `Cargo.lock` pins, under `/usr/share/doc/voidwall/oniguruma/`.
Oniguruma is C code compiled into the binary through `onig_sys`, under BSD-2-Clause. The
crate declares its license as MIT, so neither the license gate nor the generated crate
notices carry Oniguruma's own text.

#### Scenario: The Oniguruma license is in the image

- **WHEN** the image is built
- **THEN** `/usr/share/doc/voidwall/oniguruma/COPYING` exists and is byte for byte the
  `oniguruma/COPYING` of the pinned `onig_sys` crate

### Requirement: The image ships the default models and their licenses

The image SHALL ship, under `/opt/voidwall/models/`, the model files that
`docker/fetch-models.sh` pins, each with the SHA-256 hash that script pins:

- `wolf-small/model.onnx`, `wolf-small/tokenizer.json`, and `wolf-small/LICENSE`
- `bards-v2/onnx/model_quantized.onnx`, `bards-v2/tokenizer.json`,
  `bards-v2/config.json`, and `bards-v2/LICENSE`

#### Scenario: The model files are in the image

- **WHEN** the image is built
- **THEN** each file above exists under `/opt/voidwall/models/` and has the hash that
  `docker/fetch-models.sh` pins for it, and `bards-v2/LICENSE` is the file that script
  writes

### Requirement: The image starts with a default configuration

The image SHALL ship a config file at `/etc/voidwall/voidwall.toml` and SHALL set
`VOIDWALL_CONFIG` to that path, so the image starts with no argument and no mounted
file. The file SHALL enable the REST API and SHALL NOT enable the reverse proxy. It
SHALL declare the guards of `docker/voidwall.toml` with the same settings: the regex
`pii` guard, the `invisible_text` guard, the `prompt_injection` guard on wolf-small, and
the `pii_ml` guard on bards-v2, with their model paths under `/opt/voidwall/models/`.
The regex `pii` guard SHALL ignore `PERSON_NAME`, and the `pii_ml` guard SHALL NOT list
`PERSON_NAME` in its `labels`, so no guard reports `PERSON_NAME`. The check on
`Every Monday at 8am` guards against the regex `pii` guard's calendar-word false
positive, in case an operator turns regex names back on.

The file SHALL hold two commented blocks of reverse proxy routes. The LM Studio block
SHALL name the upstream `http://host.docker.internal:1234`, and the Ollama block SHALL
name the upstream `http://host.docker.internal:11434`. Each block SHALL hold a
`/v1/chat/completions` route with `format = "openai-chat"` and a `/` route with the
generic format, both to its upstream.

#### Scenario: The image starts with no argument

- **WHEN** the image runs with no argument and no mounted file
- **THEN** `/readyz` answers 200 once the guards have loaded
- **AND** a `/v1/scan` request whose text is a known prompt injection answers with a
  `PROMPT_INJECTION` finding
- **AND** a `/v1/scan` request whose text holds a tag run answers with an
  `INVISIBLE_TEXT` finding
- **AND** a `/v1/scan` request whose text is `Every Monday at 8am` answers with no
  `PERSON_NAME` finding
- **AND** a `/v1/scan` request whose text holds a person's name answers with no
  `PERSON_NAME` finding from any guard
- **AND** a `/v1/scan` request whose text holds an email address answers with an
  `EMAIL_ADDRESS` finding from the `pii_ml` guard
- **AND** nothing listens on the reverse proxy port

#### Scenario: The operator turns on the LM Studio block

- **WHEN** the default config has `reverse_proxy.enabled = true` and the LM Studio block
  uncommented
- **THEN** `voidwall --validate` on the file passes

#### Scenario: The operator turns on the Ollama block

- **WHEN** the default config has `reverse_proxy.enabled = true` and the Ollama block
  uncommented
- **THEN** `voidwall --validate` on the file passes

#### Scenario: The operator copies the default config out

- **WHEN** the operator runs the image with `--print-config`
- **THEN** stdout is byte for byte `/etc/voidwall/voidwall.toml`

### Requirement: The image names its version

The image SHALL carry the OCI labels `org.opencontainers.image.version`, set to the
version, `org.opencontainers.image.revision`, set to the commit the image was built
from, and `org.opencontainers.image.source`, set to the repository URL.

#### Scenario: A released image is inspected

- **WHEN** the operator inspects the image of release `X.Y.Z`
- **THEN** its version label is `X.Y.Z` and its revision label is the commit that tag
  `vX.Y.Z` points to

### Requirement: A release is cut locally from main

`docker/ctl release` SHALL refuse, and change nothing, when the working tree has
uncommitted changes, the current branch is not `main`, local `main` is behind or has
diverged from `origin/main`, or the tag of the next version already exists locally or on
`origin`.

Otherwise it SHALL compute the next version from the conventional commits since the last
version tag, or take `0.1.0` when there is no version tag. It SHALL write that version to
`[workspace.package] version` and `Cargo.lock`, write `CHANGELOG.md`, commit, and tag
`v<version>`. It SHALL push the commit and the tag only after the operator confirms.

`CHANGELOG.md` SHALL hold one section per version, with its conventional commits grouped
by type. It SHALL leave out the commits that are not conventional.

#### Scenario: The tree is not clean

- **WHEN** the operator runs `docker/ctl release` with an uncommitted change
- **THEN** the script exits non-zero, and no file, commit, or tag is changed

#### Scenario: Local main is behind origin

- **WHEN** `origin/main` has a commit that local `main` does not have
- **THEN** the script exits non-zero, and no file, commit, or tag is changed

#### Scenario: The first release

- **WHEN** the operator runs `docker/ctl release` on a repository with no version tag
- **THEN** the version is `0.1.0`, and the tag is `v0.1.0`

#### Scenario: The operator declines the push

- **WHEN** the script asks for confirmation and the operator declines
- **THEN** nothing is pushed

### Requirement: A version tag publishes the image

When a tag `vX.Y.Z` is pushed, the release workflow SHALL run the license gate, Clippy,
and the workspace tests, build the image for `linux/amd64` only, and run a smoke test on
it: `/readyz` answers 200, `voidwall --version` prints `X.Y.Z`, and a `/v1/scan` request
with a known prompt injection answers with a `PROMPT_INJECTION` finding. A failure of any
of these steps SHALL publish nothing.

When every step passes, the workflow SHALL push the image to `ghcr.io/adaqus/voidwall`
with the tags `X.Y.Z`, `X.Y`, and `latest`, attest the build provenance of the pushed
digest, and create a GitHub Release named `vX.Y.Z` whose notes are the `X.Y.Z` section of
`CHANGELOG.md`.

#### Scenario: A release tag is pushed

- **WHEN** tag `vX.Y.Z` is pushed and every step passes
- **THEN** `ghcr.io/adaqus/voidwall:X.Y.Z`, `:X.Y`, and `:latest` name one digest for
  `linux/amd64`
- **AND** a provenance attestation for that digest verifies for the repository
- **AND** the GitHub Release `vX.Y.Z` carries the `X.Y.Z` section of `CHANGELOG.md`

#### Scenario: The smoke test fails

- **WHEN** the image built from the tag does not pass the smoke test
- **THEN** no image is pushed, no attestation is made, and no GitHub Release is created

### Requirement: A manual dry run publishes nothing

The release workflow SHALL also run on a manual trigger. A manual run SHALL run the
checks, the build, and the smoke test, and SHALL NOT push an image, make an attestation,
or create a GitHub Release.

#### Scenario: A dry run on main

- **WHEN** the operator starts the workflow by hand on `main`
- **THEN** the image is built and smoke-tested, and nothing is published
