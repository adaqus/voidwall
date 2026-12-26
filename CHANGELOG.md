# Changelog

All notable changes to Voidwall. Each section lists the conventional commits of
one release, grouped by type.

## [0.13.1] - 2026-12-26

### Bug Fixes

- Clippy fix

### Build

- **deps:** Bump transformers in /crates/voidwall-ml/parity
- **deps:** Bump hyper-util from 0.1.21 to 0.1.22
- **deps:** Bump http-body-util from 0.1.3 to 0.1.5
- **deps:** Bump serde from 1.0.229 to 1.0.230
- **models:** Convert the default models at build time
- **deps:** Bump unicode-segmentation from 1.13.3 to 1.14.0
- **deps:** Bump tikv-jemallocator from 0.7.0 to 0.8.0
- **deps:** Bump tracing-subscriber from 0.3.23 to 0.3.24
- **deps:** Bump getrandom from 0.3.4 to 0.4.3
- **deps:** Bump rustls from 0.23.48 to 0.23.49

### CI

- **deps:** Bump taiki-e/install-action from 2.90.16 to 2.91.1
- **deps:** Bump taiki-e/install-action from 2.91.1 to 2.91.7

## [0.13.0] - 2026-12-18

### Features

- **BREAKING** **engine:** Add a local verdict cache for request units

## [0.12.0] - 2026-12-15

### Features

- **guards:** Add intra_op_threads so one long input runs on several cores per model session

### Documentation

- **readme:** Add a Windows quick start before the Linux one
- **backlog:** Add the local verdict cache, ahead of the L1 gate

### Build

- **deps:** Bump memchr from 2.8.3 to 2.8.4
- **deps:** Bump serde_json from 1.0.154 to 1.0.157
- **deps:** Bump rcgen from 0.14.10 to 0.14.12
- **deps:** Bump crc32fast from 1.5.5 to 1.5.6
- **deps:** Bump transformers in /crates/voidwall-ml/parity
- **deps:** Move upstream TLS to the aws-lc-rs provider

### CI

- **deps:** Bump taiki-e/install-action from 2.90.11 to 2.90.16

### Chores

- Caveman skill

## [0.11.0] - 2026-12-09

### Features

- **install:** Add a Windows setup script and Windows docs
- **install:** Add a Windows setup script and Windows docs - improvements
- **install:** Add a Windows setup script and Windows docs - improvements
- **install:** Add a Windows setup script and Windows docs - improvements 3

### Bug Fixes

- **pii:** Make overlap kind priority a total order
- **install:** Install from the winget source only, and show installer progress
- **install:** Reload PATH after installs so docker finds its credential helper

### Documentation

- Mark Docker Desktop on Windows as tested
- Stop saying that Voidwall needs a Linux host

### Tests

- **eval:** Add injection false-positive harness for encoded text

### Build

- **deps:** Bump transformers in /crates/voidwall-ml/parity
- **deps:** Bump memchr from 2.8.0 to 2.8.3
- **deps:** Bump regex from 1.13.1 to 1.13.2
- **deps:** Bump tracing-subscriber from 0.3.22 to 0.3.23
- **deps:** Bump serde from 1.0.228 to 1.0.229
- **deps:** Bump clap from 4.6.7 to 4.6.10

### CI

- **deps:** Bump taiki-e/install-action from 2.90.8 to 2.90.11
- Test the Windows setup script on Windows PowerShell 5.1

### Chores

- **agents:** Use built-in code review in OpenSpec step 7

## [0.10.0] - 2026-11-30

### Features

- **engine:** Decode percent-encoding and HTML entities in bodies

### Documentation

- **recipes:** Add Open WebUI recipe with proxy and Function options
- Add the proposal-review skill and its OpenSpec workflow step

### Tests

- **metrics:** Use protobuf 3 getters from prometheus 0.14

### Build

- **deps:** Bump hyper-util from 0.1.20 to 0.1.21
- **deps:** Bump procfs from 0.17.0 to 0.18.0
- **deps:** Bump log from 0.4.29 to 0.4.35
- **deps:** Bump prost from 0.14.4 to 0.14.6
- **deps:** Bump prometheus from 0.13.4 to 0.14.0
- **deps:** Bump bytes from 1.11.1 to 1.12.2
- **deps:** Bump unicode-normalization from 0.1.25 to 0.1.26
- **deps:** Bump tikv-jemallocator from 0.6.1 to 0.7.0
- **deps:** Bump toml from 0.8.23 to 1.2.0+spec-1.1.0
- **deps:** Bump regex-syntax from 0.8.11 to 0.8.12
- **deps:** Bump transformers in /crates/voidwall-ml/parity

### CI

- **deps:** Bump taiki-e/install-action from 2.90.3 to 2.90.5
- **deps:** Bump taiki-e/install-action from 2.90.5 to 2.90.8

## [0.9.0] - 2026-11-19

### Features

- **BREAKING** **config:** Report PERSON_NAME from pii_ml only in the default config
- **BREAKING** **config:** Report no PERSON_NAME from any guard in the default config

## [0.8.0] - 2026-11-17

### Features

- **BREAKING** **proxy:** Normalize hidden Unicode for scan_view guards and add the invisible_text guard
- **BREAKING** **proxy:** Decode base64 and hex runs in request bodies for every guard view

## [0.7.0] - 2026-11-17

### Features

- **BREAKING** **proxy:** Scan decoded JSON string values and reject duplicate keys

### Documentation

- Name 0.6.1 in the release tag examples
- **recipes:** Add AnythingLLM prompt injection screenshot, test with 0.6.1

### Tests

- **startup:** Build one scanner in the international warning tests

### Build

- **deps:** Bump hyper from 1.8.1 to 1.12.0
- **deps:** Bump vectorscan-rs from 0.0.5 to 0.0.6
- **deps:** Bump clap from 4.5.60 to 4.6.7
- **deps:** Bump crc32fast from 1.5.0 to 1.5.5
- **deps:** Bump utoipa from 5.5.0 to 6.0.0
- **deps:** Bump transformers in /crates/voidwall-ml/parity

### CI

- **deps:** Bump taiki-e/install-action from 2.90.0 to 2.90.3

## [0.6.1] - 2026-11-12

### Bug Fixes

- **pii:** Satisfy clippy needless_bool in UK validators

## [0.6.0] - 2026-11-12

### Features

- **reverse proxy:** Upstream TLS support

### Documentation

- List https upstreams as built

### Chores

- **openspec:** Archive upstream TLS and request identity encoding changes

## [0.5.2] - 2026-11-12

### Documentation

- Name v0.5.1 in the docs tag and image pin examples

### Build

- **deps:** Bump axum from 0.8.8 to 0.8.9
- **deps:** Bump lazy_static from 1.5.0 to 1.5.1
- **deps:** Bump test-case from 3.4.0 to 3.4.1
- **deps:** Bump reqwest from 0.12.28 to 0.13.5
- **deps:** Allow the Zlib license, with deny.toml and about.toml
- **deps:** Bump serde_json from 1.0.149 to 1.0.154
- **deps:** Turn off the default features of reqwest
- **deps:** Bump torch to 2.15.0 and transformers to 5.22.1 in parity

### CI

- **deps:** Bump taiki-e/install-action from 2.87.32 to 2.90.0

## [0.5.1] - 2026-11-10

### Bug Fixes

- **api:** Answer an oversize body with the JSON 413

### Documentation

- Add user docs rules and the docs-sync skill
- **openspec:** Archive add-hidden-context-guard
- Move internal docs to docs/dev and add the docs index
- Add the configuration, API, and guards reference
- Add the about, quick start, hardware, and OWASP pages
- Add the LiteLLM and AnythingLLM recipes and shorten the README
- Add the Ollama recipe
- Move the LM Studio steps to their own recipe and clarify guard pages
- Move the LM Studio steps to their own recipe and clarify the Ollama setup
- Describe the project as alpha and state what is tested
- Describe the project as alpha in CONTRIBUTING

### Chores

- Update prompt injection thresholds

## [0.5.0] - 2026-11-05

### Features

- **BREAKING** **pii:** Report only public IP addresses as IP_ADDRESS

### Bug Fixes

- **pii:** Stop matching IPv6 inside code paths such as std::cell
- **pii:** Stop matching IPv6 inside code paths such as std::cell
- **image:** Leave IP_ADDRESS to the regex PII guard in the default pii_ml config

## [0.4.0] - 2026-11-04

### Features

- **BREAKING** **pii:** Add 20 secret kinds and a known-sample deny list

### Chores

- Increase prompt injection threshold for anythingllm experimental config

## [0.3.0] - 2026-10-31

### Features

- **guard:** Add the hidden_context guard for OWASP LLM08

### Bug Fixes

- **pii:** Apply custom regex rules to JSON and CSV bodies

### Build

- **deps:** Bump transformers in /crates/voidwall-ml/parity
- **deps:** Bump crossbeam-channel from 0.5.15 to 0.5.17
- **deps:** Bump regex from 1.12.3 to 1.13.1
- **deps:** Bump memmap2 from 0.9.11 to 0.9.12
- **deps:** Bump tokio-util from 0.7.18 to 0.7.20
- **deps:** Bump criterion from 0.5.1 to 0.8.2

### CI

- **deps:** Bump taiki-e/install-action from 2.87.30 to 2.87.32

## [0.2.0] - 2026-10-28

### Features

- **api:** Add a per-guard breakdown to the /v1/scan response

### Build

- **deps:** Bump rustls from 0.23.45 to 0.23.46

## [0.1.2] - 2026-10-27

### Bug Fixes

- **release:** Regenerate the OpenAPI document when cutting a release

## [0.1.1] - 2026-10-27

### Documentation

- **openspec:** Archive release-cpu-image
- **readme:** Quick start with docker run and /v1/scan

### Build

- **docker:** Run the image as non-root UID 65532

## [0.1.0] - 2026-10-27

### Features

- **release:** Ship the models and a default config in the image
- **release:** Remove temporary image build trigger

### Bug Fixes

- Stop the start when a listener cannot bind

### Documentation

- **parity:** Update the torch delta and pin for torch 2.14.1

### Tests

- Fix the port race in the startup integration tests
- Fix the port race in the model guard integration tests

### Build

- **deps:** Bump ort to 2.0.0-rc.15
- **deps:** Remove unused rcgen
- **deps:** Bump test-case from 3.3.1 to 3.4.0
- **deps:** Bump futures-util from 0.3.32 to 0.3.34
- **deps:** Remove unused rustls and tokio-rustls
- **deps:** Bump tokenizers to 0.23.2 and transformers to 5.20.2
- **deps:** Bump torch in /crates/voidwall-ml/parity

### CI

- Enforce Conventional Commits
- Cancel pending check builds superseded by a newer push
- **deps:** Bump actions/checkout from 5.1.0 to 7.0.1
- **deps:** Bump actions/cache from 4.3.0 to 6.1.0
- **deps:** Bump taiki-e/install-action from 2.87.24 to 2.87.30

