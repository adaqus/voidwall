## MODIFIED Requirements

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

