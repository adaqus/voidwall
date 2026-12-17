## ADDED Requirements

### Requirement: The verdict cache is a top-level section

The config SHALL accept a top-level `[verdict_cache]` section with two keys: `enabled`, a
boolean that defaults to `true`, and `max_size_mib`, an integer from 1 to 17592186044415
(2^44 − 1, the largest value whose size in bytes fits in 64 bits) that defaults to 64. A
config without the section SHALL get both defaults. Validation SHALL reject a
`max_size_mib` below 1, above 17592186044415, or not an integer, and any other key in the
section, and the proxy SHALL NOT start.

#### Scenario: The section is absent

- **WHEN** the config has no `[verdict_cache]` section
- **THEN** the verdict cache is on with 64 MiB

#### Scenario: The cache is turned off

- **WHEN** the config sets `verdict_cache.enabled = false`
- **THEN** the proxy starts with the verdict cache off

#### Scenario: A custom size

- **WHEN** the config sets `verdict_cache.max_size_mib = 256`
- **THEN** the verdict cache holds at most 256 MiB

#### Scenario: Zero size

- **WHEN** the config sets `verdict_cache.max_size_mib = 0`
- **THEN** validation fails naming `max_size_mib` and the proxy does not start

#### Scenario: The largest size

- **WHEN** the config sets `verdict_cache.max_size_mib = 17592186044415`
- **THEN** the config is accepted

#### Scenario: A size above the largest

- **WHEN** the config sets `verdict_cache.max_size_mib = 17592186044416`
- **THEN** validation fails naming `max_size_mib` and the proxy does not start

#### Scenario: A negative size

- **WHEN** the config sets `verdict_cache.max_size_mib = -1`
- **THEN** validation fails naming `max_size_mib` and the proxy does not start

#### Scenario: A size that is not an integer

- **WHEN** the config sets `verdict_cache.max_size_mib = "64"`
- **THEN** validation fails naming `max_size_mib` and the proxy does not start

#### Scenario: An unknown key

- **WHEN** the config sets `verdict_cache.ttl_secs = 60`
- **THEN** validation fails naming `ttl_secs` and the proxy does not start
