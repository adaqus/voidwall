# Review Rules

Never expose PII values while reviewing logs, fixtures, eval data, errors, or command
output. Refer to PII by kind, span, count, or a safe placeholder.

If the change has an OpenSpec change in `openspec/changes/<name>/`, read all its artifacts.

## Project Checks

- PII values never enter logs, metrics, error responses, tracing fields, or cache keys.
- Async code sends scanner work through `ScannerPool`; it never calls `pii::Scanner`
  directly on a Tokio runtime thread.
- Proxy consumers call `pii::resolve_overlaps` before counting or reporting,
  or incrementing detection metrics.
- A detection blocks with a fixed 403 and short-circuits forwarding. There is no
  redact action, no header action, and nothing that rewrites a message.
- Scanner and limit failures follow `on_error`, and error metrics record the outcome.
- Per-route overrides replace defaults rather than merging with them.
- New configuration fields have startup validation and valid and invalid tests.
- Detector changes update inventories, validators, parameterized tests, benchmarks, and
  overlap priorities when applicable.
- Request and response body buffers are not retained after scanning.
- Observable behavior matches the applicable OpenSpec delta and built specs.
- A change to a metric family, its labels, its buckets, or what it measures updates
  the queries, legends, and descriptions in `docker/grafana/dashboards/voidwall.json`.
- Tests cover regressions, boundary cases, error paths, and externally visible behavior.
  Every spec scenario maps to a test, and each test asserts what its name and scenario
  claim.
- A change a user can see updates the pages in `docs/` that the `docs-sync` map names,
  and the pages keep the rules in `docs/AGENTS.md`. No page describes unbuilt behavior.
