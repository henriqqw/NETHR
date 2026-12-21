# ADR-0007 — JSON-first contract, structured errors, and exit codes

Status: proposed · Date: 2026-12-21

## Context

The main consumer includes AI agents and scripts. Human text is ambiguous and
fragile to parse; errors must be classified without capturing stderr; the same
contract must serve CLI, persistence, and MCP.

## Decision

- Rust types (`serde`) are the source of truth for models; JSON is the machine
  contract. Markdown/HTML/text are renderings of the same model.
- Uniform envelope `{ "schema_version": 1, "kind": "...", "data": ... }`;
  errors use `{ "schema_version": 1, "kind": "error", "error": { code,
  message, details } }`.
- In `--format json`, stdout contains exactly one document (result or error);
  logs and diagnostics go to stderr. The process uses stable exit codes: 0
  result, 1 operational error, 2 invalid usage, 3 `--fail-on` reached, 4
  policy/limit.
- Error codes are a closed list in spec 003; new codes require updating the
  spec and a test.
- `schemars` generates JSON Schema for MCP tool inputs/outputs and for contract
  validation; schema snapshots are verified in tests.
- An incompatible change increments `schema_version`; new optional fields do
  not increment it.
- `--fail-on` gives explicit control over the exit code by verdict; the default
  `never` keeps 0 for a completed analysis.

## Consequences

- Agents do not need to parse human text; contract tests are direct.
- Every new command must define its model, errors, and exit codes before coding
  (SDD).
- Human renderings can evolve without breaking automation, as long as JSON
  remains compatible.

## Alternatives considered

- **Ad hoc JSON per command:** inconsistency and rework with MCP; rejected.
- **Text only with optional `--json`:** JSON becomes a second-class citizen;
  rejected.
- **Exit code = verdict always (LMD style):** forces a caller that wants the
  report to treat "malicious" as an error; explicit `--fail-on` is better.

## References

- `specs/003-cli-contract.md`
- LMD JSON v1.2 and exit codes (`docs/RESEARCH.md`)
- ThreatFlux file-scanner (JSON + MCP)
