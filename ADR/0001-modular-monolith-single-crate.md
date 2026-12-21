# ADR-0001 — Modular monolith in a single crate (lib + bin)

Status: proposed · Date: 2026-12-21

## Context

NETHR needs decoupled, testable modules (analysis, engines, verdict,
persistence, reports, CLI, MCP), but the requirement also demands YAGNI/KISS
and no giant scaffold. A multi-crate workspace on day zero would create
compilation boundaries without a real consumer.

## Decision

- A single Cargo package `nethr`, edition 2024, with `src/lib.rs` (library) and
  `src/main.rs` (binary `nethr`).
- Modules by responsibility: `cli`, `app` (synchronous use cases),
  `domain` (pure types), `analysis` (analyzers), `engines`, `verdict`,
  `storage`, `report`, `mcp`, `config`, `security`.
- CLI and MCP are thin adapters over the same `app` services; there is no
  analysis logic inside `cli` or `mcp`.
- Traits (ports) are introduced only where there is more than one real
  implementation or a proven test seam. Signature engines have a trait because
  YARA-X, ClamAV, HashDB, and VirusTotal share the same contract.
- Async (Tokio) is restricted to the MCP server. The analysis pipeline is
  synchronous; MCP calls the use cases via `spawn_blocking`.
- Extraction into a workspace (`nethr-core`, `nethr-cli`, …) happens only when
  there is external reuse, a need for isolated compilation, or a security
  boundary that justifies it — with a new ADR.

## Consequences

- Simple build and tests; one `Cargo.toml` to understand.
- Boundaries become import/review discipline, not a compiler barrier.
- Integration tests use the library directly; CLI tests run the binary.
- Migrating to a workspace later is possible without rewriting capabilities.

## Alternatives considered

- **Immediate multi-crate workspace:** manifest, feature, and versioning
  overhead without concrete benefit; deferred.
- **Only `main.rs`:** makes unit testing and reuse by MCP harder; rejected.
- **Full hexagonal architecture with traits for everything:** abstractions
  without a second use case; violates YAGNI; rejected.

## References

- `specs/001-product-scope.md` §6
- `ARCHITECTURE.md`
