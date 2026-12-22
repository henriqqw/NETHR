# NETHR — Specifications

This directory is the source of truth for NETHR requirements. Code, tests, and
documentation derive from these specifications; when the implementation
requires a contract change, the spec changes first (SDD) and the relevant
decision gets an ADR in `ADR/`.

## Status

| Spec | Title | Status |
|---|---|---|
| [001](001-product-scope.md) | Scope, principles, and requirements | Draft for approval |
| [002](002-analysis-pipeline.md) | Analysis pipeline, findings, and verdict | Draft for approval |
| [003](003-cli-contract.md) | CLI contract, output, and exit codes | Draft for approval |
| [004](004-engines-and-rules.md) | Signature engines, status, and rules | Draft for approval |
| [005](005-storage-and-reports.md) | Persistence, history, and reports | Draft for approval |
| [006](006-mcp-contract.md) | MCP server and tools | Draft for approval |
| [007](007-security-and-limits.md) | Security, limits, and threat model | Draft for approval |
| [008](008-sandbox-and-quarantine.md) | Quarantine and opt-in dynamic sandbox (Phase 5) | Accepted; quarantine implemented, sandbox not implemented |

Gate G0 passed 2026-12-21; Phase 1 is completed (exit criteria verified on
Windows and Linux) and the HashDB/VirusTotal engines are implemented. Specs
stay "Draft for approval" until the maintainer approves them. The actual state is in the **Status**
section of the root `README.md`.

## Conventions

- **MUST / SHALL** = mandatory; **SHOULD** = recommended, deviation requires
  justification in an ADR or code comment; **MAY** = optional.
- Identifiers: `FR-xxx` functional requirement, `NFR-xxx` non-functional,
  `SEC-xxx` security, `CLI-xxx` CLI contract, `MCP-xxx` MCP tool,
  `LIM-xxx` resource limit, `ERR-xxx` error code.
- Output JSON has an integer `schema_version` (`1` on the 0.x line) and a
  discriminant `kind`. Incompatible changes increment `schema_version`; new
  optional fields do not.
- Every requirement has an observable acceptance criterion (test, command, or
  artifact). "It compiles" is not a criterion.
- Test fixtures are synthetic or the EICAR standard. Real malware samples do
  not enter the repository.
- Roadmap and phases: [ROADMAP.md](../ROADMAP.md). Decisions: [ADR/](../ADR/README.md).
  Environment research and audit: [docs/RESEARCH.md](../docs/RESEARCH.md).
