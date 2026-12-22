# Architecture Decision Records

Record of the NETHR architectural decisions. Each ADR is immutable once
accepted (metadata and typo fixes aside); a change of decision creates a new
ADR that supersedes or amends the previous one.

Possible statuses: `proposed`, `accepted`, `superseded by ADR-xxxx`,
`rejected`.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-modular-monolith-single-crate.md) | Modular monolith in a single crate (lib + bin) | proposed |
| [0002](0002-static-first-no-execution.md) | Static analysis first; never execute the sample | proposed |
| [0003](0003-yara-x-engine.md) | YARA-X as the embedded signature engine | proposed |
| [0004](0004-clamav-external-engine.md) | ClamAV as an external engine via clamd/clamscan | accepted |
| [0005](0005-binary-parsing-pure-rust-lief-deferred.md) | Binary parsing in pure Rust; LIEF deferred | proposed |
| [0006](0006-sqlite-rusqlite.md) | SQLite via bundled rusqlite and report snapshot | proposed |
| [0007](0007-json-first-cli-contract.md) | JSON-first contract, structured errors, and exit codes | proposed |
| [0008](0008-verdict-model.md) | Deterministic verdict with coverage, no numeric score | proposed |
| [0009](0009-mcp-rmcp-stdio-first.md) | MCP via rmcp, stdio first, mandatory roots | accepted |
| [0010](0010-archive-handling.md) | Archive files without extraction and with limits | accepted |
| [0011](0011-config-and-paths.md) | Home, TOML configuration, and atomic writes | proposed |
| [0012](0012-hashdb-and-virustotal.md) | Mandatory local HashDB and opt-in VirusTotal SHA-256 lookup | accepted |
| [0013](0013-time-and-yara-x-proto-code.md) | Use `time` and YARA-X committed proto code; remove `chrono` | accepted |
| [0014](0014-lief-spike-not-adopted.md) | LIEF spike: not adopted; goblin stays | accepted |
| [0015](0015-sandbox-adapter-and-quarantine.md) | External sandbox adapter and local quarantine, with threat model | accepted |

## Template

```
# ADR-xxxx — Title

Status: proposed | accepted | superseded by ADR-xxxx | rejected
Date: YYYY-MM-DD

## Context
## Decision
## Consequences
## Alternatives considered
## References
```
