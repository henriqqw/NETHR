# NETHR — Architecture

> Status (2026-12-22): **Phase 1 is implemented, with the ClamAV, HashDB, and
> VirusTotal engines, the ZIP analyzer, the script heuristics, the HTML
> report, `rules update` (`src/rules.rs`), the MCP stdio adapter
> (`src/mcp.rs`), and the Phase 4 document analyzers (`pdf`, `ole`, `ooxml`)
> with in-memory ZIP entry scanning, the quarantine store
> (`src/quarantine.rs`), and the CAPEv2 sandbox client (`src/sandbox.rs`)**; specs and ADRs are still drafts/proposals pending
> acceptance unless marked accepted. This document describes the
> architecture as built and the rules the implementation follows.

## 1. One-sentence view

A synchronous static triage core that turns a file's bytes into a typed
report, with verdict and coverage, exposed by two thin adapters: CLI and MCP.

## 2. Structural principles

1. **One core, two adapters.** CLI and MCP call the same use cases. No analysis
   or verdict rule lives in `cli` or `mcp`.
2. **Data before effects.** The pipeline produces a typed model
   (`AnalysisReport`) before any rendering/persistence. JSON, Markdown, HTML,
   text, and MCP output derive from that model.
3. **Analysis ≠ signature.** Static analyzers extract facts and anomalies;
   signature engines compare against rules/signatures. Both produce the same
   `Finding` type.
4. **Limits as part of the result.** Truncations and engine failures become
   `coverage.limitations`, not silent exceptions.
5. **No execution.** No code path executes the sample
   ([ADR-0002](ADR/0002-static-first-no-execution.md)).
6. **Explicit boundaries.** Module dependencies point inward
   (`cli`/`mcp` → `app` → `domain`/ports; infrastructure implements ports).

## 3. Layers and modules

```
┌───────────────────────────────┐  ┌───────────────────────────────┐
│ cli (clap, text render)       │  │ mcp (rmcp, stdio)             │
└───────────────┬───────────────┘  └───────────────┬───────────────┘
                │                                  │
                ▼                                  ▼
┌───────────────────────────────────────────────────────────────────┐
│ app — synchronous use cases: ScanService, HashService,            │
│ HistoryService, ReportService, EngineService, RulesService        │
└──────┬───────────────┬───────────────┬───────────────┬────────────┘
       ▼               ▼               ▼               ▼
┌────────────┐  ┌────────────┐  ┌────────────┐  ┌────────────────────┐
│ analysis   │  │ engines    │  │ verdict    │  │ storage / report   │
│ identify   │  │ yara_x     │  │ policy     │  │ sqlite, json/md/   │
│ hash       │  │ clamav     │  │ coverage   │  │ html/text          │
│ pe / elf   │  │ hashdb/vt  │  │ reasons    │  │                    │
│ strings    │  └────────────┘  └────────────┘  └────────────────────┘
│ zip/script │
└────────────┘
       ▲               ▲               ▲               ▲
       └───────────────┴───────┬───────┴───────────────┘
                               │
                    ┌──────────┴──────────┐
                    │ domain — pure types │
                    │ Finding, Verdict,   │
                    │ AnalysisReport,     │
                    │ FormatId, Error     │
                    └─────────────────────┘
     cross-cutting: config · security (limits, paths, sanitization) · logging
```

The diagram shows the logical layers. The implemented source modules
(`src/*.rs` and `src/*/`) and their actual internal imports are:

| Module | Responsibility | Depends on (internal) |
|---|---|---|
| `error` | `NethrError`: stable error codes, messages, details, exit class | — |
| `domain` | pure types and contract enums (`Finding`, `Severity`, `Verdict`, `AnalysisReport`, `EngineStatus`, …); no I/O | `error` |
| `security` | path policy (ADS/device paths), terminal sanitization, file guards | `error` |
| `config` | TOML, env, defaults, home resolution, limits; unknown-key validation | `error` |
| `analyze` | format identification, strings, indicators, PE/ELF/ZIP/script analyzers (`identify`, `strings`, `indicators`, `pe`, `elf`, `zip`, `script`), and document analyzers (`document` shared collector, `pdf`, `ole`, `ooxml`) | `config`, `domain`, `security` |
| `engines` | engine selection/status + YARA-X (`yara`), ClamAV (`clamav`), HashDB (`hashdb`), VirusTotal (`virustotal`) | `config`, `domain`, `error`, `security` |
| `verdict` | versioned verdict policy and coverage consolidation | `domain` |
| `pipeline` | per-file analysis orchestration: identify → hash → analyzers → engines → verdict | `analyze`, `config`, `domain`, `engines`, `error`, `security`, `verdict` |
| `storage` | SQLite: schema, migrations, transactional writes, history queries | `domain`, `error` |
| `report` | JSON (via serde), Markdown, HTML (`report::html`, CSP, no script), and text renderers; escaping/sanitization | `domain`, `error`, `security` |
| `app` | use cases (scan/batch, hash, history, report, engine status); path walking; composition | `config`, `domain`, `engines`, `error`, `pipeline`, `security`, `storage`, `verdict` |
| `cli` | clap definition, error → exit code mapping, stdout rendering, atomic `--output` | `app`, `config`, `domain`, `error`, `report`, `security` |
| `sandbox` | CAPEv2 HTTP client: settings validation, network→route mapping, multipart submit, status polling with deadline and stop, bounded report import into `Analysis::dynamic`; never executes anything | `config`, `domain`, `error`, `security` |
| `quarantine` | content-addressed store under `<data_dir>/quarantine`: verified copy, read-only objects, metadata JSON, `events.jsonl`, restore to a new path; never opens a sample except as bytes | `error`, `pipeline` (timestamp), `security` |
| `mcp` | `rmcp` stdio server (`src/mcp.rs`): tool catalog and input types, root confinement via `security::RootPolicy`, every core call via `spawn_blocking`, scans and rule updates serialized by an async mutex | `app`, `config`, `domain`, `error`, `report`, `security` |

Dependency rules:

- `domain` imports only `error` and performs no I/O.
- `analyze` and `engines` do not import `storage`, `report`, `cli`, or `mcp`.
- `cli` and `mcp` do not duplicate business logic; they only validate transport
  input, call `app`, and format output.
- `mcp` is the only module that depends on Tokio; the rest is synchronous.

## 4. Analysis flow

```
input (path)
  → security::resolve (regular? within limit? path policy?)
  → analysis::identify (content, not extension)
  → analysis::hash (SHA-256/SHA-1/MD5 streaming)
  → analysis::analyzers[format] (reads up to LIM-002 bytes)
      zip → ooxml (when [Content_Types].xml is listed)
          → zip-entries: each eligible entry decompressed in memory
            (LIM-002 total) → script/pdf/ole + YARA-X + HashDB,
            keys suffixed #entry:<index>
  → engines::selected (YARA-X, ClamAV, HashDB, VirusTotal)
  → verdict::consolidate (findings + coverage → verdict + reasons)
  → storage::save (single transaction; JSON snapshot + indexes)   [unless --no-store]
  → report::render (text | JSON | Markdown | HTML)
```

Normative details in [specs/002](specs/002-analysis-pipeline.md) and
[specs/003](specs/003-cli-contract.md). The orchestrator (`app::ScanService`)
receives dependencies by composition (engines built from config) and does not
know clap, SQLite, or rmcp.

### 4.1 Engine selection

`--engines auto|none|LIST` is resolved in `app`:

- `auto`: enabled engines that the probe reports as available. VirusTotal is
  used in `auto` only when enabled via configuration with an API key present;
  its lookup is opt-in and hash-only.
- `none`: empty list.
- `LIST`: exactly the named ones; unavailable becomes a limitation.

Each engine produces a `coverage.checks` entry; the verdict is calculated by
`verdict` without knowing concrete implementations.

### 4.2 Errors

`NethrError` (in `domain`) carries `code`, `message`, `details`, and the output
class (operational/usage/policy). `cli` maps to exit codes 1/2/4 and to the JSON
error envelope. `mcp` maps to `CallToolResult { isError: true }`. Unexpected
errors become `E_INTERNAL` with a log to stderr; no backtrace to stdout.

### 4.3 Concurrency

- CLI: one process, one flow, synchronous.
- MCP: Tokio for transport; each use-case call runs in `spawn_blocking`. Scans
  are serialized by a semaphore/mutex; hashing and queries may run in parallel.
  SQLite uses `busy_timeout`; writes are short and transactional.
- No custom thread pool in the core in v0.1; batch parallelism waits until
  measurements justify it (YAGNI).

## 5. Extensibility

### 5.1 New format analyzer

1. Spec/update 002 (format, fields, limits, findings, tests).
2. Output type in `domain` + function in `analysis` with the same contract
   (`analyze(&[u8]) -> Result<AnalyzerOutput, AnalyzerError>` or equivalent).
3. Content-based identification rule and dispatch registration.
4. Tests: benign fixture, truncated, malformed, limit, and determinism.
5. No engine or storage dependency inside the analyzer.

### 5.2 New signature engine

1. Implement the engine contract in `engines` (probe, scan, describe).
2. Map raw output to `Finding` per spec 002 §5.
3. Register stable name, selection, and status; contract and failure tests
   (timeout, error, unavailable).
4. Never execute the sample or move output parsing into `cli`/`mcp`.

### 5.3 New renderer

Implement against the `AnalysisReport` model; never re-query the database or
re-read the sample. Escaping is the renderer's responsibility; an injection test
is mandatory.

## 6. Planned repository structure

```
ScannerCLI/                      (local directory name; product: NETHR)
├── Cargo.toml                   (Phase 1)
├── Cargo.lock                   (Phase 1; committed)
├── src/
│   ├── main.rs                  (nethr binary)
│   ├── lib.rs                   (#![forbid(unsafe_code)])
│   ├── cli/
│   ├── app/
│   ├── domain/
│   ├── analysis/
│   ├── engines/
│   ├── verdict/
│   ├── storage/
│   ├── report/
│   ├── config/
│   ├── security/
│   └── mcp/
├── tests/                       (CLI, JSON/MCP contract, security integration)
├── fixtures/                    (synthetic files generated/committed)
├── schemas/                     (generated JSON Schema, Phase 1/3)
├── specs/                       (this specification)
├── ADR/
├── docs/                        (research, internal guides)
├── README.md
├── AGENTS.md
├── ARCHITECTURE.md
├── TECH_STACK.md
├── TESTING.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
└── ROADMAP.md
```

No empty code directory is created before the corresponding phase: modules
arrive together with implementation, tests, and documentation.

## 7. Decisions that shape the architecture

- [ADR-0001](ADR/0001-modular-monolith-single-crate.md) — modular monolith
- [ADR-0002](ADR/0002-static-first-no-execution.md) — static first
- [ADR-0003](ADR/0003-yara-x-engine.md) — YARA-X in-process
- [ADR-0004](ADR/0004-clamav-external-engine.md) — external ClamAV
- [ADR-0005](ADR/0005-binary-parsing-pure-rust-lief-deferred.md) — goblin;
  LIEF deferred
- [ADR-0006](ADR/0006-sqlite-rusqlite.md) — SQLite + snapshot
- [ADR-0007](ADR/0007-json-first-cli-contract.md) — JSON-first contract
- [ADR-0008](ADR/0008-verdict-model.md) — verdict with coverage
- [ADR-0009](ADR/0009-mcp-rmcp-stdio-first.md) — MCP stdio with roots
- [ADR-0010](ADR/0010-archive-handling.md) — archives without extraction
- [ADR-0011](ADR/0011-config-and-paths.md) — home/config/atomic writes
- [ADR-0012](ADR/0012-hashdb-and-virustotal.md) — mandatory local HashDB and
  opt-in VirusTotal SHA-256 lookup
