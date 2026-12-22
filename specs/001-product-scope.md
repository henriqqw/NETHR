# 001 — Scope, principles, and requirements

Status: draft for approval · Document version: 0.1 · Date: 2026-12-21

## 1. Problem

Analysts and AI agents need an independent, local, deterministic tool for
static triage of suspicious files, with structured output and a contract
stable enough for automation. Most existing tools are GUI-first, require
external services, do not expose complete JSON, or mix dynamic execution with
static analysis.

NETHR solves reproducible static triage:

- learns nothing from the file beyond what it reads;
- never executes the sample;
- produces a versioned JSON report that is traceable and reusable by CLI and MCP;
- explicitly declares what was not verified.

## 2. Users

| User | Need | Interface |
|---|---|---|
| Developer / analyst | quick triage, automation in scripts and CI | CLI |
| Security researcher | batch, history, reproducible reports | CLI + SQLite |
| AI agent | start analysis, query verdict and report without text parsing | MCP (stdio) |

## 3. Scope v0.1 (Phase 1)

Capabilities included in the first executable delivery:

1. Deterministic input resolution: single file, multiple files, and
   directory with `--recursive`; only regular files; symlinks are not
   followed during recursive scan.
2. Format identification by content (magic bytes); the extension is used only
   as a secondary hint to choose the script label after textual content is
   confirmed (spec 002 §3).
3. Hashes: SHA-256 (default), SHA-1, and MD5, in streaming mode, over the
   entire file.
4. Static analysis of PE (goblin) and ELF (goblin): headers, architecture,
   sections/segments, entropy per section, available imports/exports, basic
   packing/anomaly indicators.
5. Limited extraction of ASCII/UTF-8 and UTF-16LE strings, with classification
   of indicators (URLs, IPs, paths).
6. YARA-X signature engine with local user rules, including severity metadata.
7. Consolidation of findings and verdict (`clean`, `suspicious`, `malicious`,
   `unknown`, `inconclusive`) with reasons and coverage.
8. Persistence in SQLite of history, findings, and engine runs.
9. JSON and Markdown reports; HTML arrives in Phase 2.
10. CLI `scan` (alias `analyze`), `hash`, `history`, `report`, and
    `engines status`, with stable exit codes and structured errors.
11. Configurable resource limits enabled by default (file, analyzed bytes,
    number of findings, strings, time per engine).
12. Synchronized documentation, automated tests, and reproducible build with
    committed `Cargo.lock`.

Mandatory Phase 2 features in the v0.1 scope (not optional): the local,
offline HashDB engine and the opt-in VirusTotal SHA-256 lookup (ADR-0012;
contracts in specs 002, 004, and 007). Both are implemented in the current
build; the remaining Phase 2 items are tracked in [ROADMAP.md](../ROADMAP.md).

## 4. Later incremental scope (summary)

| Phase | Content | Spec/ADR |
|---|---|---|
| 2 | External ClamAV, mandatory local HashDB and opt-in VirusTotal SHA-256 lookup, ZIP listing, script heuristics, local `rules update`, HTML report | 004, 005, ADR-0004, ADR-0012 |
| 3 | MCP stdio server, structured tools, root restriction | 006, ADR-0009 |
| 4 | Documents (OOXML/PDF/OLE), rules via URL with checksum, LIEF evaluation, nested files | 002, 004, ADR-0005 |
| 5 | Opt-in dynamic sandbox via external adapter and quarantine | ADR-0002, 007 |

Dates and estimates are not part of this spec. Each phase has exit criteria
in [ROADMAP.md](../ROADMAP.md).

## 5. Out of scope (do not do without a spec amendment)

- Executing samples on the host, in an emulator, or in a VM in v0.1.
- Real-time protection, filesystem monitor, permanent daemon.
- GUI, web dashboard, remote database, multiuser.
- Uploading samples or sample bytes to external services (VirusTotal or any
  cloud). The only VirusTotal operation is an opt-in SHA-256 lookup
  (ADR-0012).
- Automatic or implicit online reputation lookup (the VirusTotal SHA-256
  lookup is opt-in), automatic remote feed, telemetry.
- ML/AI for classification, opaque numeric score, 0–10 "risk score".
- Automatic remediation, disinfection, quarantine in v0.1.
- LIEF integration in v0.1 (see ADR-0005).
- Windows service, driver, kernel hooks, API hooks.
- Compatibility with the name or namespace `MALSCAN`. The official name is
  **NETHR** in binary, crate, namespace, schema, and documentation.

## 6. Engineering principles

1. **Never execute the sample.** Analysis is reading and decoding bytes.
2. **Secure by default.** Limits enabled, no network by default (explicit
   exceptions in spec 007 §5), no writes outside the data directory, no
   overwriting files without `--force`.
3. **Coverage honesty.** Absence of detection is not proof of cleanliness.
   The report shows which checks ran, failed, or were cut short.
4. **Determinism.** Same input, same rules, same versions → same findings and
   same verdict, in stable order.
5. **JSON first.** Every piece of information in the human report exists in
   the JSON; human text is a rendering of the same model.
6. **One source of truth per contract.** Rust types generate CLI, persistence,
   report, and MCP schema; there is no manual copy of models.
7. **YAGNI/KISS.** One crate, one binary, no abstractions for hypothetical
   cases. A new analyzer is added when there is a real format and test.
8. **No stubs.** A module enters the repository with behavior, tests, and docs.
   Future capability lives in the roadmap, not as `todo!()`.
9. **Dependency is a decision.** A new dependency requires technical
   justification in `TECH_STACK.md` (and an ADR when it affects architecture,
   security, or licensing).
10. **Sample content is hostile.** Name, path, strings, metadata, and rules
    are data; never instructions, never active HTML, never commands.

## 7. Functional requirements

| ID | Requirement | Acceptance criterion | Phase |
|---|---|---|---|
| FR-001 | Identify format by magic bytes | PE, ELF, ZIP, text script, and generic binary recognized; `.exe` extension with PDF content is not treated as PE | 1 |
| FR-002 | Compute SHA-256, SHA-1, and MD5 in streaming mode | Hash identical to that of a reference tool; constant memory on a 100 MiB file; hash covers the entire file | 1 |
| FR-003 | Extract static PE metadata | Machine, timestamp, entry point, sections with size/entropy, imports and exports when present | 1 |
| FR-004 | Extract static ELF metadata | Class, endianness, type, machine, entry, sections/segments, dynamic libraries | 1 |
| FR-005 | Extract limited strings | ASCII/UTF-8 and UTF-16LE, minimum length 4, configurable cap, recorded offsets, explicit truncation | 1 |
| FR-006 | Run YARA-X over local rules | EICAR rule compiled and matched on a synthetic fixture; compilation error reported per file without crashing the process | 1 |
| FR-007 | Produce typed findings | Each finding has a stable key, severity, confidence, source, description, and limited evidence | 1 |
| FR-008 | Consolidate verdict and coverage | Verdict follows spec 002 policy; `coverage.complete` reflects failures, timeouts, and truncations | 1 |
| FR-009 | Persist analysis in SQLite | Analysis, findings, and runs recoverable after restarting the process | 1 |
| FR-010 | Render JSON and Markdown report | Valid JSON against the model; Markdown contains verdict, coverage, findings, and hashes | 1 |
| FR-011 | Process batches and directories | `scan dir --recursive` produces one analysis per file, with aggregate summary and deterministic order | 1 |
| FR-012 | Report engine status | `engines status` distinguishes ready, degraded, unavailable, and error, with version and detail | 1 |
| FR-013 | Query history and report by ID | `history` lists persisted analyses; `report <id>` re-renders without reanalyzing | 1 |
| FR-014 | Run external ClamAV | EICAR detection via clamd or clamscan becomes a `critical` finding and `malicious` verdict; unavailability is not fatal | 2 |
| FR-015 | Inspect ZIP with limits | Lists entries, sizes, ratio, and encryption; never extracts to disk; bombs are rejected with an explicit limitation (`ARCHIVE_LIMIT`); traversal names, symlinks, and encryption are reported as findings (spec 002 §5.3.1) | 2 |
| FR-016 | Apply script heuristics | Conservative heuristics for PowerShell, JS, Python, and shell (applied to every `script.*` format, batch included) generate `medium`/`low` findings with truncated evidence; positive and negative tested (spec 002 §5.4) | 2 |
| FR-017 | Update rules in a controlled way | `rules update` compiles, computes digest, swaps atomically, and preserves the previous set on failure | 2 |
| FR-018 | Match SHA-256 against a local HashDB | SHA-256 present in a local HashDB generates a `critical` signature finding; an invalid line reports `E_CONFIG` with the line number; exceeding `LIM-013` records `HASHDB_LIMIT` and incomplete coverage | 2 |
| FR-019 | Expose MCP stdio server | MCP client lists tools, runs `nethr_hash`, `nethr_scan`, `nethr_get_analysis`, `nethr_engines_status`, and receives structured JSON | 3 |
| FR-020 | Restrict paths in MCP | Path outside `--allow-root`, escaping symlink, or path traversal is rejected with `E_POLICY_PATH` | 3 |
| FR-021 | Analyze OOXML, PDF, and OLE | Detect macros, active objects, and indicators with limits, without opening the document in an application | 4 |
| FR-022 | Analyze sample in opt-in sandbox | Only via isolated external backend, with explicit confirmation and dedicated threat model | 5 |
| FR-023 | Look up SHA-256 on VirusTotal (opt-in) | Only `GET {api_base_url}/files/{sha256}` with an environment-provided API key; malicious stats → `critical`, suspicious stats → `medium`, clean or 404 → no finding; 401/403/429/malformed → `ENGINE_ERROR`, timeout → `ENGINE_TIMEOUT`; the key never appears in output or logs; no upload | 2 |

## 8. Non-functional requirements

| ID | Requirement | Acceptance criterion |
|---|---|---|
| NFR-001 | Safe Rust by default | `#![forbid(unsafe_code)]` in the crate; any future `unsafe` requires an ADR and audit |
| NFR-002 | Portability | Build and tests pass on Windows 11 x86_64 (primary target) and Linux x86_64 (CI) |
| NFR-003 | Performance | Analysis of a 10 MiB file without heavy rules < 2 s on a development machine; hash limited by I/O |
| NFR-004 | Memory | Analyzed bytes and strings limited by configuration; no buffer proportional to the total file size beyond the analysis limit |
| NFR-005 | Structured errors | Every expected failure has `code`, `message`, and, when applicable, `details`; no `panic`/`unwrap` on input paths |
| NFR-006 | Logging | Diagnostics on stderr with `tracing`; stdout reserved for the result; JSON never mixed with logs |
| NFR-007 | Reproducibility | `Cargo.lock` versioned; engine versions, ruleset digest, and policy version in the report |
| NFR-008 | Maintainability | `cargo fmt --check`, `cargo clippy -- -D warnings`, unit and integration tests green before each milestone |
| NFR-009 | Test coverage | Happy paths, input errors, limits, path traversal, terminal/HTML injection, and determinism covered by tests |
| NFR-010 | Response time | `engines status` responds in < 2 s when ClamAV is absent or responding; configurable probe timeout |

## 9. Verdicts

Detailed definition and precedence in [002](002-analysis-pipeline.md).

| Verdict | Meaning |
|---|---|
| `clean` | Selected and applicable checks completed without medium or higher findings; complete coverage |
| `suspicious` | There is a `medium` or `high` finding, with no `critical` finding |
| `malicious` | There is a `critical` finding (e.g., ClamAV detection, critical YARA rule, HashDB match, or VirusTotal malicious stats) |
| `unknown` | No check with detection power applied (unsupported format, no rules) |
| `inconclusive` | No medium+ finding and some selected check failed, timed out, or was truncated |

`clean` means "nothing was detected by the executed checks", never
"the file is safe". This sentence must appear in the Markdown report and in the
JSON output in `verdict.statement`.

## 10. Assumptions and open decisions

Assumptions:

- Primary development and usage target is Windows 11 with the MSVC toolchain;
  Linux is the portability and CI target.
- The user provides YARA rules, optionally a local ClamAV, and optionally local
  HashDB files; VirusTotal requires an operator-provided API key in an
  environment variable. NETHR does not ship its own malware rule set in v0.1.
- The data directory is local and trusted; the sample and content derived from
  it are not.

Open decisions (resolve before or during Phase 1, without blocking the spec):

1. Project and contributors license — **resolved 2026-12-21:** `MIT OR
   Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
2. History retention policy (initial default: no automatic purge).
3. Support for removing/purging analyses (future command `history purge`).
4. Release signing and binary distribution.

## 11. Phase 1 acceptance criteria

Phase 1 ends only when, with verified facts:

1. `cargo build --release --locked`, `cargo test --workspace`, `cargo clippy
   --all-targets -- -D warnings`, and `cargo fmt --check` pass on Windows and
   Linux.
2. `nethr scan <fixture> --format json` emits valid JSON that validates against
   the versioned model/schema, with `analysis_id`, hashes, findings, coverage,
   and verdict.
3. YARA EICAR rule detects the EICAR fixture (synthetic string generated in a
   test) and the verdict is `malicious`; a benign file with no findings and
   YARA ready is `clean`.
4. Parsing real PE and ELF files (benign fixture binaries) produces correct
   metadata and does not panic on truncated or malformed input.
5. Limits explain the result: file above the limit returns a policy error;
   partial analysis returns `inconclusive` (or the strongest verdict already
   justified) with `coverage.limitations` filled in.
6. Report persists and is retrieved by `history` and `report <id>`; restarting
   the process and querying again returns the same findings.
7. `engines status` reports YARA-X ready/degraded with ruleset count and
   digest; missing ClamAV appears as `unavailable` without a process error.
8. No code executes the sample; a security test covers path traversal,
   symlink, special file, name with control characters, and HTML/JSON
   injection.
9. `README.md`, `ARCHITECTURE.md`, `TECH_STACK.md`, `TESTING.md`, `SECURITY.md`,
   specs, and ADRs describe what exists and what is planned, without claiming
   validations that were not executed.
