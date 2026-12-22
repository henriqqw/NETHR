# NETHR — Incremental roadmap

Status as of 2026-12-21: **Gate G0 passed; Phase 1 completed (all
`specs/001` §11 exit criteria verified on Windows and Linux); the ClamAV,
HashDB, and VirusTotal engines, the ZIP analyzer, and the script heuristics
from Phase 2 are implemented early. The HTML report and `rules update` are
done, completing the Phase 2 items. Phase 3 (MCP stdio server) is implemented.
Phase 4 items 1–3 are done (documents, ZIP entry scanning, LIEF decision);
items 4–5 wait for a real case or corpus. Phase 5: quarantine and the
CAPEv2 client are implemented; a real CAPE run is pending.** Phase 0 (specification) is complete as a draft. No dates; each
phase ends with verifiable criteria and starts only after the previous one is
accepted.

Size legend: S (small), M (medium), L (large) — relative effort, not a deadline.

## Phase 0 — Audit, research, and specification · S · completed (draft)

Deliverables:

- `docs/RESEARCH.md` (audit + references + metadata validation).
- `specs/001..007` (scope, pipeline/verdict, CLI, engines/rules,
  persistence/reports, MCP, security/limits).
- `ADR/0001..0011`, `ARCHITECTURE.md`, `TECH_STACK.md`, `ROADMAP.md`,
  `TESTING.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `README.md`,
  `AGENTS.md`.

Exit criterion: review/approval by Zyon of the open decisions (license
resolved 2026-12-21 as `MIT OR Apache-2.0`; retention pending) and the specs.
No production code line.

## Gate G0 — Stack compilation spike · S · completed

Goal: prove the stack resolves, compiles, and runs on Windows with the current
toolchain before designing modules on top of it.

Results (2026-12-21): `cargo build --release` passed in 308.6 s with 391
packages in `Cargo.lock`; `cargo test --test gate_g0 --locked` passed 2 tests
(YARA-X compiled and matched a rule; bundled SQLite opened, created, inserted,
and queried in memory); neither `protoc` nor `clang` was required. Recorded in
`docs/RESEARCH.md` §7 and `TECH_STACK.md` §8.

Tasks:

1. `cargo init --name nethr` with edition 2024, `rust-version = "1.95"`,
   `#![forbid(unsafe_code)]`.
2. Add only the Phase 1 dependencies from `TECH_STACK.md`.
3. Compile a minimal skeleton (no logic) with `yara-x`, bundled `rusqlite`,
   `goblin`, `clap`; run a test that compiles a trivial YARA rule and matches
   one byte; open/close an in-memory SQLite database.
4. Measure build time/size and confirm `protoc`/`clang` are not needed.
5. Record the real results in `docs/RESEARCH.md` (build validation section) and
   update `TECH_STACK.md`.

Exit criterion: `cargo build --release --locked` and the minimal test pass;
time/size recorded; feature/version issues resolved or documented with an ADR.
If `yara-x` or `rusqlite` make the build unfeasible, re-evaluate ADR-0003/0006
before proceeding.

## Phase 1 — Static core v0.1 · L · completed

Functional deliverables (FR-001..FR-013, CLI §3.1–3.5):

1. `domain` + `config` + `security` (limits, paths, sanitization).
2. Content identification, streaming hashes, strings, PE/ELF (goblin).
3. YARA-X engine with local rule loading, digest, and timeout.
4. Verdict policy v1 + coverage/limitations.
5. SQLite: schema v1, migration, transactional write, snapshot + indexes.
6. JSON, Markdown, and text renderers.
7. CLI: `scan`/`analyze`, `hash`, `history`, `report`, `engines status`;
   exit codes; structured errors; atomic `--output`.
8. Unit/integration/security tests from `TESTING.md` applicable to the phase.

Outside Phase 1: ClamAV, ZIP, scripts, HTML, `rules update`, MCP. HashDB,
VirusTotal, and ClamAV belong to Phase 2 but were delivered ahead of schedule
(see Phase 2).

Exit criterion: all items in `specs/001` §11, with commands and real results
recorded in the phase report (not just "it compiles"). Update README (actual
status + commands), `ARCHITECTURE` (if it changes), `TECH_STACK`, `CHANGELOG`.

Results (2026-12-21, Rust 1.98.0; details in `TESTING.md` §9): all eight
deliverables above are implemented, and every `specs/001` §11 item is verified:

- Item 1: fmt, clippy `-D warnings`, `cargo test --workspace --locked`, and
  `cargo build --release --locked` pass on Windows 10 x86_64 (105 tests) and
  Linux x86_64 in WSL2 (104 tests). MSRV 1.95 `cargo check` passes.
- Item 3: the real EICAR match runs and passes on Linux with
  `NETHR_REQUIRE_EICAR=1`; Windows Defender blocks the file locally, where the
  test reports `SKIPPED`.
- Items 2 and 4–8: covered by `tests/cli_contract.rs`,
  `tests/security_matrix.rs`, `tests/engines_*.rs`, and unit tests; item 9 by
  this documentation sync.
- Supply chain: at closure, `cargo audit` reported no vulnerabilities with one
  unmaintained warning for `chrono` (RUSTSEC-2026-0543), and `cargo deny check`
  passed with `deny.toml`.
- CI (`.github/workflows/ci.yml`) runs the same checks on Windows and Linux.
  First run on `main` passed (run 50880078395, 13m11s).

Post-closure dependency cleanup (ADR-0013): `chrono` was replaced by `time`,
and `yara-x` now uses its committed generated proto code
(`generate-proto-code` disabled, all functional modules kept). The lockfile
dropped from 373 to 354 packages; `cargo audit` and `cargo deny check` pass with
no advisory ignore. Verified on Windows (106 tests, release build) and Linux
(105 tests, MSRV 1.95 check); details in `TESTING.md` §9.

External ClamAV engine (ADR-0004, accepted): `clamd` over TCP or Unix socket
(`PING`/`VERSION`/`INSTREAM`) and `clamscan` via stdin with fixed arguments,
status probing (`--check-clamav` discovers the version), explicit/auto
selection semantics, timeouts, bounded responses, child kill, and critical
`clamav:<signature>` findings. Verified on Windows (121 tests, release build)
and Linux (124 tests, including fake Unix socket and fake `clamscan`, MSRV 1.95
check); `cargo audit` and `cargo deny check` pass. The optional real ClamAV
test (`NETHR_TEST_CLAMAV=1`) reported `SKIPPED:` because ClamAV is not
installed on the development host; Docker orchestration of that test was not
automated. CI run 50899562154 passed on Windows, Linux, MSRV 1.95, and
cargo-deny in 2m37s. Details in `TESTING.md` §9.

The project license is resolved as `MIT OR Apache-2.0` (2026-12-21).

## Phase 2 — External engines, rules, and compressed files · M · partially delivered

Deliverables (items 1, 2, 3, and 8 are implemented and tested; the rest are
planned):

1. **Done.** ClamAV engine (clamd INSTREAM + clamscan stdin), status and
   timeout; fake TCP/Unix server and fake `clamscan` tests, plus an optional
   real-EICAR test gated by `NETHR_TEST_CLAMAV=1` (requires a local ClamAV;
   Docker orchestration was not automated).
2. **Done.** Mandatory local offline `hashdb` engine: format validation,
   digest, `LIM-013` fixed limits, `HASHDB_LIMIT`, status, and tests
   (`tests/engines_hashdb.rs` and unit tests).
3. **Done.** Mandatory VirusTotal engine: opt-in SHA-256-only lookup,
   environment-only API key, status without network, and local fake HTTP
   server tests (no real network, no real API key;
   `tests/engines_virustotal.rs`).
4. **Done.** Read-only ZIP analyzer with `LIM-009` guards; no extraction
   (`src/analyze/zip.rs`, `tests/analyzer_zip.rs`; spec 002 §5.3.1).
5. **Done.** Conservative, tested script heuristics (PowerShell, JavaScript,
   Python, shell; applied to every `script.*` format) in
   `src/analyze/script.rs` and `tests/analyzer_script.rs` (spec 002 §5.4).
6. **Done.** Self-contained HTML report with CSP and escaping
   (`src/report/html.rs`, `tests/report_html.rs`; spec 005 §4.3).
7. **Done.** `rules update` local (DIR) and remote (HTTPS + SHA-256 + safe
   ZIP), versioned/atomic installation, retention of 3 sets (`src/rules.rs`,
   `tests/rules_update.rs`; spec 003 §3.6, spec 004 §7). The installed set is
   recorded in `sets/<digest>/manifest.json`; the SQLite `rule_sets` table is
   not used.
8. **Done.** Indicator extraction (URL/IPv4/Windows and Unix paths) with
   limits and tests.
9. **Done.** Spec 003 §3.6 and spec 004 §3.2/§7 updated before coding
   `rules update` (loopback `http` for local mirrors, bundle naming rules,
   output fields).

Exit criterion: FR-014..FR-018 and FR-023; EICAR detected by YARA-X and
ClamAV; HashDB match and `HASHDB_LIMIT` tests pass; VirusTotal fake-server
tests cover 200 malicious/suspicious/clean, 404, 401, 429, malformed JSON,
timeout, missing key, disabled, and key non-disclosure; no upload; no
extraction to disk; path traversal/zip bomb/invalid checksum/atomicity tests
pass; HTML passes injection tests; engine status correct with ClamAV absent,
present, or erroring, and HashDB/VirusTotal status correct.

## Phase 3 — MCP integration · M

Deliverables:

1. `nethr mcp serve` via `rmcp`/stdio, with mandatory `--allow-root`.
2. Tools `nethr_scan`, `nethr_hash`, `nethr_get_analysis`,
   `nethr_list_analyses`, `nethr_report`, `nethr_engines_status`;
   `nethr_rules_update` only with `--allow-mutations`.
3. Structured envelope + `content` JSON + `isError` + untrusted-content `_meta`;
   findings pagination; report limit.
4. Path policy in MCP (canonicalization, roots, ADS, device paths, symlinks),
   scan serialization.
5. Contract tests with a real MCP client (subprocess), including clean stdout,
   errors, shutdown, and concurrency.
6. `AGENTS.md` updated with actual tool usage.

Status (2026-12-22): deliverables 1–6 **done** (`src/mcp.rs`,
`RootPolicy` in `src/security.rs`, `tests/mcp_server.rs`; spec 006 v0.2,
ADR-0009 accepted). The contract tests drive the real binary with a minimal
JSON-RPC client written in the test. On 2026-12-22 the official MCP Python
SDK (`mcp` 2.4.0, stdio client) also drove the release binary end to end
(`TESTING.md` §9), which closes the real-client part of the exit criterion. On Windows the symlink-escape case is skipped when
symlinks cannot be created; on Linux it is mandatory.

Exit criterion: FR-019/FR-020; all contract tests from spec 006;
`nethr mcp serve` works with a real MCP client (e.g., the client here) in a
fixtures root; no path outside the root is read.

Outside Phase 3: HTTP/Streamable HTTP (own ADR later, with loopback, token,
roots).

## Phase 4 — Documents, deep analysis, and advanced remote rules · L

Possible deliverables, each with its own spec before coding:

1. OOXML (macro), PDF (active objects), OLE (streams) with limits and without
   opening applications.
2. Scanning internal ZIP entries (without extraction to disk).
3. LIEF spike: offline build, extra fields, decision recorded in an ADR;
   optional adoption behind a feature.
4. `rules update` with multiple origins/explicit rollback, if there is a real
   case.
5. Benign/malicious corpus evaluation to calibrate heuristics and eventually
   (only then) discuss scoring.

Exit criterion: defined by each deliverable's spec; none enters without
malformed-input/limit tests and documentation.

Status (2026-12-22):

- Items 1 and 2 are **implemented** (spec 002 §5.7–§5.10,
  `tests/analyzer_documents.rs`): PDF, OLE/VBA, and OOXML analyzers, plus
  in-memory scanning of ZIP entries (depth 1; script/document analyzers,
  YARA-X, HashDB; not ClamAV/VirusTotal/PE/ELF per entry).
- Item 3 is **decided**: LIEF is not adopted, and goblin stays (ADR-0014).
- Item 4 is **pending**: there is no real case for multiple origins yet;
  `rules update` keeps three sets, and the previous one can be reinstalled
  from its source.
- Item 5 is **pending**: there is no labeled corpus in the project, so
  heuristic severities are uncalibrated, and the reports say so.

## Phase 5 — Opt-in dynamic sandbox and quarantine · XL

Only with a dedicated ADR + threat model and isolated operation already
available:

1. Adapter for an external sandbox backend (e.g., dedicated sandbox API) with
   network off by default, clean snapshot, timeout/kill, and a report
   separating static/dynamic.
2. Explicit quarantine: copy with restricted permissions, SHA-256 name, origin
   metadata, explicit restore.
3. Failure tests: backend down, timeout, process leak, invalid path attempt.

Exit criterion: spec and ADR approved; none of this exists as a stub before the
phase.

Status (2026-12-22): `specs/008-sandbox-and-quarantine.md` and ADR-0015
(threat model) are **accepted**. Item 2 (quarantine) is **implemented**
(`src/quarantine.rs`, `tests/quarantine.rs`). Item 1 is **implemented** for
CAPEv2 (`src/sandbox.rs`, `tests/sandbox_cape.rs`). Item 3's failure tests
(backend down, timeout with stop, failed task, oversized/malformed report,
refused submission, missing confirmation) run against a loopback fake CAPE.
**Pending:** one real run against an isolated CAPE instance (spec 008 §5),
and importing network contacts and dropped files once a real report confirms
their key names.

## Sequencing risks

- **Gate G0** passed on 2026-12-21 (see `docs/RESEARCH.md` §7); the stack is
  no longer blocking. If a later dependency change makes `yara-x`/`rusqlite`
  infeasible, the stack is re-evaluated before further work.
- **Phase 2** depends on an installed ClamAV for the real integration test; the
  fake TCP/Unix servers and fake `clamscan` cover the protocol, and the
  optional real test requires a local ClamAV when `NETHR_TEST_CLAMAV=1`.
  Without ClamAV, the phase can be accepted with the real test marked as
  pending and documented — never silently omitted. VirusTotal tests use a
  local fake HTTP server and do not depend on the real service or a real API
  key.
- **MCP (Phase 3)** depends on `rmcp` and the Tokio runtime confined to the
  module; if the SDK requires a different pattern, adjust spec 006 before code.
- **Scope**: any item outside these phases requires explicit discussion and an
  update to the roadmap/spec.
