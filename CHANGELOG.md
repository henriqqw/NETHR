# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The version follows SemVer.

## [Unreleased]

## [0.1.0] - 2026-12-22

First release: everything below shipped in v0.1.0.

### Added

- Phase 0 (specification): environment audit and reference research in
  `docs/RESEARCH.md`.
- Normative specifications in `specs/`: scope/requirements, pipeline and
  verdict, CLI/JSON/exit-code contract, engines and rules, persistence and
  reports, MCP, and security/limits.
- ADRs 0001–0013 (modular monolith, static first, YARA-X, external ClamAV,
  Rust parsers/deferred LIEF, SQLite, JSON-first, verdict, MCP/rmcp, compressed
  files, configuration/paths, mandatory HashDB and VirusTotal lookup, and
  `time`/YARA-X committed proto code).
- Project documentation: `README.md`, `ARCHITECTURE.md`, `TECH_STACK.md`,
  `ROADMAP.md`, `TESTING.md`, `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`.
- English translation of all repository documentation.
- Gate G0 results (2026-12-21): release build passed in 308.6 s with 391
  packages in `Cargo.lock`; 2 smoke tests passed (YARA-X compile/match and
  bundled SQLite in-memory query); no `protoc` or `clang` required.
- Mandatory HashDB and VirusTotal scope decisions (ADR-0012): local offline
  HashDB engine and opt-in VirusTotal SHA-256 lookup (hash only, environment
  API key, no upload).
- Phase 1 static analysis core (`nethr` crate, lib + bin, edition 2024, MSRV
  1.95, `#![forbid(unsafe_code)]`):
  - CLI commands `scan` (alias `analyze`), `hash`, `history`, `report`, and
    `engines status`, plus `--version`; JSON envelope
    `{ schema_version, kind, data }`, structured error envelope, exit codes
    0/1/2/3/4, `--fail-on`, and atomic `--output` that refuses to overwrite
    without `--force`.
  - JSON, Markdown, and text output; `--format html` returns `E_USAGE` until
    Phase 2.
  - Content-based format identification (PE, ELF, ZIP, PDF, OLE, scripts,
    text, binary), streaming SHA-256/SHA-1/MD5, bounded ASCII/UTF-16LE strings,
    and URL/IPv4/path indicators.
  - PE and ELF analyzers via goblin, with metadata and deterministic findings.
  - YARA-X engine: local `.yar`/`.yara` loading, stable ruleset digest,
    per-file compilation errors, `nethr_severity`/`nethr_confidence` metadata,
    timeout, and `LIM-010` bounds.
  - Verdict policy v1 with coverage and limitation codes, deterministic
    finding ordering/deduplication, and batch aggregation.
  - SQLite persistence (schema v1, transactional migration, report snapshot,
    paginated/filtered history, re-rendering without re-analysis).
  - Path policy: Windows ADS and device paths rejected, symlinks skipped in
    recursion, ignore globs, walk-depth and file-count limits.
- HashDB engine (`[engines.hashdb]`, disabled by default): offline SHA-256
  lists, line-numbered `E_CONFIG` errors, `LIM-013` fixed limits with
  `HASHDB_LIMIT`, critical `hashdb:sha256:<hash>` findings.
- VirusTotal engine (`[engines.virustotal]`, disabled by default): `GET
  /files/{sha256}` only, API key read from an environment variable and never
  stored or printed, HTTPS required (loopback HTTP for tests), 256 KiB
  response cap, no redirects; `engines status` makes no network request.
- External ClamAV engine (`[engines.clamav]`, enabled by default but only
  selected in `auto` when available): `clamd` `PING`/`VERSION`/`INSTREAM` over
  TCP or Unix socket and `clamscan` with the sample on stdin and fixed
  arguments; 5 s probe, configured scan timeout, bounded responses, child kill
  on timeout, endpoint validation, `--check-clamav` version discovery,
  explicit/auto selection semantics, critical `clamav:<signature>` findings,
  and ClamAV checks counted as detection-capable.
- ClamAV tests: fake TCP and Unix `clamd` servers, fake `clamscan` scripts,
  probe and selection behavior, and an optional real-EICAR test gated by
  `NETHR_TEST_CLAMAV=1` (requires a local ClamAV; Docker not automated).
- Test suite covering the CLI contract, engines, and the security matrix:
  185 tests on Windows, 188 on Linux; results in `TESTING.md` §9.
- Read-only ZIP analyzer (FR-015, ADR-0010 accepted): lists entries from the
  central directory with `metadata.zip`, applies the LIM-009 guards in order
  (declared entry count before parsing, entry size, ratio from 1 MiB up,
  declared total), and verifies eligible entries by decompressing them into an
  in-memory counting sink. Nothing is extracted to disk. Findings:
  `zip:path_traversal`, `zip:symlink_entry`, `zip:encrypted_entries`,
  `zip:archive_limit` (+ `ARCHIVE_LIMIT`), `zip:entry_integrity`,
  `zip:malformed_archive`. `metadata.zip` is additive; `schema_version` is
  unchanged.
- Script heuristics (FR-016, spec 002 §5.4) for every `script.*` format:
  `script:powershell.encoded_command`, `script:powershell.download_cradle`,
  `script:shell.curl_pipe`, `script:javascript.eval_decode`,
  `script:python.exec_decode` (all `medium`), and
  `script:generic.base64_blob` (`low`, 512-character threshold). Rules run
  line by line, skip line comments, and never evaluate the script. Scripts no
  longer report `FORMAT_ANALYZER_UNAVAILABLE`.
- Self-contained HTML report (spec 005 §4.3): `scan --format html` and
  `report --format html`, strict CSP meta, `no-referrer`, no script, link, or
  external resource; every sample-derived value escaped, control characters
  replaced, and the `javascript:` scheme neutralized. Other commands reject
  `html` with `E_USAGE`.
- `scan` accepts `-r` as the short form of `--recursive`, as spec 003
  already documented.
- `nethr rules update --from <DIR|URL> [--sha256] [--rules-dir]` (FR-017,
  spec 003 §3.6, spec 004 §7): candidate sets compile strictly in a staging
  directory and install as `rules/sets/<digest>/` with `manifest.json`;
  `active.json` is replaced atomically; the active set and two others are
  kept. URL sources need `https` (loopback `http` allowed), a SHA-256 checked
  before parsing, no redirects, and LIM-010 limits; ZIP bundles are read in
  memory with flat, safe, unique names. JSON `kind: "rules_update"`. The YARA
  engine now loads the active set when `active.json` exists and reports
  `RULES_COMPILE_ERROR` for a broken pointer.
- MCP stdio server (Phase 3, spec 006, ADR-0009 accepted):
  `nethr mcp serve --allow-root <DIR>... [--allow-mutations]
  [--transport stdio]` with the tools `nethr_scan`, `nethr_hash`,
  `nethr_get_analysis` (paginated findings), `nethr_list_analyses`,
  `nethr_report` (markdown/html/json, LIM-012), `nethr_engines_status`, and
  `nethr_rules_update` (listed only with `--allow-mutations`, otherwise
  `E_POLICY_MUTATION_DISABLED`). Paths are canonicalized and confined to the
  roots; `..`, ADS, device paths, and escaping symlinks are `E_POLICY_PATH`.
  Results carry the CLI envelope in `structuredContent` and as JSON text,
  tool errors set `isError` with the error envelope, and sample-derived
  results set `_meta["nethr.untrusted_content"]`. New dependencies: `rmcp`
  3.16.0 (no default features), `tokio` 1.55.0 (current-thread), and
  `schemars` 1.2.3; `Cargo.lock` grows from 354 to 378 packages.
- Phase 4 document analyzers (FR-021, spec 002 §5.7–§5.9):
  - PDF (`pdf` check): JavaScript, Launch, auto-actions, embedded files,
    RichMedia/XFA, and encryption, found in raw bytes and in FlateDecode
    object streams decoded in memory; `#xx`-escaped names are decoded and
    reported as `document:pdf.name_obfuscation`. Undecodable streams →
    `PDF_STREAM_LIMIT`.
  - OLE (`ole` check): VBA projects with MS-OVBA source decompression;
    `document:vba.macros`, `.autoexec`, `.suspicious_call` (comment lines
    skipped); embedded `Ole10Native` packages; `EncryptedPackage`;
    malformed compound files → `document:ole.malformed` + `FORMAT_MALFORMED`;
    unreadable module source → `VBA_SOURCE_UNREADABLE`.
  - OOXML (`ooxml` check on ZIPs with `[Content_Types].xml`):
    `vbaProject.bin` through the OLE analyzer, external template/OLE/frame/
    subdocument relationships, DDE fields, ActiveX, and OLE embeddings; parts
    over 8 MiB → `OOXML_PART_LIMIT`.
  - PDF and OLE files no longer report `FORMAT_ANALYZER_UNAVAILABLE`.
- In-memory ZIP entry scanning (`zip-entries` check, spec 002 §5.10,
  ADR-0010 note): eligible entries are decompressed in memory within LIM-002
  and analyzed with the script/document analyzers, YARA-X, and HashDB;
  findings are keyed `<key>#entry:<index>` with an `archive_entry` evidence
  item first. Entries over budget → `ARCHIVE_ENTRIES_NOT_SCANNED`; read or
  engine errors → `ARCHIVE_ENTRY_ERROR`. ClamAV and VirusTotal do not run per
  entry; depth is 1.
- `cfb` 0.14.0 and `flate2` 1.1.11 (`zlib-rs`) are direct dependencies;
  both were already in `Cargo.lock` (378 packages, unchanged).
- ADR-0014: LIEF evaluated from crate metadata and not adopted; goblin stays.
- Phase 5: `specs/008-sandbox-and-quarantine.md` and ADR-0015 (external
  sandbox adapter, local quarantine, threat model), accepted on 2026-12-22.
- Quarantine store (spec 008 §2): `nethr quarantine add [--move] [--note]`,
  `list`, `show`, `restore --to`, `delete --yes`, and
  `scan --quarantined <sha256>`.
  - Copies are content-addressed under `<home>/quarantine/objects`, verified
    by hash, and made read-only (Unix `0400` in `0700` directories; Windows
    read-only attribute).
  - Metadata records origins, note, and the last analysis; `events.jsonl` is
    an append-only event log.
  - `--move` re-hashes the original before deleting it.
  - `restore` verifies the object hash, never overwrites, and never sets the
    executable bit.
  - New JSON kinds `quarantine_add`, `quarantine_list`, `quarantine_entry`,
    `quarantine_restore`, `quarantine_delete`; `schema_version` stays 1; no
    new error codes.
- CAPEv2 sandbox client (spec 008 §3): `nethr sandbox submit <PATH |
  --quarantined SHA256> --confirm`, with `[sandbox]` configuration (disabled
  by default).
  - Uses apiv2: `tasks/create/file/`, status polling, the JSON report, and
    `status=stop` on timeout.
  - NETHR network `none` is sent as CAPE route `drop`, `simulated` as
    `inetsim`, and `internet` as `internet`, which needs `--allow-network`.
  - Imports `signatures` (key `sandbox:<name>`, severity/confidence mapped,
    sanitized, at most 200) and `malscore` into a new optional
    `analysis.dynamic` block, with its own `suspicious`/`unknown` verdict.
    The static verdict and coverage are unchanged.
  - Backend failures become `SANDBOX_ERROR`/`SANDBOX_TIMEOUT`/
    `SANDBOX_REPORT_LIMIT` limitations inside `dynamic`.
  - Text, Markdown, and HTML reports show a separate "Dynamic analysis"
    section.
  - New `source.type` value `sandbox`; `schema_version` stays 1; not
    exposed through MCP.
  - Tested against a loopback fake CAPE only; no real CAPE run yet.
- Regression test `tests/no_execution.rs`: `clamscan` is the only process
  NETHR spawns.
- Phase 1 closure: CI workflow (`.github/workflows/ci.yml`) for Windows and
  Linux fmt/clippy/test/release build, MSRV 1.95 check, and `cargo-deny`;
  `deny.toml` license/advisory/source policy; `NETHR_REQUIRE_EICAR` test switch.

### Changed

- The YARA EICAR test is split into `synthetic_critical_rule_maps_metadata`
  (always runs) and `eicar_rule_matches_eicar_sample` (real match). A host that
  blocks the EICAR file now prints `SKIPPED:` instead of silently passing
  through a fallback rule, and fails when `NETHR_REQUIRE_EICAR` is set. The
  EICAR string is no longer stored verbatim in any Rust source file.
- Dependency cleanup (ADR-0013): `chrono` 0.4.46 (unmaintained,
  RUSTSEC-2026-0543) was replaced by `time` 0.3.55 (`std` only) with explicit
  RFC 3339 millisecond formatting. `yara-x` now disables `generate-proto-code`
  and uses its committed generated proto code while keeping all functional
  modules; `chrono`, `yara-x-proto`, `protobuf-codegen`, and
  `protobuf-parse` left the lockfile (373 to 354 packages). The
  RUSTSEC-2026-0543 ignore was removed from `deny.toml`.

### Notes

- v0.1.0 binaries: Windows x86_64 (MSVC) and Linux x86_64 (glibc), built
  locally from the tagged commit, with SHA-256 checksums. Not verified in this
  release: a real ClamAV run, real VirusTotal requests, and a real CAPE run
  (all covered by local fake servers); the MCP server was also checked with
  the official MCP Python SDK.
- Phase 1 exit criteria are verified
  on Windows and Linux; the real EICAR match runs on Linux (Windows Defender
  blocks it on the development host). `cargo audit` reports no vulnerabilities
  and no warnings; `cargo deny check` passes without advisory ignores. The
  CI runs on `main` passed for Phase 1 closure (50880078395), dependency
  cleanup (50895739500), and ClamAV (`affede3`, 50899562154). ClamAV was
  verified against fake protocol servers and a fake `clamscan`; a real ClamAV
  was not installed, so the optional real test reported `SKIPPED:`. Real
  VirusTotal requests are not verified.
  ZIP entry content was not scanned by the engines until Phase 4.
- Project license adopted as `MIT OR Apache-2.0` with `LICENSE-MIT` and
  `LICENSE-APACHE`; `Cargo.toml` declares the SPDX expression and `deny.toml`
  now validates the crate license instead of ignoring it.
