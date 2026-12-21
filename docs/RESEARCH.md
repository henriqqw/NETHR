# NETHR — Environment audit and reference research

Date: 2026-12-21 · Phase: 0 (specification) · Author: NETHR engineering

This document records what was verified before writing any line of code, so
that the spec and ADR decisions are traceable.

## 1. Workspace and environment audit

| Item | Result |
|---|---|
| Working directory | `D:\dev\ScannerCLI` |
| Initial contents | empty (no files, no `.git`) |
| Git | not initialized; the local repository does not exist yet |
| Rust | 1.98.0 (`rustc`, `cargo`), toolchain `stable-x86_64-pc-windows-msvc`; rustup in `C:\Users\caosdev\.rustup`; binaries in `C:\Users\caosdev\.cargo\bin`, absent from the default PATH of new shells |
| MSVC | VS Community 2022, Build Tools 2022 and 2026 installed; `cl.exe` 14.44 located; `vswhere` confirms a complete installation |
| CMake | present (`C:\Program Files\CMake\bin\cmake.exe`); not required by v0.1 |
| Docker / WSL2 | Docker Desktop and WSL with Ubuntu available; useful for real ClamAV testing |
| Node / Git | present |
| Absent | `clang`, `protoc`, `python`, `clamscan`, `yara`, `yara-x` |
| Installed Rust tools | stable toolchain + Android targets; `cargo-clippy.exe`, `cargo-fmt.exe`, `rust-analyzer.exe` present in `C:\Users\caosdev\.cargo\bin`; `rustup component list` was not run (only `rustup show`/`toolchain list`) |
| Web access | `web_search` unavailable (no API key in the environment). Research done via `web_fetch` directly on GitHub READMEs/API, official documentation, and crates.io metadata via `cargo search`/`cargo info`; inspection of the source code of crates downloaded by Cargo (`yara-x`, `lief`, `lief-ffi`, `lief-build`) |

Practical consequence: Gate G0 (compilation spike) is mandatory because the
validation done here was of **metadata**, not of the build.

## 2. Method

1. Read the README/main documentation of each reference project and summarize
   architecture, strengths, and limitations (documentation-level analysis; there
   was no full code review of each project).
2. Query crates.io for each candidate dependency: current version, license,
   MSRV, features.
3. Inspect `Cargo.toml`/`build.rs` of crates downloaded by Cargo when there was
   a risk of native build or download at build time.
4. Derive decisions in `specs/` and `ADR/` and record what was left out.

## 3. Reference projects

### 3.1 MatrixChill/cybersafe-assistant

- **What it is:** desktop file analysis/diagnostics assistant
  (Electron/TypeScript), with a native C++ engine, ClamAV, YARA, and HashDB,
  SQLite persistence; unsigned Windows release and its own documentation of
  architecture/limitations.
- **Adopted:** engine diagnostics as a first-class citizen; ClamAV + YARA +
  hash DB combination; local history; explicit documentation of limitations and
  pending validation.
- **Not copied:** Electron GUI, native C++ surface, and installer packaging
  without signing (distribution risk). NETHR is CLI-first and Rust.

### 3.2 ThreatFlux/file-scanner

- **What it is:** Rust static analyzer with CLI, library, and MCP server
  (stdio + HTTP), YARA-X, goblin, JSON/YAML reports, PE/ELF/Mach-O analysis,
  strings, entropy, documents, scripts, compressed files, and packages.
- **Adopted:** shared core between CLI and MCP; bounded and paginated responses;
  `--allow-root` and token for HTTP; JSON as primary output; clear separation
  between what runs by default and what is opt-in; YARA-X supply-chain warning
  (Wasmtime patch in source builds).
- **Not copied:** breadth of 17 MCP tools, disassembly, npm/Python package
  analysis, and offline vulnerability table (out of scope for v0.1). NETHR adds
  a coverage/verdict model and external ClamAV.

### 3.3 openprx/prx-sd

- **What it is:** Rust antivirus with real-time protection, encrypted
  quarantine, remediation, rule engine (hash, YARA-X, heuristic, ML), Tauri GUI,
  WASM plugins, signature updates, and memory/network monitoring.
- **Adopted:** layered pipeline with verdict aggregation; signature updates with
  verification; engine separation; idea of signature status/statistics.
- **Not copied:** real-time monitoring, remediation, ML, DNS proxy, GUI,
  quarantine, and automatic updates. Scope too large for v0.1 and with high
  operational risk.

### 3.4 rfxn/linux-malware-detect (LMD)

- **What it is:** shell malware scanner for Linux, with MD5/SHA-256 hashes,
  HEX/composite signatures, native YARA or via ClamAV, ClamAV integration
  (clamd/clamscan/remote with preference order), quarantine with `000`
  permissions, cleanup/restore, inotify monitoring, alerts, and JSON reports
  (schema v1.2, `{schema_version, scanner, host, reports[]}`).
- **Adopted:** engine preference order and graceful fallback; rule validation
  before publishing; versioned JSON; clear exit codes (0 no findings, 1 error,
  2 findings); quarantine philosophy (store without execute permission, metadata
  for restore).
- **Not copied:** shell implementation, automatic malware cleanup, alerts/cron,
  and real-time monitoring. The "finding" exit code became an explicit
  `--fail-on` (ADR-0007).

### 3.5 ctxis/CAPE (CAPEv2)

- **What it is:** malware sandbox derived from Cuckoo, with its own debugger,
  API hooks, behavioral packages, config/payload extraction, and YARA signatures
  that trigger additional packages.
- **Adopted:** modular analysis pipeline, separation between static and dynamic
  reports, YARA as a trigger for deeper analysis, and the importance of
  documenting what each package extracts.
- **Not copied:** dynamic execution, debugger, API hooks, and VM management.
  Phase 5, via an external backend, only with its own threat model.

### 3.6 ogshrug/YEMU

- **What it is:** local sandbox (Linux/Windows) with QEMU/libvirt, clean
  snapshot, fake/isolated network, behavior collection, Volatility, Suricata,
  Sigma, capa, 0–100 scoring, corpus calibration, STIX/MISP export, and reports;
  parsers run in a restricted process on the host; documented threat model.
- **Adopted:** treat guest/sample output as hostile; explicit limits and status
  (`completed`, `failed`, `timeout`, `interrupted`); "absence of data" is
  different from "clean"; calibration only with a corpus; hostile parser in an
  isolated process; update rules with pin, checksum, and atomic swap;
  self-contained HTML with CSP.
- **Not copied:** VM orchestration, fake internet, memory dump, numeric scoring
  without its own corpus, real network. v0.1 executes nothing.

### 3.7 cooknoah/maat

- **What it is:** Python static triage CLI for Office, PE, and PDF, with
  optional YARA, VirusTotal hash lookup, 0–10 score, and self-contained HTML
  report; synthetic fixtures generated at runtime.
- **Adopted:** per-format analysis with a simple, readable report; self-contained
  HTML report; synthetic fixtures instead of real malware; explicit degradation
  when an optional dependency is missing.
- **Not copied:** VirusTotal lookup/upload, uncalibrated scoring, and Python
  dependencies. The absence of YARA in maat becomes "unavailable" in the report;
  in NETHR this is modeled as coverage.

## 4. Stack validation (metadata on 2026-12-21)

| Crate | Resolved version | MSRV | License | Relevant finding |
|---|---|---|---|---|
| `yara-x` | 1.25.0 | 1.95.0 | BSD-3-Clause | Pure Rust; default features include PE/ELF/hash/zip modules, etc.; `wasmtime` (resolved to 48.0.12 in `Cargo.lock`) is a non-optional dependency on non-WASM targets; `generate-proto-code` uses `protobuf-codegen`/`protobuf-parse` (no `protoc`); `Scanner::set_timeout` exists in `scanner/mod.rs` |
| `rmcp` | 3.16.0 | 1.88 | Apache-2.0 | Official SDK; `server`, `transport-io`, `server-side-http`/`transport-streamable-http-server` features available; default includes `chrono`, `macros`, `server`, `skill-digest` |
| `lief` | 1.0.0 | 1.85.0 | Apache-2.0 | Official bindings; depends on `lief-ffi` → `lief-build` (uses `reqwest`), i.e., artifact downloads at build time → deferred (ADR-0005) |
| `rusqlite` | 0.44.0 | — | MIT | `bundled` compiles SQLite C; requires a C compiler |
| `goblin` | 0.10.7 | — | MIT | PE/ELF/Mach-O in pure Rust |
| `clap` | 4.6.10 | — | MIT/Apache-2.0 | — |
| `serde` / `serde_json` | 1.0.230 / 1.0.157 | — | MIT/Apache-2.0 | — |
| `tokio` | 1.55.0 | — | MIT | used only in MCP |
| `zip` | 9.10.0 | — | MIT | Phase 2 |
| `ureq` | 3.6.0 | — | MIT/Apache-2.0 | Phase 2 (`rules update` HTTPS) |
| `schemars` | 1.2.3 | — | MIT | JSON Schema |
| `chrono` | 0.4.46 | — | MIT/Apache-2.0 | — |
| `uuid` | 1.29.3 | — | Apache-2.0/MIT | — |
| `toml` | 1.2.3 | — | MIT/Apache-2.0 | — |
| `directories` | 6.0.0 | — | MIT/Apache-2.0 | — |
| `tracing` / `tracing-subscriber` | 0.1.45 / 0.3.24 | — | MIT | — |
| `thiserror` | 2.0.21 | — | MIT/Apache-2.0 | — |
| `regex` | 1.13.2 | — | MIT/Apache-2.0 | — |
| `sha2` / `sha1` / `md-5` | 0.11.3 / 0.11.0 / 0.11.0 | — | MIT/Apache-2.0 | — |
| `infer` | 0.22.0 | — | MIT | — |
| `tempfile` / `assert_cmd` / `predicates` | 3.27.0 / 2.2.2 / 3.1.4 | — | MIT/Apache-2.0 | dev |

Research notes:

- A search for `nethr` on crates.io returned no existing package (name free in
  the queried index); nevertheless, the focus is the local binary/crate.
- `web_search` was unavailable; there was no broad scan of blogs or comparisons.
  The sources were the projects themselves, official documentation, and registry
  metadata.
- The metadata above was validated by the Gate G0 build spike; see §7.

## 5. Identified risks and handling

| Risk | Impact | Handling |
|---|---|---|
| `yara-x` + `wasmtime` increase build time/size and bring transitive warnings | slow build, CVE exposure | lockfile, CI audit, advisory monitoring; patch/vendor only if necessary and with an ADR (ThreatFlux precedent) |
| `lief-build` downloads native artifacts at build time | non-reproducible/offline build, supply chain | LIEF deferred; goblin in pure Rust in v0.1 |
| ClamAV GPL-2.0 | licensing | external integration via protocol/process; no linking |
| ClamAV absent in the environment | partial coverage | status `unavailable`, `auto` fallback, tests with a fake server and optional Docker |
| Parsers for complex formats (PE/ELF/ZIP/PDF) | crash/DoS | safe Rust, limits, truncation/malformed-input tests, future fuzzing |
| `wasmtime`/`yara-x` high MSRV (1.95) | restricts toolchain | documented; local toolchain 1.98 |
| Research limited to READMEs | decisions may miss implementation details | G0 spike and code review of crates/refs before adopting specific patterns |
| Bundled `rusqlite` requires a C compiler | build in environments without MSVC | MSVC is already a Windows target requirement; documented in TECH_STACK |

## 6. Conclusions

- The Rust stack meets the scope with permissive licenses, except ClamAV, which
  remains external.
- The ThreatFlux file-scanner design (CLI+MCP sharing the core, bounded
  responses, roots) is the closest reference to the product; YEMU contributes
  more to limits/threat-model discipline than to dynamic execution, which is out
  of scope for v0.1.
- Gate G0 compiled the Phase 1 dependency set and ran a YARA-X rule and an
  in-memory SQLite query successfully (see §7). The Phase 1 modules and the
  HashDB and VirusTotal engines were then implemented and tested (see §8);
  real ClamAV integration remains to be implemented and validated.

## 7. Gate G0 build spike (2026-12-21)

Executed on the local Windows 10 x86_64 machine (build 19045) with Rust 1.98.0 and MSVC Build
Tools, on the minimal crate skeleton (`Cargo.toml`, empty library, placeholder
binary) plus `tests/gate_g0.rs`:

| Check | Command | Result |
|---|---|---|
| Release build of all Phase 1 dependencies | `cargo build --release` | **Passed**; exit 0; 308.6 s wall time on the first build; `Cargo.lock` created with 391 packages |
| Gate G0 tests | `cargo test --test gate_g0 --locked` | **Passed**; 2 passed, 0 failed (YARA-X compiled a rule and matched it; bundled SQLite opened, created, inserted, and queried in memory); 158.5 s test-profile compile, 0.05 s test run |
| No `protoc`/`clang` needed | same build | Confirmed: neither binary is installed and the build succeeded |
| Release binary size (empty skeleton) | `target/release/nethr.exe` | 131,072 bytes (not representative of the final binary) |
| Real ClamAV / `rmcp` / `ureq` | — | Not part of Gate G0 (`ureq` was built later with VirusTotal; see §8) |

The minimal skeleton proves the stack resolves and runs on Windows. It does not
validate the application logic, which is covered by the implementation tests of
Phase 1.

## 8. Phase 1 + HashDB + VirusTotal validation (2026-12-21)

Same host and toolchain as §7, on the full implementation:

| Check | Result |
|---|---|
| `cargo check` with `ureq` 3.6.0 added | Passed; 38.6 s |
| `cargo build --release --locked` | Passed; exit 0; 148.8 s (incremental after Gate G0); `nethr.exe` 32,455,680 bytes; `Cargo.lock` now has 373 packages |
| `cargo fmt --all -- --check` / `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed; exit 0 |
| `cargo test --workspace --locked` | Passed; 104 passed, 0 failed (breakdown in `TESTING.md` §9) |

Not covered in this run: Linux, `cargo audit`/`cargo deny`, real ClamAV, a
real VirusTotal request (tests use a loopback fake server), and the end-to-end
EICAR match, which Windows Defender blocks on this host. Linux, the EICAR
match, MSRV, audit, and deny were closed in §9.

## 9. Phase 1 closure (2026-12-21)

- **Linux:** WSL2 Ubuntu 26.04 (kernel 6.18). The distribution's Rust 1.93.1
  is below the 1.95 MSRV, so rustup 1.98.0 (with clippy and rustfmt) was
  installed in the user's home with `--no-modify-path`. fmt, clippy, tests
  (104 passed, real EICAR match with `NETHR_REQUIRE_EICAR=1`), and the release
  build pass; cold release build 283 s.
- **MSRV:** `cargo +1.95.0 check --workspace --all-targets --locked` passes.
- **Supply chain:** `cargo audit` 0.23.0 finds no vulnerabilities and one
  unmaintained crate (`chrono`, RUSTSEC-2026-0543). `cargo deny` 0.22.3 passes
  with `deny.toml`. The license scan found more permissive licenses than the
  direct dependencies show, plus MPL-2.0 (`option-ext`) and
  CDLA-Permissive-2.0 (`webpki-roots`) as crate-scoped exceptions
  (`TECH_STACK.md` §5).
- Full results: `TESTING.md` §9.
- **Post-closure cleanup (ADR-0013):** `chrono` was replaced by `time` and
  `yara-x` now uses committed generated proto code, removing `chrono`,
  `yara-x-proto`, and the protobuf build codegen from the lockfile (373 to 354
  packages). `cargo audit` and `cargo deny check` now pass with no advisory
  ignore; Windows 106 tests, Linux 105 tests, and MSRV 1.95 check pass. The
  first CI run on `main` passed (run 50880078395, 13m11s).
