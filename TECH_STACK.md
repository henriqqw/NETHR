# NETHR — Technology stack

> Versions resolved from crates.io on **2026-12-21** and recorded in
> `Cargo.lock` (354 packages in the current lockfile; 373 at Phase 1 closure;
> 391 at Gate G0). **Gate G0 passed** (release build 308.6 s, YARA-X + bundled
> SQLite smoke tests; see `docs/RESEARCH.md` §7) and the full Phase 1 + HashDB
> + VirusTotal build is compiled and tested (§8). Versions in `Cargo.toml` are
> exact requirements resolved by Cargo; divergence from this file requires
> updating it.

## 1. Language and toolchain

| Item | Value | Note |
|---|---|---|
| Language | Rust, edition 2024 | single target; `#![forbid(unsafe_code)]` at the crate root |
| Local toolchain | rustc/cargo 1.98.0 (x86_64-pc-windows-msvc), rustup in `C:\Users\caosdev\.cargo\bin` | directory is not on the default PATH of new shells; scripts/CI must resolve the binary |
| MSRV | **1.95** | imposed by `yara-x` 1.25.0 (`rust-version = 1.95.0`) |
| Targets | Windows 11 x86_64 (primary); Linux x86_64 (CI/portability) | validated on Windows 10 x86_64 (build 19045) and Linux x86_64 (WSL2 Ubuntu 26.04); both run in CI; macOS is not a tested target in v0.1 |
| C compiler | MSVC Build Tools (VS 2022/2026 present; `cl.exe` 14.44 located) | required for bundled `rusqlite` (SQLite C) |
| CMake | installed (not required by v0.1) | LIEF deferred; see ADR-0005 |
| `protoc` / `clang` / Python | absent in the environment | not required by the chosen stack; YARA-X generates code in pure Rust |
| Docker / WSL2 | installed; Ubuntu and docker-desktop available | optional for the real ClamAV integration test (Phase 2) |
| ClamAV / classic YARA | not installed | ClamAV is optional and external; the YARA engine is the YARA-X crate |

## 2. Production dependencies

Phase legend: `1` = Phase 1 (v0.1), `2` = Phase 2, `3` = Phase 3 (MCP),
`4` = Phase 4.

| Crate | Version | License | Phase | Role and rationale |
|---|---|---|---|---|
| `clap` | 4.6.10 | MIT/Apache-2.0 | 1 | Declarative CLI (derive, `env`, help). Ecosystem standard; produces consistent exit 2 |
| `serde` | 1.0.230 | MIT/Apache-2.0 | 1 | Serializable models; single source for JSON contracts |
| `serde_json` | 1.0.157 | MIT/Apache-2.0 | 1 | JSON output and engine response parsing |
| `rusqlite` | 0.44.0 (`bundled`) | MIT | 1 | Bundled SQLite with no system dependency (ADR-0006) |
| `yara-x` | 1.25.0 (`default-features = false`: `constant-folding`, `default-modules`, `exact-atoms`, `fast-regexp`) | BSD-3-Clause | 1 | In-process signature engine (ADR-0003, amended by ADR-0013). Uses committed generated proto code; pulls in transitive `wasmtime` 48.x |
| `goblin` | 0.10.7 | MIT | 1 | PE/ELF/Mach-O parsing in pure Rust (ADR-0005) |
| `infer` | 0.22.0 | MIT | 1 | MIME estimation for uninterpreted formats; detection of analyzed formats is custom |
| `sha2` | 0.11.3 | MIT/Apache-2.0 | 1 | Streaming SHA-256 |
| `sha1` | 0.11.0 | MIT/Apache-2.0 | 1 | Streaming SHA-1 (compatibility) |
| `md-5` | 0.11.0 | MIT/Apache-2.0 | 1 | Streaming MD5 (compatibility) |
| `hex` | 0.4.3 | MIT/Apache-2.0 | 1 | Hexadecimal encoding of digests |
| `regex` | 1.13.2 | MIT/Apache-2.0 | 1 | Indicator extraction and script heuristics (in use); fixed patterns in code |
| `thiserror` | 2.0.21 | MIT/Apache-2.0 | 1 | Typed errors in the core; no `anyhow` in the library |
| `tracing` | 0.1.45 | MIT | 1 | Structured logging to stderr |
| `tracing-subscriber` | 0.3.24 | MIT | 1 | Log formatting/filtering |
| `time` | 0.3.55 (feature `std`) | MIT/Apache-2.0 | 1 | RFC 3339 UTC millisecond timestamps (ADR-0013); already transitive via `yara-x`/`x509-parser`; MSRV 1.88 |
| `uuid` | 1.29.3 (feature `v7`) | Apache-2.0/MIT | 1 | Time-sortable `analysis_id` |
| `toml` | 1.2.3 | MIT/Apache-2.0 | 1 | TOML configuration (ADR-0011) |
| `directories` | 6.0.0 | MIT/Apache-2.0 | 1 | Per-platform local data directory |
| `schemars` | 1.2.3 | MIT | 3 (in use) | JSON Schema derived from the MCP tool input types; required by `rmcp`'s `server` feature anyway |
| `zip` | 9.10.0, `default-features = false`, feature `deflate-flate2-zlib-rs` | MIT | 2 (in use) | ZIP listing and in-memory verification without extraction (ADR-0010); already a transitive dependency, so it added no package to `Cargo.lock` |
| `cfb` | 0.14.0 | MIT | 4 (in use) | OLE compound file reader for VBA projects and streams (spec 002 §5.8); pure Rust, no `unsafe` needed by NETHR; already a transitive dependency of `infer`, so no new package in `Cargo.lock` |
| `flate2` | 1.1.11, `default-features = false`, feature `zlib-rs` | MIT OR Apache-2.0 | 4 (in use) | FlateDecode of PDF object streams in memory with a byte budget (spec 002 §5.7); same backend `zip` already uses; already transitive, so no new package in `Cargo.lock` |
| `ureq` | 3.6.0 | MIT/Apache-2.0 | 1 (VirusTotal) / 2 (`rules update`) / 5 (CAPE) | Blocking HTTPS for `rules update --from URL`, the VirusTotal SHA-256 lookup, and the CAPEv2 client (multipart body built in-house, no extra feature); no tokio in the core |
| `rmcp` | 3.16.0, `default-features = false`, features `server`, `macros`, `transport-io` | Apache-2.0 | 3 (in use) | Official Rust MCP SDK (ADR-0009); the default features would pull `chrono` back (ADR-0013); MSRV 1.88 |
| `tokio` | 1.55.0, `default-features = false`, features `rt`, `macros`, `io-std`, `sync`, `time` | MIT | 3 (in use) | Current-thread runtime for the MCP server only; blocking work runs on its blocking pool; MSRV 1.85 |

Notes:

- `yara-x` 1.25.0 requires Rust 1.95. Per ADR-0013, `generate-proto-code` is
  disabled and the committed generated proto code is used; the functional
  module features stay enabled. This drops `yara-x-proto`,
  `protobuf-codegen`, `protobuf-parse`, and `chrono` from the build graph.
  `protoc` is still not required (confirmed by Gate G0). The transitive
  dependency `wasmtime` 48.0.12 (resolved in `Cargo.lock`, not optional on
  non-WASM targets) is the main item to monitor for security and build size;
  see ADR-0003.
- `time` replaces `chrono` for the single `created_at` format (ADR-0013):
  `chrono` 0.4.46 was flagged unmaintained (RUSTSEC-2026-0543), while `time`
  0.3.55 was already in the tree and supports the 1.95 MSRV.
- `tokio` does not enter the pipeline; the core remains synchronous. Only
  `src/mcp.rs` uses it, and every core call goes through `spawn_blocking`.
- Phase 3 added 24 packages to `Cargo.lock` (354 to 378): `rmcp`,
  `rmcp-macros`, `tokio`, `tokio-macros`, `tokio-util`, `mio`, `socket2`,
  `schemars`, `schemars_derive`, `serde_derive_internals`, `dyn-clone`,
  `ref-cast`(+`-impl`), `jiff`(+`-core`, `-static`, required by `rmcp`),
  `pastey`, `futures-executor`, `futures-macro`, `portable-atomic`(+`-util`),
  `tinyvec`, `unicode-normalization`, and `unicode-general-category`.
- `regex` is used with static patterns and bounded input; never with
  user-supplied regex in v0.1.
- `clap_complete`, `comfy-table`, `indicatif`, `tera`/`minijinja`, and `reqwest`
  are not adopted: completions/UI wait until there is demand; renderers are
  testable Rust functions.
- HashDB is local and offline and adds no dependency beyond `sha2` and the
  standard library (`HashSet`); its limits are fixed constants (`LIM-013`).
- VirusTotal uses `ureq` only for the opt-in SHA-256 lookup; the API key comes
  from an environment variable and is never stored in configuration.

## 3. Development dependencies

| Crate | Version | Role |
|---|---|---|
| `tempfile` | 3.27.0 | isolated test directories (`NETHR_HOME`, DB, output) |
| `assert_cmd` | 2.2.2 | run the `nethr` binary in integration tests |
| `predicates` | 3.1.4 | assertions on stdout/stderr/exit code |

External verification tools (not crate dependencies):
`cargo fmt`, `cargo clippy`, `cargo audit`, `cargo deny`, `cargo llvm-cov`
(optional). None is assumed installed in the current environment.

## 4. Evaluated and not adopted (now)

| Technology | Evaluated version | Reason |
|---|---|---|
| `lief` (official Rust bindings) | 1.0.0 (Apache-2.0, MSRV 1.85) | `lief-build` 1.0.0 depends on `reqwest` and `zip` to download and unpack native artifacts at build time (outside `Cargo.lock` checksums); FFI C++ parser for hostile input; no required field missing from goblin. Not adopted (ADR-0014) |
| `object` | 0.41.1 | unified parser; overlaps goblin without a concrete case; re-evaluate if needed |
| `pelite` | 0.10.0 | PE only; does not cover ELF |
| `clamav-client` | 2.3.0 | small protocol; an in-house implementation gives timeout/limit control without a dependency (ADR-0004) |
| Linked ClamAV (`libclamav`) | GPL-2.0 | license contamination and native build; integration is external (ADR-0004) |
| `sqlx` / `diesel` | — | async/ORM complexity not needed for schema v1 (ADR-0006) |
| `anyhow` | 1.0.105 | typed errors in the core; dispensable in v0.1 |
| ML/ONNX, classic YARA, Python/Node bridge | — | out of scope; YARA-X covers signatures (ADR-0003) |

## 5. Licenses

- All listed production dependencies are permissive (MIT, Apache-2.0,
  BSD-3-Clause) and compatible with a permissive project license.
- The full transitive tree (checked with `cargo deny check licenses` on
  2026-12-21; policy in `deny.toml`) also contains: `Apache-2.0 WITH
  LLVM-exception` (wasmtime/cranelift via `yara-x`), `ISC` (rustls, webpki,
  aws-lc via `ureq`), `Zlib`, `Unicode-3.0`, and `MIT-0`/`BSD-2-Clause`/
  `CC0-1.0`/`0BSD`/`Unlicense` as alternatives in OR expressions — all
  permissive. Two crate-scoped exceptions are recorded in `deny.toml`:
  `option-ext` (**MPL-2.0**, file-level copyleft, used unmodified via
  `directories`) and `webpki-roots` (`CDLA-Permissive-2.0`, Mozilla root CA
  data via `ureq`).
- ClamAV (GPL-2.0) remains an external process; the project does not distribute
  or link GPL code.
- The project license is **MIT OR Apache-2.0** (adopted 2026-12-21; see
  `LICENSE-MIT` and `LICENSE-APACHE`). The crate declares the SPDX expression
  in `Cargo.toml`, and `cargo deny check` validates it (the private-crate
  license ignore was removed).

## 6. Build requirements

1. Rust 1.95+ (validated with 1.98.0 on Windows and Linux; on Windows the
   toolchain in `%USERPROFILE%\.cargo\bin` may be outside the default PATH).
2. MSVC Build Tools with `cl.exe` and Windows SDK (for SQLite C via `rusqlite`).
3. Access to crates.io on the first build (or vendor cache); subsequent builds
   with `--locked` are offline after `cargo fetch`.
4. No build-time downloads beyond Cargo itself (no `lief-build`, no `protoc`).
5. ClamAV (optional, external): a local `clamd` or `clamscan` for the optional
   real test (`NETHR_TEST_CLAMAV=1`); Docker is not automated by the test.

## 7. Reproducibility and update strategy

- `Cargo.lock` committed; CI and releases use `cargo build --locked`.
- `cargo deny check` covers licenses, advisories, and duplicates; `cargo audit`
  covers RUSTSEC. Critical failure blocks release.
- Dependency update requires: changelog read, `cargo test` + clippy + fmt, note
  in `CHANGELOG.md`; architecture/license/security change requires an ADR.
- Versions in this file are updated together with `Cargo.toml`.

## 8. What has actually been validated so far

| Verification | Result |
|---|---|
| Availability and metadata of versions on crates.io (`cargo info`/`cargo search`) | Yes, on 2026-12-21 |
| Rust 1.98.0 and MSVC present | Yes (`rustc --version`, `cl.exe` located) |
| Gate G0 release build of all Phase 1 dependencies | **Passed** on 2026-12-21: exit 0, 308.6 s, 391 packages in `Cargo.lock`, no `protoc`/`clang` |
| Gate G0 YARA-X + bundled SQLite smoke tests | **Passed**: 2 tests, 0 failures (`cargo test --test gate_g0 --locked`) |
| Feature consistency of `yara-x` at compile time | Confirmed by Gate G0 and the full test suite: `constant-folding`, `default-modules`, `exact-atoms`, `fast-regexp`, without `generate-proto-code` (in-process compile/scan/timeout API present) |
| Integration tests with real ClamAV | **Not run**: no local ClamAV; the optional test (`NETHR_TEST_CLAMAV=1`) printed `SKIPPED:`. Protocol verified with fake TCP/Unix servers and a fake `clamscan` |
| Full build with `ureq` (VirusTotal) and the HashDB/VirusTotal engines | **Passed** on 2026-12-21: `cargo build --release --locked` exit 0 (148.8 s incremental after Gate G0; binary 32,455,680 bytes) |
| fmt / clippy / tests on the full build | **Passed**: `cargo fmt --check`, `cargo clippy --all-targets --locked -D warnings`, `cargo test --workspace --locked` with 104 passed, 0 failed (`TESTING.md` §9). VirusTotal behavior verified only against a loopback fake server |
| Linux build and tests | **Passed** on 2026-12-21 in WSL2 Ubuntu 26.04 (kernel 6.18), Rust 1.98.0: fmt and clippy exit 0; `cargo test --workspace --locked` 103 passed, 0 failed (one Windows-only unit test is not compiled on Linux); `cargo build --release --locked` exit 0, 283 s cold, binary 47,949,392 bytes |
| MSRV 1.95 | **Passed** on 2026-12-21: `cargo +1.95.0 check --workspace --all-targets --locked` exit 0 on Linux |
| `cargo audit` (0.23.0) | **Passed**, exit 0: no vulnerabilities and no warnings after ADR-0013 (354 packages; `chrono` and `yara-x-proto` removed). Phase 1 closure had one unmaintained warning for `chrono` (RUSTSEC-2026-0543) |
| `cargo deny check` (0.22.3) | **Passed** (advisories, bans, licenses, sources ok) with `deny.toml`; no advisory ignore after ADR-0013; transitive duplicate-version warnings remain (non-failing) |
| Dependency cleanup (ADR-0013) | **Passed** on 2026-12-21: Windows and Linux fmt/clippy exit 0; Windows `cargo test --workspace --locked` 106 passed, Linux 105 passed (one Windows-only test); Windows release build exit 0 (81.3 s incremental, binary 32,440,832 bytes); Linux MSRV 1.95 `cargo check --workspace --all-targets --locked` exit 0; `cargo audit` and `cargo deny check` exit 0 |
| ClamAV external engine (ADR-0004) | **Passed** on 2026-12-21: Windows and Linux fmt/clippy exit 0; Windows `cargo test --workspace --locked` 121 passed, Linux 124 passed (adds fake Unix socket and fake `clamscan`); Windows release build exit 0 (14.6 s incremental, binary 32,610,304 bytes); Linux MSRV 1.95 `cargo check` exit 0; `cargo audit` and `cargo deny check` exit 0; real ClamAV not run (`SKIPPED:`) |
| CI | `.github/workflows/ci.yml`: Windows + Linux fmt/clippy/test/release build, MSRV 1.95 `cargo check`, and `cargo-deny`; runs on `main` passed for Phase 1 closure (50880078395, 13m11s), dependency cleanup (50895739500, 7m9s), and ClamAV (`affede3`, 50899562154, 2m37s) |
| `rmcp` / `tokio` compile and behavior | **Passed** on 2026-12-22: Windows 185 and Linux 188 tests (7 MCP contract tests each); MSRV 1.95 check exit 0; release binary 36,699,136 bytes on Windows; `cargo deny`/`cargo audit` exit 0 with 378 packages |
