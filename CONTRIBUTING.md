# Contributing to NETHR

NETHR is a CLI-first static malware analysis project in Rust. Before
contributing, read `README.md`, `specs/README.md`, `ARCHITECTURE.md`,
`ROADMAP.md`, and the relevant ADRs.

## 1. Current status

Phase 1 (static core, YARA-X, SQLite, CLI) is implemented together with the
HashDB and VirusTotal engines, and is completed (verified on Windows and
Linux; CI in `.github/workflows/ci.yml`). The next implementation work is the rest of Phase 2 (ClamAV, ZIP, script
heuristics, HTML, `rules update`); see `ROADMAP.md`. Current test results are
in `TESTING.md` §9.

## 2. Mandatory workflow

1. **AUDIT** — read the existing code/specs and environment; do not assume.
2. **SPECIFY** — describe requirement, contract, risks, and acceptance criteria.
   A contract change starts in `specs/` or `ADR/`.
3. **DESIGN** — decide the design and record relevant decisions in an ADR.
4. **IMPLEMENT** — incremental, TDD (red → green → refactor), no stubs.
5. **VERIFY** — `fmt`, `clippy -D warnings`, tests, release build, applicable
   security checks. Record real results.
6. **DOCUMENT** — update README/specs/ARCHITECTURE/TECH_STACK/TESTING/CHANGELOG
   as appropriate to the change.

## 3. Project rules

- **Name:** the product, binary, crate, namespace, and documentation use
  **NETHR**. Do not use `MALSCAN` anywhere.
- **Never execute samples.** Not in code, tests, or scripts. Synthetic fixtures
  or EICAR assembled in a test; never real malware in the repo.
- **No shortcuts:** no empty module, stub, `todo!()`, permanent mock of real
  integration, or ignored test without justification.
- **No fictitious validation:** do not declare commands, tests, or results that
  were not run. If something could not be verified, say exactly what.
- **No `unsafe`.** The crate uses `#![forbid(unsafe_code)]`; an exception
  requires an ADR.
- **Errors are values.** No `unwrap`/`expect` in user/file input paths; expected
  errors have stable codes (spec 003).
- **A dependency is a decision.** A new crate requires justification in
  `TECH_STACK.md` (what it solves, license, MSRV, maintenance, build) and an ADR
  if it affects architecture/security/license.
- **A contract is a contract.** Changing JSON, CLI, exit codes, or MCP tools
  requires updating the spec, tests, and `CHANGELOG.md`; an incompatible change
  increments `schema_version`.
- **Documentation synchronized.** Spec/ADR describe the present. What is planned
  is marked as a future phase.
- **Limits and security** are not optional: every new input respects `LIM-xxx`
  and the path policy; all text derived from a sample is sanitized/escaped.

## 4. Code style

- Rust, edition 2024; MSRV 1.95.
- `snake_case` for functions/variables, `PascalCase` for types, `SCREAMING_
  SNAKE_CASE` for constants.
- Small functions, intention-revealing names, typed errors per module,
  composition over inheritance. Target complexity O(n) or O(n log n) when
  applicable.
- Comments only for the non-obvious (format, invariant, reason for a limit); do
  not narrate the code.
- No `println!` in the core; output via renderers, logs via `tracing`.
- Repository documentation, code, identifiers and contract messages are all
  English; no Portuguese in the repository. CLI/JSON contract messages are in
  English (spec 003).
- Modules follow `ARCHITECTURE.md`; `cli`/`mcp` contain no business logic.

## 5. Tests

- TDD: test first when possible; a fixed bug is born with a test that reproduces
  it.
- `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets
  -- -D warnings`, `cargo fmt --all -- --check`.
- Unit tests without external network and without touching the real home; use
  `tempfile` + `NETHR_HOME`. Protocol tests use local loopback fake servers
  (ClamAV, VirusTotal) with no real API key.
- Real ClamAV integration test is optional (`NETHR_TEST_CLAMAV=1`) and never
  fails due to missing Docker/ClamAV.
- Details and security matrix in `TESTING.md`.

On Windows, the toolchain may be outside PATH:

```powershell
$env:Path = "C:\Users\caosdev\.cargo\bin;$env:Path"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

## 6. Commits and PRs

- Small, focused commits with an imperative message
  (`scan: add ELF section entropy finding`); reference spec/ADR/issue when
  applicable.
- A PR should contain: change, tests, updated docs, results of the verification
  run, and known limitations.
- Do not mix broad refactoring with a behavior change in the same PR unless
  necessary.
- Review checks: spec adherence, limits/security, determinism, error handling,
  absence of stubs/permanent mocks, and docs synchronization.

## 7. License and contributions

The project license will be defined before Phase 1 (recommendation:
`MIT OR Apache-2.0`). Contributions will be accepted under the adopted license;
the `LICENSE` file and the corresponding README section will be added together.
Do not include third-party code without a compatible license and attribution.
