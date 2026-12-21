# ADR-0003 — YARA-X as the embedded signature engine

Status: proposed · Date: 2026-12-21

## Context

YARA is the established standard for malware rules. YARA-X is VirusTotal's
official Rust reimplementation, with a maintained and documented `yara-x`
crate used in production. The alternative would be linking the YARA C library
or invoking a `yr`/`yara` binary.

## Decision

- Use the official `yara-x` crate **1.25.0** (BSD-3-Clause, MSRV 1.95) in
  process. Feature selection was amended by ADR-0013: `default-features =
  false` with the functional features `constant-folding`, `default-modules`,
  `exact-atoms`, and `fast-regexp`; `generate-proto-code` is disabled so the
  committed generated proto code is used and no `chrono` build dependency is
  pulled.
- The version is pinned in `Cargo.lock` and declared in `TECH_STACK.md`. The
  project MSRV is 1.95 because of this dependency.
- Rules are compiled in-process; errors are reported per file; scanning uses
  `Scanner::set_timeout` to honor `LIM-008`.
- Results are consumed through the Rust API (match, rule, matched strings,
  offset), not by parsing CLI output.
- `yara-x` is pure Rust and does not require `protoc` (the `protoc` feature is
  separate from pure-Rust code generation; the `protoc` binary is not installed
  in this environment).
- Supply-chain transparency: `yara-x` 1.25.0 depends on `wasmtime` 48.x
  non-optionally on non-WASM targets. The lockfile pins the version; CI runs
  `cargo audit`/`cargo deny`, and the team monitors advisories. A patch/vendor
  is applied only if an advisory affects usage, following the ThreatFlux
  file-scanner precedent, and requires a record in a new ADR that amends this
  one.
- No built-in rule set is distributed in v0.1; the user provides local rules
  (or installs them via `rules update`).

## Consequences

- Fast engine, memory safety, structured API, and no dependency on an external
  binary.
- Higher compilation cost and binary size because of wasmtime.
- Dependency on a recent Rust version (1.95+).
- Rules using features specific to classic YARA may differ; compatibility is
  the one documented by YARA-X.

## Alternatives considered

- **YARA C via bindings:** would require a C toolchain and `unsafe`, plus
  binding maintenance; rejected for v0.1.
- **Invoke `yr`/`yara` as a subprocess:** would require installing an external
  binary, parsing text, and provide less structured data; rejected.
- **Only use ClamAV's internal YARA:** limited syntax subset, loses features,
  and does not work without ClamAV; rejected.
- **YARA-X with reduced features:** evaluated; the size gain does not outweigh
  the risk of removing required modules (PE/ELF/hash), and `wasmtime` remains
  non-optional. Defaults kept.

## References

- https://github.com/VirusTotal/yara-x
- https://crates.io/crates/yara-x/1.25.0
- `specs/004-engines-and-rules.md` §3
- `docs/RESEARCH.md` (ThreatFlux supply-chain note)
