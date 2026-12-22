# ADR-0014 — LIEF spike: not adopted; goblin stays

Status: accepted · Date: 2026-12-22 · Supersedes the "spike" item of ADR-0005

## Context

ADR-0005 deferred LIEF to Phase 4 behind a spike that had to answer three
questions: can it build offline with verified artifacts, which fields does it
provide that goblin does not, and what does it cost in license and
maintenance.

Spike method (2026-12-22): crates.io metadata of the published crates, read
with `cargo info` (no build was run, so no artifact was downloaded or
executed):

- `lief` 1.0.0, Apache-2.0, MSRV 1.85, default feature `rustls-tls` →
  `lief-ffi/rustls-tls`.
- `lief-ffi` 1.0.0: features `rustls-tls`/`native-tls` forwarded to
  `lief-build`.
- `lief-build` 1.0.0: dependencies `reqwest` 0.13.3, `zip` 7.2.0, `semver`,
  `miette`, `git-version`. The build helper therefore downloads and unpacks
  native LIEF artifacts during `cargo build`.

## Decision

- LIEF is **not adopted**, not even behind an optional feature. goblin 0.10.7
  remains the only PE/ELF parser.
- Reasons:
  1. A build script that downloads and unpacks a prebuilt native library
     breaks the offline, reproducible build that ADR-0005 and the
     supply-chain policy (`deny.toml`, `cargo audit`) rely on; the artifact
     is not covered by `Cargo.lock` checksums.
  2. It adds a C++ attack surface reached through FFI. Parsing hostile
     binaries is exactly where the project relies on safe Rust
     (`#![forbid(unsafe_code)]` in NETHR; an FFI parser moves the risk into
     native code that NETHR cannot audit or fuzz).
  3. No current requirement needs fields that goblin lacks. The fields LIEF
     would add (PE resources, .NET metadata, detailed Authenticode, DEX/OAT,
     Mach-O code signature details) have no spec, heuristic, or test that
     consumes them.
- Revisit only when a spec names a concrete field and its use, and an
  offline path exists (artifacts vendored with a pinned checksum, or a
  source build without network). That revisit needs a new ADR.

## Consequences

- The build stays offline after `cargo fetch`, with every dependency checksummed.
- PE resources, .NET metadata, and Authenticode details stay out of the
  report; `pe.signature_present` remains the only signature-related output.
- If a future need appears, `object` (pure Rust) is evaluated before LIEF.

## Limitations of the spike

- Build time, binary size, and runtime behavior of LIEF were **not measured**:
  measuring them requires running the downloading build script, which this
  decision rejects on its own.
- Maintenance was judged from the published metadata only (official crates
  of the LIEF project, version 1.0.0).

## References

- ADR-0005, `TECH_STACK.md`, `deny.toml`
- https://crates.io/crates/lief/1.0.0
- https://crates.io/crates/lief-build/1.0.0
