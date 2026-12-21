# ADR-0005 — Binary parsing in pure Rust; LIEF deferred

Status: proposed · Date: 2026-12-21

## Context

The reference stack cites LIEF for binary parsing. LIEF now has official Rust
bindings (`lief` 1.0.0, Apache-2.0, MSRV 1.85), but depends on
`lief-ffi` → `lief-build`, which uses `reqwest` to **download native LIEF
artifacts during the build**. This affects offline builds, reproducibility, and
the supply chain, in addition to requiring a compiled C++ library.

v0.1 needs basic PE and ELF: headers, sections/segments, entropy,
imports/exports, dynamic libraries.

## Decision

- v0.1 uses the pure Rust crate **goblin 0.10.7** (MIT) for PE, ELF, and Mach-O.
  No project build script downloads artifacts.
- LIEF is **deferred** to Phase 4. A spike will evaluate:
  - offline build (vendoring/checksum of artifacts), build time, size;
  - fields actually needed that goblin does not provide (e.g., PE resources,
    .NET metadata, detailed Authenticode, DEX);
  - license and maintenance.
- If adopted, LIEF enters as an optional feature, with a pinned version and
  verified artifact origin, via an ADR that supersedes this ADR; it never
  replaces the default parser without a regression test.
- `object` (0.41.1) remains a complementary alternative for unified reading if
  a concrete case arises; it is not an initial dependency (avoid two parsers
  for the same thing).

## Consequences

- Reproducible and offline build after `cargo fetch`; no download in a build
  script.
- Less metadata coverage than LIEF in v0.1; documented in reports (the PE
  analyzer reports what it extracted).
- A parser robustness risk remains; mitigated by safe Rust, limits, and tests
  with truncated/malformed inputs.

## Alternatives considered

- **LIEF now:** more metadata, but a build with download at compile time and a
  native C++ surface; rejected for v0.1.
- **`pelite`:** great for PE, but does not cover ELF; adding two specific
  parsers means more maintenance.
- **Write a custom parser:** reinvents a complex format and increases risk;
  rejected.

## References

- https://github.com/lief-project/LIEF
- https://crates.io/crates/lief/1.0.0
- https://crates.io/crates/lief-build/1.0.0
- https://crates.io/crates/goblin/0.10.7
- `TECH_STACK.md`, `specs/002-analysis-pipeline.md` §5.3
