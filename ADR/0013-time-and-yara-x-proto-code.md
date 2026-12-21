# ADR-0013 — Use `time` and YARA-X committed proto code; remove `chrono`

Status: accepted · Date: 2026-12-21

## Context

Phase 1 used `chrono` 0.4.46 for a single operation: formatting the
`created_at` timestamp as RFC 3339 UTC with millisecond precision. `cargo
audit` flagged `chrono` as unmaintained (RUSTSEC-2026-0543) with no fixed
release. The advisory was ignored in `deny.toml` as a temporary measure.

`yara-x` 1.25.0 also pulled `chrono` transitively: its default
`generate-proto-code` feature uses `yara-x-proto` (and `protobuf-codegen` /
`protobuf-parse`) at build time, and `yara-x-proto` depends on `chrono`.
`yara-x` ships committed generated proto code and supports compiling without
`generate-proto-code`; its functional module features are independent of that
build-time code generation.

`time` 0.3.55 was already present in the dependency tree through
`x509-parser`/`asn1-rs` (via `yara-x`), is MIT OR Apache-2.0, and declares
MSRV 1.88.0 (below NETHR's 1.95).

## Decision

- Replace the direct `chrono` dependency with `time` 0.3.55 using only the
  `std` feature. Format `created_at` explicitly as
  `YYYY-MM-DDTHH:MM:SS.mmmZ` from UTC components so the contract keeps exactly
  millisecond precision and a trailing `Z`.
- Configure `yara-x` with `default-features = false` and the functional
  features `constant-folding`, `default-modules`, `exact-atoms`, and
  `fast-regexp`. Do not enable `generate-proto-code`; use the generated proto
  code committed in the crate. No YARA module is removed.
- Remove the RUSTSEC-2026-0543 ignore from `deny.toml`; `cargo audit` and
  `cargo deny check` must pass without advisory exceptions.
- Keep `yara-x` 1.25.0 pinned in `Cargo.lock` and recorded in `TECH_STACK.md`.

This amends ADR-0003 (which selected default features) and replaces the
`chrono` choice recorded in `TECH_STACK.md`.

## Consequences

- `chrono`, `yara-x-proto`, `protobuf-codegen`, `protobuf-parse`, and related
  build-only packages leave the lockfile (373 to 354 packages in this change).
- `cargo audit` has no unmaintained warning; `cargo deny check` has no
  advisory ignore.
- Build-time proto generation is skipped; the generated code is the same
  module code shipped by the pinned `yara-x` release.
- Timestamp formatting is covered by a unit test with fixed instants, including
  millisecond precision and the Unix epoch.
- Future `yara-x` upgrades must keep the committed generated code in sync with
  the selected module features; enabling `generate-proto-code` again would
  reintroduce `chrono` and requires revisiting this ADR.

## Alternatives considered

- **Keep `chrono` and the deny ignore:** rejected because the only direct use
  is a timestamp format and `time` is already in the tree.
- **Use `time` with `formatting`/`macros` features:** rejected to avoid adding
  `time-macros` for one format; manual UTC component formatting is small and
  tested.
- **Use `yara-x` default features:** rejected because `generate-proto-code`
  pulls the unmaintained `chrono` at build time; keeping all functional
  modules preserves behavior.

## References

- RUSTSEC-2026-0543: chrono is unmaintained
- https://crates.io/crates/time/0.3.55
- https://crates.io/crates/yara-x/1.25.0
- `ADR/0003-yara-x-engine.md`
- `TECH_STACK.md` §2 and §8
