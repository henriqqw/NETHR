# ADR-0006 — SQLite via bundled rusqlite and report snapshot

Status: proposed · Date: 2026-12-21

## Context

NETHR needs a queryable history, local persistence without a service, and a
simple build on Windows/Linux. The history includes the full report, which
evolves with the schema; queries needed in v0.1 are recent listing, filtering
by verdict, and (future) search by hash/path.

## Decision

- Embedded SQLite via `rusqlite` **0.44.0** with the `bundled` feature; no
  dependency on a system SQLite library.
- Synchronous access; one write connection per process; WAL, `foreign_keys`,
  `busy_timeout = 5000`.
- Migrations with `PRAGMA user_version`; a database newer than the binary fails
  with `E_STORAGE` and is never downgraded.
- **One source of truth per analysis:** the canonical report serialized into
  `analyses.report_json`. Index columns (id, date, sha256, verdict, coverage,
  path) are derived from the snapshot and verified in tests. There are no
  normalized findings/checks tables.
- Writing an analysis in a single transaction; `--no-store` skips persistence.
- `nethr report <id>` reads the snapshot and renders it; it does not reanalyze.
- Retention: no automatic purge in v0.1.

## Consequences

- One local file, trivial backup, no server.
- Requires a C compiler for SQLite at build time (MSVC Build Tools on Windows);
  this was already required for `rusqlite` and does not change the toolchain
  decision.
- The snapshot grows with findings/evidence limits; future purging needs a
  spec.
- Complex analytical queries over findings use `json_extract`; if the history
  grows, normalizing later is a migration, not an external contract change.

## Alternatives considered

- **Async `sqlx`:** async runtime in the synchronous core and macro/compiler
  complexity; rejected.
- **Diesel:** ORM and heavy dependencies for 2–3 tables; rejected.
- **JSON files per analysis:** simple, but without indexing/querying and with
  partial corruption; rejected.
- **Only normalized tables:** requires reconstructing the report and migrating
  several tables for every new field; the snapshot is more stable.

## References

- https://sqlite.org/
- https://crates.io/crates/rusqlite/0.44.0
- `specs/005-storage-and-reports.md`
