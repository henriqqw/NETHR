# 005 — Persistence, history, and reports

Status: draft for approval · Document version: 0.1 · Date: 2026-12-21

## 1. Data directory

Resolution in [007](007-security-and-limits.md) §6. Logical structure:

```
<home>/
  nethr.db          # SQLite (history)
  rules/
    active.json     # pointer to the active rule set
    sets/<digest>/  # versioned rule sets (Phase 2)
  quarantine/       # only after `nethr quarantine add` (spec 008 §2)
    objects/<sha256>[.json]
    events.jsonl
  logs/             # optional; default logs go to stderr
```

Rendered reports are not written by default. `--output` writes to the
user-chosen path atomically. There is no sample cache: sample bytes are
stored only by the explicit `quarantine add` command.

## 2. SQLite

- `rusqlite` with the `bundled` feature (SQLite compiled in; no system library
  dependency). See ADR-0006.
- Connection PRAGMAs: `foreign_keys = ON`, `journal_mode = WAL`,
  `synchronous = NORMAL`, `busy_timeout = 5000`.
- One connection per writer process; MCP serializes writes and respects
  `busy_timeout`. Reads in MCP may open their own connection in read-only mode.
- Migrations: integer `PRAGMA user_version`, applied in a transaction. A
  database with a version greater than the one supported by the binary →
  `E_STORAGE` with a clear message; never a silent "downgrade".
- Writing an analysis (analysis + findings + checks) in a single transaction.
  Failure → rollback; no partial analysis becomes visible.
- No sample bytes are stored. Only metadata, findings, limited evidence, and
  indicators (derived data). The original input path is stored for local
  traceability; `--no-store` avoids persistence.

### 2.1 Schema v1

Source of truth per analysis: the canonical report (typed model from spec 002:
sample, metadata, verdict, findings, indicators, coverage) serialized once into
`analyses.report_json`. The other columns are derived indexes for
querying/history, never a second source of truth; a test verifies that they
match the snapshot. There are no normalized findings or checks tables: content
search uses SQLite JSON functions (`json_extract`) when needed.

```sql
CREATE TABLE analyses (
  id                TEXT PRIMARY KEY,        -- UUID v7
  created_at        TEXT NOT NULL,           -- RFC 3339 UTC
  tool_version      TEXT NOT NULL,
  schema_version    INTEGER NOT NULL,
  policy_version    TEXT NOT NULL,
  input_path        TEXT NOT NULL,
  file_name         TEXT NOT NULL,
  size_bytes        INTEGER NOT NULL,
  format_id         TEXT NOT NULL,
  format_mime       TEXT,
  sha256            TEXT NOT NULL,
  sha1              TEXT,
  md5               TEXT,
  verdict           TEXT NOT NULL CHECK (verdict IN
                    ('clean','suspicious','malicious','unknown','inconclusive')),
  coverage_complete INTEGER NOT NULL CHECK (coverage_complete IN (0,1)),
  report_json       TEXT NOT NULL
);

CREATE INDEX idx_analyses_created_at ON analyses(created_at DESC);
CREATE INDEX idx_analyses_sha256     ON analyses(sha256);
CREATE INDEX idx_analyses_verdict    ON analyses(verdict);
CREATE INDEX idx_analyses_input_path ON analyses(input_path);

CREATE TABLE rule_sets (
  digest       TEXT PRIMARY KEY,
  rule_count   INTEGER NOT NULL,
  source       TEXT NOT NULL,
  installed_at TEXT NOT NULL,
  active       INTEGER NOT NULL DEFAULT 0
);
```

The snapshot preserves history when the renderer evolves. A snapshot with an
older `schema_version` is served as stored (or migrated on read, with a test);
new fields never rewrite old analyses. `analysis_id` and `created_at` are in
both the snapshot and the index columns; `report <id>` uses the snapshot and
checks index consistency in the round-trip test.

## 3. History

- `history` lists by `created_at DESC, id DESC`; optional filters by verdict;
  `limit`/`offset` (default 20/0, maximum 200).
- `total` is the count after filtering, before pagination.
- `history` does not recompute hashes or re-read the sample.
- A missing `analysis_id` → `E_NOT_FOUND`.
- History is not purged automatically in v0.1. Future purging requires a spec
  (privacy and disk space are operator decisions).

## 4. Reports

The three formats render the same typed model:

### 4.1 JSON

- It is the machine contract (spec 003 §4). Pretty-printed by default; the
  formatting (whitespace) is not part of the contract.
- Fields and types described in specs 002/003. Deterministic ordering.
- Integer `schema_version` in the envelope; the analysis document also
  contains `tool` and `sample`.

### 4.2 Markdown

Minimum structure:

1. Title: `NETHR analysis <analysis_id>`
2. Verdict line: `**Verdict:** <value>` and the sentence
   `Absence of detection is not proof of safety.`
3. Sample table: file, size, format, hashes (full SHA-256; SHA-1/MD5 when
   computed), ID, date, versions.
4. Coverage: complete/incomplete, limitations, checks executed.
5. Findings in order: severity, confidence, title, source/rule, description,
   evidence in a code block.
6. Indicators (limited).
7. Reproducibility metadata: policy, engines, rule digests.

Every sample-derived value is escaped: `|` in tables, code fences (dynamic and
longer than any backtick sequence in the content), control characters
removed/escaped, no sample HTML is interpreted as HTML.

### 4.3 HTML (Phase 2; implemented)

- Self-contained document: inline CSS in `<style>`, no script, no font, image,
  or external resource.
- `<meta http-equiv="Content-Security-Policy" content="default-src 'none';
  style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action
  'none'">`.
- Escape `& < > " '` in all sample-derived text. Never insert a sample URL into
  `href`/`src`; render it as text.
- No `on*`, `<iframe>`, `<object>`, `<script>`, or `javascript:` generated.
- Security test with payloads in name, strings, rule description, and
  metadata.
- Do not open automatically in the browser.
- Same sections as Markdown (§4.2); evidence in `<pre>`; a scan document holds
  one section per analysis plus the per-file errors and the scan summary.
- Escaping also replaces control characters other than newline and tab with a
  space, and `<meta name="referrer" content="no-referrer">` is emitted.

### 4.4 Text (CLI)

Compact summary as per spec 003 §5, with control character sanitization.

## 5. File writing

- `--output FILE`: if the file exists and `--force` is not passed →
  `E_USAGE` (exit 2), without overwriting.
- Atomic write: creates a temporary file in the same directory, writes, syncs,
  and renames. Rename failure cleans up the temporary file.
- Never write to `<home>` outside the database/rules flow. Reports go only to
  the requested destination.
- An output path identical to an input path is allowed (the sample has already
  been read), but the existence/`--force` check still applies.

## 6. Consistency and tests

- Round-trip test: report → database → `report <id>` has exactly the same
  findings (except formatting), verdict, and hashes.
- Migration test: a v1 database created by a fixture opens, queries, and is
  not rewritten; a database with a higher `user_version` fails with
  `E_STORAGE`.
- Rollback test: a simulated error when writing findings leaves no orphan
  analysis.
- Quoting test: a `jd`-like query in `input_path`/`file_name` is a bound
  parameter, never SQL concatenation.
- HTML/Markdown injection test with a sample containing `<script>`, quotes,
  ANSI, and fence backticks.
- Determinism test: two normalized runs produce the same report (without
  `analysis_id`, `created_at`, durations).
