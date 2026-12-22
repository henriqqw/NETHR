# 003 — CLI contract, output, and exit codes

Status: draft for approval · Document version: 0.1 · Date: 2026-12-21

Binary: `nethr`. Crate name: `nethr`. Language of messages, codes, and JSON
fields: English (technical identifiers). Documentation: English.

## 1. General rules

- The CLI is non-interactive. No command asks for confirmation in the terminal.
- **stdout** contains exactly one result per execution: a JSON document under
  `--format json`, or the requested text/Markdown/HTML rendering.
- **stderr** contains diagnostics, warnings, progress, and logs. Never result
  JSON.
- Under `--format json`, even errors are emitted as a JSON document on stdout
  (model §4) and the process exits with a non-zero code. No extra human text on
  stdout.
- Colors and progress bars are automatically disabled when stdout is not a TTY
  or when `--format json` is active. `--no-color` forces them off.
- `--format` may appear on each subcommand; the default is `text` except where
  indicated.
- Configuration follows the precedence: command-line flag > environment
  variable > configuration file > defaults (details in
  [007](007-security-and-limits.md) §6).

## 2. Global flags

| Flag | Effect |
|---|---|
| `--config <FILE>` | uses the specified configuration file instead of the default |
| `--home <DIR>` | overrides the base data/config directory (`NETHR_HOME`) |
| `--format <FORMAT>` | `json`, `text`, `markdown`, `html` as supported by the command |
| `--no-color` | disables colors |
| `--quiet` | suppresses warnings on stderr (errors continue) |
| `--verbose` | increases logging on stderr (equivalent to `RUST_LOG=debug`) |
| `--version` | binary version; with `--format json` emits `{"schema_version":1,"kind":"version","data":{...}}` |
| `--help` | clap help |

Global flags accepted before or after the subcommand (clap `global = true`).

## 3. Commands

### 3.1 `nethr scan`

```
nethr scan <PATH>... [OPTIONS]
nethr scan --quarantined <SHA256> [OPTIONS]
```

Alias: `nethr analyze` (same behavior, no second code path).

| Option | Default | Description |
|---|---|---|
| `-r, --recursive` | false | descends into directories; without the flag, a directory is an `E_NOT_A_FILE` error |
| `--format <text\|json\|html>` | `text` | output format; `html` renders every analysis and error of the scan in one self-contained document (spec 005 §4.3). `markdown` is available only in `report` |
| `-o, --output <FILE>` | stdout | writes output to a file (refuses to overwrite without `--force`: `E_USAGE`, exit 2) |
| `--force` | false | allows overwriting `--output` |
| `--engines <auto\|none\|LIST>` | `auto` | `auto`, `none`, or a comma-separated list (`yara,clamav,hashdb,virustotal`; `yara-x` may be accepted as an alias for `yara`, spec 004 §2) |
| `--rules-dir <DIR>` | config | rules directory for this run (may repeat) |
| `--no-store` | false | does not persist to SQLite; `analysis_id` is still generated |
| `--fail-on <VERDICT>` | `never` | `never`, `malicious`, `suspicious`, or `inconclusive`; see §3.1 |
| `--max-file-bytes <N>` | config | overrides `LIM-001` |
| `--max-files <N>` | config | overrides `LIM-003` (batch) |
| `--ignore-glob <PATTERN>` | — | excludes paths from the batch; may repeat |

Semantics:

- One or more files: produces `kind: "scan_result"` with `analyses[]` (always
  an array, even with one file) and `summary`.
- Batch with `--recursive`: an error in an individual file becomes
  `analyses[].error` (embedded error document) and the others continue.
- A nonexistent path in a single-file invocation is `E_NOT_FOUND` (code 1). In
  batch mode, the item becomes an embedded error.
- `--output` uses atomic writing (temporary file in the same directory +
  rename).
- `--no-store` without `--output` still renders the report; `analysis_id` will
  not be recoverable afterward.
- `--engines auto`: uses YARA-X if rules are present, ClamAV if configured and
  available, HashDB if enabled and available, and VirusTotal if enabled with an
  API key available (opt-in; only a SHA-256 lookup). `--engines none`: static
  analyzers only. Explicit list: only what was requested; an unknown engine
  name is `E_ENGINE_UNKNOWN` (exit 2).
- `--fail-on`: valid values are `never` (default), `malicious`, `suspicious`,
  and `inconclusive`. Other values → `E_USAGE`. After a successful analysis, the
  report is emitted normally and the exit becomes `3` when the aggregate verdict
  belongs to the threshold set:
  - `malicious` → `{malicious}`
  - `suspicious` → `{malicious, suspicious}`
  - `inconclusive` → `{malicious, suspicious, inconclusive}`
  `clean` and `unknown` never trigger `--fail-on`.

### 3.2 `nethr hash`

```
nethr hash <PATH>... [--recursive] [--algorithms sha256,sha1,md5]
             [--format text|json] [-o FILE] [--force] [--no-color]
```

- Algorithms: default `sha256`; accepts any non-empty subset of the three.
- Streaming in chunks; respects `LIM-001` (a larger file is rejected with
  `E_POLICY_MAX_FILE_BYTES`).
- JSON output: `kind: "hash_result"`, `items[]` with `input_path`, `file_name`,
  `size_bytes`, `hashes{...}`, `error` (when present).
- A directory without `--recursive` is `E_NOT_A_FILE`; with `--recursive`, all
  regular files are hashed in deterministic order.

### 3.3 `nethr history`

```
nethr history [--limit N] [--offset N] [--verdict V] [--format text|json]
```

- Lists persisted analyses, most recent first, with `id`, `created_at`,
  `file_name`, `sha256`, `verdict`, `coverage_complete`.
- `--limit` default 20, maximum 200; `--offset` default 0.
- JSON: `kind: "analysis_list"` with `analyses[]`, `total`, `limit`, `offset`.

### 3.4 `nethr report`

```
nethr report <ANALYSIS_ID> [--format markdown|html|json] [-o FILE] [--force]
```

- Re-renders a persisted analysis without reanalyzing. Default `markdown`;
  `html` renders the same model as a self-contained document (spec 005 §4.3).
  Commands other than `scan` and `report` reject `html` with `E_USAGE`.
- Nonexistent ID → `E_NOT_FOUND` (code 1).
- `--format json` returns the `kind: "analysis"` document identical to the saved
  report (same findings and verdict), with the original `analysis_id`.

### 3.5 `nethr engines status`

```
nethr engines status [--format text|json] [--check-clamav]
```

- Reports `yara-x`, `clamav`, `hashdb`, and `virustotal` and versions/state.
  For VirusTotal, status is configuration-only and makes no network request
  (no API quota is spent); the API key is never printed.
- Without `--check-clamav`, ClamAV is reported according to configuration and a
  quick probe (PING on clamd or existence of the binary); never hangs the
  command.
- JSON: `kind: "engines_status"`, `engines[]` with `name`, `status`
  (`ready|degraded|unavailable|error`), `version`, `detail`,
  `ruleset_digest`, `rule_count`, `configuration` (no secrets).
- Exit code 0 even with unavailable engines (it is information).

### 3.6 `nethr rules update` (Phase 2; implemented)

```
nethr rules update --from <DIR|URL> [--sha256 <HEX>] [--format json]
                   [--rules-dir <DIR>]
```

- `DIR`: reads regular `*.yar`/`*.yara` directly from the directory (no
  subdirectories, no symlinks), validates all with YARA-X, computes digest,
  installs into a versioned set, and updates the active pointer.
- `URL`: `https://`, or `http://` only for a loopback host (`localhost`,
  `127.0.0.1`, `::1`; local mirrors and tests). URLs with credentials
  (`user@host`) are refused. `--sha256` (64 hex characters) is required for a
  URL and checked against the downloaded bytes before anything is parsed;
  missing or mismatched → `E_RULES_CHECKSUM`. The body is a ZIP bundle when
  it starts with a ZIP signature, otherwise a single UTF-8 rule file named
  after the last URL path segment when that is a safe `.yar`/`.yara` name, or
  `rules.yar`. Download: at most `rules.max_total_bytes` (LIM-010), the
  engine timeout, no redirects, User-Agent `nethr/<version>`. A network
  failure is `E_IO` with `details.reason`.
- ZIP bundle: read in memory; entries must be flat file names matching
  `[A-Za-z0-9._-]+` (no directory part, no `..`, no absolute path, no
  symlink, not encrypted). Rule files (`.yar`/`.yara`) are installed; other
  regular entries are ignored and counted in `ignored_files`. At most
  `rules.max_files` entries and `rules.max_total_bytes` uncompressed bytes.
  Any violation → `E_RULES_INVALID` and nothing is installed.
- `--sha256` with a `DIR` source is `E_USAGE`.
- Any compilation error, or a candidate set beyond LIM-010 → `E_RULES_INVALID`,
  previous set intact (`details.errors` lists up to 10 sanitized messages).
- `--rules-dir` installs into an alternate base directory instead of
  `<home>/rules` (used in tests).
- JSON: `kind: "rules_update"` with `digest`, `rule_count`, `files`,
  `ignored_files`, `source` (`dir:<path>` or `url:<url>`), `installed_at`,
  `previous_digest` (`null` when there was no active set), and
  `already_installed` (`true` when the set existed and only the pointer
  changed). Text: one line per field. Exit 0 on success.

### 3.7 `nethr mcp` (Phase 3; implemented)

```
nethr mcp serve [--transport stdio] [--allow-root <DIR>]...
               [--allow-mutations]
```

- `stdio` is the only transport (default); any other `--transport` value is
  `E_USAGE`. `--allow-root` may repeat and is required (without it the server
  refuses to start with `E_USAGE`, exit 2). Startup errors are written to
  stderr as text even with `--format json`, which `mcp serve` rejects.
- `--allow-mutations` enables tools that change state (e.g.,
  `nethr_rules_update`); default off.
- No log goes to stdout (stdout is the protocol).
- Full contract in [006](006-mcp-contract.md).

### 3.8 `nethr quarantine` (Phase 5; implemented)

```
nethr quarantine add <PATH> [--move] [--note <TEXT>]
nethr quarantine list
nethr quarantine show <SHA256>
nethr quarantine restore <SHA256> --to <PATH>
nethr quarantine delete <SHA256> --yes
nethr scan --quarantined <SHA256> [scan options]
```

Normative contract (store layout, permissions, errors, JSON kinds
`quarantine_add`/`quarantine_list`/`quarantine_entry`/`quarantine_restore`/
`quarantine_delete`) in [008](008-sandbox-and-quarantine.md) §2. Formats:
`text` (default) and `json`. `--quarantined` conflicts with `PATH`
arguments.

### 3.9 `nethr sandbox submit` (Phase 5; implemented)

```
nethr sandbox submit <PATH | --quarantined SHA256> --confirm
    [--network none|simulated|internet] [--allow-network] [--timeout N]
    [--engines LIST] [--rules-dir DIR]... [--no-store] [--fail-on VERDICT]
```

Formats `text`, `json`, and `html`; the output is the `scan_result` document
with one analysis carrying `dynamic`. Normative contract in
[008](008-sandbox-and-quarantine.md) §3. Not exposed through MCP.

### 3.10 Future commands

`nethr rules status`, `nethr config show`. They enter only when there is a spec/ADR
and a real case.

## 4. JSON models

Result documents carry `schema_version`, `kind`, and `data`:

```json
{
  "schema_version": 1,
  "kind": "scan_result",
  "data": { }
}
```

The `error` document carries `schema_version`, `kind`, and top-level `error`
(no `data`):

```json
{
  "schema_version": 1,
  "kind": "error",
  "error": {
    "code": "E_NOT_FOUND",
    "message": "input path does not exist",
    "details": { "path": "missing.bin" }
  }
}
```

`kind` ∈ `scan_result`, `analysis`, `analysis_list`, `hash_result`,
`engines_status`, `rules_update`, `report_content` (MCP only, spec 006),
`error`, `version`.

- `scan_result.data`: `{ "analyses": [analysis | { "error": error }], "summary": { "count": 1, "verdict": "clean", "coverage_complete": true, "errors": 0 } }`.
- `analysis` is the analysis object (fields from specs 002/005: `analysis_id`,
  `created_at`, `tool`, `sample`, `metadata`, `verdict`, `findings`,
  `indicators`, `coverage`). It appears inside `scan_result.data.analyses[]`
  and is the `data` of the `{ "schema_version": 1, "kind": "analysis",
  "data": ... }` envelope returned by `report --format json`.
- `hash_result.data`: `{ "items": [ { "input_path": "...", "file_name": "...", "size_bytes": 123, "hashes": { "sha256": "..." } } ] }`.
- `engines_status.data`: `{ "engines": [ ... ] }`.
- `analysis_list.data`: `{ "analyses": [ ... ], "total": 10, "limit": 20, "offset": 0 }`.

Error codes (closed list; new ones require updating this spec):

| Code | Meaning | Exit |
|---|---|---|
| `E_USAGE` | invalid arguments, invalid enum value, invalid combination | 2 |
| `E_CONFIG` | invalid/unreadable configuration | 1 |
| `E_NOT_FOUND` | nonexistent path | 1 |
| `E_NOT_A_FILE` | path is not a regular file (or directory without `--recursive`) | 1 |
| `E_IO` | read/write error | 1 |
| `E_POLICY_PATH` | forbidden path (outside root, forbidden symlink, ADS) | 4 |
| `E_POLICY_MAX_FILE_BYTES` | file exceeds `LIM-001` | 4 |
| `E_POLICY_MAX_FILES` | batch exceeds `LIM-003` | 4 |
| `E_POLICY_MUTATION_DISABLED` | mutating tool/action without permission (MCP) | 4 |
| `E_POLICY_OUTPUT_TOO_LARGE` | response exceeds `LIM-012` (MCP) | 4 |
| `E_STORAGE` | SQLite failure | 1 |
| `E_RULES_INVALID` | rules do not compile | 1 |
| `E_RULES_CHECKSUM` | missing/mismatched checksum | 1 |
| `E_ENGINE_UNKNOWN` | unknown engine name in `--engines` | 2 |
| `E_INTERNAL` | unclassified error (bug); includes `request_id` | 1 |

Process exit codes:

| Code | Meaning |
|---|---|
| 0 | command completed and emitted a result |
| 1 | operational error (no usable analysis report) |
| 2 | usage error (clap or `E_USAGE`) |
| 3 | analysis completed and verdict reached `--fail-on` |
| 4 | input rejected by policy/limit |

Precedence: if the analysis cannot be produced, 1/2/4 applies; if produced, 3
applies when `--fail-on` triggers, otherwise 0. Exit codes from unavailable
engines **do not** change the exit code; the fact appears in `coverage`.

`E_INTERNAL` never exposes a backtrace on stdout; `--verbose` may log a backtrace
on stderr.

## 5. Human output (`--format text`)

- Summary per analysis: name, size, SHA-256, format, verdict, coverage
  (complete/incomplete), number of findings.
- Findings list: severity, finding_key, source, title (one line each).
- Limitations list when present.
- In a batch, final aggregate summary.
- All text derived from the sample goes through control-character sanitization
  (including ESC/ANSI, CR, NUL) before going to the terminal.
- No wide boxes dependent on terminal width. No color in pipes.

## 6. Markdown/HTML output (Phase 2 for HTML)

- Markdown: title, sample header, verdict + `statement`, coverage, findings
  with evidence in a code block, indicators, hashes. Escapes sample content so
  it does not break the Markdown structure (code blocks with a safe dynamic
  fence).
- HTML: self-contained document, no JavaScript, `Content-Security-Policy` with
  `default-src 'none'; style-src 'unsafe-inline'`, all sample data escaped, no
  sample URL becomes a clickable link. Details in
  [005](005-storage-and-reports.md).

## 7. Compatibility

- Flags and exit codes are contract. Renaming/removing a flag or changing the
  meaning of a code requires a minor version increment and a note in
  `CHANGELOG.md`; an incompatible JSON change increments `schema_version`.
- `--help` and `--version` are stable for automation: `--version` in JSON
  contains `name`, `version`, `schema_version`, `commit` (if available).
