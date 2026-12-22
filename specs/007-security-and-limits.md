# 007 — Security, limits, configuration, and threat model

Status: draft for approval · Document version: 0.1 · Date: 2026-12-21

## 1. Threat model

| Asset | Threat | Control |
|---|---|---|
| Analyst host | Accidental sample execution | NETHR never executes the sample; no shell, no `Command` with sample data; ClamAV receives the sample via stdin/stream, not via a path argument |
| Analyst host | Parser exploitation (PE/ELF/ZIP/PDF/OLE/OOXML) | Safe Rust parsers (no `unsafe` in the crate), byte/entry limits, malformed inputs treated as errors, truncation tests/future fuzzing |
| Analyst host | Excessive memory/CPU/disk consumption | `LIM-xxx` active by default, streaming for hash/ClamAV, limited reads for analyzers, per-engine timeout, maximum files |
| Analyst host | Archive bomb / path traversal | ZIP never extracted to disk in v0.1; size/ratio/entry guards; relative names without `..`, absolute paths, or symlinks when extraction is present |
| Analyst host | Terminal injection | Sanitization of control characters (C0/C1/ESC/ANSI/NUL) in all textual output; JSON escaped by `serde_json` |
| Analyst/agent | HTML/Markdown injection | Full escaping in HTML/Markdown, CSP without scripts, no sample URL becomes an active link |
| AI agent | Prompt injection via sample/metadata | Sample content is data; tools do not execute instructions; untrusted metadata; `AGENTS.md` |
| Analyst host | Writing outside the destination | Writes only to `<home>` (SQLite/rules) and to `--output`; atomic; no overwrite without `--force`; MCP has no `--output` |
| Local data | Accidental exposure | Nothing leaves the machine by default; explicit exceptions are HTTPS `rules update`, the opt-in VirusTotal SHA-256 lookup (hash and API key only), an operator-configured remote ClamAV endpoint, and the confirmed CAPE submission (`sandbox submit --confirm`, spec 008); no telemetry; no other sample upload |
| Analyst host | Unintended network/data transfer | Zero network by default; HashDB is local and offline; VirusTotal is opt-in, SHA-256-only, and never uploads sample bytes; remote ClamAV requires explicit operator configuration |
| Analyst host | VirusTotal response/secret handling | Response limited to 256 KiB and parsed as untrusted JSON; only integer stats rendered, never vendor strings; API key read only from the configured environment variable, never stored or printed; base URL validated (HTTPS, loopback `http` only for tests) |
| Analyst host | HashDB resource exhaustion | `LIM-013` fixed constants (64 files, 256 MiB total input bytes, 5,000,000 unique hashes); stop at the limit with `HASHDB_LIMIT`; local files only |
| Supply chain | Malicious/vulnerable dependency | `Cargo.lock` committed, `cargo deny`/`cargo audit` in CI, minimal dependencies, build script evaluation (LIEF postponed for downloading artifacts), review before updating |
| Secrets | Leakage in logs/config | VirusTotal API key is read only from the environment variable named by `api_key_env` (default `VT_API_KEY`), never stored in config, never printed in status/logs/errors; logs do not include sample bytes; HTTP token (future) read from environment/file, never printed |

Out of model: kernel/host compromise, sample executed by another program,
tampering with the NETHR binary, sample exploiting CPU/hardware after merely
being read (mitigated by safe Rust and established parsers), and security of
remote services (the operator-configured ClamAV endpoint and VirusTotal).

## 2. Limits (`LIM-xxx`)

Defaults; overridable by configuration/CLI, unless indicated. Invalid values
(zero/negative/out of range) → `E_CONFIG`/`E_USAGE`.

| ID | Limit | Default | Scope |
|---|---|---|---|
| LIM-001 | `max_file_bytes` (hard refusal) | 1,073,741,824 (1 GiB) | individual file; hash and scan |
| LIM-002 | `max_analysis_bytes` (bytes read by content analyzers) | 67,108,864 (64 MiB) | PE/ELF/strings/scripts/documents |
| LIM-003 | `max_files_per_scan` | 10,000 | batch/recursion; exceeding refuses before analyzing |
| LIM-004 | `max_findings_per_analysis` | 500 | persisted/reported findings; exceeding truncates and marks `FINDINGS_TRUNCATED` |
| LIM-005 | `strings.max_count` / `strings.min_length` / `strings.max_bytes_each` | 5,000 / 4 / 4,096 | string extraction |
| LIM-006 | `max_evidence_bytes` | 2,048 | each evidence/indicator value; exceeding truncates with `truncated: true` |
| LIM-007 | `max_indicators` | 2,000 | indicators per analysis |
| LIM-008 | `engine_timeout_seconds` | 300 | per engine per file; ClamAV default 120 (own config); timeout → `ENGINE_TIMEOUT` |
| LIM-009 | Archive | entries 1,000; entry 64 MiB; total uncompressed 256 MiB; ratio 100:1 | ZIP/files; no extraction to disk in v0.1 |
| LIM-010 | Ruleset | 32 MiB; 20,000 rules; 512 files | loading and `rules update` |
| LIM-011 | `max_walk_depth` | 32 | directory recursion |
| LIM-012 | `mcp.max_report_bytes` | 1,048,576 | textual response of `nethr_report` in MCP |
| LIM-013 | HashDB | 64 files; 256 MiB total input bytes; 5,000,000 unique hashes (fixed constants in v0.1, not configurable) | local HashDB loading |
| LIM-021 | `sandbox.max_report_bytes` | 16,777,216 | CAPE JSON report read (spec 008 §3.4) |
| LIM-022 | `sandbox.timeout_seconds` (+ `grace_seconds`) | 300 (+300) | CAPE analysis timeout and client wait |
| LIM-023 | `sandbox.max_sample_bytes` | 67,108,864 | bytes submitted to CAPE |

Application rules:

- LIM-001 and LIM-003 refuse the input (`E_POLICY_MAX_FILE_BYTES`,
  `E_POLICY_MAX_FILES`, exit 4). In batches, an individual file above LIM-001
  becomes an error embedded in the item and the others continue; a directory
  above LIM-003 is refused in its entirety.
- LIM-002 and LIM-005..LIM-007 do not refuse the sample: they reduce the scope
  and record a limitation + `coverage.complete = false` when applicable.
- LIM-004 truncates findings and records `FINDINGS_TRUNCATED`.
- LIM-008 expires the engine and records `ENGINE_TIMEOUT`; the analysis
  continues.
- LIM-009 protects the ZIP analyzer: if it declares entries/bytes/ratio above
  the limit, the file is analyzed only in the safe header fields and the
  `ARCHIVE_LIMIT` limitation is recorded; no entry is decompressed beyond the
  limit. Order of the guards:
  1. The declared entry count is read from the end of central directory record
     (ZIP64 when present) before the central directory is parsed. Above
     `max_entries`, entries are not listed.
  2. Each listed entry: declared uncompressed size above `max_entry_bytes`, or
     a ratio above `max_ratio` for an entry whose declared uncompressed size is
     at least 1 MiB (smaller entries cannot exhaust resources, and small,
     highly compressible files are common). A compressed size of 0 with a
     non-zero uncompressed size counts as an infinite ratio.
  3. Sum of declared uncompressed sizes above `max_total_bytes`.
  4. Streaming verification, only when guards 1–3 pass: each non-encrypted,
     non-directory entry with a supported method (stored, deflate) is
     decompressed into a counting sink in memory, capped at its declared size
     and at the remaining `max_total_bytes` budget. Output beyond the cap is an
     integrity failure; nothing is written to disk.
  When the analysis buffer was truncated by LIM-002, the analyzer reads the
  central directory from the file itself (bounded by LIM-001), because it is
  stored at the end of the archive.
- LIM-013 is fixed in v0.1 and not configurable. Exceeding any bound records
  `HASHDB_LIMIT` and makes coverage incomplete; the engine does not load beyond
  the limit. An unreadable file or a file-level format failure is an engine
  error (`ENGINE_ERROR`) and the check status is `error`.
- File and batch limits are checked before opening/reading content when
  metadata allows; during reading, the limit is enforced (the file may grow
  between `stat` and read).

## 3. Paths and files

- Only regular files are analyzed. Pipes, sockets, devices, and directories
  (without `--recursive`) → `E_NOT_A_FILE`.
- In the CLI, an explicit symlink to a regular file is resolved and analyzed
  (operator intent); in recursive scanning, symlinks are ignored. In MCP, the
  canonical target must remain inside the root.
- Windows device paths (`\\.\`, `\\?\GLOBALROOT`) and ADS (`foo:bar`) are
  refused (`E_POLICY_PATH`). UNC paths are accepted in the CLI if the file is
  regular and readable; in MCP, only if a configured root covers the share.
- The sample is opened read-only; never `mmap` with write; never `chmod`,
  `rename`, `delete`, or `copy` the sample in v0.1.
- File names are displayed sanitized in text; in JSON they are escaped strings
  (including `\u0000`–`\u001f`).

## 4. Hostile content and prompt injection

- Every string coming from the sample, YARA rules (meta/description), or an
  engine response is data. The code never does `eval`, shell invocation, URL
  interpretation, or navigation from that content. VirusTotal responses are
  untrusted JSON: only integer analysis stats are rendered, never vendor
  strings.
- Terminal output sanitizes control characters; `title`/`description` are
  never assembled with sample content without sanitization.
- HTML: see spec 005 §4.3.
- MCP: see spec 006 §5.
- The Metadata report never includes the raw sample; strings appear only as
  limited evidence/indicators, with offsets.

## 5. Network

- Normal operation (scan, hash, history, report, engines status, MCP): zero
  network by default. No DNS, socket, or HTTP is opened unless one of the
  explicit exceptions below applies. HashDB is local and offline and never
  opens the network.
- Explicit exceptions:
  1. `rules update --from https://...` (implemented): explicit, with
     mandatory HTTPS (plain `http` only to a loopback host), mandatory
     SHA-256 checksum verified before parsing, download limit
     (`rules.max_total_bytes`), and the engine timeout. Redirects are refused
     (any non-200 status is an error). URLs with credentials are refused. It
     sends no sample data or history.
  2. VirusTotal SHA-256 lookup (implemented): only when the `virustotal` engine is
     selected explicitly or enabled via configuration in `auto`; `GET
     {api_base_url}/files/{sha256}` with header `x-apikey`. It sends only the
     SHA-256 and API key to `api_base_url`; no upload, no sample bytes, no
     telemetry. The API key is read only from the environment variable named by
     `api_key_env` and is never stored in config or printed. The response is
     limited to 256 KiB. `engines status` makes no network request and spends
     no API quota. `api_base_url` must be HTTPS except loopback `http` for
     tests.
  3. ClamAV `clamd` may point to a remote host by explicit operator
     configuration; the sample is then sent to the configured endpoint.
     Document in `engines status` and the README that this configures sample
     transfer. Default: local endpoint (`tcp://127.0.0.1:3310`).
- No telemetry, update check, automatic feed, or automatic reputation lookup.

## 6. Configuration and directories

Effective home, in order: `--home` > `NETHR_HOME` > platform local data
directory (`directories`: `data_local_dir()/nethr` on Windows; XDG equivalent
on Linux). Config, in order: `--config` > `NETHR_CONFIG` > `<home>/config.toml`
> defaults. Per-key precedence: CLI > environment > file > default.

TOML file (initial keys; comments in English in the generated template):

```toml
[limits]
max_file_bytes = 1073741824
max_analysis_bytes = 67108864
max_files_per_scan = 10000
max_findings_per_analysis = 500
max_evidence_bytes = 2048
max_indicators = 2000
max_walk_depth = 32
engine_timeout_seconds = 300

[strings]
min_length = 4
max_count = 5000
max_bytes_each = 4096

[archive]
max_entries = 1000
max_entry_bytes = 67108864
max_total_bytes = 268435456
max_ratio = 100

[rules]
max_total_bytes = 33554432
max_rule_count = 20000
max_files = 512

[engines.yara]
enabled = true
rules_dirs = []            # empty = active set in <home>/rules

[engines.clamav]
enabled = true
mode = "auto"              # auto | clamd | clamscan
clamd_endpoint = "tcp://127.0.0.1:3310"
clamscan_path = "clamscan"
timeout_seconds = 120

[engines.hashdb]
enabled = false
paths = []                 # local SHA-256 hash files

[engines.virustotal]
enabled = false
api_key_env = "VT_API_KEY"
timeout_seconds = 30
api_base_url = "https://www.virustotal.com/api/v3"

[mcp]
max_report_bytes = 1048576
```

- The VirusTotal API key is never stored in the configuration file;
  `engines.virustotal.api_key_env` names the environment variable that holds
  it (default `VT_API_KEY`). The key is never printed in status, logs, or
  errors.

- An unknown key in the configuration file is an error (`E_CONFIG`) in v0.1
  (fail early against typos); comments and known keys are accepted.
- Configuration environment variables: `NETHR_HOME`, `NETHR_CONFIG`,
  `NETHR_LOG` (log filter), `NETHR_NO_COLOR`. No per-key variables in v0.1
  (flag/file suffice).
- The configuration file never contains sample bytes; the documented template
  is the reference. `--help` does not print sensitive values.

## 7. Logging and errors

- `tracing` to stderr; level via `RUST_LOG`/`NETHR_LOG`/`--verbose`.
- Logs include error code, path, size, duration, and engine name; never sample
  bytes, string content, or the VirusTotal API key. Status, logs, and errors
  must not include the key value (including VirusTotal 401/403 details).
- Expected errors become stable codes (spec 003 §4); `E_INTERNAL` only for
  bugs, and logs a backtrace only with `--verbose`.
- No `unwrap`/`expect` on user/file input; `forbid(unsafe_code)`.

## 8. SQLite and integrity

- Queries always parameterized; never interpolate path, name, or content into
  SQL.
- WAL and transactions; local database with user permissions. NETHR does not
  create a database on a network share by default (`<home>` path).
- Backups are not automatic in v0.1; the database is recreatable from the
  samples. Document that `--no-store` avoids any persistence.

## 9. Quarantine and dynamic sandbox (Phase 5, not v0.1)

Normative contract: `specs/008-sandbox-and-quarantine.md` (ADR-0015,
accepted 2026-12-22). Quarantine is implemented (§2 there); the sandbox
client is not. The original minimum requirements follow. Minimum requirements when they are introduced:

- **Sandbox:** explicit opt-in per execution; isolated external backend
  (VM/dedicated sandbox API), never the host; network off by default; clean
  snapshot mandatory; timeout and environment kill; report separates dynamic
  findings from static ones; own threat model and ADR; no execution on the
  analyst's Windows without isolation.
- **Quarantine:** explicit command, copy (do not move by default) to a
  directory with restricted user permissions, name addressable by SHA-256,
  origin metadata, no execution of the quarantined file, explicit restore
  operation, history record. None of this is a stub in v0.1.

## 10. Dependencies and supply chain

- `Cargo.lock` committed; builds with `--locked`. Minimum versions and MSRV in
  `TECH_STACK.md`.
- CI runs `cargo deny check` (licenses/advisories/duplicates) and `cargo audit`
  when available; a critical advisory failure blocks release, not local
  development.
- Crate build scripts are reviewed before adoption; LIEF was postponed
  precisely because `lief-build` downloads native artifacts during the build
  (ADR-0005). YARA-X is pure Rust and brings transitive `wasmtime`; the
  version is pinned in `Cargo.lock` and advisories are monitored (ADR-0003).
- ClamAV is external (GPL-2.0); the project does not link GPL libraries. The
  ClamAV executable/server is provided by the operator.

## 11. Vulnerability reporting

When the repository is published, use the repository's private security
advisory channel (do not open a public issue with exploitable details). Until
then, record the contact in `SECURITY.md` at the start of Phase 1.

## 12. Phase 1 security criteria (implemented)

- Tests cover: path traversal, recursive symlink, special file, file above
  LIM-001, batch above LIM-003, truncated analysis, name/string with
  ANSI/ESC/CR/NUL, HTML/Markdown injection, SQL injection in history filters,
  invalid engine JSON, engine timeout.
- The Phase 1 core made no call to `Command`. ClamAV now uses fixed `clamscan`
  arguments (`--version` and `--no-summary -`) with the sample on stdin and
  never passes the sample path; `clamd` streams the sample via INSTREAM. Both
  paths enforce timeouts and bounded responses.
- No network in the static core except the opt-in VirusTotal SHA-256 lookup
  implemented per ADR-0012 and an operator-configured ClamAV endpoint; HashDB
  is offline and `engines status` never contacts VirusTotal (ClamAV status
  probes only `PING`/`VERSION`).
- Review `grep` confirms absence of `unsafe`, `unwrap` in production code, and
  secrets in the repository.

## 13. HashDB, VirusTotal, ClamAV, and remaining Phase 2 security criteria

- ClamAV: tests use a local fake `clamd` TCP server and a fake Unix socket
  server (no real network) covering INSTREAM clean/found/error/EOF/timeout,
  probe and `--check-clamav`, malformed endpoint validation, disabled and
  unavailable selection semantics, and a fake `clamscan` subprocess on Unix
  covering stdin-only input, fixed arguments, exit codes 0/1/2, invalid output,
  and child kill on timeout. The optional real test is gated by
  `NETHR_TEST_CLAMAV=1`; remote endpoints are operator-configured and documented.
- HashDB: tests cover format validation with line numbers, duplicates, digest
  determinism, match/non-match, `LIM-013` bounds (64 files, 256 MiB total,
  5,000,000 unique hashes) → `HASHDB_LIMIT` and incomplete coverage,
  unreadable/invalid file → `ENGINE_ERROR`, and status
  `unavailable`/`ready`/`error`; the engine makes no network request.
- VirusTotal: tests use a local fake HTTP server (loopback only; no real
  network, no real API key) covering 200 malicious, 200 suspicious, 200 clean,
  404, 401/403, 429, malformed JSON/missing stats, timeout, missing key,
  disabled, base URL validation (HTTPS except loopback `http`), response size
  limit, no upload request, and that the key never appears in output, status,
  logs, or errors. `engines status` makes no network request and spends no API
  quota.
- `rules update` remote tests use a local loopback fake HTTP server
  (`tests/rules_update.rs`); SHA-256 is mandatory and checked before parsing;
  non-loopback `http`, other schemes, and credentials in the URL are refused
  before any network access.
- Remote ClamAV endpoint sample transfer is documented; the default endpoint is
  local.
- No sample bytes are sent by HashDB or VirusTotal; VirusTotal sends only the
  SHA-256 and API key.
- HashDB, VirusTotal, and ClamAV security tests are implemented and verified in
  the current build (see `TESTING.md`), and so are the ZIP analyzer guards
  (`tests/analyzer_zip.rs`) and the script heuristics
  (`tests/analyzer_script.rs`), the HTML report (`tests/report_html.rs`),
  `rules update` (`tests/rules_update.rs`), and the MCP server
  (`tests/mcp_server.rs`: roots, `..`, ADS, device paths, escaping symlink,
  mutation gate, clean stdout).
