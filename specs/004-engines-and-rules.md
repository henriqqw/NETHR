# 004 — Signature engines, status, and rules

Status: draft for approval · Document version: 0.1 · Date: 2026-12-21

Signature engines answer "does the file match known malicious
reputation?". They are external to the analysis core: the orchestrator knows
only an execution contract (selection, health, scan, result). No engine
executes the sample.

## 1. Conceptual contract

Each engine implements operations equivalent to:

1. `probe()` → current state (`ready`, `degraded`, `unavailable`, `error`),
   version, detail, ruleset digest/count when applicable.
2. `scan(sample_handle, options)` → list of raw findings + execution metadata,
   respecting timeout and limits.
3. `describe()` → stable name, version, ruleset origin (without secrets).

The orchestrator:

- decides the selection (`auto`, `none`, explicit list);
- calls `probe()` for status and `scan()` per file;
- converts raw results into a `Finding` (spec 002);
- records an entry in `coverage.checks` per selected engine;
- never lets an engine exception bring down the analysis. A library panic must
  not escape; `catch_unwind` is allowed only at the external engine boundary,
  with a test that exercises it.

An engine failure or timeout produces an `ENGINE_ERROR`/`ENGINE_TIMEOUT`
limitation and the corresponding status in `coverage.checks`.

## 2. Engine selection

| Mode | Behavior |
|---|---|
| `auto` (default) | uses each enabled/candidate engine that is available; unavailable engines appear as `unavailable` and do **not** make coverage incomplete |
| `none` | no signature engine; static analyzers only |
| explicit list | only the named engines; if any of them is unavailable, records `unavailable` and coverage becomes incomplete |

Canonical engines and their `--engines` names: `yara` (engine `name` in
checks/status is `yara-x`), `clamav`, `hashdb` (engine `name` in checks/status
is `hashdb`), and `virustotal`. `--engines` accepts the names `yara`, `clamav`,
`hashdb`, and `virustotal`; `yara-x` may be accepted as an alias for `yara`;
there is no `hashlist` alias. Unknown name → `E_ENGINE_UNKNOWN` (exit 2).

An engine with `enabled = false` in configuration is not selected in `auto` and
does not appear as a failure; if explicitly requested, it is reported as
`unavailable` (detail states the reason) and makes coverage incomplete. An
enabled engine in `auto` that is unavailable (for example ClamAV in this build,
HashDB without paths, or VirusTotal without an API key) is recorded as
`unavailable` in `coverage.checks` with the reason and does not make coverage
incomplete. An explicitly requested engine that is unavailable for any other
reason likewise makes coverage incomplete. YARA-X enabled in `auto` without
rules records `skipped` without a limitation; explicit selection without rules
records `RULES_EMPTY` and makes coverage incomplete.

## 3. YARA-X (Phase 1)

### 3.1 Stack

- Official crate `yara-x` 1.25.0 (BSD-3-Clause, MSRV 1.95), default features.
  See ADR-0003 and `TECH_STACK.md` for supply chain implications (transitive
  wasmtime) and the version decision.
- In-process rule compilation; in-memory/file scanning per the official API.
  Scan timeout uses `Scanner::set_timeout` (API verified in crate 1.25.0); on
  expiry, the engine returns `timeout`.

### 3.2 Rule loading

Resolution order for the effective set:

1. `--rules-dir` (may repeat) → uses exactly those directories.
2. otherwise, non-empty `engines.yara.rules_dirs` → uses those directories.
3. otherwise, the active set installed by `rules update`: when
   `<home>/rules/active.json` exists, the directory
   `<home>/rules/sets/<digest-hex>/` it points to; without `active.json`, the
   `*.yar`/`*.yara` files directly in `<home>/rules` (manual installation).
   An `active.json` that is unreadable, malformed, or points to a missing set
   is a YARA-X engine `error` with `RULES_COMPILE_ERROR`.
4. otherwise, no directory: engine becomes `degraded` with `RULES_EMPTY`.

Within each directory, only regular `*.yar` and `*.yara` files, without
recursion and without following symlinks. All files are compiled in the
`default` namespace. Rules with `include` use the rules directories as include
paths (restricted to the set).

Compilation errors:

- During scanning (routine loading): the problematic file is excluded with
  detail in `coverage` (`RULES_COMPILE_ERROR`), and the remaining valid rules
  continue. If no rule compiles or the ruleset cannot be loaded, the engine
  check becomes `error` with `RULES_COMPILE_ERROR` or `RULES_LIMIT` and coverage
  becomes incomplete. Absence of a rules directory or rule files is `degraded`
  and `skipped`; `RULES_EMPTY` is a limitation only when YARA-X was requested
  explicitly.
- During `rules update`: any compilation error rejects the entire set
  (`E_RULES_INVALID`), without changing the active one.

Limits: `LIM-010` (files, rules, total bytes). Exceeding → policy error on
update; during scanning, limitation + rules loaded up to the limit.

### 3.3 Match mapping

As per spec 002 §5.1. Recognized metadata: `nethr_severity`,
`nethr_confidence`, `description`, `tags` (YARA `tags` field, not meta).
`finding_key = "yara:<rule>"`. The namespace is always `default` in v0.1.

### 3.4 Ruleset and digest

- The ruleset in use is identified by
  `ruleset_digest = "sha256:<hex>"`: SHA-256 over, for each file in
  lexicographic order of relative path (UTF-8, `/` separator), `path + "\0" +
  bytes + "\0"`. The digest does not include mtime or absolute path.
- `rule_count` is the number of successfully compiled rules.
- The digest is recorded in `coverage.checks` and in `engines status`.

## 4. ClamAV (implemented)

### 4.1 Integration

ClamAV is GPL-2.0. NETHR **does not** link against `libclamav`; it uses the
official executables/protocols as an external process. See ADR-0004.

Modes (`engines.clamav.mode`):

| Mode | Mechanism |
|---|---|
| `clamd` | TCP/unix socket, INSTREAM protocol |
| `clamscan` | `clamscan` subprocess, sample sent via stdin |
| `auto` (default) | tries the configured `clamd`; if unavailable, tries `clamscan` in PATH/configured |

Configuration: `enabled` (default `true`; only selected in `auto` if
available), `mode`, `clamd_endpoint` (`tcp://host:port` or `unix:///path`),
`clamscan_path`, `timeout_seconds` (default 120).

Endpoint validation: valid host/port; unix socket only on Unix platforms. No
implicit TLS; if the remote endpoint is used, transport security is the
operator's responsibility (documented in SECURITY.md). A remote `clamd` endpoint
is one of the explicit network exceptions (spec 007 §5); the sample is sent to
the configured endpoint.

### 4.2 clamd protocol

- `PING`: sends `zPING\0`, waits for `PONG` within 5 s (probe).
- `VERSION`: sends `zVERSION\0`, reads one line (`ClamAV <version>`), limit
  4 KiB.
- `INSTREAM`: sends `zINSTREAM\0`, then chunks of `4 bytes big-endian
  length + data` (64 KiB per chunk) until the file ends, followed by zero
  length; reads one response line (limit 4 KiB).
- Responses: `stream: OK` → clean; `stream: <signature> FOUND` → finding;
  anything else (including `... ERROR`, `UNKNOWN COMMAND`, EOF) → engine
  error.
- Separate connection (5 s) and operation (`timeout_seconds`) timeouts on all
  reads/writes. No timeout leaves a thread blocked indefinitely; the engine
  returns `timeout`.
- The file is re-read in streaming mode from the sample handle, never loaded
  entirely into memory.

### 4.3 clamscan protocol

- Version discovery: runs `[clamscan, "--version"]` with a short timeout,
  without a shell.
- Scan: `[clamscan, "--no-summary", "-"]` with the sample on stdin,
  stdout/stderr drained with a limit (64 KiB each) and timeout with child
  process kill.
- ClamAV exit codes: `0` clean, `1` found (line `<signature> FOUND`), `2`
  error. Any other code or invalid parse → `ENGINE_ERROR`.
- The sample path is never passed as an argument to avoid option injection and
  problems with names starting with `-`.

### 4.4 Mapping

A `FOUND` match → `critical`/`high` finding with `source.type: clamav`. `OK`
does not produce a finding. ClamAV version in `coverage.checks`. A `FOUND`
detection dominates the verdict (`malicious`).

### 4.5 Status and selection

- `engines status` probes without sending a sample: `clamd` sends `PING` (and
  `VERSION` with `--check-clamav`); `clamscan` checks the executable (and runs
  `--version` with `--check-clamav`); `auto` tries `clamd` first, then
  `clamscan`.
- `ready` when the probe responds, `unavailable` if disabled or the endpoint/
  binary is missing, `error` on an error or timeout. A probe is bounded to 5 s;
  `engines status` never fails the command because ClamAV is absent.
- In explicit selection, unavailable/disabled adds `ENGINE_UNAVAILABLE`; in
  `auto`, an unavailable engine is recorded as `unavailable` without a
  limitation. Scan errors/timeouts add `ENGINE_ERROR`/`ENGINE_TIMEOUT`.
- A completed `ok` check (including clean `stream: OK`/exit 0) is
  detection-capable and appears in `coverage.checks` with `version`.

## 5. HashDB (mandatory; implemented)

- Local, offline hash-database engine. Canonical engine name: `hashdb`; engine
  `name` in checks/status is `hashdb`.
- Configuration: `[engines.hashdb]` with `enabled` (default `false`) and
  `paths = []`.
- Format: UTF-8 text, one SHA-256 hex (64 characters, case-insensitive) per
  line; blank lines and lines starting with `#` are ignored; an invalid line is
  a configuration error (`E_CONFIG`) with the line number.
- Loaded into a `HashSet`; set digest = SHA-256 over the sorted hashes, one per
  line, newline-terminated; `rule_count` = number of unique hashes;
  `ruleset_digest` is recorded in the report.
- Match: `category: signature`, `severity: critical`, `confidence: high`,
  `source { "type": "hashdb", "name": "hashdb", "version": null, "rule": null }`,
  `finding_key = "hashdb:sha256:<hash>"`, evidence
  `{ "kind": "hash", "label": "sha256", "value": "<hash>", "offset": null,
  "truncated": false }`, title `"SHA-256 matched local hash database"`, and a
  deterministic description.
- Limits: `LIM-013` (fixed constants in v0.1, not configurable): maximum 64
  files, maximum 256 MiB total input bytes, maximum 5,000,000 unique hashes.
  Exceeding a bound records limitation `HASHDB_LIMIT` and makes coverage
  incomplete; the engine does not load beyond the limit. An unreadable file or
  a file-level format failure is an engine error (`ENGINE_ERROR`) and the check
  status is `error`.
- Status: `unavailable` if disabled or no paths; `ready` when loaded; `error`
  on failure. An explicitly requested unavailable engine makes coverage
  incomplete; in `auto`, an unavailable engine does not.
- HashDB is detection-capable when loaded with ≥ 1 hash and the check completed
  `ok`.
- No automatic remote updates. Downloading is not part of the engine.

## 6. VirusTotal (mandatory; implemented)

- Engine name: `virustotal`; `--engines` name: `virustotal`; `source.type` is
  `virustotal`.
- Configuration: `[engines.virustotal]` with `enabled = false`,
  `api_key_env = "VT_API_KEY"`, `timeout_seconds = 30`, and
  `api_base_url = "https://www.virustotal.com/api/v3"`. The API key is read
  only from the environment variable named by `api_key_env`; it is never stored
  in configuration and never printed in status, logs, or errors.
- Only a SHA-256 lookup is performed: `GET {api_base_url}/files/{sha256}` with
  header `x-apikey`. There is no file upload, ever; no sample bytes leave the
  machine.
- `api_base_url` validation: HTTPS is required, except that `http` is allowed
  only for loopback hosts (`127.0.0.1`, `localhost`, `::1`) for tests; an
  invalid value is `E_CONFIG`.
- Response handling: the response body is limited to 256 KiB and parsed as
  untrusted JSON; only integer stats are rendered, never vendor strings.
  - HTTP 200 with `data.attributes.last_analysis_stats`: `malicious > 0` →
    `critical` finding; `malicious == 0` and `suspicious > 0` → `medium`
    finding; both `0` → no finding.
  - HTTP 404 → no finding (check `ok`, detail `"no record for SHA-256"`).
  - HTTP 401/403 → `ENGINE_ERROR` (detail must not include the key).
  - HTTP 429 → `ENGINE_ERROR` (rate limited).
  - Malformed JSON or missing/invalid stats → `ENGINE_ERROR`.
  - Timeout → `ENGINE_TIMEOUT`.
  - Any other non-2xx → `ENGINE_ERROR`.
- Finding: `finding_key = "virustotal:sha256:<hash>"`, `source { "type":
  "virustotal", "name": "virustotal", "version": null, "rule": null }`,
  `tags: []`, and one evidence item `{ "kind": "analysis_stats", "label":
  "last_analysis_stats", "value": <JSON object with integer counts malicious,
  suspicious, undetected, harmless, timeout>, "offset": null, "truncated":
  false }`, truncated per `LIM-006`. Titles are deterministic:
  `"VirusTotal reports malicious detections"` (`critical`) or `"VirusTotal
  reports suspicious detections"` (`medium`). Confidence is `high` for critical
  and `medium` for suspicious.
- Status: `unavailable` when disabled or the API key is missing (detail states
  which environment variable is missing, never its value); `ready` when
  configured (not online-verified; detail says lookup happens only during
  scan); `error` on an invalid base URL. `engines status` does not spend API
  quota and makes no network request.
- A completed VirusTotal lookup (HTTP 200 or 404) counts as a completed
  detection-capable check (spec 002 §6).
- Network: the lookup happens only when the engine is selected explicitly or
  enabled via configuration in `auto`; it sends only the SHA-256 and API key to
  `api_base_url`; no upload, no telemetry.

## 7. Controlled rule updates (Phase 2)

`nethr rules update` implements:

1. **Source.** `--from DIR` (local files) or `--from https://...` with
   mandatory `--sha256`. HTTP without TLS is refused.
2. **Acquisition.** Download limited to `LIM-010` (bytes), timeout, User-Agent
   `nethr/<version>`. ZIP is read in memory with the same file guards (no
   extraction to disk; relative paths, no `..`, no absolute paths, no
   symlinks, maximum entries and uncompressed bytes). Any violation →
   `E_RULES_INVALID`/`E_POLICY_*` and nothing is installed.
3. **Compilation.** All files are compiled by YARA-X in the candidate set.
   Any error → `E_RULES_INVALID`; active set untouched.
4. **Digest.** Calculated as per §3.4 before installation.
5. **Atomic installation.** Creates `<home>/rules/sets/<digest-hex>/` (the
   64 hex characters, without the `sha256:` prefix) with the files, first in
   a staging directory in `<home>/rules/sets/` that is renamed into place, writes `manifest.json` (digest, count, source, UTC date, NETHR
   version), and finally writes `active.json` atomically (temporary file in
   the same directory + rename). A crash before the rename leaves the old
   pointer. Old sets: after a successful update, the active set and the 2
   most recently installed others are kept (3 in total); older sets are
   removed. A set whose digest already exists is not rewritten; only the
   pointer changes. `active.json` is `{ "digest": "sha256:<hex>",
   "activated_at": "<UTC>" }`.
6. **Verification.** After writing, NETHR reloads the set from disk and
   compares digest/count; divergence → `E_STORAGE`/`E_INTERNAL`, old pointer
   restored if it still exists.

Minimum `manifest.json`:

```json
{
  "digest": "sha256:...",
  "rule_count": 3,
  "files": [{ "path": "rules.yar", "sha256": "..." }],
  "source": "dir:/path" ,
  "installed_at": "2026-12-21T17:00:00Z",
  "nethr_version": "0.1.0"
}
```

No automatic background updates. The only network operations are `rules update`
(explicit), the opt-in VirusTotal SHA-256 lookup, an operator-configured
remote ClamAV endpoint (spec 007 §5), and the confirmed CAPE submission of
`sandbox submit` (spec 008 §3). `rules update` only accesses the
explicitly provided source.

## 8. Status (`engines status`)

| Engine | Field | Rules |
|---|---|---|
| `yara-x` | `status`, `version`, `rule_count`, `ruleset_digest`, `detail` | `ready` with rules; `degraded` without rules (`RULES_EMPTY`) or with partial invalid files; `error` if the active set is invalid/unreadable |
| `clamav` | `status`, `version`, `detail` | `ready` if probe responds; `unavailable` if binary/endpoint missing; `error` if it responds with error/timeout |
| `hashdb` | `status`, `detail`, `rule_count`, `ruleset_digest` | `unavailable` if disabled/no paths; `ready` when loaded; `error` on failure |
| `virustotal` | `status`, `detail` | `unavailable` if disabled or API key missing (detail states which environment variable is missing, never its value); `ready` when configured (not online-verified; detail says lookup happens only during scan); `error` on invalid base URL |

`engines status` never fails due to a missing engine; returns 0. Engine
configuration error detail is `error`. `probe()` does not send a sample, does
not write, and has a short timeout (≤ 5 s per engine). For `virustotal`,
`probe()`/status makes no network request and spends no API quota.

## 9. Contract tests

- YARA-X: EICAR rule compiles and matches; an isolated invalid rule does not
  prevent valid ones; timeout configured and exercised with a controlled
  pathological rule; digest stable across runs; deterministic `finding_key`.
- ClamAV: local fake server validates INSTREAM byte by byte (limits, chunks,
  terminator); OK/FOUND/ERROR/EOF responses; timeout; version. Real
  integration test with `clamd`/`clamscan` via Docker is optional, marked with
  an environment variable, and never runs by default.
- HashDB: parsing, invalid lines (`E_CONFIG` with line number), duplicates,
  digest stability, match and non-match, `LIM-013` bounds (64 files, 256 MiB
  total, 5,000,000 unique hashes) → `HASHDB_LIMIT`, unreadable/invalid file →
  `ENGINE_ERROR`, and status `unavailable`/`ready`/`error`.
- VirusTotal: tests use a local fake HTTP server (no real network, no real API
  key) covering 200 malicious, 200 suspicious, 200 clean, 404, 401/403, 429,
  malformed JSON/missing stats, timeout, missing key, disabled, base URL
  validation (HTTPS except loopback `http`), response size limit, and ensure
  the key never appears in output/logs; verify no upload request is made and
  only `GET /files/{sha256}` is sent. `engines status` makes no network request.
- Rules update: local directory, ZIP with path traversal, mismatched checksum,
  invalid rule, simulated failure before/after rename, retention of 3 sets.
