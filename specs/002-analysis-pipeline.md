# 002 — Analysis pipeline, findings, and verdict

Status: draft for approval · Document version: 0.1 · Date: 2026-12-21

Canonical contract for what happens between "a file path" and "a report with a
verdict". Numeric limits are defined in
[007](007-security-and-limits.md); here they are referenced by `LIM-xxx`.

## 1. Stages

The orchestrator runs the stages in this order. A non-fatal stage failure is
recorded in `coverage.limitations` and execution continues when it makes sense.

| # | Stage | Input | Output | Failure is fatal? |
|---|---|---|---|---|
| 1 | Resolve input | path(s) | sorted list of files | Yes, if nothing can be analyzed |
| 2 | Policy checks | file metadata | accepted / rejected | Yes, if rejected (`E_POLICY_*`) |
| 3 | Open and identify | read-only handle | format + size + estimated MIME | No: `unknown` |
| 4 | Hash | handle / stream | sha256, sha1, md5 | Yes, if I/O fails |
| 5 | Static analyzers | limited bytes (LIM-002) | metadata, indicators, findings | No |
| 6 | Signature engines | handle, path, rules | signature findings | No |
| 7 | Consolidation | findings + runs | verdict + reasons + coverage | — |
| 8 | Persistence | typed report | `analysis_id` | Yes by default (`E_STORAGE`); `--no-store` skips |
| 9 | Rendering | typed report | JSON / Markdown / HTML / text | Yes, only for the requested format |

Rules:

- The file is opened once for reading. The hash reads the entire file in
  streaming mode. Static analyzers read at most `LIM-002` bytes from the
  beginning; signature engines receive the complete file when the API allows
  (YARA-X) or the complete stream (ClamAV), respecting `LIM-001`.
- No sample byte is executed, interpreted by a shell, or handed to an external
  application.
- The orchestrator is synchronous and independent of CLI/MCP/serialization. The
  MCP layer calls it via `spawn_blocking`; the CLI calls it directly.

## 2. Deterministic order

- Batch inputs are sorted by final relative path before execution
  (lexicographic order by path component, independent of locale).
- Findings are sorted by: severity (critical > high > medium > low > info),
  then `source.type`, then `finding_key`.
- Indicators are sorted by `(kind, value, offset)`.
- `created_at`, `analysis_id`, and durations are metadata and do not participate
  in ordering or in the determinism of the analytical content.

## 3. Format identification

Detection by content. The extension may be used only as a secondary hint to
choose the script label after textual content is confirmed.

| `format.id` | Content rule | Specific analyzer |
|---|---|---|
| `pe` | `MZ` signature and `PE\0\0` signature at the offset pointed to by `e_lfanew`, within limits | `pe` |
| `elf` | `\x7fELF` signature | `elf` |
| `zip` | local file header, central directory, or empty archive signature | `zip` (Phase 2) |
| `pdf` | `%PDF-` in the first 1024 bytes | `pdf` (Phase 4; implemented, §5.7) |
| `ole` | D0 CF 11 E0 A1 B1 1A E1 signature | `ole` (Phase 4; implemented, §5.8) |
| `script.powershell` \| `script.javascript` \| `script.python` \| `script.shell` \| `script.batch` | textual content + shebang/language markers or known extension as a hint | `script` (Phase 2) |
| `text` | mostly readable textual content, without a recognized format | `strings` |
| `binary` | none of the above | `strings` |

`format.mime` is estimated (initial static table, no external database
dependency); `format.description` is a short deterministic text. A PE
executable with a `.txt` extension remains `pe`. The original extension is
preserved in `sample.file_name`.

If the header of a recognized format is truncated or malformed, the analyzer
returns an analysis error (not a panic), records a limitation, and adds finding
`format.malformed_<format>` with severity `low`.

## 4. Data model

### 4.1 Finding

```json
{
  "finding_key": "yara:Exploit.EICAR_Test",
  "category": "signature",
  "severity": "critical",
  "confidence": "high",
  "title": "YARA rule matched: Exploit.EICAR_Test",
  "description": "Rule declared severity critical via metadata nethr_severity.",
  "source": {
    "type": "yara",
    "name": "yara-x",
    "version": "1.25.0",
    "rule": "Exploit.EICAR_Test",
    "rule_namespace": "default"
  },
  "tags": ["eicar"],
  "evidence": [
    {
      "kind": "match",
      "label": "matched string",
      "value": "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
      "offset": 0,
      "truncated": false
    }
  ]
}
```

Fields:

| Field | Type | Rule |
|---|---|---|
| `finding_key` | string | unique within the analysis; `<source.type>:<code>` (e.g., `yara:<rule_identifier>`, `clamav:<signature>`, `hashdb:sha256:<hash>`, `virustotal:sha256:<hash>`, `pe:<code>`) |
| `category` | enum | `signature`, `heuristic`, `format_anomaly`, `metadata` |
| `severity` | enum | `info`, `low`, `medium`, `high`, `critical` |
| `confidence` | enum | `low`, `medium`, `high` |
| `title` | string | short, deterministic, without unsanitized sample content |
| `description` | string | explains the finding; never instructs the reader to execute something |
| `source.type` | enum | `yara`, `clamav`, `hashdb`, `virustotal`, `pe`, `elf`, `zip`, `script`, `strings`, `document`, `sandbox` (only inside `analysis.dynamic`, spec 008) |
| `source.name` | string | analyzer/engine name (`yara-x`, `clamav`, `hashdb`, `virustotal`, `pe`, `elf`…) |
| `source.version` | string or null | engine version when applicable |
| `source.rule` | string or null | rule/signature name when applicable |
| `source.rule_namespace` | string, optional | namespace when applicable (YARA uses `default` in v0.1) |
| `tags` | array of string | limited to 32 items, 64 chars each |
| `evidence` | array | maximum 16 items per finding; each `value` ≤ `LIM-006` bytes; `truncated` indicates cut |

`source.rule_namespace` is optional. `source.version` and `source.rule` are
string-or-null. Every evidence item originating from the sample is **untrusted
data**: it is never interpreted, rendered as HTML, or copied to a shell.

Deduplication: if two findings generate the same `finding_key`, the one with the
highest severity is kept; a tie preserves the first in deterministic order and
increments `confidence` only if both come from distinct sources (otherwise, the
duplicate is discarded). The engine never emits an empty `finding_key`.

`evidence[].offset` is the byte offset in the file when known; `null` when it
does not apply. Evidence of long strings is truncated to `LIM-006` bytes with
`truncated: true`.

### 4.2 Indicators

Extracted indicators (URLs, domains, IPs, paths) are not findings by
themselves. They go in `indicators[]`:

```json
{ "kind": "url", "value": "http://example.invalid/a", "offset": 1024, "source": "strings" }
```

`kind` ∈ `url`, `domain`, `ipv4`, `ipv6`, `email`, `windows_path`, `unix_path`.
Maximum `LIM-007` indicators per analysis; excess marks `coverage.limitations`
with `INDICATORS_TRUNCATED`. Values are truncated at `LIM-006` bytes. Initial
extraction in Phase 1: `http(s)://` URLs, IPv4, and Windows/Unix paths via
limited regex over extracted strings. No DNS resolution, no network.

### 4.3 Check run

Each selected analyzer and engine generates a record in `coverage.checks`:

```json
{
  "kind": "engine",
  "name": "yara-x",
  "status": "ok",
  "version": "1.25.0",
  "detail": null,
  "duration_ms": 12,
  "ruleset_digest": "sha256:ab12...",
  "rule_count": 3,
  "findings_count": 1
}
```

`kind` ∈ `analyzer`, `engine`. `status` ∈ `ok`, `skipped`, `error`,
`timeout`, `unavailable`. Coverage rule:

- `coverage.complete` is `true` only if every analyzer/engine **selected and
  applicable** finished with `status: ok` and no read/truncation limit that
  reduces scope was reached.
- An engine in `auto` that is enabled but not available is recorded as
  `unavailable` (detail states the reason), does not count as selected, and
  **does not** make coverage incomplete. An engine with `enabled = false` is
  not selected in `auto` and does not appear in checks. An engine requested
  explicitly (named list in `--engines`/config) and unavailable makes coverage
  incomplete.
- `skipped` due to absence of rules, inapplicable format, or an option turned
  off records the reason in `detail`; it makes coverage incomplete only when the
  check was selected explicitly.
- Truncations of strings, indicators, or findings are recorded in
  `coverage.limitations` with a stable code (e.g., `STRINGS_TRUNCATED`) and make
  `coverage.complete = false`.

Initial limitation codes (closed list for v0.1; new codes require updating this
spec): `ANALYSIS_BYTES_TRUNCATED`, `STRINGS_TRUNCATED`,
`INDICATORS_TRUNCATED`, `FINDINGS_TRUNCATED`, `ENGINE_TIMEOUT`, `ENGINE_ERROR`,
`ENGINE_UNAVAILABLE`, `ARCHIVE_LIMIT`, `FORMAT_MALFORMED`,
`FORMAT_ANALYZER_UNAVAILABLE`, `RULES_EMPTY`, `RULES_COMPILE_ERROR`,
`RULES_LIMIT`, `HASHDB_LIMIT`, `WALK_DEPTH_LIMIT`; Phase 4 adds
`PDF_STREAM_LIMIT`, `VBA_SOURCE_UNREADABLE`, `OOXML_PART_LIMIT`,
`ARCHIVE_ENTRIES_NOT_SCANNED`, and `ARCHIVE_ENTRY_ERROR` (§5.7–§5.10).

### 4.4 Analysis metadata

The analysis object includes a `metadata` object. It has a `strings` array;
each item is `{ "value": "...", "offset": 0, "encoding": "ascii" | "utf16le",
"truncated": false }`. When applicable, `metadata` also contains `pe` and/or
`elf` objects:

- `pe`: `machine` (string), `is_64bit` (bool), `timestamp` (u32),
  `entry_point` (u64), `image_base` (u64), `subsystem` (string),
  `has_signature` (bool), `sections` (`[{ "name", "virtual_size", "raw_size",
  "raw_offset", "entropy" }]`), `imports` (`[{ "dll", "functions": [string]
  }]`), `exports` (`[string]`).
- `elf`: `class` (`"32"` or `"64"`), `endianness` (`"little"` or `"big"`),
  `kind` (`"executable"`, `"shared"`, `"relocatable"`, `"core"`, or
  `"unknown"`), `machine` (string), `entry` (u64), `interpreter` (string or
  null), `sections` (`[{ "name", "size", "entropy" }]`), `libraries`
  (`[string]`).
- `zip`: `declared_entries` (u64, entry count declared by the end of central
  directory record), `listed` (bool; `false` when `declared_entries` exceeds
  `archive.max_entries`, in which case `entries` is empty), `entries`
  (`[{ "name", "compressed_size", "uncompressed_size", "ratio", "compression",
  "encrypted", "is_dir", "is_symlink", "verified" }]` in central-directory
  order), `total_compressed_bytes` and `total_uncompressed_bytes` (u64, sums of
  the declared sizes of the listed entries), and `encrypted_entries` (u64).
  `name` is the sanitized entry name, truncated to 1,024 bytes, and is
  untrusted archive data; `ratio` is `uncompressed_size / compressed_size`
  rounded to two decimals, or `null` when `compressed_size` is 0;
  `compression` is `stored`, `deflate`, or `method_<n>`; `verified` is `true`
  only when streaming verification (spec 007 §2) decompressed the entry in
  memory and its size and CRC matched the header.

`metadata` contains only data extracted by the analyzers, within the
configured limits; it is persisted in the report snapshot and is untrusted
sample-derived data.

## 5. Mapping of sources to findings

### 5.1 YARA-X (Phase 1)

- Each matching rule generates a finding with `finding_key = "yara:<rule>"`,
  where `<rule>` is the YARA rule identifier. All rules are compiled in the
  `default` namespace (spec 004 §3.2).
- `severity`: `nethr_severity` meta with a value in
  `info|low|medium|high|critical` (case-insensitive). Missing or invalid →
  `medium`, and the rule uses `confidence: high` by default. Invalid severity
  does not invalidate the match.
- `confidence`: `high` (exact signature match). Optional `nethr_confidence` meta
  in `low|medium|high` may reduce it; never increases it beyond `high`.
- `title`: `"YARA rule matched: <rule>"`.
- `description`: rule `description` meta, if present, truncated and treated as
  data; otherwise a deterministic default sentence.
- `tags`: rule tags (limited).
- Evidence: matched patterns provided by YARA-X (limit per finding), with offset
  when available. Never include the entire rule or content outside the match.

### 5.2 ClamAV (implemented)

- A `FOUND` response generates a finding `category: signature`,
  `severity: critical`, `confidence: high`, `source.type: clamav`,
  `source.rule` = name of the returned signature,
  `finding_key = "clamav:<signature>"`.
- An `OK` response generates no finding. Error, timeout, or absence of the engine
  generates `coverage.checks` with the corresponding status; never generates a
  `clean` verdict.

### 5.3 Static analyzers (Phase 1)

PE and ELF produce structured metadata (sections, imports, etc.) in addition to
findings only for defined anomalies. Initial heuristics:

| Code | Condition | Severity | Confidence |
|---|---|---|---|
| `pe.high_entropy_section` | section with raw size ≥ 4096 bytes and Shannon entropy ≥ 7.2 bits/byte | `medium` | `medium` |
| `elf.high_entropy_section` | same condition, section with `SHF_ALLOC` flag | `medium` | `medium` |
| `pe.signature_present` | Authenticode certificate present (informative metadata, not attestation) | `info` | `high` |
| `format.malformed_<format>` | recognized but incoherent/truncated header | `low` | `high` |

No isolated heuristic raises the verdict to `malicious`. Threshold adjustments
require a test with a benign and malicious corpus documented in `TESTING.md`.

### 5.3.1 ZIP analyzer (Phase 2; implemented)

The `zip` analyzer lists the archive in memory under `LIM-009` and never
writes an entry to disk (ADR-0010). Its findings use `source.type: zip` and
`source.name: zip`; each carries at most 5 entry names as evidence:

| `finding_key` | Condition | Severity | Confidence |
|---|---|---|---|
| `zip:path_traversal` | entry name with a `..` component, a leading `/` or `\`, or a drive prefix (`C:`) | `medium` | `high` |
| `zip:symlink_entry` | entry marked as a symbolic link | `low` | `high` |
| `zip:encrypted_entries` | at least one encrypted entry (content not inspectable) | `info` | `high` |
| `zip:archive_limit` | any `LIM-009` guard tripped; also records `ARCHIVE_LIMIT` | `low` | `high` |
| `zip:entry_integrity` | streaming verification failed: decompressed size differs from the header, CRC mismatch, or decode error | `low` | `high` |
| `zip:malformed_archive` | end of central directory or central directory unreadable; also records `FORMAT_MALFORMED`, check status `error` | `low` | `high` |

Categories: `heuristic` for `path_traversal` and `symlink_entry`, `metadata` for
`encrypted_entries`, and `format_anomaly` for the others. A completed `zip`
check counts as detection-capable (§6). Entry content is not
scanned by other engines in Phase 2; Phase 4 adds the OOXML analyzer (§5.9)
and in-memory entry scanning (§5.10).

### 5.4 Script heuristics (Phase 2; implemented)

Conservative and by default `medium`/`low`, never `critical`. The `script`
analyzer runs on every `script.*` format and applies every rule to it, because
scripts routinely invoke other interpreters (a batch file that starts
`powershell -enc`, a Python script that runs `curl | sh`). Rules run line by
line on the text decoded as lossy UTF-8. The PowerShell, shell, and blob rules
are case-insensitive; the JavaScript and Python rules are case-sensitive like
those languages, so an ordinary `function (s) { … }` is not `Function(`. A line whose trimmed text
starts with the format's line-comment marker is skipped: `#` for PowerShell,
shell, and Python; `//` for JavaScript; `rem ` or `::` for batch. Block
comments are not recognized.

| `finding_key` | Condition (all on one line unless stated) | Severity | Confidence |
|---|---|---|---|
| `script:powershell.encoded_command` | `powershell` or `pwsh`, then a parameter that is `-ec` or a prefix of `-encodedcommand` of at least `-e` (`/` also accepted), followed by a base64 run of at least 16 characters | `medium` | `medium` |
| `script:powershell.download_cradle` | `iex` or `invoke-expression` together with one of `downloadstring`, `downloaddata`, `downloadfile`, `net.webclient`, `invoke-webrequest`, `iwr`, `invoke-restmethod`, `irm`, `start-bitstransfer` | `medium` | `medium` |
| `script:shell.curl_pipe` | `curl` or `wget` piped into a shell (`sh`, `bash`, `zsh`, `dash`, `ksh`, optionally via `sudo` or `/bin/`, `/usr/bin/`), or a shell run on `$(curl …)` / `<(curl …)` | `medium` | `medium` |
| `script:javascript.eval_decode` | `eval(` or `Function(` followed on the same line, within 256 bytes, by `atob(`, `unescape(`, or `String.fromCharCode(` | `medium` | `medium` |
| `script:python.exec_decode` | `exec(` or `eval(` followed on the same line, within 256 bytes, by `b64decode`, `zlib.decompress`, `marshal.loads`, `codecs.decode`, or `bytes.fromhex` | `medium` | `medium` |
| `script:generic.base64_blob` | a run of at least `BASE64_BLOB_MIN_LEN` = 512 characters from `[A-Za-z0-9+/]` (optionally `=`-padded) containing an uppercase letter, a lowercase letter, and a digit | `low` | `low` |

Each rule yields at most one finding with `category: heuristic`,
`source.type: script`, `source.name: script`, and up to 5 evidence items (the
matching line with the byte offset of its start, or the blob with the offset
of its first character; sanitized and truncated to `max_evidence_bytes`). A blob split across lines (PEM style) is not a
single run. UTF-16 scripts are identified as `binary` (§3) and are not
analyzed by these rules. A completed `script` check counts as
detection-capable (§6).

### 5.5 HashDB (mandatory; implemented)

- Local, offline hash-database engine. Canonical engine name and `source.name`:
  `hashdb`; `source.type: hashdb`.
- Configuration: `engines.hashdb.enabled` (default `false`) and
  `engines.hashdb.paths = []`.
- Format: UTF-8 text, one SHA-256 hex (64 characters, case-insensitive) per
  line; blank lines and lines starting with `#` are ignored; an invalid line is
  a configuration error (`E_CONFIG`) with the line number.
- Loaded into a `HashSet`; set digest = SHA-256 over the sorted hashes, one per
  line, newline-terminated; `rule_count` = number of unique hashes.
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
- Lists are loaded from configured paths; there is no automatic download.

### 5.6 VirusTotal (mandatory; implemented)

- Engine name and `source.name`: `virustotal`; `source.type: virustotal`.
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
  detection-capable check.
- Network: the lookup happens only when the engine is selected explicitly or
  enabled via configuration in `auto`; it sends only the SHA-256 and API key to
  `api_base_url`; no upload, no telemetry.

### 5.7 PDF analyzer (Phase 4; implemented)

Source `{ "type": "document", "name": "pdf" }`. The analyzer never renders,
executes, or follows anything in the document: it reads PDF *names* (tokens
starting with `/`) from the analysis buffer (LIM-002) and from the decoded
content of `/Type /ObjStm` object streams with a single `/FlateDecode`
filter, inflated in memory. Name escapes (`#xx`) are decoded before
matching, so `/J#61vaScript` counts as `/JavaScript`.

| `finding_key` | Condition | Severity | Category |
|---|---|---|---|
| `document:pdf.javascript` | name `/JavaScript` or `/JS` | `medium` | `heuristic` |
| `document:pdf.launch_action` | name `/Launch` | `medium` | `heuristic` |
| `document:pdf.name_obfuscation` | a matched name was written with `#xx` escapes | `medium` | `heuristic` |
| `document:pdf.auto_action` | name `/OpenAction` or `/AA` | `low` | `heuristic` |
| `document:pdf.embedded_file` | name `/EmbeddedFile` | `low` | `heuristic` |
| `document:pdf.rich_media` | name `/RichMedia` or `/XFA` | `low` | `heuristic` |
| `document:pdf.encrypted` | name `/Encrypt` | `info` | `metadata` |

Confidence is `medium` for all. Evidence: the matched name (as written, up to
5 occurrences) with its offset in the file, or `null` inside an object stream.
Object streams: at most 256 are decoded, together at most LIM-002 bytes of
output. An object stream that cannot be decoded (other or several filters,
inflate error, encrypted document, or the limits) records `PDF_STREAM_LIMIT`
(coverage incomplete), because names inside it were not inspected. Other
compressed streams (page content, images) are not decoded: they hold no
dictionary names that drive actions.

### 5.8 OLE analyzer (Phase 4; implemented)

Source `{ "type": "document", "name": "ole" }`. The compound file (CFB) is
parsed in memory with the `cfb` crate from the analysis buffer; a truncated
buffer (LIM-002) or a parse error records `FORMAT_MALFORMED` with finding
`document:ole.malformed` (`low`, `format_anomaly`) and check status `error`.
At most 4,096 directory entries are walked.

| `finding_key` | Condition | Severity | Category |
|---|---|---|---|
| `document:vba.macros` | a VBA project: a storage named `VBA` with a `dir` stream, or a `_VBA_PROJECT_CUR`/`Macros` storage | `low` | `heuristic` |
| `document:vba.autoexec` | decompressed VBA source declares an auto-run procedure (`AutoOpen`, `Auto_Open`, `AutoExec`, `AutoClose`, `Document_Open`, `Document_Close`, `Workbook_Open`, `Workbook_Activate`) | `medium` | `heuristic` |
| `document:vba.suspicious_call` | decompressed VBA source uses `Shell`, `WScript.Shell`, `CreateObject`, `URLDownloadToFile`, `MSXML2.XMLHTTP`, `Run`/`Exec` of `powershell`/`cmd`, or `CallByName` | `medium` | `heuristic` |
| `document:ole.embedded_package` | a `\x01Ole10Native` stream (embedded package/file) | `low` | `heuristic` |
| `document:ole.encrypted_package` | an `EncryptedPackage` stream (encrypted Office document; content not inspectable) | `info` | `metadata` |

VBA source is recovered from each module stream with the MS-OVBA
decompression algorithm, starting at the module's source offset read from the
`dir` stream; at most 64 modules and 4 MiB of decompressed source per file
are processed. Keyword matching is case-insensitive on whole words, outside
comment lines (`'` or `Rem`). A module that cannot be decompressed records
`VBA_SOURCE_UNREADABLE` (coverage incomplete). Evidence: the module name and
the matching line (sanitized, truncated to LIM-006), at most 5 per finding.

### 5.9 OOXML analyzer (Phase 4; implemented)

Runs on a `zip` sample whose entries include `[Content_Types].xml`; the
format stays `zip` and a separate `ooxml` check is recorded. Source
`{ "type": "document", "name": "ooxml" }`. Entries are read in memory under
LIM-009; XML parts larger than 8 MiB are skipped with `OOXML_PART_LIMIT`
(coverage incomplete).

| `finding_key` | Condition | Severity | Category |
|---|---|---|---|
| `document:vba.macros`, `document:vba.autoexec`, `document:vba.suspicious_call` | entry named `vbaProject.bin` (analyzed as OLE, §5.8) | as §5.8 | `heuristic` |
| `document:ooxml.external_relationship` | a relationship in a `.rels` part with `TargetMode="External"` whose type ends with `/attachedTemplate`, `/oleObject`, `/frame`, or `/subDocument` (remote template or object) | `medium` | `heuristic` |
| `document:ooxml.dde_field` | `DDEAUTO` or a `DDE` field instruction in a `word/*.xml` part | `medium` | `heuristic` |
| `document:ooxml.activex` | an entry under an `activeX/` folder | `low` | `heuristic` |
| `document:ooxml.ole_embedding` | an entry under an `embeddings/` folder named `oleObject*.bin` | `low` | `heuristic` |

External hyperlinks are not reported (common in benign documents). Evidence:
the part name and the relationship type/target or field instruction
(sanitized, truncated), at most 5 per finding.

### 5.10 ZIP entry scanning (Phase 4; implemented)

After the `zip` analyzer, when it listed the archive without tripping a
LIM-009 guard, each eligible entry is decompressed **in memory** (never to
disk) and analyzed: regular, not encrypted, not a symlink, verified by the
streaming check, and within the per-entry limit. The decompressed bytes of all
scanned entries together are limited to LIM-002 (`max_analysis_bytes`);
entries past that budget are not scanned and `ARCHIVE_ENTRIES_NOT_SCANNED`
records how many (coverage incomplete).

On each entry: format identification, then the `script`, `pdf`, or `ole`
analyzer when the entry format calls for one, YARA-X with the loaded rules,
and HashDB on the entry SHA-256, each only when that analyzer/engine also
runs for the archive. PE/ELF metadata, strings, and indicators are not
extracted from entries. ClamAV is not run per entry (it unpacks archives
natively when it scans the archive); VirusTotal is not queried per entry (no
network quota per entry). Nested archives are not expanded (depth 1): an
entry that is itself a ZIP is scanned by YARA-X/HashDB as bytes only.

Entry findings keep the inner finding with: `finding_key` =
`<inner finding_key>#entry:<index>` (central-directory index, starting at 0);
a first evidence item `{ "kind": "archive_entry", "label": "ZIP entry",
"value": <sanitized entry name>, "offset": null }`; inner evidence offsets are
relative to the decompressed entry. Severity is unchanged, so an entry that
matches a critical YARA rule or the HashDB makes the archive `malicious`. A
`zip-entries` analyzer check records the number of findings; entry analyzer
or engine errors record `ARCHIVE_ENTRY_ERROR` (coverage incomplete) with the
entry index.

## 6. Verdict policy

Policy version: `POLICY_VERSION = "1"` (recorded in the report). The evaluation
is deterministic and uses only consolidated findings + coverage + existence of
completed detection checks.

Definition of **check with detection power**: signature engine with
`status: ok` that effectively examined the file (YARA-X with ≥ 1 rule, ClamAV,
HashDB loaded with ≥ 1 hash, or a completed VirusTotal SHA-256 lookup — HTTP
200 or 404) or completed format-specific analyzer (`pe`, `elf`, `zip`, `pdf`,
`ole`, `ooxml`, `zip-entries`, `script`). `strings` and hash alone **do not**
count.

Precedence:

1. There is a finding with `severity: critical` → **`malicious`**.
2. There is a finding with `severity: high` or `medium` → **`suspicious`**.
3. `coverage.complete == false` → **`inconclusive`**.
4. There is at least one completed check with detection power → **`clean`**.
5. Otherwise → **`unknown`**.

Consequences:

- A `malicious`/`suspicious` finding prevails even with incomplete coverage;
  the limitation remains visible in `coverage`.
- `clean` requires complete coverage **and** at least one detection check.
- YARA-X enabled in `auto` without rules records a `skipped` check (detail
  explains that no rules are loaded) without a limitation and does not count as
  a detection check. If nothing else detectable ran, the result is `unknown`.
  Explicitly selecting YARA-X without rules records `RULES_EMPTY` and makes
  coverage incomplete.
- A compilation error in one rule is a limitation (`RULES_COMPILE_ERROR`), not a
  reason to disable the engine for the remaining valid rules. If no rule
  compiles or the ruleset cannot be loaded, the engine check is `error` with
  `RULES_COMPILE_ERROR` or `RULES_LIMIT`, and coverage is incomplete.
- No numeric score is calculated in v0.1.

Structure:

```json
"verdict": {
  "value": "suspicious",
  "policy_version": "1",
  "statement": "Absence of detection is not proof of safety.",
  "reasons": [
    { "finding_key": "pe:high_entropy_section", "effect": "suspicious" }
  ]
}
```

`reasons` lists at most the findings that determined the verdict (medium+
severity), in deterministic order. For `inconclusive`, `reasons` is empty and
`coverage.limitations` explains the reason; for `unknown`, the same, with
`coverage` showing what ran.

## 7. Batch

- Each file generates an independent analysis with its own `analysis_id`.
- The aggregate verdict is the one with the highest precedence among the
  analyses (`malicious` > `suspicious` > `inconclusive` > `unknown` > `clean`).
- `summary.coverage_complete` is `true` only if all analyses have complete
  coverage.
- An I/O error in one file is recorded as an error item in the batch
  (`analyses[].error`) and the others continue; if no file could be analyzed,
  the command exits with `E_IO`/`E_NOT_FOUND`.
- The batch respects `LIM-003` (maximum number of files). Excess is rejected
  before analysis, with `E_POLICY_MAX_FILES` and the limit listed; there is no
  silent truncation of a directory.

## 8. Reproducibility

Each analysis records:

- `tool.version` and `schema_version`;
- `verdict.policy_version`;
- for each engine: `version`, `ruleset_digest` (SHA-256 over the canonical
  representation of the loaded set: sorted relative path + content) and
  `rule_count`;
- `sample.hashes.sha256` and size;
- the effective limits that affected execution (`coverage.limitations`).

Re-running the same analysis with the same binary, rules, and configuration must
produce the same set of findings (ignoring `analysis_id`, `created_at`, and
`duration_ms`). An integration test compares two normalized reports.
