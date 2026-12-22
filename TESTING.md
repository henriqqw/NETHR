# NETHR — Testing strategy and execution

> Status as of 2026-12-21: **Phase 1, ClamAV, HashDB, and VirusTotal are
> implemented and tested on Windows (121 tests) and Linux (124 tests, including
> the real EICAR match)**. Sections 1–8 define the strategy; §9 records the
> results actually obtained, with their limitations. Rows marked Phase 2/3
> below are not implemented yet unless marked implemented.

## 1. Approach

- **TDD:** for each new behavior, write the failing test (red), implement the
  minimum that passes (green), refactor while keeping green.
- **SDD:** the test derives from the spec/ADR. If the desired behavior is not
  specified, the spec changes first.
- **No mocks as permanent substitutes:** external protocols (ClamAV) have a
  protocol test with a local fake server (fast, deterministic) and an optional
  real integration test with Docker. The fake does not replace real validation
  when ClamAV is available; the absence of the real test is stated, not hidden.
- **Fixtures, not real samples:** no real malware in the repository. Fixtures
  are synthetic, generated at runtime, or derived from the test binary itself;
  the standard EICAR string is assembled in code only in tests.
- **Determinism:** unit tests do not access the external network, do not
  execute samples, and use an isolated temporary directory (`NETHR_HOME`/
  `--home`). External protocols use local fake servers on loopback (ClamAV,
  VirusTotal); tests never use a real API key or real network.
- **No fragile sleeps:** timeouts tested with deterministic mechanisms
  (zero/minimal timeout, fake server that does not respond) or documented
  generous margins. If a test is flaky, it is fixed or marked ignored with a
  reason — never accepted as "normal flaky".

## 2. Test layers

| Layer | What it covers | Where it runs |
|---|---|---|
| Unit | pure functions, parsing, verdict policy, limits, sanitization, rule digest, config | `cargo test --lib` |
| Core integration | full pipeline with fixtures and temporary `NETHR_HOME`; DB round trip | `tests/` |
| CLI contract | `nethr` binary via `assert_cmd`: JSON, exit codes, stdout/stderr, `--output`, `--force`, `--fail-on` | `tests/cli_*.rs` |
| JSON/Schema contract | envelope, `kind`, required fields, `schema_version`, generated JSON Schema | `tests/contract_*.rs` |
| Security/abuse | path traversal, symlink, special file, limits, ANSI/CR/NUL, HTML/Markdown/SQL injection, malformed inputs | `tests/security_*.rs` |
| YARA-X engine | EICAR rule, invalid rule, deterministic digest, `finding_key`, deterministic timeout | unit integration |
| ClamAV protocol | fake TCP/Unix server (`INSTREAM`, chunking, OK/FOUND/ERROR/EOF responses, timeout, version), fake `clamscan` on stdin, probe/`--check-clamav`, selection semantics | `src/engines/clamav.rs` unit tests + `tests/engines_clamav.rs` (implemented) |
| Real ClamAV integration | real `clamd`/`clamscan` with EICAR using a local ClamAV installation | optional, gated by `NETHR_TEST_CLAMAV=1` in `tests/engines_clamav.rs`; Docker not automated (implemented, not run locally) |
| HashDB engine | format validation with line numbers, duplicates, digest, match/non-match, `LIM-013` bounds → `HASHDB_LIMIT`, status, `ENGINE_ERROR` | `src/engines/hashdb.rs` unit tests + `tests/engines_hashdb.rs` (implemented) |
| VirusTotal engine | local fake HTTP server: 200 malicious/suspicious/clean, 404, 401/403, 429, malformed JSON/missing stats, timeout, missing key, disabled, base URL validation, response size limit, no upload, key never in output/logs | `src/engines/virustotal.rs` unit tests + `tests/engines_virustotal.rs` (implemented) |
| ZIP analyzer | listing, traversal names, symlink, encryption flag, ratio bomb, entry/total/count limits, understated header size, truncated archive, central directory past the LIM-002 buffer | `src/analyze/zip.rs` unit tests + `tests/analyzer_zip.rs` (implemented) |
| Script heuristics | positive and negative case per rule, comment skipping per format, cross-language match (batch, Python), plain text not analyzed, evidence truncation/sanitization/cap, decode window, byte offsets | `src/analyze/script.rs` unit tests + `tests/analyzer_script.rs` (implemented) |
| Rules update | local, URL+checksum (local fake server), malicious ZIP, compilation failure, atomicity, retention | integration (`tests/rules_update.rs`) |
| MCP | client starts `nethr mcp serve`, lists/calls tools, checks input schemas, roots, errors, clean stdout, concurrency, EOF | integration (`tests/mcp_server.rs`) |
| Document analyzers | PDF names raw, `#xx`-escaped, and inside FlateDecode object streams; unsupported/corrupt stream filter → `PDF_STREAM_LIMIT`; OLE VBA macros/auto-exec/suspicious calls (comment lines skipped), embedded and encrypted packages, malformed compound file, unreadable module source → `VBA_SOURCE_UNREADABLE`; OOXML `vbaProject.bin`, remote template vs ordinary hyperlink, DDE field, ActiveX, OLE embeddings; MS-OVBA decompression example and bad containers | `src/analyze/{pdf,ole,ooxml}.rs` unit tests + `tests/analyzer_documents.rs` (implemented) |
| ZIP entry scanning | YARA-X, HashDB, and script findings per entry with `#entry:<index>` keys and entry-relative offsets; `--engines none` disables engines per entry; nothing written to disk; LIM-002 budget → `ARCHIVE_ENTRIES_NOT_SCANNED`; a LIM-009 guard trip disables entry scanning | `tests/analyzer_documents.rs` (implemented) |
| Quarantine | round trip add → list → `scan --quarantined` → show → restore → delete; dedup appends origins; Unix modes / Windows read-only; restore refuses existing targets and tampered objects; `--move`; invalid digests, missing file, directory, symlink, LIM-001, oversized note, `--quarantined` with paths; hostile note sanitized; event log | `src/quarantine.rs` unit tests + `tests/quarantine.rs` (implemented) |
| CAPE sandbox client | loopback fake CAPE: completed run (signature import, malscore, auth header, multipart fields, sanitized upload name, stored `dynamic`, text/Markdown/HTML rendering), no request without `--confirm`, invalid network/timeout, sample over LIM-023, disabled/invalid config, internet gate and route mapping, no header without key, timeout → stop request, backend down, failed task, oversized/malformed report, refused submission, HTTP 500, quarantined submission | `src/sandbox.rs` unit tests + `tests/sandbox_cape.rs` (implemented; no real CAPE run) |
| No sample execution | only `clamscan` spawns a process in `src/` | `tests/no_execution.rs` |
| Contract regression | accidental changes to JSON, exit codes, tool names | CI |

## 3. Fixtures

- **Hashes:** known vectors ("abc", empty file, chunk > 1 MiB) for
  SHA-256/SHA-1/MD5.
- **Real benign PE/ELF:** use `std::env::current_exe()` (the test binary itself
  is a PE on Windows and ELF on Linux) to validate parsing of a real binary,
  without versioning executables.
- **Minimal and malformed PE/ELF:** builders in `tests/support` generate headers
  valid enough for the expected fields and variants with truncated/invalid
  coordinates.
- **ZIP:** generated at runtime with the `zip` crate (normal entries, names with
  `../`, absolute path, drive prefix, control characters, symlink, high ratio,
  over-limit entry/total/count, truncated end of central directory). Hostile
  variants patch header bytes in memory: the encryption flag and an
  understated uncompressed size. No archive file is committed.
- **Scripts:** synthetic positive and negative texts for each heuristic,
  written at runtime; URLs use the reserved `example.invalid` domain and no
  script is executed.
- **EICAR:** standard string assembled in code in the test (not committed as a
  file) for YARA and ClamAV.
- **HashDB:** synthetic hash files (valid lines, comments, blank lines,
  duplicates, invalid lines, over-limit file counts/bytes/unique hashes).
- **VirusTotal:** local fake HTTP server fixtures only; no real API key or
  external request.
- **Documents:** PDFs written as bytes at runtime (object streams compressed
  with `flate2`); OLE files built with `cfb::CompoundFile::create`, with a VBA
  `dir` stream and modules in literal-only MS-OVBA containers; OOXML packages
  built with the `zip` writer. The VBA and DDE text is inert. The DDE fixture
  deliberately names no real executable: on Windows, Defender blocked a
  fixture that named `cmd.exe` (`os error 225`). No document file is
  committed.
- **Hostile content:** names/strings with `<script>`, `"`, `'`, `` ` ``, `|`,
  `\x1b[31m`, `\r`, `\0`, invalid UTF-16, non-UTF8.
- Fixtures that need a file live in `fixtures/` or are generated in
  `tempfile::tempdir()`; tests never write to the real home.

## 4. Minimum security matrix (Phase 1 and Phase 2)

| Case | Input | Expected |
|---|---|---|
| Nonexistent file | invalid path | `E_NOT_FOUND`, exit 1, error JSON in `--format json` |
| Directory without `-r` | directory | `E_NOT_A_FILE`, exit 1 |
| Special file | pipe/socket where applicable | `E_NOT_A_FILE` |
| Above LIM-001 | file exceeding the limit configured for the test | `E_POLICY_MAX_FILE_BYTES`, exit 4, no full read |
| Batch above LIM-003 | directory with N+1 files | `E_POLICY_MAX_FILES`, exit 4, nothing analyzed |
| Symlink in recursion | link outside/directory | ignored (not followed, not analyzed) |
| Explicit symlink in MCP | link escaping the root | `E_POLICY_PATH` |
| ADS/device path (Windows) | `file:stream`, `\\.\...` | `E_POLICY_PATH` |
| Truncated analysis | file > LIM-002 | `ANALYSIS_BYTES_TRUNCATED` limitation, incomplete coverage, consistent verdict |
| Name with ANSI/ESC/CR/NUL | fixture with hostile name | sanitized text; JSON escapes; no terminal command emitted |
| HTML injection | `<script>`, `<img onerror>`, quotes, `javascript:`, ANSI in rule metadata, evidence, and indicators | escaped HTML, only allowlisted tags/attributes, CSP present (`tests/report_html.rs`, implemented) |
| Markdown injection | backticks/fences in content | safe outer fence, structure preserved |
| SQL injection | path/filter with `' OR 1=1 --` | parameterized query; no syntax/execution error |
| Invalid engine JSON | malformed fake response | `ENGINE_ERROR`, no panic |
| Engine timeout | non-responding fake / minimal timeout | `ENGINE_TIMEOUT`, analysis continues |
| Invalid rule | YARA with a syntax error | `RULES_COMPILE_ERROR`, valid rules continue |
| Malformed file | truncated PE/ELF/ZIP | analyzer error + limitation, no panic |
| HashDB limit exceeded | >64 files / >256 MiB total / >5,000,000 unique hashes | `HASHDB_LIMIT`, incomplete coverage, no loading beyond the limit |
| VirusTotal key leakage | 401/403, status, logs, errors | key absent from all output; key read only from env var |
| VirusTotal upload attempt | any scan | only `GET /files/{sha256}`; no upload; no sample bytes |
| ClamAV response/process errors | malformed/oversized/EOF response, invalid exit code, timeout | `ENGINE_ERROR`/`ENGINE_TIMEOUT`, no finding, no `clean` verdict; child killed on timeout |
| Sample does not execute | any fixture | no sample execution; `clamscan` gets fixed args and stdin only; no sample path passed |

## 5. Contracts to lock in tests

- JSON envelope and `kind` for each command; `schema_version` integer.
- Exit codes 0/1/2/3/4 and precedence; `--fail-on` for `malicious`,
  `suspicious`, `inconclusive`.
- `stdout` contains a single JSON document in `--format json`, even on error;
  `stderr` never contains the result JSON.
- Deterministic order of findings, indicators, and batch files.
- Verdict in the five states with constructed scenarios (critical finding,
  medium, incomplete coverage, no detection check, all ok).
- Stable ruleset digest; `rule_count`; `finding_key`.
- Idempotence of `report <id>` (does not re-analyze; same output for the same
  analysis).
- `rules update`: failure does not change `active.json`; success reloads and
  verifies digest.
- HashDB: invalid line includes the line number; digest stable; `HASHDB_LIMIT`
  on limit excess.
- VirusTotal: severity mapping (critical/medium/none), no key disclosure, no
  upload, and `engines status` makes no network request.
- MCP tools: names, schemas, `isError`, `_meta`, pagination, roots, mutation
  disabled.

## 6. Commands

The local toolchain is not on the default PATH; in PowerShell:

```powershell
$env:Path = "C:\Users\caosdev\.cargo\bin;$env:Path"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

Supply-chain tools (`cargo install --locked cargo-audit cargo-deny`; policy in
`deny.toml`):

```powershell
cargo deny check
cargo audit
```

EICAR end-to-end test: `eicar_rule_matches_eicar_sample` writes the EICAR file
at runtime. When the host blocks it (for example Windows Defender), the test
reports that on stderr. Set `NETHR_REQUIRE_EICAR=1` to make a blocked host a
test failure instead; CI sets it on Linux, where nothing blocks the file:

```powershell
$env:NETHR_REQUIRE_EICAR = "1"
cargo test --test engines_yara -- --nocapture
```

CI (`.github/workflows/ci.yml`) runs fmt, clippy, tests, and the release build
on Windows and Linux, `cargo check` on the 1.95 MSRV, and `cargo-deny`.

Optional test with real ClamAV (requires a locally installed, available
ClamAV — `clamd` or `clamscan`; Docker is not automated by the test):

```powershell
$env:NETHR_TEST_CLAMAV = "1"
cargo test --test engines_clamav optional_real_clamav_detects_eicar -- --nocapture
```

Without `NETHR_TEST_CLAMAV`, the test prints `SKIPPED:` and passes. With
`NETHR_TEST_CLAMAV=1`, it fails if ClamAV is unavailable or does not detect the
EICAR test file.

Gate G0 build time/size is recorded in `docs/RESEARCH.md` §7; Phase 1 results
are in §9 below.

## 7. Coverage and quality

- Coverage is not an isolated goal; critical paths (verdict, limits, paths,
  parsing, escaping, persistence) need direct tests.
- `cargo clippy -- -D warnings` and `cargo fmt --check` are part of the
  definition of done; warnings are not "for later".
- Performance tests (NFR-003) are measurements recorded manually in Phase 1;
  automated benchmarking (`criterion`) enters only if there is a regression
  that justifies it.
- Fuzzing (e.g., `cargo-fuzz`) is recommended for format analyzers in a later
  phase; a crash result/artifact becomes a regression test.

## 8. Definition of done for a delivery

1. Spec/ADR updated before or together with the code.
2. Tests written and green; failure reproduced before the fix when it is a bug.
3. `fmt`, `clippy -D warnings`, `test --locked`, and `build --release --locked`
   run and recorded.
4. Applicable security tests added.
5. Documentation synchronized (`README`, specs, `TECH_STACK` if a dependency
   changed, `CHANGELOG`).
6. Limitations and what was not verified stated plainly.

## 9. Recorded results

### 2026-12-22 — MCP server with a third-party client

Client: the official MCP Python SDK, `mcp` 2.4.0 (`ClientSession` over
`stdio_client`), installed in a throwaway venv outside the repository.
Server: the release `nethr.exe` at commit `5c1e3af`, started as
`nethr --home <tmp> mcp serve --allow-root <fixtures dir>`. The driver script
is not committed; it lived in the session scratchpad.

Observed on Windows 10:

- The handshake negotiated protocol `2025-11-25`, which is newer than the
  `2025-06-18` pinned in `tests/mcp_server.rs`. The server identified itself
  as `nethr 0.1.0`.
- `tools/list` returned the 6 read-only tools; `nethr_rules_update` was
  absent without `--allow-mutations`.
- `nethr_hash` returned the expected SHA-256 of `hello world`.
- `nethr_scan` worked and carried `_meta {"nethr.untrusted_content": true}`.
- `nethr_get_analysis`, `nethr_list_analyses`, `nethr_report` (markdown,
  1,042 bytes, `text/markdown`), and `nethr_engines_status` all succeeded.
- A path outside the root was refused with `isError` and `E_POLICY_PATH`.
- Unknown arguments (`limit` on `nethr_get_analysis`) were rejected with
  `E_USAGE` and the list of accepted fields.

Not covered: an AI assistant's own client (for example registering the
server in Claude Code), and Linux.

### 2026-12-22 — CAPEv2 sandbox client (spec 008 §3)

Code: commit `9cb97e1` (`src/sandbox.rs`, `tests/sandbox_cape.rs`,
`tests/no_execution.rs`).

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **217 passed**, 0 failed (84 unit + 133 integration) | **220 passed**, 0 failed (83 unit + 137 integration), with `NETHR_REQUIRE_EICAR=1` |
| `tests/sandbox_cape.rs` | 6 passed | 6 passed |
| `cargo build --release --locked` | exit 0; `nethr.exe` 37,195,776 bytes | — |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo deny check` | exit 0 (378 packages, unchanged) | — |

The CAPE API paths, the `error`/`data` envelope, the status values, and the
`signatures`/`malscore` report keys were taken from the CAPEv2 source
(`web/apiv2/urls.py`, `web/apiv2/views.py`, `lib/cuckoo/core/data/task.py`,
`lib/cuckoo/core/plugins.py`) on 2026-12-22. Parts of `views.py` were read
only through a summary, including the `tasks_status` body.

**Not verified:** no real CAPE instance was contacted. The tests use a
loopback fake that returns the documented shapes. The stop request
(`POST tasks/status/<id>/` with `status=stop`) and the report endpoint's
exact response for the `json` format need a real run. Network contacts and
dropped files are not imported, because their report key names are not
confirmed.

### 2026-12-22 — Quarantine (spec 008 §2, ADR-0015)

Code: commit `cce28a3` (`src/quarantine.rs`, `tests/quarantine.rs`).

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **206 passed**, 0 failed (80 unit + 126 integration) | **209 passed**, 0 failed (79 unit + 130 integration), with `NETHR_REQUIRE_EICAR=1` |
| `tests/quarantine.rs` | 5 passed; symlink case `SKIPPED:` (no symlink privilege) | 5 passed; symlink case and Unix modes (`0400`/`0700`, no exec bit on restore) checked |
| `cargo build --release --locked` | exit 0; `nethr.exe` 37,142,528 bytes | — |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo deny check` | exit 0 | — |

No dependency changed (`Cargo.lock` still 378 packages). Release-binary
smoke test: `quarantine add --move` on a 5-byte file → `original_removed:
true`, and `quarantine list` shows the object.

Not verified: Windows ACLs (NETHR does not set them; objects only get the
read-only attribute). The sandbox client does not exist, so nothing about it
was run.

### 2026-12-22 — Phase 4 documents and ZIP entry scanning (spec 002 §5.7–§5.10)

Code: commits `e168c95` (analyzers, pipeline, `tests/analyzer_documents.rs`)
and `920dc70` (docs, rustfmt of the test file).

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 (`920dc70`) |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 (exit 1 on `e168c95`, fixed in `920dc70`) |
| `cargo clippy --workspace --all-targets -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **199 passed**, 0 failed (78 unit + 121 integration) | **202 passed**, 0 failed (77 unit + 125 integration), with `NETHR_REQUIRE_EICAR=1` |
| `tests/analyzer_documents.rs` | 7 passed | 7 passed |
| `cargo build --release --locked` | exit 0; `nethr.exe` 36,881,920 bytes | — |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo deny check` | exit 0 (advisories, bans, licenses, sources ok) | — |
| `cargo audit` | exit 0 (378 crate dependencies, unchanged) | — |

Release-binary smoke test: a synthetic 67-byte PDF with `/OpenAction` and
`/J#61vaScript` → `suspicious`, complete coverage, findings
`document:pdf.javascript`, `document:pdf.name_obfuscation`, and
`document:pdf.auto_action`.

Not verified: real-world Office/PDF samples (no corpus in the repository,
ROADMAP Phase 4 item 5), and OOXML parts over 8 MiB with real data (only the
size check is tested). The MS-OVBA unit fixture is the decompression example
reconstructed for the test, and it passes with the expected output; the
synthetic OLE fixtures use literal-only compression, so copy tokens are
covered only by that unit test.

### 2026-12-22 — MCP stdio server (spec 006, ADR-0009)

Code: commit `d47893f` (`src/mcp.rs`, `RootPolicy` in `src/security.rs`,
`tests/mcp_server.rs`), plus a follow-up adding `--transport stdio` (spec 003
§3.7) and its startup test.

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **185 passed**, 0 failed (71 unit + 114 integration) | **188 passed**, 0 failed (70 unit + 118 integration), with `NETHR_REQUIRE_EICAR=1` |
| `tests/mcp_server.rs` | 7 passed; symlink-escape case `SKIPPED:` (no symlink privilege) | 7 passed; symlink-escape case run (mandatory on Unix) |
| `cargo build --release --locked` | exit 0; `nethr.exe` 36,699,136 bytes (was 32,865,280) | — |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo deny check` 0.22.3 | exit 0 (duplicate-version warnings only) | — |
| `cargo audit` | exit 0 (378 crate dependencies) | — |

The tests start the real binary with `--verbose` and check that every stdout
line is a JSON-RPC 2.0 message: initialize handshake (protocol
`2025-06-18`), `tools/list` (6 tools, 7 with `--allow-mutations`, object
input schemas, untrusted-content warning in every description), the mutation
gate, scan summaries and full analyses, paginated `nethr_get_analysis`,
`nethr_hash`, `nethr_list_analyses`, `nethr_report` in three formats,
`nethr_engines_status`, the path policy (outside root, `..`, missing inside
and outside, ADS and device paths on Windows, two roots), two concurrent
recursive scans plus a status call (44 analyses stored, none lost), and EOF
shutdown with exit 0.

Limitations: the client is a minimal JSON-RPC client written in the test (a
third-party client was connected later; see the 2026-12-22 entry above). JSON Schema validation is structural
(object schemas with the documented properties), not a full validator.
`nethr_rules_update` by URL was tested only for its argument errors here (the
download path is covered by `tests/rules_update.rs`).

### 2026-12-21 — `rules update` (spec 003 §3.6, spec 004 §7)

Code: commit `7905a44` (`src/rules.rs`, `tests/rules_update.rs`), plus a
follow-up that shows `dir:` sources as absolute paths without the Windows
`\\?\` prefix.

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **176 passed**, 0 failed (69 unit + 107 integration) | **179 passed**, 0 failed (68 unit + 111 integration), with `NETHR_REQUIRE_EICAR=1` |
| `tests/rules_update.rs` | 11 passed | 11 passed |
| `cargo build --release --locked` | exit 0 | — |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo deny check` 0.22.3 | exit 0 | — |
| `cargo audit` | exit 0 (354 crate dependencies) | — |

Manual smoke test with the release binary on Windows: `rules update --from
<dir>` installed `sets/<digest>/` with `smoke.yar` and `manifest.json`, wrote
`active.json`, and a following `scan` reported `yara:smoke_rule` with the
same `ruleset_digest`; a second update of the same directory reported
`already_installed: true`.

No dependency changed (`ureq`, `zip`, `sha2` were already direct).
Limitations: remote updates were tested only against a loopback `http` fake
server; a real HTTPS download (TLS handshake, certificate validation) was not
exercised. Retention orders sets by the `installed_at` in their manifests.

### 2026-12-21 — HTML report (spec 005 §4.3)

Code: commits `5ea3579` (feat) and `fa71e1a` (docs) (`src/report/html.rs`,
`tests/report_html.rs`).

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **161 passed**, 0 failed (65 unit + 96 integration) | **164 passed**, 0 failed, with `NETHR_REQUIRE_EICAR=1` |
| `tests/report_html.rs` | 4 passed | 4 passed |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |

Limitations: the HTML output was checked by a tag/attribute allowlist parser
in the tests, not rendered in a browser.

### 2026-12-21 — Script heuristics (spec 002 §5.4)

Code: commit `f1d3c07` (`src/analyze/script.rs`, `tests/analyzer_script.rs`).

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **154 passed**, 0 failed (62 unit + 92 integration) | **157 passed**, 0 failed (61 unit + 96 integration), with `NETHR_REQUIRE_EICAR=1` |
| `tests/analyzer_script.rs` | 10 passed | 10 passed |
| `cargo build --release --locked` | exit 0 | — |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo deny check` 0.22.3 | advisories, bans, licenses, sources ok | — |

No dependency changed (`regex` was already direct). Limitations: rules are
line-based, so block comments and statements split across lines are not
recognized; UTF-16 scripts are identified as `binary` and not analyzed; the
heuristics were not measured against a real benign/malicious corpus. CI for
this commit runs on the next push.

### 2026-12-21 — ZIP analyzer (ADR-0010)

Code: commit `7984aa5` (read-only ZIP analyzer, `tests/analyzer_zip.rs`).

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **139 passed**, 0 failed (57 unit + 82 integration) | **142 passed**, 0 failed (56 unit + 86 integration), with `NETHR_REQUIRE_EICAR=1` |
| `tests/analyzer_zip.rs` | 11 passed | 11 passed |
| `cargo build --release --locked` | exit 0; 29 s incremental; `nethr.exe` 32,865,280 bytes | — |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo deny check` 0.22.3 | advisories, bans, licenses, sources ok | — |
| `cargo audit` 0.23.0 | exit 0; 354 packages (unchanged: `zip` was already a transitive dependency) | — |

The platform difference in counts comes from `cfg`-gated tests (Windows ADS
unit test; Unix-only ClamAV socket tests). The Windows EICAR match still
reports `SKIPPED:` (Defender). CI for this commit runs on the next push.

### 2026-12-21 — ClamAV external engine (ADR-0004)

Code: `src/engines/clamav.rs`, status/probe integration in
`src/engines/mod.rs`, configuration validation in `src/config.rs`, pipeline and
verdict wiring, and `tests/engines_clamav.rs`. ClamAV is external: `clamd`
`PING`/`VERSION`/`INSTREAM` over TCP or Unix socket, and `clamscan` via stdin
with fixed arguments. No dependency was added.

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **121 passed**, 0 failed (50 unit + 71 integration) | **124 passed**, 0 failed (49 unit + 75 integration) |
| ClamAV tests | **10 passed** (fake TCP `clamd`, fake `clamscan` only on Unix) | **14 passed** (adds fake Unix socket and fake `clamscan` tests) |
| EICAR end-to-end match (YARA) | **not run**: Defender blocks the file; `SKIPPED:` | **run and passed** |
| Optional real ClamAV test | **not run**: `NETHR_TEST_CLAMAV` unset; test printed `SKIPPED:` | **not run**: `NETHR_TEST_CLAMAV` unset; test printed `SKIPPED:` |
| `cargo build --release --locked` | exit 0; 14.6 s incremental; `nethr.exe` 32,610,304 bytes | not rerun after this change (CI covers Linux release build) |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo audit` 0.23.0 | **exit 0**: no vulnerabilities, no warnings (354 packages) | — |
| `cargo deny check` 0.22.3 | **exit 0**: advisories, bans, licenses, sources ok | — |

CI run 50899562154 for commit `affede3` passed on Windows, Linux, MSRV 1.95,
and cargo-deny in 2m37s.

Limitations: no real ClamAV installation was available, so the real protocol
was not exercised; Docker orchestration of the optional test was not automated.
The remote `clamd` endpoint path was tested only against a loopback fake
server. ZIP, script heuristics, HTML, `rules update`, and MCP remain
unimplemented; the Windows EICAR match remains blocked by Defender locally and
runs on Linux.

### 2026-12-21 — Dependency cleanup (ADR-0013: `time` + YARA-X committed proto code)

Code: `chrono` 0.4.46 replaced by `time` 0.3.55 (`std` only) with explicit
RFC 3339 millisecond formatting; `yara-x` now uses
`default-features = false` with `constant-folding`, `default-modules`,
`exact-atoms`, and `fast-regexp` (no `generate-proto-code`). `chrono`,
`yara-x-proto`, `protobuf-codegen`, and `protobuf-parse` left the lockfile
(373 to 354 packages).

| Check | Windows 10 x86_64 | Linux: WSL2 Ubuntu 26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **106 passed**, 0 failed (45 unit + 61 integration) | **105 passed**, 0 failed (44 unit + 61 integration) |
| EICAR end-to-end match | **not run**: Defender blocks the file; `SKIPPED:` | **run and passed** |
| `cargo build --release --locked` | exit 0; 81.3 s incremental; `nethr.exe` 32,440,832 bytes | not rerun after this change |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo audit` 0.23.0 | **exit 0**: no vulnerabilities, no warnings (354 packages) | — |
| `cargo deny check` 0.22.3 | **exit 0**: advisories, bans, licenses, sources ok; no advisory ignore | — |

CI first run on `main` (`docs: record Phase 1 closure on Windows and Linux`)
passed in 13m11s (run 50880078395), covering Windows and Linux fmt, clippy,
tests, release build, MSRV 1.95, and `cargo deny check`.

Limitations: real ClamAV, real VirusTotal, MCP, HTML, ZIP, script heuristics,
and `rules update` are still not implemented/verified; the Windows EICAR match
remains blocked by Defender locally and runs on Linux.

### 2026-12-21 — Phase 1 closure (Windows + Linux)

Code: the Phase 1 + HashDB + VirusTotal build plus the split EICAR tests
(`synthetic_critical_rule_maps_metadata` and `eicar_rule_matches_eicar_sample`).

| Check | Windows 10 x86_64 (build 19045) | Linux: WSL2 Ubuntu 26.04, kernel 6.18 |
|---|---|---|
| Rust | 1.98.0 | 1.98.0 (rustup) |
| `cargo fmt --all -- --check` | exit 0 | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 | exit 0 |
| `cargo test --workspace --locked` | **105 passed**, 0 failed (44 unit + 61 integration) | **104 passed**, 0 failed (43 unit + 61 integration; the Windows ADS unit test is `cfg(windows)`) |
| EICAR end-to-end match | **not run**: Defender blocks the file (os error 225); the test prints `SKIPPED:` and passes | **run and passed** with `NETHR_REQUIRE_EICAR=1` (a blocked host would have failed) |
| `cargo build --release --locked` | exit 0 | exit 0; 283 s cold; `nethr` 47,949,392 bytes |
| `cargo +1.95.0 check --workspace --all-targets --locked` (MSRV) | — | exit 0 |
| `cargo audit` 0.23.0 | no vulnerabilities; 1 warning: `chrono` unmaintained (RUSTSEC-2026-0543) | — |
| `cargo deny check` 0.22.3 | advisories, bans, licenses, sources ok; 19 duplicate-version warnings | — |

`tests/engines_yara.rs` now has 10 tests (was 9). With `NETHR_REQUIRE_EICAR=1`
on Windows the EICAR test fails as designed, because Defender blocks the file.

Remaining limitations: no real VirusTotal request (loopback fake server only);
no real ClamAV, MCP, HTML, ZIP, script-heuristic, or `rules update` tests (not
implemented); no generated JSON Schema yet; the CI workflow has not run yet
(it runs on the first push).

### 2026-12-21 — Phase 1 + HashDB + VirusTotal (superseded by the entry above)

Environment: Windows 10 x86_64 (build 19045), Rust/cargo 1.98.0, MSVC Build
Tools. Commands from §6, run from the repository root:

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0, no warnings |
| `cargo test --workspace --locked` | exit 0; **104 passed, 0 failed, 0 ignored** |
| `cargo build --release --locked` | exit 0; `target/release/nethr.exe` 32,455,680 bytes; last full release build 148.8 s (incremental after Gate G0) |

Test breakdown:

| Target | Passed |
|---|---|
| `src/` unit tests (`cargo test --lib`) | 44 |
| `tests/cli_contract.rs` | 22 |
| `tests/engines_hashdb.rs` | 8 |
| `tests/engines_virustotal.rs` | 10 |
| `tests/engines_yara.rs` | 9 |
| `tests/gate_g0.rs` | 2 |
| `tests/security_matrix.rs` | 9 |
| binary unit tests, doc tests | 0 |

Limitations of this run:

- **EICAR end-to-end match not exercised on this host.** Windows Defender
  real-time protection blocks writing/reading a file that contains the EICAR
  string (re-checked 2026-12-21). `eicar_rule_compiles_matches_and_maps_metadata`
  detects this and switches to a benign fallback rule, so it passes on this
  host without matching EICAR itself; the EICAR rule is still compiled. The
  test does not print which path ran. A host without real-time blocking (for
  example Linux CI) exercises the real match.
- Linux was not run (`specs/001` §11 item 1 is open).
- `cargo audit` and `cargo deny` were not run (not installed).
- VirusTotal tests use a local loopback fake HTTP server; no real network or
  API key was used.
- No real ClamAV, MCP, HTML, ZIP, script-heuristic, or `rules update` tests
  exist yet; those features are not implemented.
- The JSON/Schema contract layer is covered by `tests/cli_contract.rs`; there
  is no separate `tests/contract_*.rs` file and no generated JSON Schema yet.
