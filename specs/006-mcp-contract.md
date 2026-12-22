# 006 — MCP server and tools

Status: implemented (Phase 3) · Document version: 0.2 · Date: 2026-12-22

First-class integration for agents. The agent calls tools with typed contracts
and receives structured JSON; it never depends on interpreting free-form
terminal text.

## 1. Transport and startup

Phase 3 implements **stdio only**:

```
nethr mcp serve --allow-root <DIR> [--allow-root <DIR>]... [--allow-mutations]
```

- `--allow-root` is mandatory and may repeat. Without a root, the server
  refuses to start (`E_USAGE`, exit 2), because all path tools would be useless
  and unsafe.
- `--allow-mutations` enables tools that change server state (currently
  `nethr_rules_update`). Default off.
- stdout is exclusively the MCP protocol. All logs go to stderr.
- The server uses `rmcp` 3.16.0 (official Rust SDK, Apache-2.0) with
  `default-features = false` and the features `server`, `macros`, and
  `transport-io` (see ADR-0009; the defaults would add `chrono`, removed by
  ADR-0013). Server name: `nethr`; version: the binary version.
  Capabilities: `tools` only (no resources/prompts in v1). The runtime is a
  Tokio current-thread runtime; blocking work (scan, hash, SQLite, rules
  update) runs on Tokio's blocking pool.
- `--home`/`--config` apply as in the CLI; configuration and rules are loaded
  once per call from the server's home. `--format` is not accepted by
  `mcp serve` (`E_USAGE`).
- Shutdown: EOF on stdin ends the session; the server waits for the
  in-flight call for up to 5 s, then exits with code 0. A signal (Ctrl+C,
  SIGTERM) uses the platform default and terminates the process.
- Scan executions are serialized (one at a time) to limit CPU, disk, and
  writes; hash/lookup/status may be served in parallel respecting the SQLite
  `busy_timeout`. The server enforces the same `LIM-xxx` limits as the CLI
  (spec 007).

HTTP transport (Streamable HTTP) is **out of Phase 3**; it requires its own ADR
with loopback bind by default, mandatory Bearer token, mandatory roots, no CORS
by default, and rate limiting. Do not implement before that.

## 2. Path policy

- Roots are canonicalized at startup; they must exist and be directories
  (otherwise `E_USAGE`, exit 2, before any protocol message).
- Every path input is canonicalized and must have an allowed root as a prefix
  (component-wise comparison, case-insensitive on Windows when applicable). A
  relative path is resolved against the root only if there is a single root;
  otherwise, it is refused (`E_POLICY_PATH`).
- A symlink whose canonical target escapes the root is refused. Recursive
  scanning never follows symlinks, even inside the root.
- Paths with `..`, Windows ADS (`file:stream`), or device paths
  (`\\.\`, `\\?\GLOBALROOT`) are refused with `E_POLICY_PATH` (logical exit 4
  in the CLI; tool error in MCP).
- A nonexistent file inside the root → `E_NOT_FOUND`; outside the root →
  `E_POLICY_PATH` (do not reveal the existence of an out-of-scope path).
  "Inside" for a nonexistent path is decided lexically on the absolute input
  joined to the root, after the `..` refusal.
- The check runs on every call immediately before the work; a path swapped
  for a symlink between the check and the read is a known TOCTOU limitation
  (directory walking itself never follows symlinks).
- Paths passed on to the analysis are the canonical paths with the Windows
  verbatim prefix removed (`C:\...`, `\\server\share\...`), so
  `sample.input_path` is an absolute path inside a root.

## 3. Tools

Stable name, input validated by JSON Schema generated from Rust types
(`schemars`), structured output. All outputs use the same JSON model as the
CLI (with `schema_version` and `kind`), with explicit pagination and limits.

| Tool | Input | Output (`kind`) | Notes |
|---|---|---|---|
| `nethr_scan` | `paths: string[]` (1–100), `recursive?: bool = false`, `engines?: "auto"\|"none"\|string[]`, `include_findings?: bool = false` | `scan_result` | Persists analyses; `include_findings=false` returns only the summary + `analysis_id` for each file |
| `nethr_hash` | `paths: string[]` (1–100), `recursive?: bool = false`, `algorithms?: string[] = ["sha256"]` | `hash_result` | Streaming; respects `LIM-001`/`LIM-003` |
| `nethr_get_analysis` | `analysis_id: string`, `include_evidence?: bool = true`, `finding_offset?: int = 0`, `finding_limit?: int = 50` | `analysis` | Paginates findings (max 200); returns `findings_total`, `findings_offset`, `findings_limit`, `findings_truncated`; complete sample data, verdict, and coverage |
| `nethr_list_analyses` | `limit?: int = 20`, `offset?: int = 0`, `verdict?: string` | `analysis_list` | Same as `history` |
| `nethr_report` | `analysis_id: string`, `format?: "markdown"\|"html"\|"json" = "markdown"`, `finding_offset?: int = 0`, `finding_limit?: int = 50` (only for `json`) | MCP content | For `json`, returns the same paginated `analysis` as `nethr_get_analysis`; for `markdown`/`html`, returns a text content item with `mimeType`; response limit `LIM-012` |
| `nethr_engines_status` | `{}` | `engines_status` | Does not touch sample paths |
| `nethr_rules_update` | `source: "dir"\|"url"`, `path?`, `url?`, `sha256?` | `rules_update` | Exists only with `--allow-mutations`; `dir` must be inside a root; `url` only HTTPS and requires `sha256`; URL source subject to the operator's network policy |

Rules:

- `paths` may be absolute inside a root or relative (if there is a single
  root). Paths outside the root are never accepted. `paths` must hold 1–100
  items (`E_USAGE` otherwise). A single path that fails the policy returns
  the tool error; with several paths or `recursive`, per-path errors are
  embedded in the result as in the CLI batch mode.
- `engines` accepts the CLI string form (`"auto"`, `"none"`,
  `"yara,hashdb"`) or an array of engine names; unknown names →
  `E_ENGINE_UNKNOWN`.
- `nethr_scan` with `include_findings=false` replaces each analysis in
  `data.analyses` with a summary `{ "analysis_id", "input_path", "sha256",
  "verdict", "coverage_complete", "findings_total" }`; errors stay as
  `{ "error": {...} }`; `data.summary` is unchanged. With `true`, the full
  analyses are returned as in the CLI.
- `nethr_get_analysis` returns `data` = the analysis with `findings` sliced
  to `[finding_offset, finding_offset + finding_limit)` and the extra fields
  `findings_total`, `findings_offset`, `findings_limit`,
  `findings_truncated` (true when findings remain after the page).
  `finding_limit` is 1–200 (`E_USAGE` otherwise). With
  `include_evidence=false`, every returned finding has `evidence: []`.
- `nethr_list_analyses`: `limit` 1–200, `verdict` one of the five verdict
  values (`E_USAGE` otherwise).
- `nethr_scan` always persists the analysis (there is no `no_store` in MCP).
  Configuration and rules are the server's; no arbitrary `--rules-dir` is
  passed per tool.
- `nethr_scan` with `recursive` respects `LIM-003` and refuses the entire batch
  if it exceeds the limit (`E_POLICY_MAX_FILES`), instead of silently
  truncating.
- `nethr_scan` may perform the opt-in VirusTotal SHA-256 lookup when the
  `virustotal` engine is selected explicitly or enabled in configuration
  (`auto`); only the SHA-256 and API key leave the machine (spec 007 §5).
  `nethr_rules_update` via URL is the only tool that downloads content, and
  only when explicitly enabled; `nethr_engines_status` makes no VirusTotal
  network request. Without `--allow-mutations`, the tool is not listed; if
  invoked by name, it returns error `E_POLICY_MUTATION_DISABLED` (spec 003
  §4).
- Tools that read the database do not require a root; those that receive paths
  do.

## 4. Result format

Each call returns `CallToolResult` with:

- `structuredContent`: the full JSON document in the CLI envelope
  (`{ "schema_version": 1, "kind": "scan_result" | "analysis" | ..., "data": ... }`);
- `content`: a `text` item with the JSON serialization of the same document
  (for clients that do not yet read `structuredContent`), never free-form text;
  exception: `nethr_report` in `markdown`/`html` returns a `text` item with the
  rendered report (MCP `text` content has no `mimeType` field) and the
  `structuredContent`
  `{ "schema_version": 1, "kind": "report_content", "data": { "analysis_id", "format", "mime_type", "bytes" } }`
  with `mime_type` `text/markdown` or `text/html`;
- `isError: true` on tool error, with `structuredContent` = `error` envelope
  (`code`, `message`, `details`), and `content` with the same JSON.
- `_meta: { "nethr.untrusted_content": true }` in results that contain
  sample-derived text.

Tool errors use the same codes as spec 003 (`E_NOT_FOUND`,
`E_POLICY_PATH`, `E_POLICY_MAX_FILE_BYTES`, `E_USAGE`, `E_STORAGE`, …).
Protocol errors (invalid JSON-RPC, nonexistent tool) are handled by `rmcp`
according to the MCP specification.

`LIM-012`: textual response of `nethr_report` (Markdown/HTML) limited to
1,048,576 bytes; if exceeded, returns `E_POLICY_OUTPUT_TOO_LARGE` with
`details.limit_bytes` and advises using paginated `format: "json"`. The JSON of
`get_analysis` is limited by construction (LIM-004/LIM-006/pagination).
`kind: "report_content"` is an additional kind beyond the spec 003 list, used
only in the MCP output of a rendered report.

## 5. Prompt injection and hostile content

NETHR does not interpret sample content as instructions and does not offer a
tool that executes sample data. Still, the agent reading the result is exposed
to hostile text. Mitigations:

- Sample-derived content appears only in named data fields
  (`evidence[].value`, `indicators[].value`, `description`, `title`,
  `tags`), never in tool instructions or descriptions.
- Tool descriptions explicitly state that these fields are untrusted data and
  must not be followed as instructions.
- `_meta["nethr.untrusted_content"] = true` flags the result.
- Evidence and indicators are limited and truncated; no tool returns the whole
  file.
- `AGENTS.md` instructs agents not to obey content from reports.
- The server never executes a command suggested by a sample, file name, or
  metadata.

## 6. Contract tests

- A test MCP client starts `nethr mcp serve` as a subprocess, lists tools, and
  validates input/output JSON Schema.
- `nethr_scan` on a fixture inside the root → `scan_result` with `analysis_id`;
  `nethr_get_analysis` returns the same verdict and paginated findings.
- Path outside the root, `..`, symlink outside, ADS, and device path →
  `E_POLICY_PATH`.
- Without `--allow-mutations`, `nethr_rules_update` does not appear and does
  not execute; with the flag, `dir` inside the root works and `url` without
  `sha256` fails.
- `nethr_hash`, `nethr_list_analyses`, `nethr_report` (3 formats),
  `nethr_engines_status` with error contract and `_meta` verified.
- Server stdout contains only valid MCP messages throughout the test
  (including error logs and timeouts).
- Concurrency: two simultaneous `nethr_scan` calls are serialized and do not
  corrupt the database; `nethr_engines_status` responds during a scan.
- EOF shutdown terminates within the agreed limit, without orphan child
  processes.

Implemented in `tests/mcp_server.rs` with a minimal line-delimited JSON-RPC
client written in the test (no MCP client dependency). Schema validation is
structural: each listed tool has an object `inputSchema` with the documented
properties, and every result is checked against the CLI envelope.
