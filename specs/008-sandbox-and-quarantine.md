# 008 — Quarantine and opt-in dynamic sandbox (Phase 5)

Status: **proposed** (awaiting approval) · Version: 0.1 · Date: 2026-12-22 ·
Decision: ADR-0015

Nothing in this spec is implemented. Per ADR-0002 and ROADMAP Phase 5, no
command, module, trait, or stub exists until this spec and ADR-0015 are
approved and the sandbox backend is chosen (§6, open questions).

## 1. Goals and non-goals

Goals:

- **Quarantine:** an explicit, reversible, local operation that copies a
  sample into a protected store so it can be analyzed again later without
  leaving it at its original path.
- **Sandbox:** submit a sample to an **external, already-operated, isolated**
  dynamic-analysis backend, wait for a bounded time, and import its report as
  dynamic findings that never mix with static ones.

Non-goals:

- NETHR never executes, opens, emulates, or interprets a sample on the host,
  in quarantine or anywhere else. NETHR does not run a VM, a hypervisor, or a
  guest agent. It is an HTTP client for a backend someone else operates.
- No automatic remediation: quarantine never deletes the original unless the
  operator passes an explicit `--move` flag (§2.2).
- No sandbox call through MCP in this phase (§4.3).

## 2. Quarantine

### 2.1 Store layout

```
<data_dir>/quarantine/
  objects/<sha256>          sample bytes, read-only, owner-only permissions
  objects/<sha256>.json     metadata (§2.3)
```

- The object name is the lowercase SHA-256 of the content; storing the same
  content twice keeps one object and records the second origin in its
  metadata.
- Permissions: on Unix the directory is `0700` and objects are `0400`. On
  Windows the directory ACL grants only the current user, and objects carry the
  read-only attribute.
- The copy is written to `objects/.staging-<uuid>`, hashed while copying,
  then renamed. A hash mismatch with the pre-copy hash aborts with
  `E_IO` and removes the staging file.
- Size limit: LIM-020 (default 256 MiB, configurable) → `E_LIMIT`.

### 2.2 Commands (CLI, `specs/003` extension)

| Command | Effect | Exit codes |
|---|---|---|
| `nethr quarantine add <path> [--move] [--note <text>]` | Copy (or copy then delete the original with `--move`) into the store; history record `quarantine.add` | 0, 2 usage, 3 io/limit |
| `nethr quarantine list` | List objects with metadata | 0 |
| `nethr quarantine show <sha256>` | Metadata of one object | 0, 3 not found |
| `nethr quarantine restore <sha256> --to <path>` | Copy the object to a **new** path (never overwrites; `E_EXISTS`); the original permissions are not restored | 0, 2, 3 |
| `nethr quarantine delete <sha256> --yes` | Remove object and metadata | 0, 2 without `--yes`, 3 |
| `nethr scan --quarantined <sha256>` | Static scan of a quarantined object (same pipeline; `input_path` is the object path) | as `scan` |

Rules:

- `--move` deletes the original only after the copy is verified, then
  re-checks that the original still has the same SHA-256 just before deleting
  it (TOCTOU guard). If the deletion fails, the result is a warning with
  `original_removed: false`, not an error.
- `restore` refuses device paths, ADS, and existing targets, and never sets
  the executable bit.
- All commands support `--format json` with `kind`
  `quarantine_entry`/`quarantine_list`; `schema_version` stays `1` (new
  kinds only).

### 2.3 Metadata

```json
{
  "sha256": "…", "size": 123, "added_at": "RFC 3339",
  "origins": [{ "path": "…", "host": "<hostname>", "added_at": "…", "moved": false }],
  "note": "…", "last_analysis_id": null
}
```

`path` and `note` are untrusted text and are sanitized on output like every
sample-derived field.

## 3. Dynamic sandbox adapter

### 3.1 Backend model

NETHR talks to **one** operator-configured backend over HTTPS (HTTP is
allowed only for loopback). The backend owns isolation: VM or bare-metal
detonation, a clean snapshot per run, network policy, and teardown. NETHR only:

1. submits the sample bytes plus options (timeout, network mode);
2. polls the task status with bounded backoff;
3. downloads the JSON report (size limit LIM-021, default 16 MiB);
4. maps it into `dynamic_findings`.

The exact backend API is open question Q1. The adapter is a small typed client
for that API, with no plugin system.

### 3.2 Configuration

```toml
[sandbox]
enabled = false                     # default
backend = "<chosen backend id>"
endpoint = "https://sandbox.internal:8090"
api_key_env = "NETHR_SANDBOX_API_KEY"  # read from the environment only, never stored
network = "none"                    # none | simulated ; "internet" requires --allow-network per run
timeout_seconds = 300               # LIM-022, max 1800
max_sample_bytes = 67108864         # LIM-023
```

### 3.3 Command

`nethr sandbox submit <path | --quarantined sha256> --confirm [--network simulated|internet --allow-network] [--timeout N]`

- `--confirm` is mandatory on every run. Without it → `E_USAGE`, and nothing
  is sent.
- `sandbox.enabled = false` → `E_ENGINE_UNAVAILABLE` (`details.reason:
  "disabled"`).
- The result is a normal analysis (`kind: analysis`) with an additional
  optional object `dynamic` (new optional field; `schema_version` stays 1):

```json
"dynamic": {
  "backend": "…", "task_id": "…", "status": "completed|timeout|error",
  "network": "none", "duration_ms": 0,
  "findings": [ /* same Finding shape, source.type = "sandbox" */ ],
  "limitations": [ /* e.g. SANDBOX_TIMEOUT, SANDBOX_REPORT_LIMIT */ ]
}
```

- Static findings and verdict are computed exactly as today. Dynamic findings
  live only in `dynamic.findings` and produce a separate
  `dynamic.verdict`; the static `verdict` is never changed by sandbox output.
- Errors: backend unreachable → `E_ENGINE_UNAVAILABLE`; timeout →
  `dynamic.status: "timeout"` plus `SANDBOX_TIMEOUT`, and NETHR sends the
  backend's cancel/kill call; oversized report → `SANDBOX_REPORT_LIMIT`.

### 3.4 Report import

The backend report is hostile data: it is parsed with size and depth limits.
Only known fields are mapped (signatures/behaviors with severity, contacted
hosts, dropped-file hashes). Every string is sanitized. Nothing in it is
executed or fetched.

## 4. Security requirements

### 4.1 Threat model (summary; details in ADR-0015)

| Threat | Mitigation |
|---|---|
| Sample runs on the analyst host | NETHR has no execution path; only bytes go to the backend over HTTPS. A test asserts that no `std::process::Command` takes a sample path |
| Sandbox escape / backend compromise | Out of NETHR's control; the operator must run the backend on separate hardware or an isolated hypervisor network. NETHR refuses `network = "internet"` without a per-run flag |
| Malicious report (injection into the terminal, HTML, or MCP) | Size and depth limits, field allowlist, sanitize/escape (same as static evidence), `untrusted_content` |
| API key leak | Key read from an environment variable only; never stored, logged, or put in reports; redacted in errors |
| Exfiltration of unrelated files | Only the explicitly named path or quarantined object is sent; root confinement as in the CLI path checks |
| Quarantine object executed by accident | Read-only, owner-only permissions, no extension, executable bit never set, `restore` refuses existing targets |
| TOCTOU on `--move` | Hash re-check before deleting the original |
| Backend hangs / leaks tasks | Client timeout LIM-022 + cancel call; failure tests for down/timeout/leak (ROADMAP Phase 5 item 3) |

### 4.2 Limits

LIM-020 quarantine object size, LIM-021 report size, LIM-022 sandbox timeout,
LIM-023 submit size: added to `specs/007` when this spec is approved.

### 4.3 MCP

Read-only quarantine tools (`nethr_quarantine_list`) may be exposed later.
Submitting to the sandbox is **never** exposed through MCP in this phase,
because an agent must not be able to trigger detonation. Changing that needs
a new ADR.

## 5. Acceptance criteria (for the implementation phase)

- Quarantine: round trip add → list → scan `--quarantined` → restore, with
  bytes equal and permissions checked on Windows and Linux; restore refuses
  an existing target; `--move` keeps the original when the hash changed
  in between.
- Sandbox: loopback fake backend tests for completed, timeout (cancel call
  observed), backend down, oversized report, malformed report, and missing
  `--confirm` (no request reaches the server).
- At least one real run against the chosen backend, recorded in TESTING.md
  with the backend version. Until that run happens, the feature is documented
  as unvalidated (no fictitious validation).

## 6. Open questions (require the operator's decision)

- **Q1 — Backend:** which isolated backend will be operated (a self-hosted
  sandbox with a REST API, or a commercial sandbox API)? The adapter targets
  exactly one.
- **Q2 — Quarantine `--move`:** keep it, or ship copy-only first?
- **Q3 — Internet mode:** allow `network = "internet"` at all, even behind
  `--allow-network`?
