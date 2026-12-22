# 008 — Quarantine and opt-in dynamic sandbox (Phase 5)

Status: **accepted** (2026-12-22) · Version: 0.2 · Decision: ADR-0015

Approved by the operator on 2026-12-22, with quarantine implemented first.
§2 (quarantine) is the implemented contract. §3 (sandbox) is accepted, and
its backend is a self-hosted sandbox with a REST API (Q1). No sandbox code
exists until its client is implemented and validated against a real run
(§5).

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
  objects/<sha256>          sample bytes, read-only
  objects/<sha256>.json     metadata (§2.3)
  events.jsonl              append-only event log (§2.4)
```

- The object name is the lowercase SHA-256 of the content. Storing the same
  content again keeps one object and appends the new origin to its metadata.
- Permissions: on Unix the `quarantine` and `objects` directories are `0700`
  and objects are `0400`. On Windows objects carry the read-only attribute,
  and the directories inherit the ACL of the data directory (under the user
  profile by default). NETHR does not edit ACLs, because that needs
  Win32 calls (`unsafe` or a new dependency). This is residual risk T7 of
  ADR-0015.
- The copy is written to `objects/.staging-<uuid>` and hashed while copying.
  It is then renamed into place. If the hash differs from the pre-copy hash,
  the staging file is removed and the command fails with `E_IO`.
- Size limit: LIM-001 (`limits.max_file_bytes`) → `E_POLICY_MAX_FILE_BYTES`.

### 2.2 Commands (CLI, `specs/003` extension)

| Command | Effect | Errors (exit) |
|---|---|---|
| `nethr quarantine add <path> [--move] [--note <text>]` | Copy into the store; with `--move`, delete the original after the verified copy | `E_NOT_FOUND`/`E_NOT_A_FILE`/`E_IO` (1), `E_USAGE` (2), `E_POLICY_PATH`/`E_POLICY_MAX_FILE_BYTES` (4) |
| `nethr quarantine list` | List objects with metadata, newest first | `E_IO` (1) |
| `nethr quarantine show <sha256>` | Metadata of one object | `E_NOT_FOUND` (1), `E_USAGE` (2) on an invalid digest |
| `nethr quarantine restore <sha256> --to <path>` | Copy the object to a **new** path, after verifying its hash | `E_NOT_FOUND`/`E_IO` (1), `E_USAGE` (2) when the target exists (`details.reason: "target_exists"`), `E_POLICY_PATH` (4) |
| `nethr quarantine delete <sha256> --yes` | Remove the object and its metadata | `E_USAGE` (2) without `--yes`, `E_NOT_FOUND` (1) |
| `nethr scan --quarantined <sha256>` | Static scan of a quarantined object through the normal pipeline (`input_path` is the object path); when stored, the metadata records `last_analysis_id` | as `scan`; conflicts with `PATH` arguments |

Rules:

- `<sha256>` must be exactly 64 hex digits (case-insensitive, normalized to
  lowercase); anything else is `E_USAGE`. This also prevents path traversal
  through the digest.
- `add` accepts a regular file only. The path is checked with the same
  device/ADS policy as `scan`, and a symlink is refused (`E_NOT_A_FILE`).
- `--move` deletes the original only after the copy is verified, and
  re-hashes the original just before deleting it (TOCTOU guard). If the
  content changed, or the deletion fails, the original stays,
  `original_removed` is `false`, and a warning explains why. That outcome is
  not an error.
- `restore` refuses device paths and ADS, and creates the target with
  create-new semantics, so an existing file is never overwritten. It never sets
  the executable bit (Unix mode `0600`); the read-only attribute is not
  copied.
- JSON kinds (new; `schema_version` stays `1`): `quarantine_add`
  (`entry`, `already_present`, `original_removed`, `warnings`),
  `quarantine_list` (`items`), `quarantine_entry` (`entry`),
  `quarantine_restore` (`sha256`, `path`, `size`), `quarantine_delete`
  (`sha256`).

### 2.3 Metadata

```json
{
  "sha256": "…", "size": 123, "added_at": "RFC 3339",
  "origins": [{ "path": "…", "added_at": "…", "moved": false }],
  "note": "…", "last_analysis_id": null
}
```

`path` and `note` are untrusted text and are sanitized on output like every
sample-derived field. `note` is limited to 1024 bytes.

### 2.4 Event log

Each `add`, `restore`, and `delete` appends one JSON line to `events.jsonl`:
`{"event": "add|restore|delete", "sha256", "at", "path"}`. This log is the
quarantine history record (threat T8). The SQLite schema is unchanged.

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

Quarantine reuses LIM-001. LIM-021 (report size), LIM-022 (sandbox
timeout), and LIM-023 (submit size) are added to `specs/007` together with
the sandbox client.

### 4.3 MCP

Read-only quarantine tools (`nethr_quarantine_list`) may be exposed later.
Submitting to the sandbox is **never** exposed through MCP in this phase,
because an agent must not be able to trigger detonation. Changing that needs
a new ADR.

## 5. Acceptance criteria (for the implementation phase)

- Quarantine: round trip add → list → scan `--quarantined` → restore, with
  equal bytes and permissions checked (Unix modes; the Windows read-only
  attribute); restore refuses an existing target; `--move` removes the
  original only after a verified copy; invalid digests and symlinks are
  refused; deduplication appends origins.
- Sandbox: loopback fake backend tests for completed, timeout (cancel call
  observed), backend down, oversized report, malformed report, and missing
  `--confirm` (no request reaches the server).
- At least one real run against the chosen backend, recorded in TESTING.md
  with the backend version. Until that run happens, the feature is documented
  as unvalidated (no fictitious validation).

## 6. Decisions and open questions

- **Q1 — Backend (decided 2026-12-22):** a self-hosted sandbox with a REST
  API, operated on isolated hardware or an isolated VM network. The concrete
  product and API version are fixed when the client is written.
- **Q2 — Quarantine `--move` (decided 2026-12-22):** kept, with the hash
  re-check of §2.2.
- **Q3 — Internet mode (open):** whether `network = "internet"` is allowed
  at all, even behind `--allow-network`. Until decided, the client offers
  only `none` and `simulated`.
