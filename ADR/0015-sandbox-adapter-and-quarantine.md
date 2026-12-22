# ADR-0015 — External sandbox adapter and local quarantine

Status: **accepted** (2026-12-22) · Date: 2026-12-22 · Spec: `specs/008-sandbox-and-quarantine.md`

## Context

ADR-0002 keeps NETHR static. It allows dynamic analysis only in Phase 5, only
as an opt-in adapter to an already-operated isolated backend, and only with
its own ADR and threat model. ROADMAP Phase 5 also asks for an explicit
quarantine. This ADR is that decision record. The operator approved it on
2026-12-22: quarantine is implemented first, the sandbox backend is a
self-hosted CAPEv2 instance, `--move` is kept, and guest internet access is
allowed only with `--allow-network` on the run.

## Decision

1. **NETHR never detonates.** The sandbox feature is an HTTPS client of one
   external backend. NETHR does not start VMs, manage snapshots, or run guest
   agents. Isolation, snapshot reset, network policy, and teardown are the
   backend's job and the operator's responsibility.
2. **One backend, typed client, no plugin system.** The adapter targets the
   single backend chosen in spec 008 Q1. A second backend needs a new ADR.
3. **Double opt-in.** `sandbox.enabled = true` in config **and** `--confirm`
   on every run. Internet access for the guest needs `--allow-network` on
   every run. Defaults: disabled, `network = "none"`.
4. **Separation of results.** Dynamic findings live in `analysis.dynamic`,
   with their own verdict. The static verdict and `coverage` never change
   because of sandbox output. New optional field, so `schema_version` stays 1.
5. **No MCP detonation.** No MCP tool submits samples. An agent reading
   untrusted content must not be able to trigger execution.
6. **Quarantine is local and conservative.** Content-addressed copy, owner-only
   read-only permissions, copy by default (`--move` explicit, with a hash
   re-check), explicit `restore` to a new path, history records.
7. **Dependencies.** The HTTP client reuses `ureq` (already used by
   VirusTotal and `rules update`). Windows ACLs are set without new crates if
   std plus the existing dependencies suffice. Otherwise a new dependency goes
   through TECH_STACK plus an ADR amendment, and `unsafe` stays forbidden.

## Threat model

Assets: the analyst host, the analyst's files, the sandbox API key, the
integrity of reports, and the operator's network.

| # | Threat (STRIDE) | Vector | Mitigation | Residual risk |
|---|---|---|---|---|
| T1 | Elevation: sample executes on host | Bug or a future change that opens or runs the sample | No execution code path. A regression test greps the code for process spawning with sample paths; `#![forbid(unsafe_code)]`; quarantine objects have no extension or exec bit | Low |
| T2 | Elevation: guest escape | Hypervisor/backend vulnerability | Outside NETHR. The operator must isolate the backend (separate host/VLAN); documented as a precondition | Depends on backend; stated in SECURITY.md |
| T3 | Tampering/Injection: malicious report | The backend report embeds terminal escapes, HTML, or prompt-injection text | Size/depth limits, field allowlist, sanitize/escape, MCP `untrusted_content` | Low |
| T4 | Information disclosure: API key | Logs, errors, reports | Read from env only, redacted, never persisted (same as VirusTotal) | Low |
| T5 | Information disclosure: wrong file sent | Path confusion, symlinks | Explicit path only, same path validation as scan, no directories/recursion for submit | Low |
| T6 | Denial of service | Backend hang, huge report, task leak | LIM-021/022/023, cancel on timeout, failure tests | Low |
| T7 | Tampering: quarantine store | Another local user or process | Unix `0700`/`0400`; Windows read-only attribute with the ACL inherited from the data directory (NETHR edits no ACL: that would need `unsafe` or a new dependency); hash verified on `restore` | Medium on Windows when `--home` points to a shared directory; documented |
| T8 | Repudiation | Who submitted what, when | Append-only `quarantine/events.jsonl`; analysis history for sandbox submissions | Low |
| T9 | Network harm from the guest | Sample contacts the internet | Default `none`; `internet` needs a per-run flag; enforced by the backend | Depends on backend |

## Consequences

- Real dynamic analysis depends on infrastructure that NETHR does not ship.
  With the sandbox disabled the command fails with `E_CONFIG`; with an
  unreachable backend the analysis carries `dynamic.status: "error"`.
- Validation needs a real backend run (spec 008 §5). Fake-server tests alone
  do not count as validation, per AGENTS.md.
- The quarantine store is a new persistent area under `data_dir`, covered by
  `--home`/`NETHR_HOME` like the database.

## Alternatives considered

- **Run a local VM from NETHR (Hyper-V/QEMU/libvirt control):** turns NETHR
  into an orchestrator with host privileges; contradicts ADR-0002. Rejected.
- **Emulation (e.g., a CPU/API emulator in-process):** still executes sample
  logic on the host. Rejected.
- **Generic multi-backend plugin interface:** speculative abstraction without
  a second consumer. Rejected for now.
- **Move by default in quarantine:** destructive by default. Rejected.

## References

- ADR-0002, ADR-0009, ADR-0012; `specs/007` §9; ROADMAP Phase 5.
