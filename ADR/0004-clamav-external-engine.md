# ADR-0004 — ClamAV as an external engine via clamd/clamscan

Status: accepted · Date: 2026-12-21

## Context

NETHR must integrate ClamAV as an antivirus engine. ClamAV is GPL-2.0; linking
`libclamav` would contaminate the binary's license and require a C toolchain
and system libraries. In addition, the engine must fail gracefully when
ClamAV is not installed.

## Decision

- ClamAV is an **external** engine, never linked into the binary.
- Two official mechanisms, selected by configuration (`auto` tries in this
  order):
  1. **clamd** over TCP/unix socket, INSTREAM protocol (plus `PING`/`VERSION`).
  2. **clamscan** as a subprocess, with the sample sent via **stdin**
     (`clamscan --no-summary -`), fixed arguments, no shell.
- Implement the protocol client inside NETHR (small and stable) instead of
  adopting `clamav-client` 2.3.0. This allows controlling timeouts, response
  limits (4 KiB), streaming from the sample handle, and adds no dependency.
  Reassess if the protocol grows (e.g., TLS, extra commands).
- The sample path is never passed as an argument to ClamAV during scanning,
  avoiding option injection and names starting with `-`.
- `engines.clamav.enabled`/`mode` control selection; absence of ClamAV in
  `auto` is `unavailable`, not an error. Explicitly requested ClamAV that is
  missing makes coverage incomplete (spec 004 §2).
- Tests: a local fake server covers the protocol byte by byte; an integration
  test with real ClamAV via Docker is optional, gated by an environment
  variable, and never runs by default. Test sample: synthetic EICAR.
- A remote `clamd` endpoint is allowed by explicit operator configuration;
  README/SECURITY document that this sends the sample to the configured host.

## Consequences

- License and failure isolation: ClamAV can be updated, missing, or restarted
  without affecting the NETHR build.
- The user must install ClamAV separately for this engine.
- The subprocess (clamscan) has spawn cost and needs reliable kill/timeout;
  `clamd` is the recommended path for performance.
- No embedded proprietary detection; coverage depends on the user's rules and
  the installed ClamAV.

## Alternatives considered

- **Link `libclamav`:** GPL-2.0 and native build; rejected.
- **`clamav-client` 2.3.0 crate:** evaluated (exists, maintained), but adds a
  dependency for a small protocol and provides less control over limits;
  rejected for now.
- **Call `clamdscan`:** would require passing a path/`--fd` and handling
  options; `clamscan` via stdin is simpler and safer. Can be added later.
- **Only use ClamAV when it is already running:** would reduce coverage on
  machines without a daemon; the subprocess fallback is explicit and optional.

## References

- https://github.com/Cisco-Talos/clamav
- `specs/004-engines-and-rules.md` §4
- `specs/007-security-and-limits.md` §5
