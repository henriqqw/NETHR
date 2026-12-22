# NETHR — Security

This document summarizes NETHR's threat model and security practices. The
normative specification is in
[specs/007-security-and-limits.md](specs/007-security-and-limits.md); in case
of divergence, the spec prevails and this file is updated.

## 1. Design guarantees

- **Never executes the sample.** Analysis is reading bytes; there is no shell,
  emulator, or VM in v0.1.
- **No network by default.** `scan`, `hash`, `history`, `report`,
  `engines status`, and MCP do not open sockets or query DNS unless one of the
  explicit exceptions below applies:
  1. `rules update --from https://...` (implemented), explicit, with HTTPS
     and SHA-256 mandatory (plain `http` only to a loopback host), no
     redirects, download limited by LIM-010 and the engine timeout.
  2. The opt-in VirusTotal SHA-256 lookup (implemented), only when the
     `virustotal` engine is selected explicitly or enabled via configuration in
     `auto`; it sends only the SHA-256 and API key to the configured
     `api_base_url`, never sample bytes, and has no upload or telemetry.
     `engines status` makes no network request and spends no API quota.
  3. An operator-configured remote `clamd` endpoint: `engines status` only
     probes `PING`/`VERSION`; a scan streams the sample to the chosen endpoint
     (documented in `engines status`/README).
  4. `sandbox submit --confirm` (implemented, spec 008 §3): uploads the one
     named file to the operator-configured CAPEv2 endpoint (HTTPS, or HTTP
     only to loopback), with an optional token from the environment. It never
     runs without `sandbox.enabled = true` and `--confirm`, and is never
     reachable through MCP. Guest internet access needs `--allow-network`.
  HashDB is local and offline and never opens the network.
- **No sample upload.** No sample, hash, or report leaves the machine by
  default. A remote `clamd` endpoint sends the sample to the configured host;
  VirusTotal sends only the SHA-256 and API key (never sample bytes);
  `rules update` sends no sample data or history.
- **VirusTotal key handling.** The API key is read only from the environment
  variable named by `engines.virustotal.api_key_env` (default `VT_API_KEY`);
  it is never stored in configuration and never printed in status, logs, or
  errors. VirusTotal responses are limited to 256 KiB, parsed as untrusted
  JSON, and only integer analysis stats are rendered, never vendor strings.
- **ClamAV handling.** `clamscan` is spawned without a shell with fixed
  arguments and receives the sample on stdin; its path is never passed as an
  argument. `clamd` streams the sample with INSTREAM. Protocol responses are
  bounded (4 KiB; process stdout/stderr drained with a 64 KiB limit each), and
  connection, probe, and process timeouts are enforced; process children are
  killed on timeout. A remote `clamd` endpoint transmits sample bytes and its
  transport security is the operator's responsibility (no implicit TLS).
- **Limits active by default.** File size, analyzed bytes, batch, findings,
  strings, indicators, timeout, archive, rules, and HashDB
  (`LIM-001`..`LIM-013`). Excess is rejected or reported as a limitation; never
  silent. HashDB limits are fixed constants in v0.1 (64 files, 256 MiB total
  input bytes, 5,000,000 unique hashes).
- **Hostile input is data.** Names, strings, metadata, rule descriptions, and
  engine responses are treated as data; never instructions, active HTML, or
  commands. Text outputs sanitize control characters; JSON escapes through
  serialization; HTML uses escaping and CSP without scripts.
- **Confined paths.** MCP requires `--allow-root`; path traversal, ADS, device
  paths, and escaping symlinks are rejected. Recursion does not follow symlinks.
- **Memory safe.** `#![forbid(unsafe_code)]`; parsers in Rust (goblin, YARA-X,
  zip) with limits and malformed-input tests.
- **Supply chain.** `Cargo.lock` committed, `--locked` builds, dependency audit
  in CI. LIEF was deferred because it downloads native artifacts at build time;
  ClamAV is external for license (GPL-2.0) and isolation reasons.

## 2. Threat model (summary)

| Asset | Threat | Main control |
|---|---|---|
| Analyst host | accidental sample execution | no execution path; ClamAV via stdin/stream |
| Analyst host | parser exploit/DoS | safe Rust, limits, streaming, timeout |
| Analyst host | archive bomb / path traversal | no extraction in v0.1; size/ratio/name guards |
| Data and terminal | terminal/HTML/Markdown/SQL injection | sanitization, escaping, CSP, parameterized queries |
| AI agent | prompt injection via sample | content as data, tools without execution, untrusted `_meta`, `AGENTS.md` |
| Supply chain | vulnerable/malicious dependency | lockfile, audit, minimum dependencies, review of build scripts |
| Privacy | implicit data transmission | zero network by default; no telemetry; only the explicit exceptions in §1 (rules update, opt-in VirusTotal SHA-256 lookup, remote ClamAV, confirmed CAPE submission) |
| Secrets | API key leakage | VirusTotal key read only from the configured environment variable; never stored in config or printed in status/logs/errors; 401/403 details exclude the key |
| Analyst host | HashDB resource exhaustion | `LIM-013` fixed limits; local files only; no network |

Out of scope: compromised host/kernel, tampering with the NETHR binary, security
of the transport/endpoint of a remote ClamAV or of the VirusTotal service,
malware that exploits a hardware vulnerability during reading.

## 3. Supported versions

No release has been published. When there is one, the support policy will be
documented here and in `README.md`; security fixes will be applied to the latest
version and announced in `CHANGELOG.md`.

## 4. How to report a vulnerability

The repository has not been published yet. Before Phase 1, a private channel
(repository security advisory or contact defined by the maintainer) will be
recorded in this section. Until then:

- do not open a public issue with exploitable details;
- describe the impact, the version/commit, the environment, and a minimal
  step-by-step reproduction;
- do not include real malware samples or third-party data.

## 5. Expected use

NETHR is a local triage tool. It does not replace antivirus, EDR, a sandbox, or
human judgment. `clean` means only that the checks executed found nothing; the
report always states coverage, limitations, and the sentence "Absence of
detection is not proof of safety.".
