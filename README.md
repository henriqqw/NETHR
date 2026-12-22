# NETHR

Independent, CLI-first static malware analysis engine in Rust, with structured
JSON and an MCP (stdio) server for agents.

## Status

> **Status (2026-12-22): Phase 1 completed; the mandatory HashDB and
> VirusTotal engines (ADR-0012), the external ClamAV engine (ADR-0004), and the
> read-only ZIP analyzer (ADR-0010), the script heuristics, the HTML report,
> and controlled `rules update` complete Phase 2; the MCP stdio server
> completes Phase 3; Phase 4 adds document analyzers and ZIP entry scanning;
> Phase 5 adds quarantine and an opt-in CAPEv2 sandbox client.** Current
> release: **v0.1.0** (GitHub Releases, Windows and Linux x86_64). Validated
> with Rust 1.98.0 on Windows 10 x86_64 (217 tests) and Linux x86_64 (220 tests,
> including the real EICAR match): fmt and clippy `-D warnings`
> pass on both; `cargo test --locked` passes; the Windows release build passes
> and MSRV 1.95 checks pass on Linux; `cargo audit` reports no vulnerabilities
> or warnings and `cargo deny` passes. ClamAV's protocol paths are verified
> against fake TCP/Unix servers and a fake `clamscan`; a real ClamAV was not
> installed, so that optional test reported `SKIPPED:`. CI runs on Windows and
> Linux; its first run on `main` passed (run 50880078395, 13m11s), and the
> ClamAV run passed (run 50899562154, 2m37s). Details in
> [TESTING.md](TESTING.md) §9. The MCP stdio server (Phase 3) is implemented.

## What NETHR is

- Local, non-interactive tool for static file triage. **Implemented:** format
  identification, streaming hashes, PE/ELF metadata, strings and indicators,
  YARA-X, external ClamAV (clamd INSTREAM or `clamscan` with the sample on
  stdin), local HashDB, opt-in VirusTotal SHA-256 lookup (hash only; no
  upload), verdict and coverage, SQLite history, and JSON/Markdown/text
  reports, and a read-only ZIP analyzer (entry listing, LIM-009 bomb guards,
  in-memory integrity verification; nothing is extracted), and conservative
  script heuristics (PowerShell encoded commands and download cradles,
  `curl | sh`, JavaScript/Python eval of decoded data, long base64 blobs).
  Self-contained HTML reports (`scan`/`report --format html`) with a strict
  CSP and no script. Controlled `rules update` from a directory or an
  explicit URL with a mandatory SHA-256: strict compilation, versioned sets,
  atomic `active.json` swap, previous set kept on failure.
- **Documents and archives:** PDF (JavaScript, launch/auto actions, embedded
  files, `#xx` name obfuscation, compressed object streams), OLE/VBA macros
  (auto-exec and suspicious calls), OOXML (macros, remote templates, DDE,
  ActiveX), and in-memory scanning of ZIP entries with YARA-X, HashDB, and
  the script/document analyzers.
- **Quarantine:** `nethr quarantine` keeps verified, read-only,
  content-addressed copies with origin metadata and an event log; restore
  only to a new path; `scan --quarantined` re-analyzes a stored object.
- **Opt-in sandbox (CAPEv2):** `nethr sandbox submit --confirm` sends one
  file to an operator-run CAPE instance (guest network blocked by default;
  internet only with `--allow-network`) and attaches CAPE signatures as a
  separate `dynamic` block that never changes the static verdict. NETHR
  itself never executes samples. Validated only against a fake CAPE server
  so far.
- **CLI with first-class JSON:** `schema_version`, structured errors, stable
  exit codes, stdout reserved for the result.
- **AI-native:** `nethr mcp serve` runs an MCP (stdio) server with typed
  tools (`nethr_scan`, `nethr_hash`, `nethr_get_analysis`,
  `nethr_list_analyses`, `nethr_report`, `nethr_engines_status`, and
  `nethr_rules_update` behind `--allow-mutations`) so agents can start
  analyses and query verdicts, reports, and engine status without parsing
  text. Paths are confined to `--allow-root` directories; results flag
  sample-derived text as untrusted.
- **No sample execution:** there is no dynamic sandbox in v0.1; a future sandbox
  will be opt-in via an isolated external backend.
- **Honest about coverage:** every report shows what ran, what failed, and what
  was truncated.

## What NETHR is not

- Real-time antivirus/EDR, GUI, background service, or management platform.
- A dynamic sandbox in v0.1.
- A security guarantee: `clean` means "nothing was detected by the checks that
  ran", never "this file is safe".
- A cloud service, sample upload, telemetry, or automatic/implicit reputation
  lookup. The only online lookup is the opt-in VirusTotal SHA-256 check, which
  sends only the SHA-256 and API key and never sample bytes (see
  [SECURITY.md](SECURITY.md)).

## Verdicts

| Verdict | Meaning |
|---|---|
| `clean` | selected checks completed with full coverage and no medium or higher findings |
| `suspicious` | `medium`/`high` finding, no `critical` |
| `malicious` | `critical` finding (e.g., ClamAV detection, critical YARA rule, HashDB match, or VirusTotal malicious stats) |
| `unknown` | no check with detection capability applied |
| `inconclusive` | a selected check failed, timed out, or was truncated, with no medium+ finding |

Full policy in [specs/002](specs/002-analysis-pipeline.md) §6.

## Install

Download the archive for your platform from the
[v0.1.0 release](https://github.com/henriqqw/NETHR/releases/tag/v0.1.0)
(`x86_64-pc-windows-msvc` zip or `x86_64-unknown-linux-gnu` tar.gz) and
check it against `SHA256SUMS` before use:

```powershell
Get-FileHash .\nethr-v0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

Or build from source (below). The binaries are not code-signed.

## CLI usage

Implemented in this build:

```text
nethr scan sample.bin --format json
nethr scan samples/ --recursive --format html --output report.html
nethr scan sample.bin --fail-on malicious
nethr scan sample.bin --engines yara,hashdb --rules-dir ./rules
nethr hash sample.bin --algorithms sha256,sha1,md5 --format json
nethr history --limit 20 --format json
nethr report <analysis_id> --format markdown --output report.md
nethr report <analysis_id> --format html --output report.html
nethr rules update --from ./my-rules
nethr rules update --from https://example.invalid/rules.zip --sha256 <hex>
nethr quarantine add suspicious.bin --note "ticket 42"
nethr quarantine list
nethr scan --quarantined <sha256>
nethr quarantine restore <sha256> --to ./restored.bin
nethr sandbox submit suspicious.bin --confirm          # needs [sandbox] enabled (CAPEv2)
nethr engines status --format json
nethr --version --format json
```

MCP server for agents (stdout is the protocol; logs go to stderr):

```text
nethr mcp serve --allow-root ./samples
nethr mcp serve --allow-root ./samples --allow-mutations   # enables nethr_rules_update
```

An MCP client starts it as a subprocess, for example with this client
configuration (`mcpServers` format):

```json
{ "mcpServers": { "nethr": { "command": "nethr",
  "args": ["mcp", "serve", "--allow-root", "/path/to/samples"] } } }
```

The toolchain may be outside the default PATH on Windows; build and run with:

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo build --release --locked
.\target\release\nethr.exe engines status --format json
```

VirusTotal is disabled by default. To enable it, set
`[engines.virustotal] enabled = true` in `config.toml` and export the API key
in the environment variable named by `api_key_env` (default `VT_API_KEY`).
Only the SHA-256 is sent; the key is never stored, printed, or logged.

Full contract (flags, JSON, errors, exit codes):
[specs/003](specs/003-cli-contract.md) and [specs/006](specs/006-mcp-contract.md).

## How it was designed

```
input → path/limits policy → content-based identification → hashes
        → static analyzers (PE/ELF/ZIP/scripts/strings/indicators; later documents)
        → engines (YARA-X, ClamAV, HashDB, VirusTotal)
        → verdict + coverage → SQLite (snapshot) → JSON/Markdown/HTML/text
```

A single Rust crate (lib + bin), synchronous core, a thin CLI adapter, and a
thin MCP adapter (Tokio only inside `src/mcp.rs`).
Details in [ARCHITECTURE.md](ARCHITECTURE.md).

## Documentation

| Document | Contents |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | modules, flows, boundaries, extension |
| [TECH_STACK.md](TECH_STACK.md) | versions, MSRV, licenses, rationale, and what has been validated |
| [ROADMAP.md](ROADMAP.md) | incremental phases, Gate G0, and exit criteria |
| [TESTING.md](TESTING.md) | strategy, security matrix, commands, and fixtures |
| [SECURITY.md](SECURITY.md) | threat model summary and vulnerability reporting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | SDD/TDD workflow, standards, and rules |
| [AGENTS.md](AGENTS.md) | instructions for AI agents working on the project |
| [CHANGELOG.md](CHANGELOG.md) | change history |
| [specs/](specs/README.md) | requirements and normative contracts |
| [ADR/](ADR/README.md) | architectural decisions |
| [docs/RESEARCH.md](docs/RESEARCH.md) | environment audit, references, and metadata validation |

## Development requirements

- Rust **1.95+** (validated with 1.98.0; on Windows the toolchain in
  `%USERPROFILE%\.cargo\bin` may be outside the default PATH).
- MSVC Build Tools (C compiler for bundled SQLite via `rusqlite`).
- VirusTotal is optional and opt-in; its API key is read only from an
  environment variable.
- ClamAV is optional and external, installed by the operator (`clamd` or
  `clamscan`).
- The optional real ClamAV test (`NETHR_TEST_CLAMAV=1`) requires a local
  ClamAV; Docker is not automated by the test.

## Roadmap

Phase 0 (specification) completed as a draft. Gate G0 (compilation spike)
passed on 2026-12-21 (release build 308.6 s, 391 packages at the time, 2 smoke
tests passed). Phase 1 (static core + YARA-X + SQLite + CLI) is implemented,
together with the mandatory HashDB, VirusTotal, and external ClamAV engines,
and its exit criteria are verified on Windows and Linux. ClamAV protocol paths
are verified without a real ClamAV installation. Phase 2 is implemented.
Phase 3 (MCP stdio server) is implemented. Phase 4 is implemented for
documents (PDF, OLE/VBA, OOXML) and in-memory scanning of ZIP entries; LIEF
was evaluated and not adopted (ADR-0014). Phase 5 is accepted (spec 008,
ADR-0015): quarantine and the CAPEv2 sandbox client are implemented; the
client has not yet been run against a real CAPE instance. Details and criteria in
[ROADMAP.md](ROADMAP.md).

## License

Licensed under either of:

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT license](LICENSE-MIT)

at your option. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in the work shall be dual-licensed as
above, without any additional terms or conditions.
