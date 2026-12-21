# ADR-0012 — Mandatory local HashDB and opt-in VirusTotal SHA-256 lookup

Status: accepted · Date: 2026-12-21

Implementation: both engines were delivered on 2026-12-21 in the same build as
Phase 1, ahead of the rest of Phase 2 (`src/engines/hashdb.rs`,
`src/engines/virustotal.rs`; tests in `tests/engines_hashdb.rs` and
`tests/engines_virustotal.rs`).

## Context

v0.1 needs two additional signature capabilities with different risk profiles:

- A local, offline hash-database engine that matches the sample's SHA-256
  against operator-provided hash sets without any network access.
- A VirusTotal lookup for analysts who want external reputation data. Sending
  sample bytes to a third party would violate the project's no-upload and
  static-first principles, and storing an API key in configuration would
  create a secret-leakage path.

Both capabilities are mandatory deliverables in Phase 2 (v0.1 scope); neither
is optional or deferred.

## Decision

- **Mandatory scope.** HashDB and VirusTotal are mandatory Phase 2 features in
  the v0.1 scope. Their contracts are normative in specs 002, 004, and 007.
- **HashDB.** Local, offline engine with canonical engine name `hashdb`
  (engine `name` in checks/status is `hashdb`), configuration
  `[engines.hashdb] enabled = false`, `paths = []`, source type `hashdb`,
  finding key `hashdb:sha256:<hash>`, and limitation code `HASHDB_LIMIT`.
  Files are UTF-8 text with one 64-character SHA-256 hex per line
  (case-insensitive); blank lines and `#` comments are ignored; invalid lines
  report `E_CONFIG` with the line number. Hashes are loaded into a `HashSet`;
  the set digest is SHA-256 over sorted hashes (one per line,
  newline-terminated) and `rule_count` is the number of unique hashes. Limits
  `LIM-013` are fixed constants in v0.1 and not configurable: at most 64
  files, 256 MiB total input bytes, and 5,000,000 unique hashes. Exceeding a
  limit records `HASHDB_LIMIT` and makes coverage incomplete without loading
  beyond the limit. Unreadable files or file-level format failures produce
  `ENGINE_ERROR` and check status `error`. Status is `unavailable` when
  disabled or without paths, `ready` when loaded, and `error` on failure; an
  explicitly requested
  unavailable engine makes coverage incomplete, while `auto` does not. HashDB
  is detection-capable when loaded with at least one hash and the check
  completed `ok`. There is no automatic download.
- **VirusTotal.** Hash-only, opt-in integration with engine name `virustotal`
  and configuration `[engines.virustotal] enabled = false`,
  `api_key_env = "VT_API_KEY"`, `timeout_seconds = 30`,
  `api_base_url = "https://www.virustotal.com/api/v3"`. Only
  `GET {api_base_url}/files/{sha256}` with header `x-apikey` is performed.
  There is no file upload, ever; no sample bytes leave the machine.
- **Network exception.** Normal operation remains zero network except:
  (a) explicit `rules update --from https://...`; (b) the VirusTotal SHA-256
  lookup, only when the engine is selected explicitly or enabled via
  configuration in `auto`; and (c) an operator-configured remote ClamAV
  endpoint. VirusTotal sends only the SHA-256 and API key to `api_base_url`;
  there is no upload and no telemetry. `engines status` makes no network
  request and spends no API quota.
- **Secrets.** The API key is read only from the environment variable named by
  `api_key_env`; it is never stored in configuration and never printed in
  status, logs, or errors. The detail for HTTP 401/403 must not include the
  key.
- **Base URL validation.** HTTPS is required, except that `http` is allowed
  only for loopback hosts (`127.0.0.1`, `localhost`, `::1`) for tests; an
  invalid value is `E_CONFIG`.
- **Evidence and severity mapping.**
  - HashDB match: `category: signature`, `severity: critical`,
    `confidence: high`, source `{ "type": "hashdb", "name": "hashdb",
    "version": null, "rule": null }`, finding key `hashdb:sha256:<hash>`,
    evidence `{ "kind": "hash", "label": "sha256", "value": "<hash>",
    "offset": null, "truncated": false }`, title
    `"SHA-256 matched local hash database"`, deterministic description.
  - VirusTotal HTTP 200 with `data.attributes.last_analysis_stats`:
    `malicious > 0` → `critical` finding, title
    `"VirusTotal reports malicious detections"`, confidence `high`;
    `malicious == 0` and `suspicious > 0` → `medium` finding, title
    `"VirusTotal reports suspicious detections"`, confidence `medium`; both
    zero → no finding. Finding key `virustotal:sha256:<hash>`, source
    `{ "type": "virustotal", "name": "virustotal", "version": null,
    "rule": null }`, tags `[]`, one evidence item `{ "kind": "analysis_stats",
    "label": "last_analysis_stats", "value": <JSON object with integer counts
    malicious, suspicious, undetected, harmless, timeout>, "offset": null,
    "truncated": false }` truncated per `LIM-006`.
  - HTTP 404 → no finding (check `ok`, detail `"no record for SHA-256"`);
    HTTP 401/403 → `ENGINE_ERROR` without the key; HTTP 429 → `ENGINE_ERROR`
    (rate limited); malformed/missing stats → `ENGINE_ERROR`; timeout →
    `ENGINE_TIMEOUT`; other non-2xx → `ENGINE_ERROR`. Responses are limited
    to 256 KiB, parsed as untrusted JSON, and only integer stats are rendered,
    never vendor strings.
  - A completed VirusTotal lookup (HTTP 200 or 404) counts as a completed
    detection-capable check (spec 002 §6).
- **Status.** VirusTotal is `unavailable` when disabled or the API key is
  missing (detail names the missing environment variable, never its value),
  `ready` when configured (not online-verified; detail says lookup happens
  only during scan), and `error` on an invalid base URL.
- **Tests.** VirusTotal tests use a local fake HTTP server with no real
  network and no real API key, covering 200 malicious, 200 suspicious, 200
  clean, 404, 401, 429, malformed JSON, timeout, missing key, disabled, and
  ensuring the key never appears in output or logs. Loopback `http` is allowed
  only for these tests. HashDB tests cover format validation, digest
  stability, matching, limits, and status.
- **Documentation.** Update SECURITY.md, specs 001, 002, 003, 004, and 007,
  and the top-level documentation to reflect the network exception and remove
  "nothing leaves the machine" claims that contradict it.

## Consequences

- Users gain an offline hash-matching engine and an explicit, opt-in
  reputation check without any sample upload.
- The network policy becomes a small, documented allowlist instead of "no
  network"; operators must configure VirusTotal deliberately and provide the
  API key through the environment.
- HashDB adds no new dependency and is bounded by fixed constants; its
  configuration errors are explicit and deterministic.
- VirusTotal responses are untrusted and limited; remote availability,
  rate limits, and API changes can cause `ENGINE_ERROR` or `ENGINE_TIMEOUT`,
  which remain visible in coverage.
- No automatic VirusTotal enablement or background lookup occurs.

## Alternatives considered

- **VirusTotal file upload:** would send sample bytes to a third party,
  violating the no-upload and static-first principles; rejected.
- **API key stored in configuration:** would create secret leakage in config
  files and backups; rejected in favor of environment-only key access.
- **Auto-enable VirusTotal:** would make network access implicit and spend API
  quota without explicit operator consent; rejected. It is opt-in via
  configuration or explicit engine selection.
- **HTTP by default for VirusTotal:** would expose the API key and queries in
  transit; rejected. Plain HTTP is allowed only for loopback test servers.
- **Downloading HashDB updates automatically:** would add an implicit network
  path and non-reproducible inputs; rejected. HashDB is local and offline.
- **Rendering vendor strings from VirusTotal:** untrusted third-party text
  would enter reports; rejected. Only integer stats are rendered.

## References

- `specs/001-product-scope.md` §3–§7
- `specs/002-analysis-pipeline.md` §4.3, §5.5, §5.6, §6
- `specs/004-engines-and-rules.md` §2, §5, §6, §8, §9
- `specs/007-security-and-limits.md` §1, §2, §5, §6, §7, §13
- `SECURITY.md`
