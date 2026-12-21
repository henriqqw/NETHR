# ADR-0011 — Home, TOML configuration, and atomic writes

Status: proposed · Date: 2026-12-21

## Context

CLI and MCP need to agree on where the database, rules, and configuration live
without creating hidden global state. Tests need to run isolated and not touch
the user's real data. The user needs to override defaults without editing
system files.

## Decision

- Home resolution: `--home` > `NETHR_HOME` > platform local data directory
  (`directories`: `data_local_dir()/nethr` on Windows; XDG on Linux). Tests use
  `tempfile` + `NETHR_HOME`.
- Layout: `<home>/nethr.db`, `<home>/rules/{active.json,sets/...}`,
  `<home>/logs/` optional. Rendered reports are not persisted under `<home>`;
  `--output` writes where the user requests.
- Configuration: `--config` > `NETHR_CONFIG` > `<home>/config.toml` > defaults,
  in TOML (`toml` crate 1.2.3). Precedence per key: CLI flag > environment >
  file > default.
- An unknown key in the file is an error (`E_CONFIG`) — fail early against
  typos. Invalid values likewise. The example file lives in `specs/007` §6 and
  in the README when the implementation exists.
- User file writes (`--output`): temporary file in the same directory + sync +
  rename; overwrite requires `--force`. Database and rules are written only
  under `<home>`.
- Logs go to stderr by default; `NETHR_LOG`/`--verbose` adjust the filter. No
  rotating log file in v0.1.
- No environment variable per configuration key in v0.1.

## Consequences

- Test isolation and predictability for agents.
- An empty `--home` creates the database/structure on demand; a missing config
  is not an error.
- A user who wants global config uses a file under `<home>`; per project, uses
  `--config`/`NETHR_CONFIG`.
- `directories` is a small dependency; it avoids reinventing Windows/Linux path
  rules.

## Alternatives considered

- **Config in JSON/YAML:** TOML is more readable and already standard in the
  Rust ecosystem; YAML would bring more ambiguity/parser; rejected.
- **Database in the current directory:** pollutes projects and makes MCP harder
  (variable cwd); rejected.
- **Environment variables for everything:** hard to discover/audit; flags and
  file are enough.
- **Ignore unknown keys:** masks typos; rejected.

## References

- `specs/007-security-and-limits.md` §6
- `specs/005-storage-and-reports.md` §1
