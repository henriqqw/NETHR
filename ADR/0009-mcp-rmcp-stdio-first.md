# ADR-0009 — MCP via rmcp, stdio first, mandatory roots

Status: accepted · Date: 2026-12-21 · Implemented: 2026-12-22

## Context

MCP integration is a first-class requirement, but a local HTTP server is an
attack surface and one more process to operate. Most MCP clients start the
server as a subprocess and communicate over stdio. An official Rust SDK exists
(`rmcp`, 3.16.0, Apache-2.0, maintained by the MCP project).

## Decision

- Use `rmcp` 3.16.0 with the stdio transport (`transport-io`, `server`) in
  Phase 3. Server name `nethr`; only the `tools` capability.
- Typed tools with structured JSON input/output (the same models as the CLI);
  return `structuredContent` and also a JSON text item.
- `--allow-root` is mandatory and repeatable; every path read is canonicalized
  and confined to a root. `..`, ADS, device paths, and symlinks that escape are
  rejected with `E_POLICY_PATH`.
- Mutations are disabled by default (`--allow-mutations`). The only initial
  mutating tool is `nethr_rules_update`; URL only HTTPS with SHA-256.
- Outputs are limited by finding pagination and `LIM-012`; `_meta` marks
  sample-derived content as untrusted; descriptions warn against prompt
  injection.
- Scanning is serialized; queries may be concurrent. stdout is the protocol,
  logs go to stderr.
- HTTP/Streamable HTTP is out of Phase 3; it requires an ADR with loopback
  bind, mandatory Bearer token, mandatory roots, no default CORS, and rate
  limiting.
- Concurrency with the CLI: MCP writes to the same SQLite database;
  `busy_timeout` and write serialization prevent corruption.

## Implementation note (2026-12-22)

- `rmcp` is used with `default-features = false` (`server`, `macros`,
  `transport-io`) so `chrono` stays out of the graph (ADR-0013); `jiff` is a
  mandatory `rmcp` dependency.
- The server implements `ServerHandler` by hand (`list_tools`/`call_tool`)
  instead of the tool-router macros, so `nethr_rules_update` is listed only
  with `--allow-mutations` and every tool error carries the spec 003 error
  envelope. Input schemas come from `schemars` derives on the input types.
- Tokio runs a current-thread runtime; scans hold an async mutex (one at a
  time) and run, like every core call, in `spawn_blocking`, so
  `nethr_engines_status` and database queries answer during a scan.
- Shutdown on EOF waits up to 5 s for the in-flight call; signals use the
  platform default.

## Consequences

- Trivial installation in the MCP client (child command), with no port or
  token.
- No remote access by default; anyone wanting HTTP waits for an ADR and a
  phase.
- The server must handle clean shutdown and not leak child processes.
- Path security is the server's responsibility, not the client's.

## Alternatives considered

- **Custom JSON-RPC:** protocol and schema maintenance; rejected.
- **External wrapper (Python/Node):** contradicts the requirement for a
  standalone Rust tool and creates two stacks; rejected.
- **HTTP first:** more surface and no gain for the local use case; rejected.
- **stdio without `--allow-root`:** would let the agent read any file on the
  host; rejected.

## References

- https://modelcontextprotocol.io/
- https://github.com/modelcontextprotocol/rust-sdk
- `specs/006-mcp-contract.md`
- ThreatFlux file-scanner (MCP stdio with `--allow-root` and HTTP token)
