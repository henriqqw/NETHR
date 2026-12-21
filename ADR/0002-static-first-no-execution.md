# ADR-0002 — Static analysis first; never execute the sample

Status: proposed · Date: 2026-12-21

## Context

NETHR analyzes malware in development environments. Executing samples on the
host is unacceptable, and building VM orchestration (such as YEMU/CAPE) is a
separate project, with a hypervisor, isolated network, snapshots, and guest
agents. v0.1 needs to deliver real value without that surface.

## Decision

- v0.1 is exclusively static: read, decode, compare, and report. No sample is
  executed, emulated, or interpreted by an application.
- Dynamic sandboxing is an opt-in external adapter in Phase 5, never the
  default. When it exists, it talks to an already operated isolated backend
  (e.g., a dedicated sandbox API), with network disabled by default, a clean
  snapshot, a timeout, and a report separating dynamic findings.
- No sandbox trait, module, or command is created before that phase. The
  capability lives only in the roadmap and the security spec.
- Future dynamic analysis requires a dedicated threat model and its own ADR.

## Consequences

- Drastically smaller risk surface: no `Command` for samples, no
  virtualization, no network.
- The verdict does not claim runtime behavior; the report states the limitation
  (purely static analysis).
- Strong packers/encryption can hide indicators; this is a known limitation,
  not a bug to compensate for with accidental execution.

## Alternatives considered

- **Embedded lightweight emulator (Unicorn/YEMU-like):** high complexity, false
  positives/negatives, and a new attack surface; out of scope.
- **Embedded QEMU/libvirt:** requires images, isolated networking, guest agents,
  and continuous maintenance; better as an external backend.
- **Run in a container:** containers share the kernel; not sufficient isolation
  for malware; rejected.

## References

- `specs/001-product-scope.md` §5
- `specs/007-security-and-limits.md` §9
- YEMU, CAPEv2 (docs/RESEARCH.md)
