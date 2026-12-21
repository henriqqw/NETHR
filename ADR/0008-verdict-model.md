# ADR-0008 — Deterministic verdict with coverage, no numeric score

Status: proposed · Date: 2026-12-21

## Context

Triage tools often produce a 0–10 or 0–100 "risk score". Without a calibrated
corpus, the number is false precision and hard to explain. At the same time,
the user needs to distinguish "I analyzed everything and found nothing" from
"I could not run the engine" and from "I do not know how to analyze this
format".

## Decision

- Five verdicts: `clean`, `suspicious`, `malicious`, `unknown`,
  `inconclusive`.
- Deterministic precedence: `critical` finding → `malicious`; `high`/`medium`
  finding → `suspicious`; incomplete coverage → `inconclusive`; any completed
  detection check → `clean`; otherwise `unknown`.
- `clean` requires complete coverage and at least one check with detection
  power (an engine with rules or a format-specific analyzer). The report always
  includes "Absence of detection is not proof of safety."
- Every decision has `policy_version` and `reasons` (findings that determined
  the verdict). Limitations explain `inconclusive`/`unknown`.
- No numeric score in v0.1. If a score is added in the future, it requires a
  calibration corpus (benign and malicious), versioned weights, and a new ADR;
  it never replaces the five verdicts.

## Consequences

- Explainable and stable results; automation can rely on coverage.
- Conservative defaults can frequently produce `inconclusive` when engines are
  missing/rules are empty — honest and visible behavior.
- Heuristics need conservative severity; `medium` already produces
  `suspicious`, so a false positive is costly and requires a test.

## Alternatives considered

- **0–100 score with arbitrary weights (like YEMU/MAAT):** needs a corpus;
  false sense of precision; deferred.
- **Binary clean/malicious:** loses the distinction between undetected,
  unanalyzable, and partial analysis; rejected.
- **Only trust the signature engine:** ignores heuristics and coverage;
  rejected.

## References

- `specs/002-analysis-pipeline.md` §6
- YEMU calibration corpus and MAAT risk score (`docs/RESEARCH.md`)
