//! Verdict policy version 1 (coverage-aware, no numeric score).

use crate::domain::{
    CheckKind, CheckRun, CheckStatus, Coverage, Finding, POLICY_VERSION, Severity,
    VERDICT_STATEMENT, Verdict, VerdictReason, VerdictValue,
};

/// A completed check with detection power: completed signature engine or
/// format-specific analyzer.
pub fn is_detection_check(check: &CheckRun) -> bool {
    if check.status != CheckStatus::Ok {
        return false;
    }
    match check.kind {
        CheckKind::Engine => match check.name.as_str() {
            "yara-x" => check.rule_count.unwrap_or(0) >= 1,
            "clamav" => true,
            "hashdb" => check.rule_count.unwrap_or(0) >= 1,
            "virustotal" => true,
            _ => false,
        },
        CheckKind::Analyzer => matches!(
            check.name.as_str(),
            "pe" | "elf" | "zip" | "pdf" | "ole" | "ooxml" | "zip-entries" | "script" | "document"
        ),
    }
}

pub fn compute_verdict(findings: &[Finding], coverage: &Coverage) -> Verdict {
    let critical: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .collect();
    let suspicious: Vec<&Finding> = findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::High | Severity::Medium))
        .collect();
    let detection_completed = coverage.checks.iter().any(is_detection_check);

    let (value, reasons) = if !critical.is_empty() {
        let reasons = critical
            .iter()
            .map(|f| VerdictReason {
                finding_key: f.finding_key.clone(),
                effect: "malicious".to_string(),
            })
            .collect();
        (VerdictValue::Malicious, reasons)
    } else if !suspicious.is_empty() {
        let reasons = suspicious
            .iter()
            .map(|f| VerdictReason {
                finding_key: f.finding_key.clone(),
                effect: "suspicious".to_string(),
            })
            .collect();
        (VerdictValue::Suspicious, reasons)
    } else if !coverage.complete {
        (VerdictValue::Inconclusive, Vec::new())
    } else if detection_completed {
        (VerdictValue::Clean, Vec::new())
    } else {
        (VerdictValue::Unknown, Vec::new())
    };

    Verdict {
        value,
        policy_version: POLICY_VERSION.to_string(),
        statement: VERDICT_STATEMENT.to_string(),
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        Category, CheckRun, Confidence, Coverage, Finding, Limitation, Severity, Source, SourceType,
    };

    fn finding(severity: Severity) -> Finding {
        Finding {
            finding_key: "k".to_string(),
            category: Category::Signature,
            severity,
            confidence: Confidence::High,
            title: "t".to_string(),
            description: "d".to_string(),
            source: Source {
                kind: SourceType::Yara,
                name: "yara-x".to_string(),
                version: None,
                rule: None,
                rule_namespace: None,
            },
            tags: Vec::new(),
            evidence: Vec::new(),
        }
    }

    fn engine(name: &str, rule_count: u32) -> CheckRun {
        CheckRun {
            kind: CheckKind::Engine,
            name: name.to_string(),
            status: CheckStatus::Ok,
            version: None,
            detail: None,
            duration_ms: 0,
            ruleset_digest: None,
            rule_count: Some(rule_count),
            findings_count: 0,
        }
    }

    fn coverage(checks: Vec<CheckRun>, complete: bool) -> Coverage {
        Coverage {
            complete,
            limitations: if complete {
                Vec::new()
            } else {
                vec![Limitation::new("X", "x")]
            },
            checks,
        }
    }

    #[test]
    fn critical_wins_even_when_incomplete() {
        let v = compute_verdict(&[finding(Severity::Critical)], &coverage(vec![], false));
        assert_eq!(v.value, VerdictValue::Malicious);
    }

    #[test]
    fn high_or_medium_is_suspicious() {
        let v = compute_verdict(&[finding(Severity::Medium)], &coverage(vec![], false));
        assert_eq!(v.value, VerdictValue::Suspicious);
    }

    #[test]
    fn incomplete_coverage_without_findings_is_inconclusive() {
        let v = compute_verdict(&[], &coverage(vec![], false));
        assert_eq!(v.value, VerdictValue::Inconclusive);
    }

    #[test]
    fn completed_detection_with_complete_coverage_is_clean() {
        let v = compute_verdict(&[], &coverage(vec![engine("yara-x", 3)], true));
        assert_eq!(v.value, VerdictValue::Clean);
    }

    #[test]
    fn no_detection_check_is_unknown() {
        let v = compute_verdict(&[], &coverage(vec![engine("yara-x", 0)], true));
        assert_eq!(v.value, VerdictValue::Unknown);
        let v = compute_verdict(&[], &coverage(vec![engine("virustotal", 0)], true));
        assert_eq!(v.value, VerdictValue::Clean);
    }

    #[test]
    fn low_and_info_findings_do_not_escalate() {
        let v = compute_verdict(
            &[finding(Severity::Low), finding(Severity::Info)],
            &coverage(vec![engine("yara-x", 1)], true),
        );
        assert_eq!(v.value, VerdictValue::Clean);
    }
}
