use chrono::{DateTime, Utc};
use danmo_sec_domain::{
    new_id, Confidence, DomainError, EvidenceLevel, Finding, FindingDraft, FindingOccurrence,
    FindingStatus, Severity,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum FindingsError {
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error("low-confidence or hypothesized drafts cannot become findings")]
    InsufficientEvidence,
    #[error("SARIF serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestOutcome {
    pub finding: Finding,
    pub created: bool,
}

/// In-memory merge algorithm used by the control-plane store and unit tests.
/// Persistence implementations must enforce the same fingerprint uniqueness.
#[derive(Debug, Default)]
pub struct FindingAggregator {
    findings: Vec<Finding>,
}

impl FindingAggregator {
    pub fn ingest(
        &mut self,
        organization_id: &str,
        project_id: &str,
        scan_id: &str,
        draft: &FindingDraft,
        now: DateTime<Utc>,
    ) -> Result<IngestOutcome, FindingsError> {
        draft.validate()?;
        if draft.confidence == Confidence::Low
            || draft.evidence_level == EvidenceLevel::Hypothesized
        {
            return Err(FindingsError::InsufficientEvidence);
        }
        let fingerprint = fingerprint(draft)?;
        if let Some(existing) = self
            .findings
            .iter_mut()
            .find(|finding| finding.fingerprint == fingerprint)
        {
            let merged = merge_existing(
                existing.clone(),
                organization_id,
                project_id,
                scan_id,
                draft,
                now,
            )?;
            existing.clone_from(&merged.finding);
            return Ok(merged);
        }

        let finding = Finding {
            id: new_id("fnd_"),
            organization_id: organization_id.into(),
            project_id: project_id.into(),
            fingerprint,
            rule_id: draft.rule_id.clone(),
            title: draft.title.clone(),
            severity: draft.severity,
            confidence: draft.confidence,
            evidence_level: draft.evidence_level,
            status: FindingStatus::Open,
            revision: 1,
            assignee: None,
            resolution_note: None,
            risk_expires_at: None,
            updated_at: now,
            path: draft.path.clone(),
            line: draft.line,
            evidence: draft.evidence.clone(),
            prerequisites: draft.prerequisites.clone(),
            impact: draft.impact.clone(),
            remediation: draft.remediation.clone(),
            regression_test: draft.regression_test.clone(),
            first_seen_at: now,
            last_seen_at: now,
            occurrences: vec![occurrence(scan_id, draft, now)],
        };
        finding.validate()?;
        self.findings.push(finding.clone());
        Ok(IngestOutcome {
            finding,
            created: true,
        })
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn into_findings(self) -> Vec<Finding> {
        self.findings
    }
}

/// Merge one occurrence into a previously persisted finding. Replaying the
/// same scan is idempotent and never adds a second occurrence.
pub fn merge_existing(
    mut existing: Finding,
    organization_id: &str,
    project_id: &str,
    scan_id: &str,
    draft: &FindingDraft,
    now: DateTime<Utc>,
) -> Result<IngestOutcome, FindingsError> {
    draft.validate()?;
    existing.validate()?;
    if existing.organization_id != organization_id || existing.project_id != project_id {
        return Err(FindingsError::Domain(DomainError::Invalid {
            entity: "finding",
            message: "fingerprint collision across projects".into(),
        }));
    }
    if existing.fingerprint != fingerprint(draft)? {
        return Err(FindingsError::Domain(DomainError::Invalid {
            entity: "finding",
            message: "draft fingerprint does not match the existing finding".into(),
        }));
    }
    if !existing
        .occurrences
        .iter()
        .any(|occurrence| occurrence.scan_id == scan_id)
    {
        merge_finding(&mut existing, draft, scan_id, now);
    }
    existing.validate()?;
    Ok(IngestOutcome {
        finding: existing,
        created: false,
    })
}

fn occurrence(scan_id: &str, draft: &FindingDraft, now: DateTime<Utc>) -> FindingOccurrence {
    FindingOccurrence {
        id: new_id("occ_"),
        scan_id: scan_id.into(),
        path: draft.path.clone(),
        line: draft.line,
        evidence: draft.evidence.clone(),
        observed_at: now,
    }
}

fn merge_finding(existing: &mut Finding, draft: &FindingDraft, scan_id: &str, now: DateTime<Utc>) {
    existing.title.clone_from(&draft.title);
    existing.path.clone_from(&draft.path);
    existing.line = draft.line;
    existing.evidence.clone_from(&draft.evidence);
    existing.prerequisites.clone_from(&draft.prerequisites);
    existing.impact.clone_from(&draft.impact);
    existing.remediation.clone_from(&draft.remediation);
    existing.regression_test.clone_from(&draft.regression_test);
    if severity_rank(draft.severity) > severity_rank(existing.severity) {
        existing.severity = draft.severity;
    }
    if draft.confidence == Confidence::High {
        existing.confidence = Confidence::High;
    }
    if existing.evidence_level != EvidenceLevel::ExploitValidated {
        existing.evidence_level = draft.evidence_level;
    }
    if existing.status == FindingStatus::Resolved
        || (existing.status == FindingStatus::AcceptedRisk
            && existing.risk_expires_at.is_some_and(|expiry| expiry <= now))
    {
        existing.status = FindingStatus::Open;
        existing.resolution_note = None;
        existing.risk_expires_at = None;
    }
    existing.revision = existing.revision.saturating_add(1);
    existing.updated_at = now;
    existing.last_seen_at = now;
    existing.occurrences.push(occurrence(scan_id, draft, now));
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

pub fn fingerprint(draft: &FindingDraft) -> Result<String, FindingsError> {
    draft.validate()?;
    let normalized_title = draft
        .title
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let normalized_path = draft.path.replace('\\', "/");
    let bytes = serde_json::to_vec(&(
        "danmo-sec-finding-v1",
        draft.rule_id.trim(),
        normalized_path,
        normalized_title,
    ))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

pub fn to_sarif(findings: &[Finding]) -> Result<Value, FindingsError> {
    let mut rules = Vec::<Value>::new();
    let mut results = Vec::new();
    for finding in findings {
        finding.validate()?;
        if !rules.iter().any(|rule| rule["id"] == finding.rule_id) {
            rules.push(json!({
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.title},
            }));
        }
        results.push(json!({
            "ruleId": finding.rule_id,
            "level": sarif_level(finding.severity),
            "message": {"text": format!("{} {}", finding.title, finding.impact)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path.replace('\\', "/")},
                    "region": {"startLine": finding.line}
                }
            }],
            "partialFingerprints": {"danmoSecFindingV1": finding.fingerprint},
            "properties": {
                "danmoSecFindingId": finding.id,
                "confidence": finding.confidence,
                "evidenceLevel": finding.evidence_level,
                "status": finding.status,
                "prerequisites": finding.prerequisites,
                "remediation": finding.remediation,
                "regressionTest": finding.regression_test,
            }
        }));
    }
    Ok(json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Danmo Sec",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/danmo-ai/danmo-sec",
                "rules": rules,
            }},
            "results": results,
        }]
    }))
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-30T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn draft() -> FindingDraft {
        FindingDraft {
            rule_id: "CWE-89".into(),
            title: "SQL injection in account query".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            evidence_level: EvidenceLevel::CodeConfirmed,
            path: "src/accounts.rs".into(),
            line: 42,
            evidence: "request.account reaches format! and query".into(),
            prerequisites: "authenticated user".into(),
            impact: "read and modify account data".into(),
            remediation: "use a bound parameter".into(),
            regression_test: "assert metacharacters remain data".into(),
        }
    }

    #[test]
    fn fingerprint_normalizes_title_and_path_but_not_rule_or_location() {
        let original = fingerprint(&draft()).unwrap();
        let mut equivalent = draft();
        equivalent.title = "  SQL injection   in account query ".into();
        equivalent.path = "src\\accounts.rs".into();
        assert_eq!(fingerprint(&equivalent).unwrap(), original);
        let mut different = draft();
        different.rule_id = "CWE-90".into();
        assert_ne!(fingerprint(&different).unwrap(), original);
    }

    #[test]
    fn merge_preserves_history_deduplicates_scans_and_reopens_resolved() {
        let mut aggregator = FindingAggregator::default();
        let first = aggregator
            .ingest("org-1", "prj-1", "scn-1", &draft(), now())
            .unwrap();
        assert!(first.created);
        let duplicate = aggregator
            .ingest("org-1", "prj-1", "scn-1", &draft(), now())
            .unwrap();
        assert!(!duplicate.created);
        assert_eq!(duplicate.finding.occurrences.len(), 1);

        aggregator.findings[0].status = FindingStatus::Resolved;
        let mut newer = draft();
        newer.line = 47;
        newer.severity = Severity::Critical;
        let second = aggregator
            .ingest(
                "org-1",
                "prj-1",
                "scn-2",
                &newer,
                now() + TimeDelta::days(1),
            )
            .unwrap();
        assert!(!second.created);
        assert_eq!(second.finding.id, first.finding.id);
        assert_eq!(second.finding.occurrences.len(), 2);
        assert_eq!(second.finding.line, 47);
        assert_eq!(second.finding.severity, Severity::Critical);
        assert_eq!(second.finding.status, FindingStatus::Open);
        assert_eq!(second.finding.first_seen_at, now());
    }

    #[test]
    fn low_confidence_and_hypotheses_are_not_findings() {
        let mut aggregator = FindingAggregator::default();
        let mut low = draft();
        low.confidence = Confidence::Low;
        assert!(matches!(
            aggregator.ingest("org-1", "prj-1", "scn-1", &low, now()),
            Err(FindingsError::InsufficientEvidence)
        ));
        let mut hypothesis = draft();
        hypothesis.confidence = Confidence::High;
        hypothesis.evidence_level = EvidenceLevel::Hypothesized;
        assert!(matches!(
            aggregator.ingest("org-1", "prj-1", "scn-1", &hypothesis, now()),
            Err(FindingsError::InsufficientEvidence)
        ));
        assert_eq!(aggregator.findings(), &[]);
    }

    #[test]
    fn sarif_contains_rules_results_and_stable_fingerprint() {
        let mut aggregator = FindingAggregator::default();
        let finding = aggregator
            .ingest("org-1", "prj-1", "scn-1", &draft(), now())
            .unwrap()
            .finding;
        let sarif = to_sarif(aggregator.findings()).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"],
            "CWE-89"
        );
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
                ["startLine"],
            42
        );
        assert_eq!(
            sarif["runs"][0]["results"][0]["partialFingerprints"]["danmoSecFindingV1"],
            finding.fingerprint
        );
    }

    #[test]
    fn triage_requires_reason_expiry_and_retest_backed_resolution() {
        let mut aggregator = FindingAggregator::default();
        let mut finding = aggregator
            .ingest("org-1", "prj-1", "scn-1", &draft(), now())
            .unwrap()
            .finding;
        assert!(finding
            .triage(FindingStatus::FalsePositive, None, None, None, now())
            .is_err());
        assert!(finding
            .triage(
                FindingStatus::AcceptedRisk,
                None,
                Some("accepted".into()),
                Some(now()),
                now()
            )
            .is_err());
        assert!(finding
            .triage(FindingStatus::Resolved, None, None, None, now())
            .is_err());
        finding
            .triage(
                FindingStatus::AcceptedRisk,
                None,
                Some("Documented business exception".into()),
                Some(now() + TimeDelta::days(1)),
                now(),
            )
            .unwrap();
        assert_eq!(finding.revision, 2);
    }
}
