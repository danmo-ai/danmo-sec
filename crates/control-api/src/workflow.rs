use crate::StoreError;
use chrono::{DateTime, Utc};
use danmo_sec_domain::{Finding, FindingStatus};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationKind {
    WorkSession,
    Branch,
    PullRequest,
    Commit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationStatus {
    Ready,
    InProgress,
    Merged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingRemediation {
    pub id: String,
    pub organization_id: String,
    pub project_id: String,
    pub finding_id: String,
    pub kind: RemediationKind,
    pub external_ref: String,
    pub url: Option<String>,
    pub status: RemediationStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetestStatus {
    Pending,
    Running,
    NotObserved,
    StillPresent,
    Failed,
    Cancelled,
    ConfirmedResolved,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingRetest {
    pub id: String,
    pub organization_id: String,
    pub project_id: String,
    pub finding_id: String,
    pub occurrence_id: String,
    pub scan_id: String,
    pub status: RetestStatus,
    pub revision: u64,
    pub evidence: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetestAccepted {
    pub scan: danmo_sec_domain::ScanRun,
    pub retest: FindingRetest,
}

#[derive(Debug, Clone)]
pub struct NewRetest {
    pub finding_id: String,
    pub occurrence_id: String,
    pub scan_id: String,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct TriageFinding {
    pub status: FindingStatus,
    pub assignee: Option<String>,
    pub note: Option<String>,
    pub risk_expires_at: Option<DateTime<Utc>>,
}

pub fn validate_remediation(
    kind: RemediationKind,
    external_ref: &str,
    url: Option<&str>,
    status: RemediationStatus,
) -> Result<(), crate::StoreError> {
    if external_ref.trim().is_empty() || external_ref.len() > 512 {
        return Err(crate::StoreError::InvalidInput(
            "remediation reference is required and bounded".into(),
        ));
    }
    if let Some(url) = url {
        let parsed = url::Url::parse(url).map_err(|error| {
            crate::StoreError::InvalidInput(format!("invalid remediation URL: {error}"))
        })?;
        if parsed.scheme() != "https" || parsed.host_str().is_none() || url.len() > 2_048 {
            return Err(crate::StoreError::InvalidInput(
                "remediation URL must be bounded HTTPS".into(),
            ));
        }
    }
    if kind == RemediationKind::PullRequest && status == RemediationStatus::Merged && url.is_none()
    {
        return Err(crate::StoreError::InvalidInput(
            "merged pull request requires a URL".into(),
        ));
    }
    Ok(())
}

pub fn new_remediation(
    organization_id: &str,
    finding: &Finding,
    kind: RemediationKind,
    external_ref: String,
    url: Option<String>,
    status: RemediationStatus,
    now: DateTime<Utc>,
) -> Result<FindingRemediation, crate::StoreError> {
    validate_remediation(kind, &external_ref, url.as_deref(), status)?;
    Ok(FindingRemediation {
        id: danmo_sec_domain::new_id("rem_"),
        organization_id: organization_id.into(),
        project_id: finding.project_id.clone(),
        finding_id: finding.id.clone(),
        kind,
        external_ref,
        url,
        status,
        created_at: now,
        updated_at: now,
    })
}

pub fn new_retest(
    organization_id: &str,
    finding: &Finding,
    input: NewRetest,
) -> Result<FindingRetest, crate::StoreError> {
    let occurrence = finding
        .occurrences
        .iter()
        .find(|occurrence| occurrence.id == input.occurrence_id)
        .ok_or(StoreError::NotFound)?;
    if occurrence.id != input.occurrence_id {
        return Err(StoreError::NotFound);
    }
    Ok(FindingRetest {
        id: danmo_sec_domain::new_id("retest_"),
        organization_id: organization_id.into(),
        project_id: finding.project_id.clone(),
        finding_id: finding.id.clone(),
        occurrence_id: input.occurrence_id,
        scan_id: input.scan_id,
        status: RetestStatus::Pending,
        revision: 1,
        evidence: None,
        created_at: input.now,
        updated_at: input.now,
        completed_at: None,
    })
}
