use std::{
    collections::BTreeSet,
    path::{Component, Path},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("invalid {entity}: {message}")]
    Invalid {
        entity: &'static str,
        message: String,
    },
    #[error("invalid {entity} transition: {from} -> {to}")]
    InvalidTransition {
        entity: &'static str,
        from: String,
        to: String,
    },
}

fn invalid(entity: &'static str, message: impl Into<String>) -> DomainError {
    DomainError::Invalid {
        entity,
        message: message.into(),
    }
}

fn required(entity: &'static str, field: &'static str, value: &str) -> Result<(), DomainError> {
    if value.trim().is_empty() {
        Err(invalid(entity, format!("{field} is required")))
    } else {
        Ok(())
    }
}

pub fn new_id(prefix: &str) -> String {
    format!("{prefix}{}", Uuid::new_v4().as_simple())
}

pub fn validate_relative_path(path: &str) -> Result<(), DomainError> {
    required("path", "path", path)?;
    let parsed = Path::new(path);
    if parsed.is_absolute() {
        return Err(invalid("path", "absolute paths are not allowed"));
    }
    for component in parsed.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(invalid(
                    "path",
                    "parent, root and platform-prefix components are not allowed",
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    Development,
    Testing,
    Staging,
    Production,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityAction {
    CodeRead,
    StaticScan,
    NetworkProbe,
    StateChangingValidation,
    SourceWrite,
    ExternalWrite,
}

impl SecurityAction {
    pub fn is_active(self) -> bool {
        matches!(self, Self::NetworkProbe | Self::StateChangingValidation)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

impl Project {
    pub fn new(
        organization_id: impl Into<String>,
        name: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Result<Self, DomainError> {
        let project = Self {
            id: new_id("prj_"),
            organization_id: organization_id.into(),
            name: name.into(),
            created_at: now,
        };
        project.validate()?;
        Ok(project)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        required("project", "id", &self.id)?;
        required("project", "organizationId", &self.organization_id)?;
        required("project", "name", &self.name)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryProvider {
    #[default]
    Local,
    #[serde(rename = "github")]
    GitHub,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Repository {
    pub id: String,
    pub project_id: String,
    pub name: String,
    /// Path relative to the host-configured repository root.
    pub relative_path: String,
    #[serde(default)]
    pub provider: RepositoryProvider,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl Repository {
    pub fn new(
        project_id: impl Into<String>,
        name: impl Into<String>,
        relative_path: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Result<Self, DomainError> {
        let repository = Self {
            id: new_id("repo_"),
            project_id: project_id.into(),
            name: name.into(),
            relative_path: relative_path.into(),
            provider: RepositoryProvider::Local,
            external_id: None,
            default_branch: None,
            source_revision: None,
            content_hash: None,
            created_at: now,
        };
        repository.validate()?;
        Ok(repository)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        required("repository", "id", &self.id)?;
        required("repository", "projectId", &self.project_id)?;
        required("repository", "name", &self.name)?;
        validate_relative_path(&self.relative_path)?;
        match self.provider {
            RepositoryProvider::Local => {
                if self.external_id.is_some()
                    || self.default_branch.is_some()
                    || self.source_revision.is_some()
                    || self.content_hash.is_some()
                {
                    return Err(invalid(
                        "repository",
                        "local repositories cannot declare external source metadata",
                    ));
                }
            }
            RepositoryProvider::GitHub => {
                required(
                    "repository",
                    "externalId",
                    self.external_id.as_deref().unwrap_or_default(),
                )?;
                required(
                    "repository",
                    "defaultBranch",
                    self.default_branch.as_deref().unwrap_or_default(),
                )?;
                let revision = self.source_revision.as_deref().unwrap_or_default();
                if revision.len() != 40 || !revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(invalid(
                        "repository",
                        "GitHub sourceRevision must be a full hexadecimal commit",
                    ));
                }
                let content_hash = self.content_hash.as_deref().unwrap_or_default();
                if content_hash.len() != 64
                    || !content_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err(invalid("repository", "GitHub contentHash must be SHA-256"));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngagementScope {
    pub allowed_actions: BTreeSet<SecurityAction>,
    pub allowed_hosts: BTreeSet<String>,
    pub excluded_hosts: BTreeSet<String>,
    pub max_requests: u32,
    pub max_runtime_seconds: u32,
}

impl EngagementScope {
    pub fn passive() -> Self {
        Self {
            allowed_actions: [SecurityAction::CodeRead, SecurityAction::StaticScan]
                .into_iter()
                .collect(),
            allowed_hosts: BTreeSet::new(),
            excluded_hosts: BTreeSet::new(),
            max_requests: 0,
            max_runtime_seconds: 3_600,
        }
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.allowed_actions.is_empty() {
            return Err(invalid("engagement", "at least one action is required"));
        }
        if self.max_runtime_seconds == 0 {
            return Err(invalid("engagement", "maxRuntimeSeconds must be positive"));
        }
        let uses_network = self.allowed_actions.iter().any(|action| action.is_active());
        if uses_network && self.allowed_hosts.is_empty() {
            return Err(invalid(
                "engagement",
                "active actions require at least one allowed host",
            ));
        }
        if uses_network && self.max_requests == 0 {
            return Err(invalid(
                "engagement",
                "active actions require a positive request budget",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Engagement {
    pub id: String,
    pub organization_id: String,
    pub project_id: String,
    pub repository_id: String,
    pub name: String,
    pub environment: Environment,
    pub scope: EngagementScope,
    pub authorized_by: String,
    pub starts_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewEngagement {
    pub organization_id: String,
    pub project_id: String,
    pub repository_id: String,
    pub name: String,
    pub environment: Environment,
    pub scope: EngagementScope,
    pub authorized_by: String,
    pub starts_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl Engagement {
    pub fn new(input: NewEngagement, now: DateTime<Utc>) -> Result<Self, DomainError> {
        let engagement = Self {
            id: new_id("eng_"),
            organization_id: input.organization_id,
            project_id: input.project_id,
            repository_id: input.repository_id,
            name: input.name,
            environment: input.environment,
            scope: input.scope,
            authorized_by: input.authorized_by,
            starts_at: input.starts_at,
            expires_at: input.expires_at,
            revoked_at: None,
            created_at: now,
        };
        engagement.validate(now)?;
        Ok(engagement)
    }

    pub fn validate(&self, now: DateTime<Utc>) -> Result<(), DomainError> {
        required("engagement", "id", &self.id)?;
        required("engagement", "organizationId", &self.organization_id)?;
        required("engagement", "projectId", &self.project_id)?;
        required("engagement", "repositoryId", &self.repository_id)?;
        required("engagement", "name", &self.name)?;
        required("engagement", "authorizedBy", &self.authorized_by)?;
        if self.starts_at >= self.expires_at {
            return Err(invalid("engagement", "startsAt must precede expiresAt"));
        }
        if self.expires_at <= now {
            return Err(invalid("engagement", "engagement has expired"));
        }
        if self.revoked_at.is_some() {
            return Err(invalid("engagement", "engagement is revoked"));
        }
        if self.environment == Environment::Production
            && self
                .scope
                .allowed_actions
                .iter()
                .any(|action| action.is_active())
        {
            return Err(invalid(
                "engagement",
                "production engagements cannot enable active actions",
            ));
        }
        self.scope.validate()
    }

    pub fn revoke(&mut self, now: DateTime<Utc>) {
        self.revoked_at.get_or_insert(now);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: String,
    pub organization_id: String,
    pub actor: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub data: Value,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<i64>,
}

impl AuditEvent {
    pub fn new(
        organization_id: impl Into<String>,
        actor: impl Into<String>,
        action: impl Into<String>,
        resource_type: impl Into<String>,
        resource_id: impl Into<String>,
        data: Value,
        now: DateTime<Utc>,
    ) -> Result<Self, DomainError> {
        let event = Self {
            id: new_id("aud_"),
            organization_id: organization_id.into(),
            actor: actor.into(),
            action: action.into(),
            resource_type: resource_type.into(),
            resource_id: resource_id.into(),
            data,
            created_at: now,
            sequence: None,
        };
        for (field, value) in [
            ("organizationId", &event.organization_id),
            ("actor", &event.actor),
            ("action", &event.action),
            ("resourceType", &event.resource_type),
            ("resourceId", &event.resource_id),
        ] {
            required("audit_event", field, value)?;
        }
        Ok(event)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Queued,
    Running,
    WaitingApproval,
    Cancelling,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRun {
    pub id: String,
    pub organization_id: String,
    pub project_id: String,
    pub engagement_id: String,
    pub repository_id: String,
    pub scope_hash: String,
    pub repository_revision: String,
    pub model_id: String,
    pub skill_version: Option<String>,
    pub skill_hash: Option<String>,
    pub idempotency_key: String,
    pub goal: String,
    pub status: ScanStatus,
    pub summary: String,
    pub error: String,
    pub revision: u64,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewScan {
    pub organization_id: String,
    pub project_id: String,
    pub engagement_id: String,
    pub repository_id: String,
    pub scope_hash: String,
    pub repository_revision: String,
    pub model_id: String,
    pub skill_version: Option<String>,
    pub skill_hash: Option<String>,
    pub idempotency_key: String,
    pub goal: String,
}

impl ScanRun {
    pub fn queue(input: NewScan, now: DateTime<Utc>) -> Result<Self, DomainError> {
        let scan = Self {
            id: new_id("scn_"),
            organization_id: input.organization_id,
            project_id: input.project_id,
            engagement_id: input.engagement_id,
            repository_id: input.repository_id,
            scope_hash: input.scope_hash,
            repository_revision: input.repository_revision,
            model_id: input.model_id,
            skill_version: input.skill_version,
            skill_hash: input.skill_hash,
            idempotency_key: input.idempotency_key,
            goal: input.goal,
            status: ScanStatus::Queued,
            summary: String::new(),
            error: String::new(),
            revision: 1,
            created_at: now,
            started_at: None,
            completed_at: None,
            updated_at: now,
        };
        for (field, value) in [
            ("organizationId", &scan.organization_id),
            ("projectId", &scan.project_id),
            ("engagementId", &scan.engagement_id),
            ("repositoryId", &scan.repository_id),
            ("scopeHash", &scan.scope_hash),
            ("repositoryRevision", &scan.repository_revision),
            ("modelId", &scan.model_id),
            ("idempotencyKey", &scan.idempotency_key),
            ("goal", &scan.goal),
        ] {
            required("scan", field, value)?;
        }
        Ok(scan)
    }

    fn transition(
        &mut self,
        allowed: &[ScanStatus],
        next: ScanStatus,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        if !allowed.contains(&self.status) {
            return Err(DomainError::InvalidTransition {
                entity: "scan",
                from: format!("{:?}", self.status),
                to: format!("{next:?}"),
            });
        }
        self.status = next;
        self.updated_at = now;
        self.revision = self.revision.saturating_add(1);
        Ok(())
    }

    pub fn start(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        self.transition(&[ScanStatus::Queued], ScanStatus::Running, now)?;
        self.started_at = Some(now);
        Ok(())
    }

    pub fn wait_for_approval(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        self.transition(&[ScanStatus::Running], ScanStatus::WaitingApproval, now)
    }

    pub fn resume(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        self.transition(&[ScanStatus::WaitingApproval], ScanStatus::Running, now)
    }

    pub fn complete(
        &mut self,
        summary: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        let summary = summary.into();
        required("scan", "summary", &summary)?;
        self.transition(&[ScanStatus::Running], ScanStatus::Completed, now)?;
        self.summary = summary;
        self.completed_at = Some(now);
        self.error.clear();
        Ok(())
    }

    pub fn fail(
        &mut self,
        error: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        let error = error.into();
        required("scan", "error", &error)?;
        self.transition(
            &[
                ScanStatus::Queued,
                ScanStatus::Running,
                ScanStatus::WaitingApproval,
            ],
            ScanStatus::Failed,
            now,
        )?;
        self.error = error;
        self.completed_at = Some(now);
        Ok(())
    }

    /// Returns true when cancellation changed the state. Repeated cancellation
    /// of an in-progress or cancelled scan is intentionally idempotent.
    pub fn request_cancel(&mut self, now: DateTime<Utc>) -> Result<bool, DomainError> {
        match self.status {
            ScanStatus::Queued => {
                self.transition(&[ScanStatus::Queued], ScanStatus::Cancelled, now)?;
                self.completed_at = Some(now);
                Ok(true)
            }
            ScanStatus::Running | ScanStatus::WaitingApproval => {
                self.transition(&[self.status], ScanStatus::Cancelling, now)?;
                Ok(true)
            }
            ScanStatus::Cancelling | ScanStatus::Cancelled => Ok(false),
            ScanStatus::Completed | ScanStatus::Failed => Err(DomainError::InvalidTransition {
                entity: "scan",
                from: format!("{:?}", self.status),
                to: "Cancelled".into(),
            }),
        }
    }

    pub fn mark_cancelled(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        self.transition(&[ScanStatus::Cancelling], ScanStatus::Cancelled, now)?;
        self.completed_at = Some(now);
        Ok(())
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self.status,
            ScanStatus::Completed | ScanStatus::Failed | ScanStatus::Cancelled
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceLevel {
    Hypothesized,
    CodeConfirmed,
    ExploitValidated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Triaged,
    FixReady,
    Resolved,
    FalsePositive,
    AcceptedRisk,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingDraft {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence_level: EvidenceLevel,
    pub path: String,
    pub line: u32,
    pub evidence: String,
    pub prerequisites: String,
    pub impact: String,
    pub remediation: String,
    pub regression_test: String,
}

impl FindingDraft {
    pub fn validate(&self) -> Result<(), DomainError> {
        for (field, value) in [
            ("ruleId", &self.rule_id),
            ("title", &self.title),
            ("path", &self.path),
            ("evidence", &self.evidence),
            ("prerequisites", &self.prerequisites),
            ("impact", &self.impact),
            ("remediation", &self.remediation),
            ("regressionTest", &self.regression_test),
        ] {
            required("finding", field, value)?;
        }
        if self.line == 0 {
            return Err(invalid("finding", "line must be positive"));
        }
        validate_relative_path(&self.path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingOccurrence {
    pub id: String,
    pub scan_id: String,
    pub path: String,
    pub line: u32,
    pub evidence: String,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub organization_id: String,
    pub project_id: String,
    pub fingerprint: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence_level: EvidenceLevel,
    pub status: FindingStatus,
    #[serde(default = "default_finding_revision")]
    pub revision: u64,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub resolution_note: Option<String>,
    #[serde(default)]
    pub risk_expires_at: Option<DateTime<Utc>>,
    #[serde(default = "default_finding_updated_at")]
    pub updated_at: DateTime<Utc>,
    pub path: String,
    pub line: u32,
    pub evidence: String,
    pub prerequisites: String,
    pub impact: String,
    pub remediation: String,
    pub regression_test: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub occurrences: Vec<FindingOccurrence>,
}

fn default_finding_revision() -> u64 {
    1
}

fn default_finding_updated_at() -> DateTime<Utc> {
    DateTime::UNIX_EPOCH
}

impl Finding {
    pub fn triage(
        &mut self,
        status: FindingStatus,
        assignee: Option<String>,
        note: Option<String>,
        risk_expires_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        if status == FindingStatus::Resolved {
            return Err(invalid("finding", "resolution requires a confirmed retest"));
        }
        if status == FindingStatus::FalsePositive
            && note.as_deref().is_none_or(|note| note.trim().is_empty())
        {
            return Err(invalid("finding", "false positive requires a rationale"));
        }
        if status == FindingStatus::AcceptedRisk {
            if note.as_deref().is_none_or(|note| note.trim().is_empty()) {
                return Err(invalid("finding", "accepted risk requires a rationale"));
            }
            if risk_expires_at.is_none_or(|expiry| expiry <= now) {
                return Err(invalid("finding", "accepted risk requires a future expiry"));
            }
        }
        if assignee.as_deref().is_some_and(|value| value.len() > 200)
            || note.as_deref().is_some_and(|value| value.len() > 8_000)
        {
            return Err(invalid(
                "finding",
                "assignee or note exceeds its size limit",
            ));
        }
        let risk_expires_at = if status == FindingStatus::AcceptedRisk {
            risk_expires_at
        } else {
            None
        };
        let changed = self.status != status
            || self.assignee != assignee
            || self.resolution_note != note
            || self.risk_expires_at != risk_expires_at;
        if changed {
            self.status = status;
            self.assignee = assignee;
            self.resolution_note = note;
            self.risk_expires_at = risk_expires_at;
            self.updated_at = now;
            self.revision = self
                .revision
                .checked_add(1)
                .ok_or_else(|| invalid("finding", "revision overflow"))?;
        }
        Ok(changed)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        required("finding", "id", &self.id)?;
        required("finding", "organizationId", &self.organization_id)?;
        required("finding", "projectId", &self.project_id)?;
        required("finding", "fingerprint", &self.fingerprint)?;
        if self.revision == 0 {
            return Err(invalid("finding", "revision must be positive"));
        }
        if self.confidence == Confidence::Low {
            return Err(invalid(
                "finding",
                "low-confidence candidates must remain open questions",
            ));
        }
        if self.evidence_level != EvidenceLevel::CodeConfirmed
            && self.evidence_level != EvidenceLevel::ExploitValidated
        {
            return Err(invalid(
                "finding",
                "hypotheses cannot become formal findings",
            ));
        }
        if self.occurrences.is_empty() {
            return Err(invalid("finding", "at least one occurrence is required"));
        }
        Ok(())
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

    fn engagement(environment: Environment) -> Engagement {
        Engagement::new(
            NewEngagement {
                organization_id: "org-1".into(),
                project_id: "prj-1".into(),
                repository_id: "repo-1".into(),
                name: "Review".into(),
                environment,
                scope: EngagementScope::passive(),
                authorized_by: "security@example.test".into(),
                starts_at: now() - TimeDelta::hours(1),
                expires_at: now() + TimeDelta::hours(1),
            },
            now(),
        )
        .unwrap()
    }

    fn scan() -> ScanRun {
        let engagement = engagement(Environment::Testing);
        ScanRun::queue(
            NewScan {
                organization_id: engagement.organization_id,
                project_id: engagement.project_id,
                engagement_id: engagement.id,
                repository_id: engagement.repository_id,
                scope_hash: "hash".into(),
                repository_revision: "0123456789abcdef".into(),
                model_id: "security-model".into(),
                skill_version: None,
                skill_hash: None,
                idempotency_key: "idem-1".into(),
                goal: "Review security-sensitive changes".into(),
            },
            now(),
        )
        .unwrap()
    }

    #[test]
    fn repository_paths_reject_escape_and_absolute_paths() {
        for path in ["../secret", "/etc/passwd", "src/../../secret"] {
            assert!(validate_relative_path(path).is_err(), "accepted {path}");
        }
        for path in ["src/main.rs", "./src/lib.rs", "中文/源码.rs"] {
            assert!(validate_relative_path(path).is_ok(), "rejected {path}");
        }
    }

    #[test]
    fn production_rejects_active_actions() {
        let mut input = engagement(Environment::Production);
        input
            .scope
            .allowed_actions
            .insert(SecurityAction::NetworkProbe);
        input
            .scope
            .allowed_hosts
            .insert("staging.example.test".into());
        input.scope.max_requests = 10;
        assert!(input.validate(now()).is_err());
        assert!(engagement(Environment::Staging).validate(now()).is_ok());
    }

    #[test]
    fn active_scope_requires_hosts_and_budget() {
        let mut scope = EngagementScope::passive();
        scope.allowed_actions.insert(SecurityAction::NetworkProbe);
        assert!(scope.validate().is_err());
        scope.allowed_hosts.insert("app.example.test".into());
        assert!(scope.validate().is_err());
        scope.max_requests = 100;
        assert!(scope.validate().is_ok());
    }

    #[test]
    fn scan_state_machine_rejects_late_completion() {
        let mut scan = scan();
        scan.start(now()).unwrap();
        scan.wait_for_approval(now()).unwrap();
        scan.resume(now()).unwrap();
        assert!(scan.request_cancel(now()).unwrap());
        assert_eq!(scan.status, ScanStatus::Cancelling);
        assert!(scan.complete("late result", now()).is_err());
        scan.mark_cancelled(now()).unwrap();
        assert!(scan.is_terminal());
        assert!(!scan.request_cancel(now()).unwrap());
    }

    #[test]
    fn queued_cancellation_is_terminal_and_idempotent() {
        let mut scan = scan();
        assert!(scan.request_cancel(now()).unwrap());
        assert_eq!(scan.status, ScanStatus::Cancelled);
        assert!(!scan.request_cancel(now()).unwrap());
        assert!(scan.start(now()).is_err());
    }

    #[test]
    fn formal_findings_reject_hypotheses_and_low_confidence() {
        let mut finding = Finding {
            id: "fnd-1".into(),
            organization_id: "org-1".into(),
            project_id: "prj-1".into(),
            fingerprint: "fp".into(),
            rule_id: "CWE-89".into(),
            title: "SQL injection".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            evidence_level: EvidenceLevel::CodeConfirmed,
            status: FindingStatus::Open,
            revision: 1,
            assignee: None,
            resolution_note: None,
            risk_expires_at: None,
            updated_at: now(),
            path: "src/db.rs".into(),
            line: 42,
            evidence: "request input reaches query".into(),
            prerequisites: "any user".into(),
            impact: "read database".into(),
            remediation: "parameterize".into(),
            regression_test: "inject and control".into(),
            first_seen_at: now(),
            last_seen_at: now(),
            occurrences: vec![FindingOccurrence {
                id: "occ-1".into(),
                scan_id: "scn-1".into(),
                path: "src/db.rs".into(),
                line: 42,
                evidence: "source to sink".into(),
                observed_at: now(),
            }],
        };
        assert!(finding.validate().is_ok());
        finding.confidence = Confidence::Low;
        assert!(finding.validate().is_err());
        finding.confidence = Confidence::High;
        finding.evidence_level = EvidenceLevel::Hypothesized;
        assert!(finding.validate().is_err());
    }
}
