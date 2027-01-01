mod api;
mod auth;
mod github;
mod intelligence;
mod intelligence_connectors;
#[cfg(test)]
mod memory;
#[cfg(test)]
mod memory_intelligence;
#[cfg(test)]
mod memory_workflow;
mod orchestrator;
mod pagination;
mod postgres;
mod postgres_intelligence;
mod postgres_workflow;
mod telemetry;
mod workflow;

pub use api::{build_router, build_router_with_intelligence, AppState};
pub use auth::{AuthError, Authenticator, Identity, Role};
pub use github::{GitHubConfig, GitHubError, GitHubImport, GitHubService};
pub use intelligence::{
    BatchOutcome, IntelligenceConfig, IntelligenceService, IntelligenceServiceError,
    IntelligenceStore, IntelligenceSyncLease, SyncAccepted,
};
pub use pagination::{Page, Pagination};
pub use telemetry::{Metrics, Telemetry, TelemetryConfig, TelemetryError};

pub use orchestrator::{OrchestratorError, RecoveryReport, ScanOrchestrator, StartScan};

pub use postgres::PostgresStore;
pub use workflow::{
    FindingRemediation, FindingRetest, NewRetest, RemediationKind, RemediationStatus,
    RetestAccepted, RetestStatus, TriageFinding,
};

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use danmo_sec_domain::{
    AuditEvent, Engagement, Finding, FindingDraft, Project, Repository, ScanRun,
};
use danmo_sec_findings::{FindingsError, IngestOutcome};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("resource not found")]
    NotFound,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("resource conflict: {0}")]
    Conflict(String),
    #[error("scan execution lease lost: {0}")]
    LeaseLost(String),
    #[error(transparent)]
    Domain(#[from] danmo_sec_domain::DomainError),
    #[error(transparent)]
    Findings(#[from] FindingsError),
    #[error(transparent)]
    Intelligence(#[from] danmo_sec_intelligence::IntelligenceError),
    #[error("database error: {0}")]
    Database(#[from] sqlx_core::Error),
    #[error("database migration failed: {0}")]
    Migration(#[from] sqlx_core::migrate::MigrateError),
    #[error("stored JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanLease {
    pub instance_id: String,
    pub fencing_token: i64,
}

#[derive(Debug, Clone)]
pub struct ClaimedScan {
    pub scan: ScanRun,
    pub lease: ScanLease,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectView {
    #[serde(flatten)]
    pub project: Project,
    pub repository_id: String,
    pub repository_name: String,
    pub repository_path: String,
}

impl ProjectView {
    pub fn new(project: Project, repository: &Repository) -> Self {
        Self {
            project,
            repository_id: repository.id.clone(),
            repository_name: repository.name.clone(),
            repository_path: repository.relative_path.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EngagementContext {
    pub engagement: Engagement,
    pub repository: Repository,
}

#[async_trait]
pub trait WorkflowStore: Send + Sync {
    async fn finding(&self, organization_id: &str, finding_id: &str) -> StoreResult<Finding>;
    async fn triage_finding(
        &self,
        finding: &Finding,
        input: TriageFinding,
        audit: &AuditEvent,
    ) -> StoreResult<Finding>;
    async fn link_remediation(
        &self,
        remediation: &FindingRemediation,
        audit: &AuditEvent,
    ) -> StoreResult<FindingRemediation>;
    async fn list_remediations(
        &self,
        organization_id: &str,
        finding_id: &str,
    ) -> StoreResult<Vec<FindingRemediation>>;
    async fn create_retest_scan(
        &self,
        scan: &ScanRun,
        scan_audit: &AuditEvent,
        retest: &FindingRetest,
        retest_audit: &AuditEvent,
    ) -> StoreResult<()>;
    async fn retest_for_scan(&self, scan_id: &str) -> StoreResult<Option<FindingRetest>>;
    async fn finding_retest(
        &self,
        organization_id: &str,
        retest_id: &str,
    ) -> StoreResult<FindingRetest>;
    async fn list_retests(
        &self,
        organization_id: &str,
        finding_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<FindingRetest>>;
    #[allow(clippy::too_many_arguments)] // Scan fence, audit and retest outcome share one transaction.
    async fn update_retest_scan(
        &self,
        scan: &ScanRun,
        lease: &ScanLease,
        lease_for: Duration,
        scan_audit: &AuditEvent,
        retest_status: RetestStatus,
        evidence: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<FindingRetest>>;
    async fn resolve_retest(
        &self,
        retest: &FindingRetest,
        evidence: &str,
        audit: &AuditEvent,
        now: DateTime<Utc>,
    ) -> StoreResult<Finding>;
}

/// Tenant-aware persistence contract used by orchestration and HTTP handlers.
/// Every fetch requires the authenticated organization, even for globally unique IDs.
#[async_trait]
pub trait ControlStore: WorkflowStore + Send + Sync {
    async fn readiness(&self) -> StoreResult<()>;
    async fn create_project(
        &self,
        project: &Project,
        repository: &Repository,
        audit: &AuditEvent,
    ) -> StoreResult<()>;
    async fn project(&self, organization_id: &str, project_id: &str) -> StoreResult<Project>;
    async fn project_repository(
        &self,
        organization_id: &str,
        project_id: &str,
    ) -> StoreResult<Repository>;
    async fn list_projects(
        &self,
        organization_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<ProjectView>>;
    async fn create_engagement(
        &self,
        engagement: &Engagement,
        audit: &AuditEvent,
    ) -> StoreResult<()>;
    async fn engagement_context(
        &self,
        organization_id: &str,
        engagement_id: &str,
    ) -> StoreResult<EngagementContext>;
    async fn create_scan(&self, scan: &ScanRun, audit: &AuditEvent) -> StoreResult<()>;
    async fn list_active_scans(&self) -> StoreResult<Vec<ScanRun>>;
    /// Atomically claim an active scan with no live owner. Every claim increments the fence.
    async fn claim_scan(
        &self,
        organization_id: &str,
        scan_id: &str,
        instance_id: &str,
        lease_for: Duration,
    ) -> StoreResult<Option<ClaimedScan>>;
    async fn renew_scan_lease(
        &self,
        organization_id: &str,
        scan_id: &str,
        lease: &ScanLease,
        lease_for: Duration,
    ) -> StoreResult<()>;
    async fn list_scans(
        &self,
        organization_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<ScanRun>>;
    async fn scan(&self, organization_id: &str, scan_id: &str) -> StoreResult<ScanRun>;
    async fn scan_by_idempotency_key(
        &self,
        organization_id: &str,
        idempotency_key: &str,
    ) -> StoreResult<Option<ScanRun>>;
    /// Persist a new domain revision. The previous revision is used as a CAS predicate.
    async fn update_scan(&self, scan: &ScanRun, audit: &AuditEvent) -> StoreResult<()>;
    /// Persist worker state only while the expected fence and a live lease still match.
    async fn update_fenced_scan(
        &self,
        scan: &ScanRun,
        lease: &ScanLease,
        lease_for: Duration,
        audit: &AuditEvent,
    ) -> StoreResult<()>;
    #[allow(clippy::too_many_arguments)] // Tenant, scan, fence, evidence and audit stay explicit.
    async fn upsert_finding(
        &self,
        organization_id: &str,
        project_id: &str,
        scan_id: &str,
        lease: &ScanLease,
        draft: &FindingDraft,
        now: DateTime<Utc>,
        audit: &AuditEvent,
    ) -> StoreResult<IngestOutcome>;
    async fn scan_events(
        &self,
        organization_id: &str,
        scan_id: &str,
        after: i64,
        limit: u32,
    ) -> StoreResult<Vec<AuditEvent>>;
    async fn list_audit_events(
        &self,
        organization_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<AuditEvent>>;
    async fn list_findings(
        &self,
        organization_id: &str,
        project_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<Finding>>;
}
