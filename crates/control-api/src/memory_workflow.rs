use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use danmo_sec_domain::{AuditEvent, Finding, ScanRun};

use crate::memory::MemoryStore;
use crate::{
    FindingRemediation, FindingRetest, Page, Pagination, RetestStatus, ScanLease, StoreError,
    StoreResult, TriageFinding, WorkflowStore,
};

fn unsupported<T>() -> StoreResult<T> {
    Err(StoreError::InvalidInput(
        "in-memory finding workflow storage is only an API test stub".into(),
    ))
}

#[async_trait]
impl WorkflowStore for MemoryStore {
    async fn finding(&self, organization_id: &str, finding_id: &str) -> StoreResult<Finding> {
        self.state
            .lock()
            .await
            .findings
            .values()
            .find(|finding| finding.organization_id == organization_id && finding.id == finding_id)
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn triage_finding(
        &self,
        _: &Finding,
        _: TriageFinding,
        _: &AuditEvent,
    ) -> StoreResult<Finding> {
        unsupported()
    }
    async fn link_remediation(
        &self,
        _: &FindingRemediation,
        _: &AuditEvent,
    ) -> StoreResult<FindingRemediation> {
        unsupported()
    }
    async fn list_remediations(&self, _: &str, _: &str) -> StoreResult<Vec<FindingRemediation>> {
        Ok(vec![])
    }
    async fn create_retest_scan(
        &self,
        _: &ScanRun,
        _: &AuditEvent,
        _: &FindingRetest,
        _: &AuditEvent,
    ) -> StoreResult<()> {
        unsupported()
    }
    async fn retest_for_scan(&self, _: &str) -> StoreResult<Option<FindingRetest>> {
        Ok(None)
    }
    async fn finding_retest(&self, _: &str, _: &str) -> StoreResult<FindingRetest> {
        Err(StoreError::NotFound)
    }
    async fn list_retests(
        &self,
        _: &str,
        _: &str,
        _: Pagination,
    ) -> StoreResult<Page<FindingRetest>> {
        Ok(Page {
            items: vec![],
            next_cursor: None,
        })
    }
    async fn update_retest_scan(
        &self,
        _: &ScanRun,
        _: &ScanLease,
        _: Duration,
        _: &AuditEvent,
        _: RetestStatus,
        _: Option<&str>,
        _: DateTime<Utc>,
    ) -> StoreResult<Option<FindingRetest>> {
        unsupported()
    }
    async fn resolve_retest(
        &self,
        _: &FindingRetest,
        _: &str,
        _: &AuditEvent,
        _: DateTime<Utc>,
    ) -> StoreResult<Finding> {
        unsupported()
    }
}
