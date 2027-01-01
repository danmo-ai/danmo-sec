use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use danmo_sec_domain::AuditEvent;
use danmo_sec_intelligence::{
    AdvisoryDetail, AdvisorySummary, DependencyInput, Exposure, InventoryResult, SourceKind,
    SourceRunStatus, SourceStatus, SyncMode,
};

use crate::{
    BatchOutcome, IntelligenceStore, IntelligenceSyncLease, Page, Pagination, StoreError,
    StoreResult,
};

use crate::memory::MemoryStore;

fn unsupported<T>() -> StoreResult<T> {
    Err(StoreError::InvalidInput(
        "in-memory intelligence storage is only an API test stub".into(),
    ))
}

#[async_trait]
impl IntelligenceStore for MemoryStore {
    async fn list_intelligence_sources(&self) -> StoreResult<Vec<SourceStatus>> {
        Ok(SourceKind::ALL
            .into_iter()
            .map(|source| SourceStatus {
                source,
                status: SourceRunStatus::Idle,
                cursor: None,
                last_attempt_at: None,
                last_success_at: None,
                source_modified_at: None,
                records_synced: 0,
                last_error: None,
            })
            .collect())
    }

    async fn begin_intelligence_sync(
        &self,
        _: SourceKind,
        _: SyncMode,
        _: &str,
        _: Duration,
        _: DateTime<Utc>,
    ) -> StoreResult<Option<IntelligenceSyncLease>> {
        unsupported()
    }
    async fn apply_intelligence_batch(
        &self,
        _: &IntelligenceSyncLease,
        _: &[danmo_sec_intelligence::AdvisoryInput],
        _: Option<&str>,
        _: bool,
        _: DateTime<Utc>,
    ) -> StoreResult<BatchOutcome> {
        unsupported()
    }
    async fn apply_signal_batch(
        &self,
        _: &IntelligenceSyncLease,
        _: &[danmo_sec_intelligence::AdvisoryInput],
        _: Option<&str>,
        _: bool,
        _: DateTime<Utc>,
    ) -> StoreResult<BatchOutcome> {
        unsupported()
    }
    async fn finish_intelligence_sync(
        &self,
        _: &IntelligenceSyncLease,
        _: Option<&str>,
        _: bool,
        _: DateTime<Utc>,
    ) -> StoreResult<()> {
        unsupported()
    }
    async fn list_advisories(&self, _: Pagination) -> StoreResult<Page<AdvisorySummary>> {
        Ok(Page {
            items: vec![],
            next_cursor: None,
        })
    }
    async fn advisory(&self, _: &str) -> StoreResult<AdvisoryDetail> {
        Err(StoreError::NotFound)
    }
    async fn refresh_inventory(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &[DependencyInput],
        _: DateTime<Utc>,
        _: &AuditEvent,
    ) -> StoreResult<InventoryResult> {
        unsupported()
    }
    async fn list_exposures(&self, _: &str, _: &str, _: Pagination) -> StoreResult<Page<Exposure>> {
        Ok(Page {
            items: vec![],
            next_cursor: None,
        })
    }
}
