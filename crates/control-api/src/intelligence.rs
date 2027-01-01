use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use danmo_sec_domain::{new_id, AuditEvent};
use danmo_sec_intelligence::{
    AdvisoryDetail, AdvisorySummary, DependencyInput, Exposure, IntelligenceError, InventoryResult,
    SourceKind, SourceStatus, SyncMode,
};
use serde::Serialize;

use crate::{Page, Pagination, StoreError, StoreResult};

#[derive(Debug, Clone)]
pub struct IntelligenceSyncLease {
    pub run_id: String,
    pub source: SourceKind,
    pub mode: SyncMode,
    pub instance_id: String,
    pub fencing_token: i64,
    pub lease_for: Duration,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchOutcome {
    pub records_written: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncAccepted {
    pub run_id: String,
    pub source: SourceKind,
    pub status: &'static str,
}

#[async_trait]
pub trait IntelligenceStore: Send + Sync {
    async fn list_intelligence_sources(&self) -> StoreResult<Vec<SourceStatus>>;
    async fn begin_intelligence_sync(
        &self,
        source: SourceKind,
        mode: SyncMode,
        instance_id: &str,
        lease_for: Duration,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<IntelligenceSyncLease>>;
    async fn apply_intelligence_batch(
        &self,
        lease: &IntelligenceSyncLease,
        records: &[danmo_sec_intelligence::AdvisoryInput],
        next_cursor: Option<&str>,
        has_more: bool,
        now: DateTime<Utc>,
    ) -> StoreResult<BatchOutcome>;
    async fn apply_signal_batch(
        &self,
        lease: &IntelligenceSyncLease,
        records: &[danmo_sec_intelligence::AdvisoryInput],
        next_cursor: Option<&str>,
        has_more: bool,
        now: DateTime<Utc>,
    ) -> StoreResult<BatchOutcome> {
        self.apply_intelligence_batch(lease, records, next_cursor, has_more, now)
            .await
    }
    async fn finish_intelligence_sync(
        &self,
        lease: &IntelligenceSyncLease,
        error: Option<&str>,
        full_snapshot: bool,
        now: DateTime<Utc>,
    ) -> StoreResult<()>;
    async fn list_advisories(&self, pagination: Pagination) -> StoreResult<Page<AdvisorySummary>>;
    async fn advisory(&self, id_or_alias: &str) -> StoreResult<AdvisoryDetail>;
    async fn refresh_inventory(
        &self,
        organization_id: &str,
        project_id: &str,
        repository_revision: &str,
        dependencies: &[DependencyInput],
        now: DateTime<Utc>,
        audit: &AuditEvent,
    ) -> StoreResult<InventoryResult>;
    async fn list_exposures(
        &self,
        organization_id: &str,
        project_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<Exposure>>;
}

#[derive(Clone)]
pub struct IntelligenceConfig {
    pub data_dir: PathBuf,
    pub auto_sync: bool,
    pub sync_interval: Duration,
    pub lease_duration: Duration,
    pub batch_size: usize,
    pub nvd_api_key: Option<String>,
    pub github_token: Option<String>,
    pub sources: Vec<SourceKind>,
    pub osv_base_url: String,
    pub osv_api_url: String,
    pub kev_url: String,
    pub nvd_url: String,
    pub epss_url: String,
    pub github_url: String,
    pub cve_repository: String,
    pub osv_ids: Vec<String>,
    pub nvd_cve_id: Option<String>,
    pub allow_local_cve: bool,
}

impl std::fmt::Debug for IntelligenceConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IntelligenceConfig")
            .field("data_dir", &self.data_dir)
            .field("auto_sync", &self.auto_sync)
            .field("sync_interval", &self.sync_interval)
            .field("lease_duration", &self.lease_duration)
            .field("batch_size", &self.batch_size)
            .field(
                "nvd_api_key",
                &self.nvd_api_key.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "github_token",
                &self.github_token.as_ref().map(|_| "[redacted]"),
            )
            .field("sources", &self.sources)
            .finish_non_exhaustive()
    }
}

impl Default for IntelligenceConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data/intelligence"),
            auto_sync: false,
            sync_interval: Duration::from_mins(15),
            lease_duration: Duration::from_secs(120),
            batch_size: 200,
            nvd_api_key: None,
            github_token: None,
            sources: vec![SourceKind::Osv, SourceKind::CveList, SourceKind::CisaKev, SourceKind::Nvd, SourceKind::Epss],
            osv_base_url: "https://storage.googleapis.com/osv-vulnerabilities".into(),
            osv_api_url: "https://api.osv.dev/v1/vulns".into(),
            kev_url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json".into(),
            nvd_url: "https://services.nvd.nist.gov/rest/json/cves/2.0".into(),
            epss_url: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz".into(),
            github_url: "https://api.github.com/graphql".into(),
            cve_repository: "https://github.com/CVEProject/cvelistV5.git".into(),
            osv_ids: vec![],
            nvd_cve_id: None,
            allow_local_cve: false,
        }
    }
}

#[derive(Clone)]
pub struct IntelligenceService {
    pub(crate) store: Arc<dyn IntelligenceStore>,
    pub(crate) config: Arc<IntelligenceConfig>,
    instance_id: String,
    tasks: Arc<Mutex<HashMap<SourceKind, tokio::task::JoinHandle<()>>>>,
}

impl std::fmt::Debug for IntelligenceService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IntelligenceService")
            .field("config", &self.config)
            .field("instance_id", &self.instance_id)
            .finish_non_exhaustive()
    }
}

impl IntelligenceService {
    pub fn new(store: Arc<dyn IntelligenceStore>, config: IntelligenceConfig) -> Self {
        Self {
            store,
            config: Arc::new(config),
            instance_id: new_id("intel_"),
            tasks: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IntelligenceServiceError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Data(#[from] IntelligenceError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Domain(#[from] danmo_sec_domain::DomainError),
    #[error("intelligence request failed: {0}")]
    Request(String),
    #[error("intelligence source configuration: {0}")]
    Configuration(String),
    #[error("intelligence I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("intelligence archive: {0}")]
    Archive(String),
    #[error("intelligence git: {0}")]
    Git(String),
}

impl IntelligenceConfig {
    pub fn from_env(data_dir: PathBuf) -> Result<Self, IntelligenceServiceError> {
        let mut config = Self {
            data_dir,
            auto_sync: env_flag("SEC_INTEL_AUTO_SYNC"),
            sync_interval: Duration::from_secs(env_u64("SEC_INTEL_SYNC_INTERVAL_SECONDS", 900)?),
            lease_duration: Duration::from_secs(env_u64("SEC_INTEL_LEASE_SECONDS", 120)?),
            batch_size: usize::try_from(env_u64("SEC_INTEL_BATCH_SIZE", 200)?).map_err(|_| {
                IntelligenceServiceError::Configuration("invalid batch size".into())
            })?,
            nvd_api_key: env_secret("SEC_NVD_API_KEY"),
            github_token: env_secret("SEC_GITHUB_TOKEN"),
            ..Default::default()
        };
        if config.sync_interval.is_zero()
            || config.lease_duration.is_zero()
            || config.batch_size == 0
        {
            return Err(IntelligenceServiceError::Configuration(
                "intelligence intervals, lease and batch size must be positive".into(),
            ));
        }
        config.batch_size = config.batch_size.clamp(1, 2_000);
        if let Ok(sources) = std::env::var("SEC_INTEL_SOURCES") {
            config.sources = sources
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::parse)
                .collect::<Result<Vec<_>, _>>()?;
        }
        if config.sources.is_empty() {
            return Err(IntelligenceServiceError::Configuration(
                "SEC_INTEL_SOURCES is empty".into(),
            ));
        }
        config.osv_ids = std::env::var("SEC_OSV_IDS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect();
        config.nvd_cve_id = env_secret("SEC_NVD_CVE_ID");
        config.allow_local_cve = env_flag("SEC_CVE_ALLOW_LOCAL");
        for (name, target) in [
            ("SEC_OSV_BASE_URL", &mut config.osv_base_url),
            ("SEC_OSV_API_URL", &mut config.osv_api_url),
            ("SEC_KEV_URL", &mut config.kev_url),
            ("SEC_NVD_URL", &mut config.nvd_url),
            ("SEC_EPSS_URL", &mut config.epss_url),
            ("SEC_GITHUB_URL", &mut config.github_url),
            ("SEC_CVE_REPOSITORY", &mut config.cve_repository),
        ] {
            if let Ok(value) = std::env::var(name) {
                if value.trim().is_empty() {
                    return Err(IntelligenceServiceError::Configuration(format!(
                        "{name} is empty"
                    )));
                }
                *target = value;
            }
        }
        Ok(config)
    }
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| matches!(value.as_str(), "1" | "true" | "yes"))
}

fn env_u64(name: &str, default: u64) -> Result<u64, IntelligenceServiceError> {
    std::env::var(name)
        .map_or(Ok(default), |value| value.parse::<u64>())
        .map_err(|error| IntelligenceServiceError::Configuration(format!("{name}: {error}")))
}

fn env_secret(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

impl IntelligenceService {
    pub async fn sources(&self) -> StoreResult<Vec<SourceStatus>> {
        self.store.list_intelligence_sources().await
    }

    pub async fn advisories(&self, pagination: Pagination) -> StoreResult<Page<AdvisorySummary>> {
        self.store.list_advisories(pagination).await
    }

    pub async fn advisory(&self, id_or_alias: &str) -> StoreResult<AdvisoryDetail> {
        self.store.advisory(id_or_alias).await
    }

    pub async fn exposures(
        &self,
        organization_id: &str,
        project_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<Exposure>> {
        self.store
            .list_exposures(organization_id, project_id, pagination)
            .await
    }

    pub async fn sync(
        &self,
        source: SourceKind,
        mode: SyncMode,
    ) -> Result<SyncAccepted, IntelligenceServiceError> {
        if self
            .tasks
            .lock()
            .map_err(|_| IntelligenceServiceError::Request("sync task lock poisoned".into()))?
            .contains_key(&source)
        {
            return Err(StoreError::Conflict("source sync is already running".into()).into());
        }
        let Some(lease) = self
            .store
            .begin_intelligence_sync(
                source,
                mode,
                &self.instance_id,
                self.config.lease_duration,
                Utc::now(),
            )
            .await?
        else {
            return Err(StoreError::Conflict("source has a live sync lease".into()).into());
        };
        let accepted = SyncAccepted {
            run_id: lease.run_id.clone(),
            source,
            status: "accepted",
        };
        let service = self.clone();
        let handle = tokio::spawn(async move {
            let _registration = SyncTaskRegistration {
                tasks: service.tasks.clone(),
                source,
            };
            if let Err(error) = service.run_sync(&lease).await {
                tracing::warn!(%source, %error, "intelligence sync failed");
            }
        });
        self.tasks
            .lock()
            .map_err(|_| IntelligenceServiceError::Request("sync task lock poisoned".into()))?
            .insert(source, handle);
        Ok(accepted)
    }

    pub async fn sync_wait(
        &self,
        source: SourceKind,
        mode: SyncMode,
    ) -> Result<SourceStatus, IntelligenceServiceError> {
        let Some(lease) = self
            .store
            .begin_intelligence_sync(
                source,
                mode,
                &self.instance_id,
                self.config.lease_duration,
                Utc::now(),
            )
            .await?
        else {
            return Err(StoreError::Conflict("source has a live sync lease".into()).into());
        };
        self.run_sync(&lease).await?;
        self.sources()
            .await?
            .into_iter()
            .find(|status| status.source == source)
            .ok_or(StoreError::NotFound.into())
    }

    #[tracing::instrument(name = "intelligence.sync", skip_all, fields(source = %lease.source))]
    async fn run_sync(
        &self,
        lease: &IntelligenceSyncLease,
    ) -> Result<(), IntelligenceServiceError> {
        let started = std::time::Instant::now();
        let result = self.execute_connector(lease).await;
        let full_snapshot = matches!(lease.source, SourceKind::CisaKev | SourceKind::Epss);
        let completion = match result {
            Ok(()) => self
                .store
                .finish_intelligence_sync(lease, None, full_snapshot, Utc::now())
                .await
                .map_err(IntelligenceServiceError::from),
            Err(error) => {
                let message = error.to_string();
                self.store
                    .finish_intelligence_sync(lease, Some(&message), false, Utc::now())
                    .await?;
                Err(error)
            }
        };
        crate::Metrics::global().sync_finished(
            lease.source.as_str(),
            if completion.is_ok() {
                "completed"
            } else {
                "failed"
            },
            started.elapsed(),
        );
        completion
    }

    pub async fn run_scheduler(self) {
        if !self.config.auto_sync {
            return;
        }
        let mut interval = tokio::time::interval(self.config.sync_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            for source in self.config.sources.iter().copied() {
                if let Err(error) = self.sync(source, SyncMode::Incremental).await {
                    if !matches!(
                        error,
                        IntelligenceServiceError::Store(StoreError::Conflict(_))
                    ) {
                        tracing::warn!(%source, %error, "failed to schedule intelligence sync");
                    }
                }
            }
        }
    }

    pub async fn refresh_inventory(
        &self,
        organization_id: &str,
        project_id: &str,
        repository_root: &std::path::Path,
        repository_revision: &str,
        actor: &str,
    ) -> Result<InventoryResult, IntelligenceServiceError> {
        let dependencies = danmo_sec_intelligence::inventory_repository(repository_root)?;
        let now = Utc::now();
        let audit = AuditEvent::new(
            organization_id,
            actor,
            "dependency_snapshot.created",
            "project",
            project_id,
            serde_json::json!({"dependencyCount":dependencies.len(),"repositoryRevision":repository_revision}),
            now,
        )?;
        Ok(self
            .store
            .refresh_inventory(
                organization_id,
                project_id,
                repository_revision,
                &dependencies,
                now,
                &audit,
            )
            .await?)
    }
}

struct SyncTaskRegistration {
    tasks: Arc<Mutex<HashMap<SourceKind, tokio::task::JoinHandle<()>>>>,
    source: SourceKind,
}

impl Drop for SyncTaskRegistration {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.remove(&self.source);
        }
    }
}
