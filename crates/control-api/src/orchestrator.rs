use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, Utc};
use danmo_sec_agent::{ReviewOutcome, ReviewRequest, SecurityReviewer};
use danmo_sec_domain::{
    AuditEvent, Confidence, EvidenceLevel, FindingStatus, NewScan, Repository, RepositoryProvider,
    ScanRun, ScanStatus, SecurityAction,
};
use danmo_sec_policy::{AuthorizationRequest, PolicyEngine, ScopeReceipt, Target};
use tokio::task::JoinHandle;

use crate::{
    ClaimedScan, ControlStore, FindingRetest, NewRetest, RetestAccepted, RetestStatus, ScanLease,
    StoreError,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub scans_resumed: usize,
    pub scans_failed: usize,
    pub scans_cancelled: usize,
    pub agent_runs_recovered: usize,
}

#[derive(Debug, Clone)]
pub struct StartScan {
    pub organization_id: String,
    pub engagement_id: String,
    pub goal: String,
    pub idempotency_key: String,
    pub actor: String,
    pub now: DateTime<Utc>,
}

#[derive(Clone)]
pub struct ScanOrchestrator {
    store: Arc<dyn ControlStore>,
    reviewer: Arc<dyn SecurityReviewer>,
    repository_root: PathBuf,
    model_id: String,
    instance_id: String,
    lease_duration: Duration,
    heartbeat_interval: Duration,
    tasks: Arc<Mutex<HashMap<String, JoinHandle<()>>>>,
    cancellations: Arc<Mutex<HashMap<String, tokio_util::sync::CancellationToken>>>,
}

impl std::fmt::Debug for ScanOrchestrator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScanOrchestrator")
            .field("repository_root", &self.repository_root)
            .field("model_id", &self.model_id)
            .field("instance_id", &self.instance_id)
            .finish_non_exhaustive()
    }
}

impl ScanOrchestrator {
    pub fn new(
        store: Arc<dyn ControlStore>,
        reviewer: Arc<dyn SecurityReviewer>,
        repository_root: &Path,
        model_id: String,
    ) -> Result<Self, OrchestratorError> {
        let repository_root = repository_root.canonicalize()?;
        if !repository_root.is_dir() {
            return Err(OrchestratorError::Repository(
                "configured repository root is not a directory".into(),
            ));
        }
        if model_id.trim().is_empty() {
            return Err(OrchestratorError::Repository("model ID is required".into()));
        }
        Ok(Self {
            store,
            reviewer,
            repository_root,
            model_id,
            instance_id: danmo_sec_domain::new_id("control_"),
            lease_duration: Duration::from_secs(15),
            heartbeat_interval: Duration::from_secs(5),
            tasks: Arc::new(Mutex::new(HashMap::new())),
            cancellations: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn with_lease_timing(
        mut self,
        instance_id: impl Into<String>,
        lease_duration: Duration,
        heartbeat_interval: Duration,
    ) -> Result<Self, OrchestratorError> {
        let instance_id = instance_id.into();
        if instance_id.trim().is_empty()
            || lease_duration.is_zero()
            || heartbeat_interval.is_zero()
            || heartbeat_interval >= lease_duration
        {
            return Err(OrchestratorError::InvalidRequest(
                "instance ID and 0 < heartbeat < lease duration are required".into(),
            ));
        }
        self.instance_id = instance_id;
        self.lease_duration = lease_duration;
        self.heartbeat_interval = heartbeat_interval;
        Ok(self)
    }

    pub async fn create_scan(&self, input: StartScan) -> Result<ScanRun, OrchestratorError> {
        let idempotency_key = input.idempotency_key.clone();
        let organization_id = input.organization_id.clone();
        let (scan, audit) = match self.prepare_scan(input).await? {
            ScanPreparation::Existing(scan) => return Ok(scan),
            ScanPreparation::New(scan, audit) => (scan, audit),
        };
        if let Err(error) = self.store.create_scan(&scan, &audit).await {
            if matches!(error, StoreError::Conflict(_)) {
                if let Some(existing) = self
                    .store
                    .scan_by_idempotency_key(&organization_id, &idempotency_key)
                    .await?
                {
                    if existing.engagement_id == scan.engagement_id && existing.goal == scan.goal {
                        return Ok(existing);
                    }
                }
            }
            return Err(error.into());
        }
        self.spawn_execute(scan.organization_id.clone(), scan.id.clone());
        crate::Metrics::global().scan_started();
        Ok(*scan)
    }

    async fn prepare_scan(&self, input: StartScan) -> Result<ScanPreparation, OrchestratorError> {
        if input.goal.trim().is_empty()
            || input.idempotency_key.trim().is_empty()
            || input.idempotency_key.len() > 200
            || input.actor.trim().is_empty()
        {
            return Err(OrchestratorError::InvalidRequest(
                "goal, actor and a bounded idempotency key are required".into(),
            ));
        }
        if let Some(existing) = self
            .store
            .scan_by_idempotency_key(&input.organization_id, &input.idempotency_key)
            .await?
        {
            return if existing.engagement_id == input.engagement_id && existing.goal == input.goal {
                Ok(ScanPreparation::Existing(existing))
            } else {
                Err(OrchestratorError::IdempotencyConflict)
            };
        }
        let context = self
            .store
            .engagement_context(&input.organization_id, &input.engagement_id)
            .await?;
        let receipt = ScopeReceipt::issue(&context.engagement, input.now)?;
        PolicyEngine.authorize(
            &context.engagement,
            &receipt,
            AuthorizationRequest {
                action: SecurityAction::CodeRead,
                target: Target::Repository {
                    repository_id: &context.repository.id,
                    path: ".",
                },
                now: input.now,
                requests_used: 0,
                elapsed: Duration::ZERO,
            },
        )?;
        let repository_root = self.repository_path(&context.repository.relative_path)?;
        let repository_revision = self
            .repository_revision(&context.repository, &repository_root)
            .await?;
        let scan = ScanRun::queue(
            NewScan {
                organization_id: input.organization_id.clone(),
                project_id: context.engagement.project_id,
                engagement_id: context.engagement.id,
                repository_id: context.repository.id,
                scope_hash: receipt.scope_hash,
                repository_revision,
                model_id: self.model_id.clone(),
                skill_version: self.reviewer.skill_manifest().map(|skill| skill.version),
                skill_hash: self.reviewer.skill_manifest().map(|skill| skill.hash),
                idempotency_key: input.idempotency_key.clone(),
                goal: input.goal.clone(),
            },
            input.now,
        )?;
        let audit = scan_audit(&scan, &input.actor, "scan.queued", input.now)?;
        Ok(ScanPreparation::New(Box::new(scan), audit))
    }

    pub async fn create_retest(
        &self,
        organization_id: &str,
        finding_id: &str,
        occurrence_id: Option<&str>,
        idempotency_key: String,
        actor: &str,
        now: DateTime<Utc>,
    ) -> Result<RetestAccepted, OrchestratorError> {
        if let Some(scan) = self
            .store
            .scan_by_idempotency_key(organization_id, &idempotency_key)
            .await?
        {
            let retest = self
                .store
                .retest_for_scan(&scan.id)
                .await?
                .ok_or(StoreError::NotFound)?;
            return Ok(RetestAccepted { scan, retest });
        }
        let finding = self.store.finding(organization_id, finding_id).await?;
        if matches!(
            finding.status,
            FindingStatus::Resolved | FindingStatus::FalsePositive | FindingStatus::AcceptedRisk
        ) {
            return Err(OrchestratorError::InvalidRequest(
                "finding is not eligible for retest".into(),
            ));
        }
        let occurrence = match occurrence_id {
            Some(id) => finding
                .occurrences
                .iter()
                .find(|occurrence| occurrence.id == id),
            None => finding.occurrences.last(),
        }
        .cloned()
        .ok_or(StoreError::NotFound)?;
        let original_scan = self
            .store
            .scan(organization_id, &occurrence.scan_id)
            .await?;
        let goal = format!(
            "Retest Finding {} after remediation. Verify the original {} at {}:{} and its callers. Use current code evidence and do not assume the fix works. Original fingerprint: {}",
            finding.id, finding.rule_id, occurrence.path, occurrence.line, finding.fingerprint
        );
        let preparation = self
            .prepare_scan(StartScan {
                organization_id: organization_id.into(),
                engagement_id: original_scan.engagement_id,
                goal,
                idempotency_key,
                actor: actor.into(),
                now,
            })
            .await?;
        let scan = match preparation {
            ScanPreparation::Existing(scan) => {
                let retest = self
                    .store
                    .retest_for_scan(&scan.id)
                    .await?
                    .ok_or(StoreError::NotFound)?;
                return Ok(RetestAccepted { scan, retest });
            }
            ScanPreparation::New(scan, _) => scan,
        };
        let retest = crate::workflow::new_retest(
            organization_id,
            &finding,
            NewRetest {
                finding_id: finding.id.clone(),
                occurrence_id: occurrence.id,
                scan_id: scan.id.clone(),
                now,
            },
        )?;
        let scan_audit = scan_audit(&scan, actor, "scan.queued", now)?;
        let retest_audit = AuditEvent::new(
            organization_id,
            actor,
            "retest.started",
            "finding_retest",
            &retest.id,
            serde_json::json!({"findingId":finding.id,"scanId":scan.id,"occurrenceId":retest.occurrence_id}),
            now,
        )?;
        self.store
            .create_retest_scan(&scan, &scan_audit, &retest, &retest_audit)
            .await?;
        self.spawn_execute(scan.organization_id.clone(), scan.id.clone());
        crate::Metrics::global().scan_started();
        Ok(RetestAccepted {
            scan: *scan,
            retest,
        })
    }
    fn spawn_execute(&self, organization_id: String, scan_id: String) {
        self.spawn_execute_claimed(organization_id, scan_id, None);
    }

    fn spawn_execute_claimed(
        &self,
        organization_id: String,
        scan_id: String,
        claimed: Option<ClaimedScan>,
    ) {
        let Ok(mut tasks) = self.tasks.lock() else {
            return;
        };
        if tasks.contains_key(&scan_id) {
            return;
        }
        if let Ok(mut cancellations) = self.cancellations.lock() {
            cancellations.entry(scan_id.clone()).or_default();
        }
        let orchestrator = self.clone();
        let task_scan_id = scan_id.clone();
        let handle = tokio::spawn(async move {
            orchestrator
                .execute(&organization_id, &task_scan_id, claimed)
                .await;
        });
        tasks.insert(scan_id, handle);
    }

    async fn execute(&self, organization_id: &str, scan_id: &str, claimed: Option<ClaimedScan>) {
        let _task = TaskRegistration {
            tasks: self.tasks.clone(),
            cancellations: self.cancellations.clone(),
            scan_id: scan_id.into(),
        };
        let claimed = match claimed {
            Some(claimed) => Some(claimed),
            None => match self
                .store
                .claim_scan(
                    organization_id,
                    scan_id,
                    &self.instance_id,
                    self.lease_duration,
                )
                .await
            {
                Ok(claimed) => claimed,
                Err(error) => {
                    tracing::warn!(%scan_id, %error, "failed to claim scan execution lease");
                    None
                }
            },
        };
        let Some(claimed) = claimed else {
            return;
        };
        let started = std::time::Instant::now();
        let result = self.execute_inner(organization_id, scan_id, &claimed).await;
        let status = match &result {
            Err(_) => "failed",
            Ok(()) => self
                .store
                .scan(organization_id, scan_id)
                .await
                .map_or("unknown", |scan| match scan.status {
                    ScanStatus::Completed => "completed",
                    ScanStatus::Cancelled => "cancelled",
                    ScanStatus::Failed => "failed",
                    _ => "active",
                }),
        };
        crate::Metrics::global().scan_finished(status, started.elapsed());
        if let Err(error) = result {
            if matches!(error, OrchestratorError::Store(StoreError::LeaseLost(_))) {
                tracing::warn!(%scan_id, "scan execution stopped after losing its lease");
                return;
            }
            self.finish_error(organization_id, scan_id, &claimed.lease, error.to_string())
                .await;
        }
    }

    #[tracing::instrument(name = "scan.execute", skip_all, fields(scan_id = %scan_id))]
    async fn execute_inner(
        &self,
        organization_id: &str,
        scan_id: &str,
        claimed: &ClaimedScan,
    ) -> Result<(), OrchestratorError> {
        let lease = &claimed.lease;
        let mut scan = claimed.scan.clone();
        match scan.status {
            ScanStatus::Queued => {
                let now = Utc::now();
                scan.start(now)?;
                self.update_scan_state(
                    &scan,
                    lease,
                    &scan_audit(&scan, "danmo-sec-system", "scan.started", now)?,
                    Some(RetestStatus::Running),
                    now,
                )
                .await?;
            }
            ScanStatus::Running | ScanStatus::WaitingApproval => {}
            ScanStatus::Cancelling => {
                let now = Utc::now();
                scan.mark_cancelled(now)?;
                self.update_scan_state(
                    &scan,
                    lease,
                    &scan_audit(&scan, "danmo-sec-system", "scan.cancelled", now)?,
                    Some(RetestStatus::Cancelled),
                    now,
                )
                .await?;
                return Ok(());
            }
            ScanStatus::Completed | ScanStatus::Failed | ScanStatus::Cancelled => return Ok(()),
        }

        let context = self
            .store
            .engagement_context(organization_id, &scan.engagement_id)
            .await?;
        let repository_root = self.repository_path(&context.repository.relative_path)?;
        let cancellation = self
            .cancellations
            .lock()
            .ok()
            .and_then(|tokens| tokens.get(scan_id).cloned())
            .unwrap_or_default();
        let review = self.reviewer.review(ReviewRequest {
            scan_id: scan.id.clone(),
            project_id: scan.project_id.clone(),
            repository_root,
            repository_revision: scan.repository_revision.clone(),
            goal: scan.goal.clone(),
            cancellation: cancellation.clone(),
        });
        tokio::pin!(review);
        let mut heartbeat = tokio::time::interval(self.heartbeat_interval);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        heartbeat.tick().await;
        let outcome = loop {
            tokio::select! {
                outcome = &mut review => break outcome,
                _ = heartbeat.tick() => {
                    if let Err(error) = self.store.renew_scan_lease(
                        organization_id,
                        scan_id,
                        lease,
                        self.lease_duration,
                    ).await {
                        cancellation.cancel();
                        let _ = self.reviewer.cancel(scan_id);
                        return Err(error.into());
                    }
                }
            }
        };

        let mut current = self.store.scan(organization_id, scan_id).await?;
        if matches!(
            current.status,
            ScanStatus::Cancelling | ScanStatus::Cancelled
        ) {
            if current.status == ScanStatus::Cancelling {
                let now = Utc::now();
                current.mark_cancelled(now)?;
                self.update_scan_state(
                    &current,
                    lease,
                    &scan_audit(&current, "danmo-sec-system", "scan.cancelled", now)?,
                    Some(RetestStatus::Cancelled),
                    now,
                )
                .await?;
            }
            return Ok(());
        }
        let outcome = outcome?;
        self.persist_review_outcome(organization_id, scan_id, current, outcome, lease)
            .await
    }

    async fn retest_status_for_outcome(
        &self,
        organization_id: &str,
        outcome: &ReviewOutcome,
        retest: Option<FindingRetest>,
    ) -> Result<Option<RetestStatus>, OrchestratorError> {
        let Some(retest) = retest else {
            return Ok(None);
        };
        let finding = self
            .store
            .finding(organization_id, &retest.finding_id)
            .await?;
        let observed = outcome.candidates.iter().any(|candidate| {
            if candidate.confidence == Confidence::Low
                || candidate.evidence_level != EvidenceLevel::CodeConfirmed
            {
                return false;
            }
            danmo_sec_findings::fingerprint(candidate)
                .is_ok_and(|fingerprint| fingerprint == finding.fingerprint)
        });
        Ok(Some(if observed {
            RetestStatus::StillPresent
        } else {
            RetestStatus::NotObserved
        }))
    }
    async fn update_scan_state(
        &self,
        scan: &ScanRun,
        lease: &ScanLease,
        audit: &AuditEvent,
        retest_status: Option<RetestStatus>,
        now: DateTime<Utc>,
    ) -> Result<(), OrchestratorError> {
        let retest = self.store.retest_for_scan(&scan.id).await?;
        if let Some(retest) = retest {
            let status = retest_status.ok_or_else(|| {
                OrchestratorError::Repository("retest scan is missing its retest status".into())
            })?;
            self.store
                .update_retest_scan(scan, lease, self.lease_duration, audit, status, None, now)
                .await?;
            debug_assert_eq!(retest.scan_id, scan.id);
        } else {
            self.store
                .update_fenced_scan(scan, lease, self.lease_duration, audit)
                .await?;
        }
        Ok(())
    }
    async fn persist_review_outcome(
        &self,
        organization_id: &str,
        scan_id: &str,
        mut current: ScanRun,
        outcome: ReviewOutcome,
        lease: &ScanLease,
    ) -> Result<(), OrchestratorError> {
        let mut accepted = 0usize;
        let mut deferred = 0usize;
        for candidate in &outcome.candidates {
            if candidate.confidence == Confidence::Low
                || candidate.evidence_level != EvidenceLevel::CodeConfirmed
            {
                deferred += 1;
                continue;
            }
            self.store
                .upsert_finding(
                    organization_id,
                    &current.project_id,
                    scan_id,
                    lease,
                    candidate,
                    Utc::now(),
                    &scan_audit(&current, "danmo-sec-agent", "finding.observed", Utc::now())?,
                )
                .await?;
            accepted += 1;
        }
        let summary = format!(
            "{} Findings accepted: {accepted}; deferred: {deferred}; open questions: {}; limitations: {}.",
            outcome.summary,
            outcome.open_questions.len(),
            outcome.limitations.len()
        );
        let now = Utc::now();
        let retest_status = self
            .retest_status_for_outcome(
                organization_id,
                &outcome,
                self.store.retest_for_scan(scan_id).await?,
            )
            .await?;
        current.complete(summary, now)?;
        self.update_scan_state(
            &current,
            lease,
            &scan_audit(&current, "danmo-sec-agent", "scan.completed", now)?,
            retest_status,
            now,
        )
        .await?;
        Ok(())
    }

    async fn finish_error(
        &self,
        organization_id: &str,
        scan_id: &str,
        lease: &ScanLease,
        error: String,
    ) {
        let Ok(mut scan) = self.store.scan(organization_id, scan_id).await else {
            return;
        };
        match scan.status {
            ScanStatus::Cancelling => {
                if scan.mark_cancelled(Utc::now()).is_ok() {
                    let action = if scan.status == ScanStatus::Cancelled {
                        "scan.cancelled"
                    } else {
                        "scan.failed"
                    };
                    if let Ok(audit) = scan_audit(&scan, "danmo-sec-system", action, Utc::now()) {
                        let _ = self
                            .update_scan_state(
                                &scan,
                                lease,
                                &audit,
                                Some(if scan.status == ScanStatus::Cancelled {
                                    RetestStatus::Cancelled
                                } else {
                                    RetestStatus::Failed
                                }),
                                Utc::now(),
                            )
                            .await;
                    }
                }
            }
            ScanStatus::Cancelled | ScanStatus::Completed | ScanStatus::Failed => {}
            ScanStatus::Queued | ScanStatus::Running | ScanStatus::WaitingApproval => {
                if scan.fail(error, Utc::now()).is_ok() {
                    let action = if scan.status == ScanStatus::Cancelled {
                        "scan.cancelled"
                    } else {
                        "scan.failed"
                    };
                    if let Ok(audit) = scan_audit(&scan, "danmo-sec-system", action, Utc::now()) {
                        let _ = self
                            .update_scan_state(
                                &scan,
                                lease,
                                &audit,
                                Some(if scan.status == ScanStatus::Cancelled {
                                    RetestStatus::Cancelled
                                } else {
                                    RetestStatus::Failed
                                }),
                                Utc::now(),
                            )
                            .await;
                    }
                }
            }
        }
    }

    pub async fn cancel_scan(
        &self,
        organization_id: &str,
        scan_id: &str,
        now: DateTime<Utc>,
        actor: &str,
    ) -> Result<ScanRun, OrchestratorError> {
        let mut scan = self.store.scan(organization_id, scan_id).await?;
        let changed = scan.request_cancel(now)?;
        if changed {
            self.store
                .update_scan(
                    &scan,
                    &scan_audit(&scan, actor, "scan.cancel_requested", now)?,
                )
                .await?;
        }
        if let Ok(tokens) = self.cancellations.lock() {
            if let Some(token) = tokens.get(scan_id) {
                token.cancel();
            }
        }
        if scan.status == ScanStatus::Cancelling {
            self.reviewer.cancel(scan_id)?;
        }
        Ok(scan)
    }

    pub async fn wait_for_terminal(
        &self,
        organization_id: &str,
        scan_id: &str,
        timeout: Duration,
    ) -> Result<ScanRun, OrchestratorError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let scan = self.store.scan(organization_id, scan_id).await?;
            if scan.is_terminal() {
                return Ok(scan);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(OrchestratorError::WaitTimeout(scan_id.into()));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn recover(&self) -> Result<RecoveryReport, OrchestratorError> {
        self.recover_at(Utc::now()).await
    }

    #[tracing::instrument(name = "scan.recover", skip_all)]
    pub async fn recover_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<RecoveryReport, OrchestratorError> {
        let mut report = RecoveryReport::default();
        let mut allowed = BTreeSet::new();
        let mut resumable = Vec::new();
        for active in self.store.list_active_scans().await? {
            if self
                .tasks
                .lock()
                .is_ok_and(|tasks| tasks.contains_key(&active.id))
            {
                continue;
            }
            let Some(claimed) = self
                .store
                .claim_scan(
                    &active.organization_id,
                    &active.id,
                    &self.instance_id,
                    self.lease_duration,
                )
                .await?
            else {
                continue;
            };
            let mut scan = claimed.scan.clone();
            if scan.status == ScanStatus::Cancelling {
                scan.mark_cancelled(now)?;
                self.update_scan_state(
                    &scan,
                    &claimed.lease,
                    &scan_audit(&scan, "danmo-sec-system", "scan.cancelled", now)?,
                    Some(RetestStatus::Cancelled),
                    now,
                )
                .await?;
                report.scans_cancelled += 1;
                continue;
            }
            let valid = async {
                let context = self
                    .store
                    .engagement_context(&scan.organization_id, &scan.engagement_id)
                    .await?;
                let receipt = ScopeReceipt::issue(&context.engagement, now)?;
                if receipt.scope_hash != scan.scope_hash {
                    return Err(OrchestratorError::Repository(
                        "engagement scope changed since scan creation".into(),
                    ));
                }
                let repository = self.repository_path(&context.repository.relative_path)?;
                let revision = self
                    .repository_revision(&context.repository, &repository)
                    .await?;
                if revision != scan.repository_revision {
                    return Err(OrchestratorError::Git(
                        "repository HEAD changed since scan creation".into(),
                    ));
                }
                Ok::<(), OrchestratorError>(())
            }
            .await;
            if let Err(error) = valid {
                scan.fail(error.to_string(), now)?;
                self.update_scan_state(
                    &scan,
                    &claimed.lease,
                    &scan_audit(&scan, "danmo-sec-system", "scan.failed", now)?,
                    Some(RetestStatus::Failed),
                    now,
                )
                .await?;
                report.scans_failed += 1;
            } else {
                allowed.insert(scan.id.clone());
                resumable.push(claimed);
            }
        }
        report.agent_runs_recovered = self.reviewer.recover(&allowed).await?;
        for claimed in resumable {
            self.spawn_execute_claimed(
                claimed.scan.organization_id.clone(),
                claimed.scan.id.clone(),
                Some(claimed),
            );
            report.scans_resumed += 1;
        }
        Ok(report)
    }

    #[cfg(test)]
    fn abandon_tasks_for_test(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            for (_, handle) in tasks.drain() {
                handle.abort();
            }
        }
        if let Ok(mut cancellations) = self.cancellations.lock() {
            cancellations.clear();
        }
    }

    async fn repository_revision(
        &self,
        repository: &Repository,
        path: &Path,
    ) -> Result<String, OrchestratorError> {
        match repository.provider {
            RepositoryProvider::Local => git_revision(path).await,
            RepositoryProvider::GitHub => {
                let expected = repository.content_hash.as_deref().ok_or_else(|| {
                    OrchestratorError::Repository("GitHub snapshot has no content hash".into())
                })?;
                crate::github::verify_snapshot(path, expected)
                    .await
                    .map_err(|error| OrchestratorError::Repository(error.to_string()))?;
                repository.source_revision.clone().ok_or_else(|| {
                    OrchestratorError::Repository("GitHub snapshot has no source revision".into())
                })
            }
        }
    }

    pub(crate) fn repository_root(&self) -> &Path {
        &self.repository_root
    }

    pub(crate) fn repository_path(&self, relative: &str) -> Result<PathBuf, OrchestratorError> {
        danmo_sec_domain::validate_relative_path(relative)?;
        let path = self.repository_root.join(relative).canonicalize()?;
        if !path.starts_with(&self.repository_root) || !path.is_dir() {
            return Err(OrchestratorError::Repository(
                "repository escapes the configured root".into(),
            ));
        }
        Ok(path)
    }
}

fn scan_audit(
    scan: &ScanRun,
    actor: &str,
    action: &str,
    now: DateTime<Utc>,
) -> Result<AuditEvent, OrchestratorError> {
    Ok(AuditEvent::new(
        &scan.organization_id,
        actor,
        action,
        "scan",
        &scan.id,
        serde_json::json!({"scanId":scan.id,"status":scan.status,"revision":scan.revision}),
        now,
    )?)
}

enum ScanPreparation {
    Existing(ScanRun),
    New(Box<ScanRun>, AuditEvent),
}

struct TaskRegistration {
    tasks: Arc<Mutex<HashMap<String, JoinHandle<()>>>>,
    cancellations: Arc<Mutex<HashMap<String, tokio_util::sync::CancellationToken>>>,
    scan_id: String,
}
impl Drop for TaskRegistration {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.remove(&self.scan_id);
        }
        if let Ok(mut cancellations) = self.cancellations.lock() {
            cancellations.remove(&self.scan_id);
        }
    }
}

pub(crate) async fn git_revision(repository: &Path) -> Result<String, OrchestratorError> {
    let revision = run_git(repository, &["rev-parse", "--verify", "HEAD"]).await?;
    if !matches!(revision.len(), 40 | 64) || !revision.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(OrchestratorError::Git(
            "git returned an invalid commit ID".into(),
        ));
    }
    let dirty = run_git(repository, &["status", "--porcelain"]).await?;
    if !dirty.is_empty() {
        return Err(OrchestratorError::Git(
            "repository working tree must be clean before scanning".into(),
        ));
    }
    Ok(revision)
}

async fn run_git(repository: &Path, arguments: &[&str]) -> Result<String, OrchestratorError> {
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new("git")
            .arg("-C")
            .arg(repository)
            .args(arguments)
            .output(),
    )
    .await
    .map_err(|_| OrchestratorError::Git("git command timed out".into()))??;
    if !output.status.success() {
        return Err(OrchestratorError::Git(
            String::from_utf8_lossy(&output.stderr).trim().into(),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[derive(Debug, thiserror::Error)]
pub enum OrchestratorError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Agent(#[from] danmo_sec_agent::AgentRunnerError),
    #[error(transparent)]
    Policy(#[from] danmo_sec_policy::PolicyError),
    #[error(transparent)]
    Domain(#[from] danmo_sec_domain::DomainError),
    #[error("invalid scan request: {0}")]
    InvalidRequest(String),
    #[error("idempotency key was already used for a different scan")]
    IdempotencyConflict,
    #[error("repository error: {0}")]
    Repository(String),
    #[error("repository IO: {0}")]
    Io(#[from] std::io::Error),
    #[error("git error: {0}")]
    Git(String),
    #[error("timed out waiting for scan {0}")]
    WaitTimeout(String),
    #[error(transparent)]
    Findings(#[from] danmo_sec_findings::FindingsError),
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use danmo_sec_agent::AgentRunnerError;
    use danmo_sec_domain::{
        Confidence, EngagementScope, Environment, EvidenceLevel, FindingDraft, NewEngagement,
        Project, Repository, Severity,
    };
    use tempfile::TempDir;
    use tokio::sync::Notify;

    use super::*;
    use crate::{memory::MemoryStore, Pagination};

    struct StubReviewer {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl SecurityReviewer for StubReviewer {
        async fn review(&self, _request: ReviewRequest) -> Result<ReviewOutcome, AgentRunnerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ReviewOutcome {
                agent_run_id: "run-stub".into(),
                summary: "Reviewed the committed entry point.".into(),
                candidates: vec![finding()],
                open_questions: vec![],
                limitations: vec!["Static review".into()],
                steps_used: 1,
            })
        }

        fn cancel(&self, _scan_id: &str) -> Result<bool, AgentRunnerError> {
            Ok(false)
        }
    }

    struct BlockingReviewer {
        started: Notify,
    }

    #[async_trait]
    impl SecurityReviewer for BlockingReviewer {
        async fn review(&self, request: ReviewRequest) -> Result<ReviewOutcome, AgentRunnerError> {
            self.started.notify_one();
            request.cancellation.cancelled().await;
            Err(AgentRunnerError::RunFailed("cancelled".into()))
        }

        fn cancel(&self, _scan_id: &str) -> Result<bool, AgentRunnerError> {
            Ok(false)
        }
    }

    fn finding() -> FindingDraft {
        FindingDraft {
            rule_id: "CWE-862".into(),
            title: "Missing authorization".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            evidence_level: EvidenceLevel::CodeConfirmed,
            path: "src/main.rs".into(),
            line: 1,
            evidence: "object ID reaches query without owner".into(),
            prerequisites: "authenticated user".into(),
            impact: "cross-account read".into(),
            remediation: "enforce ownership".into(),
            regression_test: "other owner is rejected".into(),
        }
    }

    fn git(repository: &Path, arguments: &[&str]) {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(repository)
            .args(arguments)
            .status()
            .unwrap();
        assert!(status.success());
    }

    async fn fixture() -> (TempDir, Arc<MemoryStore>, danmo_sec_domain::Engagement) {
        let temp = tempfile::tempdir().unwrap();
        let repository_path = temp.path().join("repo");
        std::fs::create_dir_all(repository_path.join("src")).unwrap();
        std::fs::write(
            repository_path.join("src/main.rs"),
            "fn main() {}
",
        )
        .unwrap();
        git(&repository_path, &["init", "-q"]);
        git(
            &repository_path,
            &["config", "user.email", "test@example.test"],
        );
        git(&repository_path, &["config", "user.name", "Danmo Test"]);
        git(&repository_path, &["add", "."]);
        git(&repository_path, &["commit", "-qm", "fixture"]);
        let store = Arc::new(MemoryStore::default());
        let organization_id = "org-test";
        let project = Project::new(organization_id, "project", Utc::now()).unwrap();
        let repository = Repository::new(&project.id, "repo", "repo", Utc::now()).unwrap();
        let project_audit = AuditEvent::new(
            organization_id,
            "test-operator",
            "project.created",
            "project",
            &project.id,
            serde_json::Value::Null,
            Utc::now(),
        )
        .unwrap();
        store
            .create_project(&project, &repository, &project_audit)
            .await
            .unwrap();
        let engagement = danmo_sec_domain::Engagement::new(
            NewEngagement {
                organization_id: organization_id.into(),
                project_id: project.id,
                repository_id: repository.id,
                name: "review".into(),
                environment: Environment::Testing,
                scope: EngagementScope::passive(),
                authorized_by: "owner@example.test".into(),
                starts_at: Utc::now() - chrono::TimeDelta::minutes(1),
                expires_at: Utc::now() + chrono::TimeDelta::hours(1),
            },
            Utc::now(),
        )
        .unwrap();
        let engagement_audit = AuditEvent::new(
            organization_id,
            "test-operator",
            "engagement.created",
            "engagement",
            &engagement.id,
            serde_json::Value::Null,
            Utc::now(),
        )
        .unwrap();
        store
            .create_engagement(&engagement, &engagement_audit)
            .await
            .unwrap();
        (temp, store, engagement)
    }

    fn start(engagement: &danmo_sec_domain::Engagement, key: &str) -> StartScan {
        StartScan {
            organization_id: engagement.organization_id.clone(),
            engagement_id: engagement.id.clone(),
            goal: "Review authorization".into(),
            idempotency_key: key.into(),
            actor: "test-operator".into(),
            now: Utc::now(),
        }
    }

    #[tokio::test]
    async fn scan_completes_persists_findings_and_replays_idempotently() {
        let (temp, store, engagement) = fixture().await;
        let reviewer = Arc::new(StubReviewer {
            calls: AtomicUsize::new(0),
        });
        let orchestrator = ScanOrchestrator::new(
            store.clone(),
            reviewer.clone(),
            temp.path(),
            "mock-model".into(),
        )
        .unwrap();
        let scan = orchestrator
            .create_scan(start(&engagement, "idem-complete"))
            .await
            .unwrap();
        let completed = orchestrator
            .wait_for_terminal(
                &engagement.organization_id,
                &scan.id,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(completed.status, ScanStatus::Completed);
        assert_eq!(completed.repository_revision.len(), 40);
        assert_eq!(
            store
                .list_findings(
                    &engagement.organization_id,
                    &engagement.project_id,
                    Pagination::new(None, None).unwrap(),
                )
                .await
                .unwrap()
                .items
                .len(),
            1
        );
        let replay = orchestrator
            .create_scan(start(&engagement, "idem-complete"))
            .await
            .unwrap();
        assert_eq!(replay.id, scan.id);
        assert_eq!(reviewer.calls.load(Ordering::SeqCst), 1);
        assert!(matches!(
            orchestrator
                .create_scan(StartScan {
                    goal: "different goal".into(),
                    ..start(&engagement, "idem-complete")
                })
                .await,
            Err(OrchestratorError::IdempotencyConflict)
        ));
    }

    #[tokio::test]
    async fn cancellation_wins_over_late_agent_failure() {
        let (temp, store, engagement) = fixture().await;
        let reviewer = Arc::new(BlockingReviewer {
            started: Notify::new(),
        });
        let orchestrator =
            ScanOrchestrator::new(store, reviewer.clone(), temp.path(), "mock-model".into())
                .unwrap();
        let scan = orchestrator
            .create_scan(start(&engagement, "idem-cancel"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), reviewer.started.notified())
            .await
            .unwrap();
        orchestrator
            .cancel_scan(
                &engagement.organization_id,
                &scan.id,
                Utc::now(),
                "test-operator",
            )
            .await
            .unwrap();
        let cancelled = orchestrator
            .wait_for_terminal(
                &engagement.organization_id,
                &scan.id,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(cancelled.status, ScanStatus::Cancelled);
    }

    #[tokio::test]
    async fn live_lease_prevents_a_second_instance_from_duplicating_execution() {
        let (temp, store, engagement) = fixture().await;
        let blocking = Arc::new(BlockingReviewer {
            started: Notify::new(),
        });
        let first = ScanOrchestrator::new(
            store.clone(),
            blocking.clone(),
            temp.path(),
            "mock-model".into(),
        )
        .unwrap()
        .with_lease_timing(
            "live-instance-a",
            Duration::from_secs(2),
            Duration::from_millis(100),
        )
        .unwrap();
        let scan = first
            .create_scan(start(&engagement, "idem-live-lease"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), blocking.started.notified())
            .await
            .unwrap();

        let second_reviewer = Arc::new(StubReviewer {
            calls: AtomicUsize::new(0),
        });
        let second = ScanOrchestrator::new(
            store.clone(),
            second_reviewer.clone(),
            temp.path(),
            "mock-model".into(),
        )
        .unwrap()
        .with_lease_timing(
            "live-instance-b",
            Duration::from_secs(2),
            Duration::from_millis(100),
        )
        .unwrap();
        let report = second.recover().await.unwrap();
        assert_eq!(report.scans_resumed, 0);
        assert_eq!(second_reviewer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.scan("org-test", &scan.id).await.unwrap().status,
            ScanStatus::Running
        );

        first
            .cancel_scan("org-test", &scan.id, Utc::now(), "test-operator")
            .await
            .unwrap();
        let cancelled = first
            .wait_for_terminal("org-test", &scan.id, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(cancelled.status, ScanStatus::Cancelled);
    }
    #[tokio::test]
    async fn recovery_revalidates_and_resumes_running_scan_without_restarting_it() {
        let (temp, store, engagement) = fixture().await;
        let blocking = Arc::new(BlockingReviewer {
            started: Notify::new(),
        });
        let first = ScanOrchestrator::new(
            store.clone(),
            blocking.clone(),
            temp.path(),
            "mock-model".into(),
        )
        .unwrap()
        .with_lease_timing(
            "recovery-instance-a",
            Duration::from_millis(100),
            Duration::from_millis(20),
        )
        .unwrap();
        let scan = first
            .create_scan(start(&engagement, "idem-recover"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), blocking.started.notified())
            .await
            .unwrap();
        first.abandon_tasks_for_test();
        assert_eq!(
            store.scan("org-test", &scan.id).await.unwrap().status,
            ScanStatus::Running
        );
        tokio::time::sleep(Duration::from_millis(150)).await;

        let second = ScanOrchestrator::new(
            store.clone(),
            Arc::new(StubReviewer {
                calls: AtomicUsize::new(0),
            }),
            temp.path(),
            "mock-model".into(),
        )
        .unwrap();
        let report = second.recover().await.unwrap();
        assert_eq!(report.scans_resumed, 1);
        let completed = second
            .wait_for_terminal("org-test", &scan.id, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(completed.status, ScanStatus::Completed);
        assert_eq!(completed.revision, 3);
    }

    #[tokio::test]
    async fn recovery_fails_expired_engagement_instead_of_resuming_it() {
        let (temp, store, engagement) = fixture().await;
        let blocking = Arc::new(BlockingReviewer {
            started: Notify::new(),
        });
        let first =
            ScanOrchestrator::new(store.clone(), blocking.clone(), temp.path(), "mock".into())
                .unwrap()
                .with_lease_timing(
                    "expired-instance-a",
                    Duration::from_millis(100),
                    Duration::from_millis(20),
                )
                .unwrap();
        let scan = first
            .create_scan(start(&engagement, "idem-expired"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), blocking.started.notified())
            .await
            .unwrap();
        first.abandon_tasks_for_test();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let second = ScanOrchestrator::new(
            store.clone(),
            Arc::new(StubReviewer {
                calls: AtomicUsize::new(0),
            }),
            temp.path(),
            "mock".into(),
        )
        .unwrap();
        let report = second
            .recover_at(Utc::now() + chrono::TimeDelta::hours(2))
            .await
            .unwrap();
        assert_eq!(report.scans_failed, 1);
        assert_eq!(report.scans_resumed, 0);
        assert_eq!(
            store.scan("org-test", &scan.id).await.unwrap().status,
            ScanStatus::Failed
        );
    }

    #[tokio::test]
    async fn dirty_repository_is_not_scanned() {
        let (temp, store, engagement) = fixture().await;
        std::fs::write(
            temp.path().join("repo/src/main.rs"),
            "fn changed() {}
",
        )
        .unwrap();
        let orchestrator = ScanOrchestrator::new(
            store.clone(),
            Arc::new(StubReviewer {
                calls: AtomicUsize::new(0),
            }),
            temp.path(),
            "mock-model".into(),
        )
        .unwrap();
        assert!(matches!(
            orchestrator
                .create_scan(start(&engagement, "idem-dirty"))
                .await,
            Err(OrchestratorError::Git(_))
        ));
        assert!(store
            .scan_by_idempotency_key(&engagement.organization_id, "idem-dirty")
            .await
            .unwrap()
            .is_none());
    }
}
