use std::{collections::BTreeMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use danmo_sec_domain::{
    AuditEvent, Engagement, Finding, FindingDraft, Project, Repository, ScanRun,
};
use danmo_sec_findings::{fingerprint, merge_existing, FindingAggregator, IngestOutcome};
use tokio::sync::Mutex;

use crate::{
    pagination::{make_page, Pagination},
    ClaimedScan, ControlStore, EngagementContext, Page, ProjectView, ScanLease, StoreError,
    StoreResult,
};

#[derive(Debug, Clone)]
struct LeaseState {
    owner: String,
    fencing_token: i64,
    expires_at: DateTime<Utc>,
}

#[derive(Default)]
pub(crate) struct State {
    projects: BTreeMap<String, Project>,
    repositories: BTreeMap<String, Repository>,
    engagements: BTreeMap<String, Engagement>,
    scans: BTreeMap<String, ScanRun>,
    leases: BTreeMap<String, LeaseState>,
    pub(crate) findings: BTreeMap<String, Finding>,
    audit_events: Vec<AuditEvent>,
    next_audit_sequence: i64,
}

impl State {
    fn push_audit(&mut self, event: &AuditEvent) {
        self.next_audit_sequence += 1;
        let mut event = event.clone();
        event.sequence = Some(self.next_audit_sequence);
        self.audit_events.push(event);
    }
}

#[derive(Clone, Default)]
pub(crate) struct MemoryStore {
    pub(crate) state: Arc<Mutex<State>>,
}

#[async_trait]
impl ControlStore for MemoryStore {
    async fn readiness(&self) -> StoreResult<()> {
        Ok(())
    }

    async fn create_project(
        &self,
        project: &Project,
        repository: &Repository,
        audit: &AuditEvent,
    ) -> StoreResult<()> {
        let mut state = self.state.lock().await;
        if state.projects.values().any(|existing| {
            existing.organization_id == project.organization_id && existing.name == project.name
        }) {
            return Err(StoreError::Conflict("duplicate project name".into()));
        }
        state.projects.insert(project.id.clone(), project.clone());
        state
            .repositories
            .insert(repository.id.clone(), repository.clone());
        state.push_audit(audit);
        Ok(())
    }

    async fn project(&self, organization_id: &str, project_id: &str) -> StoreResult<Project> {
        self.state
            .lock()
            .await
            .projects
            .get(project_id)
            .filter(|project| project.organization_id == organization_id)
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn project_repository(
        &self,
        organization_id: &str,
        project_id: &str,
    ) -> StoreResult<Repository> {
        let state = self.state.lock().await;
        if state
            .projects
            .get(project_id)
            .is_none_or(|project| project.organization_id != organization_id)
        {
            return Err(StoreError::NotFound);
        }
        state
            .repositories
            .values()
            .find(|repository| repository.project_id == project_id)
            .cloned()
            .ok_or(StoreError::NotFound)
    }
    async fn list_projects(
        &self,
        organization_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<ProjectView>> {
        let state = self.state.lock().await;
        let mut projects: Vec<_> = state
            .projects
            .values()
            .filter(|project| project.organization_id == organization_id)
            .filter(|project| {
                pagination.cursor.as_ref().is_none_or(|cursor| {
                    (project.created_at, project.id.as_str())
                        < (cursor.timestamp, cursor.id.as_str())
                })
            })
            .cloned()
            .collect();
        projects.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then(right.id.cmp(&left.id))
        });
        let projects = projects
            .into_iter()
            .map(|project| {
                let repository = state
                    .repositories
                    .values()
                    .find(|repository| repository.project_id == project.id)
                    .ok_or(StoreError::NotFound)?;
                Ok(ProjectView::new(project, repository))
            })
            .collect::<StoreResult<Vec<_>>>()?;
        make_page(projects, &pagination, |item| {
            (item.project.created_at, item.project.id.clone())
        })
    }

    async fn create_engagement(
        &self,
        engagement: &Engagement,
        audit: &AuditEvent,
    ) -> StoreResult<()> {
        let mut state = self.state.lock().await;
        let owned = state
            .repositories
            .get(&engagement.repository_id)
            .is_some_and(|repository| {
                repository.project_id == engagement.project_id
                    && state
                        .projects
                        .get(&engagement.project_id)
                        .is_some_and(|project| {
                            project.organization_id == engagement.organization_id
                        })
            });
        if !owned {
            return Err(StoreError::NotFound);
        }
        state
            .engagements
            .insert(engagement.id.clone(), engagement.clone());
        state.push_audit(audit);
        Ok(())
    }

    async fn engagement_context(
        &self,
        organization_id: &str,
        engagement_id: &str,
    ) -> StoreResult<EngagementContext> {
        let state = self.state.lock().await;
        let engagement = state
            .engagements
            .get(engagement_id)
            .filter(|engagement| engagement.organization_id == organization_id)
            .cloned()
            .ok_or(StoreError::NotFound)?;
        let repository = state
            .repositories
            .get(&engagement.repository_id)
            .cloned()
            .ok_or(StoreError::NotFound)?;
        Ok(EngagementContext {
            engagement,
            repository,
        })
    }

    async fn list_scans(
        &self,
        organization_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<ScanRun>> {
        let state = self.state.lock().await;
        let mut scans: Vec<_> = state
            .scans
            .values()
            .filter(|scan| scan.organization_id == organization_id)
            .filter(|scan| {
                pagination.cursor.as_ref().is_none_or(|cursor| {
                    (scan.created_at, scan.id.as_str()) < (cursor.timestamp, cursor.id.as_str())
                })
            })
            .cloned()
            .collect();
        scans.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then(right.id.cmp(&left.id))
        });
        make_page(scans, &pagination, |scan| {
            (scan.created_at, scan.id.clone())
        })
    }

    async fn list_active_scans(&self) -> StoreResult<Vec<ScanRun>> {
        Ok(self
            .state
            .lock()
            .await
            .scans
            .values()
            .filter(|scan| !scan.is_terminal())
            .cloned()
            .collect())
    }

    async fn claim_scan(
        &self,
        organization_id: &str,
        scan_id: &str,
        instance_id: &str,
        lease_for: Duration,
    ) -> StoreResult<Option<ClaimedScan>> {
        if instance_id.trim().is_empty() {
            return Err(StoreError::InvalidInput("instance ID is required".into()));
        }
        let lease_for = chrono::TimeDelta::from_std(lease_for)
            .map_err(|_| StoreError::InvalidInput("invalid scan lease duration".into()))?;
        if lease_for <= chrono::TimeDelta::zero() {
            return Err(StoreError::InvalidInput(
                "scan lease duration must be positive".into(),
            ));
        }
        let mut state = self.state.lock().await;
        let scan = state
            .scans
            .get(scan_id)
            .filter(|scan| scan.organization_id == organization_id)
            .cloned()
            .ok_or(StoreError::NotFound)?;
        let now = Utc::now();
        if scan.is_terminal()
            || state
                .leases
                .get(scan_id)
                .is_some_and(|lease| lease.expires_at > now)
        {
            return Ok(None);
        }
        let fencing_token = state
            .leases
            .get(scan_id)
            .map_or(0, |lease| lease.fencing_token)
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("scan fencing token overflow".into()))?;
        state.leases.insert(
            scan_id.into(),
            LeaseState {
                owner: instance_id.into(),
                fencing_token,
                expires_at: now + lease_for,
            },
        );
        Ok(Some(ClaimedScan {
            scan,
            lease: ScanLease {
                instance_id: instance_id.into(),
                fencing_token,
            },
        }))
    }

    async fn renew_scan_lease(
        &self,
        organization_id: &str,
        scan_id: &str,
        lease: &ScanLease,
        lease_for: Duration,
    ) -> StoreResult<()> {
        let lease_for = chrono::TimeDelta::from_std(lease_for)
            .map_err(|_| StoreError::InvalidInput("invalid scan lease duration".into()))?;
        let mut state = self.state.lock().await;
        let scan = state
            .scans
            .get(scan_id)
            .filter(|scan| scan.organization_id == organization_id)
            .cloned()
            .ok_or(StoreError::NotFound)?;
        let now = Utc::now();
        let current = state
            .leases
            .get_mut(scan_id)
            .filter(|current| {
                current.owner == lease.instance_id
                    && current.fencing_token == lease.fencing_token
                    && current.expires_at > now
            })
            .ok_or_else(|| StoreError::LeaseLost(scan_id.into()))?;
        if scan.is_terminal() {
            return Err(StoreError::LeaseLost(scan_id.into()));
        }
        current.expires_at = now + lease_for;
        Ok(())
    }

    async fn create_scan(&self, scan: &ScanRun, audit: &AuditEvent) -> StoreResult<()> {
        let mut state = self.state.lock().await;
        if state.scans.contains_key(&scan.id)
            || state.scans.values().any(|existing| {
                existing.organization_id == scan.organization_id
                    && existing.idempotency_key == scan.idempotency_key
            })
        {
            return Err(StoreError::Conflict("duplicate scan command".into()));
        }
        state.scans.insert(scan.id.clone(), scan.clone());
        state.push_audit(audit);
        Ok(())
    }

    async fn scan(&self, organization_id: &str, scan_id: &str) -> StoreResult<ScanRun> {
        self.state
            .lock()
            .await
            .scans
            .get(scan_id)
            .filter(|scan| scan.organization_id == organization_id)
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn scan_by_idempotency_key(
        &self,
        organization_id: &str,
        idempotency_key: &str,
    ) -> StoreResult<Option<ScanRun>> {
        Ok(self
            .state
            .lock()
            .await
            .scans
            .values()
            .find(|scan| {
                scan.organization_id == organization_id && scan.idempotency_key == idempotency_key
            })
            .cloned())
    }

    async fn update_scan(&self, scan: &ScanRun, audit: &AuditEvent) -> StoreResult<()> {
        let mut state = self.state.lock().await;
        let current = state
            .scans
            .get(&scan.id)
            .filter(|current| current.organization_id == scan.organization_id)
            .ok_or(StoreError::NotFound)?;
        if current.revision.saturating_add(1) != scan.revision {
            return Err(StoreError::Conflict("stale scan revision".into()));
        }
        state.scans.insert(scan.id.clone(), scan.clone());
        state.push_audit(audit);
        Ok(())
    }

    async fn update_fenced_scan(
        &self,
        scan: &ScanRun,
        lease: &ScanLease,
        lease_for: Duration,
        audit: &AuditEvent,
    ) -> StoreResult<()> {
        let lease_for = chrono::TimeDelta::from_std(lease_for)
            .map_err(|_| StoreError::InvalidInput("invalid scan lease duration".into()))?;
        let mut state = self.state.lock().await;
        let current = state
            .scans
            .get(&scan.id)
            .filter(|current| current.organization_id == scan.organization_id)
            .cloned()
            .ok_or(StoreError::NotFound)?;
        let now = Utc::now();
        let valid_lease = state.leases.get(&scan.id).is_some_and(|current| {
            current.owner == lease.instance_id
                && current.fencing_token == lease.fencing_token
                && current.expires_at > now
        });
        if !valid_lease {
            return Err(StoreError::LeaseLost(scan.id.clone()));
        }
        if current.revision.saturating_add(1) != scan.revision {
            return Err(StoreError::Conflict("stale scan revision".into()));
        }
        if scan.is_terminal() {
            state.leases.remove(&scan.id);
        } else if let Some(current) = state.leases.get_mut(&scan.id) {
            current.expires_at = now + lease_for;
        }
        state.scans.insert(scan.id.clone(), scan.clone());
        state.push_audit(audit);
        Ok(())
    }

    async fn upsert_finding(
        &self,
        organization_id: &str,
        project_id: &str,
        scan_id: &str,
        lease: &ScanLease,
        draft: &FindingDraft,
        now: DateTime<Utc>,
        audit: &AuditEvent,
    ) -> StoreResult<IngestOutcome> {
        let mut state = self.state.lock().await;
        let scan = state
            .scans
            .get(scan_id)
            .filter(|scan| scan.organization_id == organization_id)
            .ok_or(StoreError::NotFound)?;
        if scan.project_id != project_id {
            return Err(StoreError::Conflict(
                "scan does not belong to the finding project".into(),
            ));
        }
        let now_utc = Utc::now();
        let valid_lease = state.leases.get(scan_id).is_some_and(|current| {
            current.owner == lease.instance_id
                && current.fencing_token == lease.fencing_token
                && current.expires_at > now_utc
        });
        if !valid_lease {
            return Err(StoreError::LeaseLost(scan_id.into()));
        }
        let fingerprint = fingerprint(draft)?;
        let key = format!("{organization_id}:{project_id}:{fingerprint}");
        let outcome = if let Some(existing) = state.findings.get(&key) {
            merge_existing(
                existing.clone(),
                organization_id,
                project_id,
                scan_id,
                draft,
                now,
            )?
        } else {
            FindingAggregator::default().ingest(organization_id, project_id, scan_id, draft, now)?
        };
        state.findings.insert(key, outcome.finding.clone());
        state.push_audit(audit);
        Ok(outcome)
    }

    async fn scan_events(
        &self,
        organization_id: &str,
        scan_id: &str,
        after: i64,
        limit: u32,
    ) -> StoreResult<Vec<AuditEvent>> {
        let state = self.state.lock().await;
        let mut events: Vec<_> = state
            .audit_events
            .iter()
            .filter(|event| {
                event.organization_id == organization_id
                    && event.resource_type == "scan"
                    && event.resource_id == scan_id
                    && event.sequence.unwrap_or_default() > after
            })
            .cloned()
            .collect();
        events.sort_by_key(|event| event.sequence);
        events.truncate(limit.clamp(1, 200) as usize);
        Ok(events)
    }

    async fn list_audit_events(
        &self,
        organization_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<AuditEvent>> {
        let state = self.state.lock().await;
        let mut events: Vec<_> = state
            .audit_events
            .iter()
            .filter(|event| event.organization_id == organization_id)
            .filter(|event| {
                pagination.cursor.as_ref().is_none_or(|cursor| {
                    (event.created_at, event.id.as_str()) < (cursor.timestamp, cursor.id.as_str())
                })
            })
            .cloned()
            .collect();
        events.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then(right.id.cmp(&left.id))
        });
        make_page(events, &pagination, |event| {
            (event.created_at, event.id.clone())
        })
    }

    async fn list_findings(
        &self,
        organization_id: &str,
        project_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<Finding>> {
        let state = self.state.lock().await;
        let mut findings: Vec<_> = state
            .findings
            .values()
            .filter(|finding| {
                finding.organization_id == organization_id && finding.project_id == project_id
            })
            .filter(|finding| {
                pagination.cursor.as_ref().is_none_or(|cursor| {
                    (finding.last_seen_at, finding.id.as_str())
                        < (cursor.timestamp, cursor.id.as_str())
                })
            })
            .cloned()
            .collect();
        findings.sort_by(|left, right| {
            right
                .last_seen_at
                .cmp(&left.last_seen_at)
                .then(right.id.cmp(&left.id))
        });
        make_page(findings, &pagination, |finding| {
            (finding.last_seen_at, finding.id.clone())
        })
    }
}
