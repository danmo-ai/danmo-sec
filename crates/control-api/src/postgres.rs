use std::{borrow::Cow, time::Duration};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use danmo_sec_domain::{
    AuditEvent, Engagement, Finding, FindingDraft, Project, Repository, ScanRun,
};
use danmo_sec_findings::{fingerprint, merge_existing, FindingAggregator, IngestOutcome};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use sqlx_core::{query::query, query_scalar::query_scalar, row::Row};
use sqlx_postgres::{PgPool, PgPoolOptions, PgTransaction};

use crate::{
    pagination::{make_page, Pagination},
    ClaimedScan, ControlStore, EngagementContext, Page, ProjectView, ScanLease, StoreError,
    StoreResult,
};

#[derive(Debug, Clone)]
pub struct PostgresStore {
    pub(crate) pool: PgPool,
}

impl PostgresStore {
    pub async fn connect(database_url: &str) -> StoreResult<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(5))
            .connect(database_url)
            .await?;
        let migrator = sqlx_core::migrate::Migrator {
            migrations: Cow::Owned(vec![
                sqlx_core::migrate::Migration::new(
                    1,
                    Cow::Borrowed("initialize tenant-scoped AppSec schema"),
                    sqlx_core::migrate::MigrationType::Simple,
                    Cow::Borrowed(include_str!("../../../migrations/0001_init.sql")),
                    false,
                ),
                sqlx_core::migrate::Migration::new(
                    2,
                    Cow::Borrowed("add ordered audit event sequence"),
                    sqlx_core::migrate::MigrationType::Simple,
                    Cow::Borrowed(include_str!(
                        "../../../migrations/0002_audit_event_sequence.sql"
                    )),
                    false,
                ),
                sqlx_core::migrate::Migration::new(
                    3,
                    Cow::Borrowed("add fenced scan execution leases"),
                    sqlx_core::migrate::MigrationType::Simple,
                    Cow::Borrowed(include_str!(
                        "../../../migrations/0003_scan_execution_leases.sql"
                    )),
                    false,
                ),
                sqlx_core::migrate::Migration::new(
                    4,
                    Cow::Borrowed("add vulnerability intelligence and exposures"),
                    sqlx_core::migrate::MigrationType::Simple,
                    Cow::Borrowed(include_str!(
                        "../../../migrations/0004_vulnerability_intelligence.sql"
                    )),
                    false,
                ),
                sqlx_core::migrate::Migration::new(
                    5,
                    Cow::Borrowed("add finding remediation and retest workflows"),
                    sqlx_core::migrate::MigrationType::Simple,
                    Cow::Borrowed(include_str!(
                        "../../../migrations/0005_finding_workflows.sql"
                    )),
                    false,
                ),
            ]),
            ..sqlx_core::migrate::Migrator::DEFAULT
        };
        migrator.run(&pool).await?;
        Ok(Self { pool })
    }

    #[allow(dead_code)]
    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }
}

pub(crate) fn decode<T: DeserializeOwned>(value: Value) -> StoreResult<T> {
    Ok(serde_json::from_value(value)?)
}

pub(crate) fn enum_text<T: Serialize>(value: &T) -> StoreResult<String> {
    let text = serde_json::to_value(value)?;
    Ok(text
        .as_str()
        .ok_or_else(|| StoreError::Conflict("enum did not serialize as text".into()))?
        .to_owned())
}

pub(crate) fn limit_plus_one(pagination: &Pagination) -> StoreResult<i64> {
    i64::try_from(pagination.limit + 1)
        .map_err(|_| StoreError::InvalidInput("pagination limit overflow".into()))
}

fn revision_to_db(revision: u64) -> StoreResult<i64> {
    i64::try_from(revision)
        .map_err(|_| StoreError::Conflict("scan revision exceeds PostgreSQL bigint".into()))
}

pub(crate) fn lease_micros(lease_for: Duration) -> StoreResult<i64> {
    let micros = i64::try_from(lease_for.as_micros())
        .map_err(|_| StoreError::InvalidInput("scan lease duration overflow".into()))?;
    if micros <= 0 {
        return Err(StoreError::InvalidInput(
            "scan lease duration must be positive".into(),
        ));
    }
    Ok(micros)
}

pub(crate) async fn insert_audit(
    transaction: &mut PgTransaction<'_>,
    event: &AuditEvent,
) -> StoreResult<()> {
    query(
        "INSERT INTO audit_events
         (id, organization_id, actor, action, resource_type, resource_id, data, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&event.id)
    .bind(&event.organization_id)
    .bind(&event.actor)
    .bind(&event.action)
    .bind(&event.resource_type)
    .bind(&event.resource_id)
    .bind(serde_json::to_value(event)?)
    .bind(event.created_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub(crate) fn database(error: sqlx_core::Error) -> StoreError {
    if error
        .as_database_error()
        .is_some_and(sqlx_core::error::DatabaseError::is_unique_violation)
    {
        StoreError::Conflict("unique constraint violated".into())
    } else {
        StoreError::Database(error)
    }
}

#[allow(clippy::too_many_lines)] // The store keeps multi-entity business transactions in one implementation.
#[async_trait]
impl ControlStore for PostgresStore {
    async fn readiness(&self) -> StoreResult<()> {
        tokio::time::timeout(
            Duration::from_secs(2),
            query_scalar::<_, i32>("SELECT 1").fetch_one(&self.pool),
        )
        .await
        .map_err(|_| StoreError::Conflict("database readiness probe timed out".into()))??;
        Ok(())
    }

    async fn create_project(
        &self,
        project: &Project,
        repository: &Repository,
        audit: &AuditEvent,
    ) -> StoreResult<()> {
        project.validate()?;
        repository.validate()?;
        if repository.project_id != project.id {
            return Err(StoreError::Conflict(
                "repository project does not match the project".into(),
            ));
        }
        let mut transaction = self.pool.begin().await?;
        query(
            "INSERT INTO projects (id, organization_id, name, data, created_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&project.id)
        .bind(&project.organization_id)
        .bind(&project.name)
        .bind(serde_json::to_value(project)?)
        .bind(project.created_at)
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
        query(
            "INSERT INTO repositories
             (id, organization_id, project_id, relative_path, data, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&repository.id)
        .bind(&project.organization_id)
        .bind(&repository.project_id)
        .bind(&repository.relative_path)
        .bind(serde_json::to_value(repository)?)
        .bind(repository.created_at)
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
        insert_audit(&mut transaction, audit).await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn project(&self, organization_id: &str, project_id: &str) -> StoreResult<Project> {
        let data = query_scalar::<_, Value>(
            "SELECT data FROM projects WHERE organization_id = $1 AND id = $2",
        )
        .bind(organization_id)
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        decode(data)
    }

    async fn project_repository(
        &self,
        organization_id: &str,
        project_id: &str,
    ) -> StoreResult<Repository> {
        let data = query_scalar::<_, Value>(
            "SELECT data FROM repositories WHERE organization_id = $1 AND project_id = $2",
        )
        .bind(organization_id)
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        decode(data)
    }

    async fn list_projects(
        &self,
        organization_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<ProjectView>> {
        let rows = query(
            "SELECT p.data AS project_data, r.data AS repository_data
             FROM projects p JOIN repositories r
               ON r.project_id = p.id AND r.organization_id = p.organization_id
             WHERE p.organization_id = $1
               AND ($2::timestamptz IS NULL OR (p.created_at, p.id) < ($2, $3))
             ORDER BY p.created_at DESC, p.id DESC LIMIT $4",
        )
        .bind(organization_id)
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.timestamp))
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.id.clone()))
        .bind(limit_plus_one(&pagination)?)
        .fetch_all(&self.pool)
        .await?;
        let projects = rows
            .into_iter()
            .map(|row| {
                let project: Project = decode(row.try_get("project_data")?)?;
                let repository: Repository = decode(row.try_get("repository_data")?)?;
                Ok(ProjectView::new(project, &repository))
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
        engagement.validate(engagement.created_at)?;
        let mut transaction = self.pool.begin().await?;
        let repository_owner = query_scalar::<_, String>(
            "SELECT r.organization_id
             FROM repositories r
             JOIN projects p ON p.id = r.project_id AND p.organization_id = r.organization_id
             WHERE r.id = $1 AND r.project_id = $2 AND p.id = $2
               AND r.organization_id = $3",
        )
        .bind(&engagement.repository_id)
        .bind(&engagement.project_id)
        .bind(&engagement.organization_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if repository_owner.is_none() {
            return Err(StoreError::NotFound);
        }
        query(
            "INSERT INTO engagements
             (id, organization_id, project_id, repository_id, environment,
              expires_at, revoked_at, data, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&engagement.id)
        .bind(&engagement.organization_id)
        .bind(&engagement.project_id)
        .bind(&engagement.repository_id)
        .bind(enum_text(&engagement.environment)?)
        .bind(engagement.expires_at)
        .bind(engagement.revoked_at)
        .bind(serde_json::to_value(engagement)?)
        .bind(engagement.created_at)
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
        insert_audit(&mut transaction, audit).await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn engagement_context(
        &self,
        organization_id: &str,
        engagement_id: &str,
    ) -> StoreResult<EngagementContext> {
        let row = query(
            "SELECT e.data AS engagement_data, r.data AS repository_data
             FROM engagements e
             JOIN repositories r
               ON r.id = e.repository_id AND r.project_id = e.project_id
              AND r.organization_id = e.organization_id
             WHERE e.organization_id = $1 AND e.id = $2",
        )
        .bind(organization_id)
        .bind(engagement_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        Ok(EngagementContext {
            engagement: decode(row.try_get("engagement_data")?)?,
            repository: decode(row.try_get("repository_data")?)?,
        })
    }

    async fn list_scans(
        &self,
        organization_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<ScanRun>> {
        let rows = query_scalar::<_, Value>(
            "SELECT data FROM scans
             WHERE organization_id = $1
               AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3))
             ORDER BY created_at DESC, id DESC LIMIT $4",
        )
        .bind(organization_id)
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.timestamp))
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.id.clone()))
        .bind(limit_plus_one(&pagination)?)
        .fetch_all(&self.pool)
        .await?;
        let scans = rows
            .into_iter()
            .map(decode)
            .collect::<StoreResult<Vec<_>>>()?;
        make_page(scans, &pagination, |scan| {
            (scan.created_at, scan.id.clone())
        })
    }

    async fn list_active_scans(&self) -> StoreResult<Vec<ScanRun>> {
        let rows = query_scalar::<_, Value>(
            "SELECT data FROM scans
             WHERE status IN ('queued', 'running', 'waiting_approval', 'cancelling')
             ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(decode).collect()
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
        let lease_micros = lease_micros(lease_for)?;
        let mut transaction = self.pool.begin().await?;
        let row = query(
            "SELECT data, execution_fencing_token,
                    COALESCE(execution_lease_expires_at > now(), false) AS lease_live
             FROM scans
             WHERE organization_id = $1 AND id = $2
             FOR UPDATE",
        )
        .bind(organization_id)
        .bind(scan_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(StoreError::NotFound)?;
        let scan: ScanRun = decode(row.try_get("data")?)?;
        if scan.is_terminal() || row.try_get::<bool, _>("lease_live")? {
            return Ok(None);
        }
        let fencing_token = row
            .try_get::<i64, _>("execution_fencing_token")?
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("scan fencing token overflow".into()))?;
        query(
            "UPDATE scans
             SET execution_owner = $3, execution_fencing_token = $4,
                 execution_lease_expires_at = now() + $5 * interval '1 microsecond'
             WHERE organization_id = $1 AND id = $2",
        )
        .bind(organization_id)
        .bind(scan_id)
        .bind(instance_id)
        .bind(fencing_token)
        .bind(lease_micros)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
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
        let result = query(
            "UPDATE scans
             SET execution_lease_expires_at = now() + $5 * interval '1 microsecond'
             WHERE organization_id = $1 AND id = $2 AND execution_owner = $3
               AND execution_fencing_token = $4 AND execution_lease_expires_at > now()
               AND status IN ('queued', 'running', 'waiting_approval', 'cancelling')",
        )
        .bind(organization_id)
        .bind(scan_id)
        .bind(&lease.instance_id)
        .bind(lease.fencing_token)
        .bind(lease_micros(lease_for)?)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 1 {
            return Ok(());
        }
        let exists =
            query_scalar::<_, i32>("SELECT 1 FROM scans WHERE organization_id = $1 AND id = $2")
                .bind(organization_id)
                .bind(scan_id)
                .fetch_optional(&self.pool)
                .await?;
        if exists.is_none() {
            Err(StoreError::NotFound)
        } else {
            Err(StoreError::LeaseLost(scan_id.into()))
        }
    }

    async fn create_scan(&self, scan: &ScanRun, audit: &AuditEvent) -> StoreResult<()> {
        if scan.revision != 1 {
            return Err(StoreError::Conflict("new scan revision must be one".into()));
        }
        let mut transaction = self.pool.begin().await?;
        let owner = query_scalar::<_, String>(
            "SELECT organization_id FROM engagements
             WHERE id = $1 AND organization_id = $2 AND project_id = $3 AND repository_id = $4",
        )
        .bind(&scan.engagement_id)
        .bind(&scan.organization_id)
        .bind(&scan.project_id)
        .bind(&scan.repository_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if owner.is_none() {
            return Err(StoreError::NotFound);
        }
        query(
            "INSERT INTO scans
             (id, organization_id, project_id, engagement_id, repository_id,
              status, revision, scope_hash, idempotency_key, data, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(&scan.id)
        .bind(&scan.organization_id)
        .bind(&scan.project_id)
        .bind(&scan.engagement_id)
        .bind(&scan.repository_id)
        .bind(enum_text(&scan.status)?)
        .bind(revision_to_db(scan.revision)?)
        .bind(&scan.scope_hash)
        .bind(&scan.idempotency_key)
        .bind(serde_json::to_value(scan)?)
        .bind(scan.created_at)
        .bind(scan.updated_at)
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
        insert_audit(&mut transaction, audit).await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn scan(&self, organization_id: &str, scan_id: &str) -> StoreResult<ScanRun> {
        let data = query_scalar::<_, Value>(
            "SELECT data FROM scans WHERE organization_id = $1 AND id = $2",
        )
        .bind(organization_id)
        .bind(scan_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        decode(data)
    }

    async fn scan_by_idempotency_key(
        &self,
        organization_id: &str,
        idempotency_key: &str,
    ) -> StoreResult<Option<ScanRun>> {
        let data = query_scalar::<_, Value>(
            "SELECT data FROM scans WHERE organization_id = $1 AND idempotency_key = $2",
        )
        .bind(organization_id)
        .bind(idempotency_key)
        .fetch_optional(&self.pool)
        .await?;
        data.map(decode).transpose()
    }

    async fn update_scan(&self, scan: &ScanRun, audit: &AuditEvent) -> StoreResult<()> {
        let previous_revision = scan
            .revision
            .checked_sub(1)
            .ok_or_else(|| StoreError::Conflict("invalid scan revision zero".into()))?;
        let mut transaction = self.pool.begin().await?;
        let result = query(
            "UPDATE scans SET status = $3, revision = $4, data = $5, updated_at = $6
             WHERE id = $1 AND organization_id = $2 AND revision = $7",
        )
        .bind(&scan.id)
        .bind(&scan.organization_id)
        .bind(enum_text(&scan.status)?)
        .bind(revision_to_db(scan.revision)?)
        .bind(serde_json::to_value(scan)?)
        .bind(scan.updated_at)
        .bind(revision_to_db(previous_revision)?)
        .execute(&mut *transaction)
        .await?;
        if result.rows_affected() == 1 {
            insert_audit(&mut transaction, audit).await?;
            transaction.commit().await?;
            return Ok(());
        }
        drop(transaction);
        let exists =
            query_scalar::<_, i32>("SELECT 1 FROM scans WHERE id = $1 AND organization_id = $2")
                .bind(&scan.id)
                .bind(&scan.organization_id)
                .fetch_optional(&self.pool)
                .await?;
        if exists.is_none() {
            Err(StoreError::NotFound)
        } else {
            Err(StoreError::Conflict("stale scan revision".into()))
        }
    }

    async fn update_fenced_scan(
        &self,
        scan: &ScanRun,
        lease: &ScanLease,
        lease_for: Duration,
        audit: &AuditEvent,
    ) -> StoreResult<()> {
        let previous_revision = scan
            .revision
            .checked_sub(1)
            .ok_or_else(|| StoreError::Conflict("invalid scan revision zero".into()))?;
        let previous_revision = revision_to_db(previous_revision)?;
        let mut transaction = self.pool.begin().await?;
        let result = query(
            "UPDATE scans SET status = $3, revision = $4, data = $5, updated_at = $6,
                 execution_owner = CASE WHEN $11 THEN NULL ELSE execution_owner END,
                 execution_lease_expires_at = CASE WHEN $11 THEN NULL
                     ELSE now() + $10 * interval '1 microsecond' END
             WHERE id = $1 AND organization_id = $2 AND revision = $7
               AND execution_owner = $8 AND execution_fencing_token = $9
               AND execution_lease_expires_at > now()",
        )
        .bind(&scan.id)
        .bind(&scan.organization_id)
        .bind(enum_text(&scan.status)?)
        .bind(revision_to_db(scan.revision)?)
        .bind(serde_json::to_value(scan)?)
        .bind(scan.updated_at)
        .bind(previous_revision)
        .bind(&lease.instance_id)
        .bind(lease.fencing_token)
        .bind(lease_micros(lease_for)?)
        .bind(scan.is_terminal())
        .execute(&mut *transaction)
        .await?;
        if result.rows_affected() == 1 {
            insert_audit(&mut transaction, audit).await?;
            transaction.commit().await?;
            return Ok(());
        }
        drop(transaction);
        let row = query(
            "SELECT revision, execution_owner, execution_fencing_token,
                    COALESCE(execution_lease_expires_at > now(), false) AS lease_live
             FROM scans WHERE organization_id = $1 AND id = $2",
        )
        .bind(&scan.organization_id)
        .bind(&scan.id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        let fence_matches = row.try_get::<Option<String>, _>("execution_owner")?
            == Some(lease.instance_id.clone())
            && row.try_get::<i64, _>("execution_fencing_token")? == lease.fencing_token
            && row.try_get::<bool, _>("lease_live")?;
        if !fence_matches {
            return Err(StoreError::LeaseLost(scan.id.clone()));
        }
        if row.try_get::<i64, _>("revision")? != previous_revision {
            return Err(StoreError::Conflict("stale scan revision".into()));
        }
        Err(StoreError::LeaseLost(scan.id.clone()))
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
        draft.validate()?;
        let fingerprint = fingerprint(draft)?;
        let lock_key = format!("{organization_id}:{project_id}:{fingerprint}");
        let mut transaction = self.pool.begin().await?;
        let scan_row = query(
            "SELECT project_id, execution_owner, execution_fencing_token,
                    COALESCE(execution_lease_expires_at > now(), false) AS lease_live
             FROM scans WHERE organization_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(organization_id)
        .bind(scan_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(StoreError::NotFound)?;
        let lease_matches = scan_row.try_get::<Option<String>, _>("execution_owner")?
            == Some(lease.instance_id.clone())
            && scan_row.try_get::<i64, _>("execution_fencing_token")? == lease.fencing_token
            && scan_row.try_get::<bool, _>("lease_live")?;
        if !lease_matches {
            return Err(StoreError::LeaseLost(scan_id.into()));
        }
        if scan_row.try_get::<String, _>("project_id")? != project_id {
            return Err(StoreError::Conflict(
                "scan does not belong to the finding project".into(),
            ));
        }
        query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(lock_key)
            .execute(&mut *transaction)
            .await?;
        let existing = query_scalar::<_, Value>(
            "SELECT data FROM findings
             WHERE organization_id = $1 AND project_id = $2 AND fingerprint = $3
             FOR UPDATE",
        )
        .bind(organization_id)
        .bind(project_id)
        .bind(&fingerprint)
        .fetch_optional(&mut *transaction)
        .await?;
        let outcome = if let Some(value) = existing {
            merge_existing(
                decode(value)?,
                organization_id,
                project_id,
                scan_id,
                draft,
                now,
            )?
        } else {
            let mut aggregator = FindingAggregator::default();
            aggregator.ingest(organization_id, project_id, scan_id, draft, now)?
        };
        let finding = &outcome.finding;
        if outcome.created {
            query(
                "INSERT INTO findings
                 (id, organization_id, project_id, fingerprint, rule_id, severity,
                  confidence, evidence_level, status, data, first_seen_at, last_seen_at,
                  revision, assignee, resolution_note, risk_expires_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                         $13, $14, $15, $16, $17)",
            )
            .bind(&finding.id)
            .bind(organization_id)
            .bind(project_id)
            .bind(&finding.fingerprint)
            .bind(&finding.rule_id)
            .bind(enum_text(&finding.severity)?)
            .bind(enum_text(&finding.confidence)?)
            .bind(enum_text(&finding.evidence_level)?)
            .bind(enum_text(&finding.status)?)
            .bind(serde_json::to_value(finding)?)
            .bind(finding.first_seen_at)
            .bind(finding.last_seen_at)
            .bind(revision_to_db(finding.revision)?)
            .bind(&finding.assignee)
            .bind(&finding.resolution_note)
            .bind(finding.risk_expires_at)
            .bind(finding.updated_at)
            .execute(&mut *transaction)
            .await
            .map_err(database)?;
        } else {
            query(
                "UPDATE findings SET severity = $4, confidence = $5, evidence_level = $6,
                 status = $7, data = $8, last_seen_at = $9, revision = $10,
                 assignee = $11, resolution_note = $12, risk_expires_at = $13, updated_at = $14
                 WHERE organization_id = $1 AND project_id = $2 AND fingerprint = $3",
            )
            .bind(organization_id)
            .bind(project_id)
            .bind(&finding.fingerprint)
            .bind(enum_text(&finding.severity)?)
            .bind(enum_text(&finding.confidence)?)
            .bind(enum_text(&finding.evidence_level)?)
            .bind(enum_text(&finding.status)?)
            .bind(serde_json::to_value(finding)?)
            .bind(finding.last_seen_at)
            .bind(revision_to_db(finding.revision)?)
            .bind(&finding.assignee)
            .bind(&finding.resolution_note)
            .bind(finding.risk_expires_at)
            .bind(finding.updated_at)
            .execute(&mut *transaction)
            .await?;
        }
        insert_audit(&mut transaction, audit).await?;
        transaction.commit().await?;
        Ok(outcome)
    }

    async fn scan_events(
        &self,
        organization_id: &str,
        scan_id: &str,
        after: i64,
        limit: u32,
    ) -> StoreResult<Vec<AuditEvent>> {
        let rows = query(
            "SELECT sequence, data FROM audit_events
             WHERE organization_id = $1 AND resource_type = 'scan' AND resource_id = $2
               AND sequence > $3 ORDER BY sequence LIMIT $4",
        )
        .bind(organization_id)
        .bind(scan_id)
        .bind(after)
        .bind(i64::from(limit.clamp(1, 200)))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                let sequence = row.try_get::<i64, _>("sequence")?;
                let mut event: AuditEvent = decode(row.try_get("data")?)?;
                event.sequence = Some(sequence);
                Ok(event)
            })
            .collect()
    }

    async fn list_audit_events(
        &self,
        organization_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<AuditEvent>> {
        let rows = query_scalar::<_, Value>(
            "SELECT data FROM audit_events
             WHERE organization_id = $1
               AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3))
             ORDER BY created_at DESC, id DESC LIMIT $4",
        )
        .bind(organization_id)
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.timestamp))
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.id.clone()))
        .bind(limit_plus_one(&pagination)?)
        .fetch_all(&self.pool)
        .await?;
        let events = rows
            .into_iter()
            .map(decode)
            .collect::<StoreResult<Vec<_>>>()?;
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
        let rows = query_scalar::<_, Value>(
            "SELECT data FROM findings
             WHERE organization_id = $1 AND project_id = $2
               AND ($3::timestamptz IS NULL OR (last_seen_at, id) < ($3, $4))
             ORDER BY last_seen_at DESC, id DESC LIMIT $5",
        )
        .bind(organization_id)
        .bind(project_id)
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.timestamp))
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.id.clone()))
        .bind(limit_plus_one(&pagination)?)
        .fetch_all(&self.pool)
        .await?;
        let findings = rows
            .into_iter()
            .map(decode)
            .collect::<StoreResult<Vec<_>>>()?;
        make_page(findings, &pagination, |finding| {
            (finding.last_seen_at, finding.id.clone())
        })
    }
}
