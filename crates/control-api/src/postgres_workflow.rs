use async_trait::async_trait;
use chrono::{DateTime, Utc};
use danmo_sec_domain::{AuditEvent, Finding, FindingStatus, ScanRun};
use serde_json::Value;
use sqlx_core::{query::query, query_scalar::query_scalar};
use sqlx_postgres::PgTransaction;

use super::postgres::{database, decode, enum_text, insert_audit, lease_micros, limit_plus_one};
use crate::{
    pagination::make_page, FindingRemediation, FindingRetest, Page, Pagination, PostgresStore,
    RetestStatus, ScanLease, StoreError, StoreResult, TriageFinding, WorkflowStore,
};

#[async_trait]
impl WorkflowStore for PostgresStore {
    async fn finding(&self, organization_id: &str, finding_id: &str) -> StoreResult<Finding> {
        let data = query_scalar::<_, Value>(
            "SELECT data FROM findings WHERE organization_id = $1 AND id = $2",
        )
        .bind(organization_id)
        .bind(finding_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        decode(data)
    }

    async fn triage_finding(
        &self,
        finding: &Finding,
        input: TriageFinding,
        audit: &AuditEvent,
    ) -> StoreResult<Finding> {
        let mut transaction = self.pool.begin().await?;
        let mut current =
            locked_finding(&mut transaction, &finding.organization_id, &finding.id).await?;
        if current.revision != finding.revision {
            return Err(StoreError::Conflict("stale finding revision".into()));
        }
        let changed = current.triage(
            input.status,
            input.assignee,
            input.note,
            input.risk_expires_at,
            Utc::now(),
        )?;
        if changed {
            update_finding(&mut transaction, &current).await?;
            insert_audit(&mut transaction, audit).await?;
        }
        transaction.commit().await?;
        Ok(current)
    }

    async fn link_remediation(
        &self,
        remediation: &FindingRemediation,
        audit: &AuditEvent,
    ) -> StoreResult<FindingRemediation> {
        let mut transaction = self.pool.begin().await?;
        let mut finding = locked_finding(
            &mut transaction,
            &remediation.organization_id,
            &remediation.finding_id,
        )
        .await?;
        if matches!(
            finding.status,
            FindingStatus::Resolved | FindingStatus::FalsePositive | FindingStatus::AcceptedRisk
        ) {
            return Err(StoreError::Conflict(
                "finding is not awaiting remediation".into(),
            ));
        }
        query(
            "INSERT INTO finding_remediations
             (id, organization_id, project_id, finding_id, kind, external_ref, url, status, data, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
             ON CONFLICT (finding_id, kind, external_ref) DO UPDATE SET
                url = EXCLUDED.url, status = EXCLUDED.status, updated_at = EXCLUDED.updated_at, data = EXCLUDED.data",
        )
        .bind(&remediation.id)
        .bind(&remediation.organization_id)
        .bind(&remediation.project_id)
        .bind(&remediation.finding_id)
        .bind(enum_text(&remediation.kind)?)
        .bind(&remediation.external_ref)
        .bind(&remediation.url)
        .bind(enum_text(&remediation.status)?)
        .bind(serde_json::to_value(remediation)?)
        .bind(remediation.created_at)
        .bind(remediation.updated_at)
        .execute(&mut *transaction)
        .await?;
        let changed = finding.triage(
            FindingStatus::FixReady,
            finding.assignee.clone(),
            finding.resolution_note.clone(),
            finding.risk_expires_at,
            remediation.updated_at,
        )?;
        if changed {
            update_finding(&mut transaction, &finding).await?;
        }
        insert_audit(&mut transaction, audit).await?;
        transaction.commit().await?;
        Ok(remediation.clone())
    }

    async fn list_remediations(
        &self,
        organization_id: &str,
        finding_id: &str,
    ) -> StoreResult<Vec<FindingRemediation>> {
        query_scalar::<_, Value>(
            "SELECT data FROM finding_remediations WHERE organization_id = $1 AND finding_id = $2
             ORDER BY created_at DESC, id DESC LIMIT 100",
        )
        .bind(organization_id)
        .bind(finding_id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(decode)
        .collect()
    }

    async fn create_retest_scan(
        &self,
        scan: &ScanRun,
        scan_audit: &AuditEvent,
        retest: &FindingRetest,
        retest_audit: &AuditEvent,
    ) -> StoreResult<()> {
        if scan.revision != 1 || retest.revision != 1 || scan.id != retest.scan_id {
            return Err(StoreError::Conflict(
                "invalid retest scan revision or link".into(),
            ));
        }
        let mut transaction = self.pool.begin().await?;
        locked_finding(
            &mut transaction,
            &retest.organization_id,
            &retest.finding_id,
        )
        .await?;
        query(
            "INSERT INTO scans
             (id, organization_id, project_id, engagement_id, repository_id,
              status, revision, scope_hash, idempotency_key, data, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(&scan.id)
        .bind(&scan.organization_id)
        .bind(&scan.project_id)
        .bind(&scan.engagement_id)
        .bind(&scan.repository_id)
        .bind(enum_text(&scan.status)?)
        .bind(1_i64)
        .bind(&scan.scope_hash)
        .bind(&scan.idempotency_key)
        .bind(serde_json::to_value(scan)?)
        .bind(scan.created_at)
        .bind(scan.updated_at)
        .execute(&mut *transaction)
        .await
        .map_err(database)?;
        insert_audit(&mut transaction, scan_audit).await?;
        query(
            "INSERT INTO finding_retests
             (id, organization_id, project_id, finding_id, occurrence_id, scan_id, status, revision, evidence, data, created_at, updated_at, completed_at)
             VALUES ($1,$2,$3,$4,$5,$6,'pending',1,NULL,$7,$8,$9,NULL)",
        )
        .bind(&retest.id)
        .bind(&retest.organization_id)
        .bind(&retest.project_id)
        .bind(&retest.finding_id)
        .bind(&retest.occurrence_id)
        .bind(&retest.scan_id)
        .bind(serde_json::to_value(retest)?)
        .bind(retest.created_at)
        .bind(retest.updated_at)
        .execute(&mut *transaction)
        .await?;
        insert_audit(&mut transaction, retest_audit).await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn retest_for_scan(&self, scan_id: &str) -> StoreResult<Option<FindingRetest>> {
        query_scalar::<_, Value>("SELECT data FROM finding_retests WHERE scan_id = $1")
            .bind(scan_id)
            .fetch_optional(&self.pool)
            .await?
            .map(decode)
            .transpose()
    }

    async fn finding_retest(
        &self,
        organization_id: &str,
        retest_id: &str,
    ) -> StoreResult<FindingRetest> {
        let value = query_scalar::<_, Value>(
            "SELECT data FROM finding_retests WHERE organization_id=$1 AND id=$2",
        )
        .bind(organization_id)
        .bind(retest_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        decode(value)
    }

    async fn list_retests(
        &self,
        organization_id: &str,
        finding_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<FindingRetest>> {
        let rows = query_scalar::<_, Value>(
            "SELECT data FROM finding_retests WHERE organization_id = $1 AND finding_id = $2
               AND ($3::timestamptz IS NULL OR (created_at, id) < ($3, $4))
             ORDER BY created_at DESC, id DESC LIMIT $5",
        )
        .bind(organization_id)
        .bind(finding_id)
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.timestamp))
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.id.clone()))
        .bind(limit_plus_one(&pagination)?)
        .fetch_all(&self.pool)
        .await?;
        let retests = rows
            .into_iter()
            .map(decode)
            .collect::<StoreResult<Vec<_>>>()?;
        make_page(retests, &pagination, |retest| {
            (retest.created_at, retest.id.clone())
        })
    }

    async fn update_retest_scan(
        &self,
        scan: &ScanRun,
        lease: &ScanLease,
        lease_for: std::time::Duration,
        scan_audit: &AuditEvent,
        retest_status: RetestStatus,
        evidence: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<FindingRetest>> {
        let previous_revision = scan.revision.saturating_sub(1);
        let mut transaction = self.pool.begin().await?;
        let result = query(
            "UPDATE scans SET status=$3,revision=$4,data=$5,updated_at=$6,
                execution_owner=CASE WHEN $11 THEN NULL ELSE execution_owner END,
                execution_lease_expires_at=CASE WHEN $11 THEN NULL ELSE now()+$10*interval '1 microsecond' END
             WHERE id=$1 AND organization_id=$2 AND revision=$7 AND execution_owner=$8
               AND execution_fencing_token=$9 AND execution_lease_expires_at>now()",
        )
        .bind(&scan.id)
        .bind(&scan.organization_id)
        .bind(enum_text(&scan.status)?)
        .bind(i64::try_from(scan.revision).unwrap_or(i64::MAX))
        .bind(serde_json::to_value(scan)?)
        .bind(scan.updated_at)
        .bind(i64::try_from(previous_revision).unwrap_or(i64::MAX))
        .bind(&lease.instance_id)
        .bind(lease.fencing_token)
        .bind(lease_micros(lease_for)?)
        .bind(scan.is_terminal())
        .execute(&mut *transaction)
        .await?;
        if result.rows_affected() != 1 {
            return Err(StoreError::LeaseLost(scan.id.clone()));
        }
        insert_audit(&mut transaction, scan_audit).await?;
        let existing = query_scalar::<_, Value>(
            "SELECT data FROM finding_retests WHERE scan_id=$1 FOR UPDATE",
        )
        .bind(&scan.id)
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(value) = existing else {
            transaction.commit().await?;
            return Ok(None);
        };
        let mut retest: FindingRetest = decode(value)?;
        if !matches!(retest_status, RetestStatus::ConfirmedResolved) {
            let changed = retest.status != retest_status || retest.evidence.as_deref() != evidence;
            if changed {
                retest.status = retest_status;
                retest.revision = retest
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Conflict("retest revision overflow".into()))?;
                retest.evidence = evidence.map(str::to_owned);
                retest.updated_at = now;
                if matches!(
                    retest_status,
                    RetestStatus::NotObserved
                        | RetestStatus::StillPresent
                        | RetestStatus::Failed
                        | RetestStatus::Cancelled
                ) {
                    retest.completed_at = Some(now);
                } else {
                    retest.completed_at = None;
                }
            }
            if changed {
                update_retest(&mut transaction, &retest).await?;
            }
            if changed && retest_status == RetestStatus::StillPresent {
                let mut finding = locked_finding(
                    &mut transaction,
                    &retest.organization_id,
                    &retest.finding_id,
                )
                .await?;
                if finding.status != FindingStatus::Open {
                    finding.status = FindingStatus::Open;
                    finding.revision = finding
                        .revision
                        .checked_add(1)
                        .ok_or_else(|| StoreError::Conflict("finding revision overflow".into()))?;
                    finding.resolution_note = None;
                    finding.risk_expires_at = None;
                    finding.updated_at = now;
                    update_finding(&mut transaction, &finding).await?;
                }
            }
            if changed {
                let audit = AuditEvent::new(
                    &retest.organization_id,
                    "danmo-sec-system",
                    format!("retest.{}", enum_text(&retest_status)?),
                    "finding_retest",
                    &retest.id,
                    serde_json::json!({"scanId":scan.id,"status":retest_status,"revision":retest.revision}),
                    now,
                )?;
                insert_audit(&mut transaction, &audit).await?;
            }
        }
        transaction.commit().await?;
        Ok(Some(retest))
    }

    async fn resolve_retest(
        &self,
        retest: &FindingRetest,
        evidence: &str,
        audit: &AuditEvent,
        now: DateTime<Utc>,
    ) -> StoreResult<Finding> {
        if evidence.trim().is_empty() || evidence.len() > 8_000 {
            return Err(StoreError::InvalidInput(
                "resolution evidence is required and bounded".into(),
            ));
        }
        let mut transaction = self.pool.begin().await?;
        let current_row = query_scalar::<_, Value>(
            "SELECT data FROM finding_retests WHERE organization_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(&retest.organization_id)
        .bind(&retest.id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(StoreError::NotFound)?;
        let mut current: FindingRetest = decode(current_row)?;
        if current.status == RetestStatus::ConfirmedResolved
            && current.evidence.as_deref() == Some(evidence)
        {
            return locked_finding(
                &mut transaction,
                &current.organization_id,
                &current.finding_id,
            )
            .await;
        }
        if current.revision != retest.revision {
            return Err(StoreError::Conflict("stale retest revision".into()));
        }
        if current.status != RetestStatus::NotObserved {
            return Err(StoreError::Conflict(
                "retest must be not_observed before resolution".into(),
            ));
        }
        current.status = RetestStatus::ConfirmedResolved;
        current.revision = current
            .revision
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("retest revision overflow".into()))?;
        current.evidence = Some(evidence.into());
        current.updated_at = now;
        current.completed_at = Some(now);
        update_retest(&mut transaction, &current).await?;
        let mut finding = locked_finding(
            &mut transaction,
            &current.organization_id,
            &current.finding_id,
        )
        .await?;
        finding.status = FindingStatus::Resolved;
        finding.revision = finding
            .revision
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("finding revision overflow".into()))?;
        finding.resolution_note = Some(evidence.into());
        finding.risk_expires_at = None;
        finding.updated_at = now;
        update_finding(&mut transaction, &finding).await?;
        insert_audit(&mut transaction, audit).await?;
        let finding_audit = AuditEvent::new(
            &finding.organization_id,
            &audit.actor,
            "finding.resolved",
            "finding",
            &finding.id,
            serde_json::json!({"retestId":current.id,"revision":finding.revision}),
            now,
        )?;
        insert_audit(&mut transaction, &finding_audit).await?;
        transaction.commit().await?;
        Ok(finding)
    }
}

async fn locked_finding(
    transaction: &mut PgTransaction<'_>,
    organization_id: &str,
    finding_id: &str,
) -> StoreResult<Finding> {
    let data = query_scalar::<_, Value>(
        "SELECT data FROM findings WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(finding_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(StoreError::NotFound)?;
    decode(data)
}

async fn update_finding(transaction: &mut PgTransaction<'_>, finding: &Finding) -> StoreResult<()> {
    let result = query(
        "UPDATE findings SET status=$3,revision=$4,assignee=$5,resolution_note=$6,risk_expires_at=$7,updated_at=$8,data=$9
         WHERE organization_id=$1 AND id=$2 AND revision=$10",
    )
    .bind(&finding.organization_id)
    .bind(&finding.id)
    .bind(enum_text(&finding.status)?)
    .bind(i64::try_from(finding.revision).unwrap_or(i64::MAX))
    .bind(&finding.assignee)
    .bind(&finding.resolution_note)
    .bind(finding.risk_expires_at)
    .bind(finding.updated_at)
    .bind(serde_json::to_value(finding)?)
    .bind(i64::try_from(finding.revision - 1).unwrap_or(i64::MAX))
    .execute(&mut **transaction)
    .await?;
    if result.rows_affected() != 1 {
        return Err(StoreError::Conflict("stale finding revision".into()));
    }
    Ok(())
}

async fn update_retest(
    transaction: &mut PgTransaction<'_>,
    retest: &FindingRetest,
) -> StoreResult<()> {
    let result = query(
        "UPDATE finding_retests SET status=$3,revision=$4,evidence=$5,data=$6,updated_at=$7,completed_at=$8 WHERE id=$1 AND revision=$2",
    )
    .bind(&retest.id)
    .bind(i64::try_from(retest.revision - 1).unwrap_or(i64::MAX))
    .bind(enum_text(&retest.status)?)
    .bind(i64::try_from(retest.revision).unwrap_or(i64::MAX))
    .bind(&retest.evidence)
    .bind(serde_json::to_value(retest)?)
    .bind(retest.updated_at)
    .bind(retest.completed_at)
    .execute(&mut **transaction)
    .await?;
    if result.rows_affected() != 1 {
        return Err(StoreError::Conflict("stale retest revision".into()));
    }
    Ok(())
}
