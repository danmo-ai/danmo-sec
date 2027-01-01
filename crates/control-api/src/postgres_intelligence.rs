use std::{collections::BTreeSet, time::Duration};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use danmo_sec_domain::{new_id, AuditEvent};
use danmo_sec_intelligence::{
    match_dependency, AdvisoryDetail, AdvisoryInput, AdvisorySummary, AffectedPackage,
    DependencyInput, DependencySnapshot, ExploitationSignal, Exposure, ExposureStatus,
    InventoryResult, MatchAssessment, SourceAttribution, SourceKind, SourceStatus, SyncMode,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx_core::{query::query, query_scalar::query_scalar, row::Row};
use sqlx_postgres::{PgPool, PgTransaction};

use super::postgres::{decode, enum_text, insert_audit, lease_micros, limit_plus_one};
use crate::{
    pagination::make_page, BatchOutcome, IntelligenceStore, IntelligenceSyncLease, Page,
    Pagination, PostgresStore, StoreError, StoreResult,
};

#[allow(clippy::too_many_lines)] // The trait implementation keeps transactional source and inventory flows intact.
#[async_trait]
impl IntelligenceStore for PostgresStore {
    async fn list_intelligence_sources(&self) -> StoreResult<Vec<SourceStatus>> {
        let rows = query(
            "SELECT source, status, cursor, last_attempt_at, last_success_at,
                    source_modified_at, records_synced, last_error
             FROM intelligence_sources ORDER BY source",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(source_status).collect()
    }

    #[allow(clippy::too_many_lines)]
    async fn begin_intelligence_sync(
        &self,
        source: SourceKind,
        mode: SyncMode,
        instance_id: &str,
        lease_for: Duration,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<IntelligenceSyncLease>> {
        if instance_id.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "intelligence instance ID is required".into(),
            ));
        }
        let mut transaction = self.pool.begin().await?;
        query("INSERT INTO intelligence_sources (source) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(source.as_str())
            .execute(&mut *transaction)
            .await?;
        let row = query(
            "SELECT cursor, fencing_token,
                    COALESCE(lease_expires_at > now(), false) AS lease_live
             FROM intelligence_sources WHERE source = $1 FOR UPDATE",
        )
        .bind(source.as_str())
        .fetch_one(&mut *transaction)
        .await?;
        if row.try_get::<bool, _>("lease_live")? {
            return Ok(None);
        }
        let token = row
            .try_get::<i64, _>("fencing_token")?
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("intelligence fencing token overflow".into()))?;
        let run_id = new_id("isr_");
        query(
            "UPDATE intelligence_sources SET status = 'running', sync_owner = $2,
                fencing_token = $3, lease_expires_at = now() + $4 * interval '1 microsecond',
                last_attempt_at = $5, last_error = NULL
             WHERE source = $1",
        )
        .bind(source.as_str())
        .bind(instance_id)
        .bind(token)
        .bind(lease_micros(lease_for)?)
        .bind(now)
        .execute(&mut *transaction)
        .await?;
        query(
            "INSERT INTO intelligence_sync_runs
             (id, source, mode, status, owner_instance, fencing_token, started_at)
             VALUES ($1, $2, $3, 'running', $4, $5, $6)",
        )
        .bind(&run_id)
        .bind(source.as_str())
        .bind(enum_text(&mode)?)
        .bind(instance_id)
        .bind(token)
        .bind(now)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(Some(IntelligenceSyncLease {
            run_id,
            source,
            mode,
            instance_id: instance_id.into(),
            fencing_token: token,
            lease_for,
            cursor: row.try_get("cursor")?,
        }))
    }

    async fn apply_intelligence_batch(
        &self,
        lease: &IntelligenceSyncLease,
        records: &[AdvisoryInput],
        next_cursor: Option<&str>,
        has_more: bool,
        now: DateTime<Utc>,
    ) -> StoreResult<BatchOutcome> {
        let mut transaction = self.pool.begin().await?;
        verify_lease(&mut transaction, lease).await?;
        for record in records {
            apply_record(&mut transaction, lease, record, now).await?;
        }
        query(
            "UPDATE intelligence_sync_runs SET records_synced = records_synced + $2
             WHERE id = $1 AND fencing_token = $3 AND status = 'running'",
        )
        .bind(&lease.run_id)
        .bind(i64::try_from(records.len()).unwrap_or(i64::MAX))
        .bind(lease.fencing_token)
        .execute(&mut *transaction)
        .await?;
        query(
            "UPDATE intelligence_sources SET records_synced = records_synced + $2,
                lease_expires_at = now() + $3 * interval '1 microsecond',
                cursor = CASE WHEN $4 THEN cursor ELSE COALESCE($5, cursor) END,
                source_modified_at = COALESCE($6, source_modified_at)
             WHERE source = $1",
        )
        .bind(lease.source.as_str())
        .bind(i64::try_from(records.len()).unwrap_or(i64::MAX))
        .bind(lease_micros(lease.lease_for)?)
        .bind(has_more)
        .bind(next_cursor)
        .bind(records.iter().filter_map(|record| record.modified_at).max())
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(BatchOutcome {
            records_written: records.len(),
        })
    }

    async fn apply_signal_batch(
        &self,
        lease: &IntelligenceSyncLease,
        records: &[AdvisoryInput],
        next_cursor: Option<&str>,
        has_more: bool,
        now: DateTime<Utc>,
    ) -> StoreResult<BatchOutcome> {
        if records.iter().any(|record| {
            !record.affected.is_empty()
                || record.signals.len() != 1
                || record.signals[0].kind != "epss"
        }) {
            return Err(StoreError::InvalidInput(
                "bulk signal batch accepts only EPSS records".into(),
            ));
        }
        let source_ids = records
            .iter()
            .map(|record| record.source_id.clone())
            .collect::<Vec<_>>();
        let raw = records
            .iter()
            .map(|record| record.raw.clone())
            .collect::<Vec<_>>();
        let hashes = records
            .iter()
            .map(|record| {
                serde_json::to_vec(&record.raw).map(|bytes| format!("{:x}", Sha256::digest(bytes)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let modified = records
            .iter()
            .map(|record| record.modified_at)
            .collect::<Vec<_>>();
        let scores = records
            .iter()
            .map(|record| record.signals[0].score)
            .collect::<Vec<_>>();
        let percentiles = records
            .iter()
            .map(|record| record.signals[0].percentile)
            .collect::<Vec<_>>();
        let observed = records
            .iter()
            .map(|record| record.signals[0].observed_at)
            .collect::<Vec<_>>();
        let models = records
            .iter()
            .map(|record| record.signals[0].model_version.clone())
            .collect::<Vec<_>>();
        let mut transaction = self.pool.begin().await?;
        verify_lease(&mut transaction, lease).await?;
        query(
            "CREATE TEMP TABLE intel_epss_stage (
                source_id text PRIMARY KEY, raw jsonb NOT NULL, payload_hash text NOT NULL,
                modified_at timestamptz, score double precision, percentile double precision,
                observed_at timestamptz, model_version text, advisory_id text
            ) ON COMMIT DROP",
        )
        .execute(&mut *transaction)
        .await?;
        query(
            "INSERT INTO intel_epss_stage
             (source_id, raw, payload_hash, modified_at, score, percentile, observed_at, model_version)
             SELECT * FROM UNNEST(
                $1::text[], $2::jsonb[], $3::text[], $4::timestamptz[],
                $5::double precision[], $6::double precision[], $7::timestamptz[], $8::text[]
             )",
        )
        .bind(&source_ids)
        .bind(&raw)
        .bind(&hashes)
        .bind(&modified)
        .bind(&scores)
        .bind(&percentiles)
        .bind(&observed)
        .bind(&models)
        .execute(&mut *transaction)
        .await?;
        query(
            "UPDATE intel_epss_stage stage SET advisory_id = aliases.advisory_id
             FROM advisory_aliases aliases WHERE aliases.alias = stage.source_id",
        )
        .execute(&mut *transaction)
        .await?;
        query(
            "WITH missing AS (
                INSERT INTO advisories
                (id, primary_id, summary, details, published_at, modified_at, withdrawn_at, updated_at)
                SELECT 'adv_' || replace(gen_random_uuid()::text, '-', ''), source_id, '', '', NULL,
                    modified_at, NULL, $1 FROM intel_epss_stage WHERE advisory_id IS NULL
                RETURNING id, primary_id
             )
             UPDATE intel_epss_stage stage SET advisory_id = missing.id
             FROM missing WHERE missing.primary_id = stage.source_id",
        )
        .bind(now)
        .execute(&mut *transaction)
        .await?;
        query(
            "INSERT INTO advisory_aliases (alias, advisory_id)
             SELECT source_id, advisory_id FROM intel_epss_stage ON CONFLICT (alias) DO NOTHING",
        )
        .execute(&mut *transaction)
        .await?;
        query(
            "INSERT INTO advisory_source_records
             (source, source_id, advisory_id, payload_hash, data, license, source_modified_at, synced_at, last_seen_token)
             SELECT 'epss', source_id, advisory_id, payload_hash, raw, NULL, modified_at, $1, $2
             FROM intel_epss_stage
             ON CONFLICT (source, source_id) DO UPDATE SET advisory_id = EXCLUDED.advisory_id,
                payload_hash = EXCLUDED.payload_hash, data = EXCLUDED.data, source_modified_at = EXCLUDED.source_modified_at,
                synced_at = EXCLUDED.synced_at, last_seen_token = EXCLUDED.last_seen_token",
        )
        .bind(now)
        .bind(lease.fencing_token)
        .execute(&mut *transaction)
        .await?;
        query(
            "INSERT INTO exploitation_signals
             (id, advisory_id, kind, active, score, percentile, observed_at, model_version, data, last_seen_token)
             SELECT 'sig_' || replace(gen_random_uuid()::text, '-', ''), advisory_id, 'epss', true,
                score, percentile, observed_at, model_version,
                jsonb_build_object('kind','epss','active',true,'score',score,'percentile',percentile,
                    'observedAt',observed_at,'modelVersion',model_version,'data',raw), $2
             FROM intel_epss_stage
             ON CONFLICT (advisory_id, kind) DO UPDATE SET active = true, score = EXCLUDED.score,
                percentile = EXCLUDED.percentile, observed_at = EXCLUDED.observed_at,
                model_version = EXCLUDED.model_version, data = EXCLUDED.data, last_seen_token = EXCLUDED.last_seen_token",
        )
        .bind(now)
        .bind(lease.fencing_token)
        .execute(&mut *transaction)
        .await?;
        query("UPDATE advisories SET updated_at = $1 WHERE id IN (SELECT advisory_id FROM intel_epss_stage)")
            .bind(now)
            .execute(&mut *transaction)
            .await?;
        query(
            "UPDATE intelligence_sync_runs SET records_synced = records_synced + $2
             WHERE id = $1 AND fencing_token = $3 AND status = 'running'",
        )
        .bind(&lease.run_id)
        .bind(i64::try_from(records.len()).unwrap_or(i64::MAX))
        .bind(lease.fencing_token)
        .execute(&mut *transaction)
        .await?;
        query(
            "UPDATE intelligence_sources SET records_synced = records_synced + $2,
                lease_expires_at = now() + $3 * interval '1 microsecond',
                cursor = CASE WHEN $4 THEN cursor ELSE COALESCE($5, cursor) END,
                source_modified_at = COALESCE($6, source_modified_at)
             WHERE source = $1",
        )
        .bind(lease.source.as_str())
        .bind(i64::try_from(records.len()).unwrap_or(i64::MAX))
        .bind(lease_micros(lease.lease_for)?)
        .bind(has_more)
        .bind(next_cursor)
        .bind(records.iter().filter_map(|record| record.modified_at).max())
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(BatchOutcome {
            records_written: records.len(),
        })
    }
    async fn finish_intelligence_sync(
        &self,
        lease: &IntelligenceSyncLease,
        error: Option<&str>,
        full_snapshot: bool,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        let mut transaction = self.pool.begin().await?;
        verify_lease(&mut transaction, lease).await?;
        let failed = error.is_some();
        if !failed
            && full_snapshot
            && matches!(lease.source, SourceKind::CisaKev | SourceKind::Epss)
        {
            query(
                "UPDATE exploitation_signals SET active = false,
                    data = jsonb_set(data, '{active}', 'false'::jsonb)
                 WHERE kind = $2 AND last_seen_token <> $1",
            )
            .bind(lease.fencing_token)
            .bind(lease.source.as_str())
            .execute(&mut *transaction)
            .await?;
        }
        query(
            "UPDATE intelligence_sources SET status = $2, sync_owner = NULL,
                lease_expires_at = NULL, last_success_at = CASE WHEN $3 THEN last_success_at ELSE $4 END,
                last_error = $5 WHERE source = $1",
        )
        .bind(lease.source.as_str())
        .bind(if failed { "failed" } else { "ready" })
        .bind(failed)
        .bind(now)
        .bind(error)
        .execute(&mut *transaction)
        .await?;
        query(
            "UPDATE intelligence_sync_runs SET status = $2, finished_at = $3, error = $4
             WHERE id = $1 AND fencing_token = $5 AND status = 'running'",
        )
        .bind(&lease.run_id)
        .bind(if failed { "failed" } else { "ready" })
        .bind(now)
        .bind(error)
        .bind(lease.fencing_token)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn list_advisories(&self, pagination: Pagination) -> StoreResult<Page<AdvisorySummary>> {
        let rows = query(&format!(
            "{ADVISORY_SELECT} WHERE ($1::timestamptz IS NULL OR
                (COALESCE(a.modified_at, a.published_at, a.updated_at), a.id) < ($1, $2))
                ORDER BY COALESCE(a.modified_at, a.published_at, a.updated_at) DESC, a.id DESC
                LIMIT $3"
        ))
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.timestamp))
        .bind(pagination.cursor.as_ref().map(|cursor| cursor.id.clone()))
        .bind(limit_plus_one(&pagination)?)
        .fetch_all(&self.pool)
        .await?;
        let advisories = rows
            .iter()
            .map(advisory_summary)
            .collect::<StoreResult<Vec<_>>>()?;
        make_page(advisories, &pagination, |advisory| {
            (
                advisory
                    .modified_at
                    .or(advisory.published_at)
                    .unwrap_or(advisory.updated_at),
                advisory.id.clone(),
            )
        })
    }

    async fn advisory(&self, id_or_alias: &str) -> StoreResult<AdvisoryDetail> {
        let id = query_scalar::<_, String>(
            "SELECT id FROM advisories WHERE id = $1 OR primary_id = $1
             UNION SELECT advisory_id FROM advisory_aliases WHERE alias = $1 LIMIT 1",
        )
        .bind(id_or_alias)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        let row = query(&format!("{ADVISORY_SELECT} WHERE a.id = $1"))
            .bind(&id)
            .fetch_one(&self.pool)
            .await?;
        let advisory = advisory_summary(&row)?;
        let details = row.try_get("details")?;
        let attributions = query(
            "SELECT source, source_id, source_modified_at, payload_hash, license, synced_at
             FROM advisory_source_records WHERE advisory_id = $1 ORDER BY source, source_id",
        )
        .bind(&id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|row| {
            Ok(SourceAttribution {
                source: row.try_get::<String, _>("source")?.parse()?,
                source_id: row.try_get("source_id")?,
                source_modified_at: row.try_get("source_modified_at")?,
                payload_hash: row.try_get("payload_hash")?,
                license: row.try_get("license")?,
                synced_at: row.try_get("synced_at")?,
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
        let affected = query_scalar::<_, Value>(
            "SELECT data FROM affected_packages WHERE advisory_id = $1 ORDER BY ecosystem, package_name, id",
        )
        .bind(&id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(decode)
        .collect::<StoreResult<Vec<AffectedPackage>>>()?;
        let signals = query_scalar::<_, Value>(
            "SELECT data FROM exploitation_signals WHERE advisory_id = $1 ORDER BY kind",
        )
        .bind(&id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(decode)
        .collect::<StoreResult<Vec<ExploitationSignal>>>()?;
        Ok(AdvisoryDetail {
            advisory,
            details,
            attributions,
            affected,
            signals,
        })
    }

    async fn refresh_inventory(
        &self,
        organization_id: &str,
        project_id: &str,
        repository_revision: &str,
        dependencies: &[DependencyInput],
        now: DateTime<Utc>,
        audit: &AuditEvent,
    ) -> StoreResult<InventoryResult> {
        let mut transaction = self.pool.begin().await?;
        query_scalar::<_, i32>("SELECT 1 FROM projects WHERE organization_id = $1 AND id = $2")
            .bind(organization_id)
            .bind(project_id)
            .fetch_optional(&mut *transaction)
            .await?
            .ok_or(StoreError::NotFound)?;
        let snapshot = DependencySnapshot {
            id: new_id("deps_"),
            organization_id: organization_id.into(),
            project_id: project_id.into(),
            repository_revision: repository_revision.into(),
            dependencies: dependencies.to_vec(),
            created_at: now,
        };
        query(
            "INSERT INTO dependency_snapshots
             (id, organization_id, project_id, repository_revision, data, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&snapshot.id)
        .bind(organization_id)
        .bind(project_id)
        .bind(repository_revision)
        .bind(serde_json::to_value(&snapshot)?)
        .bind(now)
        .execute(&mut *transaction)
        .await?;
        for dependency in dependencies {
            query(
                "INSERT INTO dependencies
                 (id, snapshot_id, organization_id, project_id, ecosystem, package_name, version, purl, source_file)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(new_id("dep_"))
            .bind(&snapshot.id)
            .bind(organization_id)
            .bind(project_id)
            .bind(&dependency.ecosystem)
            .bind(&dependency.name)
            .bind(&dependency.version)
            .bind(&dependency.purl)
            .bind(&dependency.source_file)
            .execute(&mut *transaction)
            .await?;
        }
        let mut touched = BTreeSet::new();
        let mut unknown_matches = 0usize;
        for dependency in dependencies {
            let packages = query_scalar::<_, Value>(
                "SELECT jsonb_agg(jsonb_build_object('advisoryId', advisory_id, 'package', data))
                 FROM affected_packages WHERE ecosystem = $1 AND package_name = $2",
            )
            .bind(&dependency.ecosystem)
            .bind(&dependency.name)
            .fetch_one(&mut *transaction)
            .await?;
            for entry in packages.as_array().into_iter().flatten() {
                let advisory_id = entry["advisoryId"]
                    .as_str()
                    .ok_or_else(|| StoreError::InvalidInput("missing advisory ID".into()))?;
                let package: AffectedPackage = decode(entry["package"].clone())?;
                match match_dependency(dependency, &package) {
                    MatchAssessment::Affected => {
                        let id = upsert_exposure(
                            &mut transaction,
                            dependency,
                            advisory_id,
                            &snapshot.id,
                            now,
                        )
                        .await?;
                        touched.insert(id);
                    }
                    MatchAssessment::Unknown => unknown_matches += 1,
                    MatchAssessment::NotAffected => {}
                }
            }
        }
        resolve_stale_exposures(
            &mut transaction,
            Some((organization_id, project_id)),
            None,
            &touched,
            &snapshot.id,
            now,
        )
        .await?;
        insert_audit(&mut transaction, audit).await?;
        transaction.commit().await?;
        let exposures = touched
            .iter()
            .map(|id| exposure_by_id(&self.pool, id))
            .collect::<Vec<_>>();
        let mut result = Vec::new();
        for exposure in exposures {
            result.push(exposure.await?);
        }
        Ok(InventoryResult {
            snapshot,
            exposures: result,
            unknown_matches,
        })
    }

    async fn list_exposures(
        &self,
        organization_id: &str,
        project_id: &str,
        pagination: Pagination,
    ) -> StoreResult<Page<Exposure>> {
        let rows = query_scalar::<_, Value>(
            "SELECT data FROM exposures WHERE organization_id = $1 AND project_id = $2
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
        let exposures = rows
            .into_iter()
            .map(decode)
            .collect::<StoreResult<Vec<Exposure>>>()?;
        make_page(exposures, &pagination, |exposure| {
            (exposure.last_seen_at, exposure.id.clone())
        })
    }
}

const ADVISORY_SELECT: &str = "SELECT a.id, a.primary_id, a.summary, a.details, a.published_at,
    a.modified_at, a.withdrawn_at, a.updated_at,
    COALESCE((SELECT jsonb_agg(alias ORDER BY alias) FROM advisory_aliases WHERE advisory_id = a.id), '[]') AS aliases,
    COALESCE((SELECT jsonb_agg(DISTINCT source ORDER BY source) FROM advisory_source_records WHERE advisory_id = a.id), '[]') AS sources,
    EXISTS(SELECT 1 FROM exploitation_signals WHERE advisory_id = a.id AND kind = 'cisa_kev' AND active) AS known_exploited,
    (SELECT score FROM exploitation_signals WHERE advisory_id = a.id AND kind = 'epss' AND active ORDER BY observed_at DESC NULLS LAST LIMIT 1) AS epss_score
    FROM advisories a";
fn source_status(row: &sqlx_postgres::PgRow) -> StoreResult<SourceStatus> {
    Ok(SourceStatus {
        source: row.try_get::<String, _>("source")?.parse()?,
        status: serde_json::from_value(Value::String(row.try_get("status")?))?,
        cursor: row.try_get("cursor")?,
        last_attempt_at: row.try_get("last_attempt_at")?,
        last_success_at: row.try_get("last_success_at")?,
        source_modified_at: row.try_get("source_modified_at")?,
        records_synced: u64::try_from(row.try_get::<i64, _>("records_synced")?)
            .map_err(|_| StoreError::InvalidInput("negative source record count".into()))?,
        last_error: row.try_get("last_error")?,
    })
}

fn advisory_summary(row: &sqlx_postgres::PgRow) -> StoreResult<AdvisorySummary> {
    Ok(AdvisorySummary {
        id: row.try_get("id")?,
        primary_id: row.try_get("primary_id")?,
        aliases: decode(row.try_get("aliases")?)?,
        summary: row.try_get("summary")?,
        published_at: row.try_get("published_at")?,
        modified_at: row.try_get("modified_at")?,
        withdrawn_at: row.try_get("withdrawn_at")?,
        updated_at: row.try_get("updated_at")?,
        sources: decode(row.try_get("sources")?)?,
        known_exploited: row.try_get("known_exploited")?,
        epss_score: row.try_get("epss_score")?,
    })
}

async fn verify_lease(
    transaction: &mut PgTransaction<'_>,
    lease: &IntelligenceSyncLease,
) -> StoreResult<()> {
    let row = query(
        "SELECT status, fencing_token, sync_owner,
                COALESCE(lease_expires_at > now(), false) AS lease_live
         FROM intelligence_sources WHERE source = $1 FOR UPDATE",
    )
    .bind(lease.source.as_str())
    .fetch_one(&mut **transaction)
    .await?;
    if row.try_get::<String, _>("status")? != "running"
        || row.try_get::<i64, _>("fencing_token")? != lease.fencing_token
        || row.try_get::<Option<String>, _>("sync_owner")?.as_deref() != Some(&lease.instance_id)
        || !row.try_get::<bool, _>("lease_live")?
    {
        return Err(StoreError::LeaseLost(lease.source.to_string()));
    }
    query(
        "UPDATE intelligence_sources SET lease_expires_at = now() + $2 * interval '1 microsecond'
         WHERE source = $1",
    )
    .bind(lease.source.as_str())
    .bind(lease_micros(lease.lease_for)?)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

#[allow(clippy::too_many_lines)] // A record, its provenance, signals and derived exposures commit together.
async fn apply_record(
    transaction: &mut PgTransaction<'_>,
    lease: &IntelligenceSyncLease,
    record: &AdvisoryInput,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    if record.source_id.trim().is_empty() || record.source_id.len() > 512 {
        return Err(StoreError::InvalidInput(
            "invalid advisory source ID".into(),
        ));
    }
    let mut aliases = record.aliases.clone();
    aliases.push(record.source_id.clone());
    aliases.retain(|alias| !alias.trim().is_empty() && alias.len() <= 512);
    aliases.sort_unstable();
    aliases.dedup();
    if aliases.is_empty() {
        return Err(StoreError::InvalidInput("advisory has no aliases".into()));
    }
    let existing_source = query_scalar::<_, String>(
        "SELECT advisory_id FROM advisory_source_records WHERE source = $1 AND source_id = $2",
    )
    .bind(lease.source.as_str())
    .bind(&record.source_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let mut ids = existing_source.into_iter().collect::<BTreeSet<_>>();
    let alias_rows = query_scalar::<_, String>(
        "SELECT advisory_id FROM advisory_aliases WHERE alias = ANY($1) ORDER BY advisory_id FOR UPDATE",
    )
    .bind(&aliases)
    .fetch_all(&mut **transaction)
    .await?;
    ids.extend(alias_rows);
    let advisory_id = if let Some(id) = ids.first().cloned() {
        for other in ids.iter().skip(1) {
            merge_advisories(transaction, &id, other, now).await?;
        }
        id
    } else {
        let id = new_id("adv_");
        query(
            "INSERT INTO advisories
             (id, primary_id, summary, details, published_at, modified_at, withdrawn_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&id)
        .bind(preferred_primary(&aliases))
        .bind(&record.summary)
        .bind(&record.details)
        .bind(record.published_at)
        .bind(record.modified_at)
        .bind(record.withdrawn_at)
        .bind(now)
        .execute(&mut **transaction)
        .await?;
        id
    };
    for alias in &aliases {
        query(
            "INSERT INTO advisory_aliases (alias, advisory_id) VALUES ($1, $2)
             ON CONFLICT (alias) DO UPDATE SET advisory_id = EXCLUDED.advisory_id",
        )
        .bind(alias)
        .bind(&advisory_id)
        .execute(&mut **transaction)
        .await?;
    }
    let payload_hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&record.raw)?));
    query(
        "INSERT INTO advisory_source_records
         (source, source_id, advisory_id, payload_hash, data, license, source_modified_at, synced_at, last_seen_token)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (source, source_id) DO UPDATE SET advisory_id = EXCLUDED.advisory_id,
            payload_hash = EXCLUDED.payload_hash, data = EXCLUDED.data, license = EXCLUDED.license,
            source_modified_at = EXCLUDED.source_modified_at, synced_at = EXCLUDED.synced_at,
            last_seen_token = EXCLUDED.last_seen_token",
    )
    .bind(lease.source.as_str())
    .bind(&record.source_id)
    .bind(&advisory_id)
    .bind(payload_hash)
    .bind(&record.raw)
    .bind(&record.license)
    .bind(record.modified_at)
    .bind(now)
    .bind(lease.fencing_token)
    .execute(&mut **transaction)
    .await?;
    query("DELETE FROM affected_packages WHERE source = $1 AND source_id = $2")
        .bind(lease.source.as_str())
        .bind(&record.source_id)
        .execute(&mut **transaction)
        .await?;
    for package in &record.affected {
        query(
            "INSERT INTO affected_packages
             (id, advisory_id, source, source_id, ecosystem, package_name, purl, data)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(new_id("afp_"))
        .bind(&advisory_id)
        .bind(lease.source.as_str())
        .bind(&record.source_id)
        .bind(&package.ecosystem)
        .bind(&package.package_name)
        .bind(&package.purl)
        .bind(serde_json::to_value(package)?)
        .execute(&mut **transaction)
        .await?;
    }
    for signal in &record.signals {
        query(
            "INSERT INTO exploitation_signals
             (id, advisory_id, kind, active, score, percentile, observed_at, model_version, data, last_seen_token)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (advisory_id, kind) DO UPDATE SET active = EXCLUDED.active,
                score = EXCLUDED.score, percentile = EXCLUDED.percentile, observed_at = EXCLUDED.observed_at,
                model_version = EXCLUDED.model_version, data = EXCLUDED.data,
                last_seen_token = EXCLUDED.last_seen_token",
        )
        .bind(new_id("sig_"))
        .bind(&advisory_id)
        .bind(&signal.kind)
        .bind(signal.active)
        .bind(signal.score)
        .bind(signal.percentile)
        .bind(signal.observed_at)
        .bind(&signal.model_version)
        .bind(serde_json::to_value(signal)?)
        .bind(lease.fencing_token)
        .execute(&mut **transaction)
        .await?;
    }
    let current =
        query("SELECT summary, details, modified_at FROM advisories WHERE id = $1 FOR UPDATE")
            .bind(&advisory_id)
            .fetch_one(&mut **transaction)
            .await?;
    let current_modified: Option<DateTime<Utc>> = current.try_get("modified_at")?;
    let is_newer = record
        .modified_at
        .is_some_and(|modified| current_modified.is_none_or(|current| modified >= current));
    let summary = if is_newer && !record.summary.is_empty() {
        record.summary.clone()
    } else {
        current.try_get("summary")?
    };
    let details = if is_newer && !record.details.is_empty() {
        record.details.clone()
    } else {
        current.try_get("details")?
    };
    query(
        "UPDATE advisories SET primary_id = $2, summary = $3, details = $4,
            published_at = COALESCE(published_at, $5),
            modified_at = CASE WHEN $7 THEN $6 ELSE modified_at END,
            withdrawn_at = CASE WHEN $7 THEN $8 ELSE withdrawn_at END,
            updated_at = $9 WHERE id = $1",
    )
    .bind(&advisory_id)
    .bind(preferred_primary(&aliases))
    .bind(summary)
    .bind(details)
    .bind(record.published_at)
    .bind(record.modified_at)
    .bind(is_newer)
    .bind(record.withdrawn_at)
    .bind(now)
    .execute(&mut **transaction)
    .await?;
    query(
        "UPDATE exposures SET data = jsonb_set(data, '{primaryId}', to_jsonb($2::text)) WHERE advisory_id = $1",
    )
    .bind(&advisory_id)
    .bind(preferred_primary(&aliases))
    .execute(&mut **transaction)
    .await?;
    rematch_advisory(transaction, &advisory_id, &record.affected, now).await?;
    Ok(())
}

fn preferred_primary(aliases: &[String]) -> String {
    aliases
        .iter()
        .find(|alias| alias.starts_with("CVE-"))
        .cloned()
        .or_else(|| {
            aliases
                .iter()
                .find(|alias| alias.starts_with("GHSA-"))
                .cloned()
        })
        .unwrap_or_else(|| aliases[0].clone())
}

async fn merge_advisories(
    transaction: &mut PgTransaction<'_>,
    target: &str,
    other: &str,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    query("UPDATE advisory_aliases SET advisory_id = $1 WHERE advisory_id = $2")
        .bind(target)
        .bind(other)
        .execute(&mut **transaction)
        .await?;
    query("UPDATE advisory_source_records SET advisory_id = $1 WHERE advisory_id = $2")
        .bind(target)
        .bind(other)
        .execute(&mut **transaction)
        .await?;
    query("UPDATE affected_packages SET advisory_id = $1 WHERE advisory_id = $2")
        .bind(target)
        .bind(other)
        .execute(&mut **transaction)
        .await?;
    query(
        "INSERT INTO exploitation_signals
         (id, advisory_id, kind, active, score, percentile, observed_at, model_version, data, last_seen_token)
         SELECT id, $1, kind, active, score, percentile, observed_at, model_version, data, last_seen_token
         FROM exploitation_signals WHERE advisory_id = $2
         ON CONFLICT (advisory_id, kind) DO UPDATE SET active = EXCLUDED.active,
            score = EXCLUDED.score, percentile = EXCLUDED.percentile, observed_at = EXCLUDED.observed_at,
            model_version = EXCLUDED.model_version, data = EXCLUDED.data, last_seen_token = EXCLUDED.last_seen_token",
    )
    .bind(target)
    .bind(other)
    .execute(&mut **transaction)
    .await?;
    query(
        "INSERT INTO exposures
         (id, organization_id, project_id, advisory_id, ecosystem, package_name, version, source_file,
          status, snapshot_id, first_seen_at, last_seen_at, resolved_at, data)
         SELECT id, organization_id, project_id, $1, ecosystem, package_name, version, source_file,
          status, snapshot_id, first_seen_at, last_seen_at, resolved_at,
          jsonb_set(data, '{advisoryId}', to_jsonb($1::text))
         FROM exposures WHERE advisory_id = $2
         ON CONFLICT (organization_id, project_id, advisory_id, ecosystem, package_name, source_file)
         DO UPDATE SET last_seen_at = GREATEST(exposures.last_seen_at, EXCLUDED.last_seen_at),
            status = EXCLUDED.status, version = EXCLUDED.version, snapshot_id = EXCLUDED.snapshot_id,
            resolved_at = EXCLUDED.resolved_at, data = EXCLUDED.data",
    )
    .bind(target)
    .bind(other)
    .execute(&mut **transaction)
    .await?;
    query("DELETE FROM exposures WHERE advisory_id = $1")
        .bind(other)
        .execute(&mut **transaction)
        .await?;
    query("DELETE FROM advisories WHERE id = $1")
        .bind(other)
        .execute(&mut **transaction)
        .await?;
    query("UPDATE advisories SET updated_at = $2 WHERE id = $1")
        .bind(target)
        .bind(now)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}
async fn rematch_advisory(
    transaction: &mut PgTransaction<'_>,
    advisory_id: &str,
    affected: &[AffectedPackage],
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let mut touched = BTreeSet::new();
    for package in affected {
        let rows = query(
            "WITH latest AS (
                SELECT DISTINCT ON (organization_id, project_id) id
                FROM dependency_snapshots ORDER BY organization_id, project_id, created_at DESC, id DESC
             )
             SELECT d.snapshot_id, d.ecosystem, d.package_name, d.version, d.purl, d.source_file
             FROM dependencies d JOIN latest ON latest.id = d.snapshot_id
             WHERE d.ecosystem = $1 AND d.package_name = $2",
        )
        .bind(&package.ecosystem)
        .bind(&package.package_name)
        .fetch_all(&mut **transaction)
        .await?;
        for row in rows {
            let dependency = DependencyInput {
                ecosystem: row.try_get("ecosystem")?,
                name: row.try_get("package_name")?,
                version: row.try_get("version")?,
                purl: row.try_get("purl")?,
                source_file: row.try_get("source_file")?,
            };
            let snapshot_id: String = row.try_get("snapshot_id")?;
            if match_dependency(&dependency, package) == MatchAssessment::Affected {
                let id = upsert_exposure(transaction, &dependency, advisory_id, &snapshot_id, now)
                    .await?;
                touched.insert(id);
            }
        }
    }
    resolve_stale_exposures(transaction, None, Some(advisory_id), &touched, "", now).await
}

async fn upsert_exposure(
    transaction: &mut PgTransaction<'_>,
    dependency: &DependencyInput,
    advisory_id: &str,
    snapshot_id: &str,
    now: DateTime<Utc>,
) -> StoreResult<String> {
    let (organization_id, project_id) =
        dependency_ecosystem_org(transaction, dependency, snapshot_id).await?;
    let advisory = query(
        "SELECT primary_id,
            EXISTS(SELECT 1 FROM exploitation_signals WHERE advisory_id = $1 AND kind = 'cisa_kev' AND active) AS known_exploited,
            (SELECT score FROM exploitation_signals WHERE advisory_id = $1 AND kind = 'epss' AND active ORDER BY observed_at DESC NULLS LAST LIMIT 1) AS epss_score
         FROM advisories WHERE id = $1",
    )
    .bind(advisory_id)
    .fetch_one(&mut **transaction)
    .await?;
    let known_exploited = advisory.try_get("known_exploited")?;
    let epss_score = advisory.try_get("epss_score")?;
    let existing = query_scalar::<_, Value>(
        "SELECT data FROM exposures WHERE organization_id = $1 AND project_id = $2
         AND advisory_id = $3 AND ecosystem = $4 AND package_name = $5 AND source_file = $6 FOR UPDATE",
    )
    .bind(&organization_id)
    .bind(&project_id)
    .bind(advisory_id)
    .bind(&dependency.ecosystem)
    .bind(&dependency.name)
    .bind(&dependency.source_file)
    .fetch_optional(&mut **transaction)
    .await?;
    let is_new = existing.is_none();
    let mut exposure = if let Some(value) = existing {
        decode(value)?
    } else {
        Exposure {
            id: new_id("exp_"),
            organization_id,
            project_id,
            advisory_id: advisory_id.into(),
            primary_id: advisory.try_get("primary_id")?,
            ecosystem: dependency.ecosystem.clone(),
            package_name: dependency.name.clone(),
            version: dependency.version.clone(),
            source_file: dependency.source_file.clone(),
            status: ExposureStatus::Open,
            snapshot_id: snapshot_id.into(),
            known_exploited,
            epss_score,
            first_seen_at: now,
            last_seen_at: now,
            resolved_at: None,
        }
    };
    let changed =
        is_new || exposure.status != ExposureStatus::Open || exposure.version != dependency.version;
    exposure.primary_id = advisory.try_get("primary_id")?;
    exposure.version = dependency.version.clone();
    exposure.status = ExposureStatus::Open;
    exposure.snapshot_id = snapshot_id.into();
    exposure.last_seen_at = now;
    exposure.resolved_at = None;
    exposure.known_exploited = known_exploited;
    exposure.epss_score = epss_score;
    query(
        "INSERT INTO exposures
         (id, organization_id, project_id, advisory_id, ecosystem, package_name, version, source_file,
          status, snapshot_id, first_seen_at, last_seen_at, resolved_at, data)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (organization_id, project_id, advisory_id, ecosystem, package_name, source_file)
         DO UPDATE SET version = EXCLUDED.version, status = 'open', snapshot_id = EXCLUDED.snapshot_id,
            last_seen_at = EXCLUDED.last_seen_at, resolved_at = NULL, data = EXCLUDED.data",
    )
    .bind(&exposure.id)
    .bind(&exposure.organization_id)
    .bind(&exposure.project_id)
    .bind(advisory_id)
    .bind(&exposure.ecosystem)
    .bind(&exposure.package_name)
    .bind(&exposure.version)
    .bind(&exposure.source_file)
    .bind("open")
    .bind(snapshot_id)
    .bind(exposure.first_seen_at)
    .bind(now)
    .bind(exposure.resolved_at)
    .bind(serde_json::to_value(&exposure)?)
    .execute(&mut **transaction)
    .await?;
    if changed {
        let audit = AuditEvent::new(
            &exposure.organization_id,
            "danmo-sec-intelligence",
            "exposure.observed",
            "exposure",
            &exposure.id,
            serde_json::json!({"advisoryId":advisory_id,"package":exposure.package_name,"version":exposure.version}),
            now,
        )?;
        insert_audit(transaction, &audit).await?;
    }
    Ok(exposure.id)
}
async fn dependency_ecosystem_org(
    transaction: &mut PgTransaction<'_>,
    _dependency: &DependencyInput,
    snapshot_id: &str,
) -> StoreResult<(String, String)> {
    let row = query("SELECT organization_id, project_id FROM dependency_snapshots WHERE id = $1")
        .bind(snapshot_id)
        .fetch_one(&mut **transaction)
        .await?;
    Ok((row.try_get("organization_id")?, row.try_get("project_id")?))
}

async fn resolve_stale_exposures(
    transaction: &mut PgTransaction<'_>,
    project: Option<(&str, &str)>,
    advisory_id: Option<&str>,
    touched: &BTreeSet<String>,
    snapshot_id: &str,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let touched = touched.iter().cloned().collect::<Vec<_>>();
    let rows = if let Some((organization_id, project_id)) = project {
        query_scalar::<_, Value>(
            "SELECT data FROM exposures WHERE organization_id = $1 AND project_id = $2
             AND status = 'open' AND snapshot_id <> $3 AND NOT (id = ANY($4)) FOR UPDATE",
        )
        .bind(organization_id)
        .bind(project_id)
        .bind(snapshot_id)
        .bind(&touched)
        .fetch_all(&mut **transaction)
        .await?
    } else {
        query_scalar::<_, Value>(
            "SELECT data FROM exposures WHERE advisory_id = $1 AND status = 'open'
             AND NOT (id = ANY($2)) FOR UPDATE",
        )
        .bind(advisory_id.unwrap_or_default())
        .bind(&touched)
        .fetch_all(&mut **transaction)
        .await?
    };
    for value in rows {
        let mut exposure: Exposure = decode(value)?;
        exposure.status = ExposureStatus::Resolved;
        exposure.resolved_at = Some(now);
        exposure.last_seen_at = now;
        query(
            "UPDATE exposures SET status = 'resolved', resolved_at = $2, last_seen_at = $2, data = $3 WHERE id = $1",
        )
        .bind(&exposure.id)
        .bind(now)
        .bind(serde_json::to_value(&exposure)?)
        .execute(&mut **transaction)
        .await?;
        let audit = AuditEvent::new(
            &exposure.organization_id,
            "danmo-sec-intelligence",
            "exposure.resolved",
            "exposure",
            &exposure.id,
            serde_json::json!({"advisoryId":exposure.advisory_id,"package":exposure.package_name}),
            now,
        )?;
        insert_audit(transaction, &audit).await?;
    }
    Ok(())
}

async fn exposure_by_id(pool: &PgPool, id: &str) -> StoreResult<Exposure> {
    let value = query_scalar::<_, Value>("SELECT data FROM exposures WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(StoreError::NotFound)?;
    decode(value)
}
