use std::{sync::Arc, time::Duration};

use axum::{
    body::Body,
    extract::{Extension, Path, Query, State},
    http::{header, HeaderMap, Request, StatusCode},
    middleware::Next,
    response::{
        sse::{Event, KeepAlive},
        IntoResponse, Response, Sse,
    },
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, TimeDelta, Utc};
use danmo_sec_domain::{
    new_id, AuditEvent, DomainError, Engagement, EngagementScope, Environment, Finding,
    FindingStatus, NewEngagement, Project, Repository, ScanRun,
};
use danmo_sec_findings::to_sarif;
use serde::{Deserialize, Serialize};

use crate::{
    auth::{AuthError, Authenticator, Identity, Role},
    ControlStore, FindingRemediation, FindingRetest, GitHubConfig, GitHubError, GitHubService,
    IntelligenceConfig, IntelligenceService, IntelligenceServiceError, IntelligenceStore,
    OrchestratorError, Page, Pagination, RemediationKind, RemediationStatus, RetestAccepted,
    ScanOrchestrator, StartScan, StoreError, TriageFinding,
};

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn ControlStore>,
    pub orchestrator: Arc<ScanOrchestrator>,
    pub intelligence: Arc<IntelligenceService>,
    pub github: GitHubService,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppState")
            .field("orchestrator", &self.orchestrator)
            .finish_non_exhaustive()
    }
}

pub fn build_router<S>(
    store: Arc<S>,
    orchestrator: Arc<ScanOrchestrator>,
    authenticator: Arc<Authenticator>,
) -> Router
where
    S: ControlStore + IntelligenceStore + 'static,
{
    let intelligence = Arc::new(IntelligenceService::new(
        store.clone(),
        IntelligenceConfig::default(),
    ));
    build_router_with_intelligence(store, orchestrator, authenticator, intelligence)
}

pub fn build_router_with_intelligence<S>(
    store: Arc<S>,
    orchestrator: Arc<ScanOrchestrator>,
    authenticator: Arc<Authenticator>,
    intelligence: Arc<IntelligenceService>,
) -> Router
where
    S: ControlStore + IntelligenceStore + 'static,
{
    let github = GitHubService::new(
        store.clone(),
        orchestrator.repository_root(),
        GitHubConfig::from_env(),
    );
    let state = AppState {
        store,
        orchestrator,
        intelligence,
        github,
    };
    let readiness = Router::new()
        .route("/readyz", get(readiness))
        .with_state(state.clone());
    let protected = Router::new()
        .route("/v1/projects", post(create_project).get(list_projects))
        .route(
            "/v1/integrations/github/repositories",
            post(import_github_repository),
        )
        .route("/v1/projects/{id}/engagements", post(create_engagement))
        .route("/v1/engagements/{id}/scans", post(start_scan))
        .route("/v1/scans", get(list_scans))
        .route("/v1/scans/{id}", get(get_scan))
        .route("/v1/scans/{id}/events", get(stream_scan_events))
        .route("/v1/scans/{id}/cancel", post(cancel_scan))
        .route("/v1/projects/{id}/findings", get(list_findings))
        .route("/v1/findings/{id}", get(get_finding))
        .route("/v1/findings/{id}/triage", post(triage_finding))
        .route(
            "/v1/findings/{id}/remediations",
            post(link_remediation).get(list_remediations),
        )
        .route(
            "/v1/findings/{id}/retests",
            post(start_retest).get(list_retests),
        )
        .route("/v1/retests/{id}/resolve", post(resolve_retest))
        .route("/v1/projects/{id}/findings.sarif", get(download_sarif))
        .route("/v1/audit-events", get(list_audit_events))
        .route("/v1/intelligence/sources", get(list_intelligence_sources))
        .route(
            "/v1/intelligence/sources/{source}/sync",
            post(sync_intelligence_source),
        )
        .route("/v1/advisories", get(list_advisories))
        .route("/v1/advisories/{id}", get(get_advisory))
        .route("/v1/projects/{id}/inventory", post(refresh_inventory))
        .route("/v1/projects/{id}/exposures", get(list_exposures))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            authenticator,
            authenticate_request,
        ));
    Router::new()
        .route("/healthz", get(health))
        .merge(readiness)
        .route("/v1/version", get(version))
        .merge(protected)
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status":"ok"}))
}

async fn readiness(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    state.store.readiness().await.map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
            "Service not ready",
            "A required persistence dependency is unavailable",
        )
    })?;
    Ok(Json(serde_json::json!({"status":"ready"})))
}

async fn version() -> Json<serde_json::Value> {
    Json(serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"milestone":"m0"}))
}

async fn authenticate_request(
    State(authenticator): State<Arc<Authenticator>>,
    headers: HeaderMap,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    match authenticator.authenticate(&headers).await {
        Ok(identity) => {
            request.extensions_mut().insert(identity);
            next.run(request).await
        }
        Err(error) => ApiError::from_auth(&error).into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateProjectRequest {
    name: String,
    repository_name: String,
    repository_path: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProjectCreated {
    project: Project,
    repository: Repository,
}

async fn create_project(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(request): Json<CreateProjectRequest>,
) -> Result<(StatusCode, Json<ProjectCreated>), ApiError> {
    identity.require_any(&[Role::Owner])?;
    let now = Utc::now();
    let project = Project::new(&identity.organization_id, request.name, now)?;
    let repository = Repository::new(
        &project.id,
        request.repository_name,
        request.repository_path,
        now,
    )?;
    let audit = AuditEvent::new(
        &project.organization_id,
        &identity.subject,
        "project.created",
        "project",
        &project.id,
        serde_json::json!({"repositoryId":repository.id}),
        now,
    )?;
    state
        .store
        .create_project(&project, &repository, &audit)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(ProjectCreated {
            project,
            repository,
        }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImportGitHubRequest {
    repository: String,
    project_name: Option<String>,
}

async fn import_github_repository(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Json(request): Json<ImportGitHubRequest>,
) -> Result<(StatusCode, Json<ProjectCreated>), ApiError> {
    identity.require_any(&[Role::Owner])?;
    let imported = state
        .github
        .import_repository(
            &identity.organization_id,
            &identity.subject,
            &request.repository,
            request.project_name,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(ProjectCreated {
            project: imported.project,
            repository: imported.repository,
        }),
    ))
}

#[derive(Debug, Default, Deserialize)]
struct ListQuery {
    limit: Option<u32>,
    cursor: Option<String>,
}

async fn list_projects(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<crate::ProjectView>>, ApiError> {
    let pagination = Pagination::new(query.limit, query.cursor.as_deref())?;
    Ok(Json(
        state
            .store
            .list_projects(&identity.organization_id, pagination)
            .await?,
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateEngagementRequest {
    repository_id: String,
    #[serde(default = "default_engagement_name")]
    name: String,
    #[serde(default = "default_environment")]
    environment: Environment,
    #[serde(default = "default_engagement_ttl")]
    expires_in_seconds: i64,
}

fn default_engagement_name() -> String {
    "Passive code security review".into()
}
fn default_environment() -> Environment {
    Environment::Testing
}
fn default_engagement_ttl() -> i64 {
    3_600
}

async fn create_engagement(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(project_id): Path<String>,
    Json(request): Json<CreateEngagementRequest>,
) -> Result<(StatusCode, Json<Engagement>), ApiError> {
    identity.require_any(&[Role::Owner, Role::SecurityOperator])?;
    if !(60..=86_400).contains(&request.expires_in_seconds) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_engagement_ttl",
            "Invalid engagement lifetime",
            "expiresInSeconds must be between 60 and 86400",
        ));
    }
    let now = Utc::now();
    let engagement = Engagement::new(
        NewEngagement {
            organization_id: identity.organization_id,
            project_id,
            repository_id: request.repository_id,
            name: request.name,
            environment: request.environment,
            scope: EngagementScope::passive(),
            authorized_by: identity.subject.clone(),
            starts_at: now,
            expires_at: now + TimeDelta::seconds(request.expires_in_seconds),
        },
        now,
    )?;
    let audit = AuditEvent::new(
        &engagement.organization_id,
        &identity.subject,
        "engagement.created",
        "engagement",
        &engagement.id,
        serde_json::json!({"projectId":engagement.project_id,"scope":engagement.scope}),
        now,
    )?;
    state.store.create_engagement(&engagement, &audit).await?;
    Ok((StatusCode::CREATED, Json(engagement)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StartScanRequest {
    #[serde(default = "default_scan_goal")]
    goal: String,
}

fn default_scan_goal() -> String {
    "Review the committed source for concrete application-security vulnerabilities.".into()
}

async fn start_scan(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(engagement_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<StartScanRequest>,
) -> Result<(StatusCode, Json<ScanRun>), ApiError> {
    identity.require_any(&[Role::SecurityOperator])?;
    let idempotency_key = headers
        .get("idempotency-key")
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "idempotency_key_required",
                "Idempotency-Key is required",
                "Provide a unique Idempotency-Key header",
            )
        })?
        .to_str()
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_idempotency_key",
                "Invalid Idempotency-Key",
                "The header must be visible ASCII",
            )
        })?
        .to_owned();
    let scan = state
        .orchestrator
        .create_scan(StartScan {
            organization_id: identity.organization_id,
            actor: identity.subject,
            engagement_id,
            goal: request.goal,
            idempotency_key,
            now: Utc::now(),
        })
        .await?;
    Ok((StatusCode::ACCEPTED, Json(scan)))
}

async fn list_scans(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<ScanRun>>, ApiError> {
    let pagination = Pagination::new(query.limit, query.cursor.as_deref())?;
    Ok(Json(
        state
            .store
            .list_scans(&identity.organization_id, pagination)
            .await?,
    ))
}

async fn get_scan(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(scan_id): Path<String>,
) -> Result<Json<ScanRun>, ApiError> {
    Ok(Json(
        state
            .store
            .scan(&identity.organization_id, &scan_id)
            .await?,
    ))
}

async fn stream_scan_events(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(scan_id): Path<String>,
    headers: HeaderMap,
) -> Result<Sse<impl futures_core::Stream<Item = Result<Event, std::convert::Infallible>>>, ApiError>
{
    state
        .store
        .scan(&identity.organization_id, &scan_id)
        .await?;
    let mut after = match headers.get("last-event-id") {
        None => 0,
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| *value >= 0)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_event_cursor",
                    "Invalid Last-Event-ID",
                    "Last-Event-ID must be a non-negative audit sequence",
                )
            })?,
    };
    let stream = async_stream::stream! {
        loop {
            let mut emitted = 0usize;
            if let Ok(events) = state.store.scan_events(&identity.organization_id, &scan_id, after, 200).await {
                for event in events {
                    let sequence = event.sequence.unwrap_or_default();
                    after = sequence;
                    let data = serde_json::to_string(&event).unwrap_or_else(|_| "{}".into());
                    yield Ok(Event::default().id(sequence.to_string()).event(event.action).data(data));
                    emitted += 1;
                }
            } else {
                yield Ok(Event::default().event("scan.error").data("{\"error\":\"event_persistence_failed\"}"));
                break;
            }
            match state.store.scan(&identity.organization_id, &scan_id).await {
                Ok(scan) if scan.is_terminal() && emitted == 0 => {
                    let data = serde_json::to_string(&scan).unwrap_or_else(|_| "{}".into());
                    yield Ok(Event::default().event("scan.terminal").data(data));
                    break;
                }
                Ok(_) => {}
                Err(_) => {
                    yield Ok(Event::default().event("scan.error").data("{\"error\":\"scan_lookup_failed\"}"));
                    break;
                }
            }
            if emitted == 0 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    };
    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    ))
}

async fn cancel_scan(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(scan_id): Path<String>,
) -> Result<Json<ScanRun>, ApiError> {
    identity.require_any(&[Role::SecurityOperator])?;
    Ok(Json(
        state
            .orchestrator
            .cancel_scan(
                &identity.organization_id,
                &scan_id,
                Utc::now(),
                &identity.subject,
            )
            .await?,
    ))
}

async fn list_findings(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(project_id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<danmo_sec_domain::Finding>>, ApiError> {
    state
        .store
        .project(&identity.organization_id, &project_id)
        .await?;
    let pagination = Pagination::new(query.limit, query.cursor.as_deref())?;
    Ok(Json(
        state
            .store
            .list_findings(&identity.organization_id, &project_id, pagination)
            .await?,
    ))
}

async fn download_sarif(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(project_id): Path<String>,
) -> Result<Response, ApiError> {
    state
        .store
        .project(&identity.organization_id, &project_id)
        .await?;
    let mut findings = Vec::new();
    let mut cursor = None;
    loop {
        let pagination = Pagination::new(Some(200), cursor.as_deref())?;
        let mut page = state
            .store
            .list_findings(&identity.organization_id, &project_id, pagination)
            .await?;
        findings.append(&mut page.items);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    let sarif = to_sarif(&findings)?;
    Ok((
        [(header::CONTENT_TYPE, "application/sarif+json")],
        Json(sarif),
    )
        .into_response())
}

async fn list_audit_events(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<AuditEvent>>, ApiError> {
    identity.require_any(&[
        Role::Owner,
        Role::SecurityOperator,
        Role::Reviewer,
        Role::Auditor,
    ])?;
    Ok(Json(
        state
            .store
            .list_audit_events(
                &identity.organization_id,
                Pagination::new(query.limit, query.cursor.as_deref())?,
            )
            .await?,
    ))
}

#[derive(Debug, Default, Deserialize)]
struct IntelligenceSyncQuery {
    mode: Option<String>,
}

async fn list_intelligence_sources(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        serde_json::json!({"items":state.intelligence.sources().await?}),
    ))
}

async fn sync_intelligence_source(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(source): Path<String>,
    Query(query): Query<IntelligenceSyncQuery>,
) -> Result<(StatusCode, Json<crate::SyncAccepted>), ApiError> {
    identity.require_any(&[Role::Owner, Role::SecurityOperator])?;
    let source = source.parse::<danmo_sec_intelligence::SourceKind>()?;
    let mode = query
        .mode
        .as_deref()
        .unwrap_or("incremental")
        .parse::<danmo_sec_intelligence::SyncMode>()?;
    let accepted = state.intelligence.sync(source, mode).await?;
    Ok((StatusCode::ACCEPTED, Json(accepted)))
}

async fn list_advisories(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<danmo_sec_intelligence::AdvisorySummary>>, ApiError> {
    Ok(Json(
        state
            .intelligence
            .advisories(Pagination::new(query.limit, query.cursor.as_deref())?)
            .await?,
    ))
}

async fn get_advisory(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<danmo_sec_intelligence::AdvisoryDetail>, ApiError> {
    Ok(Json(state.intelligence.advisory(&id).await?))
}

async fn refresh_inventory(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(project_id): Path<String>,
) -> Result<(StatusCode, Json<danmo_sec_intelligence::InventoryResult>), ApiError> {
    identity.require_any(&[Role::Owner, Role::SecurityOperator])?;
    let repository = state
        .store
        .project_repository(&identity.organization_id, &project_id)
        .await?;
    let repository_root = state
        .orchestrator
        .repository_path(&repository.relative_path)?;
    let revision = crate::orchestrator::git_revision(&repository_root).await?;
    let result = state
        .intelligence
        .refresh_inventory(
            &identity.organization_id,
            &project_id,
            &repository_root,
            &revision,
            &identity.subject,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(result)))
}

async fn list_exposures(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(project_id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<danmo_sec_intelligence::Exposure>>, ApiError> {
    state
        .store
        .project(&identity.organization_id, &project_id)
        .await?;
    Ok(Json(
        state
            .intelligence
            .exposures(
                &identity.organization_id,
                &project_id,
                Pagination::new(query.limit, query.cursor.as_deref())?,
            )
            .await?,
    ))
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TriageRequest {
    status: FindingStatus,
    assignee: Option<String>,
    note: Option<String>,
    risk_expires_at: Option<DateTime<Utc>>,
    revision: u64,
}

async fn get_finding(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(finding_id): Path<String>,
) -> Result<Json<Finding>, ApiError> {
    Ok(Json(
        state
            .store
            .finding(&identity.organization_id, &finding_id)
            .await?,
    ))
}

async fn triage_finding(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(finding_id): Path<String>,
    Json(request): Json<TriageRequest>,
) -> Result<Json<Finding>, ApiError> {
    identity.require_any(&[Role::Owner, Role::SecurityOperator, Role::Reviewer])?;
    if request.status == FindingStatus::AcceptedRisk {
        identity.require_any(&[Role::Owner])?;
    }
    let mut finding = state
        .store
        .finding(&identity.organization_id, &finding_id)
        .await?;
    if finding.revision != request.revision {
        return Err(StoreError::Conflict("stale finding revision".into()).into());
    }
    let now = Utc::now();
    let audit = AuditEvent::new(
        &identity.organization_id,
        &identity.subject,
        "finding.triaged",
        "finding",
        &finding.id,
        serde_json::json!({"status":request.status,"revision":request.revision,"assignee":request.assignee}),
        now,
    )?;
    finding = state
        .store
        .triage_finding(
            &finding,
            TriageFinding {
                status: request.status,
                assignee: request.assignee,
                note: request.note,
                risk_expires_at: request.risk_expires_at,
            },
            &audit,
        )
        .await?;
    Ok(Json(finding))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RemediationRequest {
    kind: RemediationKind,
    external_ref: String,
    url: Option<String>,
    #[serde(default = "default_remediation_status")]
    status: RemediationStatus,
}

fn default_remediation_status() -> RemediationStatus {
    RemediationStatus::Ready
}

async fn link_remediation(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(finding_id): Path<String>,
    Json(request): Json<RemediationRequest>,
) -> Result<(StatusCode, Json<FindingRemediation>), ApiError> {
    identity.require_any(&[Role::Owner, Role::SecurityOperator, Role::Reviewer])?;
    let finding = state
        .store
        .finding(&identity.organization_id, &finding_id)
        .await?;
    let now = Utc::now();
    let remediation = crate::workflow::new_remediation(
        &identity.organization_id,
        &finding,
        request.kind,
        request.external_ref,
        request.url,
        request.status,
        now,
    )?;
    let audit = AuditEvent::new(
        &identity.organization_id,
        &identity.subject,
        "finding.remediation_linked",
        "finding",
        &finding.id,
        serde_json::json!({"remediationId":remediation.id,"kind":remediation.kind,"externalRef":remediation.external_ref}),
        now,
    )?;
    let remediation = state.store.link_remediation(&remediation, &audit).await?;
    Ok((StatusCode::CREATED, Json(remediation)))
}

async fn list_remediations(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(finding_id): Path<String>,
) -> Result<Json<Vec<FindingRemediation>>, ApiError> {
    state
        .store
        .finding(&identity.organization_id, &finding_id)
        .await?;
    Ok(Json(
        state
            .store
            .list_remediations(&identity.organization_id, &finding_id)
            .await?,
    ))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RetestRequest {
    occurrence_id: Option<String>,
}

async fn start_retest(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(finding_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<RetestRequest>,
) -> Result<(StatusCode, Json<RetestAccepted>), ApiError> {
    identity.require_any(&[Role::Owner, Role::SecurityOperator, Role::Reviewer])?;
    let key = headers
        .get("idempotency-key")
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "idempotency_key_required",
                "Idempotency-Key is required",
                "Provide a unique Idempotency-Key header",
            )
        })?
        .to_str()
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_idempotency_key",
                "Invalid Idempotency-Key",
                "The header must be visible ASCII",
            )
        })?
        .to_owned();
    let accepted = state
        .orchestrator
        .create_retest(
            &identity.organization_id,
            &finding_id,
            request.occurrence_id.as_deref(),
            key,
            &identity.subject,
            Utc::now(),
        )
        .await?;
    Ok((StatusCode::ACCEPTED, Json(accepted)))
}

async fn list_retests(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(finding_id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Page<FindingRetest>>, ApiError> {
    state
        .store
        .finding(&identity.organization_id, &finding_id)
        .await?;
    Ok(Json(
        state
            .store
            .list_retests(
                &identity.organization_id,
                &finding_id,
                Pagination::new(query.limit, query.cursor.as_deref())?,
            )
            .await?,
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResolveRetestRequest {
    revision: u64,
    evidence: String,
}

async fn resolve_retest(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(retest_id): Path<String>,
    Json(request): Json<ResolveRetestRequest>,
) -> Result<Json<Finding>, ApiError> {
    identity.require_any(&[Role::Owner, Role::SecurityOperator, Role::Reviewer])?;
    let retest = state
        .store
        .finding_retest(&identity.organization_id, &retest_id)
        .await?;
    if retest.revision != request.revision {
        return Err(StoreError::Conflict("stale retest revision".into()).into());
    }
    let now = Utc::now();
    let audit = AuditEvent::new(
        &identity.organization_id,
        &identity.subject,
        "retest.confirmed_resolved",
        "finding_retest",
        &retest.id,
        serde_json::json!({"findingId":retest.finding_id,"revision":request.revision}),
        now,
    )?;
    Ok(Json(
        state
            .store
            .resolve_retest(&retest, &request.evidence, &audit, now)
            .await?,
    ))
}
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    body: Box<ProblemDetails>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProblemDetails {
    #[serde(rename = "type")]
    kind: String,
    title: String,
    status: u16,
    detail: String,
    code: String,
    request_id: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &str, title: &str, detail: &str) -> Self {
        Self {
            status,
            body: Box::new(ProblemDetails {
                kind: format!("https://danmo.sec/problems/{code}"),
                title: title.into(),
                status: status.as_u16(),
                detail: detail.into(),
                code: code.into(),
                request_id: new_id("req_"),
            }),
        }
    }

    fn from_auth(error: &AuthError) -> Self {
        match &error {
            AuthError::Forbidden => Self::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Insufficient role",
                "The current identity cannot perform this action",
            ),
            AuthError::Unauthorized => Self::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Authentication required",
                "Provide a valid identity",
            ),
            AuthError::Configuration(_) | AuthError::Provider(_) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "identity_unavailable",
                "Identity provider unavailable",
                "Authentication is not currently available",
            ),
        }
    }

    fn from_store(error: StoreError) -> Self {
        match error {
            StoreError::NotFound => Self::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Resource not found",
                "The requested resource does not exist in this organization",
            ),
            StoreError::Conflict(_) => Self::new(
                StatusCode::CONFLICT,
                "resource_conflict",
                "Resource conflict",
                "The resource changed or already exists",
            ),
            StoreError::LeaseLost(_) => Self::new(
                StatusCode::CONFLICT,
                "scan_lease_lost",
                "Scan execution lease lost",
                "The previous worker cannot write this scan",
            ),
            StoreError::InvalidInput(message) => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "Invalid input",
                &message,
            ),
            StoreError::Domain(error) => error.into(),
            StoreError::Intelligence(_) => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_intelligence_data",
                "Invalid intelligence data",
                "The external source or inventory data is invalid",
            ),
            StoreError::Findings(_) => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_finding",
                "Invalid finding",
                "The finding did not satisfy the evidence contract",
            ),
            StoreError::Database(_) | StoreError::Migration(_) | StoreError::Json(_) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                "Persistence error",
                "The operation could not be persisted",
            ),
        }
    }
}

impl From<GitHubError> for ApiError {
    fn from(error: GitHubError) -> Self {
        match error {
            GitHubError::Store(error) => error.into(),
            GitHubError::Domain(error) => error.into(),
            GitHubError::InvalidInput(message) => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_github_repository",
                "Invalid GitHub repository",
                &message,
            ),
            GitHubError::Configuration(_) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "github_unavailable",
                "GitHub integration is unavailable",
                "The GitHub integration is not configured",
            ),
            GitHubError::Http(error) if error.is_timeout() => Self::new(
                StatusCode::GATEWAY_TIMEOUT,
                "github_import_timeout",
                "GitHub import timed out",
                "The remote repository did not respond within the configured budget",
            ),
            GitHubError::Http(_)
            | GitHubError::Remote(_)
            | GitHubError::Archive(_)
            | GitHubError::Json(_) => Self::new(
                StatusCode::BAD_GATEWAY,
                "github_import_failed",
                "GitHub import failed",
                "The remote repository could not be imported",
            ),
            GitHubError::Io(_) | GitHubError::Task(_) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "github_storage_failed",
                "GitHub storage failed",
                "The imported repository could not be stored",
            ),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(*self.body)).into_response()
    }
}

impl From<AuthError> for ApiError {
    fn from(error: AuthError) -> Self {
        Self::from_auth(&error)
    }
}
impl From<danmo_sec_intelligence::IntelligenceError> for ApiError {
    fn from(error: danmo_sec_intelligence::IntelligenceError) -> Self {
        StoreError::Intelligence(error).into()
    }
}

impl From<IntelligenceServiceError> for ApiError {
    fn from(error: IntelligenceServiceError) -> Self {
        match error {
            IntelligenceServiceError::Store(error) => error.into(),
            IntelligenceServiceError::Data(error) => StoreError::Intelligence(error).into(),
            IntelligenceServiceError::Json(error) => StoreError::Json(error).into(),
            IntelligenceServiceError::Domain(error) => error.into(),
            IntelligenceServiceError::Configuration(_) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "intelligence_unavailable",
                "Intelligence source unavailable",
                "The intelligence source is not configured",
            ),
            IntelligenceServiceError::Request(_)
            | IntelligenceServiceError::Io(_)
            | IntelligenceServiceError::Archive(_)
            | IntelligenceServiceError::Git(_) => Self::new(
                StatusCode::BAD_GATEWAY,
                "intelligence_sync_failed",
                "Intelligence synchronization failed",
                "The external intelligence source could not be synchronized",
            ),
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        Self::from_store(error)
    }
}
impl From<danmo_sec_findings::FindingsError> for ApiError {
    fn from(_error: danmo_sec_findings::FindingsError) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "report_error",
            "Report generation failed",
            "The SARIF report could not be generated",
        )
    }
}
impl From<DomainError> for ApiError {
    fn from(error: DomainError) -> Self {
        let status = match error {
            DomainError::InvalidTransition { .. } => StatusCode::CONFLICT,
            DomainError::Invalid { .. } => StatusCode::BAD_REQUEST,
        };
        Self::new(
            status,
            "invalid_domain",
            "Invalid domain operation",
            &error.to_string(),
        )
    }
}
impl From<OrchestratorError> for ApiError {
    fn from(error: OrchestratorError) -> Self {
        match error {
            OrchestratorError::Store(error) => error.into(),
            OrchestratorError::Domain(error) => error.into(),
            OrchestratorError::Policy(error) => Self::new(
                StatusCode::CONFLICT,
                error.code(),
                "Engagement policy rejected the action",
                "The scan is not authorized by the current engagement",
            ),
            OrchestratorError::IdempotencyConflict => Self::new(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                "Idempotency key conflict",
                "The key was already used for a different scan",
            ),
            OrchestratorError::InvalidRequest(_)
            | OrchestratorError::Repository(_)
            | OrchestratorError::Git(_) => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_scan",
                "Scan cannot be started",
                &error.to_string(),
            ),
            OrchestratorError::Agent(danmo_sec_agent::AgentRunnerError::Configuration(_)) => {
                Self::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "model_unavailable",
                    "Model is not configured",
                    "The security review model is unavailable",
                )
            }
            OrchestratorError::Agent(_)
            | OrchestratorError::Findings(_)
            | OrchestratorError::Io(_)
            | OrchestratorError::WaitTimeout(_) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "scan_execution_error",
                "Scan execution failed",
                "The scan did not complete successfully",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use axum::body::to_bytes;
    use danmo_sec_agent::{AgentRunnerError, ReviewOutcome, ReviewRequest, SecurityReviewer};
    use tempfile::TempDir;
    use tower::ServiceExt;

    use super::*;
    use crate::memory::MemoryStore;

    struct EmptyReviewer;

    #[async_trait]
    impl SecurityReviewer for EmptyReviewer {
        async fn review(&self, _request: ReviewRequest) -> Result<ReviewOutcome, AgentRunnerError> {
            Ok(ReviewOutcome {
                agent_run_id: "run-api".into(),
                summary: "No confirmed findings in the reviewed scope.".into(),
                candidates: vec![],
                open_questions: vec![],
                limitations: vec!["Static fixture".into()],
                steps_used: 1,
            })
        }

        fn cancel(&self, _scan_id: &str) -> Result<bool, AgentRunnerError> {
            Ok(false)
        }
    }

    struct Fixture {
        _temp: TempDir,
        app: Router,
        store: Arc<MemoryStore>,
        orchestrator: Arc<ScanOrchestrator>,
    }

    fn git(repository: &std::path::Path, arguments: &[&str]) {
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(repository)
            .args(arguments)
            .status()
            .unwrap()
            .success());
    }

    fn fixture() -> Fixture {
        let temp = tempfile::tempdir().unwrap();
        let repository = temp.path().join("repo");
        std::fs::create_dir_all(&repository).unwrap();
        std::fs::write(repository.join("main.rs"), "fn main() {}\n").unwrap();
        git(&repository, &["init", "-q"]);
        git(&repository, &["config", "user.email", "test@example.test"]);
        git(&repository, &["config", "user.name", "Danmo Test"]);
        git(&repository, &["add", "."]);
        git(&repository, &["commit", "-qm", "fixture"]);
        let store = Arc::new(MemoryStore::default());
        let orchestrator = Arc::new(
            ScanOrchestrator::new(
                store.clone(),
                Arc::new(EmptyReviewer),
                temp.path(),
                "mock".into(),
            )
            .unwrap(),
        );
        let app = build_router(
            store.clone(),
            orchestrator.clone(),
            Arc::new(Authenticator::development()),
        );
        Fixture {
            _temp: temp,
            app,
            store,
            orchestrator,
        }
    }

    fn headers(organization: &str, roles: &str) -> Vec<(String, String)> {
        vec![
            ("x-subject".into(), "local-admin".into()),
            ("x-organization-id".into(), organization.into()),
            ("x-roles".into(), roles.into()),
        ]
    }

    async fn call(
        app: Router,
        method: &str,
        uri: &str,
        auth: &[(String, String)],
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in auth {
            request = request.header(name, value);
        }
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let body = body.map_or_else(Body::empty, |body| {
            Body::from(serde_json::to_vec(&body).unwrap())
        });
        let response = app.oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 2_000_000).await.unwrap();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                serde_json::Value::String(String::from_utf8_lossy(&bytes).into_owned())
            })
        };
        (status, json)
    }

    async fn call_text(
        app: Router,
        scan_id: &str,
        auth: &[(String, String)],
        last_event_id: Option<i64>,
    ) -> (StatusCode, String) {
        let mut request = Request::builder()
            .method("GET")
            .uri(format!("/v1/scans/{scan_id}/events"));
        for (name, value) in auth {
            request = request.header(name, value);
        }
        if let Some(sequence) = last_event_id {
            request = request.header("last-event-id", sequence.to_string());
        }
        let response = app
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 2_000_000).await.unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    fn oidc_test_token(
        kid: &str,
        algorithm: jsonwebtoken::Algorithm,
        secret: &[u8],
        claims: &serde_json::Value,
    ) -> String {
        jsonwebtoken::encode(
            &jsonwebtoken::Header {
                alg: algorithm,
                kid: Some(kid.into()),
                ..Default::default()
            },
            claims,
            &jsonwebtoken::EncodingKey::from_secret(secret),
        )
        .unwrap()
    }
    #[tokio::test]
    async fn github_import_requires_owner_and_valid_canonical_name() {
        let fixture = fixture();
        let (status, _) = call(
            fixture.app.clone(),
            "POST",
            "/v1/integrations/github/repositories",
            &headers("org-a", "developer"),
            Some(serde_json::json!({"repository":"octocat/Hello-World"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, body) = call(
            fixture.app,
            "POST",
            "/v1/integrations/github/repositories",
            &headers("org-a", "owner"),
            Some(serde_json::json!({"repository":"../escape"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "invalid_github_repository");
    }

    #[allow(clippy::too_many_lines)] // Ordered end-to-end API scenario; shared setup stays in fixture().
    #[tokio::test]
    async fn rest_supports_rbac_idempotent_scans_tenant_isolation_and_sarif() {
        let fixture = fixture();
        let owner = headers("org-api", "owner,security_operator,reviewer");
        let project_body = serde_json::json!({
            "name": "demo", "repositoryName": "api", "repositoryPath": "repo"
        });
        let (status, _) = call(fixture.app.clone(), "GET", "/readyz", &[], None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            fixture.app.clone(),
            "POST",
            "/v1/projects",
            &headers("org-api", "developer"),
            Some(project_body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            fixture.app.clone(),
            "POST",
            "/v1/projects",
            &[],
            Some(project_body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, created) = call(
            fixture.app.clone(),
            "POST",
            "/v1/projects",
            &owner,
            Some(project_body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let project_id = created["project"]["id"].as_str().unwrap();
        let repository_id = created["repository"]["id"].as_str().unwrap();

        let (status, engagement) = call(
            fixture.app.clone(),
            "POST",
            &format!("/v1/projects/{project_id}/engagements"),
            &owner,
            Some(serde_json::json!({"repositoryId":repository_id,"expiresInSeconds":3600})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let engagement_id = engagement["id"].as_str().unwrap();
        let scan_body = serde_json::json!({"goal":"Review the fixture"});
        let mut scan_headers = owner.clone();
        scan_headers.push(("idempotency-key".into(), "idem-api-scan".into()));
        let (status, scan) = call(
            fixture.app.clone(),
            "POST",
            &format!("/v1/engagements/{engagement_id}/scans"),
            &scan_headers,
            Some(scan_body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let scan_id = scan["id"].as_str().unwrap().to_owned();
        let (status, replay) = call(
            fixture.app.clone(),
            "POST",
            &format!("/v1/engagements/{engagement_id}/scans"),
            &scan_headers,
            Some(scan_body),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(replay["id"], scan_id);

        let completed = fixture
            .orchestrator
            .wait_for_terminal("org-api", &scan_id, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(completed.status, danmo_sec_domain::ScanStatus::Completed);
        let (status, _) = call(
            fixture.app.clone(),
            "GET",
            &format!("/v1/scans/{scan_id}"),
            &headers("org-other", "owner,security_operator"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, sarif) = call(
            fixture.app.clone(),
            "GET",
            &format!("/v1/projects/{project_id}/findings.sarif"),
            &owner,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"], serde_json::json!([]));
        let (status, audit) = call(
            fixture.app.clone(),
            "GET",
            "/v1/audit-events?limit=200",
            &owner,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let actions: Vec<_> = audit["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["action"].as_str().unwrap())
            .collect();
        for expected in [
            "project.created",
            "engagement.created",
            "scan.queued",
            "scan.started",
            "scan.completed",
        ] {
            assert!(
                actions.contains(&expected),
                "missing audit action {expected}"
            );
        }
        let (status, _) = call(
            fixture.app.clone(),
            "GET",
            "/v1/audit-events",
            &headers("org-api", "developer"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, events) = call_text(fixture.app.clone(), &scan_id, &owner, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(events.contains("event: scan.completed"));
        assert!(events.contains("event: scan.terminal"));
        let completed_sequence = audit["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["action"] == "scan.completed")
            .and_then(|event| event["sequence"].as_i64())
            .unwrap();
        let (status, replay) = call_text(
            fixture.app.clone(),
            &scan_id,
            &owner,
            Some(completed_sequence),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!replay.contains("event: scan.completed"));
        assert!(replay.contains("event: scan.terminal"));
        let (status, _) = call_text(fixture.app, &scan_id, &owner, Some(-1)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn oidc_rest_rejects_invalid_tokens_and_cross_tenant_access() {
        let fixture = fixture();
        let keys: jsonwebtoken::jwk::JwkSet = serde_json::from_value(serde_json::json!({
            "keys": [{"kty":"oct","kid":"oidc-key","k":"dGVzdC1zaWduaW5nLXNlY3JldC1mb3Itb2lkYy1nb29k","alg":"HS256"}]
        }))
        .unwrap();
        let app = build_router(
            fixture.store.clone(),
            fixture.orchestrator.clone(),
            Arc::new(Authenticator::oidc_for_test(
                "https://issuer.example.test",
                "danmo-sec",
                keys,
            )),
        );
        let claims = || {
            serde_json::json!({
                "sub": "oidc-user",
                "iss": "https://issuer.example.test",
                "aud": "danmo-sec",
                "exp": (Utc::now() + TimeDelta::minutes(5)).timestamp(),
                "org_id": "org-oidc-a",
                "roles": ["owner", "security_operator"]
            })
        };
        let token = |claims: serde_json::Value| {
            oidc_test_token(
                "oidc-key",
                jsonwebtoken::Algorithm::HS256,
                b"test-signing-secret-for-oidc-good",
                &claims,
            )
        };
        let owner = vec![(
            "authorization".into(),
            format!("Bearer {}", token(claims())),
        )];
        let project_body = serde_json::json!({
            "name": "oidc-project", "repositoryName": "api", "repositoryPath": "repo"
        });
        let (status, created) = call(
            app.clone(),
            "POST",
            "/v1/projects",
            &owner,
            Some(project_body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let project_id = created["project"]["id"].as_str().unwrap();

        let mut wrong_issuer = claims();
        wrong_issuer["iss"] = serde_json::json!("https://other-issuer.example.test");
        let mut wrong_audience = claims();
        wrong_audience["aud"] = serde_json::json!("other-service");
        let mut expired = claims();
        expired["exp"] = serde_json::json!(1);
        let mut unknown_role = claims();
        unknown_role["roles"] = serde_json::json!(["superuser"]);
        let mut missing_organization = claims();
        missing_organization
            .as_object_mut()
            .unwrap()
            .remove("org_id");
        let invalid_tokens = vec![
            oidc_test_token(
                "oidc-key",
                jsonwebtoken::Algorithm::HS256,
                b"wrong-signing-secret",
                &claims(),
            ),
            token(wrong_issuer),
            token(wrong_audience),
            token(expired),
            oidc_test_token(
                "unknown-key",
                jsonwebtoken::Algorithm::HS256,
                b"test-signing-secret-for-oidc-good",
                &claims(),
            ),
            oidc_test_token(
                "oidc-key",
                jsonwebtoken::Algorithm::HS384,
                b"test-signing-secret-for-oidc-good",
                &claims(),
            ),
            token(unknown_role),
            token(missing_organization),
        ];
        for invalid in invalid_tokens {
            let (status, problem) = call(
                app.clone(),
                "GET",
                "/v1/projects",
                &[("authorization".into(), format!("Bearer {invalid}"))],
                None,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(problem["code"], "unauthorized");
        }

        let mut other_claims = claims();
        other_claims["org_id"] = serde_json::json!("org-oidc-b");
        let other = vec![(
            "authorization".into(),
            format!("Bearer {}", token(other_claims)),
        )];
        let (status, problem) = call(
            app.clone(),
            "GET",
            &format!("/v1/projects/{project_id}/findings"),
            &other,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(problem["code"], "not_found");
        let (status, other_projects) = call(app.clone(), "GET", "/v1/projects", &other, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(other_projects["items"], serde_json::json!([]));
        let (status, other_audit) =
            call(app.clone(), "GET", "/v1/audit-events", &other, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(other_audit["items"], serde_json::json!([]));

        let mut developer_claims = claims();
        developer_claims["roles"] = serde_json::json!(["developer"]);
        let developer = vec![(
            "authorization".into(),
            format!("Bearer {}", token(developer_claims)),
        )];
        let (status, _) = call(
            app.clone(),
            "POST",
            "/v1/projects",
            &developer,
            Some(project_body),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            app.clone(),
            "POST",
            "/v1/projects",
            &owner,
            Some(serde_json::json!({
                "name": "tenant-override", "repositoryName": "api", "repositoryPath": "repo",
                "organizationId": "org-oidc-b"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let (status, projects) = call(app, "GET", "/v1/projects", &owner, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(projects["items"].as_array().unwrap().len(), 1);
        assert_eq!(projects["items"][0]["organizationId"], "org-oidc-a");
    }
}
