use chrono::{DateTime, TimeDelta, Utc};
use danmo_sec_control::{ControlStore, Pagination, PostgresStore, ProjectView, StoreError};
use danmo_sec_domain::{
    new_id, AuditEvent, Confidence, Engagement, EngagementScope, Environment, EvidenceLevel,
    Finding, FindingDraft, NewEngagement, NewScan, Project, Repository, ScanRun, Severity,
};

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-31T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn make_engagement(
    project: &Project,
    repository: &Repository,
    organization_id: &str,
) -> Engagement {
    Engagement::new(
        NewEngagement {
            organization_id: organization_id.into(),
            project_id: project.id.clone(),
            repository_id: repository.id.clone(),
            name: "Passive review".into(),
            environment: Environment::Testing,
            scope: EngagementScope::passive(),
            authorized_by: "security@example.test".into(),
            starts_at: now() - TimeDelta::minutes(1),
            expires_at: now() + TimeDelta::hours(1),
        },
        now(),
    )
    .unwrap()
}

fn audit(organization_id: &str, resource_id: &str) -> AuditEvent {
    AuditEvent::new(
        organization_id,
        "postgres-test",
        "test.observed",
        "test",
        resource_id,
        serde_json::Value::Null,
        now(),
    )
    .unwrap()
}

fn scan(engagement: &Engagement) -> ScanRun {
    ScanRun::queue(
        NewScan {
            organization_id: engagement.organization_id.clone(),
            project_id: engagement.project_id.clone(),
            engagement_id: engagement.id.clone(),
            repository_id: engagement.repository_id.clone(),
            scope_hash: "scope-v1".into(),
            repository_revision: "0123456789abcdef".into(),
            model_id: "security-review-model".into(),
            skill_version: None,
            skill_hash: None,
            idempotency_key: new_id("idem_test_"),
            goal: "Review authorization boundaries".into(),
        },
        now(),
    )
    .unwrap()
}

fn draft() -> FindingDraft {
    FindingDraft {
        rule_id: "CWE-862".into(),
        title: "Missing object authorization".into(),
        severity: Severity::High,
        confidence: Confidence::High,
        evidence_level: EvidenceLevel::CodeConfirmed,
        path: "src/accounts.rs".into(),
        line: 88,
        evidence: "account id reaches the query without an owner predicate".into(),
        prerequisites: "any authenticated user".into(),
        impact: "read another user's account".into(),
        remediation: "enforce ownership in the repository query".into(),
        regression_test: "different owner is rejected".into(),
    }
}

#[allow(clippy::too_many_lines)] // One ordered live-database scenario preserves the business lifecycle.
#[tokio::test]
async fn postgres_enforces_tenancy_transactions_and_stable_finding_merges() {
    let Ok(url) = std::env::var("SEC_TEST_DATABASE_URL") else {
        eprintln!("SEC_TEST_DATABASE_URL is not set; skipping live PostgreSQL verification");
        return;
    };
    let store = PostgresStore::connect(&url).await.unwrap();
    store.readiness().await.unwrap();
    let organization = new_id("org_test_");
    let other_organization = new_id("org_test_");
    let project = Project::new(&organization, format!("project-{}", new_id("")), now()).unwrap();
    let repository = Repository::new(&project.id, "api", "fixtures/api", now()).unwrap();
    store
        .create_project(&project, &repository, &audit(&organization, &project.id))
        .await
        .unwrap();

    assert!(matches!(
        store.project(&other_organization, &project.id).await,
        Err(StoreError::NotFound)
    ));
    assert_eq!(
        store
            .list_projects(&other_organization, Pagination::new(None, None).unwrap())
            .await
            .unwrap()
            .items,
        Vec::<ProjectView>::new()
    );

    let engagement = make_engagement(&project, &repository, &organization);
    store
        .create_engagement(&engagement, &audit(&organization, &engagement.id))
        .await
        .unwrap();
    let cross_tenant = make_engagement(&project, &repository, &other_organization);
    assert!(matches!(
        store
            .create_engagement(&cross_tenant, &audit(&other_organization, &cross_tenant.id),)
            .await,
        Err(StoreError::NotFound)
    ));
    assert!(store
        .engagement_context(&other_organization, &engagement.id)
        .await
        .is_err());

    let mut current = scan(&engagement);
    store
        .create_scan(&current, &audit(&organization, &current.id))
        .await
        .unwrap();
    let mut stale = current.clone();
    let by_key = store
        .scan_by_idempotency_key(&organization, &current.idempotency_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_key.id, current.id);
    let mut duplicate = scan(&engagement);
    duplicate
        .idempotency_key
        .clone_from(&current.idempotency_key);
    assert!(matches!(
        store
            .create_scan(&duplicate, &audit(&organization, &duplicate.id))
            .await,
        Err(StoreError::Conflict(_))
    ));
    current.start(now()).unwrap();
    store
        .update_scan(&current, &audit(&organization, &current.id))
        .await
        .unwrap();
    stale.fail("stale worker", now()).unwrap();
    assert!(matches!(
        store
            .update_scan(&stale, &audit(&organization, &stale.id))
            .await,
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        store.scan(&other_organization, &current.id).await,
        Err(StoreError::NotFound)
    ));
    let current_claim = store
        .claim_scan(
            &organization,
            &current.id,
            "postgres-owner-a",
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
        .unwrap();
    let persisted = store.scan(&organization, &current.id).await.unwrap();
    assert_eq!(persisted.revision, 2);
    assert_eq!(persisted.status, danmo_sec_domain::ScanStatus::Running);

    let first = store
        .upsert_finding(
            &organization,
            &project.id,
            &current.id,
            &current_claim.lease,
            &draft(),
            now(),
            &audit(&organization, &current.id),
        )
        .await
        .unwrap();
    assert!(first.created);
    let replay = store
        .upsert_finding(
            &organization,
            &project.id,
            &current.id,
            &current_claim.lease,
            &draft(),
            now(),
            &audit(&organization, &current.id),
        )
        .await
        .unwrap();
    assert!(!replay.created);
    assert_eq!(replay.finding.occurrences.len(), 1);

    let second_scan = scan(&engagement);
    store
        .create_scan(&second_scan, &audit(&organization, &second_scan.id))
        .await
        .unwrap();
    let second_claim = store
        .claim_scan(
            &organization,
            &second_scan.id,
            "postgres-owner-a",
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
        .unwrap();
    let mut second_running = second_claim.scan.clone();
    second_running.start(now()).unwrap();
    store
        .update_fenced_scan(
            &second_running,
            &second_claim.lease,
            std::time::Duration::from_secs(60),
            &audit(&organization, &second_scan.id),
        )
        .await
        .unwrap();
    let merged = store
        .upsert_finding(
            &organization,
            &project.id,
            &second_scan.id,
            &second_claim.lease,
            &draft(),
            now() + TimeDelta::hours(1),
            &audit(&organization, &second_scan.id),
        )
        .await
        .unwrap();
    assert_eq!(merged.finding.id, first.finding.id);
    assert_eq!(merged.finding.occurrences.len(), 2);

    let findings = store
        .list_findings(
            &organization,
            &project.id,
            Pagination::new(None, None).unwrap(),
        )
        .await
        .unwrap()
        .items;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].occurrences.len(), 2);
    assert_eq!(
        store
            .list_findings(
                &other_organization,
                &project.id,
                Pagination::new(None, None).unwrap(),
            )
            .await
            .unwrap()
            .items,
        Vec::<Finding>::new()
    );
    let audit_count = store
        .list_audit_events(&organization, Pagination::new(None, None).unwrap())
        .await
        .unwrap()
        .items
        .len();
    assert!(audit_count >= 7);
    assert_eq!(
        store
            .list_audit_events(&other_organization, Pagination::new(None, None).unwrap())
            .await
            .unwrap()
            .items,
        Vec::<danmo_sec_domain::AuditEvent>::new()
    );

    let duplicate_project = Project::new(&organization, &project.name, now()).unwrap();
    let duplicate_repository =
        Repository::new(&duplicate_project.id, "other", "fixtures/other", now()).unwrap();
    assert!(store
        .create_project(
            &duplicate_project,
            &duplicate_repository,
            &audit(&organization, &duplicate_project.id),
        )
        .await
        .is_err());
    assert_eq!(
        store
            .list_audit_events(&organization, Pagination::new(None, None).unwrap())
            .await
            .unwrap()
            .items
            .len(),
        audit_count
    );
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn postgres_scan_leases_fence_stale_worker_state_and_findings() {
    let Ok(url) = std::env::var("SEC_TEST_DATABASE_URL") else {
        eprintln!(
            "SEC_TEST_DATABASE_URL is not set; skipping live PostgreSQL fencing verification"
        );
        return;
    };
    let store = PostgresStore::connect(&url).await.unwrap();
    let organization = new_id("org_lease_");
    let project = Project::new(&organization, new_id("lease-project-"), now()).unwrap();
    let repository = Repository::new(&project.id, "repo", "fixtures/lease", now()).unwrap();
    store
        .create_project(&project, &repository, &audit(&organization, &project.id))
        .await
        .unwrap();
    let engagement = make_engagement(&project, &repository, &organization);
    store
        .create_engagement(&engagement, &audit(&organization, &engagement.id))
        .await
        .unwrap();
    let queued = scan(&engagement);
    store
        .create_scan(&queued, &audit(&organization, &queued.id))
        .await
        .unwrap();

    let short_lease = std::time::Duration::from_millis(120);
    let (claim_a, claim_b) = tokio::join!(
        store.claim_scan(&organization, &queued.id, "instance-a", short_lease),
        store.claim_scan(&organization, &queued.id, "instance-b", short_lease),
    );
    let ((Some(first), None) | (None, Some(first))) = (claim_a.unwrap(), claim_b.unwrap()) else {
        panic!("exactly one concurrent claimant must win");
    };
    assert_eq!(first.lease.fencing_token, 1);
    store
        .renew_scan_lease(&organization, &queued.id, &first.lease, short_lease)
        .await
        .unwrap();
    let mut running = first.scan.clone();
    running.start(now()).unwrap();
    store
        .update_fenced_scan(
            &running,
            &first.lease,
            short_lease,
            &audit(&organization, &queued.id),
        )
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(180)).await;
    let second = store
        .claim_scan(
            &organization,
            &queued.id,
            "instance-b",
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.lease.fencing_token, 2);
    assert_eq!(second.scan.revision, 2);

    let mut stale_terminal = running.clone();
    stale_terminal
        .complete("stale worker result", now())
        .unwrap();
    assert!(matches!(
        store
            .update_fenced_scan(
                &stale_terminal,
                &first.lease,
                short_lease,
                &audit(&organization, &queued.id),
            )
            .await,
        Err(StoreError::LeaseLost(_))
    ));
    assert!(matches!(
        store
            .upsert_finding(
                &organization,
                &project.id,
                &queued.id,
                &first.lease,
                &draft(),
                now(),
                &audit(&organization, &queued.id),
            )
            .await,
        Err(StoreError::LeaseLost(_))
    ));
    assert_eq!(
        store
            .list_findings(
                &organization,
                &project.id,
                Pagination::new(None, None).unwrap(),
            )
            .await
            .unwrap()
            .items,
        Vec::<Finding>::new()
    );

    store
        .upsert_finding(
            &organization,
            &project.id,
            &queued.id,
            &second.lease,
            &draft(),
            now(),
            &audit(&organization, &queued.id),
        )
        .await
        .unwrap();
    let mut terminal = second.scan.clone();
    terminal.complete("new owner result", now()).unwrap();
    store
        .update_fenced_scan(
            &terminal,
            &second.lease,
            std::time::Duration::from_secs(60),
            &audit(&organization, &queued.id),
        )
        .await
        .unwrap();
    let persisted = store.scan(&organization, &queued.id).await.unwrap();
    assert_eq!(persisted.status, danmo_sec_domain::ScanStatus::Completed);
    assert_eq!(persisted.summary, "new owner result");
    assert!(store
        .claim_scan(
            &organization,
            &queued.id,
            "instance-c",
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
        .is_none());
}
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn postgres_cursor_pages_are_stable_and_tenant_scoped() {
    let Ok(url) = std::env::var("SEC_TEST_DATABASE_URL") else {
        eprintln!("SEC_TEST_DATABASE_URL is not set; skipping live pagination verification");
        return;
    };
    let store = PostgresStore::connect(&url).await.unwrap();
    let organization = new_id("org_page_");
    let other = new_id("org_page_");
    let mut project_ids = Vec::new();
    for index in 0..3 {
        let project = Project::new(
            &organization,
            format!("page-{index}-{}", new_id("")),
            now() + TimeDelta::seconds(index),
        )
        .unwrap();
        let repository = Repository::new(
            &project.id,
            format!("repo-{index}"),
            format!("fixtures/page-{index}"),
            now(),
        )
        .unwrap();
        store
            .create_project(&project, &repository, &audit(&organization, &project.id))
            .await
            .unwrap();
        project_ids.push(project.id);
    }
    let first = store
        .list_projects(&organization, Pagination::new(Some(2), None).unwrap())
        .await
        .unwrap();
    assert_eq!(first.items.len(), 2);
    assert!(first.next_cursor.is_some());
    let second = store
        .list_projects(
            &organization,
            Pagination::new(Some(2), first.next_cursor.as_deref()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.items.len(), 1);
    assert!(second.next_cursor.is_none());
    let ids: Vec<_> = first
        .items
        .iter()
        .chain(&second.items)
        .map(|project| project.project.id.as_str())
        .collect();
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 3);
    let cross_tenant = store
        .list_projects(
            &other,
            Pagination::new(Some(2), first.next_cursor.as_deref()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_tenant.items, Vec::<ProjectView>::new());

    let scan_project = Project::new(&organization, new_id("scan-project-"), now()).unwrap();
    let scan_repository =
        Repository::new(&scan_project.id, "repo", "fixtures/scan", now()).unwrap();
    store
        .create_project(
            &scan_project,
            &scan_repository,
            &audit(&organization, &scan_project.id),
        )
        .await
        .unwrap();
    let engagement = make_engagement(&scan_project, &scan_repository, &organization);
    store
        .create_engagement(&engagement, &audit(&organization, &engagement.id))
        .await
        .unwrap();
    let scan = scan(&engagement);
    store
        .create_scan(&scan, &audit(&organization, &scan.id))
        .await
        .unwrap();
    let scan_claim = store
        .claim_scan(
            &organization,
            &scan.id,
            "pagination-owner",
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
        .unwrap();
    let mut running = scan_claim.scan.clone();
    running.start(now()).unwrap();
    store
        .update_fenced_scan(
            &running,
            &scan_claim.lease,
            std::time::Duration::from_secs(60),
            &audit(&organization, &scan.id),
        )
        .await
        .unwrap();
    for (index, title) in ["Issue A", "Issue B", "Issue C"].into_iter().enumerate() {
        let mut candidate = draft();
        candidate.title = title.into();
        candidate.line = 90 + u32::try_from(index).unwrap();
        store
            .upsert_finding(
                &organization,
                &scan_project.id,
                &scan.id,
                &scan_claim.lease,
                &candidate,
                now() + TimeDelta::seconds(i64::try_from(index).unwrap()),
                &audit(&organization, &scan.id),
            )
            .await
            .unwrap();
    }
    let first_findings = store
        .list_findings(
            &organization,
            &scan_project.id,
            Pagination::new(Some(2), None).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_findings.items.len(), 2);
    let remaining_findings = store
        .list_findings(
            &organization,
            &scan_project.id,
            Pagination::new(Some(2), first_findings.next_cursor.as_deref()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(remaining_findings.items.len(), 1);

    let first_audit = store
        .list_audit_events(&organization, Pagination::new(Some(2), None).unwrap())
        .await
        .unwrap();
    let second_audit = store
        .list_audit_events(
            &organization,
            Pagination::new(Some(2), first_audit.next_cursor.as_deref()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_audit.items.len(), 2);
    assert_eq!(second_audit.items.len(), 2);
    assert!(second_audit.next_cursor.is_some());
}
