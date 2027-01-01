use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use async_trait::async_trait;
use chrono::{TimeDelta, Utc};
use danmo_sec_agent::{AgentRunnerError, ReviewOutcome, ReviewRequest, SecurityReviewer};
use danmo_sec_control::ControlStore;
use danmo_sec_control::{
    FindingRemediation, Pagination, PostgresStore, RemediationKind, RemediationStatus,
    RetestStatus, ScanOrchestrator, StartScan, StoreError, TriageFinding, WorkflowStore,
};
use danmo_sec_domain::{
    AuditEvent, Confidence, Engagement, EngagementScope, Environment, EvidenceLevel, FindingDraft,
    FindingStatus, NewEngagement, Project, Repository, Severity,
};
use danmo_sec_findings::fingerprint;
use tempfile::TempDir;

struct Reviewer {
    observe: AtomicBool,
}

#[async_trait]
impl SecurityReviewer for Reviewer {
    async fn review(&self, _request: ReviewRequest) -> Result<ReviewOutcome, AgentRunnerError> {
        Ok(ReviewOutcome {
            agent_run_id: "workflow-run".into(),
            summary: "Workflow fixture reviewed".into(),
            candidates: if self.observe.load(Ordering::SeqCst) {
                vec![draft()]
            } else {
                vec![]
            },
            open_questions: vec![],
            limitations: vec!["Deterministic workflow fixture".into()],
            steps_used: 1,
        })
    }

    fn cancel(&self, _scan_id: &str) -> Result<bool, AgentRunnerError> {
        Ok(false)
    }
}

fn draft() -> FindingDraft {
    FindingDraft {
        rule_id: "CWE-862".into(),
        title: "Missing authorization".into(),
        severity: Severity::High,
        confidence: Confidence::High,
        evidence_level: EvidenceLevel::CodeConfirmed,
        path: "main.rs".into(),
        line: 1,
        evidence: "request ID reaches deletion without an owner check".into(),
        prerequisites: "authenticated user".into(),
        impact: "delete another account".into(),
        remediation: "add ownership predicate".into(),
        regression_test: "other owner is rejected".into(),
    }
}

fn audit(organization: &str, resource: &str, action: &str) -> AuditEvent {
    AuditEvent::new(
        organization,
        "workflow-test",
        action,
        "test",
        resource,
        serde_json::Value::Null,
        Utc::now(),
    )
    .unwrap()
}

fn git(repository: &Path, arguments: &[&str]) {
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(arguments)
        .status()
        .unwrap()
        .success());
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn finding_remediation_and_retest_lifecycle_is_transactional_and_reopenable() {
    let Ok(url) = std::env::var("SEC_TEST_DATABASE_URL") else {
        eprintln!("SEC_TEST_DATABASE_URL is not set; skipping workflow integration");
        return;
    };
    let store = Arc::new(PostgresStore::connect(&url).await.unwrap());
    let organization = "org-workflow";
    let temp = TempDir::new().unwrap();
    let repository_path = temp.path().join("repo");
    std::fs::create_dir(&repository_path).unwrap();
    std::fs::write(repository_path.join("main.rs"), "fn main() {}\n").unwrap();
    git(&repository_path, &["init", "-q"]);
    git(
        &repository_path,
        &["config", "user.email", "workflow@example.test"],
    );
    git(&repository_path, &["config", "user.name", "Workflow Test"]);
    git(&repository_path, &["add", "."]);
    git(&repository_path, &["commit", "-qm", "fixture"]);
    let project = Project::new(organization, "workflow", Utc::now()).unwrap();
    let repository = Repository::new(&project.id, "repo", "repo", Utc::now()).unwrap();
    store
        .create_project(
            &project,
            &repository,
            &audit(organization, &project.id, "project.created"),
        )
        .await
        .unwrap();
    let engagement = Engagement::new(
        NewEngagement {
            organization_id: organization.into(),
            project_id: project.id.clone(),
            repository_id: repository.id.clone(),
            name: "workflow".into(),
            environment: Environment::Testing,
            scope: EngagementScope::passive(),
            authorized_by: "owner@example.test".into(),
            starts_at: Utc::now() - TimeDelta::minutes(1),
            expires_at: Utc::now() + TimeDelta::hours(1),
        },
        Utc::now(),
    )
    .unwrap();
    store
        .create_engagement(
            &engagement,
            &audit(organization, &engagement.id, "engagement.created"),
        )
        .await
        .unwrap();
    let reviewer = Arc::new(Reviewer {
        observe: AtomicBool::new(true),
    });
    let orchestrator =
        ScanOrchestrator::new(store.clone(), reviewer.clone(), temp.path(), "mock".into()).unwrap();
    let scan = orchestrator
        .create_scan(StartScan {
            organization_id: organization.into(),
            engagement_id: engagement.id.clone(),
            goal: "Review fixture".into(),
            idempotency_key: "workflow-original".into(),
            actor: "reviewer".into(),
            now: Utc::now(),
        })
        .await
        .unwrap();
    orchestrator
        .wait_for_terminal(organization, &scan.id, std::time::Duration::from_secs(2))
        .await
        .unwrap();
    let mut finding = store
        .list_findings(
            organization,
            &project.id,
            Pagination::new(None, None).unwrap(),
        )
        .await
        .unwrap()
        .items
        .remove(0);
    assert_eq!(finding.revision, 1);
    let original = finding.clone();
    finding = store
        .triage_finding(
            &finding,
            TriageFinding {
                status: FindingStatus::Triaged,
                assignee: Some("owner@example.test".into()),
                note: Some("Reachable and in scope".into()),
                risk_expires_at: None,
            },
            &audit(organization, &finding.id, "finding.triaged"),
        )
        .await
        .unwrap();
    assert_eq!(finding.revision, 2);
    assert!(matches!(
        store
            .triage_finding(
                &original,
                TriageFinding {
                    status: FindingStatus::Triaged,
                    assignee: None,
                    note: None,
                    risk_expires_at: None,
                },
                &audit(organization, &finding.id, "finding.stale")
            )
            .await,
        Err(StoreError::Conflict(_))
    ));

    let remediation = FindingRemediation {
        id: "rem-workflow".into(),
        organization_id: organization.into(),
        project_id: project.id.clone(),
        finding_id: finding.id.clone(),
        kind: RemediationKind::WorkSession,
        external_ref: "work-session-1".into(),
        url: None,
        status: RemediationStatus::InProgress,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    store
        .link_remediation(
            &remediation,
            &audit(organization, &finding.id, "finding.remediation_linked"),
        )
        .await
        .unwrap();
    finding = store.finding(organization, &finding.id).await.unwrap();
    assert_eq!(finding.status, FindingStatus::FixReady);
    assert_eq!(
        store
            .list_remediations(organization, &finding.id)
            .await
            .unwrap()
            .len(),
        1
    );

    let accepted = orchestrator
        .create_retest(
            organization,
            &finding.id,
            None,
            "workflow-retest-present".into(),
            "reviewer",
            Utc::now(),
        )
        .await
        .unwrap();
    let replay = orchestrator
        .create_retest(
            organization,
            &finding.id,
            None,
            "workflow-retest-present".into(),
            "reviewer",
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(replay.retest.id, accepted.retest.id);
    orchestrator
        .wait_for_terminal(
            organization,
            &accepted.scan.id,
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
    let present = store
        .finding_retest(organization, &accepted.retest.id)
        .await
        .unwrap();
    assert_eq!(present.status, RetestStatus::StillPresent);
    assert_eq!(
        store
            .finding(organization, &finding.id)
            .await
            .unwrap()
            .status,
        FindingStatus::Open
    );

    reviewer.observe.store(false, Ordering::SeqCst);
    let accepted = orchestrator
        .create_retest(
            organization,
            &finding.id,
            None,
            "workflow-retest-absent".into(),
            "reviewer",
            Utc::now(),
        )
        .await
        .unwrap();
    orchestrator
        .wait_for_terminal(
            organization,
            &accepted.scan.id,
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
    let absent = store
        .finding_retest(organization, &accepted.retest.id)
        .await
        .unwrap();
    assert_eq!(absent.status, RetestStatus::NotObserved);
    assert!(store
        .resolve_retest(
            &absent,
            "",
            &audit(organization, &absent.id, "retest.invalid"),
            Utc::now()
        )
        .await
        .is_err());
    finding = store
        .resolve_retest(
            &absent,
            "Reviewer verified the ownership predicate and linked CI regression run workflow-123.",
            &audit(organization, &absent.id, "retest.confirmed_resolved"),
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(finding.status, FindingStatus::Resolved);
    assert!(finding.resolution_note.is_some());
    let replay_after_resolution = orchestrator
        .create_retest(
            organization,
            &finding.id,
            None,
            "workflow-retest-absent".into(),
            "reviewer",
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(replay_after_resolution.retest.id, accepted.retest.id);

    reviewer.observe.store(true, Ordering::SeqCst);
    let reopened_scan = orchestrator
        .create_scan(StartScan {
            organization_id: organization.into(),
            engagement_id: engagement.id,
            goal: "Review reopened fixture".into(),
            idempotency_key: "workflow-reopen".into(),
            actor: "reviewer".into(),
            now: Utc::now(),
        })
        .await
        .unwrap();
    orchestrator
        .wait_for_terminal(
            organization,
            &reopened_scan.id,
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
    let reopened = store.finding(organization, &finding.id).await.unwrap();
    assert_eq!(reopened.status, FindingStatus::Open);
    assert_eq!(reopened.occurrences.len(), 3);
    assert_eq!(fingerprint(&draft()).unwrap(), reopened.fingerprint);
    assert!(store.finding("org-other", &finding.id).await.is_err());
    let audit = store
        .list_audit_events(organization, Pagination::new(None, None).unwrap())
        .await
        .unwrap();
    for action in [
        "finding.triaged",
        "finding.remediation_linked",
        "retest.not_observed",
        "retest.confirmed_resolved",
        "finding.resolved",
    ] {
        assert!(
            audit.items.iter().any(|event| event.action == action),
            "missing {action}"
        );
    }
}
