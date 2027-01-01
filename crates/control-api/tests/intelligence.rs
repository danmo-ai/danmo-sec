use std::{io::Write, time::Duration};

use chrono::Utc;
use danmo_sec_control::{
    ControlStore, IntelligenceConfig, IntelligenceService, IntelligenceStore, Pagination,
    PostgresStore, StoreError,
};
use danmo_sec_domain::{new_id, AuditEvent, Project, Repository};
use danmo_sec_intelligence::{
    parse_osv_record, DependencyInput, ExposureStatus, SourceKind, SourceRunStatus, SyncMode,
};
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

fn osv_record(id: &str, cve: &str, fixed: &str) -> Value {
    json!({
        "id": id,
        "aliases": [cve],
        "summary": "Vulnerable demo package",
        "details": "fixture",
        "published": "2026-12-30T00:00:00Z",
        "modified": "2026-12-31T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "crates.io", "name": "demo"},
            "ranges": [{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":fixed}]}]
        }]
    })
}

fn dependency(version: &str) -> DependencyInput {
    DependencyInput {
        ecosystem: "crates.io".into(),
        name: "demo".into(),
        version: version.into(),
        purl: Some(format!("pkg:cargo/demo@{version}")),
        source_file: "Cargo.lock".into(),
    }
}

fn audit(organization: &str, project: &str) -> AuditEvent {
    AuditEvent::new(
        organization,
        "intelligence-test",
        "dependency_snapshot.created",
        "project",
        project,
        Value::Null,
        Utc::now(),
    )
    .unwrap()
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn intelligence_sync_aliases_inventory_exposures_and_fencing_work_on_postgres() {
    let Ok(url) = std::env::var("SEC_TEST_DATABASE_URL") else {
        eprintln!("SEC_TEST_DATABASE_URL is not set; skipping live intelligence verification");
        return;
    };
    let store = PostgresStore::connect(&url).await.unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/osv/modified_id.csv"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("2026-12-31T00:00:00Z,crates.io/GHSA-1\n"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/osv/vulns/GHSA-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(osv_record(
            "GHSA-1",
            "CVE-2026-0001",
            "1.2.0",
        )))
        .mount(&server)
        .await;
    let kev = json!({
        "catalogVersion":"2026.12.31", "dateReleased":"2026-12-31T00:00:00Z",
        "vulnerabilities":[{
            "cveID":"CVE-2026-0001", "vulnerabilityName":"Demo vulnerability",
            "shortDescription":"fixture", "dateAdded":"2026-12-31",
            "knownRansomwareCampaignUse":"Unknown"
        }]
    });
    Mock::given(method("GET"))
        .and(path("/kev"))
        .respond_with(ResponseTemplate::new(200).set_body_json(kev))
        .mount(&server)
        .await;
    let nvd = json!({
        "resultsPerPage":1,"startIndex":0,"totalResults":1,
        "vulnerabilities":[{"cve":{
            "id":"CVE-2026-0001", "vulnStatus":"Analyzed",
            "published":"2026-12-30T00:00:00Z", "lastModified":"2026-12-31T00:00:00Z",
            "descriptions":[{"lang":"en","value":"NVD fixture"}]
        }}]
    });
    Mock::given(method("GET"))
        .and(path("/nvd"))
        .respond_with(ResponseTemplate::new(200).set_body_json(nvd))
        .mount(&server)
        .await;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"#model_version:v5,score_date:2026-12-31\ncve,epss,percentile\nCVE-2026-0001,0.75,0.9\n").unwrap();
    let epss = encoder.finish().unwrap();
    Mock::given(method("GET"))
        .and(path("/epss"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(epss))
        .mount(&server)
        .await;
    let github = json!({"data":{"securityAdvisories":{
        "nodes":[{
            "ghsaId":"GHSA-1","cveId":"CVE-2026-0001","summary":"GitHub fixture","description":"fixture",
            "publishedAt":"2026-12-30T00:00:00Z","updatedAt":"2026-12-31T00:00:00Z","withdrawnAt":null,
            "vulnerabilities":{"nodes":[{"package":{"ecosystem":"RUST","name":"demo"},"vulnerableVersionRange":">= 1.0.0, < 1.2.0","firstPatchedVersion":{"identifier":"1.2.0"}}],"pageInfo":{"hasNextPage":false}}
        }],
        "pageInfo":{"hasNextPage":false,"endCursor":"cursor-1"}
    }}});
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .respond_with(ResponseTemplate::new(200).set_body_json(github))
        .mount(&server)
        .await;
    let mut zip_bytes = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut zip_bytes);
        writer
            .start_file(
                "crates.io/GHSA-3.json",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        writer
            .write_all(
                &serde_json::to_vec(&osv_record("GHSA-3", "CVE-2026-0003", "2.0.0")).unwrap(),
            )
            .unwrap();
        writer.finish().unwrap();
    }
    Mock::given(method("GET"))
        .and(path("/osv/all.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(zip_bytes.into_inner()))
        .mount(&server)
        .await;

    let config = IntelligenceConfig {
        data_dir: tempfile::tempdir().unwrap().keep(),
        osv_base_url: format!("{}/osv", server.uri()),
        osv_api_url: format!("{}/osv/vulns", server.uri()),
        kev_url: format!("{}/kev", server.uri()),
        nvd_url: format!("{}/nvd", server.uri()),
        epss_url: format!("{}/epss", server.uri()),
        github_url: format!("{}/graphql", server.uri()),
        github_token: Some("explicit-test-token".into()),
        batch_size: 100,
        ..Default::default()
    };
    let service = IntelligenceService::new(std::sync::Arc::new(store.clone()), config.clone());
    for source in [
        SourceKind::Osv,
        SourceKind::CisaKev,
        SourceKind::Nvd,
        SourceKind::Epss,
        SourceKind::GithubAdvisory,
    ] {
        let status = service
            .sync_wait(source, SyncMode::Incremental)
            .await
            .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(status.status, SourceRunStatus::Ready, "{source}");
    }
    let advisory = service.advisory("CVE-2026-0001").await.unwrap();
    assert_eq!(advisory.attributions.len(), 5);
    assert!(advisory.advisory.known_exploited);
    assert_eq!(advisory.advisory.epss_score, Some(0.75));
    assert_eq!(advisory.affected.len(), 2);

    let organization = new_id("org_intel_");
    let other_organization = new_id("org_intel_");
    let project = Project::new(&organization, new_id("intel-project-"), Utc::now()).unwrap();
    let repository = Repository::new(&project.id, "repo", "fixtures/intel", Utc::now()).unwrap();
    store
        .create_project(&project, &repository, &audit(&organization, &project.id))
        .await
        .unwrap();
    let other_project =
        Project::new(&other_organization, new_id("intel-other-"), Utc::now()).unwrap();
    let other_repository = Repository::new(
        &other_project.id,
        "repo",
        "fixtures/intel-other",
        Utc::now(),
    )
    .unwrap();
    store
        .create_project(
            &other_project,
            &other_repository,
            &audit(&other_organization, &other_project.id),
        )
        .await
        .unwrap();

    let inventory = store
        .refresh_inventory(
            &organization,
            &project.id,
            "0123456789abcdef",
            &[dependency("1.1.0")],
            Utc::now(),
            &audit(&organization, &project.id),
        )
        .await
        .unwrap();
    assert_eq!(inventory.exposures.len(), 1);
    assert_eq!(inventory.exposures[0].status, ExposureStatus::Open);
    assert!(store
        .list_exposures(
            &other_organization,
            &other_project.id,
            Pagination::new(None, None).unwrap()
        )
        .await
        .unwrap()
        .items
        .is_empty());

    let fixed = store
        .refresh_inventory(
            &organization,
            &project.id,
            "1123456789abcdef",
            &[dependency("1.2.0")],
            Utc::now(),
            &audit(&organization, &project.id),
        )
        .await
        .unwrap();
    assert!(fixed.exposures.is_empty());
    let exposures = store
        .list_exposures(
            &organization,
            &project.id,
            Pagination::new(None, None).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exposures.items[0].status, ExposureStatus::Resolved);

    let new_record = parse_osv_record(osv_record("GHSA-2", "CVE-2026-0002", "1.3.0")).unwrap();
    let lease = store
        .begin_intelligence_sync(
            SourceKind::Osv,
            SyncMode::Incremental,
            "new-advisory",
            Duration::from_secs(60),
            Utc::now(),
        )
        .await
        .unwrap()
        .unwrap();
    store
        .apply_intelligence_batch(&lease, &[new_record], Some("new-cursor"), false, Utc::now())
        .await
        .unwrap();
    store
        .finish_intelligence_sync(&lease, None, false, Utc::now())
        .await
        .unwrap();
    let rematched = store
        .list_exposures(
            &organization,
            &project.id,
            Pagination::new(None, None).unwrap(),
        )
        .await
        .unwrap();
    assert!(rematched
        .items
        .iter()
        .any(|exposure| exposure.primary_id == "CVE-2026-0002"
            && exposure.status == ExposureStatus::Open));

    let full_status = service
        .sync_wait(SourceKind::Osv, SyncMode::Full)
        .await
        .unwrap();
    assert_eq!(full_status.status, SourceRunStatus::Ready);
    assert!(service.advisory("CVE-2026-0003").await.is_ok());

    let cve_source = tempfile::tempdir().unwrap();
    git(cve_source.path(), &["init", "-q", "-b", "main"]);
    git(
        cve_source.path(),
        &["config", "user.email", "intel@example.test"],
    );
    git(
        cve_source.path(),
        &["config", "user.name", "Intelligence Test"],
    );
    write_cve(cve_source.path(), "Initial CVE fixture");
    git(cve_source.path(), &["add", "."]);
    git(cve_source.path(), &["commit", "-qm", "initial"]);
    let mut cve_config = config.clone();
    cve_config.data_dir = tempfile::tempdir().unwrap().keep();
    cve_config.cve_repository = url::Url::from_file_path(cve_source.path())
        .unwrap()
        .to_string();
    cve_config.allow_local_cve = true;
    let cve_service = IntelligenceService::new(std::sync::Arc::new(store.clone()), cve_config);
    cve_service
        .sync_wait(SourceKind::CveList, SyncMode::Full)
        .await
        .unwrap();
    assert_eq!(
        cve_service
            .advisory("CVE-2026-0004")
            .await
            .unwrap()
            .advisory
            .summary,
        "Initial CVE fixture"
    );
    write_cve(cve_source.path(), "Updated CVE fixture");
    git(cve_source.path(), &["add", "."]);
    git(cve_source.path(), &["commit", "-qm", "update"]);
    cve_service
        .sync_wait(SourceKind::CveList, SyncMode::Incremental)
        .await
        .unwrap();
    assert_eq!(
        cve_service
            .advisory("CVE-2026-0004")
            .await
            .unwrap()
            .advisory
            .summary,
        "Updated CVE fixture"
    );

    let stale = store
        .begin_intelligence_sync(
            SourceKind::Nvd,
            SyncMode::Incremental,
            "stale",
            Duration::from_millis(50),
            Utc::now(),
        )
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let current = store
        .begin_intelligence_sync(
            SourceKind::Nvd,
            SyncMode::Incremental,
            "current",
            Duration::from_secs(60),
            Utc::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(current.fencing_token > stale.fencing_token);
    assert!(matches!(
        store
            .apply_intelligence_batch(&stale, &[], None, false, Utc::now())
            .await,
        Err(StoreError::LeaseLost(_))
    ));
    assert!(store
        .begin_intelligence_sync(
            SourceKind::Nvd,
            SyncMode::Incremental,
            "third",
            Duration::from_secs(60),
            Utc::now()
        )
        .await
        .unwrap()
        .is_none());
    store
        .finish_intelligence_sync(&current, None, false, Utc::now())
        .await
        .unwrap();

    let empty_kev = store
        .begin_intelligence_sync(
            SourceKind::CisaKev,
            SyncMode::Full,
            "kev-empty",
            Duration::from_secs(60),
            Utc::now(),
        )
        .await
        .unwrap()
        .unwrap();
    store
        .apply_intelligence_batch(&empty_kev, &[], Some("empty"), false, Utc::now())
        .await
        .unwrap();
    store
        .finish_intelligence_sync(&empty_kev, None, true, Utc::now())
        .await
        .unwrap();
    assert!(
        !service
            .advisory("CVE-2026-0001")
            .await
            .unwrap()
            .advisory
            .known_exploited
    );
}
use std::io::Cursor;

fn git(repository: &std::path::Path, arguments: &[&str]) {
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(arguments)
        .status()
        .unwrap()
        .success());
}

fn write_cve(repository: &std::path::Path, title: &str) {
    let directory = repository.join("cves/2026");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(
        directory.join("CVE-2026-0004.json"),
        serde_json::to_vec(&json!({
            "cveMetadata": {"cveId":"CVE-2026-0004","state":"PUBLISHED","datePublished":"2026-12-30T00:00:00Z","dateUpdated":"2026-12-31T00:00:00Z"},
            "containers": {"cna": {"title":title,"descriptions":[{"lang":"en","value":"Local CVE connector fixture"}]}}
        }))
        .unwrap(),
    )
    .unwrap();
}
