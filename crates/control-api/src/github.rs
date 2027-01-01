use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use chrono::Utc;
use danmo_sec_domain::{AuditEvent, Project, Repository, RepositoryProvider};
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::{ControlStore, StoreError};

const MAX_ARCHIVE_BYTES: usize = 50 * 1024 * 1024;
const MAX_CONTENT_BYTES: usize = 200 * 1024 * 1024;
const MAX_FILES: usize = 10_000;

#[derive(Debug, Clone)]
pub struct GitHubConfig {
    pub api_base_url: String,
    pub archive_base_url: String,
    pub allow_local: bool,
    pub timeout: Duration,
}

impl GitHubConfig {
    pub fn from_env() -> Self {
        Self {
            api_base_url: std::env::var("SEC_GITHUB_API_BASE_URL")
                .unwrap_or_else(|_| "https://api.github.com".into()),
            archive_base_url: std::env::var("SEC_GITHUB_ARCHIVE_BASE_URL")
                .unwrap_or_else(|_| "https://codeload.github.com".into()),
            allow_local: std::env::var("SEC_GITHUB_ALLOW_LOCAL").as_deref() == Ok("true"),
            timeout: Duration::from_secs(60),
        }
    }

    fn validate(&self) -> Result<(), GitHubError> {
        validate_endpoint(
            &self.api_base_url,
            "https://api.github.com",
            self.allow_local,
        )?;
        validate_endpoint(
            &self.archive_base_url,
            "https://codeload.github.com",
            self.allow_local,
        )?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct GitHubService {
    store: Arc<dyn ControlStore>,
    repository_root: PathBuf,
    config: GitHubConfig,
}

impl std::fmt::Debug for GitHubService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GitHubService")
            .field("repository_root", &self.repository_root)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct GitHubImport {
    pub project: Project,
    pub repository: Repository,
}

#[derive(Debug, thiserror::Error)]
pub enum GitHubError {
    #[error("invalid GitHub import: {0}")]
    InvalidInput(String),
    #[error("GitHub configuration: {0}")]
    Configuration(String),
    #[error("GitHub HTTP operation failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("invalid GitHub response: {0}")]
    Remote(String),
    #[error("invalid GitHub source archive: {0}")]
    Archive(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Domain(#[from] danmo_sec_domain::DomainError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("GitHub import I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("GitHub extraction task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

impl GitHubService {
    pub fn new(store: Arc<dyn ControlStore>, repository_root: &Path, config: GitHubConfig) -> Self {
        Self {
            store,
            repository_root: repository_root.to_path_buf(),
            config,
        }
    }

    pub async fn import_repository(
        &self,
        organization_id: &str,
        actor: &str,
        external_id: &str,
        project_name: Option<String>,
    ) -> Result<GitHubImport, GitHubError> {
        self.config.validate()?;
        let (owner, name) = parse_external_id(external_id)?;
        let (default_branch, revision, archive) = self.remote_snapshot(&owner, &name).await?;

        let now = Utc::now();
        let project = Project::new(
            organization_id,
            project_name
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| name.clone()),
            now,
        )?;
        let relative_path = format!("github/{}/{}", project.id, name);
        let destination = self.prepare_destination(&project.id, &name).await?;
        let staging = destination
            .parent()
            .ok_or_else(|| GitHubError::Configuration("snapshot destination has no parent".into()))?
            .join(format!(
                ".incoming-{}",
                danmo_sec_domain::new_id("snapshot_")
            ));
        let extraction = staging.clone();
        let content_hash =
            match tokio::task::spawn_blocking(move || extract_archive(&archive, &extraction))
                .await?
            {
                Ok(hash) => hash,
                Err(error) => {
                    let _ = tokio::fs::remove_dir_all(&staging).await;
                    return Err(error);
                }
            };
        let repository = Repository {
            id: danmo_sec_domain::new_id("repo_"),
            project_id: project.id.clone(),
            name: name.clone(),
            relative_path,
            provider: RepositoryProvider::GitHub,
            external_id: Some(format!("{owner}/{name}")),
            default_branch: Some(default_branch),
            source_revision: Some(revision.clone()),
            content_hash: Some(content_hash),
            created_at: now,
        };
        repository.validate()?;
        tokio::fs::rename(&staging, &destination).await?;
        let audit = AuditEvent::new(
            organization_id,
            actor,
            "github.repository.imported",
            "project",
            &project.id,
            serde_json::json!({
                "repositoryId": repository.id,
                "externalId": repository.external_id,
                "defaultBranch": repository.default_branch,
                "sourceRevision": revision,
                "contentHash": repository.content_hash,
            }),
            now,
        )?;
        if let Err(error) = self
            .store
            .create_project(&project, &repository, &audit)
            .await
        {
            let _ = tokio::fs::remove_dir_all(&destination).await;
            return Err(error.into());
        }
        Ok(GitHubImport {
            project,
            repository,
        })
    }

    async fn remote_snapshot(
        &self,
        owner: &str,
        name: &str,
    ) -> Result<(String, String, Vec<u8>), GitHubError> {
        let client = reqwest::Client::builder()
            .user_agent("danmo-sec/0.1")
            .timeout(self.config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let metadata_url = endpoint(&self.config.api_base_url, &["repos", owner, name])?;
        let metadata: RepositoryMetadata = client
            .get(metadata_url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if !valid_branch(&metadata.default_branch) {
            return Err(GitHubError::Remote("invalid default branch".into()));
        }
        let commit_url = endpoint(
            &self.config.api_base_url,
            &["repos", owner, name, "commits", &metadata.default_branch],
        )?;
        let revision = client
            .get(commit_url)
            .send()
            .await?
            .error_for_status()?
            .json::<CommitMetadata>()
            .await?
            .sha
            .to_ascii_lowercase();
        if revision.len() != 40 || !revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(GitHubError::Remote("invalid commit SHA".into()));
        }
        let archive_url = endpoint(
            &self.config.archive_base_url,
            &[owner, name, "tar.gz", &revision],
        )?;
        let archive = download_archive(&client, archive_url).await?;
        Ok((metadata.default_branch, revision, archive))
    }

    async fn prepare_destination(
        &self,
        project_id: &str,
        name: &str,
    ) -> Result<PathBuf, GitHubError> {
        let repository_root = self.repository_root.canonicalize()?;
        let root = repository_root.join("github");
        tokio::fs::create_dir_all(&root).await?;
        let parent = root.join(project_id);
        tokio::fs::create_dir_all(&parent).await?;
        let canonical = parent.canonicalize()?;
        if !canonical.starts_with(&repository_root) {
            return Err(GitHubError::Configuration(
                "GitHub destination escapes the repository root".into(),
            ));
        }
        let destination = canonical.join(name);
        if destination.exists() {
            return Err(GitHubError::InvalidInput(
                "GitHub destination already exists".into(),
            ));
        }
        Ok(destination)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RepositoryMetadata {
    default_branch: String,
}

#[derive(Deserialize)]
struct CommitMetadata {
    sha: String,
}

fn validate_endpoint(value: &str, expected: &str, allow_local: bool) -> Result<(), GitHubError> {
    let value = value.trim_end_matches('/');
    if value == expected {
        return Ok(());
    }
    let url = Url::parse(value).map_err(|error| GitHubError::Configuration(error.to_string()))?;
    let loopback = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if !allow_local || url.scheme() != "http" || !loopback {
        return Err(GitHubError::Configuration(
            "GitHub endpoints are fixed; local HTTP requires SEC_GITHUB_ALLOW_LOCAL=true".into(),
        ));
    }
    Ok(())
}

fn endpoint(base: &str, segments: &[&str]) -> Result<Url, GitHubError> {
    let mut url =
        Url::parse(base).map_err(|error| GitHubError::Configuration(error.to_string()))?;
    url.path_segments_mut()
        .map_err(|()| GitHubError::Configuration("endpoint cannot contain path segments".into()))?
        .pop_if_empty()
        .extend(segments);
    Ok(url)
}

async fn download_archive(client: &reqwest::Client, url: Url) -> Result<Vec<u8>, GitHubError> {
    let response = client.get(url).send().await?.error_for_status()?;
    if response
        .content_length()
        .is_some_and(|size| size > MAX_ARCHIVE_BYTES as u64)
    {
        return Err(GitHubError::Archive(
            "compressed archive exceeds 50 MiB".into(),
        ));
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if bytes.len().saturating_add(chunk.len()) > MAX_ARCHIVE_BYTES {
            return Err(GitHubError::Archive(
                "compressed archive exceeds 50 MiB".into(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn extract_archive(bytes: &[u8], destination: &Path) -> Result<String, GitHubError> {
    std::fs::create_dir(destination)?;
    let mut archive = tar::Archive::new(GzDecoder::new(bytes));
    let mut files = Vec::new();
    let mut total = 0usize;
    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path()?.into_owned();
        let relative = archive_relative_path(&path)?;
        if relative.as_os_str().is_empty() {
            if entry.header().entry_type().is_dir() {
                continue;
            }
            return Err(GitHubError::Archive(
                "source file has no top-level archive directory".into(),
            ));
        }
        let relative_text = relative
            .to_str()
            .ok_or_else(|| GitHubError::Archive("path is not UTF-8".into()))?;
        let target = destination.join(&relative);
        if entry.header().entry_type().is_dir() {
            std::fs::create_dir_all(target)?;
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(GitHubError::Archive(format!(
                "links and special files are not allowed: {relative_text}"
            )));
        }
        if files.len() >= MAX_FILES {
            return Err(GitHubError::Archive("archive exceeds 10,000 files".into()));
        }
        let size = usize::try_from(entry.size())
            .map_err(|_| GitHubError::Archive("file size overflow".into()))?;
        if total.saturating_add(size) > MAX_CONTENT_BYTES {
            return Err(GitHubError::Archive(
                "archive exceeds 200 MiB uncompressed".into(),
            ));
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut contents = Vec::with_capacity(size);
        entry.take(size as u64 + 1).read_to_end(&mut contents)?;
        if contents.len() != size {
            return Err(GitHubError::Archive("truncated file entry".into()));
        }
        std::fs::write(&target, &contents)?;
        total += size;
        files.push((relative_text.to_owned(), contents));
    }
    Ok(hash_files(files))
}

fn archive_relative_path(path: &Path) -> Result<PathBuf, GitHubError> {
    let text = path
        .to_str()
        .ok_or_else(|| GitHubError::Archive("path is not UTF-8".into()))?;
    if text.contains('\\') || path.components().any(|part| part.as_os_str() == ".git") {
        return Err(GitHubError::Archive("unsafe path component".into()));
    }
    danmo_sec_domain::validate_relative_path(text)?;
    let mut components = path.components();
    components.next();
    Ok(components.as_path().to_path_buf())
}

fn hash_files(mut files: Vec<(String, Vec<u8>)>) -> String {
    files.sort_by(|left, right| left.0.cmp(&right.0));
    let mut hasher = Sha256::new();
    for (path, contents) in files {
        hasher.update((path.len() as u64).to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update((contents.len() as u64).to_be_bytes());
        hasher.update(contents);
    }
    hex_digest(hasher)
}

pub(crate) async fn verify_snapshot(path: &Path, expected: &str) -> Result<(), GitHubError> {
    let path = path.to_path_buf();
    let actual = tokio::task::spawn_blocking(move || {
        let mut files = Vec::new();
        let mut total = 0usize;
        collect_files(&path, &path, &mut files, &mut total)?;
        Ok::<_, GitHubError>(hash_files(files))
    })
    .await??;
    if actual != expected {
        return Err(GitHubError::Archive(
            "source snapshot content hash changed".into(),
        ));
    }
    Ok(())
}

fn collect_files(
    root: &Path,
    directory: &Path,
    files: &mut Vec<(String, Vec<u8>)>,
    total: &mut usize,
) -> Result<(), GitHubError> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            return Err(GitHubError::Archive("snapshot contains a symlink".into()));
        }
        let path = entry.path();
        if file_type.is_dir() {
            if entry.file_name() == ".git" {
                return Err(GitHubError::Archive("snapshot contains .git".into()));
            }
            collect_files(root, &path, files, total)?;
            continue;
        }
        if !file_type.is_file() {
            return Err(GitHubError::Archive(
                "snapshot contains a special file".into(),
            ));
        }
        let relative = path
            .strip_prefix(root)
            .map_err(|error| GitHubError::Archive(error.to_string()))?;
        let name = relative
            .components()
            .map(|part| {
                part.as_os_str()
                    .to_str()
                    .ok_or_else(|| GitHubError::Archive("path is not UTF-8".into()))
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("/");
        let size = usize::try_from(entry.metadata()?.len())
            .map_err(|_| GitHubError::Archive("snapshot file size overflow".into()))?;
        if total.saturating_add(size) > MAX_CONTENT_BYTES {
            return Err(GitHubError::Archive(
                "snapshot exceeds 200 MiB uncompressed".into(),
            ));
        }
        let contents = std::fs::read(&path)?;
        *total = total.saturating_add(contents.len());
        if *total > MAX_CONTENT_BYTES {
            return Err(GitHubError::Archive(
                "snapshot exceeds 200 MiB uncompressed".into(),
            ));
        }
        files.push((name, contents));
        if files.len() > MAX_FILES {
            return Err(GitHubError::Archive("snapshot exceeds 10,000 files".into()));
        }
    }
    Ok(())
}

fn hex_digest(hasher: Sha256) -> String {
    use std::fmt::Write as _;
    hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut output, byte| {
            let _ = write!(output, "{byte:02x}");
            output
        })
}

fn parse_external_id(value: &str) -> Result<(String, String), GitHubError> {
    let mut parts = value.trim().split('/');
    let owner = parts.next().unwrap_or_default();
    let repository = parts.next().unwrap_or_default();
    if parts.next().is_some()
        || owner.is_empty()
        || owner.len() > 39
        || !owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || repository.is_empty()
        || repository.len() > 100
        || matches!(repository, "." | "..")
        || Path::new(repository)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("git"))
        || !repository
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(GitHubError::InvalidInput(
            "repository must be a canonical owner/repository name without .git".into(),
        ));
    }
    Ok((owner.into(), repository.into()))
}

fn valid_branch(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && !value.starts_with('/')
        && !value.ends_with('/')
        && !value.contains("..")
        && !value.contains("@{")
        && !value.contains("//")
        && value.bytes().all(|byte| {
            byte > 0x20
                && byte != 0x7f
                && !matches!(byte, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    #[test]
    fn github_names_and_remote_branches_are_strict() {
        assert_eq!(
            parse_external_id("octocat/Hello-World").unwrap(),
            ("octocat".into(), "Hello-World".into())
        );
        for invalid in [
            "octocat",
            "a/b/c",
            "a/repo.git",
            "../repo",
            "a/repo/evil",
            "a/re po",
        ] {
            assert!(parse_external_id(invalid).is_err(), "accepted {invalid}");
        }
        assert!(valid_branch("main"));
        assert!(valid_branch("release/2027-01"));
        for invalid in ["", "../main", "main..evil", "main evil", "/main", "main/"] {
            assert!(!valid_branch(invalid), "accepted {invalid}");
        }
    }

    #[test]
    fn archive_paths_are_validated_before_removing_the_top_directory() {
        for invalid in [
            "../escape",
            "root/../escape",
            "/etc/passwd",
            "root/.git/config",
            "root\\windows",
        ] {
            assert!(
                archive_relative_path(Path::new(invalid)).is_err(),
                "accepted {invalid}"
            );
        }
        assert_eq!(
            archive_relative_path(Path::new("root/src/main.rs")).unwrap(),
            PathBuf::from("src/main.rs")
        );
    }

    #[tokio::test]
    async fn local_protocol_fixture_imports_and_verifies_a_fixed_snapshot() {
        let server = MockServer::start().await;
        let revision = "a".repeat(40);
        Mock::given(method("GET"))
            .and(path("/repos/acme/demo"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"defaultBranch":"main"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/demo/commits/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"sha":revision})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/acme/demo/tar.gz/{revision}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive_fixture()))
            .mount(&server)
            .await;
        let temp = tempfile::tempdir().unwrap();
        let store = Arc::new(crate::memory::MemoryStore::default());
        let service = GitHubService::new(
            store,
            temp.path(),
            GitHubConfig {
                api_base_url: server.uri(),
                archive_base_url: server.uri(),
                allow_local: true,
                timeout: Duration::from_secs(10),
            },
        );
        let imported = service
            .import_repository("org-test", "owner", "acme/demo", None)
            .await
            .unwrap();
        assert_eq!(imported.repository.provider, RepositoryProvider::GitHub);
        assert_eq!(
            imported.repository.external_id.as_deref(),
            Some("acme/demo")
        );
        assert_eq!(imported.repository.default_branch.as_deref(), Some("main"));
        assert_eq!(
            imported.repository.source_revision.as_deref(),
            Some(revision.as_str())
        );
        assert_eq!(imported.repository.content_hash.as_ref().unwrap().len(), 64);
        let checkout = temp.path().join(&imported.repository.relative_path);
        assert_eq!(
            std::fs::read_to_string(checkout.join("main.rs")).unwrap(),
            "fn main() {}\n"
        );
        assert!(!checkout.join(".git").exists());
        verify_snapshot(
            &checkout,
            imported.repository.content_hash.as_ref().unwrap(),
        )
        .await
        .unwrap();
        std::fs::write(checkout.join("main.rs"), "changed").unwrap();
        assert!(verify_snapshot(
            &checkout,
            imported.repository.content_hash.as_ref().unwrap()
        )
        .await
        .is_err());
    }

    fn archive_fixture() -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let contents = b"fn main() {}\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "root/main.rs", &contents[..])
            .unwrap();
        archive.into_inner().unwrap().finish().unwrap()
    }

    #[tokio::test]
    #[ignore = "real public GitHub import; run explicitly"]
    async fn imports_public_github_head() {
        let temp = tempfile::tempdir().unwrap();
        let store = Arc::new(crate::memory::MemoryStore::default());
        let service = GitHubService::new(store, temp.path(), GitHubConfig::from_env());
        let imported = service
            .import_repository("org-live", "live-acceptance", "octocat/Hello-World", None)
            .await
            .unwrap();
        let revision = imported.repository.source_revision.clone().unwrap();
        verify_snapshot(
            &temp.path().join(&imported.repository.relative_path),
            imported.repository.content_hash.as_ref().unwrap(),
        )
        .await
        .unwrap();
        println!(
            "{}",
            serde_json::json!({
                "status": "passed", "externalId": imported.repository.external_id,
                "defaultBranch": imported.repository.default_branch, "sourceRevision": revision,
                "contentHash": imported.repository.content_hash,
                "source": "public-github-api-and-codeload", "credentials": false,
            })
        );
    }
}
