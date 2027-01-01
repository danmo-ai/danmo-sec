use std::{
    collections::BTreeSet,
    io::{Cursor, Read},
    net::IpAddr,
    path::Path,
    time::Duration,
};

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use danmo_sec_intelligence::{
    parse_cve_record, parse_epss_csv, parse_github_advisory, parse_kev, parse_nvd_record,
    parse_osv_record, FeedSnapshot, SourceKind, SyncMode,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::{IntelligenceService, IntelligenceServiceError, IntelligenceSyncLease};

const MAX_FEED_BYTES: usize = 64 * 1024 * 1024;
const MAX_ZIP_BYTES: usize = 512 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;

impl IntelligenceService {
    pub(crate) async fn execute_connector(
        &self,
        lease: &IntelligenceSyncLease,
    ) -> Result<(), IntelligenceServiceError> {
        match lease.source {
            SourceKind::Osv => self.sync_osv(lease).await,
            SourceKind::CisaKev => self.sync_kev(lease).await,
            SourceKind::Epss => self.sync_epss(lease).await,
            SourceKind::Nvd => self.sync_nvd(lease).await,
            SourceKind::GithubAdvisory => self.sync_github(lease).await,
            SourceKind::CveList => self.sync_cve_list(lease).await,
        }
    }

    async fn sync_kev(
        &self,
        lease: &IntelligenceSyncLease,
    ) -> Result<(), IntelligenceServiceError> {
        let bytes = self
            .fetch_bytes(
                &self.config.kev_url,
                lease.source,
                MAX_FEED_BYTES,
                None,
                None,
            )
            .await?;
        let raw: Value = serde_json::from_slice(&bytes)?;
        let feed = parse_kev(&raw)?;
        self.apply_feed(lease, feed).await
    }

    async fn sync_epss(
        &self,
        lease: &IntelligenceSyncLease,
    ) -> Result<(), IntelligenceServiceError> {
        let bytes = self
            .fetch_bytes(
                &self.config.epss_url,
                lease.source,
                MAX_FEED_BYTES,
                None,
                None,
            )
            .await?;
        let decoder = flate2::read::GzDecoder::new(Cursor::new(bytes));
        let mut text = String::new();
        decoder
            .take(MAX_FEED_BYTES as u64 + 1)
            .read_to_string(&mut text)?;
        if text.len() > MAX_FEED_BYTES {
            return Err(IntelligenceServiceError::Archive(
                "EPSS decompressed data exceeds limit".into(),
            ));
        }
        let feed = parse_epss_csv(&text)?;
        self.apply_feed(lease, feed).await
    }

    async fn apply_feed(
        &self,
        lease: &IntelligenceSyncLease,
        feed: FeedSnapshot,
    ) -> Result<(), IntelligenceServiceError> {
        if feed.records.is_empty() {
            self.store
                .apply_intelligence_batch(lease, &[], Some(&feed.cursor), false, Utc::now())
                .await?;
            return Ok(());
        }
        for (index, chunk) in feed.records.chunks(self.config.batch_size).enumerate() {
            let has_more = (index + 1) * self.config.batch_size < feed.records.len();
            if lease.source == SourceKind::Epss {
                self.store
                    .apply_signal_batch(
                        lease,
                        chunk,
                        (!has_more).then_some(feed.cursor.as_str()),
                        has_more,
                        Utc::now(),
                    )
                    .await?;
            } else {
                self.store
                    .apply_intelligence_batch(
                        lease,
                        chunk,
                        (!has_more).then_some(feed.cursor.as_str()),
                        has_more,
                        Utc::now(),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn sync_osv(
        &self,
        lease: &IntelligenceSyncLease,
    ) -> Result<(), IntelligenceServiceError> {
        if !self.config.osv_ids.is_empty() {
            let mut records = Vec::new();
            for id in &self.config.osv_ids {
                let mut url = Url::parse(&format!(
                    "{}/",
                    self.config.osv_api_url.trim_end_matches('/')
                ))
                .map_err(|error| IntelligenceServiceError::Configuration(error.to_string()))?;
                url.path_segments_mut()
                    .map_err(|()| {
                        IntelligenceServiceError::Configuration(
                            "OSV API URL cannot be a base".into(),
                        )
                    })?
                    .pop_if_empty()
                    .push(id);
                let bytes = self
                    .fetch_bytes(url.as_str(), SourceKind::Osv, MAX_RECORD_BYTES, None, None)
                    .await?;
                records.push(parse_osv_record(serde_json::from_slice(&bytes)?)?);
            }
            self.store
                .apply_intelligence_batch(
                    lease,
                    &records,
                    lease.cursor.as_deref(),
                    false,
                    Utc::now(),
                )
                .await?;
            return Ok(());
        }
        if lease.mode == SyncMode::Full {
            return self.sync_osv_full(lease).await;
        }
        let url = format!(
            "{}/modified_id.csv",
            self.config.osv_base_url.trim_end_matches('/')
        );
        let bytes = self
            .fetch_bytes(&url, SourceKind::Osv, MAX_FEED_BYTES, None, None)
            .await?;
        let text = String::from_utf8(bytes)
            .map_err(|error| IntelligenceServiceError::Request(error.to_string()))?;
        let mut entries = text
            .lines()
            .filter_map(|line| {
                let (modified, path) = line.split_once(',')?;
                let modified = DateTime::parse_from_rfc3339(modified.trim())
                    .ok()?
                    .with_timezone(&Utc);
                let id = path.trim().rsplit('/').next()?.to_owned();
                Some(OsvCursor { modified, id })
            })
            .collect::<Vec<_>>();
        entries.sort_by(|left, right| {
            left.modified
                .cmp(&right.modified)
                .then(left.id.cmp(&right.id))
        });
        let cursor = lease.cursor.as_deref().map(parse_osv_cursor).transpose()?;
        entries.retain(|entry| {
            cursor.as_ref().is_none_or(|cursor| {
                (entry.modified, entry.id.as_str()) > (cursor.modified, cursor.id.as_str())
            })
        });
        if entries.is_empty() {
            self.store
                .apply_intelligence_batch(lease, &[], lease.cursor.as_deref(), false, Utc::now())
                .await?;
            return Ok(());
        }
        let mut offset = 0usize;
        while offset < entries.len() {
            let end = (offset + self.config.batch_size.min(100)).min(entries.len());
            let mut records = Vec::new();
            for entry in &entries[offset..end] {
                let mut url = Url::parse(&format!(
                    "{}/",
                    self.config.osv_api_url.trim_end_matches('/')
                ))
                .map_err(|error| IntelligenceServiceError::Configuration(error.to_string()))?;
                url.path_segments_mut()
                    .map_err(|()| {
                        IntelligenceServiceError::Configuration(
                            "OSV API URL cannot be a base".into(),
                        )
                    })?
                    .pop_if_empty()
                    .push(&entry.id);
                let bytes = self
                    .fetch_bytes(url.as_str(), SourceKind::Osv, MAX_RECORD_BYTES, None, None)
                    .await?;
                records.push(parse_osv_record(serde_json::from_slice(&bytes)?)?);
            }
            let next = serde_json::to_string(&entries[end - 1])?;
            let has_more = end < entries.len();
            self.store
                .apply_intelligence_batch(lease, &records, Some(&next), has_more, Utc::now())
                .await?;
            offset = end;
        }
        Ok(())
    }

    async fn sync_osv_full(
        &self,
        lease: &IntelligenceSyncLease,
    ) -> Result<(), IntelligenceServiceError> {
        let url = format!("{}/all.zip", self.config.osv_base_url.trim_end_matches('/'));
        let bytes = self
            .fetch_bytes(&url, SourceKind::Osv, MAX_ZIP_BYTES, None, None)
            .await?;
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
            .map_err(|error| IntelligenceServiceError::Archive(error.to_string()))?;
        if archive.len() > 1_000_000 {
            return Err(IntelligenceServiceError::Archive(
                "OSV archive contains too many files".into(),
            ));
        }
        let mut latest: Option<OsvCursor> = None;
        let mut batch = Vec::new();
        for index in 0..archive.len() {
            let file = archive
                .by_index(index)
                .map_err(|error| IntelligenceServiceError::Archive(error.to_string()))?;
            let name = file
                .name()
                .map_err(|error| IntelligenceServiceError::Archive(error.to_string()))?
                .into_owned();
            if file.is_dir() || !is_json_path(&name) {
                continue;
            }
            let mut bytes = Vec::new();
            file.take((MAX_RECORD_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_RECORD_BYTES {
                return Err(IntelligenceServiceError::Archive(
                    "OSV record exceeds size limit".into(),
                ));
            }
            let raw: Value = serde_json::from_slice(&bytes)?;
            if let Some(modified) = raw
                .get("modified")
                .and_then(Value::as_str)
                .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            {
                let cursor = OsvCursor {
                    modified: modified.with_timezone(&Utc),
                    id: required_id(&raw)?,
                };
                if latest.as_ref().is_none_or(|current| {
                    (cursor.modified, cursor.id.as_str()) > (current.modified, current.id.as_str())
                }) {
                    latest = Some(cursor);
                }
            }
            batch.push(parse_osv_record(raw)?);
            if batch.len() == self.config.batch_size {
                self.store
                    .apply_intelligence_batch(lease, &batch, None, true, Utc::now())
                    .await?;
                batch.clear();
            }
        }
        self.store
            .apply_intelligence_batch(lease, &batch, None, true, Utc::now())
            .await?;
        let cursor = latest
            .map(|value| serde_json::to_string(&value))
            .transpose()?;
        self.store
            .apply_intelligence_batch(lease, &[], cursor.as_deref(), false, Utc::now())
            .await?;
        Ok(())
    }

    async fn sync_nvd(
        &self,
        lease: &IntelligenceSyncLease,
    ) -> Result<(), IntelligenceServiceError> {
        let end = Utc::now();
        let start = lease
            .cursor
            .as_deref()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&Utc) - TimeDelta::seconds(60));
        let mut start_index = 0u64;
        loop {
            let mut url = Url::parse(&self.config.nvd_url)
                .map_err(|error| IntelligenceServiceError::Configuration(error.to_string()))?;
            {
                let mut query = url.query_pairs_mut();
                query.append_pair("startIndex", &start_index.to_string());
                query.append_pair(
                    "resultsPerPage",
                    &self.config.batch_size.clamp(1, 2_000).to_string(),
                );
                if let Some(cve) = &self.config.nvd_cve_id {
                    query.append_pair("cveId", cve);
                }
                if lease.mode == SyncMode::Incremental {
                    if let Some(start) = start {
                        query.append_pair(
                            "lastModStartDate",
                            &start.to_rfc3339_opts(SecondsFormat::Millis, true),
                        );
                        query.append_pair(
                            "lastModEndDate",
                            &end.to_rfc3339_opts(SecondsFormat::Millis, true),
                        );
                    }
                }
            }
            let auth = self.config.nvd_api_key.as_deref().map(RequestAuth::Nvd);
            let bytes = self
                .fetch_bytes(url.as_str(), SourceKind::Nvd, MAX_FEED_BYTES, auth, None)
                .await?;
            let raw: Value = serde_json::from_slice(&bytes)?;
            let entries = raw
                .get("vulnerabilities")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let total = raw
                .get("totalResults")
                .and_then(Value::as_u64)
                .unwrap_or(entries.len() as u64);
            let records = entries
                .iter()
                .map(parse_nvd_record)
                .collect::<Result<Vec<_>, _>>()?;
            start_index += entries.len() as u64;
            let has_more = start_index < total && !entries.is_empty();
            let cursor = (!has_more).then(|| end.to_rfc3339_opts(SecondsFormat::Millis, true));
            self.store
                .apply_intelligence_batch(lease, &records, cursor.as_deref(), has_more, Utc::now())
                .await?;
            if !has_more {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(6)).await;
        }
    }

    async fn sync_github(
        &self,
        lease: &IntelligenceSyncLease,
    ) -> Result<(), IntelligenceServiceError> {
        let token = self.config.github_token.as_deref().ok_or_else(|| {
            IntelligenceServiceError::Configuration(
                "SEC_GITHUB_TOKEN is required for GitHub Advisory sync".into(),
            )
        })?;
        let updated_since = (lease.mode == SyncMode::Incremental)
            .then_some(lease.cursor.clone())
            .flatten()
            .and_then(|cursor| DateTime::parse_from_rfc3339(&cursor).ok())
            .map(|cursor| {
                (cursor.with_timezone(&Utc) - TimeDelta::seconds(60))
                    .to_rfc3339_opts(SecondsFormat::Millis, true)
            });
        let mut after = None;
        loop {
            let body = serde_json::json!({
                "query": GITHUB_ADVISORY_QUERY,
                "variables": {"after": after, "updatedSince": updated_since}
            });
            let bytes = self
                .fetch_bytes(
                    &self.config.github_url,
                    SourceKind::GithubAdvisory,
                    MAX_FEED_BYTES,
                    Some(RequestAuth::Bearer(token)),
                    Some(body),
                )
                .await?;
            let raw: Value = serde_json::from_slice(&bytes)?;
            if let Some(errors) = raw
                .get("errors")
                .and_then(Value::as_array)
                .filter(|errors| !errors.is_empty())
            {
                return Err(IntelligenceServiceError::Request(format!(
                    "GitHub GraphQL returned {} errors",
                    errors.len()
                )));
            }
            let connection = raw
                .pointer("/data/securityAdvisories")
                .cloned()
                .unwrap_or(Value::Null);
            let nodes = connection
                .get("nodes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let records = nodes
                .into_iter()
                .map(parse_github_advisory)
                .collect::<Result<Vec<_>, _>>()?;
            let has_more = connection
                .pointer("/pageInfo/hasNextPage")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            after = connection
                .pointer("/pageInfo/endCursor")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let cursor =
                (!has_more).then(|| Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true));
            self.store
                .apply_intelligence_batch(lease, &records, cursor.as_deref(), has_more, Utc::now())
                .await?;
            if !has_more {
                return Ok(());
            }
            if after.is_none() {
                return Err(IntelligenceServiceError::Request(
                    "GitHub page has no endCursor".into(),
                ));
            }
        }
    }

    async fn fetch_bytes(
        &self,
        url: &str,
        source: SourceKind,
        max_bytes: usize,
        auth: Option<RequestAuth<'_>>,
        body: Option<Value>,
    ) -> Result<Vec<u8>, IntelligenceServiceError> {
        let allowed = self.source_hosts(source)?;
        let mut current = Url::parse(url)
            .map_err(|error| IntelligenceServiceError::Configuration(error.to_string()))?;
        for redirect in 0..4 {
            let addresses = validate_url(&current, &allowed).await?;
            let host = current.host_str().unwrap_or_default();
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(60))
                .user_agent("danmo-sec-intelligence/0.1")
                .resolve_to_addrs(host, &addresses)
                .build()
                .map_err(|error| IntelligenceServiceError::Request(error.to_string()))?;
            let mut request = if body.is_some() {
                client.post(current.clone())
            } else {
                client.get(current.clone())
            };
            if let Some(body) = body.clone() {
                request = request.json(&body);
            }
            match auth {
                Some(RequestAuth::Bearer(token)) => request = request.bearer_auth(token),
                Some(RequestAuth::Nvd(key)) => request = request.header("apiKey", key),
                None => {}
            }
            let response = request
                .send()
                .await
                .map_err(|error| IntelligenceServiceError::Request(error.to_string()))?;
            if response.status().is_redirection() {
                if redirect == 3 {
                    return Err(IntelligenceServiceError::Request(
                        "too many redirects".into(),
                    ));
                }
                let location = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .ok_or_else(|| {
                        IntelligenceServiceError::Request("redirect has no location".into())
                    })?;
                let location = location.to_str().map_err(|_| {
                    IntelligenceServiceError::Request("invalid redirect location".into())
                })?;
                current = current
                    .join(location)
                    .map_err(|error| IntelligenceServiceError::Request(error.to_string()))?;
                continue;
            }
            if !response.status().is_success() {
                return Err(IntelligenceServiceError::Request(format!(
                    "source returned HTTP {}",
                    response.status()
                )));
            }
            let mut bytes = Vec::new();
            let mut stream = response.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let chunk =
                    chunk.map_err(|error| IntelligenceServiceError::Request(error.to_string()))?;
                if bytes.len() + chunk.len() > max_bytes {
                    return Err(IntelligenceServiceError::Request(
                        "source response exceeds size limit".into(),
                    ));
                }
                bytes.extend_from_slice(&chunk);
            }
            return Ok(bytes);
        }
        unreachable!()
    }

    fn source_hosts(
        &self,
        source: SourceKind,
    ) -> Result<BTreeSet<String>, IntelligenceServiceError> {
        let urls: &[&str] = match source {
            SourceKind::Osv => &[&self.config.osv_base_url, &self.config.osv_api_url],
            SourceKind::CisaKev => &[&self.config.kev_url],
            SourceKind::Nvd => &[&self.config.nvd_url],
            SourceKind::Epss => &[&self.config.epss_url],
            SourceKind::GithubAdvisory => &[&self.config.github_url],
            SourceKind::CveList => &[&self.config.cve_repository],
        };
        urls.iter()
            .map(|url| {
                Url::parse(url)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
                    .ok_or_else(|| {
                        IntelligenceServiceError::Configuration("source URL has no host".into())
                    })
            })
            .collect()
    }
}

#[derive(Clone, Copy)]
enum RequestAuth<'a> {
    Bearer(&'a str),
    Nvd(&'a str),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OsvCursor {
    modified: DateTime<Utc>,
    id: String,
}

fn parse_osv_cursor(value: &str) -> Result<OsvCursor, IntelligenceServiceError> {
    serde_json::from_str(value)
        .map_err(|error| IntelligenceServiceError::Request(format!("invalid OSV cursor: {error}")))
}

fn required_id(raw: &Value) -> Result<String, IntelligenceServiceError> {
    raw.get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| IntelligenceServiceError::Request("OSV record has no ID".into()))
}

async fn validate_url(
    url: &Url,
    allowed_hosts: &BTreeSet<String>,
) -> Result<Vec<std::net::SocketAddr>, IntelligenceServiceError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(IntelligenceServiceError::Configuration(
            "source URL must not contain embedded credentials".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| IntelligenceServiceError::Configuration("source URL has no host".into()))?
        .to_ascii_lowercase();
    if !allowed_hosts.contains(&host) {
        return Err(IntelligenceServiceError::Request(
            "redirect left the source host allowlist".into(),
        ));
    }
    let loopback_name =
        host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback_name) {
        return Err(IntelligenceServiceError::Request(
            "source URL must use HTTPS".into(),
        ));
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| IntelligenceServiceError::Request("source URL has no port".into()))?;
    let addresses = tokio::net::lookup_host((host.as_str(), port))
        .await?
        .collect::<Vec<_>>();
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| !allowed_ip(address.ip(), loopback_name))
    {
        return Err(IntelligenceServiceError::Request(
            "source resolved to a disallowed IP".into(),
        ));
    }
    Ok(addresses)
}

fn allowed_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    if allow_loopback && ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || ip.is_broadcast()
                || ip.is_unspecified())
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || segments[0] & 0xfe00 == 0xfc00
                || segments[0] & 0xffc0 == 0xfe80)
        }
    }
}

const GITHUB_ADVISORY_QUERY: &str = "query($after:String,$updatedSince:DateTime){securityAdvisories(first:100,after:$after,updatedSince:$updatedSince,orderBy:{field:UPDATED_AT,direction:ASC}){nodes{ghsaId cveId summary description publishedAt updatedAt withdrawnAt vulnerabilities(first:100){nodes{package{ecosystem name} vulnerableVersionRange firstPatchedVersion{identifier}} pageInfo{hasNextPage}} pageInfo{hasNextPage endCursor}}}";
impl IntelligenceService {
    #[allow(clippy::if_not_else, clippy::too_many_lines)]
    async fn sync_cve_list(
        &self,
        lease: &IntelligenceSyncLease,
    ) -> Result<(), IntelligenceServiceError> {
        let repository = Url::parse(&self.config.cve_repository)
            .map_err(|error| IntelligenceServiceError::Configuration(error.to_string()))?;
        if repository.scheme() == "file" {
            if !self.config.allow_local_cve {
                return Err(IntelligenceServiceError::Configuration(
                    "local CVE repositories require explicit SEC_CVE_ALLOW_LOCAL=true".into(),
                ));
            }
        } else {
            let hosts = self.source_hosts(SourceKind::CveList)?;
            validate_url(&repository, &hosts).await?;
        }
        std::fs::create_dir_all(&self.config.data_dir)?;
        let path = self.config.data_dir.join("cve-list");
        if !path.join(".git").is_dir() {
            if path.exists() && std::fs::read_dir(&path)?.next().is_some() {
                return Err(IntelligenceServiceError::Git(
                    "CVE cache is not an empty Git repository".into(),
                ));
            }
            run_git(
                self.config.data_dir.as_path(),
                &[
                    "-c",
                    "http.followRedirects=false",
                    "clone",
                    "--depth",
                    "1",
                    &self.config.cve_repository,
                    path.to_string_lossy().as_ref(),
                ],
            )
            .await?;
        } else {
            run_git(
                &path,
                &[
                    "-c",
                    "http.followRedirects=false",
                    "fetch",
                    "--depth",
                    "1",
                    "origin",
                    "main",
                ],
            )
            .await?;
        }
        let head = run_git(&path, &["rev-parse", "origin/main"]).await?;
        if !matches!(head.len(), 40 | 64) || !head.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(IntelligenceServiceError::Git(
                "invalid CVE commit ID".into(),
            ));
        }
        let full = lease.mode == SyncMode::Full || lease.cursor.is_none();
        let paths = if full {
            run_git(&path, &["checkout", "--detach", &head]).await?;
            let mut paths = Vec::new();
            collect_cve_files(&path.join("cves"), &path, &mut paths)?;
            paths.sort();
            paths
        } else {
            let old = lease.cursor.clone().unwrap_or_default();
            let output =
                run_git(&path, &["diff", "--name-only", &old, &head, "--", "cves/"]).await?;
            run_git(&path, &["checkout", "--detach", &head]).await?;
            output.lines().map(str::to_owned).collect()
        };
        let mut batch = Vec::new();
        for relative in paths {
            if !relative.starts_with("cves/") || !is_json_path(&relative) || relative.contains("..")
            {
                return Err(IntelligenceServiceError::Git(
                    "unsafe CVE repository path".into(),
                ));
            }
            let file = path.join(&relative);
            if !file.exists() {
                continue;
            }
            let bytes = std::fs::read(&file)?;
            if bytes.len() > MAX_RECORD_BYTES {
                return Err(IntelligenceServiceError::Git(
                    "CVE record exceeds size limit".into(),
                ));
            }
            batch.push(parse_cve_record(serde_json::from_slice(&bytes)?)?);
            if batch.len() == self.config.batch_size {
                self.store
                    .apply_intelligence_batch(lease, &batch, None, true, Utc::now())
                    .await?;
                batch.clear();
            }
        }
        self.store
            .apply_intelligence_batch(lease, &batch, None, true, Utc::now())
            .await?;
        self.store
            .apply_intelligence_batch(lease, &[], Some(&head), false, Utc::now())
            .await?;
        Ok(())
    }
}

async fn run_git(directory: &Path, arguments: &[&str]) -> Result<String, IntelligenceServiceError> {
    let output = tokio::time::timeout(
        Duration::from_secs(600),
        tokio::process::Command::new("git")
            .arg("-C")
            .arg(directory)
            .args(arguments)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output(),
    )
    .await
    .map_err(|_| IntelligenceServiceError::Git("CVE git command timed out".into()))??;
    if !output.status.success() {
        return Err(IntelligenceServiceError::Git(
            String::from_utf8_lossy(&output.stderr).trim().into(),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn collect_cve_files(
    directory: &Path,
    root: &Path,
    output: &mut Vec<String>,
) -> Result<(), IntelligenceServiceError> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            collect_cve_files(&entry.path(), root, output)?;
        } else if kind.is_file() && entry.file_name().to_str().is_some_and(is_json_path) {
            output.push(
                entry
                    .path()
                    .strip_prefix(root)
                    .map_err(|error| IntelligenceServiceError::Git(error.to_string()))?
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    Ok(())
}

fn is_json_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}
