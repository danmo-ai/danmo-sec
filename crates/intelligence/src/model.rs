use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Osv,
    CveList,
    CisaKev,
    Nvd,
    Epss,
    GithubAdvisory,
}

impl SourceKind {
    pub const ALL: [Self; 6] = [
        Self::Osv,
        Self::CveList,
        Self::CisaKev,
        Self::Nvd,
        Self::Epss,
        Self::GithubAdvisory,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Osv => "osv",
            Self::CveList => "cve_list",
            Self::CisaKev => "cisa_kev",
            Self::Nvd => "nvd",
            Self::Epss => "epss",
            Self::GithubAdvisory => "github_advisory",
        }
    }
}

impl fmt::Display for SourceKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for SourceKind {
    type Err = crate::IntelligenceError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value.trim().to_ascii_lowercase().as_str() {
            "osv" => Self::Osv,
            "cve_list" | "cve-list" | "cve" => Self::CveList,
            "cisa_kev" | "cisa-kev" | "kev" => Self::CisaKev,
            "nvd" => Self::Nvd,
            "epss" => Self::Epss,
            "github_advisory" | "github-advisory" | "github" | "ghsa" => Self::GithubAdvisory,
            _ => {
                return Err(crate::IntelligenceError::Source(format!(
                    "unknown source: {value}"
                )))
            }
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    #[default]
    Incremental,
    Full,
}

impl FromStr for SyncMode {
    type Err = crate::IntelligenceError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "incremental" => Ok(Self::Incremental),
            "full" | "reconcile" => Ok(Self::Full),
            _ => Err(crate::IntelligenceError::Source(format!(
                "unknown sync mode: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceRunStatus {
    Idle,
    Running,
    Ready,
    Stale,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceStatus {
    pub source: SourceKind,
    pub status: SourceRunStatus,
    pub cursor: Option<String>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub source_modified_at: Option<DateTime<Utc>>,
    pub records_synced: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RangeKind {
    Semver,
    Ecosystem,
    Comparator,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RangeEvent {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionRange {
    pub kind: RangeKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<RangeEvent>,
    pub expression: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedPackage {
    pub ecosystem: String,
    pub package_name: String,
    pub purl: Option<String>,
    #[serde(default)]
    pub ranges: Vec<VersionRange>,
    #[serde(default)]
    pub versions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExploitationSignal {
    pub kind: String,
    pub active: bool,
    pub score: Option<f64>,
    pub percentile: Option<f64>,
    pub observed_at: Option<DateTime<Utc>>,
    pub model_version: Option<String>,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryInput {
    pub source_id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub summary: String,
    pub details: String,
    pub published_at: Option<DateTime<Utc>>,
    pub modified_at: Option<DateTime<Utc>>,
    pub withdrawn_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub affected: Vec<AffectedPackage>,
    #[serde(default)]
    pub signals: Vec<ExploitationSignal>,
    pub license: Option<String>,
    pub raw: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct FeedSnapshot {
    pub records: Vec<AdvisoryInput>,
    pub cursor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceAttribution {
    pub source: SourceKind,
    pub source_id: String,
    pub source_modified_at: Option<DateTime<Utc>>,
    pub payload_hash: String,
    pub license: Option<String>,
    pub synced_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisorySummary {
    pub id: String,
    pub primary_id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub published_at: Option<DateTime<Utc>>,
    pub modified_at: Option<DateTime<Utc>>,
    pub withdrawn_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
    pub sources: Vec<SourceKind>,
    pub known_exploited: bool,
    pub epss_score: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryDetail {
    #[serde(flatten)]
    pub advisory: AdvisorySummary,
    pub details: String,
    pub attributions: Vec<SourceAttribution>,
    pub affected: Vec<AffectedPackage>,
    pub signals: Vec<ExploitationSignal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyInput {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub purl: Option<String>,
    pub source_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencySnapshot {
    pub id: String,
    pub organization_id: String,
    pub project_id: String,
    pub repository_revision: String,
    pub dependencies: Vec<DependencyInput>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureStatus {
    Open,
    Resolved,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Exposure {
    pub id: String,
    pub organization_id: String,
    pub project_id: String,
    pub advisory_id: String,
    pub primary_id: String,
    pub ecosystem: String,
    pub package_name: String,
    pub version: String,
    pub source_file: String,
    pub status: ExposureStatus,
    pub snapshot_id: String,
    pub known_exploited: bool,
    pub epss_score: Option<f64>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryResult {
    pub snapshot: DependencySnapshot,
    pub exposures: Vec<Exposure>,
    pub unknown_matches: usize,
}
