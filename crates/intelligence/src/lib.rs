mod inventory;
mod matching;
mod model;
mod parsers;

pub use inventory::inventory_repository;
pub use matching::{match_dependency, MatchAssessment};
pub use model::*;
pub use parsers::{
    parse_cve_record, parse_epss_csv, parse_github_advisory, parse_kev, parse_nvd_record,
    parse_osv_record,
};

#[derive(Debug, thiserror::Error)]
pub enum IntelligenceError {
    #[error("invalid intelligence source data: {0}")]
    Source(String),
    #[error("invalid dependency inventory: {0}")]
    Inventory(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
