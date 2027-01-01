use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde_json::Value;

use crate::{
    AdvisoryInput, AffectedPackage, ExploitationSignal, FeedSnapshot, IntelligenceError,
    RangeEvent, RangeKind, VersionRange,
};

fn required<'a>(value: &'a Value, pointer: &str) -> Result<&'a str, IntelligenceError> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| IntelligenceError::Source(format!("missing {pointer}")))
}

fn time_value(value: &Value, pointer: &str) -> Option<DateTime<Utc>> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .and_then(parse_time)
}

fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|value| value.with_timezone(&Utc))
        .or_else(|| {
            NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.fZ")
                .ok()
                .map(|value| Utc.from_utc_datetime(&value))
        })
        .or_else(|| {
            NaiveDate::parse_from_str(value, "%Y-%m-%d")
                .ok()
                .and_then(|value| value.and_hms_opt(0, 0, 0))
                .map(|value| Utc.from_utc_datetime(&value))
        })
}

fn string_array(value: &Value, pointer: &str) -> Vec<String> {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

pub fn parse_osv_record(raw: Value) -> Result<AdvisoryInput, IntelligenceError> {
    let source_id = required(&raw, "/id")?.to_owned();
    let mut affected = Vec::new();
    for entry in raw
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let package = entry.get("package").cloned().unwrap_or(Value::Null);
        let Some(ecosystem) = package
            .get("ecosystem")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        let Some(package_name) = package
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        let purl = package
            .get("purl")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut ranges = Vec::new();
        for range in entry
            .get("ranges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let kind = match range.get("type").and_then(Value::as_str) {
                Some("SEMVER") => RangeKind::Semver,
                Some("GIT") => continue,
                _ => RangeKind::Ecosystem,
            };
            let mut events = Vec::new();
            for event in range
                .get("events")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(value) = event.get("introduced").and_then(Value::as_str) {
                    events.push(RangeEvent::Introduced(value.into()));
                } else if let Some(value) = event.get("fixed").and_then(Value::as_str) {
                    events.push(RangeEvent::Fixed(value.into()));
                } else if let Some(value) = event.get("last_affected").and_then(Value::as_str) {
                    events.push(RangeEvent::LastAffected(value.into()));
                } else if let Some(value) = event.get("limit").and_then(Value::as_str) {
                    events.push(RangeEvent::Limit(value.into()));
                }
            }
            ranges.push(VersionRange {
                kind,
                events,
                expression: None,
            });
        }
        affected.push(AffectedPackage {
            ecosystem,
            package_name,
            purl,
            ranges,
            versions: string_array(entry, "/versions"),
        });
    }
    let mut aliases = vec![source_id.clone()];
    aliases.extend(string_array(&raw, "/aliases"));
    aliases.sort_unstable();
    aliases.dedup();
    Ok(AdvisoryInput {
        source_id,
        aliases,
        summary: raw
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .into(),
        details: raw
            .get("details")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .into(),
        published_at: time_value(&raw, "/published"),
        modified_at: time_value(&raw, "/modified"),
        withdrawn_at: time_value(&raw, "/withdrawn"),
        affected,
        signals: vec![],
        license: raw
            .pointer("/database_specific/license")
            .and_then(Value::as_str)
            .map(str::to_owned),
        raw,
    })
}

pub fn parse_kev(raw: &Value) -> Result<FeedSnapshot, IntelligenceError> {
    let catalog_version = required(raw, "/catalogVersion")?;
    let released = required(raw, "/dateReleased")?;
    let cursor = format!("{catalog_version}:{released}");
    let entries = raw
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| IntelligenceError::Source("KEV vulnerabilities must be an array".into()))?;
    let records = entries
        .iter()
        .map(|entry| {
            let cve = required(entry, "/cveID")?.to_owned();
            let observed_at = time_value(entry, "/dateAdded");
            Ok(AdvisoryInput {
                source_id: cve.clone(),
                aliases: vec![cve],
                summary: required(entry, "/vulnerabilityName")?.into(),
                details: entry
                    .get("shortDescription")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into(),
                published_at: observed_at,
                modified_at: observed_at,
                withdrawn_at: None,
                affected: vec![],
                signals: vec![ExploitationSignal {
                    kind: "cisa_kev".into(),
                    active: true,
                    score: None,
                    percentile: None,
                    observed_at,
                    model_version: Some(catalog_version.into()),
                    data: entry.clone(),
                }],
                license: Some("CC0-1.0".into()),
                raw: entry.clone(),
            })
        })
        .collect::<Result<Vec<_>, IntelligenceError>>()?;
    Ok(FeedSnapshot { records, cursor })
}

pub fn parse_cve_record(raw: Value) -> Result<AdvisoryInput, IntelligenceError> {
    let cve = required(&raw, "/cveMetadata/cveId")?.to_owned();
    let state = required(&raw, "/cveMetadata/state")?;
    let cna = raw
        .pointer("/containers/cna")
        .cloned()
        .unwrap_or(Value::Null);
    let summary = cna
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let details = cna
        .get("descriptions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|entry| entry.get("lang").and_then(Value::as_str) == Some("en"))
        .and_then(|entry| entry.get("value"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let affected = cna
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let package_name = entry.get("product")?.as_str()?.to_owned();
            let vendor = entry
                .get("vendor")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let versions = entry
                .get("versions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|version| version.get("version")?.as_str())
                .map(str::to_owned)
                .collect();
            Some(AffectedPackage {
                ecosystem: "cve".into(),
                package_name: format!("{vendor}/{package_name}"),
                purl: None,
                ranges: vec![],
                versions,
            })
        })
        .collect();
    Ok(AdvisoryInput {
        source_id: cve.clone(),
        aliases: vec![cve],
        summary,
        details,
        published_at: time_value(&raw, "/cveMetadata/datePublished"),
        modified_at: time_value(&raw, "/cveMetadata/dateUpdated"),
        withdrawn_at: (state == "REJECTED")
            .then(|| time_value(&raw, "/cveMetadata/dateRejected"))
            .flatten(),
        affected,
        signals: vec![],
        license: None,
        raw,
    })
}

pub fn parse_nvd_record(raw: &Value) -> Result<AdvisoryInput, IntelligenceError> {
    let cve = raw.get("cve").unwrap_or(raw);
    let cve_id = required(cve, "/id")?.to_owned();
    let details = cve
        .get("descriptions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|entry| entry.get("lang").and_then(Value::as_str) == Some("en"))
        .and_then(|entry| entry.get("value"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let rejected = cve.get("vulnStatus").and_then(Value::as_str) == Some("Rejected");
    Ok(AdvisoryInput {
        source_id: cve_id.clone(),
        aliases: vec![cve_id],
        summary: details.lines().next().unwrap_or_default().into(),
        details,
        published_at: time_value(cve, "/published"),
        modified_at: time_value(cve, "/lastModified"),
        withdrawn_at: rejected.then(|| time_value(cve, "/lastModified")).flatten(),
        affected: vec![],
        signals: vec![],
        license: None,
        raw: raw.clone(),
    })
}

pub fn parse_epss_csv(input: &str) -> Result<FeedSnapshot, IntelligenceError> {
    let mut lines = input.lines();
    let metadata = lines.next().unwrap_or_default();
    if !metadata.starts_with('#') {
        return Err(IntelligenceError::Source(
            "EPSS metadata comment is missing".into(),
        ));
    }
    let model_version = metadata
        .split(',')
        .find_map(|part| {
            part.trim()
                .strip_prefix("model_version:")
                .or_else(|| part.trim().strip_prefix("model:"))
        })
        .unwrap_or("unknown")
        .to_owned();
    let score_date = metadata
        .split(',')
        .find_map(|part| part.trim().strip_prefix("score_date:"))
        .unwrap_or("unknown")
        .to_owned();
    let observed_at = parse_time(&score_date);
    let header = lines.next().unwrap_or_default();
    if header.trim() != "cve,epss,percentile" {
        return Err(IntelligenceError::Source(
            "unexpected EPSS CSV header".into(),
        ));
    }
    let mut records = Vec::new();
    for line in lines.filter(|line| !line.trim().is_empty()) {
        let columns: Vec<_> = line.split(',').collect();
        if columns.len() != 3 {
            return Err(IntelligenceError::Source("invalid EPSS CSV row".into()));
        }
        let score = columns[1]
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite() && (0.0..=1.0).contains(value))
            .ok_or_else(|| IntelligenceError::Source("invalid EPSS score".into()))?;
        let percentile = columns[2]
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite() && (0.0..=1.0).contains(value))
            .ok_or_else(|| IntelligenceError::Source("invalid EPSS percentile".into()))?;
        let cve = columns[0].to_owned();
        records.push(AdvisoryInput {
            source_id: cve.clone(),
            aliases: vec![cve.clone()],
            summary: String::new(),
            details: String::new(),
            published_at: None,
            modified_at: observed_at,
            withdrawn_at: None,
            affected: vec![],
            signals: vec![ExploitationSignal {
                kind: "epss".into(),
                active: true,
                score: Some(score),
                percentile: Some(percentile),
                observed_at,
                model_version: Some(model_version.clone()),
                data: serde_json::json!({"cve":cve,"epss":score,"percentile":percentile}),
            }],
            license: None,
            raw: serde_json::json!({"cve":cve,"epss":score,"percentile":percentile}),
        });
    }
    Ok(FeedSnapshot {
        records,
        cursor: format!("{model_version}:{score_date}"),
    })
}

pub fn parse_github_advisory(raw: Value) -> Result<AdvisoryInput, IntelligenceError> {
    let ghsa = required(&raw, "/ghsaId")?.to_owned();
    let mut aliases = vec![ghsa.clone()];
    if let Some(cve) = raw.get("cveId").and_then(Value::as_str) {
        aliases.push(cve.into());
    }
    if raw
        .pointer("/vulnerabilities/pageInfo/hasNextPage")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(IntelligenceError::Source(
            "GitHub advisory has more than 100 package vulnerabilities; nested pagination is required".into(),
        ));
    }
    let affected = raw
        .pointer("/vulnerabilities/nodes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let package = entry.get("package")?;
            let ecosystem = github_ecosystem(package.get("ecosystem")?.as_str()?);
            let package_name = package.get("name")?.as_str()?.to_owned();
            let expression = entry.get("vulnerableVersionRange")?.as_str()?.to_owned();
            Some(AffectedPackage {
                ecosystem: ecosystem.into(),
                package_name,
                purl: None,
                ranges: vec![VersionRange {
                    kind: RangeKind::Comparator,
                    events: vec![],
                    expression: Some(expression),
                }],
                versions: vec![],
            })
        })
        .collect();
    Ok(AdvisoryInput {
        source_id: ghsa,
        aliases,
        summary: raw
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .into(),
        details: raw
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .into(),
        published_at: time_value(&raw, "/publishedAt"),
        modified_at: time_value(&raw, "/updatedAt"),
        withdrawn_at: time_value(&raw, "/withdrawnAt"),
        affected,
        signals: vec![],
        license: Some("CC-BY-4.0".into()),
        raw,
    })
}

fn github_ecosystem(value: &str) -> &str {
    match value {
        "RUST" => "crates.io",
        "NPM" => "npm",
        "PIP" => "PyPI",
        "GO" => "Go",
        "MAVEN" => "Maven",
        "NUGET" => "NuGet",
        "COMPOSER" => "Packagist",
        "RUBYGEMS" => "RubyGems",
        other => other,
    }
}
