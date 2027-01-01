use std::cmp::Ordering;

use crate::{AffectedPackage, DependencyInput, RangeEvent, RangeKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchAssessment {
    Affected,
    NotAffected,
    Unknown,
}

pub fn match_dependency(
    dependency: &DependencyInput,
    affected: &AffectedPackage,
) -> MatchAssessment {
    if dependency.ecosystem != affected.ecosystem || dependency.name != affected.package_name {
        return MatchAssessment::NotAffected;
    }
    if affected
        .versions
        .iter()
        .any(|version| version == &dependency.version)
    {
        return MatchAssessment::Affected;
    }
    if affected.ranges.is_empty() {
        return if affected.versions.is_empty() {
            MatchAssessment::Unknown
        } else {
            MatchAssessment::NotAffected
        };
    }
    let mut unknown = false;
    for range in &affected.ranges {
        if range.kind == RangeKind::Comparator {
            match matches_comparators(
                &dependency.ecosystem,
                &dependency.version,
                range.expression.as_deref().unwrap_or_default(),
            ) {
                Some(true) => return MatchAssessment::Affected,
                Some(false) => {}
                None => unknown = true,
            }
            continue;
        }
        match matches_events(&dependency.ecosystem, &dependency.version, &range.events) {
            Some(true) => return MatchAssessment::Affected,
            Some(false) => {}
            None => unknown = true,
        }
    }
    if unknown {
        MatchAssessment::Unknown
    } else {
        MatchAssessment::NotAffected
    }
}

fn matches_events(ecosystem: &str, version: &str, events: &[RangeEvent]) -> Option<bool> {
    if events.is_empty() {
        return None;
    }
    let mut active = false;
    for event in events {
        match event {
            RangeEvent::Introduced(introduced) => {
                if introduced == "0"
                    || compare_versions(ecosystem, version, introduced)? != Ordering::Less
                {
                    active = true;
                }
            }
            RangeEvent::Fixed(fixed) => {
                if compare_versions(ecosystem, version, fixed)? != Ordering::Less {
                    active = false;
                }
            }
            RangeEvent::LastAffected(last) => {
                if compare_versions(ecosystem, version, last)? == Ordering::Greater {
                    active = false;
                }
            }
            RangeEvent::Limit(limit) => {
                if compare_versions(ecosystem, version, limit)? != Ordering::Less {
                    active = false;
                }
            }
        }
    }
    Some(active)
}

fn matches_comparators(ecosystem: &str, version: &str, expression: &str) -> Option<bool> {
    if expression.trim().is_empty() {
        return None;
    }
    let mut unknown = false;
    for alternative in expression.split("||") {
        let mut matched = true;
        for comparator in alternative
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            match matches_comparator(ecosystem, version, comparator) {
                Some(true) => {}
                Some(false) => {
                    matched = false;
                    break;
                }
                None => {
                    matched = false;
                    unknown = true;
                    break;
                }
            }
        }
        if matched {
            return Some(true);
        }
    }
    if unknown {
        None
    } else {
        Some(false)
    }
}

fn matches_comparator(ecosystem: &str, version: &str, comparator: &str) -> Option<bool> {
    if comparator == "*" {
        return Some(true);
    }
    let (operator, target) = comparator.split_once(' ').unwrap_or((comparator, ""));
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    let ordering = compare_versions(ecosystem, version, target)?;
    Some(match operator {
        ">" => ordering == Ordering::Greater,
        ">=" => ordering != Ordering::Less,
        "<" => ordering == Ordering::Less,
        "<=" => ordering != Ordering::Greater,
        "=" | "==" => ordering == Ordering::Equal,
        _ => return None,
    })
}

fn compare_versions(ecosystem: &str, left: &str, right: &str) -> Option<Ordering> {
    if ecosystem == "PyPI" {
        return left
            .parse::<pep440_rs::Version>()
            .ok()?
            .partial_cmp(&right.parse::<pep440_rs::Version>().ok()?);
    }
    if matches!(
        ecosystem,
        "crates.io" | "npm" | "Go" | "Maven" | "NuGet" | "Packagist" | "RubyGems"
    ) {
        let left = normalize_semver(left).parse::<semver::Version>().ok()?;
        let right = normalize_semver(right).parse::<semver::Version>().ok()?;
        return Some(left.cmp(&right));
    }
    None
}

fn normalize_semver(value: &str) -> String {
    let value = value.trim().trim_start_matches('v');
    let numeric = value.split(['-', '+']).next().unwrap_or(value);
    let dots = numeric.matches('.').count();
    let suffix = &value[numeric.len()..];
    match dots {
        0 => format!("{numeric}.0.0{suffix}"),
        1 => format!("{numeric}.0{suffix}"),
        _ => value.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VersionRange;

    fn dependency(ecosystem: &str, version: &str) -> DependencyInput {
        DependencyInput {
            ecosystem: ecosystem.into(),
            name: "demo".into(),
            version: version.into(),
            purl: None,
            source_file: "Cargo.lock".into(),
        }
    }

    #[test]
    fn osv_events_and_github_comparators_are_evaluated() {
        let affected = AffectedPackage {
            ecosystem: "crates.io".into(),
            package_name: "demo".into(),
            purl: None,
            ranges: vec![VersionRange {
                kind: RangeKind::Semver,
                events: vec![
                    RangeEvent::Introduced("1.0.0".into()),
                    RangeEvent::Fixed("1.2.0".into()),
                ],
                expression: None,
            }],
            versions: vec![],
        };
        assert_eq!(
            match_dependency(&dependency("crates.io", "1.1.0"), &affected),
            MatchAssessment::Affected
        );
        assert_eq!(
            match_dependency(&dependency("crates.io", "1.2.0"), &affected),
            MatchAssessment::NotAffected
        );
        let comparator = AffectedPackage {
            ranges: vec![VersionRange {
                kind: RangeKind::Comparator,
                events: vec![],
                expression: Some(">= 1.0.0, < 1.2.0".into()),
            }],
            ..affected
        };
        assert_eq!(
            match_dependency(&dependency("crates.io", "1.1.0"), &comparator),
            MatchAssessment::Affected
        );
    }

    #[test]
    fn pep440_and_unsupported_ranges_are_not_silently_misclassified() {
        let affected = AffectedPackage {
            ecosystem: "PyPI".into(),
            package_name: "demo".into(),
            purl: None,
            ranges: vec![VersionRange {
                kind: RangeKind::Ecosystem,
                events: vec![
                    RangeEvent::Introduced("0".into()),
                    RangeEvent::Fixed("2.0".into()),
                ],
                expression: None,
            }],
            versions: vec![],
        };
        assert_eq!(
            match_dependency(&dependency("PyPI", "1.0rc1"), &affected),
            MatchAssessment::Affected
        );
        assert_eq!(
            match_dependency(&dependency("PyPI", "2.0"), &affected),
            MatchAssessment::NotAffected
        );
        assert_eq!(
            match_dependency(
                &dependency("Go", "not-a-version"),
                &AffectedPackage {
                    ecosystem: "Go".into(),
                    ..affected
                }
            ),
            MatchAssessment::Unknown
        );
    }
}
