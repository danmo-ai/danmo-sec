use std::time::Duration;

use chrono::{DateTime, Utc};
use danmo_sec_domain::{
    validate_relative_path, DomainError, Engagement, EngagementScope, Environment, SecurityAction,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error("engagement has not started")]
    NotStarted,
    #[error("scope receipt does not match the current engagement")]
    ReceiptMismatch,
    #[error("action {action:?} is not allowed by the engagement")]
    ActionNotAllowed { action: SecurityAction },
    #[error("repository is outside the engagement")]
    RepositoryNotAllowed,
    #[error("network target is not allowed by the engagement")]
    NetworkTargetNotAllowed,
    #[error("request budget exhausted")]
    RequestBudgetExhausted,
    #[error("runtime budget exhausted")]
    RuntimeBudgetExhausted,
    #[error("invalid network target: {0}")]
    InvalidNetworkTarget(String),
    #[error("scope serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl PolicyError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Domain(_) => "invalid_engagement",
            Self::NotStarted => "engagement_not_started",
            Self::ReceiptMismatch => "scope_receipt_mismatch",
            Self::ActionNotAllowed { .. } => "action_not_allowed",
            Self::RepositoryNotAllowed => "repository_not_allowed",
            Self::NetworkTargetNotAllowed => "network_target_not_allowed",
            Self::RequestBudgetExhausted => "request_budget_exhausted",
            Self::RuntimeBudgetExhausted => "runtime_budget_exhausted",
            Self::InvalidNetworkTarget(_) => "invalid_network_target",
            Self::Serialization(_) => "scope_serialization_failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeReceipt {
    pub engagement_id: String,
    pub organization_id: String,
    pub project_id: String,
    pub repository_id: String,
    pub environment: Environment,
    pub scope: EngagementScope,
    pub starts_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub scope_hash: String,
}

impl ScopeReceipt {
    pub fn issue(engagement: &Engagement, now: DateTime<Utc>) -> Result<Self, PolicyError> {
        engagement.validate(now)?;
        if now < engagement.starts_at {
            return Err(PolicyError::NotStarted);
        }
        let scope_hash = scope_hash(engagement)?;
        Ok(Self {
            engagement_id: engagement.id.clone(),
            organization_id: engagement.organization_id.clone(),
            project_id: engagement.project_id.clone(),
            repository_id: engagement.repository_id.clone(),
            environment: engagement.environment,
            scope: engagement.scope.clone(),
            starts_at: engagement.starts_at,
            expires_at: engagement.expires_at,
            scope_hash,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Target<'a> {
    Repository {
        repository_id: &'a str,
        path: &'a str,
    },
    Network {
        url: &'a str,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct AuthorizationRequest<'a> {
    pub action: SecurityAction,
    pub target: Target<'a>,
    pub now: DateTime<Utc>,
    pub requests_used: u32,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    pub scope_hash: String,
    pub action: SecurityAction,
}

#[derive(Debug, Default)]
pub struct PolicyEngine;

impl PolicyEngine {
    pub fn authorize(
        &self,
        engagement: &Engagement,
        receipt: &ScopeReceipt,
        request: AuthorizationRequest<'_>,
    ) -> Result<PolicyDecision, PolicyError> {
        engagement.validate(request.now)?;
        if request.now < engagement.starts_at {
            return Err(PolicyError::NotStarted);
        }
        if receipt.engagement_id != engagement.id
            || receipt.organization_id != engagement.organization_id
            || receipt.project_id != engagement.project_id
            || receipt.repository_id != engagement.repository_id
            || receipt.scope_hash != scope_hash(engagement)?
            || receipt.scope_hash != scope_hash_from_receipt(receipt)?
        {
            return Err(PolicyError::ReceiptMismatch);
        }
        if !engagement.scope.allowed_actions.contains(&request.action) {
            return Err(PolicyError::ActionNotAllowed {
                action: request.action,
            });
        }
        if request.elapsed > Duration::from_secs(u64::from(engagement.scope.max_runtime_seconds)) {
            return Err(PolicyError::RuntimeBudgetExhausted);
        }
        match request.target {
            Target::Repository {
                repository_id,
                path,
            } => {
                if repository_id != engagement.repository_id {
                    return Err(PolicyError::RepositoryNotAllowed);
                }
                validate_relative_path(path)?;
            }
            Target::Network { url } => {
                if !request.action.is_active() {
                    return Err(PolicyError::ActionNotAllowed {
                        action: request.action,
                    });
                }
                if request.requests_used >= engagement.scope.max_requests {
                    return Err(PolicyError::RequestBudgetExhausted);
                }
                authorize_url(&engagement.scope, url)?;
            }
        }
        Ok(PolicyDecision {
            scope_hash: receipt.scope_hash.clone(),
            action: request.action,
        })
    }
}

fn scope_hash(engagement: &Engagement) -> Result<String, serde_json::Error> {
    scope_hash_parts(
        &engagement.id,
        &engagement.organization_id,
        &engagement.project_id,
        &engagement.repository_id,
        engagement.environment,
        &engagement.scope,
        engagement.starts_at,
        engagement.expires_at,
    )
}

fn scope_hash_from_receipt(receipt: &ScopeReceipt) -> Result<String, serde_json::Error> {
    scope_hash_parts(
        &receipt.engagement_id,
        &receipt.organization_id,
        &receipt.project_id,
        &receipt.repository_id,
        receipt.environment,
        &receipt.scope,
        receipt.starts_at,
        receipt.expires_at,
    )
}

#[allow(clippy::too_many_arguments)]
fn scope_hash_parts(
    engagement_id: &str,
    organization_id: &str,
    project_id: &str,
    repository_id: &str,
    environment: Environment,
    scope: &EngagementScope,
    starts_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> Result<String, serde_json::Error> {
    let bytes = serde_json::to_vec(&(
        "danmo-sec-scope-v1",
        engagement_id,
        organization_id,
        project_id,
        repository_id,
        environment,
        scope,
        starts_at,
        expires_at,
    ))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn host_matches(rule: &str, host: &str) -> bool {
    let rule = normalize_host(rule);
    let host = normalize_host(host);
    if let Some(suffix) = rule.strip_prefix("*.") {
        host.strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.') && !prefix.trim_end_matches('.').is_empty())
    } else {
        host == rule
    }
}

fn authorize_url(scope: &EngagementScope, raw_url: &str) -> Result<(), PolicyError> {
    let url = Url::parse(raw_url)
        .map_err(|error| PolicyError::InvalidNetworkTarget(error.to_string()))?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(PolicyError::InvalidNetworkTarget(
            "only http(s) URLs without userinfo are allowed".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| PolicyError::InvalidNetworkTarget("host is required".into()))?;
    if scope
        .excluded_hosts
        .iter()
        .any(|rule| host_matches(rule, host))
    {
        return Err(PolicyError::NetworkTargetNotAllowed);
    }
    if !scope
        .allowed_hosts
        .iter()
        .any(|rule| host_matches(rule, host))
    {
        return Err(PolicyError::NetworkTargetNotAllowed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use danmo_sec_domain::{NewEngagement, SecurityAction};

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-30T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn engagement(environment: Environment) -> Engagement {
        let mut scope = EngagementScope::passive();
        scope.allowed_actions.extend([
            SecurityAction::NetworkProbe,
            SecurityAction::StateChangingValidation,
        ]);
        scope
            .allowed_hosts
            .extend(["app.example.test".into(), "*.lab.example.test".into()]);
        scope
            .excluded_hosts
            .insert("private.lab.example.test".into());
        scope.max_requests = 10;
        Engagement::new(
            NewEngagement {
                organization_id: "org-1".into(),
                project_id: "prj-1".into(),
                repository_id: "repo-1".into(),
                name: "Authorized lab".into(),
                environment,
                scope,
                authorized_by: "owner@example.test".into(),
                starts_at: now() - TimeDelta::minutes(1),
                expires_at: now() + TimeDelta::hours(1),
            },
            now(),
        )
        .unwrap()
    }

    fn authorize(
        engagement: &Engagement,
        receipt: &ScopeReceipt,
        action: SecurityAction,
        target: Target<'_>,
    ) -> Result<PolicyDecision, PolicyError> {
        PolicyEngine.authorize(
            engagement,
            receipt,
            AuthorizationRequest {
                action,
                target,
                now: now(),
                requests_used: 0,
                elapsed: Duration::from_secs(1),
            },
        )
    }

    #[test]
    fn passive_code_read_uses_scoped_repository_and_relative_paths() {
        let engagement = engagement(Environment::Staging);
        let receipt = ScopeReceipt::issue(&engagement, now()).unwrap();
        assert!(authorize(
            &engagement,
            &receipt,
            SecurityAction::CodeRead,
            Target::Repository {
                repository_id: "repo-1",
                path: "src/main.rs",
            },
        )
        .is_ok());
        assert!(authorize(
            &engagement,
            &receipt,
            SecurityAction::CodeRead,
            Target::Repository {
                repository_id: "repo-2",
                path: "src/main.rs",
            },
        )
        .is_err());
        assert!(authorize(
            &engagement,
            &receipt,
            SecurityAction::CodeRead,
            Target::Repository {
                repository_id: "repo-1",
                path: "../other-repo",
            },
        )
        .is_err());
    }

    #[test]
    fn network_rules_enforce_host_boundaries_exclusions_and_userinfo() {
        let engagement = engagement(Environment::Staging);
        let receipt = ScopeReceipt::issue(&engagement, now()).unwrap();
        for url in [
            "https://app.example.test/login",
            "http://api.lab.example.test/health",
        ] {
            assert!(authorize(
                &engagement,
                &receipt,
                SecurityAction::NetworkProbe,
                Target::Network { url },
            )
            .is_ok());
        }
        for url in [
            "https://example.test/",
            "https://app.example.test.evil.test/",
            "https://lab.example.test/",
            "https://private.lab.example.test/",
            "https://user:pass@app.example.test/",
            "file://app.example.test/etc/passwd",
        ] {
            assert!(
                authorize(
                    &engagement,
                    &receipt,
                    SecurityAction::NetworkProbe,
                    Target::Network { url },
                )
                .is_err(),
                "accepted {url}"
            );
        }
    }

    #[test]
    fn expired_revoked_or_mutated_scope_fails_closed() {
        let mut revoked = engagement(Environment::Staging);
        let receipt = ScopeReceipt::issue(&revoked, now()).unwrap();
        revoked.revoke(now());
        assert!(authorize(
            &revoked,
            &receipt,
            SecurityAction::CodeRead,
            Target::Repository {
                repository_id: "repo-1",
                path: "src/lib.rs",
            },
        )
        .is_err());

        let mut engagement = engagement(Environment::Staging);
        let receipt = ScopeReceipt::issue(&engagement, now()).unwrap();
        engagement.scope.max_requests = 1_000;
        assert!(authorize(
            &engagement,
            &receipt,
            SecurityAction::CodeRead,
            Target::Repository {
                repository_id: "repo-1",
                path: "src/lib.rs",
            },
        )
        .is_err());
    }

    #[test]
    fn production_active_action_is_rejected_even_with_scope() {
        let mut production = engagement(Environment::Staging);
        production.environment = Environment::Production;
        assert!(ScopeReceipt::issue(&production, now()).is_err());
    }

    #[test]
    fn request_and_runtime_budgets_are_enforced() {
        let engagement = engagement(Environment::Staging);
        let receipt = ScopeReceipt::issue(&engagement, now()).unwrap();
        let request = AuthorizationRequest {
            action: SecurityAction::NetworkProbe,
            target: Target::Network {
                url: "https://app.example.test/",
            },
            now: now(),
            requests_used: 10,
            elapsed: Duration::ZERO,
        };
        assert!(matches!(
            PolicyEngine.authorize(&engagement, &receipt, request),
            Err(PolicyError::RequestBudgetExhausted)
        ));
        let request = AuthorizationRequest {
            action: SecurityAction::CodeRead,
            target: Target::Repository {
                repository_id: "repo-1",
                path: "src/lib.rs",
            },
            now: now(),
            requests_used: 0,
            elapsed: Duration::from_secs(3_601),
        };
        assert!(matches!(
            PolicyEngine.authorize(&engagement, &receipt, request),
            Err(PolicyError::RuntimeBudgetExhausted)
        ));
    }
}
