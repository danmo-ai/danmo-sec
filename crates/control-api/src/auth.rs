use std::{
    collections::BTreeSet,
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::http::HeaderMap;
use jsonwebtoken::{decode, decode_header, DecodingKey, Validation};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    SecurityOperator,
    Reviewer,
    Developer,
    Auditor,
}

impl Role {
    fn parse(value: &str) -> Option<Self> {
        Some(match value.trim() {
            "owner" => Self::Owner,
            "security_operator" => Self::SecurityOperator,
            "reviewer" => Self::Reviewer,
            "developer" => Self::Developer,
            "auditor" => Self::Auditor,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub subject: String,
    pub organization_id: String,
    pub roles: BTreeSet<Role>,
}

impl Identity {
    pub fn require_any(&self, allowed: &[Role]) -> Result<(), AuthError> {
        if self.roles.iter().any(|role| allowed.contains(role)) {
            Ok(())
        } else {
            Err(AuthError::Forbidden)
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("authentication required or invalid")]
    Unauthorized,
    #[error("insufficient role")]
    Forbidden,
    #[error("authentication configuration: {0}")]
    Configuration(String),
    #[error("identity provider request failed: {0}")]
    Provider(String),
}

#[derive(Clone)]
struct OidcRefresh {
    http: reqwest::Client,
    jwks_uri: String,
}

#[derive(Clone)]
enum AuthKind {
    Development,
    Oidc {
        issuer: String,
        audience: String,
        keys: Arc<RwLock<jsonwebtoken::jwk::JwkSet>>,
        refresh: Option<OidcRefresh>,
    },
}

#[derive(Clone)]
pub struct Authenticator {
    kind: AuthKind,
}

impl std::fmt::Debug for Authenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Authenticator")
            .field(
                "mode",
                &match self.kind {
                    AuthKind::Development => "development",
                    AuthKind::Oidc { .. } => "oidc",
                },
            )
            .finish()
    }
}

impl Authenticator {
    pub fn is_development(&self) -> bool {
        matches!(self.kind, AuthKind::Development)
    }

    #[cfg(test)]
    pub(crate) fn development() -> Self {
        Self {
            kind: AuthKind::Development,
        }
    }

    #[cfg(test)]
    pub(crate) fn oidc_for_test(
        issuer: &str,
        audience: &str,
        keys: jsonwebtoken::jwk::JwkSet,
    ) -> Self {
        Self {
            kind: AuthKind::Oidc {
                issuer: issuer.into(),
                audience: audience.into(),
                keys: Arc::new(RwLock::new(keys)),
                refresh: None,
            },
        }
    }

    pub async fn from_env() -> Result<Self, AuthError> {
        if env_enabled("SEC_DEV_AUTH") {
            return Ok(Self {
                kind: AuthKind::Development,
            });
        }
        let issuer = required_env("SEC_OIDC_ISSUER")?;
        let audience = required_env("SEC_OIDC_AUDIENCE")?;
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|error| AuthError::Configuration(error.to_string()))?;
        let discovery: serde_json::Value = http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|error| AuthError::Provider(error.to_string()))?
            .error_for_status()
            .map_err(|error| AuthError::Provider(error.to_string()))?
            .json()
            .await
            .map_err(|error| AuthError::Provider(error.to_string()))?;
        let jwks_uri = discovery["jwks_uri"]
            .as_str()
            .ok_or_else(|| AuthError::Configuration("OIDC discovery has no jwks_uri".into()))?;
        for raw in [&issuer, jwks_uri] {
            let url = url::Url::parse(raw)
                .map_err(|error| AuthError::Configuration(error.to_string()))?;
            let loopback = url.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
                return Err(AuthError::Configuration(
                    "OIDC URLs must use https except on loopback".into(),
                ));
            }
        }
        let keys = http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|error| AuthError::Provider(error.to_string()))?
            .error_for_status()
            .map_err(|error| AuthError::Provider(error.to_string()))?
            .json::<jsonwebtoken::jwk::JwkSet>()
            .await
            .map_err(|error| AuthError::Provider(error.to_string()))?;
        Ok(Self {
            kind: AuthKind::Oidc {
                issuer,
                audience,
                keys: Arc::new(RwLock::new(keys)),
                refresh: Some(OidcRefresh {
                    http,
                    jwks_uri: jwks_uri.into(),
                }),
            },
        })
    }

    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<Identity, AuthError> {
        match &self.kind {
            AuthKind::Development => development_identity(headers),
            AuthKind::Oidc {
                issuer,
                audience,
                keys,
                refresh,
            } => {
                let token = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .ok_or(AuthError::Unauthorized)?
                    .to_str()
                    .map_err(|_| AuthError::Unauthorized)?
                    .strip_prefix("Bearer ")
                    .filter(|token| !token.trim().is_empty())
                    .ok_or(AuthError::Unauthorized)?;
                let header = decode_header(token).map_err(|_| AuthError::Unauthorized)?;
                let kid = header.kid.ok_or(AuthError::Unauthorized)?;
                let mut jwk = keys
                    .read()
                    .map_err(|_| AuthError::Unauthorized)?
                    .keys
                    .iter()
                    .find(|key| key.common.key_id.as_deref() == Some(&kid))
                    .cloned();
                if jwk.is_none() {
                    if let Some(refresh) = refresh {
                        refresh_jwks(refresh, keys).await?;
                        jwk = keys
                            .read()
                            .map_err(|_| AuthError::Unauthorized)?
                            .keys
                            .iter()
                            .find(|key| key.common.key_id.as_deref() == Some(&kid))
                            .cloned();
                    }
                }
                let jwk = jwk.ok_or(AuthError::Unauthorized)?;
                if jwk
                    .common
                    .key_algorithm
                    .is_some_and(|algorithm| algorithm.to_string().parse().ok() != Some(header.alg))
                {
                    return Err(AuthError::Unauthorized);
                }
                let key = DecodingKey::from_jwk(&jwk).map_err(|_| AuthError::Unauthorized)?;
                let mut validation = Validation::new(header.alg);
                validation.set_issuer(&[issuer]);
                validation.set_audience(&[audience]);
                let claims = decode::<serde_json::Value>(token, &key, &validation)
                    .map_err(|_| AuthError::Unauthorized)?
                    .claims;
                identity_from_claims(&claims)
            }
        }
    }
}

fn env_enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| matches!(value.as_str(), "1" | "true" | "yes"))
}

fn required_env(name: &str) -> Result<String, AuthError> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| AuthError::Configuration(format!("{name} is required")))
}

fn development_identity(headers: &HeaderMap) -> Result<Identity, AuthError> {
    let text = |name: &str| -> Result<String, AuthError> {
        headers
            .get(name)
            .ok_or(AuthError::Unauthorized)?
            .to_str()
            .map(str::to_owned)
            .map_err(|_| AuthError::Unauthorized)
    };
    let roles = text("x-roles")?
        .split(',')
        .map(|value| Role::parse(value).ok_or(AuthError::Unauthorized))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let identity = Identity {
        subject: text("x-subject")?,
        organization_id: text("x-organization-id")?,
        roles,
    };
    validate_identity(identity)
}

async fn refresh_jwks(
    refresh: &OidcRefresh,
    keys: &RwLock<jsonwebtoken::jwk::JwkSet>,
) -> Result<(), AuthError> {
    let refreshed = refresh
        .http
        .get(&refresh.jwks_uri)
        .send()
        .await
        .map_err(|_| AuthError::Unauthorized)?
        .error_for_status()
        .map_err(|_| AuthError::Unauthorized)?
        .json::<jsonwebtoken::jwk::JwkSet>()
        .await
        .map_err(|_| AuthError::Unauthorized)?;
    *keys.write().map_err(|_| AuthError::Unauthorized)? = refreshed;
    Ok(())
}

fn identity_from_claims(claims: &serde_json::Value) -> Result<Identity, AuthError> {
    let subject = claims["sub"].as_str().ok_or(AuthError::Unauthorized)?;
    let organization_id = claims["org_id"]
        .as_str()
        .or_else(|| claims["https://danmo.sec/org_id"].as_str())
        .ok_or(AuthError::Unauthorized)?;
    let roles = claims["roles"]
        .as_array()
        .ok_or(AuthError::Unauthorized)?
        .iter()
        .map(|role| {
            role.as_str()
                .ok_or(AuthError::Unauthorized)
                .and_then(|role| Role::parse(role).ok_or(AuthError::Unauthorized))
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    validate_identity(Identity {
        subject: subject.into(),
        organization_id: organization_id.into(),
        roles,
    })
}

fn validate_identity(identity: Identity) -> Result<Identity, AuthError> {
    if identity.subject.trim().is_empty()
        || identity.organization_id.trim().is_empty()
        || identity.roles.is_empty()
    {
        Err(AuthError::Unauthorized)
    } else {
        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    fn header(name: &str, value: &str) -> (axum::http::HeaderName, axum::http::HeaderValue) {
        (
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            axum::http::HeaderValue::from_str(value).unwrap(),
        )
    }

    #[tokio::test]
    async fn development_identity_requires_known_roles() {
        let auth = Authenticator::development();
        let headers = HeaderMap::from_iter([
            header("x-subject", "local-admin"),
            header("x-organization-id", "org-demo"),
            header("x-roles", "owner,security_operator"),
        ]);
        let identity = auth.authenticate(&headers).await.unwrap();
        assert_eq!(identity.organization_id, "org-demo");
        assert!(identity.require_any(&[Role::Owner]).is_ok());
        assert!(identity.require_any(&[Role::Auditor]).is_err());
        let mut invalid = headers.clone();
        invalid.insert("x-roles", "superuser".parse().unwrap());
        assert!(auth.authenticate(&invalid).await.is_err());
    }

    #[tokio::test]
    async fn oidc_signature_audience_organization_and_roles_are_validated() {
        let keys: jsonwebtoken::jwk::JwkSet = serde_json::from_value(serde_json::json!({
            "keys": [{"kty":"oct","kid":"test-key","k":"dGVzdC1zaWduaW5nLXNlY3JldC1mb3Itb2lkYy1nb29k","alg":"HS256"}]
        }))
        .unwrap();
        let auth = Authenticator {
            kind: AuthKind::Oidc {
                issuer: "https://issuer.example.test".into(),
                audience: "danmo-sec".into(),
                keys: Arc::new(RwLock::new(keys)),
                refresh: None,
            },
        };
        let token = encode(
            &Header {
                alg: Algorithm::HS256,
                kid: Some("test-key".into()),
                ..Default::default()
            },
            &serde_json::json!({
                "sub": "user-1",
                "iss": "https://issuer.example.test",
                "aud": "danmo-sec",
                "exp": 2_500_000_000u64,
                "org_id": "org-oidc",
                "roles": ["security_operator"]
            }),
            &EncodingKey::from_secret(b"test-signing-secret-for-oidc-good"),
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let identity = auth.authenticate(&headers).await.unwrap();
        assert_eq!(identity.organization_id, "org-oidc");
        assert!(identity.require_any(&[Role::SecurityOperator]).is_ok());

        let wrong_audience = encode(
            &Header {
                alg: Algorithm::HS256,
                kid: Some("test-key".into()),
                ..Default::default()
            },
            &serde_json::json!({
                "sub": "user-1", "iss": "https://issuer.example.test", "aud": "other",
                "exp": 2_500_000_000u64, "org_id": "org-oidc", "roles": ["owner"]
            }),
            &EncodingKey::from_secret(b"test-signing-secret-for-oidc-good"),
        )
        .unwrap();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {wrong_audience}").parse().unwrap(),
        );
        assert!(auth.authenticate(&headers).await.is_err());
    }
    #[tokio::test]
    async fn unknown_kid_refreshes_jwks_once() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keys": [{"kty":"oct","kid":"rotated","k":"dGVzdC1zaWduaW5nLXNlY3JldC1mb3Itb2lkYy1nb29k","alg":"HS256"}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let auth = Authenticator {
            kind: AuthKind::Oidc {
                issuer: "https://issuer.example.test".into(),
                audience: "danmo-sec".into(),
                keys: Arc::new(RwLock::new(
                    serde_json::from_value(serde_json::json!({"keys":[]})).unwrap(),
                )),
                refresh: Some(OidcRefresh {
                    http: reqwest::Client::new(),
                    jwks_uri: format!("{}/jwks", server.uri()),
                }),
            },
        };
        let token = encode(
            &Header {
                alg: Algorithm::HS256,
                kid: Some("rotated".into()),
                ..Default::default()
            },
            &serde_json::json!({
                "sub": "user-rotate", "iss": "https://issuer.example.test", "aud": "danmo-sec",
                "exp": 2_500_000_000u64, "org_id": "org-oidc", "roles": ["owner"]
            }),
            &EncodingKey::from_secret(b"test-signing-secret-for-oidc-good"),
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let identity = auth.authenticate(&headers).await.unwrap();
        assert_eq!(identity.subject, "user-rotate");
        assert!(identity.require_any(&[Role::Owner]).is_ok());
    }
}
