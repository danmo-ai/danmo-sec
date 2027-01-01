use std::time::Duration;

use reqwest::{Method, RequestBuilder};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Client {
    http: reqwest::Client,
    server: String,
}

impl Client {
    pub fn new(server: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()?,
            server: server.trim_end_matches('/').into(),
        })
    }

    fn request(
        &self,
        method: Method,
        path: &str,
    ) -> Result<RequestBuilder, Box<dyn std::error::Error>> {
        let mut request = self
            .http
            .request(method, format!("{}{}", self.server, path));
        if let Ok(token) = std::env::var("SEC_ACCESS_TOKEN") {
            if !token.trim().is_empty() {
                request = request.bearer_auth(token);
            }
        } else {
            let organization = std::env::var("SEC_ORGANIZATION_ID")
                .map_err(|_| "SEC_ORGANIZATION_ID is required for local development auth")?;
            request = request
                .header(
                    "x-subject",
                    std::env::var("SEC_SUBJECT").unwrap_or_else(|_| "local-cli".into()),
                )
                .header("x-organization-id", organization)
                .header(
                    "x-roles",
                    std::env::var("SEC_ROLES")
                        .unwrap_or_else(|_| "owner,security_operator,reviewer".into()),
                );
        }
        Ok(request)
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        idempotency_key: Option<String>,
    ) -> Result<Value, Box<dyn std::error::Error>> {
        let mut request = self.request(method, path)?;
        if let Some(key) = idempotency_key {
            request = request.header("idempotency-key", key);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            return Err(format!("API {status}: {text}").into());
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_str(&text)?)
    }

    pub async fn stream(
        &self,
        path: &str,
        last_event_id: Option<i64>,
    ) -> Result<reqwest::Response, Box<dyn std::error::Error>> {
        let mut request = self
            .request(Method::GET, path)?
            .header("accept", "text/event-stream");
        if let Some(sequence) = last_event_id {
            request = request.header("last-event-id", sequence.to_string());
        }
        let response = request.send().await?;
        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await?;
            return Err(format!("API {status}: {text}").into());
        }
        Ok(response)
    }
}
