use danmo_sec_cli::Client;
use danmo_sec_domain::new_id;
use reqwest::Method;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};

#[derive(Debug, serde::Deserialize)]
struct RpcRequest {
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = std::env::var("SEC_SERVER_URL").unwrap_or_else(|_| "http://127.0.0.1:7901".into());
    let client = Client::new(&server)?;
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let mut output = BufWriter::new(tokio::io::stdout());
    while let Some(line) = input.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<RpcRequest>(&line) {
            Ok(request) => handle(request, &client).await,
            Err(error) => Some(error_response(&Value::Null, -32700, &error.to_string())),
        };
        if let Some(response) = response {
            output
                .write_all(serde_json::to_string(&response)?.as_bytes())
                .await?;
            output.write_all(b"\n").await?;
            output.flush().await?;
        }
    }
    Ok(())
}

async fn handle(request: RpcRequest, client: &Client) -> Option<Value> {
    let id = request.id.clone();
    let result = match request.method.as_str() {
        "initialize" => json!({
            "protocolVersion": request.params["protocolVersion"].as_str().unwrap_or("2025-03-26"),
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "danmo-sec", "version": env!("CARGO_PKG_VERSION")}
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let name = request.params["name"].as_str().unwrap_or_default();
            let arguments = request
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch(client, name, &arguments).await {
                Ok(result) => json!({
                    "content": [{"type":"text","text":serde_json::to_string_pretty(&result).unwrap_or_default()}],
                    "isError": false
                }),
                Err(error) => json!({
                    "content": [{"type":"text","text":error}],
                    "isError": true
                }),
            }
        }
        method if method.starts_with("notifications/") => return None,
        _ => return id.map(|id| error_response(&id, -32601, "method not found")),
    };
    id.map(|id| json!({"jsonrpc":"2.0","id":id,"result":result}))
}

fn error_response(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn tools() -> Vec<Value> {
    [
        ("project_list", "List projects and repository summaries in the authenticated organization", object(&[("limit","integer"),("cursor","string")], &[])),
        ("project_create", "Create a project and local repository binding", object(&[("name","string"),("repositoryName","string"),("repositoryPath","string")], &["name","repositoryName","repositoryPath"])),
        ("engagement_create", "Create a passive code-review engagement", object(&[("projectId","string"),("repositoryId","string"),("expiresInSeconds","integer")], &["projectId","repositoryId"])),
        ("scan_list", "List security scans with cursor pagination", object(&[("limit","integer"),("cursor","string")], &[])),
        ("scan_start", "Start a passive read-only source security scan", object(&[("engagementId","string"),("goal","string"),("idempotencyKey","string")], &["engagementId"])),
        ("scan_get", "Read a scan and its summary", object(&[("scanId","string")], &["scanId"])),
        ("scan_cancel", "Cancel an active scan without changing its terminal history", object(&[("scanId","string")], &["scanId"])),
        ("finding_list", "List confirmed findings for a project", object(&[("projectId","string"),("limit","integer"),("cursor","string")], &["projectId"])),
        ("audit_list", "List transactional audit events", object(&[("limit","integer"),("cursor","string")], &[])),
        ("sarif_get", "Return the complete SARIF 2.1.0 report for a project", object(&[("projectId","string")], &["projectId"])),
        ("intelligence_source_list", "Read vulnerability-intelligence source freshness, cursors and errors", object(&[], &[])),
        ("intelligence_sync", "Start an authorized incremental or full vulnerability-intelligence sync", object(&[("source","string"),("mode","string")], &["source"])),
        ("advisory_list", "List normalized industry advisories with exploitation signals", object(&[("limit","integer"),("cursor","string")], &[])),
        ("advisory_get", "Read advisory aliases, provenance, affected packages and exploitation signals", object(&[("advisoryId","string")], &["advisoryId"])),
        ("inventory_refresh", "Refresh a project dependency snapshot from its authorized local repository", object(&[("projectId","string")], &["projectId"])),
        ("exposure_list", "List project dependency exposures; these are not code-confirmed findings", object(&[("projectId","string"),("limit","integer"),("cursor","string")], &["projectId"])),
        ("finding_triage", "Triage a finding with revision, rationale and risk-expiry validation", object(&[("findingId","string"),("status","string"),("revision","integer"),("assignee","string"),("note","string"),("riskExpiresAt","string")], &["findingId","status","revision"])),
        ("remediation_link", "Link a Work session, branch, commit or pull request to a finding", object(&[("findingId","string"),("kind","string"),("externalRef","string"),("url","string"),("status","string")], &["findingId","kind","externalRef"])),
        ("retest_start", "Start a separate idempotent scan retesting the original finding occurrence", object(&[("findingId","string"),("occurrenceId","string"),("idempotencyKey","string")], &["findingId"])),
        ("retest_list", "List finding retest observations and resolution evidence", object(&[("findingId","string"),("limit","integer"),("cursor","string")], &["findingId"])),
        ("retest_resolve", "Confirm not-observed retest resolution with explicit reviewer regression evidence", object(&[("retestId","string"),("revision","integer"),("evidence","string")], &["retestId","revision","evidence"])),
    ]
    .into_iter()
    .map(|(name, description, schema)| json!({"name":name,"description":description,"inputSchema":schema}))
    .collect()
}

fn object(properties: &[(&str, &str)], required: &[&str]) -> Value {
    let properties: serde_json::Map<String, Value> = properties
        .iter()
        .map(|(name, kind)| ((*name).into(), json!({"type":kind})))
        .collect();
    json!({"type":"object","properties":properties,"required":required})
}

async fn dispatch(client: &Client, name: &str, args: &Value) -> Result<Value, String> {
    let result = match name {
        "project_list" => client.call(Method::GET, &query("/v1/projects", args), None, None).await,
        "project_create" => client.call(Method::POST, "/v1/projects", Some(json!({
            "name": required(args, "name")?, "repositoryName": required(args, "repositoryName")?,
            "repositoryPath": required(args, "repositoryPath")?,
        })), None).await,
        "engagement_create" => {
            let project = required(args, "projectId")?;
            client.call(Method::POST, &format!("/v1/projects/{project}/engagements"), Some(json!({
                "repositoryId": required(args, "repositoryId")?,
                "expiresInSeconds": optional_u64(args, "expiresInSeconds")?.unwrap_or(3_600),
            })), None).await
        }
        "scan_list" => client.call(Method::GET, &query("/v1/scans", args), None, None).await,
        "scan_start" => {
            let engagement = required(args, "engagementId")?;
            let key = optional(args, "idempotencyKey")?.unwrap_or_else(|| new_id("idem_"));
            client.call(Method::POST, &format!("/v1/engagements/{engagement}/scans"), Some(json!({
                "goal": optional(args, "goal")?.unwrap_or_else(|| "Review the committed source for application-security vulnerabilities.".into()),
            })), Some(key)).await
        }
        "scan_get" => {
            let scan = required(args, "scanId")?;
            client.call(Method::GET, &format!("/v1/scans/{scan}"), None, None).await
        }
        "scan_cancel" => {
            let scan = required(args, "scanId")?;
            client.call(Method::POST, &format!("/v1/scans/{scan}/cancel"), None, None).await
        }
        "finding_list" => {
            let project = required(args, "projectId")?;
            client.call(Method::GET, &query(&format!("/v1/projects/{project}/findings"), args), None, None).await
        }
        "audit_list" => client.call(Method::GET, &query("/v1/audit-events", args), None, None).await,
        "sarif_get" => {
            let project = required(args, "projectId")?;
            client.call(Method::GET, &format!("/v1/projects/{project}/findings.sarif"), None, None).await
        }
        "intelligence_source_list" => client.call(Method::GET, "/v1/intelligence/sources", None, None).await,
        "intelligence_sync" => {
            let source = required(args, "source")?;
            let mode = optional(args, "mode")?.unwrap_or_else(|| "incremental".into());
            client.call(Method::POST, &format!("/v1/intelligence/sources/{source}/sync?mode={mode}"), None, None).await
        }
        "advisory_list" => client.call(Method::GET, &query("/v1/advisories", args), None, None).await,
        "advisory_get" => {
            let advisory = required(args, "advisoryId")?;
            client.call(Method::GET, &format!("/v1/advisories/{advisory}"), None, None).await
        }
        "inventory_refresh" => {
            let project = required(args, "projectId")?;
            client.call(Method::POST, &format!("/v1/projects/{project}/inventory"), None, None).await
        }
        "exposure_list" => {
            let project = required(args, "projectId")?;
            client.call(Method::GET, &query(&format!("/v1/projects/{project}/exposures"), args), None, None).await
        }
        "finding_triage" => {
            let finding = required(args, "findingId")?;
            client.call(Method::POST, &format!("/v1/findings/{finding}/triage"), Some(json!({
                "status":required(args,"status")?, "revision":optional_u64(args,"revision")?.unwrap_or_default(),
                "assignee":optional(args,"assignee")?, "note":optional(args,"note")?,
                "riskExpiresAt":optional(args,"riskExpiresAt")?
            })), None).await
        }
        "remediation_link" => {
            let finding = required(args, "findingId")?;
            client.call(Method::POST, &format!("/v1/findings/{finding}/remediations"), Some(json!({
                "kind":required(args,"kind")?, "externalRef":required(args,"externalRef")?,
                "url":optional(args,"url")?, "status":optional(args,"status")?.unwrap_or_else(||"ready".into())
            })), None).await
        }
        "retest_start" => {
            let finding = required(args, "findingId")?;
            let key = optional(args,"idempotencyKey")?.unwrap_or_else(||new_id("retest_"));
            client.call(Method::POST, &format!("/v1/findings/{finding}/retests"), Some(json!({
                "occurrenceId":optional(args,"occurrenceId")?
            })), Some(key)).await
        }
        "retest_list" => {
            let finding = required(args, "findingId")?;
            client.call(Method::GET, &query(&format!("/v1/findings/{finding}/retests"), args), None, None).await
        }
        "retest_resolve" => {
            let retest = required(args, "retestId")?;
            client.call(Method::POST, &format!("/v1/retests/{retest}/resolve"), Some(json!({
                "revision":optional_u64(args,"revision")?.unwrap_or_default(), "evidence":required(args,"evidence")?
            })), None).await
        }
        _ => return Err(format!("unknown Danmo Sec tool: {name}")),
    };
    result.map_err(|error| error.to_string())
}

fn required(args: &Value, name: &str) -> Result<String, String> {
    optional(args, name)?.ok_or_else(|| format!("{name} is required"))
}

fn optional(args: &Value, name: &str) -> Result<Option<String>, String> {
    match args.get(name) {
        Some(Value::String(value)) if !value.trim().is_empty() => Ok(Some(value.clone())),
        None | Some(Value::Null | Value::String(_)) => Ok(None),
        Some(_) => Err(format!("{name} must be a string")),
    }
}

fn optional_u64(args: &Value, name: &str) -> Result<Option<u64>, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(value)) => value
            .as_u64()
            .ok_or_else(|| format!("{name} must be a positive integer"))
            .map(Some),
        Some(_) => Err(format!("{name} must be an integer")),
    }
}

fn query(path: &str, args: &Value) -> String {
    let mut params = Vec::new();
    if let Ok(Some(limit)) = optional_u64(args, "limit") {
        params.push(format!("limit={limit}"));
    }
    if let Ok(Some(cursor)) = optional(args, "cursor") {
        params.push(format!("cursor={}", urlencoding(&cursor)));
    }
    if params.is_empty() {
        path.into()
    } else {
        format!("{path}?{}", params.join("&"))
    }
}

fn urlencoding(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn protocol_initializes_and_lists_only_structured_security_tools() {
        let client = Client::new("http://127.0.0.1:1").unwrap();
        let initialized = handle(
            RpcRequest {
                id: Some(json!(1)),
                method: "initialize".into(),
                params: json!({"protocolVersion":"2025-03-26"}),
            },
            &client,
        )
        .await
        .unwrap();
        assert_eq!(initialized["result"]["serverInfo"]["name"], "danmo-sec");
        let listed = handle(
            RpcRequest {
                id: Some(json!(2)),
                method: "tools/list".into(),
                params: json!({}),
            },
            &client,
        )
        .await
        .unwrap();
        let tools = listed["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 21);
        assert!(tools.iter().any(|tool| tool["name"] == "scan_start"));
        assert!(tools
            .iter()
            .all(|tool| tool["inputSchema"]["type"] == "object"));
    }

    #[tokio::test]
    async fn tool_errors_are_structured_and_do_not_call_network() {
        let client = Client::new("http://127.0.0.1:1").unwrap();
        let response = handle(
            RpcRequest {
                id: Some(json!(3)),
                method: "tools/call".into(),
                params: json!({"name":"scan_get","arguments":{}}),
            },
            &client,
        )
        .await
        .unwrap();
        assert_eq!(response["result"]["isError"], true);
        assert!(response["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("scanId"));
    }
}
