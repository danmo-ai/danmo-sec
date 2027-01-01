use std::{path::PathBuf, time::Duration};

use clap::{Parser, Subcommand};
use danmo_sec_cli::Client;
use danmo_sec_domain::new_id;
use reqwest::Method;
use serde_json::Value;

#[derive(Debug, Parser)]
#[command(name = "danmo-sec", version, about = "Danmo Sec M0 API client")]
struct Cli {
    #[arg(long, default_value = "http://127.0.0.1:7901", global = true)]
    server: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(name = "github")]
    GitHub {
        #[command(subcommand)]
        command: GitHubCommand,
    },
    Project {
        #[command(subcommand)]
        command: ProjectCommand,
    },
    Engagement {
        #[command(subcommand)]
        command: EngagementCommand,
    },
    Scan {
        #[command(subcommand)]
        command: ScanCommand,
    },
    Findings {
        #[command(subcommand)]
        command: FindingsCommand,
    },
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    Intelligence {
        #[command(subcommand)]
        command: IntelligenceCommand,
    },
    Advisory {
        #[command(subcommand)]
        command: AdvisoryCommand,
    },
    Inventory {
        #[command(subcommand)]
        command: InventoryCommand,
    },
    Exposure {
        #[command(subcommand)]
        command: ExposureCommand,
    },
}

#[derive(Debug, Subcommand)]
enum GitHubCommand {
    Import {
        #[arg(long)]
        repository: String,
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ProjectCommand {
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        repository_name: String,
        #[arg(long)]
        repository_path: String,
    },
    List {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        cursor: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum EngagementCommand {
    Create {
        #[arg(long)]
        project: String,
        #[arg(long)]
        repository: String,
        #[arg(long, default_value = "testing")]
        environment: String,
        #[arg(long, default_value_t = 3_600)]
        expires_in_seconds: i64,
    },
}

#[derive(Debug, Subcommand)]
enum ScanCommand {
    List {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        cursor: Option<String>,
    },
    Run {
        #[arg(long)]
        engagement: String,
        #[arg(
            long,
            default_value = "Review the committed source for concrete application-security vulnerabilities."
        )]
        goal: String,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 600)]
        timeout_seconds: u64,
    },
    Get {
        #[arg(long)]
        scan: String,
    },
    Follow {
        #[arg(long)]
        scan: String,
        #[arg(long)]
        last_event_id: Option<i64>,
    },
    Cancel {
        #[arg(long)]
        scan: String,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    List {
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long)]
        cursor: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum FindingsCommand {
    List {
        #[arg(long)]
        project: String,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        cursor: Option<String>,
    },
    Sarif {
        #[arg(long)]
        project: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Triage {
        #[arg(long)]
        finding: String,
        #[arg(long)]
        status: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        assignee: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        risk_expires_at: Option<String>,
    },
    Link {
        #[arg(long)]
        finding: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        reference: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long, default_value = "ready")]
        status: String,
    },
    Retest {
        #[arg(long)]
        finding: String,
        #[arg(long)]
        occurrence: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Retests {
        #[arg(long)]
        finding: String,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        cursor: Option<String>,
    },
    Resolve {
        #[arg(long)]
        retest: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        evidence: String,
    },
}

#[derive(Debug, Subcommand)]
enum IntelligenceCommand {
    Sources,
    Sync {
        #[arg(long)]
        source: String,
        #[arg(long, default_value = "incremental")]
        mode: String,
    },
}

#[derive(Debug, Subcommand)]
enum AdvisoryCommand {
    List {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        cursor: Option<String>,
    },
    Get {
        #[arg(long)]
        advisory: String,
    },
}

#[derive(Debug, Subcommand)]
enum InventoryCommand {
    Refresh {
        #[arg(long)]
        project: String,
    },
}

#[derive(Debug, Subcommand)]
enum ExposureCommand {
    List {
        #[arg(long)]
        project: String,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        cursor: Option<String>,
    },
}

#[allow(clippy::too_many_lines)] // Clap's command variants intentionally share one dispatch table.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let client = Client::new(&cli.server)?;
    match cli.command {
        Command::GitHub { command } => match command {
            GitHubCommand::Import { repository, name } => {
                let result = client
                    .call(
                        Method::POST,
                        "/v1/integrations/github/repositories",
                        Some(serde_json::json!({"repository": repository, "projectName": name})),
                        None,
                    )
                    .await?;
                print(&result)?;
            }
        },
        Command::Project { command } => match command {
            ProjectCommand::Create {
                name,
                repository_name,
                repository_path,
            } => {
                let result = client
                    .call(
                        Method::POST,
                        "/v1/projects",
                        Some(serde_json::json!({
                            "name": name,
                            "repositoryName": repository_name,
                            "repositoryPath": repository_path,
                        })),
                        None,
                    )
                    .await?;
                print(&result)?;
            }
            ProjectCommand::List { limit, cursor } => {
                let mut path = format!("/v1/projects?limit={limit}");
                if let Some(cursor) = cursor {
                    path = format!("{path}&cursor={cursor}");
                }
                print(&client.call(Method::GET, &path, None, None).await?)?;
            }
        },
        Command::Engagement { command } => match command {
            EngagementCommand::Create {
                project,
                repository,
                environment,
                expires_in_seconds,
            } => {
                let environment: danmo_sec_domain::Environment =
                    serde_json::from_value(Value::String(environment))?;
                let result = client
                    .call(
                        Method::POST,
                        &format!("/v1/projects/{project}/engagements"),
                        Some(serde_json::json!({
                            "repositoryId": repository,
                            "environment": environment,
                            "expiresInSeconds": expires_in_seconds,
                        })),
                        None,
                    )
                    .await?;
                print(&result)?;
            }
        },
        Command::Scan { command } => match command {
            ScanCommand::List { limit, cursor } => {
                let mut path = format!("/v1/scans?limit={limit}");
                if let Some(cursor) = cursor {
                    path = format!("{path}&cursor={cursor}");
                }
                print(&client.call(Method::GET, &path, None, None).await?)?;
            }
            ScanCommand::Run {
                engagement,
                goal,
                idempotency_key,
                wait,
                timeout_seconds,
            } => {
                let key = idempotency_key.unwrap_or_else(|| new_id("idem_"));
                let scan = client
                    .call(
                        Method::POST,
                        &format!("/v1/engagements/{engagement}/scans"),
                        Some(serde_json::json!({"goal":goal})),
                        Some(key),
                    )
                    .await?;
                if !wait {
                    print(&scan)?;
                    return Ok(());
                }
                let scan_id = scan["id"].as_str().ok_or("scan response has no id")?;
                let deadline = std::time::Instant::now() + Duration::from_secs(timeout_seconds);
                loop {
                    let current = client
                        .call(Method::GET, &format!("/v1/scans/{scan_id}"), None, None)
                        .await?;
                    let status = current["status"].as_str().unwrap_or_default();
                    if matches!(status, "completed" | "failed" | "cancelled") {
                        print(&current)?;
                        if status != "completed" {
                            return Err(format!(
                                "scan ended with {status}: {}",
                                current["error"].as_str().unwrap_or("no error detail")
                            )
                            .into());
                        }
                        return Ok(());
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err("scan wait timed out".into());
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            ScanCommand::Follow {
                scan,
                last_event_id,
            } => {
                let mut response = client
                    .stream(&format!("/v1/scans/{scan}/events"), last_event_id)
                    .await?;
                let mut buffer = String::new();
                let mut terminal = false;
                while let Some(chunk) = response.chunk().await? {
                    buffer.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(index) = buffer.find('\n') {
                        let line = buffer.drain(..=index).collect::<String>();
                        let line = line.trim_end();
                        if line.starts_with("event:")
                            || line.starts_with("data:")
                            || line.starts_with("id:")
                        {
                            println!("{line}");
                        }
                        if matches!(line, "event:scan.terminal" | "event: scan.terminal") {
                            terminal = true;
                        }
                    }
                }
                if !terminal {
                    return Err("event stream ended without scan.terminal".into());
                }
            }
            ScanCommand::Get { scan } => {
                print(
                    &client
                        .call(Method::GET, &format!("/v1/scans/{scan}"), None, None)
                        .await?,
                )?;
            }
            ScanCommand::Cancel { scan } => {
                print(
                    &client
                        .call(
                            Method::POST,
                            &format!("/v1/scans/{scan}/cancel"),
                            None,
                            None,
                        )
                        .await?,
                )?;
            }
        },
        Command::Intelligence { command } => match command {
            IntelligenceCommand::Sources => {
                print(
                    &client
                        .call(Method::GET, "/v1/intelligence/sources", None, None)
                        .await?,
                )?;
            }
            IntelligenceCommand::Sync { source, mode } => {
                print(
                    &client
                        .call(
                            Method::POST,
                            &format!("/v1/intelligence/sources/{source}/sync?mode={mode}"),
                            None,
                            None,
                        )
                        .await?,
                )?;
            }
        },
        Command::Advisory { command } => match command {
            AdvisoryCommand::List { limit, cursor } => {
                let mut path = format!("/v1/advisories?limit={limit}");
                if let Some(cursor) = cursor {
                    path = format!("{path}&cursor={cursor}");
                }
                print(&client.call(Method::GET, &path, None, None).await?)?;
            }
            AdvisoryCommand::Get { advisory } => {
                print(
                    &client
                        .call(
                            Method::GET,
                            &format!("/v1/advisories/{advisory}"),
                            None,
                            None,
                        )
                        .await?,
                )?;
            }
        },
        Command::Inventory { command } => match command {
            InventoryCommand::Refresh { project } => {
                print(
                    &client
                        .call(
                            Method::POST,
                            &format!("/v1/projects/{project}/inventory"),
                            None,
                            None,
                        )
                        .await?,
                )?;
            }
        },
        Command::Exposure { command } => match command {
            ExposureCommand::List {
                project,
                limit,
                cursor,
            } => {
                let mut path = format!("/v1/projects/{project}/exposures?limit={limit}");
                if let Some(cursor) = cursor {
                    path = format!("{path}&cursor={cursor}");
                }
                print(&client.call(Method::GET, &path, None, None).await?)?;
            }
        },
        Command::Audit { command } => match command {
            AuditCommand::List { limit, cursor } => {
                print(
                    &client
                        .call(
                            Method::GET,
                            &format!(
                                "/v1/audit-events?limit={limit}{}",
                                cursor.map_or_default(|cursor| format!("&cursor={cursor}"))
                            ),
                            None,
                            None,
                        )
                        .await?,
                )?;
            }
        },
        Command::Findings { command } => match command {
            FindingsCommand::List {
                project,
                limit,
                cursor,
            } => {
                print(
                    &client
                        .call(
                            Method::GET,
                            &format!(
                                "/v1/projects/{project}/findings?limit={limit}{}",
                                cursor.map_or_default(|cursor| format!("&cursor={cursor}"))
                            ),
                            None,
                            None,
                        )
                        .await?,
                )?;
            }
            FindingsCommand::Sarif { project, output } => {
                let report = client
                    .call(
                        Method::GET,
                        &format!("/v1/projects/{project}/findings.sarif"),
                        None,
                        None,
                    )
                    .await?;
                if let Some(output) = output {
                    std::fs::write(output, serde_json::to_vec_pretty(&report)?)?;
                } else {
                    print(&report)?;
                }
            }
            FindingsCommand::Triage {
                finding,
                status,
                revision,
                assignee,
                note,
                risk_expires_at,
            } => {
                print(&client.call(Method::POST, &format!("/v1/findings/{finding}/triage"), Some(serde_json::json!({
                    "status":status,"revision":revision,"assignee":assignee,"note":note,"riskExpiresAt":risk_expires_at
                })), None).await?)?;
            }
            FindingsCommand::Link {
                finding,
                kind,
                reference,
                url,
                status,
            } => {
                print(
                    &client
                        .call(
                            Method::POST,
                            &format!("/v1/findings/{finding}/remediations"),
                            Some(serde_json::json!({
                                "kind":kind,"externalRef":reference,"url":url,"status":status
                            })),
                            None,
                        )
                        .await?,
                )?;
            }
            FindingsCommand::Retest {
                finding,
                occurrence,
                idempotency_key,
            } => {
                let key = idempotency_key.unwrap_or_else(|| new_id("retest_"));
                print(
                    &client
                        .call(
                            Method::POST,
                            &format!("/v1/findings/{finding}/retests"),
                            Some(serde_json::json!({
                                "occurrenceId":occurrence
                            })),
                            Some(key),
                        )
                        .await?,
                )?;
            }
            FindingsCommand::Retests {
                finding,
                limit,
                cursor,
            } => {
                let mut path = format!("/v1/findings/{finding}/retests?limit={limit}");
                if let Some(cursor) = cursor {
                    path = format!("{path}&cursor={cursor}");
                }
                print(&client.call(Method::GET, &path, None, None).await?)?;
            }
            FindingsCommand::Resolve {
                retest,
                revision,
                evidence,
            } => {
                print(
                    &client
                        .call(
                            Method::POST,
                            &format!("/v1/retests/{retest}/resolve"),
                            Some(serde_json::json!({
                                "revision":revision,"evidence":evidence
                            })),
                            None,
                        )
                        .await?,
                )?;
            }
        },
    }
    Ok(())
}

fn print(value: &Value) -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
