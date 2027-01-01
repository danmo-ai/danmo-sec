use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use danmo_sec_agent::{DanmoSecurityAgent, ModelConfig};
use danmo_sec_control::{
    build_router_with_intelligence, Authenticator, IntelligenceConfig, IntelligenceService,
    PostgresStore, ScanOrchestrator, Telemetry,
};
use tower_http::{
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let telemetry = Telemetry::init_from_env()?;
    let address: SocketAddr = std::env::var("SEC_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:7901".into())
        .parse()?;
    let authenticator = Arc::new(Authenticator::from_env().await?);
    if authenticator.is_development() && !address.ip().is_loopback() {
        return Err("SEC_DEV_AUTH requires a loopback SEC_LISTEN address".into());
    }
    let database_url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required")?;
    let store = Arc::new(PostgresStore::connect(&database_url).await?);
    let model = ModelConfig::from_env()?;
    let data_dir = std::env::var("SEC_DATA_DIR").unwrap_or_else(|_| "./data".into());
    let reviewer = Arc::new(DanmoSecurityAgent::new(
        Path::new(&data_dir),
        model.clone(),
    )?);
    let repository_root =
        std::env::var("SEC_REPOSITORY_ROOT").map_err(|_| "SEC_REPOSITORY_ROOT is required")?;
    let lease_duration = duration_from_env("SEC_SCAN_LEASE_SECONDS", 15)?;
    let heartbeat_interval = duration_from_env("SEC_SCAN_HEARTBEAT_SECONDS", 5)?;
    let recovery_interval = duration_from_env("SEC_RECOVERY_INTERVAL_SECONDS", 5)?;
    let instance_id =
        std::env::var("SEC_INSTANCE_ID").unwrap_or_else(|_| danmo_sec_domain::new_id("control_"));
    let orchestrator = Arc::new(
        ScanOrchestrator::new(
            store.clone(),
            reviewer,
            Path::new(&repository_root),
            model.model_id.clone(),
        )?
        .with_lease_timing(instance_id.clone(), lease_duration, heartbeat_interval)?,
    );
    let intelligence_config =
        IntelligenceConfig::from_env(Path::new(&data_dir).join("intelligence"))?;
    let intelligence = Arc::new(IntelligenceService::new(store.clone(), intelligence_config));
    let intelligence_task = tokio::spawn(intelligence.as_ref().clone().run_scheduler());
    let recovery = orchestrator.recover().await?;
    tracing::info!(%instance_id, ?recovery, "scan startup recovery completed");
    let recovery_orchestrator = orchestrator.clone();
    let recovery_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(recovery_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            match recovery_orchestrator.recover().await {
                Ok(report) if report.scans_resumed > 0 || report.scans_failed > 0 => {
                    tracing::info!(%instance_id, ?report, "scan lease reconciliation completed");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%instance_id, %error, "scan lease reconciliation failed");
                }
            }
        }
    });
    let app = build_router_with_intelligence(store, orchestrator, authenticator, intelligence)
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &axum::http::Request<_>| {
                tracing::info_span!(
                    "http.request",
                    method = %request.method(),
                    path = request.uri().path()
                )
            }),
        );
    let app = if let Ok(web_dist) = std::env::var("SEC_WEB_DIST") {
        let root = Path::new(&web_dist).canonicalize()?;
        let index = root.join("index.html");
        if !index.is_file() {
            return Err("SEC_WEB_DIST must contain index.html".into());
        }
        tracing::info!(path = %root.display(), "serving the Danmo Sec web console");
        app.fallback_service(ServeDir::new(root.clone()).not_found_service(ServeFile::new(index)))
    } else {
        app
    };
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, "Danmo Sec M0 API listening");
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::warn!(%error, "failed to listen for shutdown signal");
            }
        })
        .await;
    recovery_task.abort();
    intelligence_task.abort();
    let _ = recovery_task.await;
    let _ = intelligence_task.await;
    result?;
    telemetry.shutdown()?;
    Ok(())
}

fn duration_from_env(name: &str, default: u64) -> Result<Duration, Box<dyn std::error::Error>> {
    let seconds = std::env::var(name).map_or(Ok(default), |value| value.parse::<u64>())?;
    if seconds == 0 {
        return Err(format!("{name} must be positive").into());
    }
    Ok(Duration::from_secs(seconds))
}
