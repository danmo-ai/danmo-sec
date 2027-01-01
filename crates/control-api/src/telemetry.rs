use std::time::Duration;

use opentelemetry::{
    global,
    metrics::{Counter, Meter},
    trace::TracerProvider as _,
    KeyValue,
};
use opentelemetry_otlp::{MetricExporter, SpanExporter, WithExportConfig};
use opentelemetry_sdk::{
    metrics::{PeriodicReader, SdkMeterProvider},
    trace::{SdkTracerProvider, Tracer},
    Resource,
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    pub endpoint: Option<String>,
}

impl TelemetryConfig {
    pub fn from_env() -> Result<Self, TelemetryError> {
        let endpoint = std::env::var("SEC_OTEL_EXPORTER_OTLP_ENDPOINT")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(|value| validate_endpoint(&value))
            .transpose()?;
        Ok(Self { endpoint })
    }
}

#[derive(Debug)]
pub struct Telemetry {
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: Option<SdkMeterProvider>,
}

impl Telemetry {
    pub fn init_from_env() -> Result<Self, TelemetryError> {
        Self::new(TelemetryConfig::from_env()?)?.install()
    }

    pub fn new(config: TelemetryConfig) -> Result<Self, TelemetryError> {
        let Some(endpoint) = config.endpoint else {
            return Ok(Self {
                tracer_provider: None,
                meter_provider: None,
            });
        };
        let resource = Resource::builder().with_service_name("danmo-sec").build();
        let traces = SpanExporter::builder()
            .with_http()
            .with_endpoint(format!("{}/v1/traces", endpoint.trim_end_matches('/')))
            .with_timeout(Duration::from_secs(5))
            .build()?;
        let tracer_provider = SdkTracerProvider::builder()
            .with_batch_exporter(traces)
            .with_resource(resource.clone())
            .build();
        let metrics = MetricExporter::builder()
            .with_http()
            .with_endpoint(format!("{}/v1/metrics", endpoint.trim_end_matches('/')))
            .with_timeout(Duration::from_secs(5))
            .build()?;
        let meter_provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(metrics).build())
            .with_resource(resource)
            .build();
        global::set_meter_provider(meter_provider.clone());
        Ok(Self {
            tracer_provider: Some(tracer_provider),
            meter_provider: Some(meter_provider),
        })
    }

    pub fn install(self) -> Result<Self, TelemetryError> {
        let layer = self
            .tracer()
            .map(|tracer| tracing_opentelemetry::layer().with_tracer(tracer));
        let subscriber = tracing_subscriber::registry()
            .with(
                EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "danmo_sec=info,tower_http=info".into()),
            )
            .with(tracing_subscriber::fmt::layer())
            .with(layer);
        subscriber.try_init()?;
        Ok(self)
    }

    pub fn tracer(&self) -> Option<Tracer> {
        self.tracer_provider
            .as_ref()
            .map(|provider| provider.tracer("danmo-sec"))
    }

    pub fn shutdown(&self) -> Result<(), TelemetryError> {
        if let Some(provider) = &self.tracer_provider {
            provider.force_flush()?;
            provider.shutdown()?;
        }
        if let Some(provider) = &self.meter_provider {
            provider.force_flush()?;
            provider.shutdown()?;
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    #[error("telemetry configuration: {0}")]
    Configuration(String),
    #[error("telemetry exporter: {0}")]
    Export(#[from] opentelemetry_otlp::ExporterBuildError),
    #[error("telemetry SDK: {0}")]
    Sdk(#[from] opentelemetry_sdk::error::OTelSdkError),
    #[error("tracing subscriber: {0}")]
    Subscriber(#[from] tracing_subscriber::util::TryInitError),
}

fn validate_endpoint(value: &str) -> Result<String, TelemetryError> {
    let url =
        url::Url::parse(value).map_err(|error| TelemetryError::Configuration(error.to_string()))?;
    let loopback = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err(TelemetryError::Configuration(
            "OTLP endpoint must use HTTPS except on loopback".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(TelemetryError::Configuration(
            "OTLP endpoint must not contain credentials".into(),
        ));
    }
    Ok(value.trim_end_matches('/').into())
}

#[derive(Debug, Clone)]
pub struct Metrics {
    scan_started: Counter<u64>,
    scan_finished: Counter<u64>,
    scan_duration: opentelemetry::metrics::Histogram<f64>,
    sync_finished: Counter<u64>,
    sync_duration: opentelemetry::metrics::Histogram<f64>,
}

impl Metrics {
    pub fn global() -> Self {
        Self::new(&global::meter("danmo-sec"))
    }

    fn new(meter: &Meter) -> Self {
        Self {
            scan_started: meter.u64_counter("danmo_sec.scan.started").build(),
            scan_finished: meter.u64_counter("danmo_sec.scan.finished").build(),
            scan_duration: meter.f64_histogram("danmo_sec.scan.duration_ms").build(),
            sync_finished: meter
                .u64_counter("danmo_sec.intelligence.sync.finished")
                .build(),
            sync_duration: meter
                .f64_histogram("danmo_sec.intelligence.sync.duration_ms")
                .build(),
        }
    }

    pub fn scan_started(&self) {
        self.scan_started.add(1, &[]);
    }

    pub fn scan_finished(&self, status: &str, duration: Duration) {
        self.scan_finished
            .add(1, &[KeyValue::new("status", status.to_owned())]);
        self.scan_duration.record(
            duration.as_secs_f64() * 1_000.0,
            &[KeyValue::new("status", status.to_owned())],
        );
    }

    pub fn sync_finished(&self, source: &str, status: &str, duration: Duration) {
        let attributes = [
            KeyValue::new("source", source.to_owned()),
            KeyValue::new("status", status.to_owned()),
        ];
        self.sync_finished.add(1, &attributes);
        self.sync_duration
            .record(duration.as_secs_f64() * 1_000.0, &attributes);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use opentelemetry_proto::tonic::collector::{
        metrics::v1::ExportMetricsServiceRequest, trace::v1::ExportTraceServiceRequest,
    };
    use prost::Message;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    use super::*;

    #[test]
    fn endpoint_is_optional_and_requires_https_except_loopback() {
        assert!(TelemetryConfig::from_env().is_ok());
        assert!(validate_endpoint("https://otel.example.test").is_ok());
        assert!(validate_endpoint("http://127.0.0.1:4318").is_ok());
        assert!(validate_endpoint("http://otel.example.test").is_err());
        assert!(validate_endpoint("https://user:pass@example.test").is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exports_real_otlp_traces_and_metrics() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/traces"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/metrics"))
            .respond_with(ResponseTemplate::new(200))
            .expect(2)
            .mount(&server)
            .await;
        let telemetry = Telemetry::new(TelemetryConfig {
            endpoint: Some(server.uri()),
        })
        .unwrap();
        let layer = tracing_opentelemetry::layer().with_tracer(telemetry.tracer().unwrap());
        let subscriber = tracing_subscriber::registry().with(layer);
        {
            let _subscriber = tracing::subscriber::set_default(subscriber);
            let span = tracing::info_span!("test.operation");
            let _entered = span.enter();
        }
        Metrics::global().scan_finished("completed", Duration::from_millis(5));
        telemetry.shutdown().unwrap();

        let requests = server.received_requests().await.unwrap();
        let traces = requests
            .iter()
            .find(|request| request.url.path() == "/v1/traces")
            .unwrap();
        let traces = ExportTraceServiceRequest::decode(traces.body.as_slice()).unwrap();
        assert!(traces.resource_spans.iter().any(|resource| resource
            .scope_spans
            .iter()
            .any(|scope| scope.spans.iter().any(|span| span.name == "test.operation"))));
        let metrics = requests
            .iter()
            .find(|request| request.url.path() == "/v1/metrics")
            .unwrap();
        let metrics = ExportMetricsServiceRequest::decode(metrics.body.as_slice()).unwrap();
        assert!(metrics
            .resource_metrics
            .iter()
            .any(|resource| resource
                .scope_metrics
                .iter()
                .any(|scope| scope.metrics.iter().any(|metric| {
                    metric.name == "danmo_sec.scan.finished"
                        || metric.name == "danmo_sec.scan.duration_ms"
                }))));
    }
}
