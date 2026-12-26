//! Standard OpenTelemetry (`OTEL_*`) configuration resolution and validation.
//!
//! Resolves `OTEL_SDK_DISABLED`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`,
//! `OTEL_EXPORTER_OTLP_*`, `OTEL_{TRACES,METRICS,LOGS}_EXPORTER`, `OTEL_LOG_LEVEL`, and
//! `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT`.
//!
//! Security guarantees:
//! - Only `http/protobuf` is supported; `grpc` and `http/json` are rejected fail-closed.
//! - Every active collector URL is validated against [`SsrfPolicy`] (HTTPS-only by default).
//! - Authentication headers MUST be bound via opaque [`SecretHandleId`] (`OtlpAuthBinding`);
//!   raw authorization/credential headers in `OTEL_EXPORTER_OTLP*_HEADERS` are rejected fail-closed.
//! - Shutdown flush deadline is hard-capped at [`HARD_MAX_SHUTDOWN_DEADLINE`] (750 ms).

use std::{collections::BTreeMap, fmt, time::Duration};

use oms_contracts::{CredentialScope, SecretHandleId};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    error::{OtlpError, OtlpSignal},
    redaction::{OtlpRedactor, is_sensitive_attribute_key},
    ssrf::{BrokerFencingEpochs, SsrfGuard, SsrfPolicy},
};

/// Default OpenTelemetry `service.name` resource attribute when unset.
pub const DEFAULT_SERVICE_NAME: &str = "oh-my-soup";

/// Default and hard maximum shutdown flush deadline (750 ms).
pub const DEFAULT_SHUTDOWN_DEADLINE: Duration = Duration::from_millis(750);

/// Hard ceiling on shutdown flush deadline (750 ms).
pub const HARD_MAX_SHUTDOWN_DEADLINE: Duration = Duration::from_millis(750);

/// Default bounded in-memory queue capacity for pending telemetry items.
pub const DEFAULT_QUEUE_CAPACITY: usize = 1_024;

/// Hard upper bound on bounded queue capacity.
pub const HARD_MAX_QUEUE_CAPACITY: usize = 16_384;

/// Default maximum batch size per OTLP/HTTP export request.
pub const DEFAULT_BATCH_SIZE: usize = 64;

/// Hard upper bound on batch size per OTLP/HTTP export request.
pub const HARD_MAX_BATCH_SIZE: usize = 512;

/// Default periodic background flush interval (30 s).
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(30);

/// Default HTTP export timeout in milliseconds (10 s).
pub const DEFAULT_EXPORT_TIMEOUT_MS: u64 = 10_000;

/// Hard upper bound on HTTP export timeout in milliseconds (30 s).
pub const HARD_MAX_EXPORT_TIMEOUT_MS: u64 = 30_000;

/// Default hard cap on encoded OTLP protobuf payload size (4 MiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Hard ceiling on encoded OTLP protobuf payload size (8 MiB).
pub const HARD_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Default hard cap on OTLP collector response body size (256 KiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Hard ceiling on OTLP collector response body size (1 MiB).
pub const HARD_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Hard limit on custom headers per signal.
pub(crate) const MAX_CUSTOM_HEADERS: usize = 64;

/// Hard limit on resource attributes parsed from `OTEL_RESOURCE_ATTRIBUTES`.
const MAX_RESOURCE_ATTRIBUTES: usize = 128;

/// Supported OTLP transport protocol. Only `http/protobuf` is permitted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OtlpProtocol {
    /// OTLP over HTTP with binary protobuf payloads (`application/x-protobuf`).
    #[default]
    HttpProtobuf,
}

impl OtlpProtocol {
    /// Parse an `OTEL_EXPORTER_OTLP*_PROTOCOL` value fail-closed.
    pub fn parse(signal: OtlpSignal, raw: Option<&str>) -> Result<Self, OtlpError> {
        let Some(value) = raw.map(str::trim).filter(|val| !val.is_empty()) else {
            return Ok(Self::HttpProtobuf);
        };
        if value.eq_ignore_ascii_case("http/protobuf") {
            return Ok(Self::HttpProtobuf);
        }
        Err(OtlpError::UnsupportedProtocol {
            signal,
            protocol: value.to_owned(),
        })
    }

    /// Canonical OpenTelemetry protocol identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpProtobuf => "http/protobuf",
        }
    }
}

/// Minimum severity threshold for exported OTLP log records (`OTEL_LOG_LEVEL`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum OtlpLogLevel {
    /// Disable log emission.
    None,
    /// Emit `ERROR` (and `FATAL`) logs only.
    Error,
    /// Emit `WARN` and above.
    Warn,
    /// Emit `INFO` and above (default).
    #[default]
    Info,
    /// Emit `DEBUG` and above.
    Debug,
}

impl OtlpLogLevel {
    /// Parse `OTEL_LOG_LEVEL` (defaulting to [`OtlpLogLevel::Info`] when unset).
    pub fn parse(raw: Option<&str>) -> Self {
        let Some(value) = raw.map(str::trim).filter(|val| !val.is_empty()) else {
            return Self::Info;
        };
        match value.to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "error" => Self::Error,
            "warn" | "warning" => Self::Warn,
            "debug" => Self::Debug,
            _ => Self::Info,
        }
    }
}

/// Opaque credential binding injected by [`oms_sdk::HttpCredentialBroker`] at the transport
/// boundary (`R19`, `B5`).
///
/// Never holds raw secret bytes; only an opaque [`SecretHandleId`] and target header metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpAuthBinding {
    /// Opaque host-brokered secret handle.
    pub secret_handle: SecretHandleId,
    /// HTTP header name into which the broker injects the resolved secret (e.g. `"authorization"`).
    pub credential_header: String,
    /// Optional header value prefix prepended by the broker (e.g. `"Bearer "`).
    pub credential_prefix: Option<String>,
    /// Optional provider/account scope bound to the secret handle.
    pub credential_scope: Option<CredentialScope>,
}

impl OtlpAuthBinding {
    /// Bind an opaque [`SecretHandleId`] as a `Bearer` `authorization` header.
    pub fn bearer(secret_handle: SecretHandleId) -> Self {
        Self {
            secret_handle,
            credential_header: "authorization".to_owned(),
            credential_prefix: Some("Bearer ".to_owned()),
            credential_scope: None,
        }
    }

    /// Bind an opaque [`SecretHandleId`] into a custom HTTP header name (validated against CRLF/NUL).
    pub fn header(
        secret_handle: SecretHandleId,
        credential_header: impl Into<String>,
        credential_prefix: Option<String>,
    ) -> Result<Self, OtlpError> {
        let header_name = credential_header.into().trim().to_ascii_lowercase();
        validate_header_name(&header_name)?;
        if let Some(prefix) = &credential_prefix {
            validate_header_value(prefix)?;
        }
        Ok(Self {
            secret_handle,
            credential_header: header_name,
            credential_prefix,
            credential_scope: None,
        })
    }

    /// Attach an optional [`CredentialScope`] to this binding.
    pub fn with_scope(mut self, scope: CredentialScope) -> Self {
        self.credential_scope = Some(scope);
        self
    }
}

/// Resolved endpoint, headers, auth binding, and timeout for a single OTLP signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpSignalConfig {
    /// Telemetry signal (`traces`, `metrics`, or `logs`).
    pub signal: OtlpSignal,
    /// Validated OTLP/HTTP endpoint URL.
    pub endpoint: Url,
    /// Transport protocol (strictly [`OtlpProtocol::HttpProtobuf`]).
    pub protocol: OtlpProtocol,
    /// Non-sensitive custom HTTP headers (auth headers forbidden here; use [`Self::auth`]).
    pub headers: BTreeMap<String, String>,
    /// Optional opaque brokered credential binding.
    pub auth: Option<OtlpAuthBinding>,
    /// Per-request export timeout in milliseconds (clamped to [`HARD_MAX_EXPORT_TIMEOUT_MS`]).
    pub timeout_ms: u64,
}

impl OtlpSignalConfig {
    /// Construct and SSRF-validate a single signal endpoint configuration.
    pub fn new(
        signal: OtlpSignal,
        raw_endpoint: &str,
        ssrf_policy: SsrfPolicy,
    ) -> Result<Self, OtlpError> {
        let guard = SsrfGuard::new(ssrf_policy);
        let endpoint = guard.validate_url_syntax(raw_endpoint)?;
        Ok(Self {
            signal,
            endpoint,
            protocol: OtlpProtocol::HttpProtobuf,
            headers: BTreeMap::new(),
            auth: None,
            timeout_ms: DEFAULT_EXPORT_TIMEOUT_MS,
        })
    }

    /// Attach an opaque [`OtlpAuthBinding`] to this signal.
    pub fn with_auth(mut self, auth: OtlpAuthBinding) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Add a non-sensitive custom HTTP header (rejects auth headers and CRLF/NUL injection).
    pub fn with_header(
        mut self,
        name: impl AsRef<str>,
        value: impl AsRef<str>,
    ) -> Result<Self, OtlpError> {
        insert_validated_non_secret_header(&mut self.headers, name.as_ref(), value.as_ref())?;
        Ok(self)
    }

    /// Set the export timeout in milliseconds (clamped to `1..=HARD_MAX_EXPORT_TIMEOUT_MS`).
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms.clamp(1, HARD_MAX_EXPORT_TIMEOUT_MS);
        self
    }
}

/// Complete validated configuration for [`crate::OtlpObserver`].
#[derive(Clone)]
pub struct OtlpConfig {
    /// Global OpenTelemetry kill switch (`OTEL_SDK_DISABLED=true`).
    pub sdk_disabled: bool,
    /// Service name (`OTEL_SERVICE_NAME`, overriding `service.name` in resource attributes).
    pub service_name: String,
    /// Resource attributes attached to every exported resource envelope.
    pub resource_attributes: BTreeMap<String, String>,
    /// Optional trace signal configuration (`/v1/traces`).
    pub traces: Option<OtlpSignalConfig>,
    /// Optional metric signal configuration (`/v1/metrics`).
    pub metrics: Option<OtlpSignalConfig>,
    /// Optional log signal configuration (`/v1/logs`).
    pub logs: Option<OtlpSignalConfig>,
    /// Minimum log level exported over `/v1/logs` (`OTEL_LOG_LEVEL`).
    pub log_level: OtlpLogLevel,
    /// Opt-in `GenAI` message content capture (`OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT`).
    pub capture_message_content: bool,
    /// Active SSRF validation policy (HTTPS-only strict by default).
    pub ssrf_policy: SsrfPolicy,
    /// Bounded in-memory queue capacity.
    pub queue_capacity: usize,
    /// Maximum items per OTLP batch export.
    pub batch_size: usize,
    /// Periodic background flush interval.
    pub flush_interval: Duration,
    /// Shutdown flush deadline (clamped `<= 750ms`).
    pub shutdown_deadline: Duration,
    /// Maximum encoded OTLP protobuf payload bytes per HTTP request.
    pub max_payload_bytes: usize,
    /// Maximum accepted collector HTTP response bytes.
    pub max_response_bytes: usize,
    /// Typed fencing epochs forwarded with brokered HTTP requests.
    pub fencing_epochs: BrokerFencingEpochs,
    /// Additional explicit secret literals scrubbed by `oms-redaction-kernel` (zeroized on drop).
    redaction_literals: Vec<Zeroizing<String>>,
}

impl fmt::Debug for OtlpConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtlpConfig")
            .field("sdk_disabled", &self.sdk_disabled)
            .field("service_name", &self.service_name)
            .field("resource_attributes_count", &self.resource_attributes.len())
            .field("traces", &self.traces)
            .field("metrics", &self.metrics)
            .field("logs", &self.logs)
            .field("log_level", &self.log_level)
            .field("capture_message_content", &self.capture_message_content)
            .field("ssrf_policy", &self.ssrf_policy)
            .field("queue_capacity", &self.queue_capacity)
            .field("batch_size", &self.batch_size)
            .field("flush_interval", &self.flush_interval)
            .field("shutdown_deadline", &self.shutdown_deadline)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("fencing_epochs", &self.fencing_epochs)
            .field("redaction_literal_count", &self.redaction_literals.len())
            .finish()
    }
}

impl Default for OtlpConfig {
    fn default() -> Self {
        Self::disabled()
    }
}

impl OtlpConfig {
    /// Construct a disabled no-op configuration with strict production SSRF defaults.
    pub fn disabled() -> Self {
        let mut resource_attributes = BTreeMap::new();
        resource_attributes.insert("service.name".to_owned(), DEFAULT_SERVICE_NAME.to_owned());
        Self {
            sdk_disabled: true,
            service_name: DEFAULT_SERVICE_NAME.to_owned(),
            resource_attributes,
            traces: None,
            metrics: None,
            logs: None,
            log_level: OtlpLogLevel::Info,
            capture_message_content: false,
            ssrf_policy: SsrfPolicy::strict(),
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            batch_size: DEFAULT_BATCH_SIZE,
            flush_interval: DEFAULT_FLUSH_INTERVAL,
            shutdown_deadline: DEFAULT_SHUTDOWN_DEADLINE,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            fencing_epochs: BrokerFencingEpochs::default(),
            redaction_literals: Vec::new(),
        }
    }

    /// Construct a configuration targeting a single base OTLP collector endpoint for all three
    /// signals (`/v1/traces`, `/v1/metrics`, `/v1/logs`), validated against `ssrf_policy`.
    pub fn for_base_endpoint(
        base_endpoint: &str,
        ssrf_policy: SsrfPolicy,
    ) -> Result<Self, OtlpError> {
        let mut env = BTreeMap::new();
        env.insert(
            "OTEL_EXPORTER_OTLP_ENDPOINT".to_owned(),
            base_endpoint.to_owned(),
        );
        Self::from_env_map(&env, ssrf_policy)
    }

    /// Parse standard `OTEL_*` variables from the current process environment.
    pub fn from_process_env(ssrf_policy: SsrfPolicy) -> Result<Self, OtlpError> {
        Self::from_env_lookup(|name| std::env::var(name).ok(), ssrf_policy)
    }

    /// Parse standard `OTEL_*` variables from an explicit map (deterministic, zero env mutation).
    pub fn from_env_map(
        env: &BTreeMap<String, String>,
        ssrf_policy: SsrfPolicy,
    ) -> Result<Self, OtlpError> {
        Self::from_env_lookup(|name| env.get(name).cloned(), ssrf_policy)
    }

    /// Parse standard `OTEL_*` variables using a caller-supplied lookup function.
    pub fn from_env_lookup<F>(lookup: F, ssrf_policy: SsrfPolicy) -> Result<Self, OtlpError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |name: &str| -> Option<String> {
            lookup(name)
                .map(|val| val.trim().to_owned())
                .filter(|val| !val.is_empty())
        };

        let sdk_disabled =
            get("OTEL_SDK_DISABLED").is_some_and(|val| val.eq_ignore_ascii_case("true"));

        let mut resource_attributes = BTreeMap::new();
        resource_attributes.insert("service.name".to_owned(), DEFAULT_SERVICE_NAME.to_owned());
        if let Some(raw_attrs) = get("OTEL_RESOURCE_ATTRIBUTES") {
            parse_resource_attributes(&raw_attrs, &mut resource_attributes)?;
        }

        // Per OpenTelemetry spec, `OTEL_SERVICE_NAME` takes precedence over `service.name` in
        // `OTEL_RESOURCE_ATTRIBUTES`.
        let service_name = if let Some(explicit_service) = get("OTEL_SERVICE_NAME") {
            resource_attributes.insert("service.name".to_owned(), explicit_service.clone());
            explicit_service
        } else {
            resource_attributes
                .get("service.name")
                .cloned()
                .unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_owned())
        };

        let log_level = OtlpLogLevel::parse(get("OTEL_LOG_LEVEL").as_deref());
        let capture_message_content = get("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT")
            .is_some_and(|val| {
                val.eq_ignore_ascii_case("true")
                    || val == "1"
                    || val.eq_ignore_ascii_case("full")
                    || val.eq_ignore_ascii_case("summary")
            });

        if sdk_disabled {
            return Ok(Self {
                sdk_disabled: true,
                service_name,
                resource_attributes,
                traces: None,
                metrics: None,
                logs: None,
                log_level,
                capture_message_content,
                ssrf_policy,
                queue_capacity: DEFAULT_QUEUE_CAPACITY,
                batch_size: DEFAULT_BATCH_SIZE,
                flush_interval: DEFAULT_FLUSH_INTERVAL,
                shutdown_deadline: DEFAULT_SHUTDOWN_DEADLINE,
                max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
                max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
                fencing_epochs: BrokerFencingEpochs::default(),
                redaction_literals: Vec::new(),
            });
        }

        let common_endpoint = get("OTEL_EXPORTER_OTLP_ENDPOINT");
        let common_protocol = get("OTEL_EXPORTER_OTLP_PROTOCOL");
        let common_headers_raw = get("OTEL_EXPORTER_OTLP_HEADERS");
        let common_timeout = parse_timeout_ms(get("OTEL_EXPORTER_OTLP_TIMEOUT").as_deref())?;

        let guard = SsrfGuard::new(ssrf_policy);

        let traces = resolve_signal_config(
            OtlpSignal::Traces,
            &guard,
            &SignalEnvInputs {
                exporter: get("OTEL_TRACES_EXPORTER").as_deref(),
                specific_endpoint: get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").as_deref(),
                common_endpoint: common_endpoint.as_deref(),
                specific_protocol: get("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL").as_deref(),
                common_protocol: common_protocol.as_deref(),
                common_headers: common_headers_raw.as_deref(),
                specific_headers: get("OTEL_EXPORTER_OTLP_TRACES_HEADERS").as_deref(),
                specific_timeout: parse_timeout_ms(
                    get("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT").as_deref(),
                )?,
                common_timeout,
            },
        )?;

        let metrics = resolve_signal_config(
            OtlpSignal::Metrics,
            &guard,
            &SignalEnvInputs {
                exporter: get("OTEL_METRICS_EXPORTER").as_deref(),
                specific_endpoint: get("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT").as_deref(),
                common_endpoint: common_endpoint.as_deref(),
                specific_protocol: get("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL").as_deref(),
                common_protocol: common_protocol.as_deref(),
                common_headers: common_headers_raw.as_deref(),
                specific_headers: get("OTEL_EXPORTER_OTLP_METRICS_HEADERS").as_deref(),
                specific_timeout: parse_timeout_ms(
                    get("OTEL_EXPORTER_OTLP_METRICS_TIMEOUT").as_deref(),
                )?,
                common_timeout,
            },
        )?;

        let logs = resolve_signal_config(
            OtlpSignal::Logs,
            &guard,
            &SignalEnvInputs {
                exporter: get("OTEL_LOGS_EXPORTER").as_deref(),
                specific_endpoint: get("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT").as_deref(),
                common_endpoint: common_endpoint.as_deref(),
                specific_protocol: get("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL").as_deref(),
                common_protocol: common_protocol.as_deref(),
                common_headers: common_headers_raw.as_deref(),
                specific_headers: get("OTEL_EXPORTER_OTLP_LOGS_HEADERS").as_deref(),
                specific_timeout: parse_timeout_ms(
                    get("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT").as_deref(),
                )?,
                common_timeout,
            },
        )?;

        Ok(Self {
            sdk_disabled: false,
            service_name,
            resource_attributes,
            traces,
            metrics,
            logs,
            log_level,
            capture_message_content,
            ssrf_policy,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            batch_size: DEFAULT_BATCH_SIZE,
            flush_interval: DEFAULT_FLUSH_INTERVAL,
            shutdown_deadline: DEFAULT_SHUTDOWN_DEADLINE,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            fencing_epochs: BrokerFencingEpochs::default(),
            redaction_literals: Vec::new(),
        })
    }

    /// Returns `true` when export is enabled and at least one signal has an active endpoint.
    pub const fn is_enabled(&self) -> bool {
        !self.sdk_disabled
            && (self.traces.is_some() || self.metrics.is_some() || self.logs.is_some())
    }

    /// Bind an opaque [`OtlpAuthBinding`] to all active signals.
    pub fn with_auth_binding(mut self, binding: &OtlpAuthBinding) -> Self {
        if let Some(cfg) = self.traces.as_mut() {
            cfg.auth = Some(binding.clone());
        }
        if let Some(cfg) = self.metrics.as_mut() {
            cfg.auth = Some(binding.clone());
        }
        if let Some(cfg) = self.logs.as_mut() {
            cfg.auth = Some(binding.clone());
        }
        self
    }

    /// Bind an opaque [`OtlpAuthBinding`] to a specific signal.
    pub fn with_signal_auth_binding(
        mut self,
        signal: OtlpSignal,
        binding: OtlpAuthBinding,
    ) -> Self {
        let slot = match signal {
            OtlpSignal::Traces => self.traces.as_mut(),
            OtlpSignal::Metrics => self.metrics.as_mut(),
            OtlpSignal::Logs => self.logs.as_mut(),
        };
        if let Some(cfg) = slot {
            cfg.auth = Some(binding);
        }
        self
    }

    /// Override the bounded queue capacity (clamped to `0..=HARD_MAX_QUEUE_CAPACITY`).
    pub fn with_queue_capacity(mut self, capacity: usize) -> Self {
        self.queue_capacity = capacity.min(HARD_MAX_QUEUE_CAPACITY);
        self
    }

    /// Override the export batch size (clamped to `1..=HARD_MAX_BATCH_SIZE`).
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size.clamp(1, HARD_MAX_BATCH_SIZE);
        self
    }

    /// Override the periodic flush interval (minimum 10 ms).
    pub fn with_flush_interval(mut self, interval: Duration) -> Self {
        self.flush_interval = interval.max(Duration::from_millis(10));
        self
    }

    /// Override the shutdown flush deadline (hard-capped at [`HARD_MAX_SHUTDOWN_DEADLINE`] = 750 ms).
    pub fn with_shutdown_deadline(mut self, deadline: Duration) -> Self {
        self.shutdown_deadline = deadline.min(HARD_MAX_SHUTDOWN_DEADLINE);
        self
    }

    /// Override the maximum encoded protobuf payload size (clamped to `1024..=HARD_MAX_PAYLOAD_BYTES`).
    pub fn with_max_payload_bytes(mut self, max_bytes: usize) -> Self {
        self.max_payload_bytes = max_bytes.clamp(1_024, HARD_MAX_PAYLOAD_BYTES);
        self
    }

    /// Override the maximum collector response size (clamped to `256..=HARD_MAX_RESPONSE_BYTES`).
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes.clamp(256, HARD_MAX_RESPONSE_BYTES);
        self
    }

    /// Set the fencing epochs sent on brokered HTTP calls.
    pub const fn with_fencing_epochs(mut self, epochs: BrokerFencingEpochs) -> Self {
        self.fencing_epochs = epochs;
        self
    }

    /// Register explicit caller-known secret literals for mandatory pre-egress redaction.
    pub fn with_redaction_literals<I, S>(mut self, literals: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.redaction_literals = literals
            .into_iter()
            .map(|lit| Zeroizing::new(lit.into()))
            .collect();
        self
    }

    /// Borrow explicit caller-registered redaction literals as byte slices.
    pub fn redaction_literal_slices(&self) -> Vec<&[u8]> {
        self.redaction_literals
            .iter()
            .map(|secret| secret.as_bytes())
            .collect()
    }

    /// Borrow the active configuration for a specific signal, if enabled.
    pub const fn signal_config(&self, signal: OtlpSignal) -> Option<&OtlpSignalConfig> {
        if self.sdk_disabled {
            return None;
        }
        match signal {
            OtlpSignal::Traces => self.traces.as_ref(),
            OtlpSignal::Metrics => self.metrics.as_ref(),
            OtlpSignal::Logs => self.logs.as_ref(),
        }
    }
}

struct SignalEnvInputs<'a> {
    exporter: Option<&'a str>,
    specific_endpoint: Option<&'a str>,
    common_endpoint: Option<&'a str>,
    specific_protocol: Option<&'a str>,
    common_protocol: Option<&'a str>,
    common_headers: Option<&'a str>,
    specific_headers: Option<&'a str>,
    specific_timeout: Option<u64>,
    common_timeout: Option<u64>,
}

fn resolve_signal_config(
    signal: OtlpSignal,
    guard: &SsrfGuard,
    inputs: &SignalEnvInputs<'_>,
) -> Result<Option<OtlpSignalConfig>, OtlpError> {
    if !is_otlp_exporter_selected(inputs.exporter) {
        return Ok(None);
    }

    let endpoint_str = match (inputs.specific_endpoint, inputs.common_endpoint) {
        (Some(specific), _) => specific.to_owned(),
        (None, Some(base)) => append_signal_path(base, signal.default_http_path())?,
        (None, None) => return Ok(None),
    };

    let protocol =
        OtlpProtocol::parse(signal, inputs.specific_protocol.or(inputs.common_protocol))?;
    let endpoint = guard.validate_url_syntax(&endpoint_str)?;

    let mut headers = BTreeMap::new();
    if let Some(raw_common) = inputs.common_headers {
        parse_headers_list(raw_common, &mut headers)?;
    }
    if let Some(raw_specific) = inputs.specific_headers {
        parse_headers_list(raw_specific, &mut headers)?;
    }

    let timeout_ms = inputs
        .specific_timeout
        .or(inputs.common_timeout)
        .unwrap_or(DEFAULT_EXPORT_TIMEOUT_MS)
        .clamp(1, HARD_MAX_EXPORT_TIMEOUT_MS);

    Ok(Some(OtlpSignalConfig {
        signal,
        endpoint,
        protocol,
        headers,
        auth: None,
        timeout_ms,
    }))
}

fn is_otlp_exporter_selected(exporter_selection: Option<&str>) -> bool {
    let Some(raw) = exporter_selection else {
        return true;
    };
    let mut has_any = false;
    let mut has_otlp = false;
    for entry in raw.split(',') {
        let token = entry.trim();
        if token.is_empty() {
            continue;
        }
        has_any = true;
        if token.eq_ignore_ascii_case("none") {
            return false;
        }
        if token.eq_ignore_ascii_case("otlp") {
            has_otlp = true;
        }
    }
    !has_any || has_otlp
}

fn append_signal_path(base: &str, suffix: &str) -> Result<String, OtlpError> {
    let mut parsed = Url::parse(base.trim()).map_err(|err| {
        OtlpError::InvalidConfig(format!("invalid base OTLP endpoint URL: {err}"))
    })?;
    let existing = parsed.path().trim_end_matches('/');
    let combined = format!("{existing}{suffix}");
    parsed.set_path(&combined);
    Ok(parsed.into())
}

fn parse_timeout_ms(raw: Option<&str>) -> Result<Option<u64>, OtlpError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let parsed = text.parse::<u64>().map_err(|_| {
        OtlpError::InvalidConfig(format!(
            "invalid OTEL timeout value `{text}` (expected unsigned ms)"
        ))
    })?;
    if parsed == 0 {
        return Err(OtlpError::InvalidConfig(
            "OTEL timeout must be greater than zero".to_owned(),
        ));
    }
    Ok(Some(parsed.min(HARD_MAX_EXPORT_TIMEOUT_MS)))
}

fn parse_resource_attributes(
    raw: &str,
    out: &mut BTreeMap<String, String>,
) -> Result<(), OtlpError> {
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(OtlpError::InvalidConfig(format!(
                "malformed OTEL_RESOURCE_ATTRIBUTES entry `{trimmed}` (expected key=value)"
            )));
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(OtlpError::InvalidConfig(
                "OTEL_RESOURCE_ATTRIBUTES contains an empty attribute key".to_owned(),
            ));
        }
        if !out.contains_key(key) && out.len() >= MAX_RESOURCE_ATTRIBUTES {
            return Err(OtlpError::CapacityExceeded(format!(
                "OTEL_RESOURCE_ATTRIBUTES exceeded maximum of {MAX_RESOURCE_ATTRIBUTES} attributes"
            )));
        }
        let decoded_value = percent_decode(raw_val.trim())?;
        out.insert(key.to_owned(), decoded_value);
    }
    Ok(())
}

fn parse_headers_list(raw: &str, out: &mut BTreeMap<String, String>) -> Result<(), OtlpError> {
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(OtlpError::InvalidConfig(
                "malformed OTEL_EXPORTER_OTLP_HEADERS entry (expected key=value)".to_owned(),
            ));
        };
        let decoded_val = percent_decode(raw_val.trim())?;
        insert_validated_non_secret_header(out, raw_key, &decoded_val)?;
    }
    Ok(())
}

/// Validate a custom non-secret HTTP header name and value (defense-in-depth across config & transport).
///
/// Rejects invalid header names, CRLF/NUL/control injection, sensitive auth header names,
/// reserved transport headers, and raw embedded credential patterns inside header values.
pub(crate) fn validate_non_secret_header(
    raw_name: &str,
    raw_value: &str,
) -> Result<String, OtlpError> {
    let name = raw_name.trim().to_ascii_lowercase();
    validate_header_name(&name)?;
    validate_header_value(raw_value)?;

    if is_sensitive_attribute_key(&name) {
        return Err(OtlpError::InvalidConfig(format!(
            "sensitive auth header `{name}` is forbidden in raw headers; bind credentials via SecretHandleId"
        )));
    }
    if is_reserved_transport_header(&name) {
        return Err(OtlpError::InvalidConfig(format!(
            "reserved transport header `{name}` cannot be overridden"
        )));
    }
    // Reject raw embedded credentials smuggled in a non-auth header value (e.g. `x-custom=Bearer sk-...`).
    let scan = OtlpRedactor::new().redact_str(raw_value).map_err(|_| {
        OtlpError::InvalidConfig(format!(
            "header `{name}` failed credential inspection and was rejected fail-closed"
        ))
    })?;
    if scan.redactions_applied > 0 {
        return Err(OtlpError::InvalidConfig(format!(
            "header `{name}` appears to contain raw credential material; bind credentials via SecretHandleId"
        )));
    }
    Ok(name)
}

fn insert_validated_non_secret_header(
    headers: &mut BTreeMap<String, String>,
    raw_name: &str,
    raw_value: &str,
) -> Result<(), OtlpError> {
    let name = validate_non_secret_header(raw_name, raw_value)?;
    if !headers.contains_key(&name) && headers.len() >= MAX_CUSTOM_HEADERS {
        return Err(OtlpError::CapacityExceeded(format!(
            "custom OTLP headers exceeded maximum of {MAX_CUSTOM_HEADERS} entries"
        )));
    }
    headers.insert(name, raw_value.to_owned());
    Ok(())
}

pub(crate) fn is_reserved_transport_header(name: &str) -> bool {
    matches!(
        name,
        "content-type"
            | "accept"
            | "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "te"
            | "upgrade"
            | "proxy-connection"
    )
}

pub(crate) fn validate_header_name(name: &str) -> Result<(), OtlpError> {
    if name.is_empty() || name.len() > 128 {
        return Err(OtlpError::InvalidConfig(
            "HTTP header name must be 1..=128 bytes".to_owned(),
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(OtlpError::InvalidConfig(format!(
            "HTTP header name `{name}` contains invalid characters"
        )));
    }
    Ok(())
}

pub(crate) fn validate_header_value(value: &str) -> Result<(), OtlpError> {
    if value.len() > 4_096 {
        return Err(OtlpError::CapacityExceeded(
            "HTTP header value exceeds 4096 bytes".to_owned(),
        ));
    }
    if value
        .bytes()
        .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
    {
        return Err(OtlpError::InvalidConfig(
            "HTTP header value contains forbidden control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Percent-decode an RFC 3986 encoded OTLP attribute or header value.
pub(crate) fn percent_decode(input: &str) -> Result<String, OtlpError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx: usize = 0;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if byte == b'%' {
            let high_idx = idx
                .checked_add(1)
                .ok_or(OtlpError::ArithmeticOverflow("percent_decode"))?;
            let low_idx = idx
                .checked_add(2)
                .ok_or(OtlpError::ArithmeticOverflow("percent_decode"))?;
            let (Some(&high_char), Some(&low_char)) = (bytes.get(high_idx), bytes.get(low_idx))
            else {
                return Err(OtlpError::InvalidConfig(
                    "truncated percent-escape sequence in OTLP config value".to_owned(),
                ));
            };
            let high = hex_nibble(high_char).ok_or_else(|| {
                OtlpError::InvalidConfig("invalid hex digit in percent-escape sequence".to_owned())
            })?;
            let low = hex_nibble(low_char).ok_or_else(|| {
                OtlpError::InvalidConfig("invalid hex digit in percent-escape sequence".to_owned())
            })?;
            out.push((high << 4) | low);
            idx = low_idx.saturating_add(1);
        } else {
            out.push(byte);
            idx = idx.saturating_add(1);
        }
    }
    String::from_utf8(out).map_err(|_| {
        OtlpError::InvalidConfig("percent-decoded OTLP config value is not valid UTF-8".to_owned())
    })
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
