//! `oms-observer-otlp` — Opt-in pure-Rust OpenTelemetry (OTLP/HTTP protobuf) trajectory observer
//! for OMS.
//!
//! # Security & Architectural Guarantees
//! - `#![forbid(unsafe_code)]` with zero external gRPC or protobuf codegen dependencies.
//! - Implements [`oms_sdk::TrajectoryObserver`] strictly isolated from retrieval memory (`R12`),
//!   backed by a bounded non-blocking in-memory queue with explicit [`OtlpMetrics`] atomic loss
//!   accounting and a hard **750 ms** shutdown flush deadline (`CS-37`).
//! - Resolves standard `OTEL_*` configuration via [`OtlpConfig`], rejecting non-`http/protobuf`
//!   protocols (`grpc`, `http/json`) fail-closed and enforcing `https://` by default with full
//!   IPv4/IPv6/`Teredo`/`NAT64`/`6to4`/`CGNAT`/`ULA`/metadata SSRF validation.
//! - Dispatches strictly through [`oms_sdk::HttpCredentialBroker::execute_http_pinned`] with
//!   [`oms_contracts::RedirectPolicy::DenyAll`] and opaque [`oms_contracts::SecretHandleId`] auth
//!   bindings (`R19`, `B5`), failing closed when pinning is unsupported.
//! - Scrubs every span, metric, log record, attribute, resource, and collector error payload via
//!   `oms-redaction-kernel` ([`OtlpRedactor`]) prior to protobuf encoding and egress (`CS-55`).

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod genai;
pub mod metrics;
pub mod observer;
pub mod protobuf;
pub mod redaction;
pub mod ssrf;
pub mod transport;

pub use config::{
    DEFAULT_BATCH_SIZE, DEFAULT_EXPORT_TIMEOUT_MS, DEFAULT_FLUSH_INTERVAL,
    DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_QUEUE_CAPACITY,
    DEFAULT_SERVICE_NAME, DEFAULT_SHUTDOWN_DEADLINE, HARD_MAX_BATCH_SIZE,
    HARD_MAX_EXPORT_TIMEOUT_MS, HARD_MAX_PAYLOAD_BYTES, HARD_MAX_QUEUE_CAPACITY,
    HARD_MAX_RESPONSE_BYTES, HARD_MAX_SHUTDOWN_DEADLINE, OtlpAuthBinding, OtlpConfig, OtlpLogLevel,
    OtlpProtocol, OtlpSignalConfig,
};
pub use error::{OtlpError, OtlpSignal, SsrfViolationKind};
pub use genai::{
    GenAiAttr, GenAiCostMetadata, GenAiOperation, GenAiSpanBuilder, GenAiTokenUsage,
    GenAiToolCallMetadata, GenAiToolStatus, OmsGenAiAttr, derive_span_id, derive_trace_id,
    log_record_from_trajectory_event, unix_ms_to_ns,
};
pub use metrics::{
    ChatUsageRecord, MAX_METRIC_SERIES, OtlpMetrics, OtlpMetricsSnapshot, OtlpTelemetryAccumulator,
    RunSummaryRecord, ToolExecutionRecord,
};
pub use observer::{ObserveOutcome, OtlpObserver, OtlpSignalRecord, OverflowPolicy};
pub use protobuf::{
    DEFAULT_SCOPE_NAME, EncodedOtlpPayload, ExportLogsRequest, ExportMetricsRequest,
    ExportTraceRequest, OtlpAggregationTemporality, OtlpAnyValue, OtlpHistogramDataPoint,
    OtlpInstrumentationScope, OtlpKeyValue, OtlpLogRecord, OtlpMetric, OtlpMetricData,
    OtlpNumberDataPoint, OtlpNumberValue, OtlpProtobufEncoder, OtlpResource, OtlpResourceLogs,
    OtlpResourceMetrics, OtlpResourceSpans, OtlpScopeLogs, OtlpScopeMetrics, OtlpScopeSpans,
    OtlpSeverityNumber, OtlpSpan, OtlpSpanEvent, OtlpSpanKind, OtlpSpanLink, OtlpSpanStatus,
    OtlpStatusCode, decode_export_logs_request, decode_export_metrics_request,
    decode_export_trace_request,
};
pub use redaction::{
    MAX_BUILTIN_REDACTION_PASSES, MAX_CHUNKED_SECRET_SPAN_BYTES, MAX_REDACTION_PATTERN_BYTES,
    MAX_REDACTION_RULES, MIN_REDACTED_SECRET_BYTES, OtlpRedactor, REDACTED_MARKER, RedactionOutput,
    is_sensitive_attribute_key,
};
pub use ssrf::{
    BrokerFencingEpochs, DEFAULT_DNS_TIMEOUT, DnsResolver, HARD_MAX_DNS_TIMEOUT,
    MAX_RESOLVED_ADDRS, SsrfGuard, SsrfPolicy, StaticDnsResolver, TokioDnsResolver,
    ValidatedEndpoint, validate_hostname, validate_ip,
};
pub use transport::{OTLP_PROTOBUF_CONTENT_TYPE, OtlpExportOutcome, OtlpHttpTransport};
