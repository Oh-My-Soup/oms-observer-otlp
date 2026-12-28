//! Minimal pure-Rust OpenTelemetry OTLP v1 protobuf DTOs, encoder, and wire decoder.
//!
//! Encodes `ExportTraceServiceRequest`, `ExportMetricsServiceRequest`, and
//! `ExportLogsServiceRequest` directly into binary Protobuf wire format (`application/x-protobuf`)
//! without `unsafe` code or external gRPC/codegen dependencies.
//!
//! Every encoding call runs mandatory pre-egress scrubbing through [`crate::OtlpRedactor`]
//! (`oms-redaction-kernel`) over all resource attributes, scope metadata, span names/attributes/
//! events/links/status messages, metric metadata/attributes, and log bodies/attributes BEFORE
//! any byte is serialized onto the wire.

mod decode;
mod decode_signals;
mod encode;
mod wire;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use self::{
    decode::decode_export_trace_request,
    decode_signals::{decode_export_logs_request, decode_export_metrics_request},
    encode::OtlpProtobufEncoder,
};

/// Default instrumentation scope name emitted on OTLP requests.
pub const DEFAULT_SCOPE_NAME: &str = "oms-observer-otlp";

/// Encoded OTLP protobuf payload paired with the count of pre-egress redactions applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedOtlpPayload {
    /// Binary Protobuf bytes (`application/x-protobuf`).
    pub bytes: Vec<u8>,
    /// Number of secret redactions applied before wire encoding.
    pub redactions_applied: usize,
}

/// OpenTelemetry `AnyValue` attribute or log body variant (`opentelemetry.proto.common.v1.AnyValue`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum OtlpAnyValue {
    /// UTF-8 string value (field 1).
    String(String),
    /// Boolean value (field 2).
    Bool(bool),
    /// Signed 64-bit integer value (field 3).
    Int(i64),
    /// 64-bit IEEE 754 floating-point value (field 4).
    Double(f64),
    /// Ordered array of `AnyValue` items (field 5).
    Array(Vec<Self>),
    /// Ordered key-value list (field 6).
    KvList(Vec<OtlpKeyValue>),
    /// Opaque byte buffer (field 7).
    Bytes(Vec<u8>),
}

/// OpenTelemetry `KeyValue` attribute (`opentelemetry.proto.common.v1.KeyValue`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpKeyValue {
    /// Attribute key name.
    pub key: String,
    /// Attribute value.
    pub value: OtlpAnyValue,
}

impl OtlpKeyValue {
    /// Construct a string attribute.
    pub fn string(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: OtlpAnyValue::String(value.into()),
        }
    }

    /// Construct a boolean attribute.
    pub fn bool_attr(key: impl Into<String>, value: bool) -> Self {
        Self {
            key: key.into(),
            value: OtlpAnyValue::Bool(value),
        }
    }

    /// Construct a 64-bit integer attribute.
    pub fn int(key: impl Into<String>, value: i64) -> Self {
        Self {
            key: key.into(),
            value: OtlpAnyValue::Int(value),
        }
    }

    /// Construct a 64-bit float attribute.
    pub fn double(key: impl Into<String>, value: f64) -> Self {
        Self {
            key: key.into(),
            value: OtlpAnyValue::Double(value),
        }
    }

    /// Construct a string-array attribute.
    pub fn string_array(key: impl Into<String>, values: Vec<String>) -> Self {
        Self {
            key: key.into(),
            value: OtlpAnyValue::Array(values.into_iter().map(OtlpAnyValue::String).collect()),
        }
    }
}

/// OpenTelemetry `Resource` (`opentelemetry.proto.resource.v1.Resource`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OtlpResource {
    /// Resource attributes (e.g. `service.name`).
    pub attributes: Vec<OtlpKeyValue>,
    /// Number of dropped resource attributes.
    pub dropped_attributes_count: u32,
    /// Optional OpenTelemetry schema URL.
    pub schema_url: Option<String>,
}

impl OtlpResource {
    /// Construct an [`OtlpResource`] from a sorted string attribute map.
    pub fn from_map(attrs: &BTreeMap<String, String>) -> Self {
        let attributes = attrs
            .iter()
            .map(|(key, value)| OtlpKeyValue::string(key.clone(), value.clone()))
            .collect();
        Self {
            attributes,
            dropped_attributes_count: 0,
            schema_url: None,
        }
    }
}

/// OpenTelemetry `InstrumentationScope` (`opentelemetry.proto.common.v1.InstrumentationScope`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpInstrumentationScope {
    /// Instrumentation library name.
    pub name: String,
    /// Optional instrumentation library version.
    pub version: Option<String>,
    /// Optional scope attributes.
    pub attributes: Vec<OtlpKeyValue>,
    /// Number of dropped scope attributes.
    pub dropped_attributes_count: u32,
    /// Optional OpenTelemetry schema URL.
    pub schema_url: Option<String>,
}

impl Default for OtlpInstrumentationScope {
    fn default() -> Self {
        Self {
            name: DEFAULT_SCOPE_NAME.to_owned(),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            attributes: Vec::new(),
            dropped_attributes_count: 0,
            schema_url: None,
        }
    }
}

/// OpenTelemetry `Span.SpanKind` enum (`opentelemetry.proto.trace.v1.Span.SpanKind`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OtlpSpanKind {
    /// `SPAN_KIND_UNSPECIFIED = 0`.
    #[default]
    Unspecified = 0,
    /// `SPAN_KIND_INTERNAL = 1`.
    Internal = 1,
    /// `SPAN_KIND_SERVER = 2`.
    Server = 2,
    /// `SPAN_KIND_CLIENT = 3`.
    Client = 3,
    /// `SPAN_KIND_PRODUCER = 4`.
    Producer = 4,
    /// `SPAN_KIND_CONSUMER = 5`.
    Consumer = 5,
}

impl OtlpSpanKind {
    pub(crate) const fn from_proto(raw: u32) -> Self {
        match raw {
            1 => Self::Internal,
            2 => Self::Server,
            3 => Self::Client,
            4 => Self::Producer,
            5 => Self::Consumer,
            _ => Self::Unspecified,
        }
    }
}

/// OpenTelemetry `Status.StatusCode` enum (`opentelemetry.proto.trace.v1.Status.StatusCode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OtlpStatusCode {
    /// `STATUS_CODE_UNSET = 0`.
    #[default]
    Unset = 0,
    /// `STATUS_CODE_OK = 1`.
    Ok = 1,
    /// `STATUS_CODE_ERROR = 2`.
    Error = 2,
}

impl OtlpStatusCode {
    pub(crate) const fn from_proto(raw: u32) -> Self {
        match raw {
            1 => Self::Ok,
            2 => Self::Error,
            _ => Self::Unset,
        }
    }
}

/// OpenTelemetry `Status` (`opentelemetry.proto.trace.v1.Status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpSpanStatus {
    /// Status code (`Unset`, `Ok`, or `Error`).
    pub code: OtlpStatusCode,
    /// Optional human-readable error message (redacted prior to encoding).
    pub message: Option<String>,
}

/// OpenTelemetry `Span.Event` (`opentelemetry.proto.trace.v1.Span.Event`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpSpanEvent {
    /// Event timestamp in Unix nanoseconds.
    pub time_unix_nano: u64,
    /// Event name.
    pub name: String,
    /// Event attributes.
    pub attributes: Vec<OtlpKeyValue>,
    /// Number of dropped event attributes.
    pub dropped_attributes_count: u32,
}

/// OpenTelemetry `Span.Link` (`opentelemetry.proto.trace.v1.Span.Link`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpSpanLink {
    /// Linked 16-byte W3C trace ID.
    pub trace_id: [u8; 16],
    /// Linked 8-byte W3C span ID.
    pub span_id: [u8; 8],
    /// Optional W3C `tracestate`.
    pub trace_state: Option<String>,
    /// Link attributes.
    pub attributes: Vec<OtlpKeyValue>,
    /// Number of dropped link attributes.
    pub dropped_attributes_count: u32,
    /// W3C trace flags.
    pub flags: u32,
}

/// OpenTelemetry `Span` (`opentelemetry.proto.trace.v1.Span`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpSpan {
    /// 16-byte W3C trace identifier.
    pub trace_id: [u8; 16],
    /// 8-byte W3C span identifier.
    pub span_id: [u8; 8],
    /// Optional W3C `tracestate`.
    pub trace_state: Option<String>,
    /// Optional 8-byte parent span identifier.
    pub parent_span_id: Option<[u8; 8]>,
    /// Span operation name.
    pub name: String,
    /// Span kind (`Internal`, `Client`, etc.).
    pub kind: OtlpSpanKind,
    /// Start timestamp in Unix nanoseconds.
    pub start_time_unix_nano: u64,
    /// End timestamp in Unix nanoseconds.
    pub end_time_unix_nano: u64,
    /// Span attributes.
    pub attributes: Vec<OtlpKeyValue>,
    /// Number of dropped span attributes.
    pub dropped_attributes_count: u32,
    /// Timed span events.
    pub events: Vec<OtlpSpanEvent>,
    /// Number of dropped events.
    pub dropped_events_count: u32,
    /// Causal span links.
    pub links: Vec<OtlpSpanLink>,
    /// Number of dropped links.
    pub dropped_links_count: u32,
    /// Terminal span status.
    pub status: OtlpSpanStatus,
    /// Span flags (`fixed32`).
    pub flags: u32,
}

/// Grouped spans sharing one [`OtlpInstrumentationScope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpScopeSpans {
    /// Instrumentation scope.
    pub scope: OtlpInstrumentationScope,
    /// Spans produced by `scope`.
    pub spans: Vec<OtlpSpan>,
}

/// Grouped spans sharing one [`OtlpResource`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpResourceSpans {
    /// Resource envelope.
    pub resource: OtlpResource,
    /// Scope span batches.
    pub scope_spans: Vec<OtlpScopeSpans>,
}

/// Top-level `ExportTraceServiceRequest` (`opentelemetry.proto.collector.trace.v1`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExportTraceRequest {
    /// Resource span batches.
    pub resource_spans: Vec<OtlpResourceSpans>,
}

/// OpenTelemetry `AggregationTemporality` (`opentelemetry.proto.metrics.v1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OtlpAggregationTemporality {
    /// `AGGREGATION_TEMPORALITY_UNSPECIFIED = 0`.
    #[default]
    Unspecified = 0,
    /// `AGGREGATION_TEMPORALITY_DELTA = 1`.
    Delta = 1,
    /// `AGGREGATION_TEMPORALITY_CUMULATIVE = 2`.
    Cumulative = 2,
}

impl OtlpAggregationTemporality {
    pub(crate) const fn from_proto(raw: u32) -> Self {
        match raw {
            1 => Self::Delta,
            2 => Self::Cumulative,
            _ => Self::Unspecified,
        }
    }
}

/// Numeric value encoded in an [`OtlpNumberDataPoint`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum OtlpNumberValue {
    /// Signed 64-bit integer (`sfixed64`, field 6).
    Int(i64),
    /// 64-bit IEEE 754 float (`double`, field 4).
    Double(f64),
}

/// OpenTelemetry `NumberDataPoint` (`opentelemetry.proto.metrics.v1.NumberDataPoint`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpNumberDataPoint {
    /// Start timestamp in Unix nanoseconds.
    pub start_time_unix_nano: u64,
    /// Observation timestamp in Unix nanoseconds.
    pub time_unix_nano: u64,
    /// Numeric sample value.
    pub value: OtlpNumberValue,
    /// Series attributes.
    pub attributes: Vec<OtlpKeyValue>,
    /// Data point flags.
    pub flags: u32,
}

/// OpenTelemetry `HistogramDataPoint` (`opentelemetry.proto.metrics.v1.HistogramDataPoint`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpHistogramDataPoint {
    /// Start timestamp in Unix nanoseconds.
    pub start_time_unix_nano: u64,
    /// Observation timestamp in Unix nanoseconds.
    pub time_unix_nano: u64,
    /// Total observation count.
    pub count: u64,
    /// Optional sum of all observed values.
    pub sum: Option<f64>,
    /// Per-bucket observation counts (`explicit_bounds.len() + 1` elements).
    pub bucket_counts: Vec<u64>,
    /// Monotonically increasing upper bucket boundaries.
    pub explicit_bounds: Vec<f64>,
    /// Series attributes.
    pub attributes: Vec<OtlpKeyValue>,
    /// Data point flags.
    pub flags: u32,
    /// Optional minimum observed value.
    pub min: Option<f64>,
    /// Optional maximum observed value.
    pub max: Option<f64>,
}

/// Metric data payload (`Gauge`, `Sum`, or `Histogram`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum OtlpMetricData {
    /// Gauge metric (field 5).
    Gauge(Vec<OtlpNumberDataPoint>),
    /// Sum/Counter metric (field 7).
    Sum {
        /// Numeric data points.
        data_points: Vec<OtlpNumberDataPoint>,
        /// Delta or cumulative temporality.
        temporality: OtlpAggregationTemporality,
        /// `true` for monotonic counters.
        is_monotonic: bool,
    },
    /// Explicit-bucket histogram metric (field 9).
    Histogram {
        /// Histogram data points.
        data_points: Vec<OtlpHistogramDataPoint>,
        /// Delta or cumulative temporality.
        temporality: OtlpAggregationTemporality,
    },
}

/// OpenTelemetry `Metric` (`opentelemetry.proto.metrics.v1.Metric`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpMetric {
    /// Metric instrument name (e.g. `gen_ai.client.token.usage`).
    pub name: String,
    /// Human-readable metric description.
    pub description: String,
    /// UCUM unit string (e.g. `{token}`, `ms`, `USD`).
    pub unit: String,
    /// Metric data points and aggregation metadata.
    pub data: OtlpMetricData,
}

/// Grouped metrics sharing one [`OtlpInstrumentationScope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpScopeMetrics {
    /// Instrumentation scope.
    pub scope: OtlpInstrumentationScope,
    /// Metrics emitted by `scope`.
    pub metrics: Vec<OtlpMetric>,
}

/// Grouped metrics sharing one [`OtlpResource`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpResourceMetrics {
    /// Resource envelope.
    pub resource: OtlpResource,
    /// Scope metric batches.
    pub scope_metrics: Vec<OtlpScopeMetrics>,
}

/// Top-level `ExportMetricsServiceRequest` (`opentelemetry.proto.collector.metrics.v1`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExportMetricsRequest {
    /// Resource metric batches.
    pub resource_metrics: Vec<OtlpResourceMetrics>,
}

/// OpenTelemetry `SeverityNumber` (`opentelemetry.proto.logs.v1.SeverityNumber`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum OtlpSeverityNumber {
    /// `SEVERITY_NUMBER_UNSPECIFIED = 0`.
    #[default]
    Unspecified = 0,
    /// `SEVERITY_NUMBER_DEBUG = 5`.
    Debug = 5,
    /// `SEVERITY_NUMBER_INFO = 9`.
    Info = 9,
    /// `SEVERITY_NUMBER_WARN = 13`.
    Warn = 13,
    /// `SEVERITY_NUMBER_ERROR = 17`.
    Error = 17,
    /// `SEVERITY_NUMBER_FATAL = 21`.
    Fatal = 21,
}

impl OtlpSeverityNumber {
    pub(crate) const fn from_proto(raw: u32) -> Self {
        match raw {
            5..=8 => Self::Debug,
            9..=12 => Self::Info,
            13..=16 => Self::Warn,
            17..=20 => Self::Error,
            21..=24 => Self::Fatal,
            _ => Self::Unspecified,
        }
    }

    /// Canonical uppercase severity label (`DEBUG`, `INFO`, `WARN`, `ERROR`, `FATAL`).
    pub const fn as_severity_text(self) -> &'static str {
        match self {
            Self::Unspecified => "UNSPECIFIED",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
        }
    }
}

/// OpenTelemetry `LogRecord` (`opentelemetry.proto.logs.v1.LogRecord`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpLogRecord {
    /// Log creation timestamp in Unix nanoseconds.
    pub time_unix_nano: u64,
    /// Log observation timestamp in Unix nanoseconds.
    pub observed_time_unix_nano: u64,
    /// OpenTelemetry severity number.
    pub severity_number: OtlpSeverityNumber,
    /// Optional human-readable severity text.
    pub severity_text: Option<String>,
    /// Optional structured log body (`AnyValue`).
    pub body: Option<OtlpAnyValue>,
    /// Structured log attributes.
    pub attributes: Vec<OtlpKeyValue>,
    /// Number of dropped log attributes.
    pub dropped_attributes_count: u32,
    /// W3C trace flags.
    pub flags: u32,
    /// Optional 16-byte correlated W3C trace ID.
    pub trace_id: Option<[u8; 16]>,
    /// Optional 8-byte correlated W3C span ID.
    pub span_id: Option<[u8; 8]>,
    /// Optional semantic event name (field 12).
    pub event_name: Option<String>,
}

/// Grouped log records sharing one [`OtlpInstrumentationScope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpScopeLogs {
    /// Instrumentation scope.
    pub scope: OtlpInstrumentationScope,
    /// Log records emitted by `scope`.
    pub log_records: Vec<OtlpLogRecord>,
}

/// Grouped log records sharing one [`OtlpResource`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpResourceLogs {
    /// Resource envelope.
    pub resource: OtlpResource,
    /// Scope log batches.
    pub scope_logs: Vec<OtlpScopeLogs>,
}

/// Top-level `ExportLogsServiceRequest` (`opentelemetry.proto.collector.logs.v1`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExportLogsRequest {
    /// Resource log batches.
    pub resource_logs: Vec<OtlpResourceLogs>,
}
