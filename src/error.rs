//! Typed error hierarchy and SSRF violation classifications for `oms-observer-otlp`.
//!
//! All library errors use typed [`thiserror::Error`] variants and never expose raw secret values.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// OpenTelemetry telemetry signal supported by `oms-observer-otlp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpSignal {
    /// Distributed tracing spans (`ExportTraceServiceRequest`, `/v1/traces`).
    Traces,
    /// Aggregated telemetry metrics (`ExportMetricsServiceRequest`, `/v1/metrics`).
    Metrics,
    /// Structured log records (`ExportLogsServiceRequest`, `/v1/logs`).
    Logs,
}

impl OtlpSignal {
    /// Canonical lowercase signal label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Traces => "traces",
            Self::Metrics => "metrics",
            Self::Logs => "logs",
        }
    }

    /// Standard OTLP/HTTP signal suffix appended to `OTEL_EXPORTER_OTLP_ENDPOINT`.
    pub const fn default_http_path(self) -> &'static str {
        match self {
            Self::Traces => "/v1/traces",
            Self::Metrics => "/v1/metrics",
            Self::Logs => "/v1/logs",
        }
    }
}

impl fmt::Display for OtlpSignal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Reason an outbound OTLP endpoint or resolved DNS record was blocked by SSRF validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsrfViolationKind {
    /// Scheme is not permitted (only `https://` is allowed by default; `http://` requires direct loopback opt-in).
    DisallowedScheme,
    /// Embedded credentials (`user:pass@host`) are forbidden in outbound URLs.
    EmbeddedUserinfo,
    /// Outbound collector URLs must not contain `#fragment` components.
    UnexpectedFragment,
    /// Missing host, forbidden characters, invalid port, or mismatched resolver port.
    InvalidAuthority,
    /// Forbidden hostname such as `localhost`, `*.local`, `*.internal`, or cloud metadata hostnames.
    BlockedHostname,
    /// Unspecified network address (`0.0.0.0/8` or `::`).
    UnspecifiedAddress,
    /// Loopback address (`127.0.0.0/8` or `::1`).
    LoopbackAddress,
    /// Private RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), ULA (`fc00::/7`), or site-local (`fec0::/10`).
    PrivateAddress,
    /// Link-local or cloud metadata range (`169.254.0.0/16` or `fe80::/10`).
    LinkLocalOrMetadata,
    /// Carrier-grade NAT range (`100.64.0.0/10`).
    CgnatAddress,
    /// Multicast range (`224.0.0.0/4` or `ff00::/8`).
    MulticastAddress,
    /// Documentation, benchmarking, broadcast, IETF protocol assignment, or non-global reserved range.
    ReservedAddress,
    /// IPv4-mapped, IPv4-translated, IPv4-compatible, `NAT64`, `6to4`, or `Teredo` IPv6 bypass.
    Ipv4MappedIpv6Bypass,
    /// DNS lookup failed or returned zero addresses.
    DnsResolutionFailed,
}

/// Typed errors returned by `oms-observer-otlp`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OtlpError {
    /// Invalid OTLP configuration, header, endpoint syntax, or argument.
    #[error("invalid OTLP configuration: {0}")]
    InvalidConfig(String),

    /// Caller configured a protocol other than `http/protobuf` (e.g. `grpc` or `http/json`).
    #[error(
        "unsupported OTLP protocol `{protocol}` for signal `{signal}` (only `http/protobuf` is supported)"
    )]
    UnsupportedProtocol {
        /// Telemetry signal whose protocol was rejected.
        signal: OtlpSignal,
        /// Rejected protocol token.
        protocol: String,
    },

    /// Endpoint URL, hostname, or resolved DNS address violated fail-closed SSRF policy.
    #[error("OTLP endpoint blocked by SSRF policy ({kind:?}): {detail}")]
    SsrfBlocked {
        /// Categorized SSRF violation kind.
        kind: SsrfViolationKind,
        /// Redacted diagnostic explanation.
        detail: String,
    },

    /// Broker denied pinned HTTP execution, lacked `execute_http_pinned`, or observed a redirect.
    #[error("OTLP brokered HTTP transport denied: {0}")]
    TransportDenied(String),

    /// Collector returned a non-success HTTP status code.
    #[error("OTLP collector rejected export with HTTP {status}: {detail}")]
    TransportFailed {
        /// HTTP status code returned by the collector.
        status: u16,
        /// Redacted response excerpt or reason.
        detail: String,
    },

    /// OTLP protobuf encoding failed or violated size invariants.
    #[error("OTLP protobuf encoding failed: {0}")]
    EncodingFailed(String),

    /// OTLP protobuf wire decoding failed (malformed wire format, truncation, or depth limit).
    #[error("OTLP protobuf decoding failed: {0}")]
    DecodingFailed(String),

    /// Mandatory `oms-redaction-kernel` pre-egress redaction failed closed.
    #[error("OTLP pre-egress redaction failed: {0}")]
    RedactionFailed(String),

    /// DNS resolution, HTTP export, or flush exceeded its configured deadline.
    #[error("OTLP operation timed out: {0}")]
    TimedOut(String),

    /// Encoded payload, response body, or queue/rule table exceeded its hard upper bound.
    #[error("OTLP capacity limit exceeded: {0}")]
    CapacityExceeded(String),

    /// Checked arithmetic overflow on timestamp conversion, counter, or byte length.
    #[error("checked arithmetic overflow in {0}")]
    ArithmeticOverflow(&'static str),
}

impl OtlpError {
    /// Construct an [`OtlpError::SsrfBlocked`] error.
    pub fn ssrf(kind: SsrfViolationKind, detail: impl Into<String>) -> Self {
        Self::SsrfBlocked {
            kind,
            detail: detail.into(),
        }
    }

    /// Construct an [`OtlpError::TransportDenied`] error.
    pub fn transport_denied(detail: impl Into<String>) -> Self {
        Self::TransportDenied(detail.into())
    }
}
