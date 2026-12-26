//! DNS-pinned brokered OTLP/HTTP protobuf transport (`R19`, `B5`, `CS-34`, `CS-55`).
//!
//! Dispatches every OTLP export strictly through
//! [`oms_sdk::HttpCredentialBroker::execute_http_pinned`] with [`RedirectPolicy::DenyAll`].
//! - Never falls back to unpinned [`oms_sdk::HttpCredentialBroker::execute_http`].
//! - Injects auth headers exclusively via opaque [`oms_contracts::SecretHandleId`].
//! - Scrubs every outbound telemetry payload via [`OtlpProtobufEncoder`] (`oms-redaction-kernel`)
//!   prior to serialization, and scrubs collector error response excerpts before reporting errors.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use oms_contracts::{HttpBrokerRequest, RedirectPolicy};
use oms_sdk::{HttpCredentialBroker, sanitize_terminal_text};

use crate::{
    config::{
        DEFAULT_MAX_RESPONSE_BYTES, HARD_MAX_EXPORT_TIMEOUT_MS, MAX_CUSTOM_HEADERS,
        OtlpSignalConfig, is_reserved_transport_header, validate_header_name,
        validate_header_value, validate_non_secret_header,
    },
    error::OtlpError,
    protobuf::{
        EncodedOtlpPayload, ExportLogsRequest, ExportMetricsRequest, ExportTraceRequest,
        OtlpProtobufEncoder,
    },
    redaction::REDACTED_MARKER,
    ssrf::{BrokerFencingEpochs, SsrfGuard},
};

/// Canonical OTLP/HTTP protobuf MIME type.
pub const OTLP_PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";

/// Maximum redacted & sanitized excerpt bytes retained in transport error diagnostics.
const MAX_ERROR_BODY_EXCERPT_BYTES: usize = 512;

/// Hard cap on raw error body bytes decoded before redaction + sanitization.
const MAX_ERROR_BODY_SCAN_BYTES: usize = 64 * 1024;

/// Summary returned after a successful pinned OTLP/HTTP export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtlpExportOutcome {
    /// HTTP 2xx status code returned by the collector.
    pub status: u16,
    /// Number of protobuf bytes transmitted.
    pub payload_bytes: usize,
    /// Number of pre-egress redactions applied before wire encoding.
    pub redactions_applied: usize,
    /// Number of SSRF-verified socket addresses pinned on the broker call.
    pub pinned_addr_count: usize,
}

/// Fail-closed DNS-pinned brokered HTTP transport for OTLP traces, metrics, and logs.
pub struct OtlpHttpTransport {
    broker: Arc<dyn HttpCredentialBroker>,
    ssrf_guard: SsrfGuard,
    encoder: OtlpProtobufEncoder,
    fencing_epochs: BrokerFencingEpochs,
    max_response_bytes: usize,
}

impl std::fmt::Debug for OtlpHttpTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OtlpHttpTransport")
            .field("ssrf_guard", &self.ssrf_guard)
            .field("encoder", &self.encoder)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl OtlpHttpTransport {
    /// Construct a new [`OtlpHttpTransport`] binding a broker, [`SsrfGuard`], and
    /// [`OtlpProtobufEncoder`].
    pub fn new(
        broker: Arc<dyn HttpCredentialBroker>,
        ssrf_guard: SsrfGuard,
        encoder: OtlpProtobufEncoder,
        fencing_epochs: BrokerFencingEpochs,
        max_response_bytes: usize,
    ) -> Self {
        Self {
            broker,
            ssrf_guard,
            encoder,
            fencing_epochs,
            max_response_bytes: max_response_bytes.clamp(256, DEFAULT_MAX_RESPONSE_BYTES * 4),
        }
    }

    /// Borrow the active [`OtlpProtobufEncoder`].
    pub const fn encoder(&self) -> &OtlpProtobufEncoder {
        &self.encoder
    }

    /// Borrow the active [`SsrfGuard`].
    pub const fn ssrf_guard(&self) -> &SsrfGuard {
        &self.ssrf_guard
    }

    /// Scrub, protobuf-encode, SSRF-validate, DNS-pin, and export traces over HTTP POST.
    pub async fn export_traces(
        &self,
        signal_cfg: &OtlpSignalConfig,
        request: &ExportTraceRequest,
    ) -> Result<OtlpExportOutcome, OtlpError> {
        let encoded = self.encoder.encode_traces_with_stats(request)?;
        self.post_encoded_protobuf(signal_cfg, encoded).await
    }

    /// Scrub, protobuf-encode, SSRF-validate, DNS-pin, and export metrics over HTTP POST.
    pub async fn export_metrics(
        &self,
        signal_cfg: &OtlpSignalConfig,
        request: &ExportMetricsRequest,
    ) -> Result<OtlpExportOutcome, OtlpError> {
        let encoded = self.encoder.encode_metrics_with_stats(request)?;
        self.post_encoded_protobuf(signal_cfg, encoded).await
    }

    /// Scrub, protobuf-encode, SSRF-validate, DNS-pin, and export logs over HTTP POST.
    pub async fn export_logs(
        &self,
        signal_cfg: &OtlpSignalConfig,
        request: &ExportLogsRequest,
    ) -> Result<OtlpExportOutcome, OtlpError> {
        let encoded = self.encoder.encode_logs_with_stats(request)?;
        self.post_encoded_protobuf(signal_cfg, encoded).await
    }

    async fn post_encoded_protobuf(
        &self,
        signal_cfg: &OtlpSignalConfig,
        encoded: EncodedOtlpPayload,
    ) -> Result<OtlpExportOutcome, OtlpError> {
        let timeout_ms = signal_cfg.timeout_ms.clamp(1, HARD_MAX_EXPORT_TIMEOUT_MS);
        let deadline = Duration::from_millis(timeout_ms);

        // 1. Validate URL syntax, resolve DNS once, and verify EVERY IP fail-closed.
        let validated = tokio::time::timeout(
            deadline,
            self.ssrf_guard.validate_and_resolve(&signal_cfg.endpoint),
        )
        .await
        .map_err(|_| {
            OtlpError::TimedOut(format!(
                "OTLP DNS resolution timed out after {timeout_ms}ms"
            ))
        })??;

        if validated.pinned_addrs.is_empty() {
            return Err(OtlpError::transport_denied(
                "SSRF guard yielded zero pinned socket addresses",
            ));
        }

        // 2. Re-validate all caller headers defense-in-depth (protecting against post-parse
        //    mutations of `OtlpSignalConfig::headers` or `auth`).
        if signal_cfg.headers.len() > MAX_CUSTOM_HEADERS {
            return Err(OtlpError::CapacityExceeded(format!(
                "custom OTLP headers exceeded maximum of {MAX_CUSTOM_HEADERS} entries"
            )));
        }
        let mut headers = BTreeMap::new();
        for (name, value) in &signal_cfg.headers {
            let clean_name = validate_non_secret_header(name, value)?;
            headers.insert(clean_name, value.clone());
        }
        headers.insert(
            "content-type".to_owned(),
            OTLP_PROTOBUF_CONTENT_TYPE.to_owned(),
        );
        headers.insert("accept".to_owned(), OTLP_PROTOBUF_CONTENT_TYPE.to_owned());

        let (secret_handle, credential_header, credential_prefix, credential_scope) =
            match &signal_cfg.auth {
                Some(auth) => {
                    let normalized_cred_header = auth.credential_header.trim().to_ascii_lowercase();
                    validate_header_name(&normalized_cred_header)?;
                    if is_reserved_transport_header(&normalized_cred_header) {
                        return Err(OtlpError::InvalidConfig(format!(
                            "reserved transport header `{normalized_cred_header}` cannot carry credentials"
                        )));
                    }
                    if let Some(prefix) = &auth.credential_prefix {
                        validate_header_value(prefix)?;
                    }
                    (
                        Some(auth.secret_handle.clone()),
                        Some(normalized_cred_header),
                        auth.credential_prefix.clone(),
                        auth.credential_scope.clone(),
                    )
                }
                None => (None, None, None, None),
            };

        let payload_bytes = encoded.bytes.len();
        let pinned_addr_count = validated.pinned_addrs.len();

        let broker_req = HttpBrokerRequest {
            method: "POST".to_owned(),
            url: validated.url.to_string(),
            headers,
            body: encoded.bytes,
            secret_handle,
            credential_header,
            credential_prefix,
            credential_scope,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms,
            lease_epoch: self.fencing_epochs.lease_epoch,
            policy_epoch: self.fencing_epochs.policy_epoch,
            capability_epoch: self.fencing_epochs.capability_epoch,
        };

        // 3. Dispatch STRICTLY via `execute_http_pinned`; ZERO fallback to unpinned `execute_http`.
        let response = tokio::time::timeout(
            deadline,
            self.broker
                .execute_http_pinned(broker_req, &validated.pinned_addrs),
        )
        .await
        .map_err(|_| {
            OtlpError::TimedOut(format!("OTLP HTTP export timed out after {timeout_ms}ms"))
        })?
        .map_err(|err| {
            let safe_detail =
                self.scrub_and_sanitize_diagnostic(&err.to_string(), MAX_ERROR_BODY_EXCERPT_BYTES);
            OtlpError::transport_denied(safe_detail)
        })?;

        // Fail closed on any redirect hop OR any 3xx redirect status returned directly.
        if response.redirect_count > 0 || (300..=399).contains(&response.status) {
            return Err(OtlpError::transport_denied(format!(
                "unexpected HTTP redirect (status {}, redirect_count {}) denied under RedirectPolicy::DenyAll",
                response.status, response.redirect_count
            )));
        }

        if response.body.len() > self.max_response_bytes {
            return Err(OtlpError::CapacityExceeded(format!(
                "OTLP collector response of {} bytes exceeded {} byte limit",
                response.body.len(),
                self.max_response_bytes
            )));
        }

        if (200..300).contains(&response.status) {
            return Ok(OtlpExportOutcome {
                status: response.status,
                payload_bytes,
                redactions_applied: encoded.redactions_applied,
                pinned_addr_count,
            });
        }

        // Scrub and terminal-sanitize collector error body safely on UTF-8 boundaries.
        let scan_len = response.body.len().min(MAX_ERROR_BODY_SCAN_BYTES);
        let raw_body = String::from_utf8_lossy(response.body.get(..scan_len).unwrap_or_default());
        let scrubbed_excerpt =
            self.scrub_and_sanitize_diagnostic(&raw_body, MAX_ERROR_BODY_EXCERPT_BYTES);

        Err(OtlpError::TransportFailed {
            status: response.status,
            detail: scrubbed_excerpt,
        })
    }

    /// Strip terminal control/bidi sequences, scrub all secrets through `oms-redaction-kernel`,
    /// and truncate cleanly on a UTF-8 character boundary.
    fn scrub_and_sanitize_diagnostic(&self, raw: &str, max_bytes: usize) -> String {
        let stripped = sanitize_terminal_text(raw);
        let redacted = self
            .encoder
            .redactor()
            .redact_str(&stripped)
            .map_or_else(|_| REDACTED_MARKER.to_owned(), |out| out.value);
        let clean = sanitize_terminal_text(&redacted);
        truncate_utf8_boundary(&clean, max_bytes).to_owned()
    }
}

fn truncate_utf8_boundary(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default()
}
