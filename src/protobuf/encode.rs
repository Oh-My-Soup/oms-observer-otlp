//! Pure-Rust OTLP v1 protobuf wire encoder with mandatory pre-egress `oms-redaction-kernel`
//! scrubbing (`OtlpProtobufEncoder`).

use crate::{
    config::{DEFAULT_MAX_PAYLOAD_BYTES, HARD_MAX_PAYLOAD_BYTES},
    error::OtlpError,
    protobuf::{
        EncodedOtlpPayload, ExportLogsRequest, ExportMetricsRequest, ExportTraceRequest,
        OtlpAggregationTemporality, OtlpAnyValue, OtlpHistogramDataPoint, OtlpInstrumentationScope,
        OtlpKeyValue, OtlpLogRecord, OtlpMetric, OtlpMetricData, OtlpNumberDataPoint,
        OtlpNumberValue, OtlpResource, OtlpResourceLogs, OtlpResourceMetrics, OtlpResourceSpans,
        OtlpScopeLogs, OtlpScopeMetrics, OtlpScopeSpans, OtlpSeverityNumber, OtlpSpan,
        OtlpSpanEvent, OtlpSpanKind, OtlpSpanLink, OtlpStatusCode,
        wire::{MAX_PROTO_DEPTH, ProtoWriter, WireType},
    },
    redaction::{OtlpRedactor, REDACTED_MARKER, is_sensitive_attribute_key},
};

/// Pure-Rust OTLP v1 protobuf wire encoder with mandatory pre-egress `oms-redaction-kernel`
/// scrubbing and hard payload size bounds.
#[derive(Debug, Clone)]
pub struct OtlpProtobufEncoder {
    redactor: OtlpRedactor,
    max_payload_bytes: usize,
}

impl Default for OtlpProtobufEncoder {
    fn default() -> Self {
        Self::new(OtlpRedactor::new(), DEFAULT_MAX_PAYLOAD_BYTES)
    }
}

impl OtlpProtobufEncoder {
    /// Construct an encoder enforcing mandatory pre-egress `redactor` scrubbing and a bounded
    /// `max_payload_bytes` output cap (clamped to `1024..=HARD_MAX_PAYLOAD_BYTES`).
    pub fn new(redactor: OtlpRedactor, max_payload_bytes: usize) -> Self {
        Self {
            redactor,
            max_payload_bytes: max_payload_bytes.clamp(1_024, HARD_MAX_PAYLOAD_BYTES),
        }
    }

    /// Borrow the active [`OtlpRedactor`].
    pub const fn redactor(&self) -> &OtlpRedactor {
        &self.redactor
    }

    /// Active maximum payload byte ceiling.
    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }

    /// Scrub and encode an [`ExportTraceRequest`] into binary `ExportTraceServiceRequest` bytes.
    pub fn encode_traces(&self, request: &ExportTraceRequest) -> Result<Vec<u8>, OtlpError> {
        self.encode_traces_with_stats(request).map(|out| out.bytes)
    }

    /// Scrub and encode an [`ExportTraceRequest`], returning wire bytes and redaction count.
    pub fn encode_traces_with_stats(
        &self,
        request: &ExportTraceRequest,
    ) -> Result<EncodedOtlpPayload, OtlpError> {
        let mut writer = ProtoWriter::new(self.max_payload_bytes);
        let mut redactions: usize = 0;
        for resource_spans in &request.resource_spans {
            writer.write_embedded_message(1, |child| {
                self.write_resource_spans(child, resource_spans, &mut redactions)
            })?;
        }
        Ok(EncodedOtlpPayload {
            bytes: writer.into_bytes(),
            redactions_applied: redactions,
        })
    }

    /// Scrub and encode an [`ExportMetricsRequest`] into binary `ExportMetricsServiceRequest` bytes.
    pub fn encode_metrics(&self, request: &ExportMetricsRequest) -> Result<Vec<u8>, OtlpError> {
        self.encode_metrics_with_stats(request).map(|out| out.bytes)
    }

    /// Scrub and encode an [`ExportMetricsRequest`], returning wire bytes and redaction count.
    pub fn encode_metrics_with_stats(
        &self,
        request: &ExportMetricsRequest,
    ) -> Result<EncodedOtlpPayload, OtlpError> {
        let mut writer = ProtoWriter::new(self.max_payload_bytes);
        let mut redactions: usize = 0;
        for resource_metrics in &request.resource_metrics {
            writer.write_embedded_message(1, |child| {
                self.write_resource_metrics(child, resource_metrics, &mut redactions)
            })?;
        }
        Ok(EncodedOtlpPayload {
            bytes: writer.into_bytes(),
            redactions_applied: redactions,
        })
    }

    /// Scrub and encode an [`ExportLogsRequest`] into binary `ExportLogsServiceRequest` bytes.
    pub fn encode_logs(&self, request: &ExportLogsRequest) -> Result<Vec<u8>, OtlpError> {
        self.encode_logs_with_stats(request).map(|out| out.bytes)
    }

    /// Scrub and encode an [`ExportLogsRequest`], returning wire bytes and redaction count.
    pub fn encode_logs_with_stats(
        &self,
        request: &ExportLogsRequest,
    ) -> Result<EncodedOtlpPayload, OtlpError> {
        let mut writer = ProtoWriter::new(self.max_payload_bytes);
        let mut redactions: usize = 0;
        for resource_logs in &request.resource_logs {
            writer.write_embedded_message(1, |child| {
                self.write_resource_logs(child, resource_logs, &mut redactions)
            })?;
        }
        Ok(EncodedOtlpPayload {
            bytes: writer.into_bytes(),
            redactions_applied: redactions,
        })
    }

    fn scrub_str(&self, raw: &str, redactions: &mut usize) -> Result<String, OtlpError> {
        let out = self.redactor.redact_str(raw)?;
        *redactions = redactions.saturating_add(out.redactions_applied);
        Ok(out.value)
    }

    fn scrub_bytes(&self, raw: &[u8], redactions: &mut usize) -> Result<Vec<u8>, OtlpError> {
        let out = self.redactor.redact_bytes(raw)?;
        *redactions = redactions.saturating_add(out.redactions_applied);
        Ok(out.value)
    }

    fn write_attributes(
        &self,
        writer: &mut ProtoWriter,
        field_number: u32,
        attributes: &[OtlpKeyValue],
        redactions: &mut usize,
        depth: usize,
    ) -> Result<(), OtlpError> {
        for kv in attributes {
            writer.write_embedded_message(field_number, |child| {
                self.write_key_value(child, kv, redactions, depth)
            })?;
        }
        Ok(())
    }

    fn write_key_value(
        &self,
        writer: &mut ProtoWriter,
        kv: &OtlpKeyValue,
        redactions: &mut usize,
        depth: usize,
    ) -> Result<(), OtlpError> {
        if depth > MAX_PROTO_DEPTH {
            return Err(OtlpError::EncodingFailed(format!(
                "OTLP attribute nesting exceeded maximum depth of {MAX_PROTO_DEPTH}"
            )));
        }
        let clean_key = self.scrub_str(&kv.key, redactions)?;
        writer.write_string_field(1, &clean_key)?;

        // Fail closed on any attribute whose key itself identifies a credential (even if the
        // raw value does not carry a recognized prefix).
        if is_sensitive_attribute_key(&kv.key) || is_sensitive_attribute_key(&clean_key) {
            *redactions = redactions.saturating_add(1);
            writer.write_embedded_message(2, |val_writer| {
                val_writer.write_string_field(1, REDACTED_MARKER)
            })
        } else {
            writer.write_embedded_message(2, |val_writer| {
                self.write_any_value(val_writer, &kv.value, redactions, depth.saturating_add(1))
            })
        }
    }

    fn write_any_value(
        &self,
        writer: &mut ProtoWriter,
        value: &OtlpAnyValue,
        redactions: &mut usize,
        depth: usize,
    ) -> Result<(), OtlpError> {
        if depth > MAX_PROTO_DEPTH {
            return Err(OtlpError::EncodingFailed(format!(
                "OTLP AnyValue nesting exceeded maximum depth of {MAX_PROTO_DEPTH}"
            )));
        }
        match value {
            OtlpAnyValue::String(text) => {
                let clean = self.scrub_str(text, redactions)?;
                writer.write_string_field(1, &clean)
            }
            OtlpAnyValue::Bool(flag) => writer.write_bool_field(2, *flag),
            OtlpAnyValue::Int(num) => writer.write_int64_field(3, *num),
            OtlpAnyValue::Double(num) => writer.write_double_field(4, *num),
            OtlpAnyValue::Array(items) => writer.write_embedded_message(5, |arr_writer| {
                for item in items {
                    arr_writer.write_embedded_message(1, |item_writer| {
                        self.write_any_value(item_writer, item, redactions, depth.saturating_add(1))
                    })?;
                }
                Ok(())
            }),
            OtlpAnyValue::KvList(entries) => writer.write_embedded_message(6, |list_writer| {
                for entry in entries {
                    list_writer.write_embedded_message(1, |kv_writer| {
                        self.write_key_value(kv_writer, entry, redactions, depth.saturating_add(1))
                    })?;
                }
                Ok(())
            }),
            OtlpAnyValue::Bytes(bytes) => {
                let clean = self.scrub_bytes(bytes, redactions)?;
                writer.write_bytes_field(7, &clean)
            }
        }
    }

    fn write_resource(
        &self,
        writer: &mut ProtoWriter,
        field_number: u32,
        resource: &OtlpResource,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        writer.write_embedded_message(field_number, |child| {
            self.write_attributes(child, 1, &resource.attributes, redactions, 0)?;
            if resource.dropped_attributes_count > 0 {
                child.write_uint32_field(2, resource.dropped_attributes_count)?;
            }
            Ok(())
        })
    }

    fn write_scope(
        &self,
        writer: &mut ProtoWriter,
        field_number: u32,
        scope: &OtlpInstrumentationScope,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        writer.write_embedded_message(field_number, |child| {
            let clean_name = self.scrub_str(&scope.name, redactions)?;
            child.write_string_field(1, &clean_name)?;
            if let Some(version) = &scope.version {
                let clean_ver = self.scrub_str(version, redactions)?;
                child.write_string_field(2, &clean_ver)?;
            }
            self.write_attributes(child, 3, &scope.attributes, redactions, 0)?;
            if scope.dropped_attributes_count > 0 {
                child.write_uint32_field(4, scope.dropped_attributes_count)?;
            }
            Ok(())
        })
    }

    fn write_resource_spans(
        &self,
        writer: &mut ProtoWriter,
        resource_spans: &OtlpResourceSpans,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        self.write_resource(writer, 1, &resource_spans.resource, redactions)?;
        for scope_spans in &resource_spans.scope_spans {
            writer.write_embedded_message(2, |child| {
                self.write_scope_spans(child, scope_spans, redactions)
            })?;
        }
        if let Some(schema_url) = &resource_spans.resource.schema_url {
            let clean = self.scrub_str(schema_url, redactions)?;
            writer.write_string_field(3, &clean)?;
        }
        Ok(())
    }

    fn write_scope_spans(
        &self,
        writer: &mut ProtoWriter,
        scope_spans: &OtlpScopeSpans,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        self.write_scope(writer, 1, &scope_spans.scope, redactions)?;
        for span in &scope_spans.spans {
            writer.write_embedded_message(2, |child| self.write_span(child, span, redactions))?;
        }
        if let Some(schema_url) = &scope_spans.scope.schema_url {
            let clean = self.scrub_str(schema_url, redactions)?;
            writer.write_string_field(3, &clean)?;
        }
        Ok(())
    }

    fn write_span(
        &self,
        writer: &mut ProtoWriter,
        span: &OtlpSpan,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        writer.write_bytes_field(1, &span.trace_id)?;
        writer.write_bytes_field(2, &span.span_id)?;
        if let Some(trace_state) = &span.trace_state {
            let clean_state = self.scrub_str(trace_state, redactions)?;
            writer.write_string_field(3, &clean_state)?;
        }
        if let Some(parent_id) = &span.parent_span_id {
            writer.write_bytes_field(4, parent_id)?;
        }
        let clean_name = self.scrub_str(&span.name, redactions)?;
        writer.write_string_field(5, &clean_name)?;
        if span.kind != OtlpSpanKind::Unspecified {
            writer.write_uint32_field(6, span.kind as u32)?;
        }
        writer.write_fixed64_field(7, span.start_time_unix_nano)?;
        writer.write_fixed64_field(8, span.end_time_unix_nano)?;
        self.write_attributes(writer, 9, &span.attributes, redactions, 0)?;
        if span.dropped_attributes_count > 0 {
            writer.write_uint32_field(10, span.dropped_attributes_count)?;
        }
        for event in &span.events {
            writer.write_embedded_message(11, |child| {
                self.write_span_event(child, event, redactions)
            })?;
        }
        if span.dropped_events_count > 0 {
            writer.write_uint32_field(12, span.dropped_events_count)?;
        }
        for link in &span.links {
            writer.write_embedded_message(13, |child| {
                self.write_span_link(child, link, redactions)
            })?;
        }
        if span.dropped_links_count > 0 {
            writer.write_uint32_field(14, span.dropped_links_count)?;
        }
        writer.write_embedded_message(15, |child| {
            if let Some(message) = &span.status.message {
                let clean_msg = self.scrub_str(message, redactions)?;
                child.write_string_field(2, &clean_msg)?;
            }
            if span.status.code != OtlpStatusCode::Unset {
                child.write_uint32_field(3, span.status.code as u32)?;
            }
            Ok(())
        })?;
        if span.flags != 0 {
            writer.write_fixed32_field(16, span.flags)?;
        }
        Ok(())
    }

    fn write_span_event(
        &self,
        writer: &mut ProtoWriter,
        event: &OtlpSpanEvent,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        writer.write_fixed64_field(1, event.time_unix_nano)?;
        let clean_name = self.scrub_str(&event.name, redactions)?;
        writer.write_string_field(2, &clean_name)?;
        self.write_attributes(writer, 3, &event.attributes, redactions, 0)?;
        if event.dropped_attributes_count > 0 {
            writer.write_uint32_field(4, event.dropped_attributes_count)?;
        }
        Ok(())
    }

    fn write_span_link(
        &self,
        writer: &mut ProtoWriter,
        link: &OtlpSpanLink,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        writer.write_bytes_field(1, &link.trace_id)?;
        writer.write_bytes_field(2, &link.span_id)?;
        if let Some(trace_state) = &link.trace_state {
            let clean_state = self.scrub_str(trace_state, redactions)?;
            writer.write_string_field(3, &clean_state)?;
        }
        self.write_attributes(writer, 4, &link.attributes, redactions, 0)?;
        if link.dropped_attributes_count > 0 {
            writer.write_uint32_field(5, link.dropped_attributes_count)?;
        }
        if link.flags != 0 {
            writer.write_fixed32_field(6, link.flags)?;
        }
        Ok(())
    }

    fn write_resource_metrics(
        &self,
        writer: &mut ProtoWriter,
        resource_metrics: &OtlpResourceMetrics,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        self.write_resource(writer, 1, &resource_metrics.resource, redactions)?;
        for scope_metrics in &resource_metrics.scope_metrics {
            writer.write_embedded_message(2, |child| {
                self.write_scope_metrics(child, scope_metrics, redactions)
            })?;
        }
        if let Some(schema_url) = &resource_metrics.resource.schema_url {
            let clean = self.scrub_str(schema_url, redactions)?;
            writer.write_string_field(3, &clean)?;
        }
        Ok(())
    }

    fn write_scope_metrics(
        &self,
        writer: &mut ProtoWriter,
        scope_metrics: &OtlpScopeMetrics,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        self.write_scope(writer, 1, &scope_metrics.scope, redactions)?;
        for metric in &scope_metrics.metrics {
            writer
                .write_embedded_message(2, |child| self.write_metric(child, metric, redactions))?;
        }
        if let Some(schema_url) = &scope_metrics.scope.schema_url {
            let clean = self.scrub_str(schema_url, redactions)?;
            writer.write_string_field(3, &clean)?;
        }
        Ok(())
    }

    fn write_metric(
        &self,
        writer: &mut ProtoWriter,
        metric: &OtlpMetric,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        let clean_name = self.scrub_str(&metric.name, redactions)?;
        writer.write_string_field(1, &clean_name)?;
        if !metric.description.is_empty() {
            let clean_desc = self.scrub_str(&metric.description, redactions)?;
            writer.write_string_field(2, &clean_desc)?;
        }
        if !metric.unit.is_empty() {
            let clean_unit = self.scrub_str(&metric.unit, redactions)?;
            writer.write_string_field(3, &clean_unit)?;
        }
        match &metric.data {
            OtlpMetricData::Gauge(points) => writer.write_embedded_message(5, |child| {
                for point in points {
                    child.write_embedded_message(1, |dp| {
                        self.write_number_data_point(dp, point, redactions)
                    })?;
                }
                Ok(())
            }),
            OtlpMetricData::Sum {
                data_points,
                temporality,
                is_monotonic,
            } => writer.write_embedded_message(7, |child| {
                for point in data_points {
                    child.write_embedded_message(1, |dp| {
                        self.write_number_data_point(dp, point, redactions)
                    })?;
                }
                if *temporality != OtlpAggregationTemporality::Unspecified {
                    child.write_uint32_field(2, *temporality as u32)?;
                }
                if *is_monotonic {
                    child.write_bool_field(3, true)?;
                }
                Ok(())
            }),
            OtlpMetricData::Histogram {
                data_points,
                temporality,
            } => writer.write_embedded_message(9, |child| {
                for point in data_points {
                    child.write_embedded_message(1, |dp| {
                        self.write_histogram_data_point(dp, point, redactions)
                    })?;
                }
                if *temporality != OtlpAggregationTemporality::Unspecified {
                    child.write_uint32_field(2, *temporality as u32)?;
                }
                Ok(())
            }),
        }
    }

    fn write_number_data_point(
        &self,
        writer: &mut ProtoWriter,
        point: &OtlpNumberDataPoint,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        writer.write_fixed64_field(2, point.start_time_unix_nano)?;
        writer.write_fixed64_field(3, point.time_unix_nano)?;
        match point.value {
            OtlpNumberValue::Double(val) => writer.write_double_field(4, val)?,
            OtlpNumberValue::Int(val) => writer.write_sfixed64_field(6, val)?,
        }
        self.write_attributes(writer, 7, &point.attributes, redactions, 0)?;
        if point.flags != 0 {
            writer.write_uint32_field(8, point.flags)?;
        }
        Ok(())
    }

    fn write_histogram_data_point(
        &self,
        writer: &mut ProtoWriter,
        point: &OtlpHistogramDataPoint,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        writer.write_fixed64_field(2, point.start_time_unix_nano)?;
        writer.write_fixed64_field(3, point.time_unix_nano)?;
        writer.write_fixed64_field(4, point.count)?;
        if let Some(sum) = point.sum {
            writer.write_double_field(5, sum)?;
        }
        if !point.bucket_counts.is_empty() {
            let packed_bytes = point
                .bucket_counts
                .len()
                .checked_mul(8)
                .ok_or(OtlpError::ArithmeticOverflow("histogram bucket_counts"))?;
            let packed_len_u64 = u64::try_from(packed_bytes)
                .map_err(|_| OtlpError::ArithmeticOverflow("histogram bucket_counts len"))?;
            writer.write_tag(6, WireType::LengthDelimited)?;
            writer.write_raw_varint(packed_len_u64)?;
            for &count in &point.bucket_counts {
                writer.write_raw_fixed64(count)?;
            }
        }
        if !point.explicit_bounds.is_empty() {
            let packed_bytes = point
                .explicit_bounds
                .len()
                .checked_mul(8)
                .ok_or(OtlpError::ArithmeticOverflow("histogram explicit_bounds"))?;
            let packed_len_u64 = u64::try_from(packed_bytes)
                .map_err(|_| OtlpError::ArithmeticOverflow("histogram explicit_bounds len"))?;
            writer.write_tag(7, WireType::LengthDelimited)?;
            writer.write_raw_varint(packed_len_u64)?;
            for &bound in &point.explicit_bounds {
                writer.write_raw_double(bound)?;
            }
        }
        self.write_attributes(writer, 9, &point.attributes, redactions, 0)?;
        if point.flags != 0 {
            writer.write_uint32_field(10, point.flags)?;
        }
        if let Some(min_val) = point.min {
            writer.write_double_field(11, min_val)?;
        }
        if let Some(max_val) = point.max {
            writer.write_double_field(12, max_val)?;
        }
        Ok(())
    }

    fn write_resource_logs(
        &self,
        writer: &mut ProtoWriter,
        resource_logs: &OtlpResourceLogs,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        self.write_resource(writer, 1, &resource_logs.resource, redactions)?;
        for scope_logs in &resource_logs.scope_logs {
            writer.write_embedded_message(2, |child| {
                self.write_scope_logs(child, scope_logs, redactions)
            })?;
        }
        if let Some(schema_url) = &resource_logs.resource.schema_url {
            let clean = self.scrub_str(schema_url, redactions)?;
            writer.write_string_field(3, &clean)?;
        }
        Ok(())
    }

    fn write_scope_logs(
        &self,
        writer: &mut ProtoWriter,
        scope_logs: &OtlpScopeLogs,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        self.write_scope(writer, 1, &scope_logs.scope, redactions)?;
        for record in &scope_logs.log_records {
            writer.write_embedded_message(2, |child| {
                self.write_log_record(child, record, redactions)
            })?;
        }
        if let Some(schema_url) = &scope_logs.scope.schema_url {
            let clean = self.scrub_str(schema_url, redactions)?;
            writer.write_string_field(3, &clean)?;
        }
        Ok(())
    }

    fn write_log_record(
        &self,
        writer: &mut ProtoWriter,
        record: &OtlpLogRecord,
        redactions: &mut usize,
    ) -> Result<(), OtlpError> {
        writer.write_fixed64_field(1, record.time_unix_nano)?;
        if record.severity_number != OtlpSeverityNumber::Unspecified {
            writer.write_uint32_field(2, record.severity_number as u32)?;
        }
        if let Some(severity_text) = &record.severity_text {
            let clean = self.scrub_str(severity_text, redactions)?;
            writer.write_string_field(3, &clean)?;
        }
        if let Some(body) = &record.body {
            writer.write_embedded_message(5, |child| {
                self.write_any_value(child, body, redactions, 0)
            })?;
        }
        self.write_attributes(writer, 6, &record.attributes, redactions, 0)?;
        if record.dropped_attributes_count > 0 {
            writer.write_uint32_field(7, record.dropped_attributes_count)?;
        }
        if record.flags != 0 {
            writer.write_fixed32_field(8, record.flags)?;
        }
        if let Some(trace_id) = &record.trace_id {
            writer.write_bytes_field(9, trace_id)?;
        }
        if let Some(span_id) = &record.span_id {
            writer.write_bytes_field(10, span_id)?;
        }
        writer.write_fixed64_field(11, record.observed_time_unix_nano)?;
        if let Some(event_name) = &record.event_name {
            let clean = self.scrub_str(event_name, redactions)?;
            writer.write_string_field(12, &clean)?;
        }
        Ok(())
    }
}
