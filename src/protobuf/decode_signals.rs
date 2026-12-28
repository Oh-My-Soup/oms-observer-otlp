//! Pure-Rust OTLP v1 protobuf wire decoders for metrics and logs.

use crate::{
    error::OtlpError,
    protobuf::{
        ExportLogsRequest, ExportMetricsRequest, OtlpAggregationTemporality,
        OtlpHistogramDataPoint, OtlpInstrumentationScope, OtlpLogRecord, OtlpMetric,
        OtlpMetricData, OtlpNumberDataPoint, OtlpNumberValue, OtlpResource, OtlpResourceLogs,
        OtlpResourceMetrics, OtlpScopeLogs, OtlpScopeMetrics, OtlpSeverityNumber,
        decode::{
            check_depth, decode_any_value, decode_fixed_bytes, decode_key_value, decode_resource,
            decode_scope,
        },
        wire::{ProtoReader, WireType, expect_wire_type},
    },
};

/// Decode an OTLP v1 `ExportMetricsServiceRequest` from binary protobuf wire bytes.
pub fn decode_export_metrics_request(bytes: &[u8]) -> Result<ExportMetricsRequest, OtlpError> {
    let mut reader = ProtoReader::new(bytes)?;
    let mut resource_metrics = Vec::new();
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "resource_metrics")?;
                let slice = reader.read_bytes()?;
                resource_metrics.push(decode_resource_metrics(slice, 1)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(ExportMetricsRequest { resource_metrics })
}

/// Decode an OTLP v1 `ExportLogsServiceRequest` from binary protobuf wire bytes.
pub fn decode_export_logs_request(bytes: &[u8]) -> Result<ExportLogsRequest, OtlpError> {
    let mut reader = ProtoReader::new(bytes)?;
    let mut resource_logs = Vec::new();
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "resource_logs")?;
                let slice = reader.read_bytes()?;
                resource_logs.push(decode_resource_logs(slice, 1)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(ExportLogsRequest { resource_logs })
}

fn decode_resource_metrics(bytes: &[u8], depth: usize) -> Result<OtlpResourceMetrics, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut resource = OtlpResource::default();
    let mut scope_metrics = Vec::new();
    let mut schema_url = None;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "resource_metrics.resource",
                )?;
                resource = decode_resource(reader.read_bytes()?, next_depth)?;
            }
            2 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "resource_metrics.scope_metrics",
                )?;
                scope_metrics.push(decode_scope_metrics(reader.read_bytes()?, next_depth)?);
            }
            3 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "resource_metrics.schema_url",
                )?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    schema_url = Some(val);
                }
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    resource.schema_url = schema_url;
    Ok(OtlpResourceMetrics {
        resource,
        scope_metrics,
    })
}

fn decode_scope_metrics(bytes: &[u8], depth: usize) -> Result<OtlpScopeMetrics, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut scope = OtlpInstrumentationScope::default();
    let mut metrics = Vec::new();
    let mut schema_url = None;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "scope_metrics.scope")?;
                scope = decode_scope(reader.read_bytes()?, next_depth)?;
            }
            2 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "scope_metrics.metrics",
                )?;
                metrics.push(decode_metric(reader.read_bytes()?, next_depth)?);
            }
            3 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "scope_metrics.schema_url",
                )?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    schema_url = Some(val);
                }
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    scope.schema_url = schema_url;
    Ok(OtlpScopeMetrics { scope, metrics })
}

fn decode_metric(bytes: &[u8], depth: usize) -> Result<OtlpMetric, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut name = String::new();
    let mut description = String::new();
    let mut unit = String::new();
    let mut data = OtlpMetricData::Gauge(Vec::new());

    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "metric.name")?;
                name = reader.read_string()?;
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "metric.description")?;
                description = reader.read_string()?;
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "metric.unit")?;
                unit = reader.read_string()?;
            }
            5 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "metric.gauge")?;
                data = decode_gauge(reader.read_bytes()?, next_depth)?;
            }
            7 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "metric.sum")?;
                data = decode_sum(reader.read_bytes()?, next_depth)?;
            }
            9 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "metric.histogram")?;
                data = decode_histogram(reader.read_bytes()?, next_depth)?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(OtlpMetric {
        name,
        description,
        unit,
        data,
    })
}

fn decode_gauge(bytes: &[u8], depth: usize) -> Result<OtlpMetricData, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut data_points = Vec::new();
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        if field_num == 1 {
            expect_wire_type(wire_type, WireType::LengthDelimited, "gauge.data_points")?;
            data_points.push(decode_number_data_point(reader.read_bytes()?, next_depth)?);
        } else {
            reader.skip_field(wire_type)?;
        }
    }
    Ok(OtlpMetricData::Gauge(data_points))
}

fn decode_sum(bytes: &[u8], depth: usize) -> Result<OtlpMetricData, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut data_points = Vec::new();
    let mut temporality = OtlpAggregationTemporality::Unspecified;
    let mut is_monotonic = false;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "sum.data_points")?;
                data_points.push(decode_number_data_point(reader.read_bytes()?, next_depth)?);
            }
            2 => {
                expect_wire_type(wire_type, WireType::Varint, "sum.aggregation_temporality")?;
                temporality = OtlpAggregationTemporality::from_proto(reader.read_uint32()?);
            }
            3 => {
                expect_wire_type(wire_type, WireType::Varint, "sum.is_monotonic")?;
                is_monotonic = reader.read_bool()?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(OtlpMetricData::Sum {
        data_points,
        temporality,
        is_monotonic,
    })
}

fn decode_histogram(bytes: &[u8], depth: usize) -> Result<OtlpMetricData, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut data_points = Vec::new();
    let mut temporality = OtlpAggregationTemporality::Unspecified;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "histogram.data_points",
                )?;
                data_points.push(decode_histogram_data_point(
                    reader.read_bytes()?,
                    next_depth,
                )?);
            }
            2 => {
                expect_wire_type(
                    wire_type,
                    WireType::Varint,
                    "histogram.aggregation_temporality",
                )?;
                temporality = OtlpAggregationTemporality::from_proto(reader.read_uint32()?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(OtlpMetricData::Histogram {
        data_points,
        temporality,
    })
}

fn decode_number_data_point(bytes: &[u8], depth: usize) -> Result<OtlpNumberDataPoint, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut start_time_unix_nano = 0_u64;
    let mut time_unix_nano = 0_u64;
    let mut value = OtlpNumberValue::Int(0);
    let mut attributes = Vec::new();
    let mut flags = 0_u32;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            2 => {
                expect_wire_type(wire_type, WireType::Fixed64, "ndp.start_time_unix_nano")?;
                start_time_unix_nano = reader.read_fixed64()?;
            }
            3 => {
                expect_wire_type(wire_type, WireType::Fixed64, "ndp.time_unix_nano")?;
                time_unix_nano = reader.read_fixed64()?;
            }
            4 => {
                expect_wire_type(wire_type, WireType::Fixed64, "ndp.as_double")?;
                value = OtlpNumberValue::Double(reader.read_double()?);
            }
            6 => {
                expect_wire_type(wire_type, WireType::Fixed64, "ndp.as_int")?;
                value = OtlpNumberValue::Int(reader.read_sfixed64()?);
            }
            7 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "ndp.attributes")?;
                attributes.push(decode_key_value(reader.read_bytes()?, next_depth)?);
            }
            8 => {
                expect_wire_type(wire_type, WireType::Varint, "ndp.flags")?;
                flags = reader.read_uint32()?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(OtlpNumberDataPoint {
        start_time_unix_nano,
        time_unix_nano,
        value,
        attributes,
        flags,
    })
}

fn decode_histogram_data_point(
    bytes: &[u8],
    depth: usize,
) -> Result<OtlpHistogramDataPoint, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut start_time_unix_nano = 0_u64;
    let mut time_unix_nano = 0_u64;
    let mut count = 0_u64;
    let mut sum = None;
    let mut bucket_counts = Vec::new();
    let mut explicit_bounds = Vec::new();
    let mut attributes = Vec::new();
    let mut flags = 0_u32;
    let mut min = None;
    let mut max = None;

    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            2 => {
                expect_wire_type(wire_type, WireType::Fixed64, "hdp.start_time_unix_nano")?;
                start_time_unix_nano = reader.read_fixed64()?;
            }
            3 => {
                expect_wire_type(wire_type, WireType::Fixed64, "hdp.time_unix_nano")?;
                time_unix_nano = reader.read_fixed64()?;
            }
            4 => {
                expect_wire_type(wire_type, WireType::Fixed64, "hdp.count")?;
                count = reader.read_fixed64()?;
            }
            5 => {
                expect_wire_type(wire_type, WireType::Fixed64, "hdp.sum")?;
                sum = Some(reader.read_double()?);
            }
            6 => {
                if wire_type == WireType::LengthDelimited {
                    let mut packed = ProtoReader::new(reader.read_bytes()?)?;
                    while !packed.is_eof() {
                        bucket_counts.push(packed.read_fixed64()?);
                    }
                } else {
                    expect_wire_type(wire_type, WireType::Fixed64, "hdp.bucket_counts")?;
                    bucket_counts.push(reader.read_fixed64()?);
                }
            }
            7 => {
                if wire_type == WireType::LengthDelimited {
                    let mut packed = ProtoReader::new(reader.read_bytes()?)?;
                    while !packed.is_eof() {
                        explicit_bounds.push(packed.read_double()?);
                    }
                } else {
                    expect_wire_type(wire_type, WireType::Fixed64, "hdp.explicit_bounds")?;
                    explicit_bounds.push(reader.read_double()?);
                }
            }
            9 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "hdp.attributes")?;
                attributes.push(decode_key_value(reader.read_bytes()?, next_depth)?);
            }
            10 => {
                expect_wire_type(wire_type, WireType::Varint, "hdp.flags")?;
                flags = reader.read_uint32()?;
            }
            11 => {
                expect_wire_type(wire_type, WireType::Fixed64, "hdp.min")?;
                min = Some(reader.read_double()?);
            }
            12 => {
                expect_wire_type(wire_type, WireType::Fixed64, "hdp.max")?;
                max = Some(reader.read_double()?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(OtlpHistogramDataPoint {
        start_time_unix_nano,
        time_unix_nano,
        count,
        sum,
        bucket_counts,
        explicit_bounds,
        attributes,
        flags,
        min,
        max,
    })
}

fn decode_resource_logs(bytes: &[u8], depth: usize) -> Result<OtlpResourceLogs, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut resource = OtlpResource::default();
    let mut scope_logs = Vec::new();
    let mut schema_url = None;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "resource_logs.resource",
                )?;
                resource = decode_resource(reader.read_bytes()?, next_depth)?;
            }
            2 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "resource_logs.scope_logs",
                )?;
                scope_logs.push(decode_scope_logs(reader.read_bytes()?, next_depth)?);
            }
            3 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "resource_logs.schema_url",
                )?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    schema_url = Some(val);
                }
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    resource.schema_url = schema_url;
    Ok(OtlpResourceLogs {
        resource,
        scope_logs,
    })
}

fn decode_scope_logs(bytes: &[u8], depth: usize) -> Result<OtlpScopeLogs, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut scope = OtlpInstrumentationScope::default();
    let mut log_records = Vec::new();
    let mut schema_url = None;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "scope_logs.scope")?;
                scope = decode_scope(reader.read_bytes()?, next_depth)?;
            }
            2 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "scope_logs.log_records",
                )?;
                log_records.push(decode_log_record(reader.read_bytes()?, next_depth)?);
            }
            3 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "scope_logs.schema_url",
                )?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    schema_url = Some(val);
                }
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    scope.schema_url = schema_url;
    Ok(OtlpScopeLogs { scope, log_records })
}

fn decode_log_record(bytes: &[u8], depth: usize) -> Result<OtlpLogRecord, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut time_unix_nano = 0_u64;
    let mut observed_time_unix_nano = 0_u64;
    let mut severity_number = OtlpSeverityNumber::Unspecified;
    let mut severity_text = None;
    let mut body = None;
    let mut attributes = Vec::new();
    let mut dropped_attributes_count = 0_u32;
    let mut flags = 0_u32;
    let mut trace_id = None;
    let mut span_id = None;
    let mut event_name = None;

    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::Fixed64, "log.time_unix_nano")?;
                time_unix_nano = reader.read_fixed64()?;
            }
            2 => {
                expect_wire_type(wire_type, WireType::Varint, "log.severity_number")?;
                severity_number = OtlpSeverityNumber::from_proto(reader.read_uint32()?);
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "log.severity_text")?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    severity_text = Some(val);
                }
            }
            5 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "log.body")?;
                body = Some(decode_any_value(reader.read_bytes()?, next_depth)?);
            }
            6 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "log.attributes")?;
                attributes.push(decode_key_value(reader.read_bytes()?, next_depth)?);
            }
            7 => {
                expect_wire_type(wire_type, WireType::Varint, "log.dropped_attributes_count")?;
                dropped_attributes_count = reader.read_uint32()?;
            }
            8 => {
                expect_wire_type(wire_type, WireType::Fixed32, "log.flags")?;
                flags = reader.read_fixed32()?;
            }
            9 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "log.trace_id")?;
                let raw = reader.read_bytes()?;
                if !raw.is_empty() {
                    trace_id = Some(decode_fixed_bytes::<16>(raw, "log.trace_id")?);
                }
            }
            10 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "log.span_id")?;
                let raw = reader.read_bytes()?;
                if !raw.is_empty() {
                    span_id = Some(decode_fixed_bytes::<8>(raw, "log.span_id")?);
                }
            }
            11 => {
                expect_wire_type(wire_type, WireType::Fixed64, "log.observed_time_unix_nano")?;
                observed_time_unix_nano = reader.read_fixed64()?;
            }
            12 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "log.event_name")?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    event_name = Some(val);
                }
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(OtlpLogRecord {
        time_unix_nano,
        observed_time_unix_nano,
        severity_number,
        severity_text,
        body,
        attributes,
        dropped_attributes_count,
        flags,
        trace_id,
        span_id,
        event_name,
    })
}
