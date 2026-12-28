//! Pure-Rust OTLP v1 protobuf wire decoder for common envelopes and traces.
//!
//! Enables strict end-to-end wire roundtrip verification and collector inspection without
//! external protobuf code generators or `unsafe` code. Enforces bounded recursion depth and
//! payload limits fail-closed.

use crate::{
    error::OtlpError,
    protobuf::{
        ExportTraceRequest, OtlpAnyValue, OtlpInstrumentationScope, OtlpKeyValue, OtlpResource,
        OtlpResourceSpans, OtlpScopeSpans, OtlpSpan, OtlpSpanEvent, OtlpSpanKind, OtlpSpanLink,
        OtlpSpanStatus, OtlpStatusCode,
        wire::{MAX_PROTO_DEPTH, ProtoReader, WireType, expect_wire_type},
    },
};

/// Decode an OTLP v1 `ExportTraceServiceRequest` from binary protobuf wire bytes.
pub fn decode_export_trace_request(bytes: &[u8]) -> Result<ExportTraceRequest, OtlpError> {
    let mut reader = ProtoReader::new(bytes)?;
    let mut resource_spans = Vec::new();
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "resource_spans")?;
                let slice = reader.read_bytes()?;
                resource_spans.push(decode_resource_spans(slice, 1)?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(ExportTraceRequest { resource_spans })
}

pub(super) fn check_depth(depth: usize) -> Result<usize, OtlpError> {
    if depth > MAX_PROTO_DEPTH {
        return Err(OtlpError::DecodingFailed(format!(
            "protobuf message nesting exceeded maximum depth of {MAX_PROTO_DEPTH}"
        )));
    }
    depth
        .checked_add(1)
        .ok_or(OtlpError::ArithmeticOverflow("protobuf decode depth"))
}

pub(super) fn decode_resource(bytes: &[u8], depth: usize) -> Result<OtlpResource, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut attributes = Vec::new();
    let mut dropped_attributes_count = 0_u32;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "resource.attributes")?;
                attributes.push(decode_key_value(reader.read_bytes()?, next_depth)?);
            }
            2 => {
                expect_wire_type(
                    wire_type,
                    WireType::Varint,
                    "resource.dropped_attributes_count",
                )?;
                dropped_attributes_count = reader.read_uint32()?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(OtlpResource {
        attributes,
        dropped_attributes_count,
        schema_url: None,
    })
}

pub(super) fn decode_scope(
    bytes: &[u8],
    depth: usize,
) -> Result<OtlpInstrumentationScope, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut name = String::new();
    let mut version = None;
    let mut attributes = Vec::new();
    let mut dropped_attributes_count = 0_u32;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "scope.name")?;
                name = reader.read_string()?;
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "scope.version")?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    version = Some(val);
                }
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "scope.attributes")?;
                attributes.push(decode_key_value(reader.read_bytes()?, next_depth)?);
            }
            4 => {
                expect_wire_type(
                    wire_type,
                    WireType::Varint,
                    "scope.dropped_attributes_count",
                )?;
                dropped_attributes_count = reader.read_uint32()?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(OtlpInstrumentationScope {
        name,
        version,
        attributes,
        dropped_attributes_count,
        schema_url: None,
    })
}

pub(super) fn decode_key_value(bytes: &[u8], depth: usize) -> Result<OtlpKeyValue, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut key = String::new();
    let mut value = OtlpAnyValue::String(String::new());
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "kv.key")?;
                key = reader.read_string()?;
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "kv.value")?;
                value = decode_any_value(reader.read_bytes()?, next_depth)?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(OtlpKeyValue { key, value })
}

pub(super) fn decode_any_value(bytes: &[u8], depth: usize) -> Result<OtlpAnyValue, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut value = OtlpAnyValue::String(String::new());
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "any.string_value")?;
                value = OtlpAnyValue::String(reader.read_string()?);
            }
            2 => {
                expect_wire_type(wire_type, WireType::Varint, "any.bool_value")?;
                value = OtlpAnyValue::Bool(reader.read_bool()?);
            }
            3 => {
                expect_wire_type(wire_type, WireType::Varint, "any.int_value")?;
                value = OtlpAnyValue::Int(reader.read_int64()?);
            }
            4 => {
                expect_wire_type(wire_type, WireType::Fixed64, "any.double_value")?;
                value = OtlpAnyValue::Double(reader.read_double()?);
            }
            5 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "any.array_value")?;
                let mut array_reader = ProtoReader::new(reader.read_bytes()?)?;
                let mut items = Vec::new();
                while !array_reader.is_eof() {
                    let (arr_field, arr_wire) = array_reader.read_tag()?;
                    if arr_field == 1 {
                        expect_wire_type(arr_wire, WireType::LengthDelimited, "array.values")?;
                        items.push(decode_any_value(array_reader.read_bytes()?, next_depth)?);
                    } else {
                        array_reader.skip_field(arr_wire)?;
                    }
                }
                value = OtlpAnyValue::Array(items);
            }
            6 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "any.kvlist_value")?;
                let mut kv_reader = ProtoReader::new(reader.read_bytes()?)?;
                let mut entries = Vec::new();
                while !kv_reader.is_eof() {
                    let (kv_field, kv_wire) = kv_reader.read_tag()?;
                    if kv_field == 1 {
                        expect_wire_type(kv_wire, WireType::LengthDelimited, "kvlist.values")?;
                        entries.push(decode_key_value(kv_reader.read_bytes()?, next_depth)?);
                    } else {
                        kv_reader.skip_field(kv_wire)?;
                    }
                }
                value = OtlpAnyValue::KvList(entries);
            }
            7 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "any.bytes_value")?;
                value = OtlpAnyValue::Bytes(reader.read_bytes()?.to_vec());
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(value)
}

pub(super) fn decode_fixed_bytes<const SIZE: usize>(
    raw: &[u8],
    field_name: &str,
) -> Result<[u8; SIZE], OtlpError> {
    if raw.len() != SIZE {
        return Err(OtlpError::DecodingFailed(format!(
            "field `{field_name}` expected {SIZE} bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0_u8; SIZE];
    out.copy_from_slice(raw);
    Ok(out)
}

fn decode_resource_spans(bytes: &[u8], depth: usize) -> Result<OtlpResourceSpans, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut resource = OtlpResource::default();
    let mut scope_spans = Vec::new();
    let mut schema_url = None;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "resource_spans.resource",
                )?;
                resource = decode_resource(reader.read_bytes()?, next_depth)?;
            }
            2 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "resource_spans.scope_spans",
                )?;
                scope_spans.push(decode_scope_spans(reader.read_bytes()?, next_depth)?);
            }
            3 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "resource_spans.schema_url",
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
    Ok(OtlpResourceSpans {
        resource,
        scope_spans,
    })
}

fn decode_scope_spans(bytes: &[u8], depth: usize) -> Result<OtlpScopeSpans, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut scope = OtlpInstrumentationScope::default();
    let mut spans = Vec::new();
    let mut schema_url = None;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "scope_spans.scope")?;
                scope = decode_scope(reader.read_bytes()?, next_depth)?;
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "scope_spans.spans")?;
                spans.push(decode_span(reader.read_bytes()?, next_depth)?);
            }
            3 => {
                expect_wire_type(
                    wire_type,
                    WireType::LengthDelimited,
                    "scope_spans.schema_url",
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
    Ok(OtlpScopeSpans { scope, spans })
}

fn decode_span(bytes: &[u8], depth: usize) -> Result<OtlpSpan, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut trace_id = [0_u8; 16];
    let mut span_id = [0_u8; 8];
    let mut trace_state = None;
    let mut parent_span_id = None;
    let mut name = String::new();
    let mut kind = OtlpSpanKind::Unspecified;
    let mut start_time_unix_nano = 0_u64;
    let mut end_time_unix_nano = 0_u64;
    let mut attributes = Vec::new();
    let mut dropped_attributes_count = 0_u32;
    let mut events = Vec::new();
    let mut dropped_events_count = 0_u32;
    let mut links = Vec::new();
    let mut dropped_links_count = 0_u32;
    let mut status = OtlpSpanStatus::default();
    let mut flags = 0_u32;

    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "span.trace_id")?;
                trace_id = decode_fixed_bytes::<16>(reader.read_bytes()?, "span.trace_id")?;
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "span.span_id")?;
                span_id = decode_fixed_bytes::<8>(reader.read_bytes()?, "span.span_id")?;
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "span.trace_state")?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    trace_state = Some(val);
                }
            }
            4 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "span.parent_span_id")?;
                let raw = reader.read_bytes()?;
                if !raw.is_empty() {
                    parent_span_id = Some(decode_fixed_bytes::<8>(raw, "span.parent_span_id")?);
                }
            }
            5 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "span.name")?;
                name = reader.read_string()?;
            }
            6 => {
                expect_wire_type(wire_type, WireType::Varint, "span.kind")?;
                kind = OtlpSpanKind::from_proto(reader.read_uint32()?);
            }
            7 => {
                expect_wire_type(wire_type, WireType::Fixed64, "span.start_time_unix_nano")?;
                start_time_unix_nano = reader.read_fixed64()?;
            }
            8 => {
                expect_wire_type(wire_type, WireType::Fixed64, "span.end_time_unix_nano")?;
                end_time_unix_nano = reader.read_fixed64()?;
            }
            9 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "span.attributes")?;
                attributes.push(decode_key_value(reader.read_bytes()?, next_depth)?);
            }
            10 => {
                expect_wire_type(wire_type, WireType::Varint, "span.dropped_attributes_count")?;
                dropped_attributes_count = reader.read_uint32()?;
            }
            11 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "span.events")?;
                events.push(decode_span_event(reader.read_bytes()?, next_depth)?);
            }
            12 => {
                expect_wire_type(wire_type, WireType::Varint, "span.dropped_events_count")?;
                dropped_events_count = reader.read_uint32()?;
            }
            13 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "span.links")?;
                links.push(decode_span_link(reader.read_bytes()?, next_depth)?);
            }
            14 => {
                expect_wire_type(wire_type, WireType::Varint, "span.dropped_links_count")?;
                dropped_links_count = reader.read_uint32()?;
            }
            15 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "span.status")?;
                status = decode_span_status(reader.read_bytes()?, next_depth)?;
            }
            16 => {
                expect_wire_type(wire_type, WireType::Fixed32, "span.flags")?;
                flags = reader.read_fixed32()?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }

    Ok(OtlpSpan {
        trace_id,
        span_id,
        trace_state,
        parent_span_id,
        name,
        kind,
        start_time_unix_nano,
        end_time_unix_nano,
        attributes,
        dropped_attributes_count,
        events,
        dropped_events_count,
        links,
        dropped_links_count,
        status,
        flags,
    })
}

fn decode_span_event(bytes: &[u8], depth: usize) -> Result<OtlpSpanEvent, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut time_unix_nano = 0_u64;
    let mut name = String::new();
    let mut attributes = Vec::new();
    let mut dropped_attributes_count = 0_u32;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::Fixed64, "event.time_unix_nano")?;
                time_unix_nano = reader.read_fixed64()?;
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "event.name")?;
                name = reader.read_string()?;
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "event.attributes")?;
                attributes.push(decode_key_value(reader.read_bytes()?, next_depth)?);
            }
            4 => {
                expect_wire_type(
                    wire_type,
                    WireType::Varint,
                    "event.dropped_attributes_count",
                )?;
                dropped_attributes_count = reader.read_uint32()?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(OtlpSpanEvent {
        time_unix_nano,
        name,
        attributes,
        dropped_attributes_count,
    })
}

fn decode_span_link(bytes: &[u8], depth: usize) -> Result<OtlpSpanLink, OtlpError> {
    let next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut trace_id = [0_u8; 16];
    let mut span_id = [0_u8; 8];
    let mut trace_state = None;
    let mut attributes = Vec::new();
    let mut dropped_attributes_count = 0_u32;
    let mut flags = 0_u32;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "link.trace_id")?;
                trace_id = decode_fixed_bytes::<16>(reader.read_bytes()?, "link.trace_id")?;
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "link.span_id")?;
                span_id = decode_fixed_bytes::<8>(reader.read_bytes()?, "link.span_id")?;
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "link.trace_state")?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    trace_state = Some(val);
                }
            }
            4 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "link.attributes")?;
                attributes.push(decode_key_value(reader.read_bytes()?, next_depth)?);
            }
            5 => {
                expect_wire_type(wire_type, WireType::Varint, "link.dropped_attributes_count")?;
                dropped_attributes_count = reader.read_uint32()?;
            }
            6 => {
                expect_wire_type(wire_type, WireType::Fixed32, "link.flags")?;
                flags = reader.read_fixed32()?;
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(OtlpSpanLink {
        trace_id,
        span_id,
        trace_state,
        attributes,
        dropped_attributes_count,
        flags,
    })
}

fn decode_span_status(bytes: &[u8], depth: usize) -> Result<OtlpSpanStatus, OtlpError> {
    let _next_depth = check_depth(depth)?;
    let mut reader = ProtoReader::new(bytes)?;
    let mut code = OtlpStatusCode::Unset;
    let mut message = None;
    while !reader.is_eof() {
        let (field_num, wire_type) = reader.read_tag()?;
        match field_num {
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited, "status.message")?;
                let val = reader.read_string()?;
                if !val.is_empty() {
                    message = Some(val);
                }
            }
            3 => {
                expect_wire_type(wire_type, WireType::Varint, "status.code")?;
                code = OtlpStatusCode::from_proto(reader.read_uint32()?);
            }
            _ => reader.skip_field(wire_type)?,
        }
    }
    Ok(OtlpSpanStatus { code, message })
}
