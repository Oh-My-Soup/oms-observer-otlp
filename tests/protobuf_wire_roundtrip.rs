//! Behavior-named roundtrip and wire-format conformance tests for `OtlpProtobufEncoder`,
//! OTLP v1 wire decoding, and `GenAiSpanBuilder`.

use std::collections::BTreeMap;

use oms_contracts::{SessionId, TrajectoryEvent, TurnId};
use oms_observer_otlp::{
    ExportLogsRequest, ExportMetricsRequest, ExportTraceRequest, GenAiAttr, GenAiCostMetadata,
    GenAiOperation, GenAiSpanBuilder, GenAiTokenUsage, GenAiToolCallMetadata, GenAiToolStatus,
    OmsGenAiAttr, OtlpAggregationTemporality, OtlpAnyValue, OtlpError, OtlpHistogramDataPoint,
    OtlpInstrumentationScope, OtlpKeyValue, OtlpLogRecord, OtlpMetric, OtlpMetricData,
    OtlpNumberDataPoint, OtlpNumberValue, OtlpProtobufEncoder, OtlpRedactor, OtlpResource,
    OtlpResourceLogs, OtlpResourceMetrics, OtlpResourceSpans, OtlpScopeLogs, OtlpScopeMetrics,
    OtlpScopeSpans, OtlpSeverityNumber, OtlpSpanEvent, OtlpSpanKind, OtlpSpanLink, OtlpSpanStatus,
    OtlpStatusCode, decode_export_logs_request, decode_export_metrics_request,
    decode_export_trace_request, derive_span_id, derive_trace_id,
};

#[test]
fn trace_protobuf_encoder_roundtrips_full_genai_span_with_all_any_value_types() {
    let trace_id = derive_trace_id(SessionId::new(42));
    let parent_span_id = derive_span_id(SessionId::new(42), 0, "invoke_agent");
    let span_id = derive_span_id(SessionId::new(42), 1, "chat");

    let mut span = GenAiSpanBuilder::for_operation(GenAiOperation::Chat, trace_id, span_id)
        .with_parent_span_id(parent_span_id)
        .with_provider("anthropic")
        .with_request_model("claude-sonnet-4-5")
        .with_response_model("claude-sonnet-4-5-20260101")
        .with_response_id("msg_01abc")
        .with_finish_reasons(vec!["end_turn".to_owned()])
        .with_conversation_id("session:42")
        .with_timestamps_unix_ms(1_700_000_000_000, 1_700_000_000_000)
        .unwrap()
        .with_latency_ms(325)
        .unwrap()
        .with_time_to_first_chunk_ms(85)
        .with_token_usage(GenAiTokenUsage {
            input_tokens: Some(1_200),
            output_tokens: Some(450),
            total_tokens: Some(1_650),
            cache_read_input_tokens: Some(800),
            cache_creation_input_tokens: Some(100),
            reasoning_output_tokens: Some(120),
        })
        .unwrap()
        .with_cost(GenAiCostMetadata {
            estimated_usd: Some(0.0125),
            input_usd: Some(0.004),
            output_usd: Some(0.0085),
            unavailable_reason: None,
        })
        .with_attribute(OtlpKeyValue::bool_attr("oms.stream", true))
        .with_attribute(OtlpKeyValue::int("oms.signed_delta", -42))
        .with_attribute(OtlpKeyValue {
            key: "oms.nested_kv".to_owned(),
            value: OtlpAnyValue::KvList(vec![
                OtlpKeyValue::string("region", "us-east"),
                OtlpKeyValue {
                    key: "raw_tag".to_owned(),
                    value: OtlpAnyValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
                },
            ]),
        })
        .with_event(OtlpSpanEvent {
            time_unix_nano: 1_700_000_000_085_000_000,
            name: "first_token".to_owned(),
            attributes: vec![OtlpKeyValue::int("chunk_index", 0)],
            dropped_attributes_count: 0,
        })
        .build();

    span.links.push(OtlpSpanLink {
        trace_id,
        span_id: parent_span_id,
        trace_state: Some("vendor=ok".to_owned()),
        attributes: vec![OtlpKeyValue::string("link.kind", "parent_run")],
        dropped_attributes_count: 0,
        flags: 1,
    });

    let mut resource_map = BTreeMap::new();
    resource_map.insert("service.name".to_owned(), "oh-my-soup".to_owned());
    resource_map.insert("deployment.environment".to_owned(), "test".to_owned());
    let mut resource = OtlpResource::from_map(&resource_map);
    resource.schema_url = Some("https://opentelemetry.io/schemas/1.28.0".to_owned());

    let request = ExportTraceRequest {
        resource_spans: vec![OtlpResourceSpans {
            resource,
            scope_spans: vec![OtlpScopeSpans {
                scope: OtlpInstrumentationScope {
                    name: "oms-observer-otlp".to_owned(),
                    version: Some("0.1.0".to_owned()),
                    attributes: vec![OtlpKeyValue::string("scope.tier", "observer")],
                    dropped_attributes_count: 0,
                    schema_url: Some("https://opentelemetry.io/schemas/1.28.0".to_owned()),
                },
                spans: vec![span.clone()],
            }],
        }],
    };

    let encoder = OtlpProtobufEncoder::default();
    let wire_bytes = encoder.encode_traces(&request).unwrap();
    // Top-level field 1 (`resource_spans`), wire type 2 => tag byte 0x0a.
    assert_eq!(wire_bytes[0], 0x0a);

    let decoded = decode_export_trace_request(&wire_bytes).unwrap();
    assert_eq!(decoded, request);

    let decoded_span = &decoded.resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(decoded_span.name, "chat claude-sonnet-4-5");
    assert_eq!(decoded_span.kind, OtlpSpanKind::Client);
    assert_eq!(
        decoded_span.end_time_unix_nano - decoded_span.start_time_unix_nano,
        325_000_000
    );
    assert!(
        decoded_span
            .attributes
            .contains(&OtlpKeyValue::string(GenAiAttr::PROVIDER_NAME, "anthropic"))
    );
    assert!(
        decoded_span
            .attributes
            .contains(&OtlpKeyValue::int(GenAiAttr::USAGE_INPUT_TOKENS, 1_200))
    );
    assert!(
        decoded_span
            .attributes
            .contains(&OtlpKeyValue::int("oms.signed_delta", -42))
    );
    assert_eq!(
        decoded_span.status,
        OtlpSpanStatus {
            code: OtlpStatusCode::Ok,
            message: None,
        }
    );
}

#[test]
fn metrics_protobuf_encoder_roundtrips_gauge_sum_and_packed_histogram_points() {
    let request = ExportMetricsRequest {
        resource_metrics: vec![OtlpResourceMetrics {
            resource: OtlpResource {
                attributes: vec![OtlpKeyValue::string("service.name", "oh-my-soup")],
                dropped_attributes_count: 0,
                schema_url: None,
            },
            scope_metrics: vec![OtlpScopeMetrics {
                scope: OtlpInstrumentationScope::default(),
                metrics: vec![
                    OtlpMetric {
                        name: "gen_ai.client.token.usage".to_owned(),
                        description: "Token usage histogram".to_owned(),
                        unit: "{token}".to_owned(),
                        data: OtlpMetricData::Histogram {
                            temporality: OtlpAggregationTemporality::Delta,
                            data_points: vec![OtlpHistogramDataPoint {
                                start_time_unix_nano: 1_700_000_000_000_000_000,
                                time_unix_nano: 1_700_000_010_000_000_000,
                                count: 3,
                                sum: Some(1_500.0),
                                bucket_counts: vec![1, 1, 1, 0],
                                explicit_bounds: vec![100.0, 500.0, 2_000.0],
                                attributes: vec![
                                    OtlpKeyValue::string(GenAiAttr::PROVIDER_NAME, "openai"),
                                    OtlpKeyValue::string("gen_ai.token.type", "input"),
                                ],
                                flags: 0,
                                min: Some(64.0),
                                max: Some(1_024.0),
                            }],
                        },
                    },
                    OtlpMetric {
                        name: "pi.oms.agent.chat.calls".to_owned(),
                        description: "Completed chat calls".to_owned(),
                        unit: "{call}".to_owned(),
                        data: OtlpMetricData::Sum {
                            temporality: OtlpAggregationTemporality::Cumulative,
                            is_monotonic: true,
                            data_points: vec![OtlpNumberDataPoint {
                                start_time_unix_nano: 1_700_000_000_000_000_000,
                                time_unix_nano: 1_700_000_010_000_000_000,
                                value: OtlpNumberValue::Int(7),
                                attributes: vec![OtlpKeyValue::string(
                                    GenAiAttr::REQUEST_MODEL,
                                    "gpt-5",
                                )],
                                flags: 0,
                            }],
                        },
                    },
                    OtlpMetric {
                        name: "pi.oms.agent.queue.depth".to_owned(),
                        description: "Current queue depth".to_owned(),
                        unit: "{item}".to_owned(),
                        data: OtlpMetricData::Gauge(vec![OtlpNumberDataPoint {
                            start_time_unix_nano: 1_700_000_000_000_000_000,
                            time_unix_nano: 1_700_000_010_000_000_000,
                            value: OtlpNumberValue::Double(12.5),
                            attributes: Vec::new(),
                            flags: 0,
                        }]),
                    },
                ],
            }],
        }],
    };

    let encoder = OtlpProtobufEncoder::default();
    let wire_bytes = encoder.encode_metrics(&request).unwrap();
    assert_eq!(wire_bytes[0], 0x0a);

    let decoded = decode_export_metrics_request(&wire_bytes).unwrap();
    assert_eq!(decoded, request);
}

#[test]
fn logs_protobuf_encoder_roundtrips_correlated_log_records() {
    let trace_id = derive_trace_id(SessionId::new(9));
    let span_id = derive_span_id(SessionId::new(9), 77, "tool_call");

    let request = ExportLogsRequest {
        resource_logs: vec![OtlpResourceLogs {
            resource: OtlpResource {
                attributes: vec![OtlpKeyValue::string("service.name", "oh-my-soup")],
                dropped_attributes_count: 0,
                schema_url: None,
            },
            scope_logs: vec![OtlpScopeLogs {
                scope: OtlpInstrumentationScope::default(),
                log_records: vec![OtlpLogRecord {
                    time_unix_nano: 1_700_000_001_000_000_000,
                    observed_time_unix_nano: 1_700_000_001_050_000_000,
                    severity_number: OtlpSeverityNumber::Warn,
                    severity_text: Some("WARN".to_owned()),
                    body: Some(OtlpAnyValue::String("tool execution timed out".to_owned())),
                    attributes: vec![
                        OtlpKeyValue::string(GenAiAttr::TOOL_NAME, "shell"),
                        OtlpKeyValue::string(OmsGenAiAttr::TOOL_STATUS, "timeout"),
                    ],
                    dropped_attributes_count: 0,
                    flags: 1,
                    trace_id: Some(trace_id),
                    span_id: Some(span_id),
                    event_name: Some("pi.oms.telemetry.warning".to_owned()),
                }],
            }],
        }],
    };

    let encoder = OtlpProtobufEncoder::default();
    let wire_bytes = encoder.encode_logs(&request).unwrap();
    assert_eq!(wire_bytes[0], 0x0a);

    let decoded = decode_export_logs_request(&wire_bytes).unwrap();
    assert_eq!(decoded, request);
}

#[test]
fn protobuf_encoder_enforces_max_payload_bytes_cap_and_decoder_rejects_malformed_bytes() {
    let encoder = OtlpProtobufEncoder::new(OtlpRedactor::new(), 1_024);
    let oversized_span = GenAiSpanBuilder::for_operation(
        GenAiOperation::InvokeAgent,
        derive_trace_id(SessionId::new(1)),
        derive_span_id(SessionId::new(1), 1, "oversized"),
    )
    .with_attribute(OtlpKeyValue::string("blob", "x".repeat(2_048)))
    .build();

    let request = ExportTraceRequest {
        resource_spans: vec![OtlpResourceSpans {
            resource: OtlpResource::default(),
            scope_spans: vec![OtlpScopeSpans {
                scope: OtlpInstrumentationScope::default(),
                spans: vec![oversized_span],
            }],
        }],
    };

    let err = encoder.encode_traces(&request).unwrap_err();
    assert!(matches!(err, OtlpError::CapacityExceeded(_)));

    // Truncated length-delimited field fails closed.
    let truncated = [0x0a_u8, 0x40, 0x01, 0x02];
    assert!(matches!(
        decode_export_trace_request(&truncated),
        Err(OtlpError::DecodingFailed(_))
    ));

    // Invalid wire type 3 (deprecated start-group) fails closed.
    let bad_wire = [0x0b_u8];
    assert!(matches!(
        decode_export_logs_request(&bad_wire),
        Err(OtlpError::DecodingFailed(_))
    ));

    // Field number 0 fails closed.
    let zero_field = [0x00_u8, 0x01];
    assert!(matches!(
        decode_export_metrics_request(&zero_field),
        Err(OtlpError::DecodingFailed(_))
    ));
}

#[test]
fn genai_span_builder_omits_tool_arguments_and_results_unless_content_capture_enabled() {
    let event = TrajectoryEvent {
        event_id: 14,
        session_id: SessionId::new(55),
        turn_id: Some(TurnId::new(3)),
        category: "tool_call".to_owned(),
        redacted_payload_json: serde_json::json!({
            "tool_name": "read_file",
            "tool_call_id": "call_123",
            "status": "ok",
            "latency_ms": 18,
            "arguments": {"path": "src/main.rs"},
            "result": "fn main() {}"
        }),
        timestamp_unix_ms: 1_700_000_005_000,
    };

    let default_span = GenAiSpanBuilder::from_trajectory_event(&event, false).unwrap();
    assert_eq!(default_span.name, "execute_tool read_file");
    assert_eq!(default_span.kind, OtlpSpanKind::Internal);
    assert!(default_span.attributes.iter().all(
        |kv| kv.key != GenAiAttr::TOOL_CALL_ARGUMENTS && kv.key != GenAiAttr::TOOL_CALL_RESULT
    ));

    let capture_span = GenAiSpanBuilder::from_trajectory_event(&event, true).unwrap();
    assert!(
        capture_span
            .attributes
            .iter()
            .any(|kv| kv.key == GenAiAttr::TOOL_CALL_ARGUMENTS)
    );
    assert!(
        capture_span
            .attributes
            .iter()
            .any(|kv| kv.key == GenAiAttr::TOOL_CALL_RESULT)
    );

    // Direct builder check for error tool status sets SpanStatus::Error.
    let err_span = GenAiSpanBuilder::for_operation(
        GenAiOperation::ExecuteTool,
        derive_trace_id(SessionId::new(55)),
        derive_span_id(SessionId::new(55), 15, "tool_err"),
    )
    .with_tool_call(GenAiToolCallMetadata {
        tool_name: "shell".to_owned(),
        tool_call_id: Some("call_999".to_owned()),
        tool_description: Some("Run confined command".to_owned()),
        tool_type: Some("function".to_owned()),
        status: Some(GenAiToolStatus::Blocked),
        arguments: None,
        result: None,
        latency_ms: Some(5),
    })
    .unwrap()
    .build();
    assert_eq!(err_span.status.code, OtlpStatusCode::Error);
}
