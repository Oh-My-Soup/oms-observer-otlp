//! Behavior-named tests for mandatory `oms-redaction-kernel` pre-egress scrubbing,
//! `OtlpObserver` non-blocking bounded queue overflow counters, end-to-end `TrajectoryObserver`
//! export, hard 750 ms shutdown flush deadline enforcement (`CS-37`), and module manifest checks.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{
    HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy, SessionId, TrajectoryEvent, TurnId,
};
use oms_observer_otlp::{
    ChatUsageRecord, ExportLogsRequest, ExportTraceRequest, GenAiAttr, GenAiOperation,
    GenAiSpanBuilder, GenAiTokenUsage, GenAiToolStatus, HARD_MAX_SHUTDOWN_DEADLINE, ObserveOutcome,
    OtlpAnyValue, OtlpConfig, OtlpInstrumentationScope, OtlpKeyValue, OtlpLogRecord, OtlpObserver,
    OtlpProtobufEncoder, OtlpRedactor, OtlpResource, OtlpResourceLogs, OtlpResourceSpans,
    OtlpScopeLogs, OtlpScopeSpans, OtlpSeverityNumber, OverflowPolicy, REDACTED_MARKER,
    RunSummaryRecord, SsrfPolicy, StaticDnsResolver, ToolExecutionRecord,
    decode_export_logs_request, decode_export_metrics_request, decode_export_trace_request,
    derive_span_id, derive_trace_id,
};
use oms_sdk::{FixedClock, HttpCredentialBroker, SdkError, TrajectoryObserver};

#[derive(Debug)]
struct MockOtlpCollectorBroker {
    delay: Duration,
    requests: Mutex<Vec<HttpBrokerRequest>>,
}

impl MockOtlpCollectorBroker {
    fn immediate() -> Self {
        Self {
            delay: Duration::ZERO,
            requests: Mutex::new(Vec::new()),
        }
    }

    fn stalled(delay: Duration) -> Self {
        Self {
            delay,
            requests: Mutex::new(Vec::new()),
        }
    }

    fn snapshot_requests(&self) -> Vec<HttpBrokerRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl HttpCredentialBroker for MockOtlpCollectorBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "unpinned execute_http is forbidden".to_owned(),
        ))
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        assert_ne!(pinned_addrs.len(), 0);
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let final_url = req.url.clone();
        self.requests.lock().unwrap().push(req);
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: Vec::new(),
            final_url,
            redirect_count: 0,
        })
    }
}

fn collector_resolver() -> Arc<StaticDnsResolver> {
    Arc::new(StaticDnsResolver::new().with_record(
        "otel.example.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ))
}

#[test]
fn pre_egress_redaction_scrubs_pem_jwt_auth_kv_prefixes_and_custom_literals_before_protobuf_encoding()
 {
    let custom_secret = "custom-tenant-master-key-99887766";
    let pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
    let pem_block =
        format!("-----BEGIN RSA PRIVATE KEY-----\n{pem_body}\n-----END RSA PRIVATE KEY-----");
    let oversized_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        "A".repeat(5_000)
    );
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let openai_key = "sk-proj-abcdef1234567890ABCDEF";
    let anthropic_key = "sk-ant-api03-secretvalue123456";
    let github_pat = "github_pat_11ABCDEF0123456789_secret";
    let aws_key = "AKIAIOSFODNN7EXAMPLE";
    let bearer_tok = "tok_bearer_live_999888777";
    let basic_tok = "dXNlcjpzdXBlcnNlY3JldA==";

    let redactor = OtlpRedactor::with_secrets([custom_secret]).unwrap();
    // Debug formatting must never print registered literal secrets.
    let debug_text = format!("{redactor:?}");
    assert!(!debug_text.contains(custom_secret));

    let encoder = OtlpProtobufEncoder::new(redactor, 2 * 1024 * 1024);

    let span = GenAiSpanBuilder::for_operation(
        GenAiOperation::Chat,
        derive_trace_id(SessionId::new(7)),
        derive_span_id(SessionId::new(7), 1, "redact"),
    )
    .with_name(format!("chat using {openai_key}"))
    .with_attribute(OtlpKeyValue::string("attr.pem", pem_block.clone()))
    .with_attribute(OtlpKeyValue::string("attr.large_pem", oversized_pem))
    .with_attribute(OtlpKeyValue::string("attr.jwt", format!("token={jwt}")))
    .with_attribute(OtlpKeyValue::string(
        "attr.bearer",
        format!("Bearer\t{bearer_tok}"),
    ))
    .with_attribute(OtlpKeyValue::string(
        "attr.basic",
        format!("Basic {basic_tok}"),
    ))
    .with_attribute(OtlpKeyValue::string(
        "attr.json",
        format!(r#"{{"openaiApiKey":"{anthropic_key}","password":"my-db-pass-42","gh":"{github_pat}","aws":"{aws_key}"}}"#),
    ))
    .with_attribute(OtlpKeyValue::string(
        "attr.custom",
        format!("prefix {custom_secret} suffix"),
    ))
    // Sensitive attribute KEY with arbitrary non-prefixed value must also be scrubbed.
    .with_attribute(OtlpKeyValue::string(
        "http.request.header.authorization",
        "opaque-unprefixed-secret-value",
    ))
    .with_error(
        "auth_error",
        Some(format!("failed with {openai_key} and Bearer {bearer_tok}")),
    )
    .build();

    let trace_req = ExportTraceRequest {
        resource_spans: vec![OtlpResourceSpans {
            resource: OtlpResource {
                attributes: vec![OtlpKeyValue::string("service.name", "oh-my-soup")],
                dropped_attributes_count: 0,
                schema_url: None,
            },
            scope_spans: vec![OtlpScopeSpans {
                scope: OtlpInstrumentationScope::default(),
                spans: vec![span],
            }],
        }],
    };

    let encoded_trace = encoder.encode_traces_with_stats(&trace_req).unwrap();
    assert!(encoded_trace.redactions_applied >= 10);

    // Raw protobuf wire bytes MUST contain zero raw secret substrings.
    let raw_wire = String::from_utf8_lossy(&encoded_trace.bytes);
    for forbidden in [
        custom_secret,
        pem_body,
        "BEGIN RSA PRIVATE KEY",
        "BEGIN PRIVATE KEY",
        jwt,
        openai_key,
        anthropic_key,
        github_pat,
        aws_key,
        bearer_tok,
        basic_tok,
        "my-db-pass-42",
        "opaque-unprefixed-secret-value",
    ] {
        assert!(
            !raw_wire.contains(forbidden),
            "wire protobuf payload leaked forbidden secret `{forbidden}`"
        );
    }

    let decoded_trace = decode_export_trace_request(&encoded_trace.bytes).unwrap();
    let decoded_span = &decoded_trace.resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(decoded_span.name, format!("chat using {REDACTED_MARKER}"));
    let auth_attr = decoded_span
        .attributes
        .iter()
        .find(|kv| kv.key == "http.request.header.authorization")
        .unwrap();
    assert_eq!(
        auth_attr.value,
        OtlpAnyValue::String(REDACTED_MARKER.to_owned())
    );
    let err_msg = decoded_span.status.message.as_deref().unwrap();
    assert!(!err_msg.contains(openai_key));
    assert!(!err_msg.contains(bearer_tok));
    assert!(err_msg.contains(REDACTED_MARKER));

    // Also verify log bodies & unterminated PEM blocks fail closed in log export.
    let log_req = ExportLogsRequest {
        resource_logs: vec![OtlpResourceLogs {
            resource: OtlpResource::default(),
            scope_logs: vec![OtlpScopeLogs {
                scope: OtlpInstrumentationScope::default(),
                log_records: vec![OtlpLogRecord {
                    time_unix_nano: 1_000,
                    observed_time_unix_nano: 2_000,
                    severity_number: OtlpSeverityNumber::Error,
                    severity_text: Some("ERROR".to_owned()),
                    body: Some(OtlpAnyValue::String(
                        "key leak: -----BEGIN EC PRIVATE KEY-----\nUNTERMINATED_SECRET_BYTES"
                            .to_owned(),
                    )),
                    attributes: vec![OtlpKeyValue::string("db.password", "hunter2-supersecret")],
                    dropped_attributes_count: 0,
                    flags: 1,
                    trace_id: None,
                    span_id: None,
                    event_name: Some("oms.error".to_owned()),
                }],
            }],
        }],
    };
    let encoded_logs = encoder.encode_logs(&log_req).unwrap();
    let raw_log_wire = String::from_utf8_lossy(&encoded_logs);
    assert!(!raw_log_wire.contains("UNTERMINATED_SECRET_BYTES"));
    assert!(!raw_log_wire.contains("hunter2-supersecret"));
    let decoded_logs = decode_export_logs_request(&encoded_logs).unwrap();
    let log_body = decoded_logs.resource_logs[0].scope_logs[0].log_records[0]
        .body
        .as_ref()
        .unwrap();
    assert_eq!(
        *log_body,
        OtlpAnyValue::String(format!("key leak: {REDACTED_MARKER}"))
    );
}

#[tokio::test]
async fn observer_exports_traces_metrics_and_logs_from_trajectory_events_with_redaction() {
    let broker = Arc::new(MockOtlpCollectorBroker::immediate());
    let clock = Arc::new(FixedClock::new(1_700_000_010_000));
    let config = OtlpConfig::for_base_endpoint("https://otel.example.com", SsrfPolicy::strict())
        .unwrap()
        .with_redaction_literals(["session-secret-literal-42"]);

    let observer = OtlpObserver::start_with_resolver(
        config,
        Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>,
        collector_resolver(),
        clock,
        OverflowPolicy::DropOldest,
    )
    .unwrap();

    assert_eq!(observer.observer_id(), "oms/observer-otlp");
    assert!(observer.is_enabled());

    observer
        .observe(TrajectoryEvent {
            event_id: 1,
            session_id: SessionId::new(100),
            turn_id: Some(TurnId::new(1)),
            category: "chat".to_owned(),
            redacted_payload_json: serde_json::json!({
                "provider": "anthropic",
                "model": "claude-sonnet-4-5",
                "finish_reason": "end_turn",
                "latency_ms": 210,
                "usage": {
                    "input_tokens": 500,
                    "output_tokens": 180,
                    "total_tokens": 680
                },
                "error_message": "leaked session-secret-literal-42"
            }),
            timestamp_unix_ms: 1_700_000_009_000,
        })
        .await
        .unwrap();

    observer.record_chat_usage(&ChatUsageRecord {
        operation: "chat".to_owned(),
        provider: "openai".to_owned(),
        model: "gpt-5".to_owned(),
        finish_reason: Some("stop".to_owned()),
        usage: GenAiTokenUsage {
            input_tokens: Some(120),
            output_tokens: Some(40),
            total_tokens: Some(160),
            ..GenAiTokenUsage::default()
        },
        latency_ms: Some(90),
        estimated_usd: Some(0.002),
    });
    observer.record_tool_execution(&ToolExecutionRecord {
        tool_name: "read_file".to_owned(),
        status: GenAiToolStatus::Ok,
        latency_ms: Some(12),
    });
    observer.record_run_summary(&RunSummaryRecord {
        step_count: 2,
        models_used: 2,
        providers_used: 2,
        tools_invoked: 1,
        errors_by_type: BTreeMap::new(),
    });

    let snap = observer.shutdown().await;
    assert_eq!(snap.dropped_total(), 0);
    assert_eq!(snap.exported_spans, 1);
    assert_eq!(snap.exported_logs, 1);
    assert!(snap.exported_metrics >= 4);
    assert!(snap.redactions_applied >= 1);

    let requests = broker.snapshot_requests();
    let trace_req = requests
        .iter()
        .find(|req| req.url.ends_with("/v1/traces"))
        .unwrap();
    let metrics_req = requests
        .iter()
        .find(|req| req.url.ends_with("/v1/metrics"))
        .unwrap();
    let logs_req = requests
        .iter()
        .find(|req| req.url.ends_with("/v1/logs"))
        .unwrap();

    // Verify zero secret leakage on the wire across every signal.
    for req in &requests {
        assert!(!String::from_utf8_lossy(&req.body).contains("session-secret-literal-42"));
    }

    let decoded_traces = decode_export_trace_request(&trace_req.body).unwrap();
    let exported_span = &decoded_traces.resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(exported_span.name, "chat claude-sonnet-4-5");
    assert!(
        exported_span
            .attributes
            .contains(&OtlpKeyValue::string(GenAiAttr::PROVIDER_NAME, "anthropic"))
    );

    let decoded_metrics = decode_export_metrics_request(&metrics_req.body).unwrap();
    let metric_names: Vec<&str> = decoded_metrics.resource_metrics[0].scope_metrics[0]
        .metrics
        .iter()
        .map(|metric| metric.name.as_str())
        .collect();
    assert!(metric_names.contains(&"gen_ai.client.token.usage"));
    assert!(metric_names.contains(&"pi.oms.agent.chat.calls"));
    assert!(metric_names.contains(&"pi.oms.agent.tool.calls"));
    assert!(metric_names.contains(&"pi.oms.agent.runs"));

    let decoded_logs = decode_export_logs_request(&logs_req.body).unwrap();
    let exported_log = &decoded_logs.resource_logs[0].scope_logs[0].log_records[0];
    assert_eq!(exported_log.trace_id, Some(exported_span.trace_id));
    assert_eq!(exported_log.span_id, Some(exported_span.span_id));
}

#[tokio::test]
async fn bounded_queue_overflow_updates_atomic_drop_counters_without_blocking() {
    // Stall the mock collector so queued records accumulate deterministically in memory.
    let broker = Arc::new(MockOtlpCollectorBroker::stalled(Duration::from_secs(5)));
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));

    let mut env = BTreeMap::new();
    env.insert(
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT".to_owned(),
        "https://otel.example.com/v1/traces".to_owned(),
    );
    let config_drop_newest = OtlpConfig::from_env_map(&env, SsrfPolicy::strict())
        .unwrap()
        .with_queue_capacity(3)
        .with_batch_size(1)
        .with_shutdown_deadline(Duration::from_millis(50));

    let observer = OtlpObserver::start_with_resolver(
        config_drop_newest,
        Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>,
        collector_resolver(),
        Arc::clone(&clock) as Arc<_>,
        OverflowPolicy::DropNewest,
    )
    .unwrap();

    // Enqueue 10 spans synchronously; must never block and must drop overflow beyond capacity.
    let start = Instant::now();
    let mut dropped_count = 0_usize;
    for seq in 0_u64..10 {
        let span = GenAiSpanBuilder::for_operation(
            GenAiOperation::Chat,
            derive_trace_id(SessionId::new(2)),
            derive_span_id(SessionId::new(2), seq, "overflow"),
        )
        .build();
        if observer.record_span(span) == ObserveOutcome::DroppedOverflow {
            dropped_count += 1;
        }
    }
    assert!(start.elapsed() < Duration::from_millis(100));
    assert!(dropped_count >= 6);

    let snap_before_shutdown = observer.metrics_snapshot();
    assert_eq!(
        snap_before_shutdown.dropped_overflow,
        u64::try_from(dropped_count).unwrap()
    );
    assert_eq!(
        snap_before_shutdown.enqueued + snap_before_shutdown.dropped_overflow,
        10
    );

    let final_snap = observer.shutdown().await;
    assert_eq!(
        final_snap.dropped_overflow,
        snap_before_shutdown.dropped_overflow
    );
    assert!(final_snap.dropped_shutdown_deadline > 0);

    // Also test DropOldest eviction counter accounting.
    let config_drop_oldest = OtlpConfig::from_env_map(&env, SsrfPolicy::strict())
        .unwrap()
        .with_queue_capacity(2)
        .with_batch_size(1)
        .with_shutdown_deadline(Duration::from_millis(50));
    let oldest_observer = OtlpObserver::start_with_resolver(
        config_drop_oldest,
        broker as Arc<dyn HttpCredentialBroker>,
        collector_resolver(),
        clock,
        OverflowPolicy::DropOldest,
    )
    .unwrap();

    for seq in 0_u64..6 {
        let span = GenAiSpanBuilder::for_operation(
            GenAiOperation::Chat,
            derive_trace_id(SessionId::new(3)),
            derive_span_id(SessionId::new(3), seq, "drop-oldest"),
        )
        .build();
        assert!(matches!(
            oldest_observer.record_span(span),
            ObserveOutcome::Enqueued { admitted: 1 }
        ));
    }
    let oldest_snap = oldest_observer.metrics_snapshot();
    assert_eq!(oldest_snap.enqueued, 6);
    assert!(oldest_snap.dropped_overflow >= 3);
    let _ = oldest_observer.shutdown().await;
}

#[tokio::test]
async fn shutdown_enforces_hard_750ms_flush_deadline_against_stalled_collector() {
    let stalled_broker = Arc::new(MockOtlpCollectorBroker::stalled(Duration::from_secs(10)));
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));

    let mut env = BTreeMap::new();
    env.insert(
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT".to_owned(),
        "https://otel.example.com/v1/traces".to_owned(),
    );
    // Attempting to configure a 30s shutdown deadline must still clamp to 750ms (`CS-37`).
    let config = OtlpConfig::from_env_map(&env, SsrfPolicy::strict())
        .unwrap()
        .with_shutdown_deadline(Duration::from_secs(30));
    assert_eq!(config.shutdown_deadline, HARD_MAX_SHUTDOWN_DEADLINE);

    let observer = OtlpObserver::start_with_resolver(
        config,
        stalled_broker as Arc<dyn HttpCredentialBroker>,
        collector_resolver(),
        clock,
        OverflowPolicy::DropOldest,
    )
    .unwrap();

    for seq in 0_u64..5 {
        let span = GenAiSpanBuilder::for_operation(
            GenAiOperation::Chat,
            derive_trace_id(SessionId::new(9)),
            derive_span_id(SessionId::new(9), seq, "deadline"),
        )
        .build();
        assert!(matches!(
            observer.record_span(span),
            ObserveOutcome::Enqueued { admitted: 1 }
        ));
    }

    // Give the background worker a moment to pick up the batch and stall inside the broker.
    tokio::time::sleep(Duration::from_millis(25)).await;

    let started = Instant::now();
    // Even passing 15 seconds directly to `shutdown_with_deadline` MUST clamp to <= 750ms.
    let final_snap = observer
        .shutdown_with_deadline(Duration::from_secs(15))
        .await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(1_100),
        "shutdown exceeded hard 750ms flush deadline: took {elapsed:?}"
    );
    assert_eq!(final_snap.exported_spans, 0);
    assert_eq!(final_snap.dropped_shutdown_deadline, 5);

    // Observations after shutdown count under `dropped_closed`.
    let late_span = GenAiSpanBuilder::for_operation(
        GenAiOperation::Chat,
        derive_trace_id(SessionId::new(9)),
        derive_span_id(SessionId::new(9), 99, "after-close"),
    )
    .build();
    assert_eq!(observer.record_span(late_span), ObserveOutcome::Closed);
    assert_eq!(observer.metrics_snapshot().dropped_closed, 1);
}

#[tokio::test]
async fn disabled_observer_and_log_level_filtering_honor_otel_env_contract() {
    let broker = Arc::new(MockOtlpCollectorBroker::immediate());
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));

    // 1. Disabled observer drops immediately with zero network traffic.
    let disabled = OtlpObserver::start_with_resolver(
        OtlpConfig::disabled(),
        Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>,
        collector_resolver(),
        Arc::clone(&clock) as Arc<_>,
        OverflowPolicy::DropOldest,
    )
    .unwrap();
    assert!(!disabled.is_enabled());
    let outcome = disabled.observe_non_blocking(&TrajectoryEvent {
        event_id: 1,
        session_id: SessionId::new(1),
        turn_id: None,
        category: "message".to_owned(),
        redacted_payload_json: serde_json::json!({"text": "hello"}),
        timestamp_unix_ms: 1_700_000_000_000,
    });
    assert_eq!(outcome, ObserveOutcome::Disabled);
    assert_eq!(disabled.metrics_snapshot().dropped_disabled, 1);
    assert_eq!(broker.snapshot_requests().len(), 0);

    // 2. OTEL_LOG_LEVEL=warn filters INFO logs while exporting WARN/ERROR logs.
    let mut env = BTreeMap::new();
    env.insert(
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT".to_owned(),
        "https://otel.example.com/v1/logs".to_owned(),
    );
    env.insert("OTEL_LOG_LEVEL".to_owned(), "warn".to_owned());
    let warn_cfg = OtlpConfig::from_env_map(&env, SsrfPolicy::strict()).unwrap();
    let warn_observer = OtlpObserver::start_with_resolver(
        warn_cfg,
        Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>,
        collector_resolver(),
        clock,
        OverflowPolicy::DropOldest,
    )
    .unwrap();

    let info_log = OtlpLogRecord {
        time_unix_nano: 1_000,
        observed_time_unix_nano: 1_000,
        severity_number: OtlpSeverityNumber::Info,
        severity_text: Some("INFO".to_owned()),
        body: Some(OtlpAnyValue::String("suppressed info".to_owned())),
        attributes: Vec::new(),
        dropped_attributes_count: 0,
        flags: 1,
        trace_id: None,
        span_id: None,
        event_name: None,
    };
    let warn_log = OtlpLogRecord {
        severity_number: OtlpSeverityNumber::Warn,
        severity_text: Some("WARN".to_owned()),
        body: Some(OtlpAnyValue::String("kept warning".to_owned())),
        ..info_log.clone()
    };

    assert_eq!(
        warn_observer.record_log(info_log),
        ObserveOutcome::FilteredByLogLevel
    );
    assert!(matches!(
        warn_observer.record_log(warn_log),
        ObserveOutcome::Enqueued { admitted: 1 }
    ));

    let snap = warn_observer.shutdown().await;
    assert_eq!(snap.exported_logs, 1);
    assert_eq!(broker.snapshot_requests().len(), 1);
}

#[test]
fn module_manifest_declares_memory_slot_deny_all_redirects_and_zero_runtime_dep() {
    let manifest_raw = include_str!("../oms-module.toml");
    let manifest: toml::Value = toml::from_str(manifest_raw).unwrap();
    assert_eq!(manifest["module_id"].as_str(), Some("oms/observer-otlp"));
    assert_eq!(manifest["trust_class"].as_str(), Some("trusted_static"));
    let interfaces = manifest["interfaces"].as_array().unwrap();
    assert_eq!(interfaces[0]["slot"].as_str(), Some("memory"));
    let caps = interfaces[0]["capabilities"].as_array().unwrap();
    assert_eq!(caps[0]["cap"].as_str(), Some("network_connect"));
    assert_eq!(caps[0]["protocol"].as_str(), Some("https"));
    assert_eq!(
        caps[0]["redirect_policy"]["mode"].as_str(),
        Some("deny_all")
    );

    let cargo_raw = include_str!("../Cargo.toml");
    let cargo_toml: toml::Value = toml::from_str(cargo_raw).unwrap();
    let deps = cargo_toml["dependencies"].as_table().unwrap();
    assert!(deps.contains_key("oms-contracts"));
    assert!(deps.contains_key("oms-sdk"));
    assert!(deps.contains_key("oms-redaction-kernel"));
    assert!(!deps.contains_key("oms-runtime"));
    assert!(!deps.contains_key("oms-observer-observational"));
}

#[test]
fn pre_egress_redaction_scrubs_bytes_attributes_url_userinfo_and_additional_provider_prefixes() {
    let glpat = "glpat-abcdefghijklmnop";
    let gcp_key = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe";
    let hf_tok = "hf_abcdef1234567890";
    let xai_key = "xai-abcdef1234567890";
    let groq_key = "gsk_abcdef1234567890";
    let url_secret = "https://service:supersecretpass@internal.host/v1/traces";

    let encoder = OtlpProtobufEncoder::default();
    let span = GenAiSpanBuilder::for_operation(
        GenAiOperation::Chat,
        derive_trace_id(SessionId::new(88)),
        derive_span_id(SessionId::new(88), 1, "extra-prefixes"),
    )
    .with_attribute(OtlpKeyValue::string(
        "notes",
        format!("{glpat} {gcp_key} {hf_tok} {xai_key} {groq_key} {url_secret}"),
    ))
    .with_attribute(OtlpKeyValue {
        key: "raw_payload".to_owned(),
        value: OtlpAnyValue::Bytes(format!("embedded {glpat} and {gcp_key}").into_bytes()),
    })
    .build();

    let req = ExportTraceRequest {
        resource_spans: vec![OtlpResourceSpans {
            resource: OtlpResource::default(),
            scope_spans: vec![OtlpScopeSpans {
                scope: OtlpInstrumentationScope::default(),
                spans: vec![span],
            }],
        }],
    };

    let wire = encoder.encode_traces(&req).unwrap();
    let wire_text = String::from_utf8_lossy(&wire);
    for secret in [glpat, gcp_key, hf_tok, xai_key, groq_key, "supersecretpass"] {
        assert!(
            !wire_text.contains(secret),
            "wire payload leaked secret `{secret}`"
        );
    }
    assert!(wire_text.contains(REDACTED_MARKER));
}

#[tokio::test]
async fn observer_flush_drains_promptly_and_accounts_for_transport_denials_without_blocking() {
    /// Broker that rejects every pinned call to verify transport failure drop accounting.
    #[derive(Debug)]
    struct FailingBroker;

    #[async_trait]
    impl HttpCredentialBroker for FailingBroker {
        async fn execute_http(
            &self,
            _req: HttpBrokerRequest,
        ) -> Result<HttpBrokerResponse, SdkError> {
            Err(SdkError::CapabilityDenied("unpinned forbidden".to_owned()))
        }

        async fn execute_http_pinned(
            &self,
            _req: HttpBrokerRequest,
            _pinned_addrs: &[SocketAddr],
        ) -> Result<HttpBrokerResponse, SdkError> {
            Err(SdkError::CapabilityDenied(
                "simulated collector rejection".to_owned(),
            ))
        }
    }

    let clock = Arc::new(FixedClock::new(1_700_000_020_000));
    let mut env = BTreeMap::new();
    env.insert(
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT".to_owned(),
        "https://otel.example.com/v1/traces".to_owned(),
    );
    let config = OtlpConfig::from_env_map(&env, SsrfPolicy::strict()).unwrap();
    let observer = OtlpObserver::start_with_resolver(
        config,
        Arc::new(FailingBroker),
        collector_resolver(),
        clock,
        OverflowPolicy::DropOldest,
    )
    .unwrap();

    for seq in 0_u64..3 {
        let span = GenAiSpanBuilder::for_operation(
            GenAiOperation::ExecuteTool,
            derive_trace_id(SessionId::new(404)),
            derive_span_id(SessionId::new(404), seq, "fail"),
        )
        .build();
        assert!(matches!(
            observer.record_span(span),
            ObserveOutcome::Enqueued { admitted: 1 }
        ));
    }

    let flushed = observer.flush(Duration::from_secs(2)).await.unwrap();
    assert_eq!(flushed.exported_spans, 0);
    assert_eq!(flushed.dropped_transport_error, 3);
    assert!(flushed.export_requests_failed >= 1);
    let _ = observer.shutdown().await;
}

#[test]
fn redactor_scrubs_arbitrary_url_userinfo_ansi_csi_boundaries_and_rfc6750_tilde_tokens() {
    let redactor = OtlpRedactor::new();

    // 1. Arbitrary RFC 3986 schemes, `@` inside password (`rfind('@')`), and single-token userinfo,
    //    while preserving plain emails and `@` in paths/queries.
    let url_input = concat!(
        "db=postgres://admin:p@ssword@db.example.com:5432/app ",
        "cache=redis://:redispass99@cache.example.com:6379/0 ",
        "mongo=mongodb+srv://svc:m@ng@pass@cluster.example.net/db ",
        "git=https://token_only_9988@git.example.com/org/repo.git ",
        "amqp=amqp://guest:mqpass@mq.example.com/vhost ",
        "email=dev@example.com ",
        "profile=https://example.com/users/@alice?ref=bob@org.test"
    );
    let url_out = redactor.redact_str(url_input).unwrap();
    for secret in [
        "p@ssword",
        "ssword@",
        "redispass99",
        "m@ng@pass",
        "token_only_9988",
        "mqpass",
    ] {
        assert!(
            !url_out.value.contains(secret),
            "URL redaction leaked `{secret}` in `{}`",
            url_out.value
        );
    }
    assert!(url_out.value.contains("email=dev@example.com"));
    assert!(
        url_out
            .value
            .contains("https://example.com/users/@alice?ref=bob@org.test")
    );

    // 2. ANSI CSI sequences immediately preceding secrets MUST act as valid word boundaries.
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let ansi_input = format!(
        "\x1b[31mBearer ansi_bearer_tok_123\x1b[0m \x1b[1;31msk-ant-api03-ansisecret123456\x1b[0m \x1b[31m{jwt}\x1b[0m \x1b[31mpassword=hunter2ansi\x1b[0m \x1b[32mhttps://u:ansipass@host.example.com/v1\x1b[0m"
    );
    let ansi_out = redactor.redact_str(&ansi_input).unwrap();
    for secret in [
        "ansi_bearer_tok_123",
        "sk-ant-api03-ansisecret123456",
        jwt,
        "hunter2ansi",
        "ansipass",
    ] {
        assert!(
            !ansi_out.value.contains(secret),
            "ANSI-prefixed redaction leaked `{secret}` in `{}`",
            ansi_out.value
        );
    }

    // 3. RFC 6750 `b64token` `'~'` character must be captured completely without truncation.
    let tilde_out = redactor
        .redact_str("Authorization header: Bearer tok~12345678~secretTail done")
        .unwrap();
    assert!(!tilde_out.value.contains("tok~12345678"));
    assert!(!tilde_out.value.contains("secretTail"));
    assert!(tilde_out.value.contains("Bearer [REDACTED] done"));
}

#[tokio::test]
async fn observe_non_blocking_reports_overflow_and_log_filter_accurately_when_metrics_enabled() {
    let broker = Arc::new(MockOtlpCollectorBroker::immediate());
    let clock = Arc::new(FixedClock::new(1_700_000_030_000));

    // 1. All 3 signals enabled (`for_base_endpoint`), queue_capacity=0 + DropNewest:
    //    a plain message with NO metric fields MUST return DroppedOverflow (never Enqueued { admitted: 0 }).
    let overflow_cfg =
        OtlpConfig::for_base_endpoint("https://otel.example.com", SsrfPolicy::strict())
            .unwrap()
            .with_queue_capacity(0);
    let overflow_observer = OtlpObserver::start_with_resolver(
        overflow_cfg,
        Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>,
        collector_resolver(),
        Arc::clone(&clock) as Arc<_>,
        OverflowPolicy::DropNewest,
    )
    .unwrap();

    let plain_event = TrajectoryEvent {
        event_id: 1,
        session_id: SessionId::new(77),
        turn_id: None,
        category: "user_message".to_owned(),
        redacted_payload_json: serde_json::json!({ "text": "hello world" }),
        timestamp_unix_ms: 1_700_000_030_000,
    };
    assert_eq!(
        overflow_observer.observe_non_blocking(&plain_event),
        ObserveOutcome::DroppedOverflow
    );
    let _ = overflow_observer.shutdown().await;

    // 2. Metrics + logs enabled (`OTEL_TRACES_EXPORTER=none`, `OTEL_LOG_LEVEL=warn`):
    //    a plain INFO message with NO metric fields MUST return FilteredByLogLevel.
    let mut env = BTreeMap::new();
    env.insert(
        "OTEL_EXPORTER_OTLP_ENDPOINT".to_owned(),
        "https://otel.example.com".to_owned(),
    );
    env.insert("OTEL_TRACES_EXPORTER".to_owned(), "none".to_owned());
    env.insert("OTEL_LOG_LEVEL".to_owned(), "warn".to_owned());
    let filtered_cfg = OtlpConfig::from_env_map(&env, SsrfPolicy::strict()).unwrap();
    let filtered_observer = OtlpObserver::start_with_resolver(
        filtered_cfg,
        broker as Arc<dyn HttpCredentialBroker>,
        collector_resolver(),
        clock,
        OverflowPolicy::DropNewest,
    )
    .unwrap();

    assert_eq!(
        filtered_observer.observe_non_blocking(&plain_event),
        ObserveOutcome::FilteredByLogLevel
    );

    // An event WITH metric fields genuinely records a metric and returns Enqueued { admitted: 1 }.
    let metric_event = TrajectoryEvent {
        event_id: 2,
        session_id: SessionId::new(77),
        turn_id: None,
        category: "chat".to_owned(),
        redacted_payload_json: serde_json::json!({
            "provider": "openai",
            "model": "gpt-5",
            "usage": { "input_tokens": 100, "output_tokens": 25 }
        }),
        timestamp_unix_ms: 1_700_000_031_000,
    };
    assert_eq!(
        filtered_observer.observe_non_blocking(&metric_event),
        ObserveOutcome::Enqueued { admitted: 1 }
    );
    let _ = filtered_observer.shutdown().await;
}
