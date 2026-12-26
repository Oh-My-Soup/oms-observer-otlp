//! Behavior-named tests for `OtlpConfig` (`OTEL_*` parsing), full IPv4/IPv6 SSRF validation,
//! non-loopback domain loopback-resolution blocking, DNS pinning, and brokered `SecretHandleId`
//! transport enforcement.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy, SecretHandleId, SessionId,
};
use oms_observer_otlp::{
    BrokerFencingEpochs, ExportTraceRequest, GenAiOperation, GenAiSpanBuilder,
    OTLP_PROTOBUF_CONTENT_TYPE, OtlpAuthBinding, OtlpConfig, OtlpError, OtlpHttpTransport,
    OtlpInstrumentationScope, OtlpLogLevel, OtlpProtobufEncoder, OtlpResource, OtlpResourceSpans,
    OtlpScopeSpans, OtlpSignal, OtlpSignalConfig, SsrfGuard, SsrfPolicy, SsrfViolationKind,
    StaticDnsResolver, derive_span_id, derive_trace_id, validate_ip,
};
use oms_sdk::{HttpCredentialBroker, SdkError};

/// Broker that implements ONLY unpinned `execute_http` (relying on default fail-closed
/// `execute_http_pinned`) to verify transport NEVER falls back to unpinned DNS.
#[derive(Debug, Default)]
struct UnpinnedOnlyBroker {
    unpinned_calls: AtomicUsize,
}

#[async_trait]
impl HttpCredentialBroker for UnpinnedOnlyBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: Vec::new(),
            final_url: "https://collector.example.com/v1/traces".to_owned(),
            redirect_count: 0,
        })
    }
}

#[derive(Debug)]
struct CapturedPinnedCall {
    request: HttpBrokerRequest,
    pinned_addrs: Vec<SocketAddr>,
}

/// Pinning-capable mock broker that fails hard if unpinned `execute_http` is ever invoked.
#[derive(Debug)]
struct RecordingPinnedBroker {
    status: u16,
    response_body: Vec<u8>,
    redirect_count: u8,
    unpinned_calls: AtomicUsize,
    pinned_calls: Mutex<Vec<CapturedPinnedCall>>,
}

impl RecordingPinnedBroker {
    fn ok() -> Self {
        Self {
            status: 200,
            response_body: Vec::new(),
            redirect_count: 0,
            unpinned_calls: AtomicUsize::new(0),
            pinned_calls: Mutex::new(Vec::new()),
        }
    }

    fn with_status_and_body(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            response_body: body.into(),
            redirect_count: 0,
            unpinned_calls: AtomicUsize::new(0),
            pinned_calls: Mutex::new(Vec::new()),
        }
    }

    fn with_redirect_count(mut self, redirect_count: u8) -> Self {
        self.redirect_count = redirect_count;
        self
    }
}

#[async_trait]
impl HttpCredentialBroker for RecordingPinnedBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Err(SdkError::CapabilityDenied(
            "unpinned execute_http must never be called".to_owned(),
        ))
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        assert!(!pinned_addrs.is_empty(), "pinned_addrs must not be empty");
        let final_url = req.url.clone();
        self.pinned_calls.lock().unwrap().push(CapturedPinnedCall {
            request: req,
            pinned_addrs: pinned_addrs.to_vec(),
        });
        Ok(HttpBrokerResponse {
            status: self.status,
            headers: BTreeMap::new(),
            body: self.response_body.clone(),
            final_url,
            redirect_count: self.redirect_count,
        })
    }
}

#[derive(Debug)]
struct LeakyErrorBroker;

#[async_trait]
impl HttpCredentialBroker for LeakyErrorBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        Err(SdkError::CapabilityDenied("unpinned forbidden".to_owned()))
    }

    async fn execute_http_pinned(
        &self,
        _req: HttpBrokerRequest,
        _pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "broker failure \x1b[31mBearer leaked-broker-tok-999\x1b[0m \u{202E}end".to_owned(),
        ))
    }
}

fn sample_trace_request() -> ExportTraceRequest {
    let span = GenAiSpanBuilder::for_operation(
        GenAiOperation::Chat,
        derive_trace_id(SessionId::new(1)),
        derive_span_id(SessionId::new(1), 1, "sample"),
    )
    .with_provider("openai")
    .with_request_model("gpt-5")
    .build();
    ExportTraceRequest {
        resource_spans: vec![OtlpResourceSpans {
            resource: OtlpResource::default(),
            scope_spans: vec![OtlpScopeSpans {
                scope: OtlpInstrumentationScope::default(),
                spans: vec![span],
            }],
        }],
    }
}

#[test]
fn otlp_config_parses_standard_otel_env_and_rejects_unsupported_protocols_and_raw_auth_headers() {
    let mut env = BTreeMap::new();
    env.insert(
        "OTEL_EXPORTER_OTLP_ENDPOINT".to_owned(),
        "https://otel.example.com/ingest/".to_owned(),
    );
    env.insert(
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT".to_owned(),
        "https://traces.example.com/custom-trace-path".to_owned(),
    );
    env.insert(
        "OTEL_RESOURCE_ATTRIBUTES".to_owned(),
        "service.name=ignored-fallback,deployment.env=prod%20eu,owner=team%40example.com"
            .to_owned(),
    );
    env.insert("OTEL_SERVICE_NAME".to_owned(), "oms-agent".to_owned());
    env.insert(
        "OTEL_EXPORTER_OTLP_HEADERS".to_owned(),
        "x-tenant=common%20acme,x-region=eu-west".to_owned(),
    );
    env.insert(
        "OTEL_EXPORTER_OTLP_TRACES_HEADERS".to_owned(),
        "x-tenant=traces-override".to_owned(),
    );
    env.insert("OTEL_LOGS_EXPORTER".to_owned(), "none".to_owned());
    env.insert("OTEL_LOG_LEVEL".to_owned(), "warn".to_owned());

    let cfg = OtlpConfig::from_env_map(&env, SsrfPolicy::strict()).unwrap();
    assert!(cfg.is_enabled());
    assert_eq!(cfg.service_name, "oms-agent");
    assert_eq!(
        cfg.resource_attributes
            .get("service.name")
            .map(String::as_str),
        Some("oms-agent")
    );
    assert_eq!(
        cfg.resource_attributes
            .get("deployment.env")
            .map(String::as_str),
        Some("prod eu")
    );
    assert_eq!(
        cfg.resource_attributes.get("owner").map(String::as_str),
        Some("team@example.com")
    );
    assert_eq!(cfg.log_level, OtlpLogLevel::Warn);

    let traces = cfg.traces.as_ref().unwrap();
    assert_eq!(
        traces.endpoint.as_str(),
        "https://traces.example.com/custom-trace-path"
    );
    assert_eq!(
        traces.headers.get("x-tenant").map(String::as_str),
        Some("traces-override")
    );
    assert_eq!(
        traces.headers.get("x-region").map(String::as_str),
        Some("eu-west")
    );

    let metrics = cfg.metrics.as_ref().unwrap();
    assert_eq!(
        metrics.endpoint.as_str(),
        "https://otel.example.com/ingest/v1/metrics"
    );
    assert_eq!(
        metrics.headers.get("x-tenant").map(String::as_str),
        Some("common acme")
    );
    assert!(cfg.logs.is_none());

    // OTEL_SDK_DISABLED=true overrides everything.
    let mut disabled_env = env.clone();
    disabled_env.insert("OTEL_SDK_DISABLED".to_owned(), "true".to_owned());
    let disabled_cfg = OtlpConfig::from_env_map(&disabled_env, SsrfPolicy::strict()).unwrap();
    assert!(!disabled_cfg.is_enabled());
    assert!(disabled_cfg.traces.is_none());
    assert!(disabled_cfg.metrics.is_none());

    // Non-http/protobuf protocols fail closed.
    for rejected_proto in ["grpc", "http/json", "grpc/protobuf"] {
        let mut proto_env = env.clone();
        proto_env.insert(
            "OTEL_EXPORTER_OTLP_PROTOCOL".to_owned(),
            rejected_proto.to_owned(),
        );
        let err = OtlpConfig::from_env_map(&proto_env, SsrfPolicy::strict()).unwrap_err();
        assert!(matches!(
            err,
            OtlpError::UnsupportedProtocol {
                signal: OtlpSignal::Traces,
                ..
            }
        ));
    }

    // Raw auth headers and raw embedded credentials in OTEL_EXPORTER_OTLP_HEADERS are rejected fail-closed (`R19`, `B5`).
    for raw_header in [
        "authorization=Bearer%20secret-value",
        "proxy-authorization=Basic%20dXNlcjpwYXNz",
        "x-api-key=raw-key-12345678",
        "dd-api-key=raw-dd-key-1234",
        "x-custom=Bearer%20sk-ant-api03-1234567890",
    ] {
        let mut auth_env = env.clone();
        auth_env.insert(
            "OTEL_EXPORTER_OTLP_HEADERS".to_owned(),
            raw_header.to_owned(),
        );
        let err = OtlpConfig::from_env_map(&auth_env, SsrfPolicy::strict()).unwrap_err();
        assert!(
            matches!(err, OtlpError::InvalidConfig(_)),
            "expected InvalidConfig for `{raw_header}`, got {err:?}"
        );
    }

    // Timeout validation: 0 fails closed; oversized values clamp to HARD_MAX_EXPORT_TIMEOUT_MS.
    let mut zero_timeout = env.clone();
    zero_timeout.insert("OTEL_EXPORTER_OTLP_TIMEOUT".to_owned(), "0".to_owned());
    assert!(matches!(
        OtlpConfig::from_env_map(&zero_timeout, SsrfPolicy::strict()),
        Err(OtlpError::InvalidConfig(_))
    ));

    let mut huge_timeout = env.clone();
    huge_timeout.insert("OTEL_EXPORTER_OTLP_TIMEOUT".to_owned(), "999999".to_owned());
    let clamped_cfg = OtlpConfig::from_env_map(&huge_timeout, SsrfPolicy::strict()).unwrap();
    assert_eq!(
        clamped_cfg.traces.as_ref().unwrap().timeout_ms,
        oms_observer_otlp::HARD_MAX_EXPORT_TIMEOUT_MS
    );

    // Non-OTLP exporter selection disables the signal without error.
    let mut non_otlp_env = env;
    non_otlp_env.insert("OTEL_TRACES_EXPORTER".to_owned(), "console".to_owned());
    let non_otlp_cfg = OtlpConfig::from_env_map(&non_otlp_env, SsrfPolicy::strict()).unwrap();
    assert!(non_otlp_cfg.traces.is_none());
    assert!(non_otlp_cfg.metrics.is_some());
}

#[test]
fn ssrf_guard_blocks_all_private_loopback_metadata_cgnat_ula_and_ipv6_tunnel_bypasses() {
    let strict = SsrfPolicy::strict();
    let guard = SsrfGuard::new(strict);

    // Disallowed schemes, userinfo, fragment, port 0, metadata hostnames.
    for blocked_url in [
        "http://collector.example.com/v1/traces",
        "http://127.0.0.1:4318/v1/traces",
        "https://127.0.0.1:4318/v1/traces",
        "https://[::1]:4318/v1/traces",
        "https://localhost:4318/v1/traces",
        "https://sub.localhost/v1/traces",
        "https://2130706433/v1/traces",
        "https://0x7f000001/v1/traces",
        "https://user:pass@collector.example.com/v1/traces",
        "https://collector.example.com/v1/traces#secret",
        "https://collector.example.com:0/v1/traces",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.aws.cloud/latest/meta-data/",
        "https://metadata.example.com/v1/traces",
        "https://instance-data.ec2.internal/latest/meta-data/",
        "https://collector.internal/v1/traces",
        "https://collector.local/v1/traces",
        "https://collector:4318/v1/traces",
        "https://redis/v1/traces",
        "https://kubernetes/v1/traces",
        "https://1.0.0.127.in-addr.arpa/v1/traces",
        "https://service.arpa/v1/traces",
        "ftp://collector.example.com/v1/traces",
    ] {
        assert!(
            guard.validate_url_syntax(blocked_url).is_err(),
            "URL `{blocked_url}` should have been blocked by strict SsrfPolicy"
        );
    }

    // Comprehensive IPv4 and IPv6 classification matrix.
    let blocked_ips: &[(&str, SsrfViolationKind)] = &[
        ("0.0.0.0", SsrfViolationKind::UnspecifiedAddress),
        ("0.1.2.3", SsrfViolationKind::UnspecifiedAddress),
        ("127.0.0.1", SsrfViolationKind::LoopbackAddress),
        ("127.255.255.254", SsrfViolationKind::LoopbackAddress),
        ("10.0.0.1", SsrfViolationKind::PrivateAddress),
        ("172.16.0.1", SsrfViolationKind::PrivateAddress),
        ("192.168.1.10", SsrfViolationKind::PrivateAddress),
        ("169.254.169.254", SsrfViolationKind::LinkLocalOrMetadata),
        ("100.64.0.1", SsrfViolationKind::CgnatAddress),
        ("100.100.100.200", SsrfViolationKind::CgnatAddress),
        ("224.0.0.1", SsrfViolationKind::MulticastAddress),
        ("192.0.2.1", SsrfViolationKind::ReservedAddress),
        ("198.18.0.1", SsrfViolationKind::ReservedAddress),
        ("192.88.99.1", SsrfViolationKind::ReservedAddress),
        ("240.0.0.1", SsrfViolationKind::ReservedAddress),
        ("255.255.255.255", SsrfViolationKind::ReservedAddress),
        ("::", SsrfViolationKind::UnspecifiedAddress),
        ("::1", SsrfViolationKind::LoopbackAddress),
        ("::ffff:127.0.0.1", SsrfViolationKind::Ipv4MappedIpv6Bypass),
        (
            "::ffff:169.254.169.254",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        ("::ffff:10.0.0.1", SsrfViolationKind::Ipv4MappedIpv6Bypass),
        (
            "::ffff:0:127.0.0.1",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        ("::127.0.0.1", SsrfViolationKind::Ipv4MappedIpv6Bypass),
        (
            "64:ff9b::127.0.0.1",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "64:ff9b::169.254.169.254",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "64:ff9b:1::93.184.216.34",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        // 6to4 embedding 127.0.0.1 (`7f00:0001`) and 169.254.169.254 (`a9fe:a9fe`)
        ("2002:7f00:0001::1", SsrfViolationKind::Ipv4MappedIpv6Bypass),
        ("2002:a9fe:a9fe::1", SsrfViolationKind::Ipv4MappedIpv6Bypass),
        // Teredo (`2001:0000::/32`) with inverted 127.0.0.1 (`80ff:fffe`) and inverted 169.254.169.254 (`5601:5601`)
        (
            "2001:0000:4136:e378:8000:63bf:80ff:fffe",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "2001:0000:4136:e378:8000:63bf:5601:5601",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        ("fc00::1", SsrfViolationKind::PrivateAddress),
        ("fd12:3456:789a::1", SsrfViolationKind::PrivateAddress),
        ("fe80::1", SsrfViolationKind::LinkLocalOrMetadata),
        ("fec0::1", SsrfViolationKind::PrivateAddress),
        ("ff02::1", SsrfViolationKind::MulticastAddress),
        ("2001:db8::1", SsrfViolationKind::ReservedAddress),
        ("3fff::1", SsrfViolationKind::ReservedAddress),
        ("100::1", SsrfViolationKind::ReservedAddress),
    ];

    for &(ip_str, expected_kind) in blocked_ips {
        let ip_addr: IpAddr = ip_str.parse().unwrap();
        let err = validate_ip(ip_addr, &strict).unwrap_err();
        assert!(
            matches!(err, OtlpError::SsrfBlocked { kind, .. } if kind == expected_kind),
            "IP `{ip_str}` expected {expected_kind:?}, got {err:?}"
        );
    }

    // Legitimate global unicast IPv4 and IPv6 addresses pass.
    for allowed_ip in [
        "93.184.216.34",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
    ] {
        let ip_addr: IpAddr = allowed_ip.parse().unwrap();
        assert!(
            validate_ip(ip_addr, &strict).is_ok(),
            "public IP `{allowed_ip}` should be allowed"
        );
    }
}

#[tokio::test]
async fn non_loopback_domain_resolving_to_loopback_is_blocked_even_under_loopback_override() {
    let loopback_policy = SsrfPolicy::loopback_for_tests();
    let resolver = Arc::new(
        StaticDnsResolver::new()
            .with_record("localhost", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            .with_record(
                "evil-rebind.example.com",
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            )
            .with_record("evil-v6.example.com", vec![IpAddr::V6(Ipv6Addr::LOCALHOST)])
            .with_record(
                "mixed.example.com",
                vec![
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                ],
            ),
    );
    let guard = SsrfGuard::with_resolver(loopback_policy, resolver);

    // Direct loopback targets succeed under explicit test loopback opt-in.
    for direct in [
        "http://127.0.0.1:4318/v1/traces",
        "http://[::1]:4318/v1/traces",
        "http://localhost:4318/v1/traces",
    ] {
        let parsed = guard.validate_url_syntax(direct).unwrap();
        let endpoint = guard.validate_and_resolve(&parsed).await.unwrap();
        assert_ne!(endpoint.pinned_addrs.len(), 0);
    }

    // Plaintext http:// to a non-loopback domain is STILL blocked under loopback override.
    assert!(matches!(
        guard.validate_url_syntax("http://evil-rebind.example.com/v1/traces"),
        Err(OtlpError::SsrfBlocked {
            kind: SsrfViolationKind::DisallowedScheme,
            ..
        })
    ));

    // Non-loopback domains resolving to 127.0.0.1, ::1, or mixed public+loopback are BLOCKED!
    for rebind_url in [
        "https://evil-rebind.example.com/v1/traces",
        "https://evil-v6.example.com/v1/traces",
        "https://mixed.example.com/v1/traces",
    ] {
        let parsed = guard.validate_url_syntax(rebind_url).unwrap();
        let err = guard.validate_and_resolve(&parsed).await.unwrap_err();
        assert!(
            matches!(
                err,
                OtlpError::SsrfBlocked {
                    kind: SsrfViolationKind::LoopbackAddress,
                    ..
                }
            ),
            "rebind `{rebind_url}` must fail with LoopbackAddress, got {err:?}"
        );
    }

    // Tunnelled loopback bypasses remain blocked even under loopback override.
    for bypass in [
        "::ffff:127.0.0.1",
        "64:ff9b::127.0.0.1",
        "2002:7f00:0001::1",
        "2001:0000:4136:e378:8000:63bf:80ff:fffe",
    ] {
        let ip_addr: IpAddr = bypass.parse().unwrap();
        assert!(
            matches!(
                validate_ip(ip_addr, &loopback_policy),
                Err(OtlpError::SsrfBlocked {
                    kind: SsrfViolationKind::Ipv4MappedIpv6Bypass,
                    ..
                })
            ),
            "bypass `{bypass}` must remain blocked under loopback_for_tests"
        );
    }
}

#[tokio::test]
async fn transport_fails_closed_without_execute_http_pinned_and_pins_resolved_addrs_with_secret_handle()
 {
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let resolver =
        Arc::new(StaticDnsResolver::new().with_record("collector.example.com", vec![public_ip]));
    let signal_cfg = OtlpSignalConfig::new(
        OtlpSignal::Traces,
        "https://collector.example.com:4318/v1/traces",
        SsrfPolicy::strict(),
    )
    .unwrap()
    .with_header("x-tenant", "acme")
    .unwrap()
    .with_auth(OtlpAuthBinding::bearer(
        SecretHandleId::new("secret:otlp-prod-token").unwrap(),
    ));

    // 1. Broker without execute_http_pinned MUST fail closed and NEVER hit execute_http.
    let unpinned_broker = Arc::new(UnpinnedOnlyBroker::default());
    let unpinned_transport = OtlpHttpTransport::new(
        Arc::clone(&unpinned_broker) as Arc<dyn HttpCredentialBroker>,
        SsrfGuard::with_resolver(SsrfPolicy::strict(), Arc::clone(&resolver) as Arc<_>),
        OtlpProtobufEncoder::default(),
        BrokerFencingEpochs::default(),
        65_536,
    );
    let denied_err = unpinned_transport
        .export_traces(&signal_cfg, &sample_trace_request())
        .await
        .unwrap_err();
    assert!(matches!(denied_err, OtlpError::TransportDenied(_)));
    assert_eq!(unpinned_broker.unpinned_calls.load(Ordering::SeqCst), 0);

    // 2. Pinning-capable broker receives exact pinned SocketAddr, DenyAll redirects,
    //    application/x-protobuf content-type, and opaque SecretHandleId (zero raw auth header).
    let pinned_broker = Arc::new(RecordingPinnedBroker::ok());
    let pinned_transport = OtlpHttpTransport::new(
        Arc::clone(&pinned_broker) as Arc<dyn HttpCredentialBroker>,
        SsrfGuard::with_resolver(SsrfPolicy::strict(), Arc::clone(&resolver) as Arc<_>),
        OtlpProtobufEncoder::default(),
        BrokerFencingEpochs::default(),
        65_536,
    );
    let outcome = pinned_transport
        .export_traces(&signal_cfg, &sample_trace_request())
        .await
        .unwrap();
    assert_eq!(outcome.status, 200);
    assert_eq!(outcome.pinned_addr_count, 1);
    assert_eq!(pinned_broker.unpinned_calls.load(Ordering::SeqCst), 0);

    {
        let captured = pinned_broker.pinned_calls.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let call = &captured[0];
        assert_eq!(call.pinned_addrs, vec![SocketAddr::new(public_ip, 4318)]);
        assert_eq!(call.request.redirect_policy, RedirectPolicy::DenyAll);
        assert_eq!(
            call.request.headers.get("content-type").map(String::as_str),
            Some(OTLP_PROTOBUF_CONTENT_TYPE)
        );
        assert_eq!(
            call.request.headers.get("x-tenant").map(String::as_str),
            Some("acme")
        );
        assert!(!call.request.headers.contains_key("authorization"));
        assert_eq!(
            call.request
                .secret_handle
                .as_ref()
                .map(SecretHandleId::as_str),
            Some("secret:otlp-prod-token")
        );
        assert_eq!(
            call.request.credential_header.as_deref(),
            Some("authorization")
        );
        assert_eq!(call.request.credential_prefix.as_deref(), Some("Bearer "));
    }

    // 3. Unexpected redirect under RedirectPolicy::DenyAll fails closed.
    let redirect_broker = Arc::new(RecordingPinnedBroker::ok().with_redirect_count(1));
    let redirect_transport = OtlpHttpTransport::new(
        redirect_broker as Arc<dyn HttpCredentialBroker>,
        SsrfGuard::with_resolver(SsrfPolicy::strict(), Arc::clone(&resolver) as Arc<_>),
        OtlpProtobufEncoder::default(),
        BrokerFencingEpochs::default(),
        65_536,
    );
    let redirect_err = redirect_transport
        .export_traces(&signal_cfg, &sample_trace_request())
        .await
        .unwrap_err();
    assert!(matches!(redirect_err, OtlpError::TransportDenied(_)));

    // 4. Collector 500 error body containing a secret is redacted before surfacing in OtlpError.
    let error_broker = Arc::new(RecordingPinnedBroker::with_status_and_body(
        500,
        "upstream failed with \x1b[31mBearer top-secret-collector-jwt-12345\x1b[0m \u{202E} and sk-ant-secret9876543210",
    ));
    let error_transport = OtlpHttpTransport::new(
        error_broker as Arc<dyn HttpCredentialBroker>,
        SsrfGuard::with_resolver(SsrfPolicy::strict(), Arc::clone(&resolver) as Arc<_>),
        OtlpProtobufEncoder::default(),
        BrokerFencingEpochs::default(),
        65_536,
    );
    let err = error_transport
        .export_traces(&signal_cfg, &sample_trace_request())
        .await
        .unwrap_err();
    match err {
        OtlpError::TransportFailed { status, detail } => {
            assert_eq!(status, 500);
            assert!(!detail.contains("top-secret-collector-jwt-12345"));
            assert!(!detail.contains("sk-ant-secret9876543210"));
            assert!(!detail.contains('\x1b'));
            assert!(!detail.contains('\u{202E}'));
            assert!(detail.contains("[REDACTED]"));
        }
        other => panic!("expected TransportFailed, got {other:?}"),
    }

    // 5. Direct 3xx redirect statuses (with redirect_count == 0) fail closed with TransportDenied.
    for status in [301_u16, 302, 303, 307, 308] {
        let broker_3xx = Arc::new(RecordingPinnedBroker::with_status_and_body(status, "moved"));
        let transport_3xx = OtlpHttpTransport::new(
            broker_3xx as Arc<dyn HttpCredentialBroker>,
            SsrfGuard::with_resolver(SsrfPolicy::strict(), Arc::clone(&resolver) as Arc<_>),
            OtlpProtobufEncoder::default(),
            BrokerFencingEpochs::default(),
            65_536,
        );
        let redir_err = transport_3xx
            .export_traces(&signal_cfg, &sample_trace_request())
            .await
            .unwrap_err();
        assert!(
            matches!(redir_err, OtlpError::TransportDenied(_)),
            "status {status} must fail with TransportDenied, got {redir_err:?}"
        );
    }

    // 6. Multi-byte UTF-8 collector error body exceeding 512 bytes truncates on char boundary and
    //    scrubs secrets + terminal escapes; broker errors are also scrubbed & sanitized.
    let utf8_body = format!(
        "{}\x1b]0;PWNED\x07 Bearer hidden-utf8-tok-9999",
        "\u{1F980}".repeat(200)
    );
    let utf8_broker = Arc::new(RecordingPinnedBroker::with_status_and_body(502, utf8_body));
    let utf8_transport = OtlpHttpTransport::new(
        utf8_broker as Arc<dyn HttpCredentialBroker>,
        SsrfGuard::with_resolver(SsrfPolicy::strict(), Arc::clone(&resolver) as Arc<_>),
        OtlpProtobufEncoder::default(),
        BrokerFencingEpochs::default(),
        65_536,
    );
    match utf8_transport
        .export_traces(&signal_cfg, &sample_trace_request())
        .await
        .unwrap_err()
    {
        OtlpError::TransportFailed {
            status: 502,
            detail,
        } => {
            assert!(detail.len() <= 512);
            assert!(!detail.contains('\x1b'));
            assert!(!detail.contains("PWNED"));
            assert!(!detail.contains("hidden-utf8-tok-9999"));
        }
        other => panic!("expected TransportFailed 502, got {other:?}"),
    }

    // 7. Broker errors carrying secrets or terminal escapes are scrubbed & sanitized before returning.
    let leaky_transport = OtlpHttpTransport::new(
        Arc::new(LeakyErrorBroker) as Arc<dyn HttpCredentialBroker>,
        SsrfGuard::with_resolver(SsrfPolicy::strict(), Arc::clone(&resolver) as Arc<_>),
        OtlpProtobufEncoder::default(),
        BrokerFencingEpochs::default(),
        65_536,
    );
    match leaky_transport
        .export_traces(&signal_cfg, &sample_trace_request())
        .await
        .unwrap_err()
    {
        OtlpError::TransportDenied(detail) => {
            assert!(!detail.contains("leaked-broker-tok-999"));
            assert!(!detail.contains('\x1b'));
            assert!(!detail.contains('\u{202E}'));
            assert!(detail.contains("[REDACTED]"));
        }
        other => panic!("expected TransportDenied, got {other:?}"),
    }

    // 8. Defense-in-depth header revalidation rejects post-parse mutations (CRLF, reserved headers,
    //    sensitive keys, and raw credentials embedded inside non-auth header values).
    let transport_check = OtlpHttpTransport::new(
        Arc::new(RecordingPinnedBroker::ok()) as Arc<dyn HttpCredentialBroker>,
        SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver),
        OtlpProtobufEncoder::default(),
        BrokerFencingEpochs::default(),
        65_536,
    );
    for (bad_key, bad_val) in [
        ("x-tenant", "acme\r\nX-Injected: evil"),
        ("host", "evil.example.com"),
        ("content-length", "0"),
        ("x-custom", "Bearer sk-ant-api03-embedded123456"),
    ] {
        let mut mutated = signal_cfg.clone();
        mutated
            .headers
            .insert(bad_key.to_owned(), bad_val.to_owned());
        let header_err = transport_check
            .export_traces(&mutated, &sample_trace_request())
            .await
            .unwrap_err();
        assert!(
            matches!(header_err, OtlpError::InvalidConfig(_)),
            "mutated header `{bad_key}: {bad_val}` must be rejected fail-closed, got {header_err:?}"
        );
    }

    // Single-label internal hostnames remain blocked even under explicit loopback_for_tests.
    let loopback_guard = SsrfGuard::new(SsrfPolicy::loopback_for_tests());
    for single_label in [
        "https://collector:4318/v1/traces",
        "https://redis/v1/traces",
        "https://kubernetes/v1/traces",
        "https://metadata.aws.cloud/v1/traces",
        "https://1.0.0.127.in-addr.arpa/v1/traces",
    ] {
        assert!(
            loopback_guard.validate_url_syntax(single_label).is_err(),
            "`{single_label}` must remain blocked even under loopback_for_tests"
        );
    }
}
