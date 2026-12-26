# oms-observer-otlp

Opt-in pure-Rust OpenTelemetry (OTLP/HTTP protobuf) trajectory observer for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Overview

- **`OtlpObserver`**: implements `oms_sdk::TrajectoryObserver` strictly isolated from retrieval memory (`R12`), backed by a bounded non-blocking in-memory queue with explicit `AtomicU64` loss accounting (`OtlpMetrics`) and a hard **750 ms** shutdown flush deadline (`CS-37`).
- **`OtlpConfig`**: resolves standard `OTEL_EXPORTER_OTLP_*`, `OTEL_SDK_DISABLED`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER`, `OTEL_LOGS_EXPORTER`, and `OTEL_LOG_LEVEL` settings. Supports only `http/protobuf` (failing closed on `grpc` or `http/json`).
- **`OtlpProtobufEncoder`**: minimal pure-Rust (`#![forbid(unsafe_code)]`) OTLP v1 protobuf wire encoder and roundtrip decoder for `ExportTraceServiceRequest`, `ExportMetricsServiceRequest`, and `ExportLogsServiceRequest` with zero heavyweight gRPC or codegen bloat.
- **`GenAiSpanBuilder`**: builds OpenTelemetry `gen_ai.*` semantic-convention spans for agent runs (`invoke_agent`), LLM chat calls (`chat`), and tool executions (`execute_tool`), capturing model, provider, token usage, latency, finish reasons, cost hints, and tool status.
- **Security Boundaries**:
  - **HTTPS-only & SSRF Guard**: enforces `https://` by default with full IPv4/IPv6/Teredo/NAT64/6to4/CGNAT/ULA/link-local/metadata validation. An explicit test-only loopback opt-in permits direct loopback targets (`127.0.0.0/8`, `::1`, `localhost`) while still rejecting any non-loopback domain that resolves to loopback.
  - **DNS-Pinned Brokered HTTP**: dispatches exclusively via `oms_sdk::HttpCredentialBroker::execute_http_pinned` with `RedirectPolicy::DenyAll` and fails closed if pinning is unsupported (never falling back to unpinned `execute_http`).
  - **Opaque Credentials**: authentication headers are bound via opaque `SecretHandleId` injected at the broker boundary (`R19`, `B5`); raw authorization headers in `OTEL_EXPORTER_OTLP*_HEADERS` are rejected fail-closed.
  - **Mandatory Pre-Egress Redaction**: every span, metric, log record, attribute, resource, and collector error payload passes through `oms-redaction-kernel` prior to protobuf encoding and egress (`CS-55`), scrubbing caller-registered literals, PEM private key blocks, JWTs, `Bearer`/`Basic` credentials, sensitive JSON/KV assignments, and provider token prefixes.

## Loss Accounting

Every dropped record increments a dedicated `AtomicU64` counter in `OtlpMetrics` (inspectable via `OtlpObserver::metrics_snapshot` and returned by `OtlpObserver::shutdown`):

| Counter | Cause |
| --- | --- |
| `dropped_overflow` | The bounded in-memory queue reached capacity |
| `dropped_closed` | Observed after shutdown began |
| `dropped_shutdown_deadline` | Pending or in-flight when the 750 ms shutdown flush deadline expired |
| `dropped_transport_error` | Collector rejected or failed delivery |
| `dropped_encoding_error` | Pre-egress redaction or protobuf encoding failed closed |
| `dropped_disabled` | Observed while OTLP export was disabled (`OTEL_SDK_DISABLED=true` or no active signal) |

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-engine` next to this repo.

```bash
cargo test --workspace --all-features
```

## License

[MIT](LICENSE)
