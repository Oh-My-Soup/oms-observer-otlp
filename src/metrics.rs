//! Atomic loss-accounting counters ([`OtlpMetrics`]) and bounded `GenAI` metric aggregation
//! ([`OtlpTelemetryAccumulator`]).
//!
//! Tracks every enqueued, exported, redacted, and dropped telemetry record via explicit
//! [`AtomicU64`] counters and aggregates OpenTelemetry `GenAI` histograms and monotonic counters
//! (`gen_ai.client.token.usage`, `pi.oms.agent.*`) with a strict series cardinality ceiling.

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

use oms_contracts::TrajectoryEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    genai::{
        GenAiAttr, GenAiTokenUsage, GenAiToolStatus, extract_str, extract_token_usage, extract_u64,
        u64_to_f64,
    },
    protobuf::{
        OtlpAggregationTemporality, OtlpHistogramDataPoint, OtlpKeyValue, OtlpMetric,
        OtlpMetricData, OtlpNumberDataPoint, OtlpNumberValue,
    },
};

/// Hard upper bound on distinct attribute series retained per accumulator (`CS-37`).
pub const MAX_METRIC_SERIES: usize = 4_096;

/// Standard histogram boundaries for `GenAI` token counts (`{token}`).
const TOKEN_HISTOGRAM_BOUNDS: &[f64] = &[
    16.0, 64.0, 256.0, 1_024.0, 4_096.0, 16_384.0, 65_536.0, 262_144.0,
];

/// Standard histogram boundaries for chat and tool latency (`ms`).
const LATENCY_MS_HISTOGRAM_BOUNDS: &[f64] = &[
    10.0, 50.0, 100.0, 250.0, 500.0, 1_000.0, 2_500.0, 5_000.0, 15_000.0, 60_000.0,
];

/// Explicit atomic loss-accounting and throughput counters for [`crate::OtlpObserver`].
///
/// Every dropped record increments exactly one `dropped_*` counter so telemetry loss is never
/// silent.
#[derive(Debug, Default)]
pub struct OtlpMetrics {
    /// Total records accepted into the bounded non-blocking queue.
    pub enqueued: AtomicU64,
    /// Total spans successfully delivered to the OTLP `/v1/traces` collector.
    pub exported_spans: AtomicU64,
    /// Total metric instruments successfully delivered to the OTLP `/v1/metrics` collector.
    pub exported_metrics: AtomicU64,
    /// Total log records successfully delivered to the OTLP `/v1/logs` collector.
    pub exported_logs: AtomicU64,
    /// Total OTLP/HTTP export requests returning HTTP 2xx.
    pub export_requests_ok: AtomicU64,
    /// Total OTLP/HTTP export requests failing due to transport, SSRF, or non-2xx errors.
    pub export_requests_failed: AtomicU64,
    /// Dropped because the bounded in-memory queue reached capacity.
    pub dropped_overflow: AtomicU64,
    /// Dropped because the observer was already closed or shutting down.
    pub dropped_closed: AtomicU64,
    /// Dropped because the hard 750 ms shutdown flush deadline expired while pending/in-flight.
    pub dropped_shutdown_deadline: AtomicU64,
    /// Dropped because OTLP/HTTP transport delivery failed.
    pub dropped_transport_error: AtomicU64,
    /// Dropped because pre-egress redaction or protobuf encoding failed closed.
    pub dropped_encoding_error: AtomicU64,
    /// Dropped because OTLP export was disabled (`OTEL_SDK_DISABLED=true` or no active signal).
    pub dropped_disabled: AtomicU64,
    /// Total pre-egress secret redactions applied via `oms-redaction-kernel`.
    pub redactions_applied: AtomicU64,
}

/// Point-in-time copyable snapshot of [`OtlpMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpMetricsSnapshot {
    /// Total records accepted into the bounded queue.
    pub enqueued: u64,
    /// Total spans exported.
    pub exported_spans: u64,
    /// Total metrics exported.
    pub exported_metrics: u64,
    /// Total logs exported.
    pub exported_logs: u64,
    /// Successful OTLP/HTTP requests.
    pub export_requests_ok: u64,
    /// Failed OTLP/HTTP requests.
    pub export_requests_failed: u64,
    /// Records dropped due to bounded queue overflow.
    pub dropped_overflow: u64,
    /// Records dropped after observer close/shutdown began.
    pub dropped_closed: u64,
    /// Records dropped when the hard 750 ms shutdown flush deadline elapsed.
    pub dropped_shutdown_deadline: u64,
    /// Records dropped due to transport failure.
    pub dropped_transport_error: u64,
    /// Records dropped due to redaction or encoding error.
    pub dropped_encoding_error: u64,
    /// Records skipped while disabled.
    pub dropped_disabled: u64,
    /// Pre-egress secret redactions applied.
    pub redactions_applied: u64,
}

impl OtlpMetricsSnapshot {
    /// Total dropped records across all loss causes (saturating addition).
    pub fn dropped_total(&self) -> u64 {
        [
            self.dropped_overflow,
            self.dropped_closed,
            self.dropped_shutdown_deadline,
            self.dropped_transport_error,
            self.dropped_encoding_error,
            self.dropped_disabled,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }
}

impl OtlpMetrics {
    /// Capture a consistent point-in-time [`OtlpMetricsSnapshot`].
    pub fn snapshot(&self) -> OtlpMetricsSnapshot {
        OtlpMetricsSnapshot {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            exported_spans: self.exported_spans.load(Ordering::Relaxed),
            exported_metrics: self.exported_metrics.load(Ordering::Relaxed),
            exported_logs: self.exported_logs.load(Ordering::Relaxed),
            export_requests_ok: self.export_requests_ok.load(Ordering::Relaxed),
            export_requests_failed: self.export_requests_failed.load(Ordering::Relaxed),
            dropped_overflow: self.dropped_overflow.load(Ordering::Relaxed),
            dropped_closed: self.dropped_closed.load(Ordering::Relaxed),
            dropped_shutdown_deadline: self.dropped_shutdown_deadline.load(Ordering::Relaxed),
            dropped_transport_error: self.dropped_transport_error.load(Ordering::Relaxed),
            dropped_encoding_error: self.dropped_encoding_error.load(Ordering::Relaxed),
            dropped_disabled: self.dropped_disabled.load(Ordering::Relaxed),
            redactions_applied: self.redactions_applied.load(Ordering::Relaxed),
        }
    }
}

/// Structured `GenAI` chat usage record ingested into [`OtlpTelemetryAccumulator`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatUsageRecord {
    /// `GenAI` operation name (e.g. `"chat"`).
    pub operation: String,
    /// Upstream provider label (e.g. `"anthropic"`).
    pub provider: String,
    /// Model identifier.
    pub model: String,
    /// Optional finish / stop reason.
    pub finish_reason: Option<String>,
    /// Token breakdown.
    pub usage: GenAiTokenUsage,
    /// Optional latency in milliseconds.
    pub latency_ms: Option<u64>,
    /// Optional provider-computed estimated USD cost.
    pub estimated_usd: Option<f64>,
}

/// Structured tool execution record ingested into [`OtlpTelemetryAccumulator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolExecutionRecord {
    /// Tool name.
    pub tool_name: String,
    /// Tool status (`ok`, `error`, `blocked`, etc.).
    pub status: GenAiToolStatus,
    /// Optional latency in milliseconds.
    pub latency_ms: Option<u64>,
}

/// Summary of a completed agent run ingested into [`OtlpTelemetryAccumulator`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSummaryRecord {
    /// Total loop steps completed.
    pub step_count: u64,
    /// Distinct model count used.
    pub models_used: u64,
    /// Distinct provider count used.
    pub providers_used: u64,
    /// Number of tools invoked.
    pub tools_invoked: u64,
    /// Error counts keyed by `error.type`.
    pub errors_by_type: BTreeMap<String, u64>,
}

type SeriesKey = Vec<(String, String)>;

#[derive(Debug, Clone)]
struct HistogramAccumulator {
    bounds: &'static [f64],
    bucket_counts: Vec<u64>,
    count: u64,
    sum: f64,
    min: f64,
    max: f64,
}

impl HistogramAccumulator {
    fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            bucket_counts: vec![0_u64; bounds.len().saturating_add(1)],
            count: 0,
            sum: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
        }
    }

    fn record(&mut self, value: f64) {
        if !value.is_finite() || value < 0.0 {
            return;
        }
        let bucket_idx = self
            .bounds
            .iter()
            .position(|&upper| value <= upper)
            .unwrap_or(self.bounds.len());
        if let Some(slot) = self.bucket_counts.get_mut(bucket_idx) {
            *slot = slot.saturating_add(1);
        }
        self.count = self.count.saturating_add(1);
        self.sum += value;
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
    }

    fn to_data_point(
        &self,
        start_ns: u64,
        time_ns: u64,
        series_key: &[(String, String)],
    ) -> OtlpHistogramDataPoint {
        OtlpHistogramDataPoint {
            start_time_unix_nano: start_ns,
            time_unix_nano: time_ns,
            count: self.count,
            sum: Some(self.sum),
            bucket_counts: self.bucket_counts.clone(),
            explicit_bounds: self.bounds.to_vec(),
            attributes: key_to_attributes(series_key),
            flags: 0,
            min: (self.count > 0).then_some(self.min),
            max: (self.count > 0).then_some(self.max),
        }
    }
}

/// Bounded in-memory OpenTelemetry `GenAI` metrics aggregator producing [`OtlpMetric`] batches.
#[derive(Debug)]
pub struct OtlpTelemetryAccumulator {
    start_time_unix_nano: u64,
    max_series: usize,
    token_usage: BTreeMap<SeriesKey, HistogramAccumulator>,
    chat_duration_ms: BTreeMap<SeriesKey, HistogramAccumulator>,
    tool_duration_ms: BTreeMap<SeriesKey, HistogramAccumulator>,
    chat_calls: BTreeMap<SeriesKey, u64>,
    tool_calls: BTreeMap<SeriesKey, u64>,
    chat_cost_usd: BTreeMap<SeriesKey, f64>,
    runs: u64,
    steps: u64,
    errors: BTreeMap<SeriesKey, u64>,
}

impl OtlpTelemetryAccumulator {
    /// Construct a fresh accumulator starting at `start_time_unix_nano`.
    pub const fn new(start_time_unix_nano: u64) -> Self {
        Self {
            start_time_unix_nano,
            max_series: MAX_METRIC_SERIES,
            token_usage: BTreeMap::new(),
            chat_duration_ms: BTreeMap::new(),
            tool_duration_ms: BTreeMap::new(),
            chat_calls: BTreeMap::new(),
            tool_calls: BTreeMap::new(),
            chat_cost_usd: BTreeMap::new(),
            runs: 0,
            steps: 0,
            errors: BTreeMap::new(),
        }
    }

    /// Returns `true` if there are any accumulated metrics awaiting export.
    pub fn has_pending(&self) -> bool {
        !self.token_usage.is_empty()
            || !self.chat_duration_ms.is_empty()
            || !self.tool_duration_ms.is_empty()
            || !self.chat_calls.is_empty()
            || !self.tool_calls.is_empty()
            || !self.chat_cost_usd.is_empty()
            || self.runs > 0
            || self.steps > 0
            || !self.errors.is_empty()
    }

    /// Record a `GenAI` chat usage observation.
    pub fn record_chat_usage(&mut self, record: &ChatUsageRecord) {
        let base_key = vec![
            (
                GenAiAttr::OPERATION_NAME.to_owned(),
                record.operation.clone(),
            ),
            (GenAiAttr::PROVIDER_NAME.to_owned(), record.provider.clone()),
            (GenAiAttr::REQUEST_MODEL.to_owned(), record.model.clone()),
        ];

        self.record_token_bucket(&base_key, "input", record.usage.input_tokens);
        self.record_token_bucket(&base_key, "output", record.usage.output_tokens);
        self.record_token_bucket(&base_key, "total", record.usage.total_tokens);
        self.record_token_bucket(
            &base_key,
            "cache_read_input",
            record.usage.cache_read_input_tokens,
        );
        self.record_token_bucket(
            &base_key,
            "cache_write_input",
            record.usage.cache_creation_input_tokens,
        );
        self.record_token_bucket(
            &base_key,
            "reasoning_output",
            record.usage.reasoning_output_tokens,
        );

        let mut call_key = base_key.clone();
        if let Some(reason) = &record.finish_reason {
            call_key.push(("gen_ai.response.finish_reason".to_owned(), reason.clone()));
        }
        increment_u64_series(&mut self.chat_calls, call_key, 1, self.max_series);

        if let Some(latency_ms) = record.latency_ms {
            record_histogram_series(
                &mut self.chat_duration_ms,
                base_key.clone(),
                u64_to_f64(latency_ms),
                LATENCY_MS_HISTOGRAM_BOUNDS,
                self.max_series,
            );
        }

        if let Some(usd) = record.estimated_usd {
            if usd.is_finite() && usd > 0.0 {
                if let Some(existing) = self.chat_cost_usd.get_mut(&base_key) {
                    *existing += usd;
                } else if self.chat_cost_usd.len() < self.max_series {
                    self.chat_cost_usd.insert(base_key, usd);
                }
            }
        }
    }

    /// Record a tool execution observation.
    pub fn record_tool_execution(&mut self, record: &ToolExecutionRecord) {
        let tool_key = vec![(GenAiAttr::TOOL_NAME.to_owned(), record.tool_name.clone())];
        if let Some(latency_ms) = record.latency_ms {
            record_histogram_series(
                &mut self.tool_duration_ms,
                tool_key.clone(),
                u64_to_f64(latency_ms),
                LATENCY_MS_HISTOGRAM_BOUNDS,
                self.max_series,
            );
        }
        let mut status_key = tool_key;
        status_key.push((
            "pi.oms.tool.status".to_owned(),
            record.status.as_str().to_owned(),
        ));
        increment_u64_series(&mut self.tool_calls, status_key, 1, self.max_series);
    }

    /// Record an agent run summary.
    pub fn record_run_summary(&mut self, summary: &RunSummaryRecord) {
        self.runs = self.runs.saturating_add(1);
        self.steps = self.steps.saturating_add(summary.step_count);
        for (error_type, &count) in &summary.errors_by_type {
            if count > 0 {
                let key = vec![(GenAiAttr::ERROR_TYPE.to_owned(), error_type.clone())];
                increment_u64_series(&mut self.errors, key, count, self.max_series);
            }
        }
    }

    /// Extract metrics automatically from an OMS [`TrajectoryEvent`].
    ///
    /// Returns `true` ONLY when at least one metric observation was actually recorded.
    pub fn record_trajectory_event(&mut self, event: &TrajectoryEvent) -> bool {
        let Some(obj) = event.redacted_payload_json.as_object() else {
            return false;
        };

        let mut recorded = false;
        let usage = extract_token_usage(obj);
        let latency_ms = extract_u64(obj, &["latency_ms", "duration_ms"]);

        if let Some(tool_name) = extract_str(obj, &["tool_name", "tool", "gen_ai.tool.name"]) {
            let status = extract_str(obj, &["status", "tool_status"])
                .and_then(|raw| GenAiToolStatus::parse(&raw))
                .unwrap_or(GenAiToolStatus::Ok);
            self.record_tool_execution(&ToolExecutionRecord {
                tool_name,
                status,
                latency_ms,
            });
            recorded = true;
        } else if usage != GenAiTokenUsage::default()
            || extract_str(obj, &["model", "request_model", "gen_ai.request.model"]).is_some()
        {
            let provider = extract_str(obj, &["provider", "gen_ai.provider.name"])
                .unwrap_or_else(|| "unknown".to_owned());
            let model = extract_str(obj, &["model", "request_model", "gen_ai.request.model"])
                .unwrap_or_else(|| "unknown".to_owned());
            let finish_reason = extract_str(obj, &["finish_reason", "stop_reason"]);
            let estimated_usd = obj
                .get("estimated_usd")
                .or_else(|| obj.get("cost_usd"))
                .and_then(Value::as_f64);
            self.record_chat_usage(&ChatUsageRecord {
                operation: "chat".to_owned(),
                provider,
                model,
                finish_reason,
                usage,
                latency_ms,
                estimated_usd,
            });
            recorded = true;
        }

        if let Some(error_type) = extract_str(obj, &["error_type", "error.type"]) {
            let key = vec![(GenAiAttr::ERROR_TYPE.to_owned(), error_type)];
            increment_u64_series(&mut self.errors, key, 1, self.max_series);
            recorded = true;
        }

        recorded
    }

    /// Drain accumulated delta metrics into OTLP [`OtlpMetric`] instruments stamped at `now_unix_ns`.
    pub fn drain_metrics(&mut self, now_unix_ns: u64) -> Vec<OtlpMetric> {
        let start_ns = self.start_time_unix_nano;
        let end_ns = now_unix_ns.max(start_ns);
        self.start_time_unix_nano = end_ns;

        let mut metrics = Vec::new();

        if !self.token_usage.is_empty() {
            let drained = std::mem::take(&mut self.token_usage);
            let data_points = drained
                .into_iter()
                .map(|(key, hist)| hist.to_data_point(start_ns, end_ns, &key))
                .collect();
            metrics.push(OtlpMetric {
                name: "gen_ai.client.token.usage".to_owned(),
                description: "Token usage reported by GenAI chat calls.".to_owned(),
                unit: "{token}".to_owned(),
                data: OtlpMetricData::Histogram {
                    data_points,
                    temporality: OtlpAggregationTemporality::Delta,
                },
            });
        }

        if !self.chat_duration_ms.is_empty() {
            let drained = std::mem::take(&mut self.chat_duration_ms);
            let data_points = drained
                .into_iter()
                .map(|(key, hist)| hist.to_data_point(start_ns, end_ns, &key))
                .collect();
            metrics.push(OtlpMetric {
                name: "pi.oms.agent.chat.duration".to_owned(),
                description: "Chat latency observed in agent runs.".to_owned(),
                unit: "ms".to_owned(),
                data: OtlpMetricData::Histogram {
                    data_points,
                    temporality: OtlpAggregationTemporality::Delta,
                },
            });
        }

        if !self.tool_duration_ms.is_empty() {
            let drained = std::mem::take(&mut self.tool_duration_ms);
            let data_points = drained
                .into_iter()
                .map(|(key, hist)| hist.to_data_point(start_ns, end_ns, &key))
                .collect();
            metrics.push(OtlpMetric {
                name: "pi.oms.agent.tool.duration".to_owned(),
                description: "Tool latency observed in agent runs.".to_owned(),
                unit: "ms".to_owned(),
                data: OtlpMetricData::Histogram {
                    data_points,
                    temporality: OtlpAggregationTemporality::Delta,
                },
            });
        }

        if !self.chat_calls.is_empty() {
            let drained = std::mem::take(&mut self.chat_calls);
            metrics.push(build_u64_sum_metric(
                "pi.oms.agent.chat.calls",
                "Chat calls completed inside agent runs.",
                "{call}",
                start_ns,
                end_ns,
                drained,
            ));
        }

        if !self.tool_calls.is_empty() {
            let drained = std::mem::take(&mut self.tool_calls);
            metrics.push(build_u64_sum_metric(
                "pi.oms.agent.tool.calls",
                "Tool calls completed inside agent runs.",
                "{call}",
                start_ns,
                end_ns,
                drained,
            ));
        }

        if !self.chat_cost_usd.is_empty() {
            let drained = std::mem::take(&mut self.chat_cost_usd);
            let data_points = drained
                .into_iter()
                .map(|(key, usd)| OtlpNumberDataPoint {
                    start_time_unix_nano: start_ns,
                    time_unix_nano: end_ns,
                    value: OtlpNumberValue::Double(usd),
                    attributes: key_to_attributes(&key),
                    flags: 0,
                })
                .collect();
            metrics.push(OtlpMetric {
                name: "pi.oms.agent.chat.cost.estimated_usd".to_owned(),
                description: "Estimated USD cost for completed chat calls.".to_owned(),
                unit: "USD".to_owned(),
                data: OtlpMetricData::Sum {
                    data_points,
                    temporality: OtlpAggregationTemporality::Delta,
                    is_monotonic: true,
                },
            });
        }

        if self.runs > 0 {
            let count = std::mem::replace(&mut self.runs, 0);
            let mut single = BTreeMap::new();
            single.insert(Vec::new(), count);
            metrics.push(build_u64_sum_metric(
                "pi.oms.agent.runs",
                "Completed agent runs.",
                "{run}",
                start_ns,
                end_ns,
                single,
            ));
        }

        if self.steps > 0 {
            let count = std::mem::replace(&mut self.steps, 0);
            let mut single = BTreeMap::new();
            single.insert(Vec::new(), count);
            metrics.push(build_u64_sum_metric(
                "pi.oms.agent.steps",
                "Agent loop steps completed inside a run.",
                "{step}",
                start_ns,
                end_ns,
                single,
            ));
        }

        if !self.errors.is_empty() {
            let drained = std::mem::take(&mut self.errors);
            metrics.push(build_u64_sum_metric(
                "pi.oms.agent.errors",
                "Errors observed in chat and tool execution.",
                "{error}",
                start_ns,
                end_ns,
                drained,
            ));
        }

        metrics
    }

    fn record_token_bucket(
        &mut self,
        base_key: &[(String, String)],
        token_type: &str,
        value: Option<u64>,
    ) {
        let Some(tokens) = value.filter(|&val| val > 0) else {
            return;
        };
        let mut key = base_key.to_vec();
        key.push(("gen_ai.token.type".to_owned(), token_type.to_owned()));
        record_histogram_series(
            &mut self.token_usage,
            key,
            u64_to_f64(tokens),
            TOKEN_HISTOGRAM_BOUNDS,
            self.max_series,
        );
    }
}

fn key_to_attributes(series_key: &[(String, String)]) -> Vec<OtlpKeyValue> {
    series_key
        .iter()
        .map(|(key, value)| OtlpKeyValue::string(key.clone(), value.clone()))
        .collect()
}

fn increment_u64_series(
    map: &mut BTreeMap<SeriesKey, u64>,
    key: SeriesKey,
    delta: u64,
    max_series: usize,
) {
    if let Some(existing) = map.get_mut(&key) {
        *existing = existing.saturating_add(delta);
    } else if map.len() < max_series {
        map.insert(key, delta);
    }
}

fn record_histogram_series(
    map: &mut BTreeMap<SeriesKey, HistogramAccumulator>,
    key: SeriesKey,
    value: f64,
    bounds: &'static [f64],
    max_series: usize,
) {
    if let Some(existing) = map.get_mut(&key) {
        existing.record(value);
    } else if map.len() < max_series {
        let mut acc = HistogramAccumulator::new(bounds);
        acc.record(value);
        map.insert(key, acc);
    }
}

fn build_u64_sum_metric(
    name: &str,
    description: &str,
    unit: &str,
    start_ns: u64,
    end_ns: u64,
    series: BTreeMap<SeriesKey, u64>,
) -> OtlpMetric {
    let data_points = series
        .into_iter()
        .map(|(key, count)| OtlpNumberDataPoint {
            start_time_unix_nano: start_ns,
            time_unix_nano: end_ns,
            value: OtlpNumberValue::Int(i64::try_from(count).unwrap_or(i64::MAX)),
            attributes: key_to_attributes(&key),
            flags: 0,
        })
        .collect();
    OtlpMetric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: OtlpMetricData::Sum {
            data_points,
            temporality: OtlpAggregationTemporality::Delta,
            is_monotonic: true,
        },
    }
}
