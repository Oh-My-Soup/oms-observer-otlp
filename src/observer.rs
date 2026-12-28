//! Non-blocking bounded OpenTelemetry trajectory observer ([`OtlpObserver`]).
//!
//! Strictly implements [`oms_sdk::TrajectoryObserver`] isolated from retrieval memory (`R12`),
//! backed by a bounded non-blocking in-memory queue with explicit [`OtlpMetrics`] atomic loss
//! counters, mandatory `oms-redaction-kernel` pre-egress scrubbing, DNS-pinned brokered HTTP
//! export, and a hard **750 ms** shutdown flush deadline (`CS-37`).

use std::{
    collections::VecDeque,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::TrajectoryEvent;
use oms_sdk::{Clock, HttpCredentialBroker, SdkError, SystemClock, TrajectoryObserver};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};

use crate::{
    config::{HARD_MAX_SHUTDOWN_DEADLINE, OtlpConfig, OtlpLogLevel},
    error::{OtlpError, OtlpSignal},
    genai::{GenAiSpanBuilder, log_record_from_trajectory_event, unix_ms_to_ns},
    metrics::{
        ChatUsageRecord, OtlpMetrics, OtlpMetricsSnapshot, OtlpTelemetryAccumulator,
        RunSummaryRecord, ToolExecutionRecord,
    },
    protobuf::{
        ExportLogsRequest, ExportMetricsRequest, ExportTraceRequest, OtlpInstrumentationScope,
        OtlpLogRecord, OtlpProtobufEncoder, OtlpResource, OtlpResourceLogs, OtlpResourceMetrics,
        OtlpResourceSpans, OtlpScopeLogs, OtlpScopeMetrics, OtlpScopeSpans, OtlpSeverityNumber,
        OtlpSpan,
    },
    redaction::OtlpRedactor,
    ssrf::{DnsResolver, SsrfGuard},
    transport::OtlpHttpTransport,
};

/// Overflow policy applied when the bounded in-memory OTLP queue reaches capacity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverflowPolicy {
    /// Evict the oldest pending record to admit the newest record (default).
    #[default]
    DropOldest,
    /// Reject the incoming record immediately while preserving older queued records.
    DropNewest,
}

/// Synchronous result returned by non-blocking observation calls on [`OtlpObserver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserveOutcome {
    /// Record admitted to the bounded in-memory queue.
    Enqueued {
        /// Number of signal items admitted (`1` for span/log, or `1..=2` when trajectory emits both).
        admitted: usize,
    },
    /// Dropped because the bounded queue was full (`DropNewest` or `queue_capacity == 0`).
    DroppedOverflow,
    /// Dropped because normalizing or encoding the event failed closed (e.g. timestamp overflow).
    DroppedEncodingError,
    /// Dropped because the observer was already closed or shutting down.
    Closed,
    /// Skipped because OTLP export is disabled (`OTEL_SDK_DISABLED=true` or no signal active).
    Disabled,
    /// Skipped because the log record severity was below `OTEL_LOG_LEVEL`.
    FilteredByLogLevel,
}

/// Queued OTLP telemetry item awaiting background protobuf export.
#[derive(Debug, Clone)]
pub enum OtlpSignalRecord {
    /// Distributed trace span destined for `/v1/traces`.
    Span(OtlpSpan),
    /// Structured log record destined for `/v1/logs`.
    Log(OtlpLogRecord),
}

struct QueueState {
    spans: VecDeque<OtlpSpan>,
    logs: VecDeque<OtlpLogRecord>,
    accumulator: OtlpTelemetryAccumulator,
    closed: bool,
}

impl QueueState {
    fn total_queued_records(&self) -> usize {
        self.spans.len().saturating_add(self.logs.len())
    }

    fn is_empty(&self) -> bool {
        self.spans.is_empty() && self.logs.is_empty() && !self.accumulator.has_pending()
    }
}

struct SharedState {
    config: OtlpConfig,
    overflow_policy: OverflowPolicy,
    resource: OtlpResource,
    scope: OtlpInstrumentationScope,
    clock: Arc<dyn Clock>,
    transport: OtlpHttpTransport,
    metrics: OtlpMetrics,
    in_flight_records: AtomicU64,
    queue: Mutex<QueueState>,
    wake_tx: Notify,
    drained_notify: Notify,
}

struct ObserverInner {
    shared: Arc<SharedState>,
    shutdown_tx: watch::Sender<bool>,
    worker_handle: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for ObserverInner {
    fn drop(&mut self) {
        if let Ok(mut state) = self.shared.queue.lock() {
            state.closed = true;
        }
        let _prev = self.shutdown_tx.send_replace(true);
        self.shared.wake_tx.notify_waiters();
    }
}

/// Non-blocking OpenTelemetry OTLP/HTTP protobuf trajectory observer (`R12`, `CS-37`, `CS-55`).
///
/// Strictly separated from retrieval memory (`oms_sdk::MemorySystem`): never mutates prompts,
/// never writes to disk, never blocks the agent loop, scrubs every payload via
/// `oms-redaction-kernel`, dispatches solely through DNS-pinned
/// [`HttpCredentialBroker::execute_http_pinned`], and bounds shutdown flushing to at most 750 ms.
#[derive(Clone)]
pub struct OtlpObserver {
    inner: Arc<ObserverInner>,
}

impl fmt::Debug for OtlpObserver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtlpObserver")
            .field("enabled", &self.inner.shared.config.is_enabled())
            .field("queue_capacity", &self.inner.shared.config.queue_capacity)
            .field("metrics", &self.inner.shared.metrics.snapshot())
            .finish()
    }
}

impl OtlpObserver {
    /// Start an [`OtlpObserver`] using the default [`SystemClock`], [`OverflowPolicy::DropOldest`],
    /// and production [`crate::TokioDnsResolver`].
    pub fn start(
        config: OtlpConfig,
        broker: Arc<dyn HttpCredentialBroker>,
    ) -> Result<Self, OtlpError> {
        let ssrf_guard = SsrfGuard::new(config.ssrf_policy);
        Self::start_with_dependencies(
            config,
            broker,
            ssrf_guard,
            Arc::new(SystemClock),
            OverflowPolicy::DropOldest,
        )
    }

    /// Start an [`OtlpObserver`] with an explicit [`DnsResolver`], [`Clock`], and
    /// [`OverflowPolicy`] (ideal for deterministic offline tests and custom resolvers).
    pub fn start_with_resolver(
        config: OtlpConfig,
        broker: Arc<dyn HttpCredentialBroker>,
        resolver: Arc<dyn DnsResolver>,
        clock: Arc<dyn Clock>,
        overflow_policy: OverflowPolicy,
    ) -> Result<Self, OtlpError> {
        let ssrf_guard = SsrfGuard::with_resolver(config.ssrf_policy, resolver);
        Self::start_with_dependencies(config, broker, ssrf_guard, clock, overflow_policy)
    }

    fn start_with_dependencies(
        config: OtlpConfig,
        broker: Arc<dyn HttpCredentialBroker>,
        ssrf_guard: SsrfGuard,
        clock: Arc<dyn Clock>,
        overflow_policy: OverflowPolicy,
    ) -> Result<Self, OtlpError> {
        let redactor = OtlpRedactor::with_secrets(config.redaction_literal_slices())?;
        let encoder = OtlpProtobufEncoder::new(redactor, config.max_payload_bytes);
        let transport = OtlpHttpTransport::new(
            broker,
            ssrf_guard,
            encoder,
            config.fencing_epochs,
            config.max_response_bytes,
        );

        let resource = OtlpResource::from_map(&config.resource_attributes);
        let scope = OtlpInstrumentationScope::default();
        let start_ns = unix_ms_to_ns(clock.now_unix_ms()).unwrap_or(0);
        let enabled = config.is_enabled();

        let shared = Arc::new(SharedState {
            config,
            overflow_policy,
            resource,
            scope,
            clock,
            transport,
            metrics: OtlpMetrics::default(),
            in_flight_records: AtomicU64::new(0),
            queue: Mutex::new(QueueState {
                spans: VecDeque::new(),
                logs: VecDeque::new(),
                accumulator: OtlpTelemetryAccumulator::new(start_ns),
                closed: false,
            }),
            wake_tx: Notify::new(),
            drained_notify: Notify::new(),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let worker_handle = if enabled {
            let worker_shared = Arc::clone(&shared);
            Some(tokio::spawn(async move {
                run_export_worker(worker_shared, shutdown_rx).await;
            }))
        } else {
            None
        };

        Ok(Self {
            inner: Arc::new(ObserverInner {
                shared,
                shutdown_tx,
                worker_handle: tokio::sync::Mutex::new(worker_handle),
            }),
        })
    }

    /// Returns `true` when OTLP export is enabled and at least one signal is configured.
    pub fn is_enabled(&self) -> bool {
        self.inner.shared.config.is_enabled()
    }

    /// Borrow the atomic [`OtlpMetrics`] loss-accounting and throughput counters.
    pub fn metrics(&self) -> &OtlpMetrics {
        &self.inner.shared.metrics
    }

    /// Capture a point-in-time [`OtlpMetricsSnapshot`].
    pub fn metrics_snapshot(&self) -> OtlpMetricsSnapshot {
        self.inner.shared.metrics.snapshot()
    }

    /// Current number of queued spans and logs awaiting export.
    pub fn queued_len(&self) -> usize {
        self.inner
            .shared
            .queue
            .lock()
            .map_or(0, |state| state.total_queued_records())
    }

    /// Synchronously observe an OMS [`TrajectoryEvent`] without ever blocking the agent loop.
    pub fn observe_non_blocking(&self, event: &TrajectoryEvent) -> ObserveOutcome {
        let shared = &self.inner.shared;
        if !shared.config.is_enabled() {
            shared
                .metrics
                .dropped_disabled
                .fetch_add(1, Ordering::Relaxed);
            return ObserveOutcome::Disabled;
        }

        let Ok(span) =
            GenAiSpanBuilder::from_trajectory_event(event, shared.config.capture_message_content)
        else {
            shared
                .metrics
                .dropped_encoding_error
                .fetch_add(1, Ordering::Relaxed);
            return ObserveOutcome::DroppedEncodingError;
        };

        let log_opt = if shared.config.logs.is_some() {
            let observed_ms = shared.clock.now_unix_ms();
            match log_record_from_trajectory_event(
                event,
                observed_ms,
                &span,
                shared.config.capture_message_content,
            ) {
                Ok(record) if log_level_admits(shared.config.log_level, record.severity_number) => {
                    Some(record)
                }
                Ok(_) => None,
                Err(_) => {
                    shared
                        .metrics
                        .dropped_encoding_error
                        .fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
        } else {
            None
        };

        let mut admitted: usize = 0;
        let mut overflowed = false;
        let mut metric_recorded = false;

        if let Ok(mut state) = shared.queue.lock() {
            if state.closed {
                shared
                    .metrics
                    .dropped_closed
                    .fetch_add(1, Ordering::Relaxed);
                return ObserveOutcome::Closed;
            }

            if shared.config.metrics.is_some() {
                metric_recorded = state.accumulator.record_trajectory_event(event);
            }

            if shared.config.traces.is_some() {
                if push_bounded_record(
                    &mut state,
                    OtlpSignalRecord::Span(span),
                    shared.config.queue_capacity,
                    shared.overflow_policy,
                    &shared.metrics,
                ) {
                    admitted = admitted.saturating_add(1);
                } else {
                    overflowed = true;
                }
            }

            if let Some(log_record) = log_opt {
                if push_bounded_record(
                    &mut state,
                    OtlpSignalRecord::Log(log_record),
                    shared.config.queue_capacity,
                    shared.overflow_policy,
                    &shared.metrics,
                ) {
                    admitted = admitted.saturating_add(1);
                } else {
                    overflowed = true;
                }
            }
        } else {
            shared
                .metrics
                .dropped_closed
                .fetch_add(1, Ordering::Relaxed);
            return ObserveOutcome::Closed;
        }

        if metric_recorded {
            admitted = admitted.saturating_add(1);
        }

        if admitted > 0 {
            shared.wake_tx.notify_one();
            ObserveOutcome::Enqueued { admitted }
        } else if overflowed {
            ObserveOutcome::DroppedOverflow
        } else {
            ObserveOutcome::FilteredByLogLevel
        }
    }

    /// Synchronously enqueue an [`OtlpSpan`] for `/v1/traces` export without blocking.
    pub fn record_span(&self, span: OtlpSpan) -> ObserveOutcome {
        let shared = &self.inner.shared;
        if shared.config.signal_config(OtlpSignal::Traces).is_none() {
            shared
                .metrics
                .dropped_disabled
                .fetch_add(1, Ordering::Relaxed);
            return ObserveOutcome::Disabled;
        }
        self.enqueue_signal_record(OtlpSignalRecord::Span(span))
    }

    /// Synchronously enqueue an [`OtlpLogRecord`] for `/v1/logs` export without blocking,
    /// honoring `OTEL_LOG_LEVEL`.
    pub fn record_log(&self, log_record: OtlpLogRecord) -> ObserveOutcome {
        let shared = &self.inner.shared;
        if shared.config.signal_config(OtlpSignal::Logs).is_none() {
            shared
                .metrics
                .dropped_disabled
                .fetch_add(1, Ordering::Relaxed);
            return ObserveOutcome::Disabled;
        }
        if !log_level_admits(shared.config.log_level, log_record.severity_number) {
            return ObserveOutcome::FilteredByLogLevel;
        }
        self.enqueue_signal_record(OtlpSignalRecord::Log(log_record))
    }

    /// Synchronously record `GenAI` chat usage metrics without blocking.
    pub fn record_chat_usage(&self, record: &ChatUsageRecord) {
        let shared = &self.inner.shared;
        if shared.config.signal_config(OtlpSignal::Metrics).is_none() {
            return;
        }
        if let Ok(mut state) = shared.queue.lock() {
            if !state.closed {
                state.accumulator.record_chat_usage(record);
                drop(state);
                shared.wake_tx.notify_one();
            }
        }
    }

    /// Synchronously record tool execution metrics without blocking.
    pub fn record_tool_execution(&self, record: &ToolExecutionRecord) {
        let shared = &self.inner.shared;
        if shared.config.signal_config(OtlpSignal::Metrics).is_none() {
            return;
        }
        if let Ok(mut state) = shared.queue.lock() {
            if !state.closed {
                state.accumulator.record_tool_execution(record);
                drop(state);
                shared.wake_tx.notify_one();
            }
        }
    }

    /// Synchronously record an agent run summary into OTLP metrics without blocking.
    pub fn record_run_summary(&self, summary: &RunSummaryRecord) {
        let shared = &self.inner.shared;
        if shared.config.signal_config(OtlpSignal::Metrics).is_none() {
            return;
        }
        if let Ok(mut state) = shared.queue.lock() {
            if !state.closed {
                state.accumulator.record_run_summary(summary);
                drop(state);
                shared.wake_tx.notify_one();
            }
        }
    }

    fn enqueue_signal_record(&self, record: OtlpSignalRecord) -> ObserveOutcome {
        let shared = &self.inner.shared;
        let outcome = {
            let Ok(mut state) = shared.queue.lock() else {
                shared
                    .metrics
                    .dropped_closed
                    .fetch_add(1, Ordering::Relaxed);
                return ObserveOutcome::Closed;
            };
            if state.closed {
                shared
                    .metrics
                    .dropped_closed
                    .fetch_add(1, Ordering::Relaxed);
                return ObserveOutcome::Closed;
            }
            if push_bounded_record(
                &mut state,
                record,
                shared.config.queue_capacity,
                shared.overflow_policy,
                &shared.metrics,
            ) {
                ObserveOutcome::Enqueued { admitted: 1 }
            } else {
                ObserveOutcome::DroppedOverflow
            }
        };
        if matches!(outcome, ObserveOutcome::Enqueued { .. }) {
            shared.wake_tx.notify_one();
        }
        outcome
    }

    /// Wait up to `timeout` for all currently queued spans, logs, and metrics to flush.
    ///
    /// Returns `Ok(snapshot)` when drained before `timeout`, or [`OtlpError::TimedOut`] if pending
    /// records remain when `timeout` expires.
    pub async fn flush(&self, timeout: Duration) -> Result<OtlpMetricsSnapshot, OtlpError> {
        if !self.is_enabled() {
            return Ok(self.metrics_snapshot());
        }
        self.inner.shared.wake_tx.notify_one();
        if self.wait_drained(timeout).await {
            Ok(self.metrics_snapshot())
        } else {
            Err(OtlpError::TimedOut(format!(
                "OTLP flush did not drain within {}ms",
                timeout.as_millis()
            )))
        }
    }

    /// Shut down the observer, flushing pending telemetry within the configured deadline
    /// (hard-capped at 750 ms per `CS-37`) and returning final loss-accounting counters.
    pub async fn shutdown(&self) -> OtlpMetricsSnapshot {
        self.shutdown_with_deadline(self.inner.shared.config.shutdown_deadline)
            .await
    }

    /// Shut down the observer with an explicit flush budget that is STILL hard-capped at
    /// [`HARD_MAX_SHUTDOWN_DEADLINE`] (750 ms, `CS-37`).
    ///
    /// Intake closes immediately so subsequent observations increment `dropped_closed`. If the
    /// collector stalls past the 750 ms ceiling, the background worker is aborted immediately and
    /// all undelivered queued + in-flight items are recorded in `dropped_shutdown_deadline`.
    pub async fn shutdown_with_deadline(&self, requested: Duration) -> OtlpMetricsSnapshot {
        let effective_budget = requested
            .min(self.inner.shared.config.shutdown_deadline)
            .min(HARD_MAX_SHUTDOWN_DEADLINE);
        let deadline = tokio::time::Instant::now() + effective_budget;

        if let Ok(mut state) = self.inner.shared.queue.lock() {
            state.closed = true;
        }
        self.inner.shared.wake_tx.notify_one();

        let Ok(mut worker) =
            tokio::time::timeout_at(deadline, self.inner.worker_handle.lock()).await
        else {
            return self.metrics_snapshot();
        };

        if let Some(handle) = worker.as_mut() {
            let mut finished = false;
            if !*self.inner.shutdown_tx.borrow() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                tokio::select! {
                    biased;
                    _ = &mut *handle => finished = true,
                    _ = self.wait_drained(remaining) => {}
                }
            }

            // Signal worker shutdown and wait at most until the hard 750ms deadline.
            let _prev = self.inner.shutdown_tx.send_replace(true);
            self.inner.shared.wake_tx.notify_waiters();

            if !finished
                && tokio::time::timeout_at(deadline, &mut *handle)
                    .await
                    .is_err()
            {
                handle.abort();
            }
        }
        *worker = None;

        // Account for any remaining queued or aborted in-flight records under `dropped_shutdown_deadline`.
        let mut undelivered = self
            .inner
            .shared
            .in_flight_records
            .swap(0, Ordering::AcqRel);
        if let Ok(mut state) = self.inner.shared.queue.lock() {
            let queued = u64::try_from(state.total_queued_records()).unwrap_or(u64::MAX);
            undelivered = undelivered.saturating_add(queued);
            state.spans.clear();
            state.logs.clear();
            if state.accumulator.has_pending() {
                let drained = state.accumulator.drain_metrics(0);
                let pending_metrics = u64::try_from(drained.len()).unwrap_or(u64::MAX);
                undelivered = undelivered.saturating_add(pending_metrics);
            }
        }
        if undelivered > 0 {
            self.inner
                .shared
                .metrics
                .dropped_shutdown_deadline
                .fetch_add(undelivered, Ordering::Relaxed);
        }

        self.metrics_snapshot()
    }

    async fn wait_drained(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.shared.drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.is_fully_drained() {
                return true;
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return self.is_fully_drained();
            }
        }
    }

    fn is_fully_drained(&self) -> bool {
        if self.inner.shared.in_flight_records.load(Ordering::Acquire) > 0 {
            return false;
        }
        self.inner
            .shared
            .queue
            .lock()
            .map_or(true, |state| state.is_empty())
    }
}

#[async_trait]
impl TrajectoryObserver for OtlpObserver {
    fn observer_id(&self) -> &'static str {
        "oms/observer-otlp"
    }

    async fn observe(&self, event: TrajectoryEvent) -> Result<(), SdkError> {
        let _outcome = self.observe_non_blocking(&event);
        Ok(())
    }
}

fn push_bounded_record(
    state: &mut QueueState,
    record: OtlpSignalRecord,
    capacity: usize,
    policy: OverflowPolicy,
    metrics: &OtlpMetrics,
) -> bool {
    if capacity == 0 {
        metrics.dropped_overflow.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    if state.total_queued_records() >= capacity {
        match policy {
            OverflowPolicy::DropOldest => {
                while state.total_queued_records() >= capacity {
                    let evicted = if state.spans.len() >= state.logs.len() {
                        state.spans.pop_front().is_some()
                    } else {
                        state.logs.pop_front().is_some()
                    };
                    if !evicted {
                        break;
                    }
                    metrics.dropped_overflow.fetch_add(1, Ordering::Relaxed);
                }
            }
            OverflowPolicy::DropNewest => {
                metrics.dropped_overflow.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
    }

    match record {
        OtlpSignalRecord::Span(span) => state.spans.push_back(span),
        OtlpSignalRecord::Log(log) => state.logs.push_back(log),
    }
    metrics.enqueued.fetch_add(1, Ordering::Relaxed);
    true
}

const fn log_level_admits(threshold: OtlpLogLevel, severity: OtlpSeverityNumber) -> bool {
    match threshold {
        OtlpLogLevel::None => false,
        OtlpLogLevel::Error => matches!(
            severity,
            OtlpSeverityNumber::Error | OtlpSeverityNumber::Fatal
        ),
        OtlpLogLevel::Warn => matches!(
            severity,
            OtlpSeverityNumber::Warn | OtlpSeverityNumber::Error | OtlpSeverityNumber::Fatal
        ),
        OtlpLogLevel::Info => matches!(
            severity,
            OtlpSeverityNumber::Info
                | OtlpSeverityNumber::Warn
                | OtlpSeverityNumber::Error
                | OtlpSeverityNumber::Fatal
                | OtlpSeverityNumber::Unspecified
        ),
        OtlpLogLevel::Debug => true,
    }
}

async fn run_export_worker(shared: Arc<SharedState>, mut shutdown_rx: watch::Receiver<bool>) {
    let flush_interval = shared.config.flush_interval;
    let mut ticker = tokio::time::interval(flush_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        drain_all_pending(&shared).await;
        shared.drained_notify.notify_waiters();

        if *shutdown_rx.borrow() {
            break;
        }

        let wake = shared.wake_tx.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();

        let has_work = shared.queue.lock().is_ok_and(|state| !state.is_empty());
        if has_work {
            continue;
        }

        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            () = wake => {}
            _ = ticker.tick() => {}
        }
    }
}

async fn drain_all_pending(shared: &SharedState) {
    let batch_size = shared.config.batch_size.max(1);

    // 1. Drain trace spans in bounded batches.
    if let Some(traces_cfg) = shared.config.signal_config(OtlpSignal::Traces) {
        loop {
            let batch = {
                let Ok(mut state) = shared.queue.lock() else {
                    break;
                };
                let take_count = state.spans.len().min(batch_size);
                if take_count == 0 {
                    break;
                }
                let items: Vec<OtlpSpan> = state.spans.drain(..take_count).collect();
                let count_u64 = u64::try_from(items.len()).unwrap_or(u64::MAX);
                shared.in_flight_records.store(count_u64, Ordering::Release);
                items
            };

            let count_u64 = u64::try_from(batch.len()).unwrap_or(u64::MAX);
            let request = ExportTraceRequest {
                resource_spans: vec![OtlpResourceSpans {
                    resource: shared.resource.clone(),
                    scope_spans: vec![OtlpScopeSpans {
                        scope: shared.scope.clone(),
                        spans: batch,
                    }],
                }],
            };

            let result = shared.transport.export_traces(traces_cfg, &request).await;
            shared.in_flight_records.store(0, Ordering::Release);
            record_export_result(shared, OtlpSignal::Traces, count_u64, &result);
        }
    }

    // 2. Drain structured logs in bounded batches.
    if let Some(logs_cfg) = shared.config.signal_config(OtlpSignal::Logs) {
        loop {
            let batch = {
                let Ok(mut state) = shared.queue.lock() else {
                    break;
                };
                let take_count = state.logs.len().min(batch_size);
                if take_count == 0 {
                    break;
                }
                let items: Vec<OtlpLogRecord> = state.logs.drain(..take_count).collect();
                let count_u64 = u64::try_from(items.len()).unwrap_or(u64::MAX);
                shared.in_flight_records.store(count_u64, Ordering::Release);
                items
            };

            let count_u64 = u64::try_from(batch.len()).unwrap_or(u64::MAX);
            let request = ExportLogsRequest {
                resource_logs: vec![OtlpResourceLogs {
                    resource: shared.resource.clone(),
                    scope_logs: vec![OtlpScopeLogs {
                        scope: shared.scope.clone(),
                        log_records: batch,
                    }],
                }],
            };

            let result = shared.transport.export_logs(logs_cfg, &request).await;
            shared.in_flight_records.store(0, Ordering::Release);
            record_export_result(shared, OtlpSignal::Logs, count_u64, &result);
        }
    }

    // 3. Drain accumulated GenAI metrics.
    if let Some(metrics_cfg) = shared.config.signal_config(OtlpSignal::Metrics) {
        let now_ns = unix_ms_to_ns(shared.clock.now_unix_ms()).unwrap_or(0);
        let drained_metrics = {
            let Ok(mut state) = shared.queue.lock() else {
                return;
            };
            if !state.accumulator.has_pending() {
                return;
            }
            let metrics = state.accumulator.drain_metrics(now_ns);
            let count_u64 = u64::try_from(metrics.len()).unwrap_or(u64::MAX);
            shared.in_flight_records.store(count_u64, Ordering::Release);
            metrics
        };

        if !drained_metrics.is_empty() {
            let count_u64 = u64::try_from(drained_metrics.len()).unwrap_or(u64::MAX);
            let request = ExportMetricsRequest {
                resource_metrics: vec![OtlpResourceMetrics {
                    resource: shared.resource.clone(),
                    scope_metrics: vec![OtlpScopeMetrics {
                        scope: shared.scope.clone(),
                        metrics: drained_metrics,
                    }],
                }],
            };

            let result = shared.transport.export_metrics(metrics_cfg, &request).await;
            shared.in_flight_records.store(0, Ordering::Release);
            record_export_result(shared, OtlpSignal::Metrics, count_u64, &result);
        }
    }
}

fn record_export_result(
    shared: &SharedState,
    signal: OtlpSignal,
    record_count: u64,
    result: &Result<crate::transport::OtlpExportOutcome, OtlpError>,
) {
    match result {
        Ok(outcome) => {
            shared
                .metrics
                .export_requests_ok
                .fetch_add(1, Ordering::Relaxed);
            let redactions = u64::try_from(outcome.redactions_applied).unwrap_or(u64::MAX);
            if redactions > 0 {
                shared
                    .metrics
                    .redactions_applied
                    .fetch_add(redactions, Ordering::Relaxed);
            }
            match signal {
                OtlpSignal::Traces => {
                    shared
                        .metrics
                        .exported_spans
                        .fetch_add(record_count, Ordering::Relaxed);
                }
                OtlpSignal::Metrics => {
                    shared
                        .metrics
                        .exported_metrics
                        .fetch_add(record_count, Ordering::Relaxed);
                }
                OtlpSignal::Logs => {
                    shared
                        .metrics
                        .exported_logs
                        .fetch_add(record_count, Ordering::Relaxed);
                }
            }
        }
        Err(
            OtlpError::EncodingFailed(_)
            | OtlpError::RedactionFailed(_)
            | OtlpError::ArithmeticOverflow(_),
        ) => {
            shared
                .metrics
                .export_requests_failed
                .fetch_add(1, Ordering::Relaxed);
            shared
                .metrics
                .dropped_encoding_error
                .fetch_add(record_count, Ordering::Relaxed);
        }
        Err(_) => {
            shared
                .metrics
                .export_requests_failed
                .fetch_add(1, Ordering::Relaxed);
            shared
                .metrics
                .dropped_transport_error
                .fetch_add(record_count, Ordering::Relaxed);
        }
    }
}
