//! OpenTelemetry `GenAI` semantic conventions (`gen_ai.*`) and span/log builders.
//!
//! Maps agent runs (`invoke_agent`), LLM chat calls (`chat`), and tool executions (`execute_tool`)
//! as well as OMS [`TrajectoryEvent`] records into structured [`OtlpSpan`] and [`OtlpLogRecord`]
//! payloads with deterministic W3C trace/span IDs derived via SHA-256.

use oms_contracts::{SessionId, TrajectoryEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    error::OtlpError,
    protobuf::{
        OtlpAnyValue, OtlpKeyValue, OtlpLogRecord, OtlpSeverityNumber, OtlpSpan, OtlpSpanEvent,
        OtlpSpanKind, OtlpSpanStatus, OtlpStatusCode,
    },
};

/// Standard OpenTelemetry `GenAI` semantic convention attribute names (`gen_ai.*`).
pub struct GenAiAttr;

impl GenAiAttr {
    /// Agent description.
    pub const AGENT_DESCRIPTION: &'static str = "gen_ai.agent.description";
    /// Agent identifier.
    pub const AGENT_ID: &'static str = "gen_ai.agent.id";
    /// Agent display name.
    pub const AGENT_NAME: &'static str = "gen_ai.agent.name";
    /// Conversation / session correlation identifier.
    pub const CONVERSATION_ID: &'static str = "gen_ai.conversation.id";
    /// Standardized error classification attribute.
    pub const ERROR_TYPE: &'static str = "error.type";
    /// Opt-in input messages payload.
    pub const INPUT_MESSAGES: &'static str = "gen_ai.input.messages";
    /// `GenAI` operation name (`invoke_agent`, `chat`, `execute_tool`, etc.).
    pub const OPERATION_NAME: &'static str = "gen_ai.operation.name";
    /// Opt-in output messages payload.
    pub const OUTPUT_MESSAGES: &'static str = "gen_ai.output.messages";
    /// Requested output modality (`text`, `json`, etc.).
    pub const OUTPUT_TYPE: &'static str = "gen_ai.output.type";
    /// Upstream `GenAI` provider name (e.g. `openai`, `anthropic`, `google`).
    pub const PROVIDER_NAME: &'static str = "gen_ai.provider.name";
    /// Requested max output tokens.
    pub const REQUEST_MAX_TOKENS: &'static str = "gen_ai.request.max_tokens";
    /// Requested model identifier.
    pub const REQUEST_MODEL: &'static str = "gen_ai.request.model";
    /// Requested sampling temperature.
    pub const REQUEST_TEMPERATURE: &'static str = "gen_ai.request.temperature";
    /// Requested top-p nucleus sampling value.
    pub const REQUEST_TOP_P: &'static str = "gen_ai.request.top_p";
    /// Provider finish / stop reasons (`string[]`).
    pub const RESPONSE_FINISH_REASONS: &'static str = "gen_ai.response.finish_reasons";
    /// Provider response identifier.
    pub const RESPONSE_ID: &'static str = "gen_ai.response.id";
    /// Model identifier reported in the provider response.
    pub const RESPONSE_MODEL: &'static str = "gen_ai.response.model";
    /// Time to first streamed chunk in seconds.
    pub const RESPONSE_TIME_TO_FIRST_CHUNK: &'static str = "gen_ai.response.time_to_first_chunk";
    /// Opt-in system instructions payload.
    pub const SYSTEM_INSTRUCTIONS: &'static str = "gen_ai.system_instructions";
    /// Tool call arguments (captured only when content capture is explicitly enabled).
    pub const TOOL_CALL_ARGUMENTS: &'static str = "gen_ai.tool.call.arguments";
    /// Tool call identifier.
    pub const TOOL_CALL_ID: &'static str = "gen_ai.tool.call.id";
    /// Tool call result (captured only when content capture is explicitly enabled).
    pub const TOOL_CALL_RESULT: &'static str = "gen_ai.tool.call.result";
    /// Tool description.
    pub const TOOL_DESCRIPTION: &'static str = "gen_ai.tool.description";
    /// Tool name.
    pub const TOOL_NAME: &'static str = "gen_ai.tool.name";
    /// Tool classification (`function`, `extension`, etc.).
    pub const TOOL_TYPE: &'static str = "gen_ai.tool.type";
    /// Prompt-cache creation input tokens.
    pub const USAGE_CACHE_CREATION_INPUT_TOKENS: &'static str =
        "gen_ai.usage.cache_creation.input_tokens";
    /// Prompt-cache read input tokens.
    pub const USAGE_CACHE_READ_INPUT_TOKENS: &'static str = "gen_ai.usage.cache_read.input_tokens";
    /// Prompt / input tokens consumed.
    pub const USAGE_INPUT_TOKENS: &'static str = "gen_ai.usage.input_tokens";
    /// Completion / output tokens produced.
    pub const USAGE_OUTPUT_TOKENS: &'static str = "gen_ai.usage.output_tokens";
    /// Reasoning / thinking output tokens.
    pub const USAGE_REASONING_OUTPUT_TOKENS: &'static str = "gen_ai.usage.reasoning.output_tokens";
}

/// OMS extension attributes kept outside the reserved `gen_ai.*` namespace.
pub struct OmsGenAiAttr;

impl OmsGenAiAttr {
    /// Estimated total USD cost for the operation.
    pub const COST_ESTIMATED_USD: &'static str = "oms.gen_ai.cost.estimated_usd";
    /// Estimated input token USD cost.
    pub const COST_INPUT_USD: &'static str = "oms.gen_ai.cost.input_usd";
    /// Estimated output token USD cost.
    pub const COST_OUTPUT_USD: &'static str = "oms.gen_ai.cost.output_usd";
    /// Reason cost estimation was unavailable.
    pub const COST_UNAVAILABLE_REASON: &'static str = "oms.gen_ai.cost.unavailable_reason";
    /// Observed operation latency in milliseconds.
    pub const LATENCY_MS: &'static str = "oms.gen_ai.latency_ms";
    /// OMS session identifier.
    pub const SESSION_ID: &'static str = "oms.session.id";
    /// Tool execution outcome (`ok`, `error`, `skipped`, `blocked`, `timeout`, `aborted`).
    pub const TOOL_STATUS: &'static str = "oms.gen_ai.tool.status";
    /// OMS trajectory event category.
    pub const TRAJECTORY_CATEGORY: &'static str = "oms.trajectory.category";
    /// OMS trajectory event sequence number.
    pub const TRAJECTORY_EVENT_ID: &'static str = "oms.trajectory.event_id";
    /// OMS turn identifier, when present.
    pub const TURN_ID: &'static str = "oms.turn.id";
    /// Total tokens (`input + output + reasoning`).
    pub const USAGE_TOTAL_TOKENS: &'static str = "oms.gen_ai.usage.total_tokens";
}

/// OpenTelemetry `GenAI` operation kind (`gen_ai.operation.name`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenAiOperation {
    /// Agent run envelope (`invoke_agent`).
    InvokeAgent,
    /// Model chat completion call (`chat`).
    Chat,
    /// Tool execution (`execute_tool`).
    ExecuteTool,
    /// Agent-to-agent handoff (`handoff`).
    Handoff,
    /// Embeddings call (`embeddings`).
    Embeddings,
    /// Content generation call (`generate_content`).
    GenerateContent,
    /// Legacy text completion call (`text_completion`).
    TextCompletion,
    /// Agent instantiation (`create_agent`).
    CreateAgent,
}

impl GenAiOperation {
    /// Canonical `gen_ai.operation.name` string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvokeAgent => "invoke_agent",
            Self::Chat => "chat",
            Self::ExecuteTool => "execute_tool",
            Self::Handoff => "handoff",
            Self::Embeddings => "embeddings",
            Self::GenerateContent => "generate_content",
            Self::TextCompletion => "text_completion",
            Self::CreateAgent => "create_agent",
        }
    }

    /// Default OpenTelemetry [`OtlpSpanKind`] per `GenAI` semantic conventions.
    pub const fn default_span_kind(self) -> OtlpSpanKind {
        match self {
            Self::Chat | Self::Embeddings | Self::GenerateContent | Self::TextCompletion => {
                OtlpSpanKind::Client
            }
            Self::InvokeAgent | Self::ExecuteTool | Self::Handoff | Self::CreateAgent => {
                OtlpSpanKind::Internal
            }
        }
    }
}

/// Terminal outcome of a tool call (`oms.gen_ai.tool.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenAiToolStatus {
    /// Tool completed successfully.
    Ok,
    /// Tool returned an execution error.
    Error,
    /// Tool call was skipped.
    Skipped,
    /// Tool call was denied by policy or approval.
    Blocked,
    /// Tool execution exceeded its deadline.
    Timeout,
    /// Tool execution was cancelled/aborted.
    Aborted,
}

impl GenAiToolStatus {
    /// Canonical lowercase status label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Skipped => "skipped",
            Self::Blocked => "blocked",
            Self::Timeout => "timeout",
            Self::Aborted => "aborted",
        }
    }

    /// Parse a status label from trajectory payloads.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ok" | "completed" | "success" => Some(Self::Ok),
            "error" | "failed" => Some(Self::Error),
            "skipped" => Some(Self::Skipped),
            "blocked" | "denied" => Some(Self::Blocked),
            "timeout" | "timed_out" => Some(Self::Timeout),
            "aborted" | "cancelled" | "canceled" => Some(Self::Aborted),
            _ => None,
        }
    }
}

/// Token accounting attached to a `GenAI` chat span.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenAiTokenUsage {
    /// Input / prompt tokens.
    pub input_tokens: Option<u64>,
    /// Output / completion tokens.
    pub output_tokens: Option<u64>,
    /// Total tokens.
    pub total_tokens: Option<u64>,
    /// Prompt-cache read input tokens.
    pub cache_read_input_tokens: Option<u64>,
    /// Prompt-cache creation input tokens.
    pub cache_creation_input_tokens: Option<u64>,
    /// Reasoning / thinking output tokens.
    pub reasoning_output_tokens: Option<u64>,
}

/// Tool call metadata attached to a `GenAI` `execute_tool` span.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenAiToolCallMetadata {
    /// Name of the invoked tool.
    pub tool_name: String,
    /// Optional logical or provider tool call identifier.
    pub tool_call_id: Option<String>,
    /// Optional human-readable tool description.
    pub tool_description: Option<String>,
    /// Optional tool classification (`function`, etc.).
    pub tool_type: Option<String>,
    /// Execution status.
    pub status: Option<GenAiToolStatus>,
    /// Optional serialized arguments (emitted only when content capture is enabled).
    pub arguments: Option<String>,
    /// Optional serialized result (emitted only when content capture is enabled).
    pub result: Option<String>,
    /// Optional tool execution latency in milliseconds.
    pub latency_ms: Option<u64>,
}

/// Provider-computed USD cost metadata attached to a `GenAI` span.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GenAiCostMetadata {
    /// Estimated total USD cost.
    pub estimated_usd: Option<f64>,
    /// Estimated input USD cost.
    pub input_usd: Option<f64>,
    /// Estimated output USD cost.
    pub output_usd: Option<f64>,
    /// Reason when pricing was unavailable.
    pub unavailable_reason: Option<String>,
}

/// Derive a deterministic non-zero 16-byte W3C Trace ID from an OMS [`SessionId`].
pub fn derive_trace_id(session_id: SessionId) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-observer-otlp:trace:v1:");
    hasher.update(session_id.as_u64().to_be_bytes());
    let digest = hasher.finalize();
    let mut trace_id = [0_u8; 16];
    for (slot, hashed) in trace_id.iter_mut().zip(digest.iter()) {
        *slot = *hashed;
    }
    if trace_id.iter().all(|byte| *byte == 0) {
        trace_id[15] = 1;
    }
    trace_id
}

/// Derive a deterministic non-zero 8-byte W3C Span ID from `(session_id, event_id, salt)`.
pub fn derive_span_id(session_id: SessionId, event_id: u64, salt: &str) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-observer-otlp:span:v1:");
    hasher.update(session_id.as_u64().to_be_bytes());
    hasher.update(event_id.to_be_bytes());
    hasher.update(salt.as_bytes());
    let digest = hasher.finalize();
    let mut span_id = [0_u8; 8];
    for (slot, hashed) in span_id.iter_mut().zip(digest.iter()) {
        *slot = *hashed;
    }
    if span_id.iter().all(|byte| *byte == 0) {
        span_id[7] = 1;
    }
    span_id
}

/// Convert Unix milliseconds to Unix nanoseconds using checked arithmetic.
pub fn unix_ms_to_ns(unix_ms: u64) -> Result<u64, OtlpError> {
    unix_ms
        .checked_mul(1_000_000)
        .ok_or(OtlpError::ArithmeticOverflow("unix_ms_to_ns"))
}

/// Fluent builder for OpenTelemetry `gen_ai.*` semantic-convention [`OtlpSpan`]s.
#[derive(Debug, Clone)]
pub struct GenAiSpanBuilder {
    operation: GenAiOperation,
    trace_id: [u8; 16],
    span_id: [u8; 8],
    parent_span_id: Option<[u8; 8]>,
    explicit_name: Option<String>,
    kind: OtlpSpanKind,
    start_time_unix_nano: u64,
    end_time_unix_nano: u64,
    request_model: Option<String>,
    tool_name: Option<String>,
    agent_name: Option<String>,
    attributes: Vec<OtlpKeyValue>,
    events: Vec<OtlpSpanEvent>,
    status: OtlpSpanStatus,
    capture_message_content: bool,
}

impl GenAiSpanBuilder {
    /// Start building a `GenAI` span for `operation` with W3C `trace_id` and `span_id`.
    pub fn for_operation(operation: GenAiOperation, trace_id: [u8; 16], span_id: [u8; 8]) -> Self {
        let attributes = vec![OtlpKeyValue::string(
            GenAiAttr::OPERATION_NAME,
            operation.as_str(),
        )];
        Self {
            operation,
            trace_id,
            span_id,
            parent_span_id: None,
            explicit_name: None,
            kind: operation.default_span_kind(),
            start_time_unix_nano: 0,
            end_time_unix_nano: 0,
            request_model: None,
            tool_name: None,
            agent_name: None,
            attributes,
            events: Vec::new(),
            status: OtlpSpanStatus::default(),
            capture_message_content: false,
        }
    }

    /// Enable or disable opt-in capture of tool arguments, tool results, and message payloads.
    pub const fn with_capture_message_content(mut self, enabled: bool) -> Self {
        self.capture_message_content = enabled;
        self
    }

    /// Override the computed span name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.explicit_name = Some(name.into());
        self
    }

    /// Override the OpenTelemetry [`OtlpSpanKind`].
    pub const fn with_kind(mut self, kind: OtlpSpanKind) -> Self {
        self.kind = kind;
        self
    }

    /// Link this span to a parent span identifier.
    pub const fn with_parent_span_id(mut self, parent_span_id: [u8; 8]) -> Self {
        self.parent_span_id = Some(parent_span_id);
        self
    }

    /// Set start and end timestamps from Unix milliseconds using checked arithmetic.
    pub fn with_timestamps_unix_ms(
        mut self,
        start_unix_ms: u64,
        end_unix_ms: u64,
    ) -> Result<Self, OtlpError> {
        let start_ns = unix_ms_to_ns(start_unix_ms)?;
        let end_ns = unix_ms_to_ns(end_unix_ms.max(start_unix_ms))?;
        self.start_time_unix_nano = start_ns;
        self.end_time_unix_nano = end_ns;
        Ok(self)
    }

    /// Set start and end timestamps directly in Unix nanoseconds.
    pub fn with_timestamps_unix_ns(mut self, start_ns: u64, end_ns: u64) -> Self {
        self.start_time_unix_nano = start_ns;
        self.end_time_unix_nano = end_ns.max(start_ns);
        self
    }

    /// Record latency in milliseconds and advance `end_time_unix_nano` when unset or equal to start.
    pub fn with_latency_ms(mut self, latency_ms: u64) -> Result<Self, OtlpError> {
        let latency_i64 = i64::try_from(latency_ms)
            .map_err(|_| OtlpError::ArithmeticOverflow("latency_ms to i64"))?;
        self.attributes
            .push(OtlpKeyValue::int(OmsGenAiAttr::LATENCY_MS, latency_i64));
        if self.end_time_unix_nano <= self.start_time_unix_nano {
            let delta_ns = unix_ms_to_ns(latency_ms)?;
            self.end_time_unix_nano = self
                .start_time_unix_nano
                .checked_add(delta_ns)
                .ok_or(OtlpError::ArithmeticOverflow("span end_time_unix_nano"))?;
        }
        Ok(self)
    }

    /// Record time-to-first-chunk in milliseconds (`gen_ai.response.time_to_first_chunk` in seconds).
    pub fn with_time_to_first_chunk_ms(mut self, ttfc_ms: u64) -> Self {
        let seconds = u64_to_f64(ttfc_ms) / 1_000.0;
        self.attributes.push(OtlpKeyValue::double(
            GenAiAttr::RESPONSE_TIME_TO_FIRST_CHUNK,
            seconds,
        ));
        self
    }

    /// Set `gen_ai.provider.name`.
    pub fn with_provider(mut self, provider: impl Into<String>) -> Self {
        self.attributes
            .push(OtlpKeyValue::string(GenAiAttr::PROVIDER_NAME, provider));
        self
    }

    /// Set `gen_ai.request.model`.
    pub fn with_request_model(mut self, model: impl Into<String>) -> Self {
        let model_str = model.into();
        self.request_model = Some(model_str.clone());
        self.attributes
            .push(OtlpKeyValue::string(GenAiAttr::REQUEST_MODEL, model_str));
        self
    }

    /// Set `gen_ai.response.model`.
    pub fn with_response_model(mut self, model: impl Into<String>) -> Self {
        self.attributes
            .push(OtlpKeyValue::string(GenAiAttr::RESPONSE_MODEL, model));
        self
    }

    /// Set `gen_ai.response.id`.
    pub fn with_response_id(mut self, response_id: impl Into<String>) -> Self {
        self.attributes
            .push(OtlpKeyValue::string(GenAiAttr::RESPONSE_ID, response_id));
        self
    }

    /// Set `gen_ai.response.finish_reasons`.
    pub fn with_finish_reasons(mut self, reasons: Vec<String>) -> Self {
        if !reasons.is_empty() {
            self.attributes.push(OtlpKeyValue::string_array(
                GenAiAttr::RESPONSE_FINISH_REASONS,
                reasons,
            ));
        }
        self
    }

    /// Set `gen_ai.conversation.id`.
    pub fn with_conversation_id(mut self, conversation_id: impl Into<String>) -> Self {
        self.attributes.push(OtlpKeyValue::string(
            GenAiAttr::CONVERSATION_ID,
            conversation_id,
        ));
        self
    }

    /// Set `gen_ai.agent.*` identity attributes.
    pub fn with_agent(
        mut self,
        agent_id: Option<String>,
        agent_name: Option<String>,
        agent_description: Option<String>,
    ) -> Self {
        if let Some(id_val) = agent_id {
            self.attributes
                .push(OtlpKeyValue::string(GenAiAttr::AGENT_ID, id_val));
        }
        if let Some(name_val) = agent_name {
            self.agent_name = Some(name_val.clone());
            self.attributes
                .push(OtlpKeyValue::string(GenAiAttr::AGENT_NAME, name_val));
        }
        if let Some(desc_val) = agent_description {
            self.attributes
                .push(OtlpKeyValue::string(GenAiAttr::AGENT_DESCRIPTION, desc_val));
        }
        self
    }

    /// Attach `gen_ai.usage.*` token usage attributes.
    pub fn with_token_usage(mut self, usage: GenAiTokenUsage) -> Result<Self, OtlpError> {
        push_opt_u64_attr(
            &mut self.attributes,
            GenAiAttr::USAGE_INPUT_TOKENS,
            usage.input_tokens,
        )?;
        push_opt_u64_attr(
            &mut self.attributes,
            GenAiAttr::USAGE_OUTPUT_TOKENS,
            usage.output_tokens,
        )?;
        push_opt_u64_attr(
            &mut self.attributes,
            GenAiAttr::USAGE_CACHE_READ_INPUT_TOKENS,
            usage.cache_read_input_tokens,
        )?;
        push_opt_u64_attr(
            &mut self.attributes,
            GenAiAttr::USAGE_CACHE_CREATION_INPUT_TOKENS,
            usage.cache_creation_input_tokens,
        )?;
        push_opt_u64_attr(
            &mut self.attributes,
            GenAiAttr::USAGE_REASONING_OUTPUT_TOKENS,
            usage.reasoning_output_tokens,
        )?;
        push_opt_u64_attr(
            &mut self.attributes,
            OmsGenAiAttr::USAGE_TOTAL_TOKENS,
            usage.total_tokens,
        )?;
        Ok(self)
    }

    /// Attach `gen_ai.tool.*` and `oms.gen_ai.tool.*` attributes.
    pub fn with_tool_call(mut self, tool: GenAiToolCallMetadata) -> Result<Self, OtlpError> {
        if !tool.tool_name.is_empty() {
            self.tool_name = Some(tool.tool_name.clone());
            self.attributes
                .push(OtlpKeyValue::string(GenAiAttr::TOOL_NAME, tool.tool_name));
        }
        if let Some(call_id) = tool.tool_call_id {
            self.attributes
                .push(OtlpKeyValue::string(GenAiAttr::TOOL_CALL_ID, call_id));
        }
        if let Some(description) = tool.tool_description {
            self.attributes.push(OtlpKeyValue::string(
                GenAiAttr::TOOL_DESCRIPTION,
                description,
            ));
        }
        if let Some(tool_type) = tool.tool_type {
            self.attributes
                .push(OtlpKeyValue::string(GenAiAttr::TOOL_TYPE, tool_type));
        }
        if let Some(status) = tool.status {
            self.attributes.push(OtlpKeyValue::string(
                OmsGenAiAttr::TOOL_STATUS,
                status.as_str(),
            ));
            if matches!(
                status,
                GenAiToolStatus::Error | GenAiToolStatus::Blocked | GenAiToolStatus::Timeout
            ) {
                self.status.code = OtlpStatusCode::Error;
            }
        }
        if self.capture_message_content {
            if let Some(args) = tool.arguments {
                self.attributes
                    .push(OtlpKeyValue::string(GenAiAttr::TOOL_CALL_ARGUMENTS, args));
            }
            if let Some(result) = tool.result {
                self.attributes
                    .push(OtlpKeyValue::string(GenAiAttr::TOOL_CALL_RESULT, result));
            }
        }
        if let Some(latency_ms) = tool.latency_ms {
            self = self.with_latency_ms(latency_ms)?;
        }
        Ok(self)
    }

    /// Attach provider-computed cost hints (`oms.gen_ai.cost.*`).
    pub fn with_cost(mut self, cost: GenAiCostMetadata) -> Self {
        if let Some(total) = cost.estimated_usd {
            self.attributes.push(OtlpKeyValue::double(
                OmsGenAiAttr::COST_ESTIMATED_USD,
                total,
            ));
        }
        if let Some(input) = cost.input_usd {
            self.attributes
                .push(OtlpKeyValue::double(OmsGenAiAttr::COST_INPUT_USD, input));
        }
        if let Some(output) = cost.output_usd {
            self.attributes
                .push(OtlpKeyValue::double(OmsGenAiAttr::COST_OUTPUT_USD, output));
        }
        if let Some(reason) = cost.unavailable_reason {
            self.attributes.push(OtlpKeyValue::string(
                OmsGenAiAttr::COST_UNAVAILABLE_REASON,
                reason,
            ));
        }
        self
    }

    /// Mark the span as errored and attach `error.type` plus an optional error message.
    pub fn with_error(mut self, error_type: impl Into<String>, message: Option<String>) -> Self {
        self.attributes
            .push(OtlpKeyValue::string(GenAiAttr::ERROR_TYPE, error_type));
        self.status = OtlpSpanStatus {
            code: OtlpStatusCode::Error,
            message,
        };
        self
    }

    /// Append an additional structured attribute.
    pub fn with_attribute(mut self, attribute: OtlpKeyValue) -> Self {
        self.attributes.push(attribute);
        self
    }

    /// Append a timed span event.
    pub fn with_event(mut self, event: OtlpSpanEvent) -> Self {
        self.events.push(event);
        self
    }

    /// Finalize into an [`OtlpSpan`].
    pub fn build(self) -> OtlpSpan {
        let name = self.explicit_name.unwrap_or_else(|| match self.operation {
            GenAiOperation::Chat
            | GenAiOperation::Embeddings
            | GenAiOperation::GenerateContent
            | GenAiOperation::TextCompletion => match &self.request_model {
                Some(model) => format!("{} {model}", self.operation.as_str()),
                None => self.operation.as_str().to_owned(),
            },
            GenAiOperation::ExecuteTool => match &self.tool_name {
                Some(tool) => format!("execute_tool {tool}"),
                None => "execute_tool".to_owned(),
            },
            GenAiOperation::InvokeAgent => match &self.agent_name {
                Some(agent) => format!("invoke_agent {agent}"),
                None => "invoke_agent".to_owned(),
            },
            other => other.as_str().to_owned(),
        });

        let status = if self.status.code == OtlpStatusCode::Unset {
            OtlpSpanStatus {
                code: OtlpStatusCode::Ok,
                message: self.status.message,
            }
        } else {
            self.status
        };

        OtlpSpan {
            trace_id: self.trace_id,
            span_id: self.span_id,
            trace_state: None,
            parent_span_id: self.parent_span_id,
            name,
            kind: self.kind,
            start_time_unix_nano: self.start_time_unix_nano,
            end_time_unix_nano: self.end_time_unix_nano.max(self.start_time_unix_nano),
            attributes: self.attributes,
            dropped_attributes_count: 0,
            events: self.events,
            dropped_events_count: 0,
            links: Vec::new(),
            dropped_links_count: 0,
            status,
            flags: 1,
        }
    }

    /// Construct a GenAI-annotated [`OtlpSpan`] from an OMS [`TrajectoryEvent`].
    pub fn from_trajectory_event(
        event: &TrajectoryEvent,
        capture_message_content: bool,
    ) -> Result<OtlpSpan, OtlpError> {
        let trace_id = derive_trace_id(event.session_id);
        let span_id = derive_span_id(event.session_id, event.event_id, &event.category);
        let operation = classify_trajectory_operation(&event.category);

        let mut builder = Self::for_operation(operation, trace_id, span_id)
            .with_capture_message_content(capture_message_content)
            .with_timestamps_unix_ms(event.timestamp_unix_ms, event.timestamp_unix_ms)?
            .with_conversation_id(event.session_id.to_string())
            .with_attribute(OtlpKeyValue::string(
                OmsGenAiAttr::SESSION_ID,
                event.session_id.to_string(),
            ))
            .with_attribute(OtlpKeyValue::string(
                OmsGenAiAttr::TRAJECTORY_CATEGORY,
                event.category.clone(),
            ));

        let event_id_i64 = i64::try_from(event.event_id)
            .map_err(|_| OtlpError::ArithmeticOverflow("trajectory event_id to i64"))?;
        builder = builder.with_attribute(OtlpKeyValue::int(
            OmsGenAiAttr::TRAJECTORY_EVENT_ID,
            event_id_i64,
        ));
        if let Some(turn_id) = event.turn_id {
            builder = builder.with_attribute(OtlpKeyValue::string(
                OmsGenAiAttr::TURN_ID,
                turn_id.to_string(),
            ));
        }

        if let Some(obj) = event.redacted_payload_json.as_object() {
            if let Some(provider) = extract_str(obj, &["provider", "gen_ai.provider.name"]) {
                builder = builder.with_provider(provider);
            }
            if let Some(model) =
                extract_str(obj, &["model", "request_model", "gen_ai.request.model"])
            {
                builder = builder.with_request_model(model);
            }
            if let Some(resp_model) = extract_str(obj, &["response_model", "gen_ai.response.model"])
            {
                builder = builder.with_response_model(resp_model);
            }
            if let Some(resp_id) = extract_str(obj, &["response_id", "gen_ai.response.id"]) {
                builder = builder.with_response_id(resp_id);
            }
            if let Some(finish_reason) = extract_str(obj, &["finish_reason", "stop_reason"]) {
                builder = builder.with_finish_reasons(vec![finish_reason]);
            }
            if let Some(latency_ms) = extract_u64(obj, &["latency_ms", "duration_ms"]) {
                builder = builder.with_latency_ms(latency_ms)?;
            }
            if let Some(ttfc_ms) = extract_u64(obj, &["time_to_first_chunk_ms", "ttfc_ms"]) {
                builder = builder.with_time_to_first_chunk_ms(ttfc_ms);
            }

            let usage = extract_token_usage(obj);
            if usage != GenAiTokenUsage::default() {
                builder = builder.with_token_usage(usage)?;
            }

            if let Some(tool_name) = extract_str(obj, &["tool_name", "tool", "gen_ai.tool.name"]) {
                let status = extract_str(obj, &["status", "tool_status"])
                    .and_then(|raw| GenAiToolStatus::parse(&raw));
                let arguments = obj.get("arguments").map(Value::to_string);
                let result = obj
                    .get("result")
                    .or_else(|| obj.get("output"))
                    .map(Value::to_string);
                builder = builder.with_tool_call(GenAiToolCallMetadata {
                    tool_name,
                    tool_call_id: extract_str(obj, &["tool_call_id", "call_id", "logical_call_id"]),
                    tool_description: extract_str(obj, &["tool_description"]),
                    tool_type: extract_str(obj, &["tool_type"]),
                    status,
                    arguments,
                    result,
                    latency_ms: None,
                })?;
            }

            if let Some(err_type) = extract_str(obj, &["error_type", "error.type"]) {
                let err_msg = extract_str(obj, &["error", "error_message", "message"]);
                builder = builder.with_error(err_type, err_msg);
            } else if let Some(err_msg) = extract_str(obj, &["error", "error_message"]) {
                builder = builder.with_error("trajectory_error", Some(err_msg));
            }

            if capture_message_content {
                if let Some(text) = extract_str(obj, &["text", "content", "prompt"]) {
                    let attr_key = if event.category.to_ascii_lowercase().contains("assistant") {
                        GenAiAttr::OUTPUT_MESSAGES
                    } else {
                        GenAiAttr::INPUT_MESSAGES
                    };
                    builder = builder.with_attribute(OtlpKeyValue::string(attr_key, text));
                }
            }
        }

        Ok(builder.build())
    }
}

/// Construct a correlated [`OtlpLogRecord`] from a [`TrajectoryEvent`] and its derived [`OtlpSpan`].
pub fn log_record_from_trajectory_event(
    event: &TrajectoryEvent,
    observed_unix_ms: u64,
    span: &OtlpSpan,
    capture_message_content: bool,
) -> Result<OtlpLogRecord, OtlpError> {
    let time_unix_nano = unix_ms_to_ns(event.timestamp_unix_ms)?;
    let observed_time_unix_nano = unix_ms_to_ns(observed_unix_ms)?;

    let is_error = span.status.code == OtlpStatusCode::Error
        || event.category.to_ascii_lowercase().contains("error");
    let severity_number = if is_error {
        OtlpSeverityNumber::Error
    } else {
        OtlpSeverityNumber::Info
    };

    let mut attributes = vec![
        OtlpKeyValue::string(OmsGenAiAttr::SESSION_ID, event.session_id.to_string()),
        OtlpKeyValue::string(OmsGenAiAttr::TRAJECTORY_CATEGORY, event.category.clone()),
    ];
    let event_id_i64 = i64::try_from(event.event_id)
        .map_err(|_| OtlpError::ArithmeticOverflow("log trajectory event_id to i64"))?;
    attributes.push(OtlpKeyValue::int(
        OmsGenAiAttr::TRAJECTORY_EVENT_ID,
        event_id_i64,
    ));
    if let Some(turn_id) = event.turn_id {
        attributes.push(OtlpKeyValue::string(
            OmsGenAiAttr::TURN_ID,
            turn_id.to_string(),
        ));
    }
    for attr in &span.attributes {
        if matches!(
            attr.key.as_str(),
            GenAiAttr::PROVIDER_NAME
                | GenAiAttr::REQUEST_MODEL
                | GenAiAttr::TOOL_NAME
                | GenAiAttr::ERROR_TYPE
                | OmsGenAiAttr::TOOL_STATUS
        ) {
            attributes.push(attr.clone());
        }
    }

    let body_text = if capture_message_content {
        event.redacted_payload_json.to_string()
    } else if let Some(msg) = &span.status.message {
        msg.clone()
    } else {
        format!("trajectory event `{}`", event.category)
    };

    Ok(OtlpLogRecord {
        time_unix_nano,
        observed_time_unix_nano,
        severity_number,
        severity_text: Some(severity_number.as_severity_text().to_owned()),
        body: Some(OtlpAnyValue::String(body_text)),
        attributes,
        dropped_attributes_count: 0,
        flags: 1,
        trace_id: Some(span.trace_id),
        span_id: Some(span.span_id),
        event_name: Some(format!("oms.trajectory.{}", event.category)),
    })
}

fn classify_trajectory_operation(category: &str) -> GenAiOperation {
    match category.trim().to_ascii_lowercase().as_str() {
        "tool_call" | "toolcall" | "tool_result" | "toolresult" | "execute_tool" => {
            GenAiOperation::ExecuteTool
        }
        "chat" | "llm_call" | "assistant_message" | "model_call" | "reasoning" | "thinking" => {
            GenAiOperation::Chat
        }
        "handoff" => GenAiOperation::Handoff,
        "embeddings" => GenAiOperation::Embeddings,
        _ => GenAiOperation::InvokeAgent,
    }
}

fn push_opt_u64_attr(
    attributes: &mut Vec<OtlpKeyValue>,
    key: &'static str,
    value: Option<u64>,
) -> Result<(), OtlpError> {
    if let Some(raw) = value {
        let signed = i64::try_from(raw)
            .map_err(|_| OtlpError::ArithmeticOverflow("u64 attribute to i64"))?;
        attributes.push(OtlpKeyValue::int(key, signed));
    }
    Ok(())
}

pub(crate) fn extract_str(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(val) = map.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

pub(crate) fn extract_u64(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<u64> {
    for &key in keys {
        if let Some(val) = map.get(key).and_then(Value::as_u64) {
            return Some(val);
        }
    }
    None
}

pub(crate) fn extract_token_usage(map: &serde_json::Map<String, Value>) -> GenAiTokenUsage {
    let usage_obj = map.get("usage").and_then(Value::as_object).unwrap_or(map);
    GenAiTokenUsage {
        input_tokens: extract_u64(usage_obj, &["input_tokens", "inputTokens", "prompt_tokens"]),
        output_tokens: extract_u64(
            usage_obj,
            &["output_tokens", "outputTokens", "completion_tokens"],
        ),
        total_tokens: extract_u64(usage_obj, &["total_tokens", "totalTokens"]),
        cache_read_input_tokens: extract_u64(
            usage_obj,
            &[
                "cached_input_tokens",
                "cachedInputTokens",
                "cache_read_input_tokens",
            ],
        ),
        cache_creation_input_tokens: extract_u64(
            usage_obj,
            &[
                "cache_write_tokens",
                "cacheWriteTokens",
                "cache_creation_input_tokens",
            ],
        ),
        reasoning_output_tokens: extract_u64(
            usage_obj,
            &["reasoning_output_tokens", "reasoningOutputTokens"],
        ),
    }
}

/// Lossless-checked `u64` to `f64` helper avoiding narrowing casts.
pub(crate) fn u64_to_f64(value: u64) -> f64 {
    let high = u32::try_from(value >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(value & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(high).mul_add(4_294_967_296.0, f64::from(low))
}
