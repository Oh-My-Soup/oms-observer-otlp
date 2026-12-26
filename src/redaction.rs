//! Mandatory pre-egress redaction powered by `oms-redaction-kernel`.
//!
//! Every OTLP span, metric, log record, resource, instrumentation scope, attribute, and collector
//! error payload passes through [`OtlpRedactor`] BEFORE protobuf serialization or egress.
//!
//! All replacements are executed through [`oms_redaction_kernel::redact_multi_whole_exec`] in
//! bounded passes, scrubbing:
//! - Explicit caller-registered secret literals (`>= 8` bytes, zeroized on drop, redacted `Debug`).
//! - Terminated and unterminated `PEM` private key blocks (chunked safely up to 64 KiB).
//! - Compact 3-segment `JWT`s (`eyJ<header>.<payload>.<signature>`).
//! - `Bearer` and `Basic` authorization schemes (case-insensitive, spaces or tabs, RFC 6750 `~`).
//! - Sensitive JSON, key-value, environment, and HTTP header assignments.
//! - Well-known provider and cloud token prefixes (`sk-`, `sk-proj-`, `sk-ant-`, `ghp_`,
//!   `github_pat_`, `glpat-`, `AIza`, `AKIA`, `ASIA`, `xoxb-`, `xai-`, `gsk_`, `hf_`, etc.).
//! - Arbitrary RFC 3986 URL userinfo credentials (`scheme://user:pass@host`, `scheme://token@host`).

mod patterns;

use std::fmt;

use oms_redaction_kernel::{LiteralRule, RedactionKernelError, redact_multi_whole_exec};
use zeroize::Zeroizing;

use self::patterns::{extract_builtin_rules_str, match_sensitive_key_suffix};
use crate::error::OtlpError;

/// Canonical sentinel written whenever sensitive material is scrubbed.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Minimum byte length for explicitly registered literal secrets.
pub const MIN_REDACTED_SECRET_BYTES: usize = 8;

/// Hard upper bound on literal rules processed per `oms-redaction-kernel` pass.
pub const MAX_REDACTION_RULES: usize = 256;

/// Hard upper bound on a single redaction pattern length in bytes.
pub const MAX_REDACTION_PATTERN_BYTES: usize = 4_096;

/// Maximum bounded built-in detection passes executed per payload before failing closed.
pub const MAX_BUILTIN_REDACTION_PASSES: usize = 16;

/// Maximum single detected secret span size chunked across kernel rules (64 KiB).
pub const MAX_CHUNKED_SECRET_SPAN_BYTES: usize = 64 * 1024;

/// Result of a redaction pass pairing the scrubbed output with the replacement count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionOutput<T> {
    /// Scrubbed payload safe for encoding and egress.
    pub value: T,
    /// Number of bounded redaction rules / literal passes applied (`> 0` when modified).
    pub redactions_applied: usize,
}

#[derive(Clone)]
struct SecretLiteralRule {
    pattern: Zeroizing<Vec<u8>>,
    replacement: Vec<u8>,
}

/// Mandatory pre-egress secret redactor backed by `oms-redaction-kernel`.
///
/// Explicit secret literals are zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct OtlpRedactor {
    explicit_rules: Vec<SecretLiteralRule>,
}

impl Default for OtlpRedactor {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for OtlpRedactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtlpRedactor")
            .field("explicit_rule_count", &self.explicit_rules.len())
            .finish()
    }
}

impl OtlpRedactor {
    /// Construct an [`OtlpRedactor`] with all built-in detectors enabled and no explicit literals.
    pub const fn new() -> Self {
        Self {
            explicit_rules: Vec::new(),
        }
    }

    /// Construct an [`OtlpRedactor`] seeded with explicit caller-registered secret literals.
    pub fn with_secrets<I, S>(secrets: I) -> Result<Self, OtlpError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut redactor = Self::new();
        for secret in secrets {
            redactor.register_secret(secret.as_ref())?;
        }
        Ok(redactor)
    }

    /// Register an additional literal secret (`>= 8` bytes, `<= 4096` bytes) to scrub via
    /// `oms-redaction-kernel`.
    pub fn register_secret(&mut self, secret: &[u8]) -> Result<(), OtlpError> {
        if secret.len() < MIN_REDACTED_SECRET_BYTES {
            return Ok(());
        }
        if secret.len() > MAX_REDACTION_PATTERN_BYTES {
            return Err(OtlpError::RedactionFailed(format!(
                "secret literal length {} exceeds maximum of {MAX_REDACTION_PATTERN_BYTES} bytes",
                secret.len()
            )));
        }
        if self
            .explicit_rules
            .iter()
            .any(|existing| existing.pattern.as_slice() == secret)
        {
            return Ok(());
        }
        if self.explicit_rules.len() >= MAX_REDACTION_RULES {
            return Err(OtlpError::CapacityExceeded(format!(
                "redactor reached maximum of {MAX_REDACTION_RULES} registered secret rules"
            )));
        }
        self.explicit_rules.push(SecretLiteralRule {
            pattern: Zeroizing::new(secret.to_vec()),
            replacement: REDACTED_MARKER.as_bytes().to_vec(),
        });
        Ok(())
    }

    /// Number of explicitly registered literal secret rules.
    pub fn explicit_rule_count(&self) -> usize {
        self.explicit_rules.len()
    }

    /// Scrub UTF-8 text through `oms-redaction-kernel`, failing closed if detected secrets
    /// cannot be completely removed within bounded passes.
    pub fn redact_str(&self, input: &str) -> Result<RedactionOutput<String>, OtlpError> {
        if input.is_empty() {
            return Ok(RedactionOutput {
                value: String::new(),
                redactions_applied: 0,
            });
        }

        let explicit = self.compiled_explicit_rules();
        let mut current = if explicit.is_empty() {
            input.to_owned()
        } else {
            let scrubbed_bytes =
                redact_multi_whole_exec(&explicit, input.as_bytes()).map_err(map_kernel_error)?;
            String::from_utf8(scrubbed_bytes).map_err(|_| {
                OtlpError::RedactionFailed(
                    "redaction kernel produced non-UTF-8 output for UTF-8 input".to_owned(),
                )
            })?
        };
        let mut redactions_applied = usize::from(current != input);

        let mut completed = false;
        for _pass in 0..MAX_BUILTIN_REDACTION_PASSES {
            let scan = extract_builtin_rules_str(&current, MAX_REDACTION_RULES)?;
            if scan.rules.is_empty() {
                completed = true;
                break;
            }
            let next_bytes = redact_multi_whole_exec(&scan.rules, current.as_bytes())
                .map_err(map_kernel_error)?;
            let next = String::from_utf8(next_bytes).map_err(|_| {
                OtlpError::RedactionFailed(
                    "redaction kernel produced non-UTF-8 output during built-in pass".to_owned(),
                )
            })?;
            if next == current {
                return Err(OtlpError::RedactionFailed(
                    "built-in redaction pass made no progress while secrets were detected"
                        .to_owned(),
                ));
            }
            redactions_applied = redactions_applied.saturating_add(scan.rules.len());
            current = next;
            if !scan.more_detected {
                completed = true;
                break;
            }
        }

        if !completed {
            let residual = extract_builtin_rules_str(&current, 1)?;
            if !residual.rules.is_empty() || residual.more_detected {
                return Err(OtlpError::RedactionFailed(format!(
                    "payload exceeded maximum of {MAX_BUILTIN_REDACTION_PASSES} redaction passes with unscrubbed secrets remaining"
                )));
            }
        }

        Ok(RedactionOutput {
            value: current,
            redactions_applied,
        })
    }

    /// Scrub raw byte payloads (e.g. `AnyValue::Bytes` or HTTP error bodies) through
    /// `oms-redaction-kernel`.
    pub fn redact_bytes(&self, input: &[u8]) -> Result<RedactionOutput<Vec<u8>>, OtlpError> {
        if input.is_empty() {
            return Ok(RedactionOutput {
                value: Vec::new(),
                redactions_applied: 0,
            });
        }

        let explicit = self.compiled_explicit_rules();
        let after_explicit = if explicit.is_empty() {
            input.to_vec()
        } else {
            redact_multi_whole_exec(&explicit, input).map_err(map_kernel_error)?
        };
        let explicit_hit = usize::from(after_explicit.as_slice() != input);

        // If valid UTF-8, run full UTF-8 pattern scrubbing directly; otherwise scrub lossily so
        // binary buffers containing embedded ASCII secrets cannot smuggle credentials out.
        if let Ok(utf8_text) = std::str::from_utf8(&after_explicit) {
            let text_out = self.redact_str(utf8_text)?;
            Ok(RedactionOutput {
                value: text_out.value.into_bytes(),
                redactions_applied: explicit_hit.saturating_add(text_out.redactions_applied),
            })
        } else {
            let lossy = String::from_utf8_lossy(&after_explicit);
            let scan = extract_builtin_rules_str(&lossy, MAX_REDACTION_RULES)?;
            if scan.rules.is_empty() && !scan.more_detected {
                return Ok(RedactionOutput {
                    value: after_explicit,
                    redactions_applied: explicit_hit,
                });
            }
            let text_out = self.redact_str(&lossy)?;
            Ok(RedactionOutput {
                value: text_out.value.into_bytes(),
                redactions_applied: explicit_hit.saturating_add(text_out.redactions_applied),
            })
        }
    }

    fn compiled_explicit_rules(&self) -> Vec<LiteralRule> {
        self.explicit_rules
            .iter()
            .map(|rule| LiteralRule::new(rule.pattern.to_vec(), rule.replacement.clone()))
            .collect()
    }
}

/// Returns `true` if an attribute or HTTP header key names a sensitive credential field
/// (e.g. `authorization`, `api_key`, `http.request.header.x-api-key`, `dbPassword`).
pub fn is_sensitive_attribute_key(raw_key: &str) -> bool {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return false;
    }
    match_sensitive_key_suffix(trimmed).is_some()
}

fn map_kernel_error(err: RedactionKernelError) -> OtlpError {
    match err {
        RedactionKernelError::EmptyPattern => {
            OtlpError::RedactionFailed("empty literal redaction pattern rejected".to_owned())
        }
        RedactionKernelError::PatternTooLong => {
            OtlpError::RedactionFailed("literal redaction pattern exceeded length cap".to_owned())
        }
        RedactionKernelError::InvalidMaxPatternLen => {
            OtlpError::RedactionFailed("invalid redaction max pattern length".to_owned())
        }
    }
}
