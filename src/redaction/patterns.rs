//! Built-in zero-regex secret pattern extractors feeding `oms-redaction-kernel`.
//!
//! Extracts concrete secret spans from UTF-8 text into bounded [`LiteralRule`] tables so every
//! replacement is executed by [`oms_redaction_kernel::redact_multi_whole_exec`]:
//! - Terminated and unterminated `PEM` private key blocks (chunked safely up to 64 KiB).
//! - Arbitrary RFC 3986 URL userinfo credentials (`scheme://user:pass@host` and single-token
//!   `scheme://token@host`, using `rfind('@')` to avoid `@`-in-password leaks).
//! - Sensitive JSON, key-value, environment, and HTTP header assignments.
//! - `Bearer` / `Basic` authorization schemes including RFC 6750 `b64token` `'~'` characters.
//! - Compact 3-segment `JWT`s and well-known provider/cloud token prefixes.
//! - Recognizes immediately preceding ANSI CSI escape sequences (`\x1b[...<final>`) as valid
//!   word boundaries so colored log prefixes never mask credentials.

use oms_redaction_kernel::LiteralRule;

use crate::{
    error::OtlpError,
    redaction::{
        MAX_CHUNKED_SECRET_SPAN_BYTES, MAX_REDACTION_PATTERN_BYTES, REDACTED_MARKER,
        lossy::ScanSource,
    },
};

/// Minimum credential value length for `Bearer` / `Basic` auth schemes.
const MIN_AUTH_SCHEME_TOKEN_BYTES: usize = 6;

/// Minimum value length for sensitive key/value/JSON assignments.
const MIN_ASSIGNMENT_VALUE_BYTES: usize = 4;

/// Maximum quoted key byte length inspected during assignment scanning.
const MAX_QUOTED_KEY_BYTES: usize = 128;

/// Maximum RFC 3986 URL scheme length inspected before `://`.
const MAX_URL_SCHEME_BYTES: usize = 32;

/// Maximum ANSI CSI parameter/intermediate bytes inspected backwards for boundary detection.
const MAX_ANSI_CSI_LOOKBACK_BYTES: usize = 64;

/// Longest-first well-known provider and cloud credential token prefixes with minimum total length.
const KNOWN_SECRET_PREFIXES: &[(&str, usize)] = &[
    ("github_pat_", 24),
    ("sk-proj-", 16),
    ("sk-ant-", 16),
    ("sk-live-", 16),
    ("sk-test-", 16),
    ("glpat-", 14),
    ("xoxb-", 14),
    ("xoxp-", 14),
    ("xoxa-", 14),
    ("xoxr-", 14),
    ("pypi-", 14),
    ("ghp_", 14),
    ("gho_", 14),
    ("ghu_", 14),
    ("ghs_", 14),
    ("ghr_", 14),
    ("xai-", 14),
    ("gsk_", 14),
    ("npm_", 14),
    ("AIza", 16),
    ("AKIA", 20),
    ("ASIA", 20),
    ("sk-", 14),
    ("hf_", 12),
];

/// Longest-first sensitive assignment, JSON field, HTTP header, and telemetry attribute key names.
const SENSITIVE_ASSIGNMENT_KEYS: &[&str] = &[
    "aws_secret_access_key",
    "awssecretaccesskey",
    "proxy-authorization",
    "aws_access_key_id",
    "awsaccesskeyid",
    "aws_session_token",
    "awssessiontoken",
    "secret_access_key",
    "secretaccesskey",
    "dpop_private_key",
    "dpop-private-key",
    "dpopprivatekey",
    "x-honeycomb-team",
    "x-access-token",
    "x-secret-key",
    "x-auth-token",
    "authorization",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "client_secret",
    "client-secret",
    "clientsecret",
    "session_token",
    "session-token",
    "sessiontoken",
    "access_token",
    "access-token",
    "accesstoken",
    "bearer_token",
    "bearer-token",
    "bearertoken",
    "private_key",
    "private-key",
    "privatekey",
    "secret_key",
    "secret-key",
    "secretkey",
    "auth_token",
    "auth-token",
    "authtoken",
    "api_secret",
    "api-secret",
    "apisecret",
    "signing_key",
    "signing-key",
    "signingkey",
    "dd-api-key",
    "set-cookie",
    "x-api-key",
    "password",
    "api_key",
    "api-key",
    "apikey",
    "passwd",
    "cookie",
    "secret",
    "token",
];

pub(super) struct BuiltinRuleScan {
    pub(super) rules: Vec<LiteralRule>,
    pub(super) more_detected: bool,
}

struct RuleCollector<'a> {
    source: ScanSource<'a>,
    rules: Vec<LiteralRule>,
    max_rules: usize,
    more_detected: bool,
    fatal_error: Option<OtlpError>,
}

impl<'a> RuleCollector<'a> {
    const fn new(source: ScanSource<'a>, max_rules: usize) -> Self {
        Self {
            source,
            rules: Vec::new(),
            max_rules,
            more_detected: false,
            fatal_error: None,
        }
    }

    fn push_span(&mut self, start: usize, end: usize) {
        self.push_range(start, end, REDACTED_MARKER);
    }

    fn push_range(&mut self, start: usize, end: usize, replacement: &str) {
        if self.fatal_error.is_some() || start >= end {
            return;
        }
        let Some(pattern) = self.source.resolve_slice(start, end) else {
            self.fatal_error = Some(OtlpError::RedactionFailed(
                "failed to map detected secret span back to source bytes".to_owned(),
            ));
            return;
        };
        if pattern.is_empty() {
            return;
        }
        if pattern.len() > MAX_CHUNKED_SECRET_SPAN_BYTES {
            self.fatal_error = Some(OtlpError::RedactionFailed(format!(
                "detected secret span of {} bytes exceeds chunked ceiling of {MAX_CHUNKED_SECRET_SPAN_BYTES} bytes",
                pattern.len()
            )));
            return;
        }
        if pattern.len() <= MAX_REDACTION_PATTERN_BYTES {
            self.push_single_rule(pattern, replacement.as_bytes());
            return;
        }

        self.push_chunked_rule(pattern, replacement.as_bytes());
    }

    fn push_chunked_rule(&mut self, pattern: &[u8], replacement: &[u8]) {
        // Split oversized secret spans (such as 8192-bit PEM private keys) into bounded kernel
        // rules, enforcing UTF-8 char boundaries when scrubbing UTF-8 strings.
        let utf8_pattern = if self.source.requires_utf8_boundaries() {
            let Ok(text) = std::str::from_utf8(pattern) else {
                self.fatal_error = Some(OtlpError::RedactionFailed(
                    "oversized UTF-8 secret span was not valid UTF-8".to_owned(),
                ));
                return;
            };
            Some(text)
        } else {
            None
        };

        let mut chunks: Vec<(&[u8], &[u8])> = Vec::new();
        let mut start: usize = 0;
        while start < pattern.len() {
            let remaining = pattern.len().saturating_sub(start);
            let mut end = if remaining <= MAX_REDACTION_PATTERN_BYTES {
                pattern.len()
            } else {
                start.saturating_add(MAX_REDACTION_PATTERN_BYTES)
            };
            if let Some(text) = utf8_pattern {
                while end > start && !text.is_char_boundary(end) {
                    end = end.saturating_sub(1);
                }
                if end == start {
                    self.fatal_error = Some(OtlpError::RedactionFailed(
                        "unable to split oversized secret span on a UTF-8 boundary".to_owned(),
                    ));
                    return;
                }
            }
            if let Some(chunk) = pattern.get(start..end) {
                let chunk_replacement = if start == 0 { replacement } else { b"" };
                chunks.push((chunk, chunk_replacement));
            }
            start = end;
        }

        // Keep chunked multi-rule spans atomic within a single pass so the opening header of an
        // oversized secret (e.g. a PEM private key) is never stripped without its trailing chunks.
        let mut new_unique_rules: usize = 0;
        for (idx, &(chunk, _)) in chunks.iter().enumerate() {
            if chunk.is_empty()
                || self
                    .rules
                    .iter()
                    .any(|existing| existing.pattern.as_slice() == chunk)
                || chunks
                    .get(..idx)
                    .is_some_and(|prior| prior.iter().any(|&(seen, _)| seen == chunk))
            {
                continue;
            }
            new_unique_rules = new_unique_rules.saturating_add(1);
        }
        if self.rules.len().saturating_add(new_unique_rules) > self.max_rules {
            self.more_detected = true;
            return;
        }
        for (chunk, chunk_replacement) in chunks {
            self.push_single_rule(chunk, chunk_replacement);
        }
    }

    fn push_single_rule(&mut self, pattern: &[u8], replacement: &[u8]) {
        if pattern.is_empty()
            || self
                .rules
                .iter()
                .any(|existing| existing.pattern.as_slice() == pattern)
        {
            return;
        }
        if self.rules.len() >= self.max_rules {
            self.more_detected = true;
            return;
        }
        self.rules
            .push(LiteralRule::new(pattern.to_vec(), replacement.to_vec()));
    }

    fn finish(self) -> Result<BuiltinRuleScan, OtlpError> {
        if let Some(err) = self.fatal_error {
            return Err(err);
        }
        Ok(BuiltinRuleScan {
            rules: self.rules,
            more_detected: self.more_detected,
        })
    }
}

pub(super) fn extract_builtin_rules_str(
    input: &str,
    max_rules: usize,
) -> Result<BuiltinRuleScan, OtlpError> {
    let mut collector = RuleCollector::new(ScanSource::utf8(input), max_rules);
    scan_pem_private_keys(input, &mut collector);
    scan_url_userinfo(input, &mut collector);
    scan_text_tokens(input, &mut collector);
    collector.finish()
}

pub(super) fn extract_builtin_rules_bytes(
    input: &[u8],
    max_rules: usize,
) -> Result<BuiltinRuleScan, OtlpError> {
    if let Ok(utf8_text) = std::str::from_utf8(input) {
        return extract_builtin_rules_str(utf8_text, max_rules);
    }
    let (lossy, source) = ScanSource::from_raw_bytes(input);
    let mut collector = RuleCollector::new(source, max_rules);
    scan_pem_private_keys(&lossy, &mut collector);
    scan_url_userinfo(&lossy, &mut collector);
    scan_text_tokens(&lossy, &mut collector);
    collector.finish()
}

pub(super) fn match_sensitive_key_suffix(raw_key: &str) -> Option<&'static str> {
    let raw_bytes = raw_key.as_bytes();
    for &key in SENSITIVE_ASSIGNMENT_KEYS {
        if raw_key.len() < key.len() {
            continue;
        }
        let prefix_len = raw_key.len().saturating_sub(key.len());
        let suffix = raw_key.get(prefix_len..)?;
        if !suffix.eq_ignore_ascii_case(key) {
            continue;
        }
        if prefix_len == 0 {
            return Some(key);
        }
        let prev = raw_bytes.get(prefix_len.saturating_sub(1)).copied()?;
        let first = suffix.as_bytes().first().copied()?;
        let second = suffix.as_bytes().get(1).copied();
        if is_sensitive_prefix_boundary(prev, first, second) {
            return Some(key);
        }
    }
    None
}

/// Returns `true` when `prefix` ends with a complete ANSI CSI escape sequence (`ESC [ ... <final>`
/// or 8-bit UTF-8 C1 CSI `\u{009B} ... <final>`).
fn ends_with_ansi_csi(prefix: &[u8]) -> bool {
    let Some(&final_byte) = prefix.last() else {
        return false;
    };
    if !(0x40..=0x7e).contains(&final_byte) {
        return false;
    }
    let mut idx = prefix.len().saturating_sub(1);
    let min_idx = idx.saturating_sub(MAX_ANSI_CSI_LOOKBACK_BYTES);

    // Optional intermediate bytes `0x20..=0x2f`
    while idx > min_idx {
        let prev_idx = idx.saturating_sub(1);
        if prefix
            .get(prev_idx)
            .is_some_and(|&byte| (0x20..=0x2f).contains(&byte))
        {
            idx = prev_idx;
        } else {
            break;
        }
    }

    // Optional parameter bytes `0x30..=0x3f`
    while idx > min_idx {
        let prev_idx = idx.saturating_sub(1);
        if prefix
            .get(prev_idx)
            .is_some_and(|&byte| (0x30..=0x3f).contains(&byte))
        {
            idx = prev_idx;
        } else {
            break;
        }
    }

    // 7-bit CSI introducer: `ESC [` (`0x1b, 0x5b`)
    if idx >= 2
        && prefix.get(idx.saturating_sub(1)) == Some(&b'[')
        && prefix.get(idx.saturating_sub(2)) == Some(&0x1b)
    {
        return true;
    }

    // 8-bit UTF-8 C1 CSI introducer: `U+009B` (`0xc2, 0x9b`)
    idx >= 2
        && prefix.get(idx.saturating_sub(1)) == Some(&0x9b)
        && prefix.get(idx.saturating_sub(2)) == Some(&0xc2)
}

fn scan_pem_private_keys(text: &str, collector: &mut RuleCollector<'_>) {
    const BEGIN_MARKER: &str = "-----BEGIN ";
    const END_DASHER: &str = "-----";

    let mut pos: usize = 0;
    while pos < text.len() {
        let Some(rest) = text.get(pos..) else {
            break;
        };
        let Some(rel_begin) = rest.find(BEGIN_MARKER) else {
            break;
        };
        let begin_idx = pos.saturating_add(rel_begin);
        let Some(from_begin) = text.get(begin_idx..) else {
            break;
        };
        let Some(after_begin) = from_begin.get(BEGIN_MARKER.len()..) else {
            break;
        };
        let line_limit = after_begin.find(['\n', '\r']).unwrap_or(after_begin.len());
        let header_segment = after_begin.get(..line_limit).unwrap_or_default();

        let matched_header = header_segment.find(END_DASHER).and_then(|close_pos| {
            let candidate = header_segment.get(..close_pos).unwrap_or_default().trim();
            is_private_key_pem_label(candidate).then_some((candidate, close_pos))
        });

        let Some((label, close_pos)) = matched_header else {
            pos = begin_idx.saturating_add(BEGIN_MARKER.len());
            continue;
        };

        let expected_end = format!("-----END {label}-----");
        let body_start = BEGIN_MARKER
            .len()
            .saturating_add(close_pos)
            .saturating_add(END_DASHER.len());
        let after_header = from_begin.get(body_start..).unwrap_or_default();

        if let Some(end_pos) = after_header.find(&expected_end) {
            let total_len = body_start
                .saturating_add(end_pos)
                .saturating_add(expected_end.len());
            let end_idx = begin_idx.saturating_add(total_len);
            if from_begin.get(..total_len).is_some() {
                collector.push_span(begin_idx, end_idx);
            }
            pos = end_idx;
        } else {
            // Unterminated PEM private key block: fail closed through end of input.
            collector.push_span(begin_idx, text.len());
            break;
        }
    }
}

fn is_private_key_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label.contains("PRIVATE KEY")
        && label.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || matches!(byte, b' ' | b'-')
        })
}

/// Scan any RFC 3986 `scheme://userinfo@authority` URL and scrub both `user:pass@` and
/// single-token `token@` credentials using `rfind('@')` so `@` inside passwords cannot leak.
fn scan_url_userinfo(text: &str, collector: &mut RuleCollector<'_>) {
    let bytes = text.as_bytes();
    let mut search_from: usize = 0;

    while search_from < text.len() {
        let Some(tail) = text.get(search_from..) else {
            break;
        };
        let Some(rel_sep) = tail.find("://") else {
            break;
        };
        let sep_idx = search_from.saturating_add(rel_sep);
        let after_sep_idx = sep_idx.saturating_add(3);

        // Walk backward across valid RFC 3986 scheme bytes (`ALPHA *(ALPHA/DIGIT/"+"/"-"/".")`),
        // stopping immediately if the prefix ends with an ANSI CSI sequence (e.g. `\x1b[32mhttps://`).
        let min_scheme_start = sep_idx.saturating_sub(MAX_URL_SCHEME_BYTES);
        let mut scheme_start = sep_idx;
        while scheme_start > min_scheme_start {
            if ends_with_ansi_csi(bytes.get(..scheme_start).unwrap_or_default()) {
                break;
            }
            let prev_idx = scheme_start.saturating_sub(1);
            if bytes
                .get(prev_idx)
                .is_some_and(|&byte| is_scheme_continuation_byte(byte))
            {
                scheme_start = prev_idx;
            } else {
                break;
            }
        }

        let scheme_str = text.get(scheme_start..sep_idx).unwrap_or_default();
        let valid_scheme = !scheme_str.is_empty()
            && scheme_str
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic);
        let before_scheme = bytes.get(..scheme_start).unwrap_or_default();
        let valid_boundary = before_scheme.last().is_none_or(|&prev| {
            ends_with_ansi_csi(before_scheme)
                || (!prev.is_ascii_alphanumeric() && !matches!(prev, b'+' | b'-' | b'.' | b'_'))
        });

        if !valid_scheme || !valid_boundary {
            search_from = after_sep_idx;
            continue;
        }

        let after_scheme = text.get(after_sep_idx..).unwrap_or_default();
        let authority_len = after_scheme
            .bytes()
            .take_while(|byte| {
                !byte.is_ascii_whitespace()
                    && !matches!(
                        *byte,
                        b'/' | b'?'
                            | b'#'
                            | b'"'
                            | b'\''
                            | b'<'
                            | b'>'
                            | b')'
                            | b']'
                            | b','
                            | b';'
                            | 0x1b
                    )
            })
            .count();
        let authority = after_scheme.get(..authority_len).unwrap_or_default();

        // Use `rfind('@')` so passwords containing `@` (e.g. `https://u:p@ss@host`) are fully
        // captured up to the final host delimiter.
        if let Some(at_idx) = authority.rfind('@') {
            let userinfo = authority.get(..at_idx).unwrap_or_default();
            let host_part = authority
                .get(at_idx.saturating_add(1)..)
                .unwrap_or_default();
            if !userinfo.is_empty() && !host_part.is_empty() && userinfo != REDACTED_MARKER {
                let end_idx = after_sep_idx.saturating_add(at_idx).saturating_add(1);
                let replacement = format!("{scheme_str}://{REDACTED_MARKER}@");
                collector.push_range(scheme_start, end_idx, &replacement);
            }
        }

        search_from = after_sep_idx.saturating_add(authority_len);
    }
}

fn scan_text_tokens(text: &str, collector: &mut RuleCollector<'_>) {
    let bytes = text.as_bytes();
    let mut pos: usize = 0;

    while pos < bytes.len() {
        let Some(remaining) = text.get(pos..) else {
            break;
        };
        let prefix_bytes = bytes.get(..pos).unwrap_or_default();
        let preceded_by_ansi = ends_with_ansi_csi(prefix_bytes);
        let prev_byte = if preceded_by_ansi {
            None
        } else {
            prefix_bytes.last().copied()
        };
        let at_word_boundary =
            preceded_by_ansi || prev_byte.is_none_or(|prev| !prev.is_ascii_alphanumeric());

        if let Some((prefix_len, secret_len)) = match_sensitive_assignment(remaining, prev_byte) {
            let total_len = prefix_len.saturating_add(secret_len);
            if let Some(prefix) = remaining.get(..prefix_len) {
                let end_idx = pos.saturating_add(total_len);
                let replacement = format!("{prefix}{REDACTED_MARKER}");
                collector.push_range(pos, end_idx, &replacement);
            }
            pos = pos.saturating_add(total_len);
            continue;
        }

        if at_word_boundary {
            if let Some((prefix_len, secret_len)) = match_auth_scheme(remaining) {
                let total_len = prefix_len.saturating_add(secret_len);
                if let Some(prefix) = remaining.get(..prefix_len) {
                    let end_idx = pos.saturating_add(total_len);
                    let replacement = format!("{prefix}{REDACTED_MARKER}");
                    collector.push_range(pos, end_idx, &replacement);
                }
                pos = pos.saturating_add(total_len);
                continue;
            }
            if let Some(secret_len) = match_known_secret_prefix(remaining) {
                let end_idx = pos.saturating_add(secret_len);
                if remaining.get(..secret_len).is_some() {
                    collector.push_span(pos, end_idx);
                }
                pos = end_idx;
                continue;
            }
            if let Some(jwt_len) = match_jwt_token(remaining) {
                let end_idx = pos.saturating_add(jwt_len);
                if remaining.get(..jwt_len).is_some() {
                    collector.push_span(pos, end_idx);
                }
                pos = end_idx;
                continue;
            }
        }

        pos = advance_one_char(text, pos);
    }
}

fn advance_one_char(text: &str, pos: usize) -> usize {
    match text.get(pos..).and_then(|slice| slice.chars().next()) {
        Some(ch) => pos.saturating_add(ch.len_utf8()),
        None => text.len(),
    }
}

fn match_auth_scheme(tail: &str) -> Option<(usize, usize)> {
    for scheme in ["bearer", "basic"] {
        if tail.len() <= scheme.len() {
            continue;
        }
        if !tail
            .get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
        {
            continue;
        }
        let rest = tail.get(scheme.len()..)?;
        let ws_len = rest
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        if ws_len == 0 {
            continue;
        }
        let mut prefix_len = scheme.len().saturating_add(ws_len);
        let quote_byte = tail
            .as_bytes()
            .get(prefix_len)
            .copied()
            .filter(|byte| matches!(byte, b'"' | b'\''));
        if quote_byte.is_some() {
            prefix_len = prefix_len.saturating_add(1);
        }
        let val_tail = tail.get(prefix_len..)?;
        let token_len = match quote_byte {
            Some(quote) => take_quoted_value_len(val_tail, quote),
            None => take_unquoted_token_len(val_tail),
        };
        let raw_token = val_tail.get(..token_len)?;
        if raw_token.trim() == REDACTED_MARKER {
            return None;
        }
        if token_len >= MIN_AUTH_SCHEME_TOKEN_BYTES {
            return Some((prefix_len, token_len));
        }
    }
    None
}

fn match_known_secret_prefix(text: &str) -> Option<usize> {
    for &(prefix, min_total_len) in KNOWN_SECRET_PREFIXES {
        if text.starts_with(prefix) {
            let token_len = take_unquoted_token_len(text);
            if token_len >= min_total_len {
                return Some(token_len);
            }
        }
    }
    None
}

fn match_jwt_token(text: &str) -> Option<usize> {
    if !text.starts_with("eyJ") {
        return None;
    }
    let token_len = text
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        .count();
    let candidate = text.get(..token_len)?;
    let mut parts = candidate.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    let signature = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if header.len() >= 8 && payload.len() >= 4 && signature.len() >= 8 {
        Some(token_len)
    } else {
        None
    }
}

const fn is_scheme_continuation_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

const fn is_quoted_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/')
}

const fn is_sensitive_prefix_boundary(prev: u8, first: u8, second: Option<u8>) -> bool {
    !prev.is_ascii_alphanumeric()
        || ((prev.is_ascii_lowercase() || prev.is_ascii_digit()) && first.is_ascii_uppercase())
        || (prev.is_ascii_uppercase()
            && first.is_ascii_uppercase()
            && matches!(second, Some(byte) if byte.is_ascii_lowercase()))
}

fn match_sensitive_assignment(remaining: &str, prev_byte: Option<u8>) -> Option<(usize, usize)> {
    let key_quote = remaining
        .as_bytes()
        .first()
        .copied()
        .filter(|byte| matches!(byte, b'"' | b'\''));
    let (matched_key, mut consumed) =
        if let Some(quote) = key_quote {
            let key_slice = remaining.get(1..)?;
            let key_len = key_slice
                .bytes()
                .take(MAX_QUOTED_KEY_BYTES.saturating_add(1))
                .take_while(|&byte| is_quoted_key_byte(byte))
                .count();
            if key_len == 0 || key_len > MAX_QUOTED_KEY_BYTES {
                return None;
            }
            let close_pos = 1usize.saturating_add(key_len);
            if remaining.as_bytes().get(close_pos).copied() != Some(quote) {
                return None;
            }
            let raw_key = key_slice.get(..key_len)?;
            let matched = match_sensitive_key_suffix(raw_key)?;
            (matched, close_pos.saturating_add(1))
        } else {
            let first_byte = remaining.as_bytes().first().copied()?;
            if let Some(prev) = prev_byte {
                let second = remaining.as_bytes().get(1).copied();
                if !is_sensitive_prefix_boundary(prev, first_byte, second) {
                    return None;
                }
            }
            let mut found = None;
            for &key in SENSITIVE_ASSIGNMENT_KEYS {
                if remaining.len() < key.len() {
                    continue;
                }
                let Some(candidate) = remaining.get(..key.len()) else {
                    continue;
                };
                if !candidate.eq_ignore_ascii_case(key) {
                    continue;
                }
                if remaining.as_bytes().get(key.len()).is_some_and(|next| {
                    next.is_ascii_alphanumeric() || *next == b'_' || *next == b'-'
                }) {
                    continue;
                }
                found = Some((key, key.len()));
                break;
            }
            found?
        };

    let ws_before_sep = remaining
        .get(consumed..)?
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    consumed = consumed.saturating_add(ws_before_sep);

    let sep = remaining.as_bytes().get(consumed).copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    consumed = consumed.saturating_add(1);

    let ws_after_sep = remaining
        .get(consumed..)?
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    consumed = consumed.saturating_add(ws_after_sep);

    let val_quote = remaining
        .as_bytes()
        .get(consumed)
        .copied()
        .filter(|byte| matches!(byte, b'"' | b'\''));
    if val_quote.is_some() {
        consumed = consumed.saturating_add(1);
    }

    let val_tail = remaining.get(consumed..)?;
    let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
    let val_len = match val_quote {
        Some(quote) => take_quoted_value_len(val_tail, quote),
        None if is_auth_header => take_auth_header_value_len(val_tail),
        None => take_unquoted_assignment_len(val_tail),
    };
    let val_slice = val_tail.get(..val_len)?;
    if val_slice.trim() == REDACTED_MARKER || val_len < MIN_ASSIGNMENT_VALUE_BYTES {
        return None;
    }
    Some((consumed, val_len))
}

fn take_quoted_value_len(text: &str, quote: u8) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if matches!(byte, b'\n' | b'\r') {
            return text.get(..idx).map_or(0, |slice| slice.trim_end().len());
        }
        if byte == b'\\' {
            idx = advance_escaped_char(text, idx);
            continue;
        }
        if byte == quote {
            return idx;
        }
        idx = idx.saturating_add(1);
    }
    text.trim_end_matches(['\r', '\n']).len()
}

fn advance_escaped_char(text: &str, backslash_idx: usize) -> usize {
    let next_idx = backslash_idx.saturating_add(1);
    match text.get(next_idx..).and_then(|slice| slice.chars().next()) {
        Some(ch) => next_idx.saturating_add(ch.len_utf8()),
        None => text.len(),
    }
}

fn take_unquoted_token_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(REDACTED_MARKER))
        {
            idx = idx.saturating_add(REDACTED_MARKER.len());
            continue;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if !is_token_byte(byte) {
            break;
        }
        idx = idx.saturating_add(1);
    }
    idx
}

fn take_unquoted_assignment_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if text
            .get(idx..)
            .is_some_and(|rest| rest.starts_with(REDACTED_MARKER))
        {
            idx = idx.saturating_add(REDACTED_MARKER.len());
            continue;
        }
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if !is_assignment_value_byte(byte) {
            break;
        }
        idx = idx.saturating_add(1);
    }
    idx
}

fn take_auth_header_value_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if matches!(byte, b'\r' | b'\n' | b',' | b';' | b'}' | b']' | 0x1b) {
            break;
        }
        idx = idx.saturating_add(1);
    }
    text.get(..idx).map_or(0, |slice| slice.trim_end().len())
}

/// RFC 6750 `b64token` characters plus `_` and `=` for provider tokens and bearer/basic schemes.
const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b'~')
}

const fn is_assignment_value_byte(byte: u8) -> bool {
    is_token_byte(byte) || matches!(byte, b':' | b'@' | b'%' | b'$')
}
