//! Lossless offset mapping between UTF-8 lossy views and raw byte payloads.
//!
//! Enables built-in ASCII/UTF-8 secret detectors to scan arbitrary binary buffers via a lossy
//! UTF-8 view while mapping every detected span back to exact byte slices of the original input,
//! so `oms-redaction-kernel` applies replacements directly on raw bytes without corrupting
//! unrelated invalid UTF-8 sequences to `U+FFFD`.

#[derive(Debug, Clone, Copy)]
struct InvalidUtf8Span {
    lossy_start: usize,
    lossy_end: usize,
    raw_end: usize,
}

enum ScanSourceKind<'a> {
    Utf8(&'a str),
    RawBytes {
        raw: &'a [u8],
        invalid_spans: Vec<InvalidUtf8Span>,
    },
}

/// Source buffer backing a built-in pattern scan (`utf8` zero-copy or `from_raw_bytes`
/// offset-mapped).
pub(super) struct ScanSource<'a> {
    kind: ScanSourceKind<'a>,
}

impl<'a> ScanSource<'a> {
    pub(super) const fn utf8(text: &'a str) -> Self {
        Self {
            kind: ScanSourceKind::Utf8(text),
        }
    }

    /// Build a lossy UTF-8 scanning view paired with a [`ScanSource`] offset table that maps
    /// every UTF-8 character boundary in the lossy string back to its exact byte index in `raw`.
    pub(super) fn from_raw_bytes(raw: &'a [u8]) -> (String, Self) {
        let mut lossy = String::with_capacity(raw.len());
        let mut invalid_spans = Vec::new();
        let mut raw_offset: usize = 0;

        for chunk in raw.utf8_chunks() {
            let valid = chunk.valid();
            if !valid.is_empty() {
                lossy.push_str(valid);
                raw_offset = raw_offset.saturating_add(valid.len());
            }
            let invalid = chunk.invalid();
            if !invalid.is_empty() {
                let lossy_start = lossy.len();
                lossy.push(char::REPLACEMENT_CHARACTER);
                let lossy_end = lossy.len();
                raw_offset = raw_offset.saturating_add(invalid.len());
                invalid_spans.push(InvalidUtf8Span {
                    lossy_start,
                    lossy_end,
                    raw_end: raw_offset,
                });
            }
        }

        (
            lossy,
            Self {
                kind: ScanSourceKind::RawBytes { raw, invalid_spans },
            },
        )
    }

    pub(super) const fn requires_utf8_boundaries(&self) -> bool {
        matches!(self.kind, ScanSourceKind::Utf8(_))
    }

    pub(super) fn resolve_slice(&self, start: usize, end: usize) -> Option<&'a [u8]> {
        match &self.kind {
            ScanSourceKind::Utf8(text) => text.get(start..end).map(str::as_bytes),
            ScanSourceKind::RawBytes { raw, invalid_spans } => {
                let raw_start = map_lossy_offset(invalid_spans, start, raw.len())?;
                let raw_end = map_lossy_offset(invalid_spans, end, raw.len())?;
                raw.get(raw_start..raw_end)
            }
        }
    }
}

fn map_lossy_offset(
    invalid_spans: &[InvalidUtf8Span],
    lossy_offset: usize,
    raw_len: usize,
) -> Option<usize> {
    let idx = invalid_spans.partition_point(|span| span.lossy_end <= lossy_offset);
    if invalid_spans
        .get(idx)
        .is_some_and(|next_span| lossy_offset > next_span.lossy_start)
    {
        return None;
    }
    let raw_offset = if let Some(prev_idx) = idx.checked_sub(1) {
        let prev_span = invalid_spans.get(prev_idx)?;
        let delta = lossy_offset.checked_sub(prev_span.lossy_end)?;
        prev_span.raw_end.checked_add(delta)?
    } else {
        lossy_offset
    };
    (raw_offset <= raw_len).then_some(raw_offset)
}
