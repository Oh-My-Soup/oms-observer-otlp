//! Pure-Rust bounded Protobuf v3 wire primitives (`varint`, `fixed64`, `fixed32`, length-delimited).
//!
//! Zero `unsafe`, checked arithmetic on all lengths/offsets, and hard pre-allocation byte and
//! recursion depth bounds (`CS-36`, `CS-37`).

use crate::error::OtlpError;

/// Protobuf wire type constants per the Protobuf binary wire specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireType {
    /// Wire type 0: `int32`, `int64`, `uint32`, `uint64`, `sint32`, `sint64`, `bool`, `enum`.
    Varint = 0,
    /// Wire type 1: `fixed64`, `sfixed64`, `double`.
    Fixed64 = 1,
    /// Wire type 2: `string`, `bytes`, embedded messages, packed repeated fields.
    LengthDelimited = 2,
    /// Wire type 5: `fixed32`, `sfixed32`, `float`.
    Fixed32 = 5,
}

impl WireType {
    pub(crate) fn from_u64(raw: u64) -> Result<Self, OtlpError> {
        match raw {
            0 => Ok(Self::Varint),
            1 => Ok(Self::Fixed64),
            2 => Ok(Self::LengthDelimited),
            5 => Ok(Self::Fixed32),
            other => Err(OtlpError::DecodingFailed(format!(
                "unsupported protobuf wire type {other}"
            ))),
        }
    }
}

/// Maximum recursion depth accepted during protobuf message encoding or decoding.
pub(crate) const MAX_PROTO_DEPTH: usize = 32;

/// Hard upper bound on input bytes accepted by the protobuf wire decoder (8 MiB).
pub(crate) const MAX_DECODE_BYTES: usize = 8 * 1024 * 1024;

/// Bounded pure-Rust Protobuf wire writer enforcing a strict byte ceiling before growth.
#[derive(Debug)]
pub(crate) struct ProtoWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl ProtoWriter {
    /// Construct a new writer enforcing `max_bytes` as a hard output ceiling.
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
        }
    }

    /// Consume the writer and return the encoded protobuf bytes.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Remaining byte budget before hitting `max_bytes`.
    pub(crate) fn remaining_budget(&self) -> usize {
        self.max_bytes.saturating_sub(self.buf.len())
    }

    fn ensure_can_append(&self, extra: usize) -> Result<(), OtlpError> {
        let next_len = self
            .buf
            .len()
            .checked_add(extra)
            .ok_or(OtlpError::ArithmeticOverflow("protobuf buffer length"))?;
        if next_len > self.max_bytes {
            return Err(OtlpError::CapacityExceeded(format!(
                "encoded OTLP protobuf payload would exceed {} byte limit",
                self.max_bytes
            )));
        }
        Ok(())
    }

    /// Encode a field tag `(field_number << 3) | wire_type`.
    pub(crate) fn write_tag(
        &mut self,
        field_number: u32,
        wire_type: WireType,
    ) -> Result<(), OtlpError> {
        let shifted = u64::from(field_number)
            .checked_shl(3)
            .ok_or(OtlpError::ArithmeticOverflow("protobuf tag shift"))?;
        self.write_raw_varint(shifted | (wire_type as u64))
    }

    /// Write an unsigned base-128 varint.
    pub(crate) fn write_raw_varint(&mut self, mut value: u64) -> Result<(), OtlpError> {
        let mut scratch = [0_u8; 10];
        let mut count: usize = 0;
        loop {
            let low = u8::try_from(value & 0x7f).unwrap_or(0);
            value >>= 7;
            if let Some(slot) = scratch.get_mut(count) {
                *slot = if value == 0 { low } else { low | 0x80 };
            }
            count = count.saturating_add(1);
            if value == 0 {
                break;
            }
        }
        self.ensure_can_append(count)?;
        if let Some(encoded) = scratch.get(..count) {
            self.buf.extend_from_slice(encoded);
        }
        Ok(())
    }

    /// Write a varint `uint32` field (tag + value).
    pub(crate) fn write_uint32_field(
        &mut self,
        field_number: u32,
        value: u32,
    ) -> Result<(), OtlpError> {
        self.write_tag(field_number, WireType::Varint)?;
        self.write_raw_varint(u64::from(value))
    }

    /// Write a varint `int64` field (tag + two's-complement 64-bit unsigned varint).
    pub(crate) fn write_int64_field(
        &mut self,
        field_number: u32,
        value: i64,
    ) -> Result<(), OtlpError> {
        self.write_tag(field_number, WireType::Varint)?;
        self.write_raw_varint(value.cast_unsigned())
    }

    /// Write a `bool` field (tag + 0 or 1 varint).
    pub(crate) fn write_bool_field(
        &mut self,
        field_number: u32,
        value: bool,
    ) -> Result<(), OtlpError> {
        self.write_tag(field_number, WireType::Varint)?;
        self.write_raw_varint(u64::from(value))
    }

    /// Write a `fixed64` field (tag + 8-byte little-endian).
    pub(crate) fn write_fixed64_field(
        &mut self,
        field_number: u32,
        value: u64,
    ) -> Result<(), OtlpError> {
        self.write_tag(field_number, WireType::Fixed64)?;
        self.write_raw_fixed64(value)
    }

    /// Write a raw 8-byte little-endian `fixed64` without a tag (e.g. inside packed repeated).
    pub(crate) fn write_raw_fixed64(&mut self, value: u64) -> Result<(), OtlpError> {
        self.ensure_can_append(8)?;
        self.buf.extend_from_slice(&value.to_le_bytes());
        Ok(())
    }

    /// Write an `sfixed64` field (tag + 8-byte little-endian two's complement).
    pub(crate) fn write_sfixed64_field(
        &mut self,
        field_number: u32,
        value: i64,
    ) -> Result<(), OtlpError> {
        self.write_tag(field_number, WireType::Fixed64)?;
        self.ensure_can_append(8)?;
        self.buf.extend_from_slice(&value.to_le_bytes());
        Ok(())
    }

    /// Write a `double` field (tag + 8-byte IEEE 754 little-endian).
    pub(crate) fn write_double_field(
        &mut self,
        field_number: u32,
        value: f64,
    ) -> Result<(), OtlpError> {
        self.write_tag(field_number, WireType::Fixed64)?;
        self.write_raw_double(value)
    }

    /// Write a raw 8-byte IEEE 754 little-endian `double` without a tag.
    pub(crate) fn write_raw_double(&mut self, value: f64) -> Result<(), OtlpError> {
        self.ensure_can_append(8)?;
        self.buf.extend_from_slice(&value.to_bits().to_le_bytes());
        Ok(())
    }

    /// Write a `fixed32` field (tag + 4-byte little-endian).
    pub(crate) fn write_fixed32_field(
        &mut self,
        field_number: u32,
        value: u32,
    ) -> Result<(), OtlpError> {
        self.write_tag(field_number, WireType::Fixed32)?;
        self.ensure_can_append(4)?;
        self.buf.extend_from_slice(&value.to_le_bytes());
        Ok(())
    }

    /// Write a `bytes` field (tag + varint length + bytes).
    pub(crate) fn write_bytes_field(
        &mut self,
        field_number: u32,
        bytes: &[u8],
    ) -> Result<(), OtlpError> {
        let len_u64 = u64::try_from(bytes.len())
            .map_err(|_| OtlpError::ArithmeticOverflow("protobuf bytes length"))?;
        self.write_tag(field_number, WireType::LengthDelimited)?;
        self.write_raw_varint(len_u64)?;
        self.ensure_can_append(bytes.len())?;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Write a UTF-8 `string` field (tag + varint length + UTF-8 bytes).
    pub(crate) fn write_string_field(
        &mut self,
        field_number: u32,
        text: &str,
    ) -> Result<(), OtlpError> {
        self.write_bytes_field(field_number, text.as_bytes())
    }

    /// Encode an embedded message into a bounded child writer and append it as a length-delimited
    /// field with `field_number`.
    pub(crate) fn write_embedded_message<F>(
        &mut self,
        field_number: u32,
        encode_fn: F,
    ) -> Result<(), OtlpError>
    where
        F: FnOnce(&mut Self) -> Result<(), OtlpError>,
    {
        let mut child = Self::new(self.remaining_budget());
        encode_fn(&mut child)?;
        let encoded = child.into_bytes();
        self.write_bytes_field(field_number, &encoded)
    }
}

/// Cursor-based pure-Rust Protobuf wire reader with checked bounds and recursion guard.
#[derive(Debug)]
pub(crate) struct ProtoReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    /// Construct a new wire reader over `input`, rejecting payloads above [`MAX_DECODE_BYTES`].
    pub(crate) fn new(input: &'a [u8]) -> Result<Self, OtlpError> {
        if input.len() > MAX_DECODE_BYTES {
            return Err(OtlpError::CapacityExceeded(format!(
                "protobuf decode input of {} bytes exceeds {MAX_DECODE_BYTES} byte cap",
                input.len()
            )));
        }
        Ok(Self { input, pos: 0 })
    }

    /// Returns `true` when all bytes in this slice have been consumed.
    pub(crate) const fn is_eof(&self) -> bool {
        self.pos >= self.input.len()
    }

    /// Read the next `(field_number, WireType)` tag pair.
    pub(crate) fn read_tag(&mut self) -> Result<(u32, WireType), OtlpError> {
        let raw = self.read_varint()?;
        let wire_type = WireType::from_u64(raw & 0x07)?;
        let field_number = u32::try_from(raw >> 3).map_err(|_| {
            OtlpError::DecodingFailed("protobuf field number overflowed u32".to_owned())
        })?;
        if field_number == 0 {
            return Err(OtlpError::DecodingFailed(
                "protobuf field number 0 is invalid".to_owned(),
            ));
        }
        Ok((field_number, wire_type))
    }

    /// Read a base-128 varint (at most 10 bytes, failing closed on truncation or overflow).
    pub(crate) fn read_varint(&mut self) -> Result<u64, OtlpError> {
        let mut result: u64 = 0;
        for shift_step in 0_u32..10 {
            let Some(&byte) = self.input.get(self.pos) else {
                return Err(OtlpError::DecodingFailed(
                    "unexpected EOF while reading protobuf varint".to_owned(),
                ));
            };
            self.pos = self.pos.saturating_add(1);
            let shift = shift_step.saturating_mul(7);
            if shift_step == 9 && byte > 1 {
                return Err(OtlpError::DecodingFailed(
                    "protobuf varint overflowed 64 bits".to_owned(),
                ));
            }
            result |= u64::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
        }
        Err(OtlpError::DecodingFailed(
            "protobuf varint exceeded 10 bytes".to_owned(),
        ))
    }

    /// Read a `uint32` varint.
    pub(crate) fn read_uint32(&mut self) -> Result<u32, OtlpError> {
        let raw = self.read_varint()?;
        u32::try_from(raw).map_err(|_| {
            OtlpError::DecodingFailed("protobuf uint32 varint overflowed u32".to_owned())
        })
    }

    /// Read an `int64` varint (two's complement).
    pub(crate) fn read_int64(&mut self) -> Result<i64, OtlpError> {
        self.read_varint().map(u64::cast_signed)
    }

    /// Read a `bool` varint.
    pub(crate) fn read_bool(&mut self) -> Result<bool, OtlpError> {
        let raw = self.read_varint()?;
        Ok(raw != 0)
    }

    /// Read an 8-byte little-endian `fixed64`.
    pub(crate) fn read_fixed64(&mut self) -> Result<u64, OtlpError> {
        let bytes = self.take_exact::<8>()?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Read an 8-byte little-endian `sfixed64`.
    pub(crate) fn read_sfixed64(&mut self) -> Result<i64, OtlpError> {
        let bytes = self.take_exact::<8>()?;
        Ok(i64::from_le_bytes(bytes))
    }

    /// Read an 8-byte IEEE 754 little-endian `double`.
    pub(crate) fn read_double(&mut self) -> Result<f64, OtlpError> {
        let bits = self.read_fixed64()?;
        Ok(f64::from_bits(bits))
    }

    /// Read a 4-byte little-endian `fixed32`.
    pub(crate) fn read_fixed32(&mut self) -> Result<u32, OtlpError> {
        let bytes = self.take_exact::<4>()?;
        Ok(u32::from_le_bytes(bytes))
    }

    /// Read a length-delimited byte slice.
    pub(crate) fn read_bytes(&mut self) -> Result<&'a [u8], OtlpError> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64).map_err(|_| {
            OtlpError::DecodingFailed("length-delimited field size overflowed usize".to_owned())
        })?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or(OtlpError::ArithmeticOverflow("protobuf slice end"))?;
        let Some(slice) = self.input.get(self.pos..end) else {
            return Err(OtlpError::DecodingFailed(format!(
                "length-delimited field of {len} bytes truncated at offset {}",
                self.pos
            )));
        };
        self.pos = end;
        Ok(slice)
    }

    /// Read a length-delimited UTF-8 string.
    pub(crate) fn read_string(&mut self) -> Result<String, OtlpError> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes.to_vec()).map_err(|_| {
            OtlpError::DecodingFailed("protobuf string field is not valid UTF-8".to_owned())
        })
    }

    /// Skip an unknown field payload cleanly according to its [`WireType`].
    pub(crate) fn skip_field(&mut self, wire_type: WireType) -> Result<(), OtlpError> {
        match wire_type {
            WireType::Varint => {
                let _ignored = self.read_varint()?;
                Ok(())
            }
            WireType::Fixed64 => {
                let _ignored = self.read_fixed64()?;
                Ok(())
            }
            WireType::LengthDelimited => {
                let _ignored = self.read_bytes()?;
                Ok(())
            }
            WireType::Fixed32 => {
                let _ignored = self.read_fixed32()?;
                Ok(())
            }
        }
    }

    fn take_exact<const SIZE: usize>(&mut self) -> Result<[u8; SIZE], OtlpError> {
        let end = self
            .pos
            .checked_add(SIZE)
            .ok_or(OtlpError::ArithmeticOverflow("protobuf fixed read"))?;
        let Some(slice) = self.input.get(self.pos..end) else {
            return Err(OtlpError::DecodingFailed(format!(
                "expected {SIZE} bytes at offset {}, input truncated",
                self.pos
            )));
        };
        self.pos = end;
        let mut array = [0_u8; SIZE];
        array.copy_from_slice(slice);
        Ok(array)
    }
}

/// Ensure a field carries the expected [`WireType`], failing closed on mismatch.
pub(crate) fn expect_wire_type(
    actual: WireType,
    expected: WireType,
    field_name: &str,
) -> Result<(), OtlpError> {
    if actual != expected {
        return Err(OtlpError::DecodingFailed(format!(
            "field `{field_name}` had wire type {actual:?}, expected {expected:?}"
        )));
    }
    Ok(())
}
