use std::collections::BTreeMap;

use super::CborValue;

use super::{CodecError, DecodeLimits, LimitKind, declared_limit_error, encode, limit_error};

/// Decodes exactly one canonical value and rejects trailing bytes.
///
/// In addition to validating canonical forms while parsing, this function
/// re-encodes the accepted value and requires byte-for-byte equality.
pub fn decode(input: &[u8], limits: DecodeLimits) -> Result<CborValue, CodecError> {
    if input.len() > limits.max_total_bytes {
        return Err(limit_error(
            LimitKind::TotalBytes,
            input.len(),
            limits.max_total_bytes,
        ));
    }

    let (value, consumed) = match parse(input, limits) {
        Ok(result) => result,
        Err(ParseFailure::NeedMore) => return Err(CodecError::UnexpectedEnd),
        Err(ParseFailure::Invalid(error)) => return Err(error),
    };
    if consumed != input.len() {
        return Err(CodecError::TrailingBytes);
    }
    let canonical = encode(&value, limits)?;
    if canonical != input {
        return Err(CodecError::NonCanonicalEncoding);
    }
    Ok(value)
}

/// Attempts to decode one canonical value from the beginning of `input`.
///
/// `Ok(None)` means that more bytes are required. `Ok(Some((value, used)))`
/// leaves any bytes after `used` to the caller. Frame parsing uses this form
/// only after enforcing its declared body length.
pub fn decode_prefix(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<Option<(CborValue, usize)>, CodecError> {
    if input.len() > limits.max_total_bytes {
        return Err(limit_error(
            LimitKind::TotalBytes,
            input.len(),
            limits.max_total_bytes,
        ));
    }
    match parse(input, limits) {
        Ok((value, consumed)) => {
            let canonical = encode(&value, limits)?;
            if canonical.as_slice() != &input[..consumed] {
                return Err(CodecError::NonCanonicalEncoding);
            }
            Ok(Some((value, consumed)))
        }
        Err(ParseFailure::NeedMore) => Ok(None),
        Err(ParseFailure::Invalid(error)) => Err(error),
    }
}

/// A bounded accumulator for one canonical, unframed CBOR value.
///
/// Call [`CanonicalAccumulator::finish`] only at the trusted message boundary.
/// Central HTTP endpoints supply a bounded complete record.
pub struct CanonicalAccumulator {
    bytes: Vec<u8>,
    limits: DecodeLimits,
    completed: bool,
}

impl CanonicalAccumulator {
    #[must_use]
    pub const fn new(limits: DecodeLimits) -> Self {
        Self {
            bytes: Vec::new(),
            limits,
            completed: false,
        }
    }

    /// Adds another bounded input fragment without attempting proportional
    /// allocation based on declarations within it.
    pub fn push(&mut self, fragment: &[u8]) -> Result<(), CodecError> {
        if self.completed {
            return Err(CodecError::DecoderAlreadyCompleted);
        }
        let declared = self
            .bytes
            .len()
            .checked_add(fragment.len())
            .ok_or_else(|| {
                limit_error(
                    LimitKind::TotalBytes,
                    usize::MAX,
                    self.limits.max_total_bytes,
                )
            })?;
        if declared > self.limits.max_total_bytes {
            return Err(limit_error(
                LimitKind::TotalBytes,
                declared,
                self.limits.max_total_bytes,
            ));
        }
        self.bytes
            .try_reserve(fragment.len())
            .map_err(|_| CodecError::AllocationFailed)?;
        self.bytes.extend_from_slice(fragment);
        Ok(())
    }

    /// Completes decoding at the caller-supplied message boundary.
    pub fn finish(&mut self) -> Result<CborValue, CodecError> {
        if self.completed {
            return Err(CodecError::DecoderAlreadyCompleted);
        }
        self.completed = true;
        decode(&self.bytes, self.limits)
    }

    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.bytes.len()
    }
}

enum ParseFailure {
    NeedMore,
    Invalid(CodecError),
}

type ParseResult<T> = Result<T, ParseFailure>;

impl From<CodecError> for ParseFailure {
    fn from(value: CodecError) -> Self {
        Self::Invalid(value)
    }
}

fn parse(input: &[u8], limits: DecodeLimits) -> ParseResult<(CborValue, usize)> {
    let mut parser = Parser {
        input,
        position: 0,
        limits,
        nodes: 0,
    };
    let value = parser.value(0)?;
    Ok((value, parser.position))
}

struct Parser<'a> {
    input: &'a [u8],
    position: usize,
    limits: DecodeLimits,
    nodes: usize,
}

impl Parser<'_> {
    fn value(&mut self, depth: usize) -> ParseResult<CborValue> {
        self.nodes = self.nodes.checked_add(1).ok_or_else(|| {
            ParseFailure::Invalid(limit_error(
                LimitKind::Nodes,
                usize::MAX,
                self.limits.max_nodes,
            ))
        })?;
        if self.nodes > self.limits.max_nodes {
            return Err(limit_error(LimitKind::Nodes, self.nodes, self.limits.max_nodes).into());
        }

        let initial = self.byte()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        match major {
            0 => Ok(CborValue::Unsigned(self.argument(additional)?)),
            1 => {
                let argument = self.argument(additional)?;
                if argument > i64::MAX as u64 {
                    return Err(CodecError::IntegerOutOfRange.into());
                }
                let value = -1_i128 - i128::from(argument);
                Ok(CborValue::Negative(value as i64))
            }
            2 => self.bytes(additional),
            3 => self.text(additional),
            4 => self.array(additional, depth),
            5 => self.map(additional, depth),
            6 => {
                self.argument(additional)?;
                Err(CodecError::ForbiddenTag.into())
            }
            7 => self.simple(additional),
            _ => unreachable!("three-bit CBOR major type"),
        }
    }

    fn bytes(&mut self, additional: u8) -> ParseResult<CborValue> {
        let declared = self.argument(additional)?;
        let length = self.bounded_length(
            LimitKind::ByteString,
            declared,
            self.limits.max_byte_string_bytes,
        )?;
        let bytes = self.slice(length)?;
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(length)
            .map_err(|_| ParseFailure::Invalid(CodecError::AllocationFailed))?;
        owned.extend_from_slice(bytes);
        Ok(CborValue::Bytes(owned))
    }

    fn text(&mut self, additional: u8) -> ParseResult<CborValue> {
        let declared = self.argument(additional)?;
        let length = self.bounded_length(
            LimitKind::TextString,
            declared,
            self.limits.max_text_string_bytes,
        )?;
        let bytes = self.slice(length)?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ParseFailure::Invalid(CodecError::InvalidUtf8))?;
        let mut owned = String::new();
        owned
            .try_reserve_exact(length)
            .map_err(|_| ParseFailure::Invalid(CodecError::AllocationFailed))?;
        owned.push_str(text);
        Ok(CborValue::Text(owned))
    }

    fn array(&mut self, additional: u8, depth: usize) -> ParseResult<CborValue> {
        self.check_depth(depth)?;
        let declared = self.argument(additional)?;
        let length = self.bounded_length(
            LimitKind::ArrayItems,
            declared,
            self.limits.max_collection_items,
        )?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(length)
            .map_err(|_| ParseFailure::Invalid(CodecError::AllocationFailed))?;
        for _ in 0..length {
            values.push(self.value(depth + 1)?);
        }
        Ok(CborValue::Array(values))
    }

    fn map(&mut self, additional: u8, depth: usize) -> ParseResult<CborValue> {
        self.check_depth(depth)?;
        let declared = self.argument(additional)?;
        let length = self.bounded_length(
            LimitKind::MapItems,
            declared,
            self.limits.max_collection_items,
        )?;
        let mut values = BTreeMap::new();
        let mut previous = None;
        for _ in 0..length {
            let key = self.unsigned_map_key()?;
            if let Some(previous) = previous {
                if key == previous {
                    return Err(CodecError::DuplicateMapKey.into());
                }
                if key < previous {
                    return Err(CodecError::NonCanonicalMapOrder.into());
                }
            }
            previous = Some(key);
            values.insert(key, self.value(depth + 1)?);
        }
        Ok(CborValue::Map(values))
    }

    fn unsigned_map_key(&mut self) -> ParseResult<u64> {
        let initial = self.byte()?;
        if initial >> 5 != 0 {
            return Err(CodecError::MapKeyNotUnsigned.into());
        }
        self.argument(initial & 0x1f)
    }

    fn simple(&mut self, additional: u8) -> ParseResult<CborValue> {
        match additional {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 => Ok(CborValue::Null),
            width @ 25..=27 => {
                // Consume the complete bit pattern so truncation remains
                // distinguishable; float payload bits are not CBOR arguments.
                let bytes = 1_usize << (width - 24);
                self.slice(bytes)?;
                Err(CodecError::ForbiddenFloat.into())
            }
            31 => Err(CodecError::IndefiniteLength.into()),
            28..=30 => Err(CodecError::ReservedAdditionalInformation.into()),
            24 => {
                self.byte()?;
                Err(CodecError::ForbiddenSimpleValue.into())
            }
            _ => Err(CodecError::ForbiddenSimpleValue.into()),
        }
    }

    fn argument(&mut self, additional: u8) -> ParseResult<u64> {
        match additional {
            value @ 0..=23 => Ok(u64::from(value)),
            24 => {
                let value = u64::from(self.byte()?);
                if value < 24 {
                    return Err(CodecError::NonCanonicalInteger.into());
                }
                Ok(value)
            }
            25 => {
                let value = u64::from(u16::from_be_bytes(self.array_bytes()?));
                if value <= u64::from(u8::MAX) {
                    return Err(CodecError::NonCanonicalInteger.into());
                }
                Ok(value)
            }
            26 => {
                let value = u64::from(u32::from_be_bytes(self.array_bytes()?));
                if value <= u64::from(u16::MAX) {
                    return Err(CodecError::NonCanonicalInteger.into());
                }
                Ok(value)
            }
            27 => {
                let value = u64::from_be_bytes(self.array_bytes()?);
                if value <= u64::from(u32::MAX) {
                    return Err(CodecError::NonCanonicalInteger.into());
                }
                Ok(value)
            }
            31 => Err(CodecError::IndefiniteLength.into()),
            _ => Err(CodecError::ReservedAdditionalInformation.into()),
        }
    }

    fn bounded_length(&self, kind: LimitKind, declared: u64, limit: usize) -> ParseResult<usize> {
        if declared > limit as u64 {
            return Err(declared_limit_error(kind, declared, limit).into());
        }
        usize::try_from(declared)
            .map_err(|_| ParseFailure::Invalid(declared_limit_error(kind, declared, limit)))
    }

    fn check_depth(&self, depth: usize) -> ParseResult<()> {
        let declared = depth.saturating_add(1);
        if declared > self.limits.max_nesting_depth {
            return Err(limit_error(
                LimitKind::NestingDepth,
                declared,
                self.limits.max_nesting_depth,
            )
            .into());
        }
        Ok(())
    }

    fn byte(&mut self) -> ParseResult<u8> {
        let byte = *self
            .input
            .get(self.position)
            .ok_or(ParseFailure::NeedMore)?;
        self.position += 1;
        Ok(byte)
    }

    fn array_bytes<const N: usize>(&mut self) -> ParseResult<[u8; N]> {
        let bytes = self.slice(N)?;
        let mut result = [0; N];
        result.copy_from_slice(bytes);
        Ok(result)
    }

    fn slice(&mut self, length: usize) -> ParseResult<&[u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ParseFailure::Invalid(CodecError::AllocationFailed))?;
        let bytes = self
            .input
            .get(self.position..end)
            .ok_or(ParseFailure::NeedMore)?;
        self.position = end;
        Ok(bytes)
    }
}
