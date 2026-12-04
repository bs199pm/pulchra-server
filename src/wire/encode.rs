use super::CborValue;

use super::{CodecError, DecodeLimits, LimitKind, limit_error};

/// Encodes one value using the restricted deterministic-CBOR profile.
pub fn encode(value: &CborValue, limits: DecodeLimits) -> Result<Vec<u8>, CodecError> {
    let mut encoder = Encoder {
        output: Vec::new(),
        measure_only: false,
        length: 0,
        limits,
        nodes: 0,
    };
    encoder.value(value, 0)?;
    Ok(encoder.output)
}

/// Validates and measures deterministic CBOR without allocating encoded output.
/// Uses the same traversal and limits as `encode`, so callers can reserve a
/// shared byte budget before serialization.
pub fn encoded_len(value: &CborValue, limits: DecodeLimits) -> Result<usize, CodecError> {
    let mut encoder = Encoder {
        output: Vec::new(),
        measure_only: true,
        length: 0,
        limits,
        nodes: 0,
    };
    encoder.value(value, 0)?;
    Ok(encoder.length)
}

struct Encoder {
    output: Vec<u8>,
    measure_only: bool,
    length: usize,
    limits: DecodeLimits,
    nodes: usize,
}

impl Encoder {
    fn value(&mut self, value: &CborValue, depth: usize) -> Result<(), CodecError> {
        self.nodes = self
            .nodes
            .checked_add(1)
            .ok_or_else(|| limit_error(LimitKind::Nodes, usize::MAX, self.limits.max_nodes))?;
        if self.nodes > self.limits.max_nodes {
            return Err(limit_error(
                LimitKind::Nodes,
                self.nodes,
                self.limits.max_nodes,
            ));
        }

        match value {
            CborValue::Unsigned(value) => self.argument(0, *value),
            CborValue::Negative(value) => {
                if *value >= 0 {
                    return Err(CodecError::InvalidNegativeValue);
                }
                let argument = u64::try_from(-1_i128 - i128::from(*value))
                    .map_err(|_| CodecError::IntegerOutOfRange)?;
                self.argument(1, argument)
            }
            CborValue::Bytes(bytes) => {
                self.check_len(
                    LimitKind::ByteString,
                    bytes.len(),
                    self.limits.max_byte_string_bytes,
                )?;
                self.argument(2, bytes.len() as u64)?;
                self.extend(bytes)
            }
            CborValue::Text(text) => {
                self.check_len(
                    LimitKind::TextString,
                    text.len(),
                    self.limits.max_text_string_bytes,
                )?;
                self.argument(3, text.len() as u64)?;
                self.extend(text.as_bytes())
            }
            CborValue::Array(values) => {
                self.check_depth(depth)?;
                self.check_len(
                    LimitKind::ArrayItems,
                    values.len(),
                    self.limits.max_collection_items,
                )?;
                self.argument(4, values.len() as u64)?;
                for item in values {
                    self.value(item, depth + 1)?;
                }
                Ok(())
            }
            CborValue::Map(values) => {
                self.check_depth(depth)?;
                self.check_len(
                    LimitKind::MapItems,
                    values.len(),
                    self.limits.max_collection_items,
                )?;
                self.argument(5, values.len() as u64)?;
                for (key, item) in values {
                    self.argument(0, *key)?;
                    self.value(item, depth + 1)?;
                }
                Ok(())
            }
            CborValue::Bool(false) => self.push(0xf4),
            CborValue::Bool(true) => self.push(0xf5),
            CborValue::Null => self.push(0xf6),
        }
    }

    fn check_depth(&self, depth: usize) -> Result<(), CodecError> {
        let declared = depth.saturating_add(1);
        if declared > self.limits.max_nesting_depth {
            return Err(limit_error(
                LimitKind::NestingDepth,
                declared,
                self.limits.max_nesting_depth,
            ));
        }
        Ok(())
    }

    fn check_len(&self, kind: LimitKind, len: usize, max: usize) -> Result<(), CodecError> {
        if len > max {
            return Err(limit_error(kind, len, max));
        }
        Ok(())
    }

    fn argument(&mut self, major: u8, argument: u64) -> Result<(), CodecError> {
        let prefix = major << 5;
        match argument {
            0..=23 => self.push(prefix | argument as u8),
            24..=0xff => {
                self.push(prefix | 24)?;
                self.push(argument as u8)
            }
            0x100..=0xffff => {
                self.push(prefix | 25)?;
                self.extend(&(argument as u16).to_be_bytes())
            }
            0x1_0000..=0xffff_ffff => {
                self.push(prefix | 26)?;
                self.extend(&(argument as u32).to_be_bytes())
            }
            _ => {
                self.push(prefix | 27)?;
                self.extend(&argument.to_be_bytes())
            }
        }
    }

    fn push(&mut self, byte: u8) -> Result<(), CodecError> {
        self.extend(&[byte])
    }

    fn extend(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        let declared = self.length.checked_add(bytes.len()).ok_or_else(|| {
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
        if !self.measure_only {
            self.output
                .try_reserve(bytes.len())
                .map_err(|_| CodecError::AllocationFailed)?;
            self.output.extend_from_slice(bytes);
        }
        self.length = declared;
        Ok(())
    }
}
