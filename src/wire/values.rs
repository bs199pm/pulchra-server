//! Shared, framework-neutral protocol value types.
//!
//! This crate intentionally contains no wire-format, cryptographic, storage,
//! or application semantics. [`CborValue`] is the value model accepted by the
//! restricted PULCHRA deterministic-CBOR codec.

use std::collections::BTreeMap;
use std::fmt;




/// An unsigned-integer-keyed CBOR map.
///
/// A `BTreeMap` makes duplicate keys unrepresentable and retains the numeric
/// order that is also the RFC 8949 deterministic order for unsigned integers.
pub type CborMap = BTreeMap<u64, CborValue>;

/// Values admitted by the PULCHRA/0.2 restricted deterministic-CBOR profile.
///
/// Floating-point values, tags, undefined values, generic simple values, and
/// indefinite-length containers deliberately have no representation here.
#[derive(Clone, PartialEq, Eq)]
pub enum CborValue {
    /// An unsigned integer in the complete CBOR `u64` range.
    Unsigned(u64),
    /// A negative integer in the Rust `i64` range.
    ///
    /// The encoder rejects a non-negative value placed in this variant.
    Negative(i64),
    /// A definite-length byte string.
    Bytes(Vec<u8>),
    /// A definite-length, valid UTF-8 text string. No normalization is done.
    Text(String),
    /// A definite-length array.
    Array(Vec<CborValue>),
    /// A definite-length map whose keys are unsigned integers.
    Map(CborMap),
    /// A Boolean value.
    Bool(bool),
    /// The CBOR null value.
    Null,
}

impl CborValue {
    /// Constructs an empty unsigned-integer-keyed map.
    #[must_use]
    pub fn empty_map() -> Self {
        Self::Map(CborMap::new())
    }
}

/// Redact byte and text contents because generic CBOR values may hold secrets.
/// Container shapes and integer values remain visible for structural diagnostics.
impl fmt::Debug for CborValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned(value) => formatter.debug_tuple("Unsigned").field(value).finish(),
            Self::Negative(value) => formatter.debug_tuple("Negative").field(value).finish(),
            Self::Bytes(value) => formatter
                .debug_struct("Bytes")
                .field("len", &value.len())
                .finish(),
            Self::Text(value) => formatter
                .debug_struct("Text")
                .field("utf8_bytes", &value.len())
                .finish(),
            Self::Array(values) => formatter.debug_tuple("Array").field(values).finish(),
            Self::Map(values) => formatter.debug_tuple("Map").field(values).finish(),
            Self::Bool(value) => formatter.debug_tuple("Bool").field(value).finish(),
            Self::Null => formatter.write_str("Null"),
        }
    }
}

impl From<u64> for CborValue {
    fn from(value: u64) -> Self {
        Self::Unsigned(value)
    }
}

impl From<bool> for CborValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<String> for CborValue {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for CborValue {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<Vec<u8>> for CborValue {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}
