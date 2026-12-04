//! Bounded deterministic-CBOR encoding, decoding, and stream framing.
//!
//! The codec implements only the restricted profile frozen in wire-registry
//! revision 2. Domain record layouts and authorization rules belong in their
//! respective protocol crates.

mod decode;
mod encode;
mod values;


use std::fmt;

pub use decode::{CanonicalAccumulator, decode, decode_prefix};
pub use encode::{encode, encoded_len};

pub use values::{CborMap, CborValue};

/// The largest registered PULCHRA/0.2 stream frame (8 MiB).
pub const MAX_TRANSFER_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// The registered pre-authentication stream-frame limit (64 KiB).
pub const MAX_PRE_AUTHENTICATION_FRAME_BYTES: usize = 64 * 1024;

/// Allocation and recursion limits applied while decoding a single value.
///
/// Protocol modules should narrow these values to the registered limit for
/// the structure or stream they are parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Maximum encoded bytes for one complete value.
    pub max_total_bytes: usize,
    /// Maximum bytes declared by one byte string.
    pub max_byte_string_bytes: usize,
    /// Maximum UTF-8 bytes declared by one text string.
    pub max_text_string_bytes: usize,
    /// Maximum entries declared by one array or map.
    pub max_collection_items: usize,
    /// Maximum total values, including map values but excluding map keys.
    pub max_nodes: usize,
    /// Maximum nested container depth. A scalar has depth zero.
    pub max_nesting_depth: usize,
}

impl DecodeLimits {
    /// Creates a conservative profile bounded by a specific encoded size.
    #[must_use]
    pub const fn bounded(max_total_bytes: usize) -> Self {
        Self {
            max_total_bytes,
            max_byte_string_bytes: max_total_bytes,
            max_text_string_bytes: max_total_bytes,
            max_collection_items: 65_536,
            max_nodes: 262_144,
            max_nesting_depth: 64,
        }
    }
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self::bounded(MAX_TRANSFER_FRAME_BYTES)
    }
}

/// The kind of declared item that exceeded a configured bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    TotalBytes,
    ByteString,
    TextString,
    ArrayItems,
    MapItems,
    Nodes,
    NestingDepth,
    FrameBytes,
}

impl fmt::Display for LimitKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TotalBytes => "total bytes",
            Self::ByteString => "byte string",
            Self::TextString => "text string",
            Self::ArrayItems => "array items",
            Self::MapItems => "map items",
            Self::Nodes => "nodes",
            Self::NestingDepth => "nesting depth",
            Self::FrameBytes => "frame bytes",
        })
    }
}

/// A deterministic-CBOR or framing failure.
///
/// Errors intentionally contain no input bytes or string contents.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodecError {
    #[error("input ended before the value was complete")]
    UnexpectedEnd,
    #[error("bytes remain after the complete CBOR value")]
    TrailingBytes,
    #[error("{kind} limit exceeded: declared {declared}, limit {limit}")]
    LimitExceeded {
        kind: LimitKind,
        declared: u64,
        limit: usize,
    },
    #[error("indefinite-length CBOR is forbidden")]
    IndefiniteLength,
    #[error("floating-point CBOR is forbidden")]
    ForbiddenFloat,
    #[error("CBOR tags are forbidden")]
    ForbiddenTag,
    #[error("unsupported CBOR simple value")]
    ForbiddenSimpleValue,
    #[error("map key is not an unsigned integer")]
    MapKeyNotUnsigned,
    #[error("duplicate map key")]
    DuplicateMapKey,
    #[error("map keys are not in deterministic order")]
    NonCanonicalMapOrder,
    #[error("integer or length is not minimally encoded")]
    NonCanonicalInteger,
    #[error("negative integer is outside the i64 range")]
    IntegerOutOfRange,
    #[error("the Negative value variant contains a non-negative integer")]
    InvalidNegativeValue,
    #[error("text string is not valid UTF-8")]
    InvalidUtf8,
    #[error("reserved CBOR additional information value")]
    ReservedAdditionalInformation,
    #[error("accepted input did not re-encode byte-for-byte")]
    NonCanonicalEncoding,
    #[error("memory reservation failed")]
    AllocationFailed,
    #[error("unsigned-varint frame length is too long or overflows")]
    InvalidFrameVarint,
    #[error("unsigned-varint frame length is not minimally encoded")]
    NonCanonicalFrameVarint,
    #[error("stream ended in a partial frame")]
    IncompleteFrame,
    #[error("the incremental accumulator was already completed")]
    DecoderAlreadyCompleted,
}

fn limit_error(kind: LimitKind, declared: usize, limit: usize) -> CodecError {
    CodecError::LimitExceeded {
        kind,
        declared: u64::try_from(declared).unwrap_or(u64::MAX),
        limit,
    }
}

fn declared_limit_error(kind: LimitKind, declared: u64, limit: usize) -> CodecError {
    CodecError::LimitExceeded {
        kind,
        declared,
        limit,
    }
}
