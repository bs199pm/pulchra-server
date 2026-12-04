//! Central call-control record format. Parsing is not authentication or authority.
//! Handlers must verify both signatures, the session device and current membership
//! inside the same transaction as the expected-generation comparison.
use crate::wire::{decode, CborValue as V, DecodeLimits};

pub const DOMAIN: &str = "pulchra:server-call:v1";
pub const MAX_RECORD_BYTES: usize = 8192;
pub const MAX_PARTICIPANTS: usize = 16;
pub const MAX_CALLS_PER_SCOPE: usize = 8;
pub const LEASE_SECONDS: i64 = 30;
pub const MAX_RECEIPTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind { Call, Activity, Music }
impl Kind {
    pub const fn permission(self) -> i64 {
        1 | match self { Self::Call | Self::Music => 1 << 6, Self::Activity => 1 << 14 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Create(Kind), Join, Renew, Leave, Remove { device: [u8; 32] }, Close,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    pub operation: [u8; 32],
    pub identity: [u8; 32],
    pub device: [u8; 32],
    pub scope: [u8; 32],
    pub call: [u8; 32],
    pub expected_generation: i64,
    pub issued_at: i64,
    pub action: Action,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidRecord;

fn id(value: &V) -> Result<[u8; 32], InvalidRecord> {
    match value { V::Bytes(bytes) => bytes.as_slice().try_into().map_err(|_| InvalidRecord), _ => Err(InvalidRecord) }
}

impl Control {
    pub fn parse(bytes: &[u8], network: &[u8; 32], origin: &str) -> Result<Self, InvalidRecord> {
        let limits = DecodeLimits { max_collection_items: 13, max_nodes: 24, max_nesting_depth: 3,
            max_text_string_bytes: 2048, ..DecodeLimits::bounded(MAX_RECORD_BYTES) };
        let V::Array(v) = decode(bytes, limits).map_err(|_| InvalidRecord)? else { return Err(InvalidRecord); };
        if v.len() != 13 || v[0] != V::Text(DOMAIN.into()) || v[1] != V::Unsigned(1)
            || id(&v[2])? != *network || v[3] != V::Text(origin.into()) { return Err(InvalidRecord); }
        let V::Unsigned(generation) = v[9] else { return Err(InvalidRecord); };
        let expected_generation = i64::try_from(generation).map_err(|_| InvalidRecord)?;
        let V::Unsigned(issued) = v[12] else { return Err(InvalidRecord); };
        let issued_at = i64::try_from(issued).map_err(|_| InvalidRecord)?;
        if issued_at.checked_add(LEASE_SECONDS + 2).is_none() { return Err(InvalidRecord); }
        let V::Text(action) = &v[10] else { return Err(InvalidRecord); };
        let V::Map(payload) = &v[11] else { return Err(InvalidRecord); };
        let action = match action.as_str() {
            "create" if generation == 0 && payload.len() == 1 => {
                let kind = match payload.get(&0) {
                    Some(V::Text(kind)) if kind == "call" => Kind::Call,
                    Some(V::Text(kind)) if kind == "activity" => Kind::Activity,
                    Some(V::Text(kind)) if kind == "music" => Kind::Music,
                    _ => return Err(InvalidRecord),
                };
                Action::Create(kind)
            }
            "remove" if generation > 0 && payload.len() == 1 => Action::Remove {
                device: id(payload.get(&0).ok_or(InvalidRecord)?)?,
            },
            kind if generation > 0 && payload.is_empty() => match kind {
                "join" => Action::Join, "renew" => Action::Renew,
                "leave" => Action::Leave, "close" => Action::Close,
                _ => return Err(InvalidRecord),
            },
            _ => return Err(InvalidRecord),
        };
        Ok(Self { operation: id(&v[4])?, identity: id(&v[5])?, device: id(&v[6])?,
            scope: id(&v[7])?, call: id(&v[8])?, expected_generation, issued_at, action })
    }
}
