//! Public-only verification adapted from the inspected signature/certificate
//! implementations recorded in docs/provenance.json. Both signature halves
//! are mandatory; no signing/decryption code is imported into this target.
use crate::wire::{CborValue as V, DecodeLimits, decode, encode};
use ed25519_dalek::VerifyingKey as EdKey;
use ml_dsa::{MlDsa65, Signature as MlSignature, VerifyingKey as MlKey};
use sha2::{Digest, Sha256};

pub type Result<T> = std::result::Result<T, &'static str>;
pub const CERTIFICATE_LIMITS: DecodeLimits = DecodeLimits {
    max_total_bytes: 16 * 1024, max_byte_string_bytes: 4096,
    max_text_string_bytes: 64, max_collection_items: 32, max_nodes: 64, max_nesting_depth: 4,
};

#[derive(Clone)]
pub struct PublicKey { ed: [u8; 32], ml: Vec<u8> }

impl PublicKey {
    pub fn new(ed: &[u8], ml: &[u8]) -> Result<Self> {
        let ed = ed.try_into().map_err(|_| "invalid Ed25519 public key width")?;
        EdKey::from_bytes(&ed).map_err(|_| "invalid Ed25519 public key")?;
        let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(ml).map_err(|_| "invalid ML-DSA public key width")?;
        let _ = MlKey::<MlDsa65>::decode(&encoded);
        Ok(Self { ed, ml: ml.to_vec() })
    }
    pub fn ed(&self) -> &[u8] { &self.ed }
    pub fn ml(&self) -> &[u8] { &self.ml }
    pub fn verify(&self, message: &[u8], ed: &[u8], ml: &[u8]) -> Result<()> {
        let key = EdKey::from_bytes(&self.ed).map_err(|_| "invalid Ed25519 key")?;
        let signature = ed25519_dalek::Signature::from_slice(ed).map_err(|_| "invalid Ed25519 signature width")?;
        key.verify_strict(message, &signature).map_err(|_| "invalid hybrid signature")?;
        let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(self.ml.as_slice()).map_err(|_| "invalid ML-DSA key")?;
        let key = MlKey::<MlDsa65>::decode(&encoded);
        let signature = MlSignature::<MlDsa65>::try_from(ml).map_err(|_| "invalid ML-DSA signature")?;
        if !key.verify_with_context(message, &[], &signature) { return Err("invalid hybrid signature"); }
        Ok(())
    }
}

pub fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts { hash.update(part); }
    hash.finalize().into()
}

pub fn identity_id(network: &[u8; 32], root: &PublicKey) -> [u8; 32] {
    digest(&[b"pulchra:identity:v1\0", network, root.ed(), root.ml()])
}

pub fn device_id(identity: &[u8; 32], signing: &PublicKey, agreement: &[u8; 32]) -> [u8; 32] {
    digest(&[b"pulchra:device:v1\0", identity, signing.ed(), signing.ml(), agreement])
}

pub fn human_id(prefix: &str, id: &[u8;32]) -> String {
    const DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut text=prefix.to_owned(); let mut buffer=0u32; let mut bits=0;
    for byte in id {
        buffer=(buffer<<8)|u32::from(*byte); bits+=8;
        while bits>=5 { bits-=5; text.push(DIGITS[((buffer>>bits)&31) as usize] as char); }
        buffer &= (1<<bits)-1;
    }
    if bits>0 { text.push(DIGITS[((buffer<<(5-bits))&31) as usize] as char); }
    text
}

pub fn parse_id(prefix: &str,text: &str) -> Result<[u8;32]> {
    let suffix=text.strip_prefix(prefix).ok_or("invalid identifier prefix")?;
    if suffix.len()!=52 { return Err("invalid identifier width"); }
    let mut output=Vec::with_capacity(32); let mut buffer=0u32;let mut bits=0;
    for byte in suffix.bytes() {
        let value=match byte { b'a'..=b'z'=>byte-b'a',b'2'..=b'7'=>byte-b'2'+26,_=>return Err("invalid identifier encoding") };
        buffer=(buffer<<5)|u32::from(value);bits+=5;
        if bits>=8 { bits-=8;output.push((buffer>>bits) as u8);buffer &= (1<<bits)-1; }
    }
    let id=output.try_into().map_err(|_|"invalid identifier width")?;
    if human_id(prefix,&id)!=text { return Err("noncanonical identifier"); }
    Ok(id)
}

pub struct Certificate {
    pub identity: [u8; 32], pub device: [u8; 32], pub signing: PublicKey,
    pub agreement: [u8; 32], pub scopes: Vec<u64>, pub identity_epoch: u64,
    pub control_sequence: u64,
}

fn bytes(value: &V) -> Result<&[u8]> {
    match value { V::Bytes(value) => Ok(value), _ => Err("expected bytes") }
}
fn fixed<const N: usize>(value: &V) -> Result<[u8; N]> {
    bytes(value)?.try_into().map_err(|_| "invalid byte width")
}
fn unsigned(value: &V) -> Result<u64> {
    match value { V::Unsigned(value) => Ok(*value), _ => Err("expected unsigned integer") }
}

pub fn verify_certificate(input: &[u8], root: &PublicKey, network: &[u8; 32]) -> Result<Certificate> {
    let value = decode(input, CERTIFICATE_LIMITS).map_err(|_| "invalid canonical certificate")?;
    let V::Array(top) = &value else { return Err("invalid certificate shape"); };
    if top.len() != 3 { return Err("invalid certificate arity"); }
    let V::Map(body) = &top[0] else { return Err("invalid certificate body"); };
    if !body.keys().copied().eq(0..=11) { return Err("invalid certificate fields"); }
    if unsigned(&body[&0])? != 2 || body[&9] != V::Null || body[&11] != V::empty_map() {
        return Err("unsupported certificate version/extensions");
    }
    if fixed::<32>(&body[&1])? != *network { return Err("wrong certificate network"); }
    let identity = fixed::<32>(&body[&2])?;
    if identity != identity_id(network, root) { return Err("certificate root/identity mismatch"); }
    let signing = PublicKey::new(bytes(&body[&4])?, bytes(&body[&5])?)?;
    let agreement = fixed::<32>(&body[&6])?;
    if agreement == [0; 32] { return Err("invalid agreement key"); }
    let V::Array(scopes) = &body[&7] else { return Err("invalid device scopes"); };
    let scopes = scopes.iter().map(unsigned).collect::<Result<Vec<_>>>()?;
    if scopes.is_empty() || scopes.len() > 4 || scopes.iter().any(|scope| !(1..=4).contains(scope))
        || scopes.windows(2).any(|pair| pair[0] >= pair[1]) { return Err("invalid device scopes"); }
    let _nonce = fixed::<32>(&body[&10])?;
    let signature_input = encode(&V::Array(vec![V::Text("pulchra:device-certificate:v1".into()), top[0].clone()]), CERTIFICATE_LIMITS)
        .map_err(|_| "invalid certificate signing input")?;
    root.verify(&signature_input, bytes(&top[1])?, bytes(&top[2])?)?;
    Ok(Certificate {
        identity, device: device_id(&identity, &signing, &agreement), signing, agreement, scopes,
        identity_epoch: unsigned(&body[&3])?, control_sequence: unsigned(&body[&8])?,
    })
}
