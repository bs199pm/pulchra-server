use base64::{Engine, engine::general_purpose::STANDARD};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use std::{ffi::OsString, fs};

pub fn verify(args: &[OsString]) -> Result<(), &'static str> {
    let [name, digest, signature] = args else { return Err("expected package name, SHA-256 and signature"); };
    let name = name.to_str().ok_or("invalid package name")?;
    let digest = digest.to_str().ok_or("invalid digest")?;
    if !name.is_ascii() || name.contains(['\n', '\r']) || digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid update metadata");
    }
    let pin = std::env::current_exe().map_err(|_| "missing installed executable")?.with_file_name("update-ml-dsa-65.pub");
    // Pre-signature supervisors copied the executable but omitted its key file.
    let raw = match fs::read(pin) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound =>
            include_bytes!("../packaging/update-ml-dsa-65.pub").to_vec(),
        Err(_) => return Err("cannot read update public key"),
    };
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice()).map_err(|_| "invalid update public key")?;
    let bytes = STANDARD.decode(signature.to_str().ok_or("invalid signature")?).map_err(|_| "invalid signature encoding")?;
    let sig = Signature::<MlDsa65>::try_from(bytes.as_slice()).map_err(|_| "invalid update signature")?;
    let message = format!("pulchra-server-update-v1\n{name}\n{}\n", digest.to_ascii_lowercase());
    if !VerifyingKey::<MlDsa65>::decode(&encoded).verify_with_context(message.as_bytes(), &[], &sig) {
        return Err("invalid server update signature");
    }
    Ok(())
}
