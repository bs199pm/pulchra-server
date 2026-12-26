//! A one-use encrypted HTTP exchange through an untrusted TLS terminator.
//! The client's fresh ML-KEM public key doubles as the challenge.
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, State},
    http::{Request, StatusCode},
    response::Response,
    routing::post,
};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
use futures_util::{StreamExt, stream};
use ml_dsa::{Keypair, MlDsa87, Signature, Signer, SigningKey};
use ml_kem::{B32, kem::TryKeyInit, ml_kem_768::EncapsulationKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{Read, Write},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tower::ServiceExt;
use zeroize::Zeroizing;

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const BUSY: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const DOMAIN: &[u8] = b"pulchra:route:ml-dsa-87:ml-kem-768:v1";
const TTL: Duration = Duration::from_secs(15);
type Pending = HashMap<[u8; 32], (Instant, ChaCha20Poly1305)>;

struct Service {
    identity: SigningKey<MlDsa87>,
    pending: Mutex<Pending>,
    app: Router,
}

fn load(dir: &Path) -> std::io::Result<SigningKey<MlDsa87>> {
    let seed=private_seed(dir,"server-identity-v1.seed")?;
    Ok(SigningKey::from_seed((&*seed).into()))
}

pub(crate) fn private_seed(dir:&Path,name:&str)->std::io::Result<Zeroizing<[u8;32]>> {
    let path = dir.join(name);
    let mut seed = Zeroizing::new([0u8; 32]);
    match std::fs::File::open(&path) {
        Ok(mut file) => {
            if file.metadata()?.len() != 32 {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            file.read_exact(&mut *seed)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            getrandom::fill(&mut *seed).map_err(|_| std::io::ErrorKind::Other)?;
            let mut options = std::fs::OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(path)?;
            file.write_all(&*seed)?;
            file.sync_all()?;
        }
        Err(e) => return Err(e),
    }
    Ok(seed)
}

pub fn attach(app: Router, dir: &Path) -> Result<Router, &'static str> {
    // Debug ML-DSA-87 key expansion exceeds the Windows main thread stack.
    let identity = std::thread::scope(|scope| {
        std::thread::Builder::new().stack_size(8 * 1024 * 1024)
            .spawn_scoped(scope, || load(dir))
            .map_err(|_| "identity worker unavailable")?
            .join().map_err(|_| "identity worker failed")?
            .map_err(|_| "server identity unavailable")
    })?;
    let service = Arc::new(Service {
        identity,
        pending: Mutex::default(),
        app: app.clone().layer(axum::middleware::from_fn(crate::admission::diagnose)),
    });
    let routes = Router::new()
        .route(
            "/v1/route/handshake",
            post(handshake).layer(DefaultBodyLimit::max(1184)),
        )
        .route(
            "/v1/route/request",
            // Match the encrypted account catalog envelope. Inner routes retain their own limits.
            post(request).layer(DefaultBodyLimit::max(16 * 1024 * 1024 + 16384 + 48)),
        )
        .with_state(service);
    Ok(app.merge(routes))
}

async fn handshake(State(s): State<Arc<Service>>, challenge: Bytes) -> Result<Vec<u8>, StatusCode> {
    let key = EncapsulationKey::new_from_slice(&challenge).map_err(|_| BAD)?;
    let mut random = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *random).map_err(|_| BUSY)?;
    let (ciphertext, secret) = key.encapsulate_deterministic(&B32::from(*random));
    let public = s.identity.verifying_key().encode();
    let id: [u8; 32] = Sha256::new()
        .chain_update(DOMAIN)
        .chain_update(&public)
        .chain_update(&challenge)
        .chain_update(&ciphertext)
        .finalize()
        .into();
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<Sha256>::new(Some(&id), &secret)
        .expand(DOMAIN, &mut *key)
        .map_err(|_| BUSY)?;
    {
        let mut pending = s.pending.lock().map_err(|_| BUSY)?;
        pending.retain(|_, (start, _)| start.elapsed() < TTL);
        if pending.len() >= 4096 {
            return Err(BUSY);
        }
        pending.insert(id, (Instant::now(), ChaCha20Poly1305::new((&*key).into())));
    }
    let sig: Signature<MlDsa87> = s.identity.try_sign(&id).map_err(|_| BUSY)?;
    Ok([
        public.as_slice(),
        ciphertext.as_slice(),
        sig.encode().as_slice(),
    ]
    .concat())
}

#[derive(Deserialize)]
struct Head {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

async fn request(State(s): State<Arc<Service>>, bytes: Bytes) -> Result<Response, StatusCode> {
    let (id, sealed) = bytes.split_at_checked(32).ok_or(BAD)?;
    // Consume before dispatch so concurrent copies cannot replay a write.
    let (start, cipher) = s.pending.lock().map_err(|_| BUSY)?.remove(id).ok_or(BAD)?;
    if start.elapsed() >= TTL {
        return Err(BAD);
    }
    let clear = cipher.decrypt((&[0; 12]).into(), sealed).map_err(|_| BAD)?;
    let split = clear
        .iter()
        .take(16384)
        .position(|b| *b == b'\n')
        .ok_or(BAD)?;
    let head: Head = serde_json::from_slice(&clear[..split]).map_err(|_| BAD)?;
    if !head.path.starts_with("/v1/") || !matches!(head.method.as_str(), "POST" | "GET" | "PUT") {
        return Err(BAD);
    }
    if head.path != "/v1/account/vault" && clear.len() > 1024 * 1024 + 16384 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut builder = Request::builder()
        .method(head.method.as_str())
        .uri(head.path);
    for (name, value) in head.headers {
        if !matches!(
            name.as_str(),
            "content-type" | "authorization" | "x-pulchra-member-dates" | "x-pulchra-enrollment" | "pulchra-gallery"
        ) {
            return Err(BAD);
        }
        builder = builder.header(name, value);
    }
    let req = builder
        .body(Body::from(Bytes::from(clear).slice(split + 1..)))
        .map_err(|_| BAD)?;
    let res = s.app.clone().oneshot(req).await.map_err(|_| BUSY)?;
    let mut outer = Response::builder();
    if let Some(id) = res.headers().get("x-pulchra-request-id") {
        outer = outer.header("x-pulchra-request-id", id);
    }
    let status = res.status().as_u16().to_be_bytes();
    let events = res
        .headers()
        .get("content-type")
        .is_some_and(|v| v == "text/event-stream");
    // Record 1 authenticates status and stream type. A tagged end record
    // distinguishes a complete response from a proxy cutting the stream short.
    let first = stream::once(async move { Ok(vec![status[0], status[1], events as u8]) });
    let chunks = res.into_body().into_data_stream().map(|chunk| {
        chunk.map(|bytes| {
            let mut data = Vec::with_capacity(bytes.len() + 1);
            data.push(1);
            data.extend_from_slice(&bytes);
            data
        })
    });
    let frames = first
        .chain(chunks)
        .chain(stream::once(async { Ok(vec![0]) }))
        .enumerate()
        .map(move |(i, part)| {
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            let record = cipher
                .encrypt(
                    (&nonce).into(),
                    part.map_err(std::io::Error::other)?.as_slice(),
                )
                .map_err(|_| std::io::ErrorKind::InvalidData)?;
            let mut frame = (record.len() as u32).to_be_bytes().to_vec();
            frame.extend(record);
            Ok::<_, std::io::Error>(frame)
        });
    Ok(outer
        .header("cache-control", "no-store")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(frames))
        .map_err(|_| BUSY)?)
}
