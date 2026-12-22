//! View-once policy is part of the sender's signed message. No media or
//! message decryption happens here. Durations are in milliseconds.
use crate::{
    auth::{self, Error, invalid, unavailable},
    channels,
    config::Config,
    conversations::{counter, fields, forbidden},
    direct, objects, storage,
};
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use pulchra_server::{security::parse_id, wire::CborValue as V};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tokio_postgres::Transaction;

const VIDEO_GRACE_MS: i64 = 5_000;

fn window(durations: &[V]) -> Result<i64, Error> {
    if durations.is_empty() || durations.len() > 20 {
        return Err(invalid());
    }
    let mut total = 0i64;
    for duration in durations {
        let ms = counter(duration)?;
        let viewing_ms = ms.checked_add(VIDEO_GRACE_MS).ok_or_else(invalid)?.max(30_000);
        total = total.checked_add(viewing_ms).ok_or_else(invalid)?;
    }
    if total > 9_000_000_000_000_000 {
        return Err(invalid());
    }
    Ok(total)
}

pub fn validate(p: &BTreeMap<u64, V>, offset: u64) -> Result<(), Error> {
    if let Some(policy) = p.get(&(offset + 2)) {
        let ttl = p.get(&(offset + 3)).map(counter).transpose()?;
        if ttl.is_some_and(|v| !matches!(v, 1800 | 3600 | 14400 | 28800 | 86400)) {
            return Err(invalid());
        }
        fields(p, offset + 3 + u64::from(ttl.is_some()))?;
        let (V::Array(ids), V::Array(durations)) = (&p[&(offset + 1)], policy) else {
            return Err(invalid());
        };
        if durations.is_empty() && ttl.is_some() {
            return Ok(());
        }
        if ids.len() != durations.len() {
            return Err(invalid());
        }
        window(durations)?;
    } else {
        fields(p, offset + 1 + u64::from(p.contains_key(&(offset + 1))))?;
    }
    Ok(())
}

pub async fn register(
    tx: &Transaction<'_>,
    scope: &[u8],
    object: &[u8],
    device: &[u8],
    p: &BTreeMap<u64, V>,
    offset: u64,
    anonymous: bool,
    config: &Config,
    body: Option<&str>,
) -> Result<(), Error> {
    let Some(V::Array(durations)) = p.get(&(offset + 2)) else {
        if body.is_some() {
            return Err(invalid());
        }
        return Ok(());
    };
    if anonymous {
        return Err(forbidden());
    }
    let ms = if durations.is_empty() {
        None
    } else {
        Some(window(durations)?)
    };
    let ttl = p.get(&(offset + 3)).map(counter).transpose()?;
    if ttl.is_some() != body.is_some() {
        return Err(invalid());
    }
    if tx
        .execute(
            "INSERT INTO message_lifetimes(scope_id,object_id,gallery_ms,expires_at_ms)
        SELECT s.id,$2,$3,e.accepted_at_ms+$4::bigint*1000 FROM scopes s
        JOIN content_objects o ON o.scope_id=s.id AND o.object_id=$2
        JOIN events e ON e.scope_id=s.id AND e.sequence=o.current_sequence
        WHERE s.id=$1 AND s.kind IN ('community','direct','group')",
            &[&scope, &object, &ms, &ttl],
        )
        .await
        .map_err(|_| unavailable())?
        != 1
    {
        return Err(forbidden());
    }
    for id in objects::attachment_ids(p.get(&(offset + 1)))?.ok_or_else(invalid)? {
        if tx
            .execute(
                "UPDATE protected_attachments a SET object_id=$3 FROM blobs b
            WHERE b.id=a.blob_id AND a.blob_id=$1 AND a.scope_id=$2 AND a.object_id IS NULL
            AND b.owner_device=$4 AND b.state='committed'",
                &[&id, &scope, &object, &device],
            )
            .await
            .map_err(|_| unavailable())?
            != 1
        {
            return Err(forbidden());
        }
    }
    if let Some(body) = body {
        use pulchra_server::wire::{DecodeLimits, decode};
        let bytes = auth::bytes(body, None)?;
        if !(16..=32784).contains(&bytes.len()) {
            return Err(invalid());
        }
        let V::Bytes(header) = &p[&offset] else {
            return Err(invalid());
        };
        let V::Array(parts) = decode(header, DecodeLimits::bounded(1024)).map_err(|_| invalid())?
        else {
            return Err(invalid());
        };
        if parts.get(2)
            != Some(&V::Bytes(
                pulchra_server::security::digest(&[&bytes]).to_vec(),
            ))
        {
            return Err(invalid());
        }
        let file = body_path(config, scope, object)?;
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            match std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&file)
            {
                Ok(mut out) => out
                    .write_all(&bytes)
                    .and_then(|_| out.sync_all())
                    .map_err(|_| unavailable()),
                Err(e)
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        && std::fs::read(&file).ok().as_ref() == Some(&bytes) =>
                {
                    Ok(())
                }
                Err(_) => Err(unavailable()),
            }
        })
        .await
        .map_err(|_| unavailable())??;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    action: String,
    attempt: String,
}

fn valid_attempt(attempt: &str) -> bool {
    attempt.len() == 32 && attempt.bytes().all(|b| b.is_ascii_hexdigit())
}

pub async fn gallery(
    State(config): State<Arc<Config>>,
    headers: HeaderMap,
    Path((scope, object)): Path<(String, String)>,
    Json(input): Json<Action>,
) -> Result<Json<Value>, Error> {
    if !valid_attempt(&input.attempt)
        || !matches!(
            input.action.as_str(),
            "reserve" | "start" | "close" | "status"
        )
    {
        return Err(invalid());
    }
    let scope = parse_id("scope_", &scope).map_err(|_| invalid())?.to_vec();
    let object = parse_id("obj_", &object).map_err(|_| invalid())?.to_vec();
    let mut conn = storage::connect_ready(&config)
        .await
        .map_err(|_| unavailable())?;
    let tx = conn.client.transaction().await.map_err(|_| unavailable())?;
    let actor = auth::authenticate(&tx, &config, &headers).await?;
    let identity = actor.identity.to_vec();
    let root = channels::lock(&tx, &scope, false).await?;
    channels::require_device(&tx, &scope, &root, &identity, &actor.device.to_vec(), 1).await?;
    let start = direct::history_start(&tx, &scope, &identity).await?;
    if !direct::visible_object(&tx, &scope, &object, start).await? {
        return Err(forbidden());
    }
    tx.query_opt(
        "SELECT 1 FROM content_objects WHERE scope_id=$1 AND object_id=$2 AND NOT deleted
        AND NOT EXISTS (SELECT FROM hidden_content_sequences WHERE scope_id=$1 AND object_id=$2)
        FOR SHARE",
        &[&scope, &object],
    )
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(forbidden)?;
    let row = tx
        .query_opt(
            "SELECT * FROM gallery_transition($1,$2,$3,$4,$5::text::uuid,$6)",
            &[
                &scope,
                &object,
                &identity,
                &actor.device.as_slice(),
                &input.attempt,
                &input.action,
            ],
        )
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(forbidden)?;
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(Json(
        json!({"serverMs":row.get::<_,i64>(0),"untilMs":row.get::<_,i64>(1),"started":row.get::<_,bool>(2)}),
    ))
}

pub async fn authorize_chunk(
    tx: &Transaction<'_>,
    id: &[u8],
    identity: &[u8],
    device: &[u8],
    headers: &HeaderMap,
) -> Result<(), Error> {
    let attempt = headers
        .get("pulchra-gallery")
        .and_then(|h| h.to_str().ok())
        .filter(|s| valid_attempt(s));
    let protected = tx
        .query_opt(
            "SELECT scope_id,object_id FROM protected_attachments WHERE blob_id=$1",
            &[&id],
        )
        .await
        .map_err(|_| unavailable())?;
    let Some(row) = protected else { return Ok(()) };
    let scope: Vec<u8> = row.get(0);
    let object = row.get::<_, Option<Vec<u8>>>(1).ok_or_else(forbidden)?;
    let policy=tx.query_opt("SELECT gallery_ms IS NOT NULL FROM message_lifetimes WHERE scope_id=$1 AND object_id=$2
      AND NOT purged AND (expires_at_ms IS NULL OR expires_at_ms>extract(epoch FROM clock_timestamp())*1000)",
      &[&scope,&object]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let message = tx.query_opt(
        "SELECT author=$3 FROM content_objects WHERE scope_id=$1 AND object_id=$2 AND NOT deleted",
        &[&scope, &object, &identity],
    )
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(forbidden)?;
    if !policy.get::<_, bool>(0) {
        return Ok(());
    }
    let attempt = attempt.ok_or_else(forbidden)?;
    // Only the authenticated author may reread a live gallery without using
    // a recipient session. Ordinary attachment downloads still require a non-gallery policy.
    if message.get::<_, bool>(0) {
        return Ok(());
    }
    tx.query_opt(
        "SELECT 1 FROM gallery_transition($1,$2,$3,$4,$5::text::uuid,'status')",
        &[&scope, &object, &identity, &device, &attempt],
    )
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(forbidden)?;
    Ok(())
}

// Kept outside the database and its normal blob backup tree. This volume
// survives service restarts but must never be included in a backup.
pub fn directory(config: &Config) -> Result<std::path::PathBuf, Error> {
    let mut path = config.blob_dir.file_name().ok_or_else(unavailable)?.to_os_string();
    path.push(".expiring");
    let path = config.blob_dir.with_file_name(path);
    std::fs::create_dir_all(&path).map_err(|_| unavailable())?;
    let meta = std::fs::symlink_metadata(&path).map_err(|_| unavailable())?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(unavailable());
    }
    Ok(path)
}
fn body_path(config: &Config, scope: &[u8], id: &[u8]) -> Result<std::path::PathBuf, Error> {
    let key = pulchra_server::security::digest(&[scope, id]);
    Ok(directory(config)?.join(pulchra_server::security::human_id("body_", &key)))
}
pub async fn read_body(
    config: &Config,
    scope: &[u8],
    id: &[u8],
    expiry: i64,
) -> Result<Value, Error> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| unavailable())?;
    if now.as_millis() >= expiry as u128 {
        return Ok(Value::Null);
    }
    match tokio::fs::read(body_path(config, scope, id)?).await {
        Ok(body) => Ok(json!(STANDARD.encode(body))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Value::Null),
        Err(_) => Err(unavailable()),
    }
}
pub async fn drain(config: &Config) -> Result<(), Error> {
    let mut conn = storage::connect_ready(config)
        .await
        .map_err(|_| unavailable())?;
    let mut removed = false;
    loop {
        let tx = conn.client.transaction().await.map_err(|_| unavailable())?;
        let Some(row) = tx
            .query_opt(
                "SELECT scope_id,object_id FROM message_lifetimes
            WHERE NOT purged AND expires_at_ms<=floor(extract(epoch FROM statement_timestamp())*1000)::bigint
            ORDER BY expires_at_ms LIMIT 1 FOR UPDATE SKIP LOCKED",
                &[],
            )
            .await
            .map_err(|_| unavailable())?
        else {
            break;
        };
        let scope: Vec<u8> = row.get(0);
        let id: Vec<u8> = row.get(1);
        let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&scope, &id];
        tx.execute("UPDATE content_objects SET deleted=true,pinned=false WHERE scope_id=$1 AND object_id=$2",params).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE blob_references r SET active=false FROM protected_attachments a WHERE a.scope_id=$1 AND a.object_id=$2 AND a.blob_id=r.blob_id",params).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE blobs b SET state='deleted',source_sequence=NULL FROM protected_attachments a WHERE a.scope_id=$1 AND a.object_id=$2 AND a.blob_id=b.id",params).await.map_err(|_|unavailable())?;
        match tokio::fs::remove_file(body_path(config, &scope, &id)?).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(unavailable()),
        }
        tx.execute(
            "UPDATE message_lifetimes SET purged=true WHERE scope_id=$1 AND object_id=$2",
            params,
        )
        .await
        .map_err(|_| unavailable())?;
        tx.commit().await.map_err(|_| unavailable())?;
        removed = true;
    }
    if removed {
        crate::blobs::maintain(config, true).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gallery_window() {
        assert_eq!(window(&[V::Unsigned(60_000)]).ok(), Some(65_000));
        assert_eq!(window(&[V::Unsigned(0)]).ok(), Some(30_000));
        let image = V::Unsigned(0);
        assert_eq!(
            window(&[image.clone(), image, V::Unsigned(5001), V::Unsigned(60_000)]).ok(),
            Some(155_000)
        );
        assert_eq!(window(&[V::Unsigned(1000)]).ok(), Some(30000));
        assert_eq!(window(&[V::Unsigned(2000), V::Unsigned(4000)]).ok(), Some(60_000));
        assert!(window(&[]).is_err());
        assert!(window(&[V::Unsigned(u64::MAX)]).is_err());
    }
}
