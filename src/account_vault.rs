//! Central password login. The server never gets the backup encryption key.
use crate::{
    auth::{self, Error, invalid, unauthorized, unavailable},
    config::Config,
    storage,
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup, rand::rngs::OsRng,
};
use pulchra_server::security::digest;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio_postgres::Transaction;
struct Suite;
impl opaque_ke::CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2_10::Sha512>;
    type Ksf = opaque_ke::argon2::Argon2<'static>;
}

fn random() -> Result<Vec<u8>, Error> {
    let mut b = vec![0; 32];
    getrandom::fill(&mut b).map_err(|_| unavailable())?;
    Ok(b)
}
fn bytes(v: &Value, n: Option<usize>) -> Result<Vec<u8>, Error> {
    let s = v.as_str().ok_or_else(invalid)?;
    let b = B64.decode(s).map_err(|_| invalid())?;
    if b.is_empty() || n.is_some_and(|n| n != b.len()) {
        return Err(invalid());
    }
    Ok(b)
}
fn otp_step(secret: &[u8], code: &Value, now: i64) -> Result<i64, Error> {
    use hmac::{Hmac, KeyInit, Mac};
    let code = code
        .as_str()
        .filter(|c| c.len() == 6 && c.bytes().all(|v| v.is_ascii_digit()))
        .ok_or_else(unauthorized)?;
    for step in [now / 30, now / 30 - 1, now / 30 + 1] {
        let mut h = Hmac::<sha2::Sha256>::new_from_slice(secret).map_err(|_| invalid())?;
        h.update(&step.to_be_bytes());
        let out = h.finalize().into_bytes();
        let offset = usize::from(out[31] & 15);
        let digits =
            (u32::from_be_bytes(out[offset..offset + 4].try_into().map_err(|_| invalid())?)
                & 0x7fff_ffff)
                % 1_000_000;
        if format!("{digits:06}") == code {
            return Ok(step);
        }
    }
    Err(unauthorized())
}
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

fn protector(config: &Config, create: bool) -> Result<ChaCha20Poly1305, Error> {
    const NAME: &str = "account-auth-v1.seed";
    if !create && !config.blob_dir.join(NAME).is_file() {
        return Err(unavailable());
    }
    let key =
        crate::route_identity::private_seed(&config.blob_dir, NAME).map_err(|_| unavailable())?;
    Ok(ChaCha20Poly1305::new((&*key).into()))
}
fn protect(config: &Config, aad: &[u8], msg: &[u8], create: bool) -> Result<Vec<u8>, Error> {
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).map_err(|_| unavailable())?;
    let sealed = protector(config, create)?
        .encrypt((&nonce).into(), Payload { msg, aad })
        .map_err(|_| unavailable())?;
    Ok([nonce.as_slice(), &sealed].concat())
}
fn unprotect(config: &Config, aad: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (nonce, msg) = data.split_at_checked(12).ok_or_else(unavailable)?;
    let nonce: &[u8; 12] = nonce.try_into().map_err(|_| unavailable())?;
    protector(config, false)?
        .decrypt(nonce.into(), Payload { msg, aad })
        .map(Zeroizing::new)
        .map_err(|_| unavailable())
}
async fn setup(tx: &Transaction<'_>, config: &Config) -> Result<ServerSetup<Suite>, Error> {
    if let Some(row) = tx
        .query_opt("SELECT setup FROM vault_setup WHERE singleton", &[])
        .await
        .map_err(|_| unavailable())?
    {
        return ServerSetup::deserialize(&unprotect(config, b"opaque-v1", row.get(0))?)
            .map_err(|_| unavailable());
    }
    let setup = ServerSetup::<Suite>::new(&mut OsRng);
    tx.execute(
        "INSERT INTO vault_setup VALUES(true,$1) ON CONFLICT DO NOTHING",
        &[&protect(config, b"opaque-v1", &setup.serialize(), true)?],
    )
    .await
    .map_err(|_| unavailable())?;
    let row = tx
        .query_one("SELECT setup FROM vault_setup WHERE singleton", &[])
        .await
        .map_err(|_| unavailable())?;
    ServerSetup::deserialize(&unprotect(config, b"opaque-v1", row.get(0))?)
        .map_err(|_| unavailable())
}
// Subscribe before reading the ticket. A concurrent decision is either already
// committed or queued. No database connection is held by an idle stream.
static DECISIONS: std::sync::LazyLock<tokio::sync::broadcast::Sender<String>> =
    std::sync::LazyLock::new(||tokio::sync::broadcast::channel(256).0);
pub(crate) fn decision_changed(id:String){let _=DECISIONS.send(id);}

pub(crate) async fn watch(State(config):State<Arc<Config>>,Json(v):Json<Value>)
    ->Result<axum::response::Response,Error>{
    use axum::response::IntoResponse;
    use std::time::Duration;
    let events=DECISIONS.subscribe();
    let hash=digest(&[&bytes(&v["ticket"],Some(32))?]).to_vec();
    let db=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let now=auth::now()?;
    let row=db.client.query_opt("SELECT encode(l.id,'hex'),l.expires,l.approval IS NOT NULL OR b.wrapped IS NOT NULL
        FROM vault_logins l JOIN account_vaults b USING(generation) JOIN accounts a ON a.id=b.identity_id
        WHERE l.ticket_hash=$1 AND a.active AND l.exchange IS NULL AND l.destination IS NOT NULL
        AND l.expires>$2 AND NOT l.consumed",&[&hash,&now]).await.map_err(|_|unavailable())?.ok_or_else(unauthorized)?;
    let id:String=row.get(0);
    let until=tokio::time::Instant::now()+Duration::from_secs((row.get::<_,i64>(1)-now).min(1800) as u64);
    let ready:bool=row.get(2);
    let stream=futures_util::stream::unfold(Some((events,id)),move |state|async move{
        let (mut events,id)=state?;
        if !ready {
            loop {
                tokio::select!{
                    _=tokio::time::sleep_until(until)=>break,
                    signal=events.recv()=>match signal {
                        Ok(other) if !other.is_empty()&&other!=id=>continue,
                        _=>break,
                    }
                }
            }
        }
        // Only a wakeup. The existing collect operation authenticates the decision.
        Some((Ok::<_,std::convert::Infallible>(axum::response::sse::Event::default().data("changed")),None))
    });
    Ok(axum::response::Sse::new(stream).keep_alive(axum::response::sse::KeepAlive::default()).into_response())
}

pub(crate) async fn handle(
    State(config): State<Arc<Config>>,
    headers: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>, Error> {
    let op = v["action"].as_str().ok_or_else(invalid)?;
    let mut db = storage::connect_ready(&config)
        .await
        .map_err(|_| unavailable())?;
    let tx = db.client.transaction().await.map_err(|_| unavailable())?;
    let now = auth::now()?;
    let response = match op {
        "begin" => {
            let name = v["username"]
                .as_str()
                .filter(|n| n.len() <= 32)
                .ok_or_else(invalid)?;
            let request = CredentialRequest::<Suite>::deserialize(&bytes(&v["request"], None)?)
                .map_err(|_| invalid())?;
            tx.query_one("SELECT pg_advisory_xact_lock(720186018)", &[])
                .await
                .map_err(|_| unavailable())?;
            tx.execute("DELETE FROM vault_logins WHERE expires<=$1", &[&now])
                .await
                .map_err(|_| unavailable())?;
            let row=tx.query_opt("SELECT v.generation,v.registration FROM account_vaults v JOIN accounts a ON a.id=v.identity_id WHERE a.username=$1 AND a.active",&[&name]).await.map_err(|_|unavailable())?;
            let registration = row
                .as_ref()
                .map(|r| ServerRegistration::<Suite>::deserialize(r.get(1)))
                .transpose()
                .map_err(|_| unavailable())?;
            let login = ServerLogin::start(
                &mut OsRng,
                &setup(&tx, &config).await?,
                registration,
                request,
                name.as_bytes(),
                ServerLoginParameters::default(),
            )
            .map_err(|_| unauthorized())?;
            let ticket = random()?;
            let id = random()?;
            if let Some(row) = row {
                let generation: Vec<u8> = row.get(0);
                let count = tx
                    .query_one(
                        "SELECT count(*),count(*) FILTER(WHERE generation=$1) FROM vault_logins",
                        &[&generation],
                    )
                    .await
                    .map_err(|_| unavailable())?;
                if count.get::<_, i64>(0) >= 4096 || count.get::<_, i64>(1) >= 12 {
                    return Err(Error(StatusCode::TOO_MANY_REQUESTS, "limited"));
                }
                tx.execute("INSERT INTO vault_logins(id,ticket_hash,generation,expires,exchange) VALUES($1,$2,$3,$4,$5)",&[&id,&digest(&[&ticket]).to_vec(),&generation,&(now+180),&login.state.serialize().to_vec()]).await.map_err(|_|unavailable())?;
            }
            json!({"response":B64.encode(login.message.serialize()),"ticket":B64.encode(ticket),"id":B64.encode(id)})
        }
        "prove" | "collect" => {
            let hash = digest(&[&bytes(&v["ticket"], Some(32))?]).to_vec();
            let row=tx.query_opt("SELECT l.exchange,l.destination,l.approval,b.ciphertext,b.wrapped,b.otp,b.generation,b.revision,l.id,b.identity_id,b.catalog
   FROM vault_logins l JOIN account_vaults b USING(generation) JOIN accounts a ON a.id=b.identity_id
   WHERE a.active AND l.ticket_hash=$1 AND l.expires>$2 AND NOT l.consumed
   AND (l.approved_by IS NULL OR EXISTS (SELECT 1 FROM devices d WHERE d.id=l.approved_by AND d.active)) FOR UPDATE OF b,l",&[&hash,&now]).await.map_err(|_|unavailable())?.ok_or_else(unauthorized)?;
            let generation: Vec<u8> = row.get(6);
            let id: Vec<u8> = row.get(8);
            let wrapped: Option<Vec<u8>> = row.get(4);
            if op == "prove" {
                let exchange = row.get::<_, Option<Vec<u8>>>(0).ok_or_else(unauthorized)?;
                tx.execute("UPDATE vault_logins SET exchange=NULL WHERE id=$1", &[&id])
                    .await
                    .map_err(|_| unavailable())?;
                let state =
                    ServerLogin::<Suite>::deserialize(&exchange).map_err(|_| unavailable())?;
                let end = CredentialFinalization::deserialize(&bytes(&v["proof"], None)?)
                    .map_err(|_| invalid())?;
                if state.finish(end, ServerLoginParameters::default()).is_err() {
                    tx.commit().await.map_err(|_| unavailable())?;
                    return Err(unauthorized());
                }
                if let Some(secret) = row.get::<_, Option<Vec<u8>>>(5) {
                    if v["code"].is_null() {
                        tx.commit().await.map_err(|_| unavailable())?;
                        return Ok(Json(json!({"status":"mfa_required"})));
                    }
                    let secret = unprotect(&config, &generation, &secret)?;
                    let Ok(step) = otp_step(&secret, &v["code"], now) else {
                        tx.commit().await.map_err(|_| unavailable())?;
                        return Err(unauthorized());
                    };
                    if tx.execute("UPDATE account_vaults SET last_step=$2 WHERE generation=$1 AND (last_step IS NULL OR last_step<$2)",&[&generation,&step]).await.map_err(|_|unavailable())?!=1{tx.commit().await.map_err(|_|unavailable())?;return Err(unauthorized())}
                }
                let dest = bytes(&v["destination"], None)?;
                if let Some(device)=v["resumeDevice"].as_str() {
                    let device=pulchra_server::security::parse_id("pdev_",device).map_err(|_|invalid())?.to_vec();
                    let identity:Vec<u8>=row.get(9);
                    if tx.execute("UPDATE vault_logins SET resume_device=$2 WHERE id=$1 AND EXISTS(SELECT 1 FROM devices WHERE id=$2 AND identity_id=$3 AND active AND signed_out)",&[&id,&device,&identity]).await.map_err(|_|unavailable())?!=1{return Err(unauthorized())}
                    tx.commit().await.map_err(|_|unavailable())?;
                    return Ok(Json(json!({"status":"verified"})));
                }
                if v["change"] == true {
                    let actor = auth::authenticate(&tx, &config, &headers).await?;
                    if !actor.scopes.contains(&1)
                        || actor.identity.to_vec() != row.get::<_, Vec<u8>>(9)
                    {
                        return Err(unauthorized());
                    }
                    tx.execute(
                        "UPDATE vault_logins SET change_device=$2 WHERE id=$1",
                        &[&id, &actor.device.to_vec()],
                    )
                    .await
                    .map_err(|_| unavailable())?;
                    tx.commit().await.map_err(|_| unavailable())?;
                    return Ok(Json(json!({"status":"verified"})));
                }
                if dest.len() > 2048 {
                    return Err(invalid());
                }
                // Extend only verified sign-ins waiting for another device.
                let device = v["device"].as_str().filter(|s| s.len() <= 48 && !s.is_empty()
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b" ()_-".contains(&b)));
                tx.execute(
                    "UPDATE vault_logins SET destination=$2, requesting_device=$3, expires=COALESCE($4,expires) WHERE id=$1",
                    &[&id, &dest, &device, &wrapped.is_none().then_some(now + 30 * 60)],
                )
                .await
                .map_err(|_| unavailable())?;
                if wrapped.is_none() {
                    tx.query_one("SELECT pg_notify('pulchra_inbox_change',encode($1::bytea,'hex'))",&[&row.get::<_,Vec<u8>>(9)]).await.map_err(|_|unavailable())?;
                }
            } else if row.get::<_, Option<Vec<u8>>>(1).is_none() {
                return Err(unauthorized());
            }
            let approval: Option<Vec<u8>> = row.get(2);
            if let Some(key) = wrapped.as_ref().or(approval.as_ref()) {
                json!({"status":"authorized","catalog":B64.encode(row.get::<_,Vec<u8>>(10)),"generation":B64.encode(generation),"revision":row.get::<_,i64>(7),"required":wrapped.is_none(),"key":B64.encode(key),"data":B64.encode(row.get::<_,Vec<u8>>(3)),"identity":B64.encode(row.get::<_,Vec<u8>>(9))})
            } else {
                json!({"status":"pending"})
            }
        }
        "devices" | "rename" | "signOut" | "signOutOthers" => {
            let actor=auth::authenticate(&tx,&config,&headers).await?;
            if !actor.scopes.contains(&1){return Err(unauthorized())}
            crate::devices::manage(&tx,&actor.identity.to_vec(),&actor.device.to_vec(),op,&v,now).await?
        }
        _ => {
            let actor = auth::authenticate(&tx, &config, &headers).await?;
            let identity = actor.identity.to_vec();
            let device = actor.device.to_vec();
            if !actor.scopes.contains(&1) {
                return Err(unauthorized());
            }
            let name: String = tx
                .query_one(
                    "SELECT username FROM accounts WHERE id=$1 AND active FOR UPDATE",
                    &[&identity],
                )
                .await
                .map_err(|_| unavailable())?
                .get(0);
            let current=tx.query_opt("SELECT generation,wrapped IS NULL,revision,last_step FROM account_vaults WHERE identity_id=$1 FOR UPDATE",&[&identity]).await.map_err(|_|unavailable())?;
            let generation = current.as_ref().map(|r| r.get::<_, Vec<u8>>(0));
            match op {
                "status" => {
                    let mut requests = Vec::new();
                    for row in tx.query("SELECT l.id,l.destination,l.requesting_device FROM vault_logins l JOIN account_vaults b USING(generation)
      WHERE b.identity_id=$1 AND b.wrapped IS NULL AND l.destination IS NOT NULL AND l.approval IS NULL AND l.expires>$2 AND NOT l.consumed ORDER BY expires",&[&identity,&now]).await.map_err(|_|unavailable())?{
     requests.push(json!({"id":B64.encode(row.get::<_,Vec<u8>>(0)),"destination":B64.encode(row.get::<_,Vec<u8>>(1)),"device":row.get::<_,Option<String>>(2)}))
    }
                    json!({"configured":current.is_some(),"required":current.as_ref().is_none_or(|r|r.get::<_,bool>(1)),"generation":generation.map(|g|B64.encode(g)),"revision":current.map(|r|r.get::<_,i64>(2)),"requests":requests})
                }
                "catalog" => {
                    let row=tx.query_opt("SELECT catalog,revision,generation FROM account_vaults WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?.ok_or_else(unauthorized)?;
                    json!({"catalog":B64.encode(row.get::<_,Vec<u8>>(0)),"revision":row.get::<_,i64>(1),"generation":B64.encode(row.get::<_,Vec<u8>>(2))})
                }
                "refresh" => {
                    let catalog = bytes(&v["catalog"], None)?;
                    if catalog.len() > 11 * 1024 * 1024 {
                        return Err(invalid());
                    }
                    let revision = v["revision"].as_i64().ok_or_else(invalid)?;
                    let changed=tx.execute("UPDATE account_vaults SET catalog=$1, revision=revision+1 WHERE identity_id=$2 AND generation=$3 AND revision=$4",&[&catalog,&identity,&bytes(&v["generation"],Some(32))?,&revision]).await.map_err(|_|unavailable())?;
                    json!({"status":if changed==1{"saved"}else{"conflict"}})
                }
                "register" => {
                    let response = ServerRegistration::<Suite>::start(
                        &setup(&tx, &config).await?,
                        RegistrationRequest::deserialize(&bytes(&v["request"], None)?)
                            .map_err(|_| invalid())?,
                        name.as_bytes(),
                    )
                    .map_err(|_| invalid())?;
                    json!({"response":B64.encode(response.message.serialize()),"previous":generation.map(|g|B64.encode(g))})
                }
                "save" => {
                    if let Some(g) = &generation {
                        let hash = digest(&[&bytes(&v["ticket"], Some(32))?]).to_vec();
                        if tx.execute("UPDATE vault_logins SET consumed=true WHERE generation=$1 AND ticket_hash=$2 AND change_device=$3 AND expires>$4 AND exchange IS NULL AND NOT consumed",&[g,&hash,&device,&now]).await.map_err(|_|unavailable())?!=1{return Err(unauthorized())}
                    }
                    if generation
                        .map(|g| Value::String(B64.encode(g)))
                        .unwrap_or(Value::Null)
                        != v["previous"]
                    {
                        return Err(unauthorized());
                    }
                    let new = bytes(&v["generation"], Some(32))?;
                    let data = bytes(&v["data"], None)?;
                    let catalog = if current.is_some() {
                        tx.query_one(
                            "SELECT catalog FROM account_vaults WHERE identity_id=$1",
                            &[&identity],
                        )
                        .await
                        .map_err(|_| unavailable())?
                        .get::<_, Vec<u8>>(0)
                    } else {
                        bytes(&v["catalog"], None)?
                    };
                    if catalog.len() > 11 * 1024 * 1024 || data.len() > 4096 {
                        return Err(invalid());
                    }
                    let wrapped = if v["required"] == true {
                        None
                    } else {
                        Some(bytes(&v["wrapped"], Some(60))?)
                    };
                    let otp = if v["otp"].is_null() {
                        None
                    } else {
                        Some(protect(
                            &config,
                            &new,
                            &Zeroizing::new(bytes(&v["otp"], Some(32))?),
                            false,
                        )?)
                    };
                    let row = tx
                        .query_one(
                            "SELECT root_ed,root_ml FROM accounts WHERE id=$1",
                            &[&identity],
                        )
                        .await
                        .map_err(|_| unavailable())?;
                    let root = pulchra_server::security::PublicKey::new(row.get(0), row.get(1))
                        .map_err(|_| unavailable())?;
                    let signed = serde_json::to_vec(&json!([
                        config.network_id,
                        config.public_origin,
                        v["previous"],
                        v["generation"],
                        v["required"],
                        v["wrapped"],
                        v["otp"],
                        v["registration"],
                        v["data"],
                        v["catalog"]
                    ]))
                    .map_err(|_| invalid())?;
                    let proof: auth::Proof =
                        serde_json::from_value(v["proof"].clone()).map_err(|_| invalid())?;
                    proof.verify(&root, &digest(&[b"pulchra:account-vault:v1", &signed]))?;
                    let registration = ServerRegistration::finish(
                        RegistrationUpload::<Suite>::deserialize(&bytes(&v["registration"], None)?)
                            .map_err(|_| invalid())?,
                    );
                    tx.execute(
                        "DELETE FROM account_vaults WHERE identity_id=$1",
                        &[&identity],
                    )
                    .await
                    .map_err(|_| unavailable())?;
                    tx.execute("INSERT INTO account_vaults(identity_id,generation,registration,ciphertext,wrapped,otp,catalog,last_step) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",&[&identity,&new,&registration.serialize().to_vec(),&data,&wrapped,&otp,&catalog,&current.as_ref().and_then(|r|r.get::<_,Option<i64>>(3))]).await.map_err(|_|unavailable())?;
                    json!({"status":"saved"})
                }
                "approve" | "deny" => {
                    let id = bytes(&v["id"], Some(32))?;
                    let dest = bytes(&v["destination"], None)?;
                    let approval = if op == "approve" {
                        Some(bytes(&v["approval"], None)?)
                    } else {
                        None
                    };
                    let changed=tx.execute("UPDATE vault_logins SET approval=$4,approved_by=$5,consumed=($4::bytea IS NULL)
     WHERE generation=$1 AND id=$2 AND destination=$3 AND expires>$6 AND NOT consumed AND approval IS NULL",
      &[&generation,&id,&dest,&approval,&device,&now]).await.map_err(|_|unavailable())?;
                    if changed != 1 {
                        return Err(unauthorized());
                    }
                    tx.query_one("SELECT pg_notify('pulchra_vault_decision',encode($1::bytea,'hex')),pg_notify('pulchra_inbox_change',encode($2::bytea,'hex'))",&[&id,&identity]).await.map_err(|_|unavailable())?;
                    json!({"status":"saved"})
                }
                _ => return Err(invalid()),
            }
        }
    };
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(Json(response))
}
