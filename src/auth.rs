use tokio_postgres::types::Type;
use crate::{config::Config,storage};
use axum::{Json,extract::{State,rejection::JsonRejection},http::{HeaderMap,StatusCode},response::{IntoResponse,Response}};
use base64::{Engine,engine::general_purpose::STANDARD};
use pulchra_server::{security::{PublicKey,digest,parse_id,human_id,verify_certificate},wire::{CborValue as V,encode,DecodeLimits}};
use serde::Deserialize;
use serde_json::{Value,json};
use std::{sync::Arc,time::{SystemTime,UNIX_EPOCH}};
use tokio_postgres::Transaction;

pub(crate) struct Error(pub(crate) StatusCode,pub(crate) &'static str);
impl IntoResponse for Error {
    fn into_response(self)->Response {
        // Uppercase diagnostic codes are private. Keep the existing wire errors.
        let public = if self.1.starts_with(|c:char| c.is_ascii_uppercase()) {
            match self.0 {
                StatusCode::FORBIDDEN => "forbidden",
                StatusCode::BAD_REQUEST => "invalid_request",
                StatusCode::CONFLICT => "conflict",
                _ => "unavailable",
            }
        } else { self.1 };
        let mut response = (self.0,Json(json!({"error":public}))).into_response();
        response.extensions_mut().insert(crate::admission::Reason(self.1));
        response
    }
}
pub(crate) fn invalid()->Error { Error(StatusCode::BAD_REQUEST,"invalid_request") }
pub(crate) fn unauthorized()->Error { Error(StatusCode::UNAUTHORIZED,"authentication") }
pub(crate) fn unavailable()->Error { Error(StatusCode::SERVICE_UNAVAILABLE,"unavailable") }
fn now_ms()->Result<i64,Error> { Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|unavailable())?.as_millis() as i64) }
pub(crate) fn now()->Result<i64,Error> { Ok(now_ms()?/1000) }
fn random()->Result<Vec<u8>,Error> { let mut bytes=vec![0;32];getrandom::fill(&mut bytes).map_err(|_|unavailable())?;Ok(bytes) }
pub(crate) fn bytes(text:&str,size:Option<usize>)->Result<Vec<u8>,Error> {
    let bytes=STANDARD.decode(text).map_err(|_|invalid())?;
    if size.is_some_and(|size|bytes.len()!=size)||STANDARD.encode(&bytes)!=text { return Err(invalid()); }
    Ok(bytes)
}
pub(crate) fn network(config:&Config)->[u8;32] {
    let mut result=[0;32];
    for (index,byte) in result.iter_mut().enumerate() {
        *byte=u8::from_str_radix(&config.network_id[index*2..index*2+2],16).expect("validated config");
    }
    result
}
fn ids(identity:&str,device:&str)->Result<(Vec<u8>,Vec<u8>),Error> {
    Ok((parse_id("pid_",identity).map_err(|_|invalid())?.to_vec(),parse_id("pdev_",device).map_err(|_|invalid())?.to_vec()))
}

#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct ChallengeRequest { version:u32,identity_id:String,device_id:String,purpose:String }
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Proof { pub(crate) ed25519:String,pub(crate) ml_dsa65:String }
impl Proof {
    pub(crate) fn verify(&self,key:&PublicKey,input:&[u8])->Result<(),Error> {
        key.verify(input,&bytes(&self.ed25519,Some(64))?,&bytes(&self.ml_dsa65,Some(3309))?).map_err(|_|unauthorized())
    }
}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Enrollment {
    username:String,vault_ticket:Option<String>,
    version:u32,challenge_id:String,root_ed:String,root_ml:String,certificate:String,root_proof:Proof,device_proof:Proof,
}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct SessionRequest { resume_ticket:Option<String>,version:u32,challenge_id:String,identity_id:String,device_id:String,proof:Proof }

pub(crate) async fn challenge(State(config):State<Arc<Config>>,request:Result<Json<ChallengeRequest>,JsonRejection>)->Result<Json<Value>,Error> {
    let Json(request)=request.map_err(|_|invalid())?;
    if !matches!(request.version,1|2) || !matches!(request.purpose.as_str(),"enroll"|"session"|"device") { return Err(invalid()); }
    let (identity,device)=ids(&request.identity_id,&request.device_id)?;
    let issued=now_ms()?;let current=issued/1000;let expires=current+i64::from(config.challenge_ttl_seconds);let id=random()?;let nonce=random()?;
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    // A bounded allocation gate, not a lock on message streams.
    tx.query_one("SELECT pg_advisory_xact_lock(720186015)",&[]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM auth_challenges WHERE expires_at <= $1",&[&current]).await.map_err(|_|unavailable())?;
    let count:i64=tx.query_one("SELECT count(*) FROM auth_challenges",&[]).await.map_err(|_|unavailable())?.get(0);
    if count>=4096 { return Err(Error(StatusCode::TOO_MANY_REQUESTS,"limited")); }
    tx.execute("INSERT INTO auth_challenges VALUES($1,$2,$3,$4,$5,$6)",&[&id,&nonce,&identity,&device,&request.purpose,&expires]).await.map_err(|_|unavailable())?;
    tx.commit().await.map_err(|_|unavailable())?;
    let mut response=json!({"version":1,"challengeId":STANDARD.encode(id),"nonce":STANDARD.encode(nonce),
        "networkId":config.network_id,"origin":config.public_origin,"purpose":request.purpose,"expiresAt":expires.to_string()});
    if request.version==2 {response["issuedAtMs"]=json!(issued.to_string());}
    Ok(Json(response))
}

pub(crate) async fn proof_input(tx:&Transaction<'_>,config:&Config,id:&[u8],purpose:&str,identity:&[u8],device:&[u8],certificate:&[u8])->Result<Vec<u8>,Error> {
    let row=tx.query_opt("SELECT nonce,identity_id,device_id,purpose,expires_at FROM auth_challenges WHERE id=$1 FOR UPDATE",&[&id])
        .await.map_err(|_|unavailable())?.ok_or_else(unauthorized)?;
    let nonce:Vec<u8>=row.get(0);let stored_identity:Vec<u8>=row.get(1);let stored_device:Vec<u8>=row.get(2);
    let stored_purpose:String=row.get(3);let expires:i64=row.get(4);
    if stored_identity!=identity||stored_device!=device||stored_purpose!=purpose||expires<=now()? { return Err(unauthorized()); }
    encode(&V::Array(vec![V::Text("pulchra:server-auth:v1".into()),V::Unsigned(1),V::Bytes(network(config).to_vec()),
        V::Text(config.public_origin.clone()),V::Text(purpose.into()),V::Bytes(id.to_vec()),V::Bytes(nonce),
        V::Unsigned(expires as u64),V::Bytes(identity.to_vec()),V::Bytes(device.to_vec()),V::Bytes(digest(&[certificate]).to_vec())]),DecodeLimits::bounded(16*1024))
        .map_err(|_|invalid())
}

pub(crate) async fn lock_username(tx:&Transaction<'_>,name:&str)->Result<(),Error>{
    let key=i64::from_be_bytes(digest(&[b"pulchra:username-lock:v1",name.as_bytes()])[..8].try_into().map_err(|_|invalid())?);
    tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&key]).await.map_err(|_|unavailable())?;
    Ok(())
}

pub(crate) async fn enroll(State(config):State<Arc<Config>>,request:Result<Json<Enrollment>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error> {
    let Json(request)=request.map_err(|_|invalid())?;
    if request.version!=1 { return Err(invalid()); }
    let root=PublicKey::new(&bytes(&request.root_ed,Some(32))?,&bytes(&request.root_ml,Some(1952))?).map_err(|_|invalid())?;
    let certificate=bytes(&request.certificate,None)?;
    let validated=verify_certificate(&certificate,&root,&network(&config)).map_err(|_|unauthorized())?;
    if validated.identity_epoch!=0||validated.control_sequence!=1 { return Err(unauthorized()); }
    let challenge=bytes(&request.challenge_id,Some(32))?;
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let input=proof_input(&tx,&config,&challenge,"enroll",&validated.identity,&validated.device,&certificate).await?;
    let username=&request.username;
    if !(3..=32).contains(&username.len()) || !username.bytes().all(|b|b.is_ascii_lowercase() || b.is_ascii_digit() || b==b'_'){return Err(invalid());}
    let input=digest(&[b"pulchra:account-name:v1",&input,username.as_bytes()]);
    request.root_proof.verify(&root,&input)?;
    request.device_proof.verify(&validated.signing,&input)?;
    let identity=validated.identity.to_vec();let device=validated.device.to_vec();
    lock_username(&tx,username).await?;
    if let Some(ticket)=request.vault_ticket {
        let hash=digest(&[&bytes(&ticket,Some(32))?]).to_vec();
        tx.query_opt("SELECT id FROM accounts WHERE id=$1 AND username=$2 AND active AND root_ed=$3 AND root_ml=$4 FOR UPDATE",
            &[&identity,username,&root.ed(),&root.ml()]).await.map_err(|_|unavailable())?.ok_or_else(unauthorized)?;
        if tx.execute("UPDATE vault_logins l SET consumed=true FROM account_vaults b WHERE b.identity_id=$1 AND l.generation=b.generation
           AND l.ticket_hash=$2 AND l.expires>$3 AND l.exchange IS NULL AND l.destination IS NOT NULL AND NOT l.consumed
           AND (b.wrapped IS NOT NULL OR (l.approval IS NOT NULL AND EXISTS(SELECT 1 FROM devices d WHERE d.id=l.approved_by AND d.active AND d.identity_id=$1)))",
           &[&identity,&hash,&now()?]).await.map_err(|_|unavailable())?!=1{return Err(unauthorized())}
        if tx.query_one("SELECT count(*) FROM devices WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=100{return Err(invalid())}
        tx.execute("INSERT INTO devices(id,identity_id,certificate) VALUES($1,$2,$3)",&[&device,&identity,&certificate]).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE account_control SET revision=revision+1 WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?;
        crate::history::queue_identity(&tx,&identity).await?;
        tx.query_one("SELECT pg_notify('pulchra_inbox_change',encode($1::bytea,'hex'))",&[&identity]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM auth_challenges WHERE id=$1",&[&challenge]).await.map_err(|_|unavailable())?;
        tx.commit().await.map_err(|_|unavailable())?;
        return Ok((StatusCode::CREATED,Json(json!({"identityId":human_id("pid_",&validated.identity),"deviceId":human_id("pdev_",&validated.device)}))))
    }
    let inserted=tx.execute("WITH fresh AS (
        INSERT INTO signing_identities(id,root_ed,root_ml) VALUES($1,$2,$3)
        ON CONFLICT(id) DO NOTHING RETURNING id)
        INSERT INTO account_registrations(id,registered_at_unix_ms,username)
        SELECT id,(extract(epoch from clock_timestamp())*1000)::bigint,$4 FROM fresh",&[&identity,&root.ed(),&root.ml(),username])
        .await.map_err(|e|if e.code()==Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION){Error(StatusCode::CONFLICT,"username_taken")}else{unavailable()})?;
    if inserted!=1 {
        // A lost response can be retried only by the same active certified device and name.
        if tx.query_opt("SELECT 1 FROM accounts a JOIN devices d ON d.identity_id=a.id WHERE a.id=$1 AND d.id=$2 AND d.certificate=$3 AND a.username=$4 AND a.active AND d.active FOR SHARE OF a,d",&[&identity,&device,&certificate,username]).await.map_err(|_|unavailable())?.is_none(){return Err(Error(StatusCode::CONFLICT,"account_exists"));}
        tx.execute("DELETE FROM auth_challenges WHERE id=$1",&[&challenge]).await.map_err(|_|unavailable())?;
        tx.commit().await.map_err(|_|unavailable())?;
        return Ok((StatusCode::OK,Json(json!({"identityId":human_id("pid_",&validated.identity),"deviceId":human_id("pdev_",&validated.device)}))))
    }
    if tx.query_opt("SELECT 1 FROM profiles WHERE kind='profile.publish' AND listed AND username=$1 AND identity_id<>$2",&[username,&identity]).await.map_err(|_|unavailable())?.is_some() {
        return Err(Error(StatusCode::CONFLICT,"username_taken"));
    }
    tx.execute("INSERT INTO account_control VALUES($1,1)",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("INSERT INTO devices(id,identity_id,certificate) VALUES($1,$2,$3)",&[&device,&identity,&certificate]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM auth_challenges WHERE id=$1",&[&challenge]).await.map_err(|_|unavailable())?;
    tx.commit().await.map_err(|_|unavailable())?;
    Ok((StatusCode::CREATED,Json(json!({"identityId":human_id("pid_",&validated.identity),"deviceId":human_id("pdev_",&validated.device)}))))
}

pub(crate) async fn session(State(config):State<Arc<Config>>,request:Result<Json<SessionRequest>,JsonRejection>)->Result<Json<Value>,Error> {
    let Json(request)=request.map_err(|_|invalid())?;
    if !matches!(request.version,1|2) { return Err(invalid()); }
    let (identity,device)=ids(&request.identity_id,&request.device_id)?;
    let challenge=bytes(&request.challenge_id,Some(32))?;
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let row=tx.query_opt("SELECT a.root_ed,a.root_ml,d.certificate,d.signed_out FROM accounts a JOIN devices d ON a.id=d.identity_id WHERE a.id=$1 AND d.id=$2 AND a.active AND d.active FOR SHARE OF a,d",&[&identity,&device])
        .await.map_err(|_|unavailable())?.ok_or_else(unauthorized)?;
    let root=PublicKey::new(&row.get::<_,Vec<u8>>(0),&row.get::<_,Vec<u8>>(1)).map_err(|_|unavailable())?;
    let certificate:Vec<u8>=row.get(2);
    let validated=verify_certificate(&certificate,&root,&network(&config)).map_err(|_|unavailable())?;
    let input=proof_input(&tx,&config,&challenge,"session",&identity,&device,&certificate).await?;
    request.proof.verify(&validated.signing,&input)?;
    if row.get::<_,bool>(3) {
        let Some(ticket)=request.resume_ticket else{return Err(Error(StatusCode::LOCKED,"signed_out"))};
        let hash=digest(&[&bytes(&ticket,Some(32))?]).to_vec();
        let changed=tx.execute("UPDATE vault_logins l SET consumed=true FROM account_vaults b WHERE l.generation=b.generation AND b.identity_id=$1 AND l.resume_device=$2 AND l.ticket_hash=$3 AND NOT l.consumed AND l.expires>$4",&[&identity,&device,&hash,&now()?]).await.map_err(|_|unavailable())?;
        if changed!=1{return Err(unauthorized())}
        tx.execute("UPDATE devices SET signed_out=false WHERE id=$1",&[&device]).await.map_err(|_|unavailable())?;
    }
    // Serialize only session issuance for this device; account/device locks remain shared.
    let lock=i64::from_be_bytes(digest(&[b"session-limit",&device])[..8].try_into().map_err(|_|unavailable())?);
    tx.execute("SELECT pg_advisory_xact_lock($1)",&[&lock]).await.map_err(|_|unavailable())?;
    // This signed login replaces only this device's credential, atomically with issuance.
    tx.execute("DELETE FROM remote_sessions WHERE device_id=$1",&[&device]).await.map_err(|_|unavailable())?;
    let token=random()?;let hash=digest(&[&token]).to_vec();let expires=now()?+3600;
    tx.execute("DELETE FROM auth_challenges WHERE id=$1",&[&challenge]).await.map_err(|_|unavailable())?;
    tx.execute("INSERT INTO remote_sessions VALUES($1,$2,$3)",&[&hash,&device,&expires]).await.map_err(|_|unavailable())?;
    tx.commit().await.map_err(|_|unavailable())?;
    let mut result=json!({"token":STANDARD.encode(token),"expiresAt":expires.to_string()});
    if request.version==2{result["signalFence"]=crate::signals::fence()?;}
    Ok(Json(result))
}

pub(crate) async fn current_session(State(config):State<Arc<Config>>,headers:HeaderMap)->Result<Json<Value>,Error> {
    let value=headers.get("authorization").and_then(|header|header.to_str().ok()).and_then(|header|header.strip_prefix("Bearer ")).ok_or_else(unauthorized)?;
    let token=bytes(value,Some(32)).map_err(|_|unauthorized())?;let hash=digest(&[&token]).to_vec();
    let connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let row=connection.client.query_opt("SELECT d.identity_id,d.id FROM remote_sessions s JOIN devices d ON s.device_id=d.id JOIN accounts a ON a.id=d.identity_id WHERE s.token_hash=$1 AND s.expires_at>$2 AND d.active AND a.active",&[&hash,&now()?])
        .await.map_err(|_|unavailable())?.ok_or_else(unauthorized)?;
    let identity:Vec<u8>=row.get(0);let device:Vec<u8>=row.get(1);
    Ok(Json(json!({"identityId":human_id("pid_",&identity.try_into().map_err(|_|unavailable())?),"deviceId":human_id("pdev_",&device.try_into().map_err(|_|unavailable())?)})))
}

/// Hold current account/device/session authority until the caller commits.
/// Revocation must acquire conflicting row locks, never rely on token claims.
pub(crate) async fn authenticate(tx:&Transaction<'_>,config:&Config,headers:&HeaderMap)->Result<pulchra_server::security::Certificate,Error> {
    let value=headers.get("authorization").and_then(|header|header.to_str().ok()).and_then(|header|header.strip_prefix("Bearer ")).ok_or_else(unauthorized)?;
    let token=bytes(value,Some(32)).map_err(|_|unauthorized())?;
    let hash=digest(&[&token]).to_vec();
    let row=tx.query_typed_opt("SELECT a.root_ed,a.root_ml,d.certificate,d.identity_id,d.id FROM remote_sessions s JOIN devices d ON s.device_id=d.id JOIN accounts a ON a.id=d.identity_id WHERE s.token_hash=$1 AND s.expires_at>$2 AND a.active AND d.active FOR SHARE OF a,d,s",&[(&hash,Type::BYTEA),(&now()?,Type::INT8)])
        .await.map_err(|_|unavailable())?.ok_or_else(unauthorized)?;
    let root=PublicKey::new(&row.get::<_,Vec<u8>>(0),&row.get::<_,Vec<u8>>(1)).map_err(|_|unavailable())?;
    let certificate=verify_certificate(&row.get::<_,Vec<u8>>(2),&root,&network(config)).map_err(|_|unavailable())?;
    if certificate.identity.as_slice()!=row.get::<_,Vec<u8>>(3)||certificate.device.as_slice()!=row.get::<_,Vec<u8>>(4) { return Err(unavailable()); }
    Ok(certificate)
}
