//! Central, bounded call membership. Media keys and transport are not available yet.
use crate::{auth::{self, Error, invalid, unavailable}, channels, config::Config, storage, permissions};
use crate::conversations::{forbidden, conflict};
use pulchra_server::{media_contract::{Control, Action, Kind, LEASE_SECONDS, MAX_CALLS_PER_SCOPE, MAX_PARTICIPANTS, MAX_RECEIPTS}, security::{digest, human_id, parse_id}};
use axum::{Json, extract::{State, Path, rejection::JsonRejection}, http::{HeaderMap, StatusCode}};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio_postgres::Transaction;
pub mod keys;

#[derive(Deserialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
pub struct Signed { record: String, ed25519: String, ml_dsa65: String }
fn limited() -> Error { Error(StatusCode::TOO_MANY_REQUESTS, "call_limit") }
fn gone() -> Error { Error(StatusCode::GONE, "call_closed") }
fn kind(value: &str) -> Result<Kind, Error> { match value { "call" => Ok(Kind::Call), "activity" => Ok(Kind::Activity), "music" => Ok(Kind::Music), _ => Err(unavailable()) } }

// The installation and parent voice session are fixed at creation. Only the
// source bot and current listeners of that voice session may hold a music key.
async fn music_member(tx:&Transaction<'_>,call:&Vec<u8>,root:&Vec<u8>,device:&Vec<u8>,now:i64)->Result<bool,Error>{
    let row=tx.query_one("SELECT EXISTS (
        SELECT 1 FROM music_streams s JOIN media_calls v ON v.id=s.voice_call
        JOIN bot_installations i ON i.scope_id=$2 AND i.device_id=s.source_device AND i.installation_id=s.installation_id
        WHERE s.call_id=$1 AND NOT v.closed AND i.active AND
        (s.source_device=$3 OR EXISTS(SELECT 1 FROM media_call_devices d WHERE d.call_id=v.id AND d.device_id=$3 AND d.expires_at>$4))
    )",&[call,root,device,&now]).await.map_err(|_|unavailable())?;
    Ok(row.get(0))
}
fn named(prefix: &str, bytes: &[u8]) -> Result<String, Error> { Ok(human_id(prefix, &bytes.try_into().map_err(|_| unavailable())?)) }
async fn bump(tx: &Transaction<'_>, call: &Vec<u8>) -> Result<i64, Error> {
    tx.execute("DELETE FROM media_key_publications WHERE call_id=$1", &[call]).await.map_err(|_|unavailable())?;
    tx.query_opt("UPDATE media_calls SET generation=generation+1 WHERE id=$1 AND generation<9223372036854775807 RETURNING generation", &[call]).await.map_err(|_| unavailable())?.map(|r| r.get(0)).ok_or_else(conflict)
}
// Every read/write reconciles the bounded roster under the source/call locks.
// New key endpoints must use this same fence before exposing any package.
async fn reconcile(tx: &Transaction<'_>, call: &Vec<u8>, scope: &Vec<u8>, root: &Vec<u8>, k: Kind, now: i64) -> Result<(), Error> {
    validate_roster(tx,call,scope,root,k,now,true).await
}
// Transport refreshes validate under shared locks. They must deny an invalid
// roster, never mutate it while other readers are checking the same call.
async fn validate_roster(tx: &Transaction<'_>, call: &Vec<u8>, scope: &Vec<u8>, root: &Vec<u8>, k: Kind, now: i64, reconcile: bool) -> Result<(), Error> {
    let rows=tx.query("SELECT m.device_id,m.identity_id,m.expires_at,EXISTS(SELECT 1 FROM bot_identities b WHERE b.scope_id=$2 AND b.identity_id=m.identity_id) FROM media_call_devices m WHERE m.call_id=$1 ORDER BY m.device_id", &[call,root]).await.map_err(|_| unavailable())?;
    let mut changed=false;
    for row in rows {
        let device:Vec<u8>=row.get(0); let identity:Vec<u8>=row.get(1);
        let active=tx.query_opt("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND a.id=$2 AND d.active AND a.active FOR SHARE OF d,a", &[&device,&identity]).await.map_err(|_| unavailable())?.is_some();
        let mut permitted=active && row.get::<_,i64>(2)>now && !(k==Kind::Call && row.get::<_,bool>(3));
        if permitted && k==Kind::Music {permitted=music_member(tx,call,root,&device,now).await?;}
        if permitted {
            match channels::require_device(tx,scope,root,&identity,&device,k.permission()).await {
                Ok(())=>{}, Err(e) if e.0==StatusCode::FORBIDDEN || e.0==StatusCode::GONE => permitted=false, Err(e)=>return Err(e),
            }
        }
        if !permitted {
            if !reconcile {return Err(forbidden());}
            tx.execute("DELETE FROM media_call_devices WHERE call_id=$1 AND device_id=$2", &[call,&device]).await.map_err(|_| unavailable())?; changed=true;
        }
    }
    if changed {
        if matches!(k,Kind::Call|Kind::Music) {refresh_history_end(tx,call,k).await?;}
        bump(tx,call).await?;
        tx.execute("UPDATE media_calls SET closed=NOT EXISTS(SELECT 1 FROM media_call_devices WHERE call_id=$1) AND NOT EXISTS(SELECT 1 FROM music_streams s JOIN media_calls m ON m.id=s.call_id JOIN media_call_devices d ON d.call_id=s.call_id AND d.device_id=s.source_device WHERE s.voice_call=$1 AND NOT m.closed AND d.expires_at>$2) WHERE id=$1", &[call,&now]).await.map_err(|_| unavailable())?;
    }
    Ok(())
}
fn receipt(call: &[u8], generation:i64, expires:i64) -> Result<Value,Error> {
    Ok(json!({"callId":named("call_",call)?,"generation":generation.to_string(),"expiresAt":expires.to_string()}))
}

async fn active_voice_call(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,now:i64)->Result<Option<(Vec<u8>,i64)>,Error>{
    let rows=tx.query("SELECT id FROM media_calls WHERE scope_id=$1 AND kind='call' AND NOT closed AND retain_until>$2 ORDER BY id LIMIT 8",&[scope,&now]).await.map_err(|_|unavailable())?;
    for row in rows{
        let call:Vec<u8>=row.get(0);
        reconcile(tx,&call,scope,root,Kind::Call,now).await?;
        // A music-only session stays discoverable while its source lease is live.
        tx.execute("UPDATE media_calls SET closed=true WHERE id=$1 AND NOT EXISTS(SELECT 1 FROM media_call_devices WHERE call_id=$1) AND NOT EXISTS(SELECT 1 FROM music_streams s JOIN media_calls m ON m.id=s.call_id JOIN media_call_devices d ON d.call_id=s.call_id AND d.device_id=s.source_device WHERE s.voice_call=$1 AND NOT m.closed AND d.expires_at>$2)",&[&call,&now]).await.map_err(|_|unavailable())?;
        if let Some(active)=tx.query_opt("SELECT generation FROM media_calls WHERE id=$1 AND NOT closed",&[&call]).await.map_err(|_|unavailable())?{
            return Ok(Some((call,active.get(0))));
        }
    }
    Ok(None)
}

async fn refresh_history_end(tx:&Transaction<'_>,call:&Vec<u8>,kind:Kind)->Result<(),Error>{
    let voice=if kind==Kind::Music {
        tx.query_one("SELECT voice_call FROM music_streams WHERE call_id=$1",&[call]).await.map_err(|_|unavailable())?.get(0)
    } else {call.clone()};
    tx.execute("UPDATE channel_voice_history SET ends_ms=GREATEST(started_ms,COALESCE(
        (SELECT max(expires_at)*1000 FROM (
            SELECT expires_at FROM media_call_devices WHERE call_id=$1
            UNION ALL SELECT d.expires_at FROM music_streams s JOIN media_calls m ON m.id=s.call_id
            JOIN media_call_devices d ON d.call_id=s.call_id AND d.device_id=s.source_device
            WHERE s.voice_call=$1 AND NOT m.closed AND d.expires_at>extract(epoch FROM clock_timestamp())
        ) leases), LEAST(ends_ms,(extract(epoch FROM clock_timestamp())*1000)::bigint))) WHERE call_id=$1",
        &[&voice]).await.map_err(|_|unavailable())?;
    Ok(())
}

pub async fn history(State(config):State<Arc<Config>>,headers:HeaderMap,Path((scope,before)):Path<(String,i64)>)->Result<Json<Value>,Error>{
    if before<0{return Err(invalid());}
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let mut conn=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=conn.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if !actor.scopes.contains(&1){return Err(forbidden());}
    let root=channels::lock(&tx,&scope,false).await?;
    channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1|(1<<45)).await?;
    let rows=tx.query("SELECT h.ordinal,h.call_id,h.starter,h.started_ms,
        CASE WHEN h.ends_ms <= (extract(epoch FROM clock_timestamp())*1000)::bigint THEN h.ends_ms END
        FROM channel_voice_history h JOIN scopes s ON s.id=h.scope_id
        JOIN memberships m ON m.scope_id=$2 AND m.identity_id=$3 AND m.accepted
        WHERE h.scope_id=$1 AND ($4::bigint=0 OR h.ordinal<$4)
        AND h.started_ms >= COALESCE((extract(epoch FROM m.joined_at)*1000)::bigint,0)
        AND (s.retention_days IS NULL OR h.started_ms >= (extract(epoch FROM clock_timestamp())*1000)::bigint-s.retention_days::bigint*86400000)
        ORDER BY h.ordinal DESC LIMIT 51",&[&scope,&root,&actor.identity.to_vec(),&before]).await.map_err(|_|unavailable())?;
    let mut calls=Vec::new();
    for row in rows.iter().take(50){
        calls.push(json!({"id":named("call_",&row.get::<_,Vec<u8>>(1))?,"starter":named("pid_",&row.get::<_,Vec<u8>>(2))?,
            "startedMs":row.get::<_,i64>(3),"endedMs":row.get::<_,Option<i64>>(4)}));
    }
    let next=(rows.len()>50).then(||rows[49].get::<_,i64>(0).to_string());
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!({"calls":calls,"next":next})))
}

pub async fn active(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let mut conn=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=conn.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if !actor.scopes.contains(&1){return Err(forbidden())}
    let root=channels::lock(&tx,&scope,true).await?;
    channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),Kind::Call.permission()).await?;
    let current=active_voice_call(&tx,&scope,&root,auth::now()?).await?;
    let result=match current{
        Some((call,generation))=>{
            let started:i64=tx.query_one("SELECT started_at_unix_ms FROM media_calls WHERE id=$1",&[&call]).await.map_err(|_|unavailable())?.get(0);
            json!({"callId":named("call_",&call)?,"generation":generation.to_string(),"startedAtUnixMs":started.to_string()})
        },
        None=>json!({"callId":null,"generation":"0","startedAtUnixMs":null}),
    };
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(result))
}
pub async fn operate(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Signed>,JsonRejection>) -> Result<(StatusCode,Json<Value>),Error> {
    let Json(request)=request.map_err(|_|invalid())?;
    let record=auth::bytes(&request.record,None)?; let ed=auth::bytes(&request.ed25519,Some(64))?; let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
    let c=Control::parse(&record,&auth::network(&config),&config.public_origin).map_err(|_|invalid())?;
    let now=auth::now()?; let expires=c.issued_at+LEASE_SECONDS;
    // Signed absolute expiry, not receipt time: delayed/replayed renewals cannot extend leases.
    if c.issued_at>now+2 || expires<=now { return Err(Error(StatusCode::CONFLICT,"call_operation_expired")); }
    let call=c.call.to_vec(); let scope=c.scope.to_vec(); let identity=c.identity.to_vec(); let device=c.device.to_vec(); let operation=c.operation.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if actor.identity!=c.identity || actor.device!=c.device { return Err(auth::unauthorized()); }
    if !actor.scopes.contains(&1) { return Err(forbidden()); }
    actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
    let root=channels::lock(&tx,&scope,true).await?;
    channels::require_device(&tx,&scope,&root,&identity,&device,1).await?;
    // Per-source rows remain bounded, including tombstones during the replay window.
    tx.execute("DELETE FROM media_calls WHERE scope_id=$1 AND retain_until<=$2", &[&scope,&now]).await.map_err(|_|unavailable())?;
    let prior=tx.query_opt("SELECT scope_id,kind FROM media_calls WHERE id=$1 FOR UPDATE", &[&call]).await.map_err(|_|unavailable())?;
    let existed=prior.is_some();
    // A music source can create the shared voice session before any listener joins.
    let mut started_voice = None;
    let k=if let Some(row)=prior {
        if row.get::<_,Vec<u8>>(0)!=scope { return Err(forbidden()); } kind(&row.get::<_,String>(1))?
    } else {
        let Action::Create(k)=c.action else { return Err(forbidden()); };
        channels::require_device(&tx,&scope,&root,&identity,&device,k.permission()).await?;
        let count:i64=tx.query_one("SELECT count(*) FROM media_calls WHERE scope_id=$1", &[&scope]).await.map_err(|_|unavailable())?.get(0);
        if count>=MAX_CALLS_PER_SCOPE as i64 { return Err(limited()); }
        if k==Kind::Call && root!=scope && active_voice_call(&tx,&scope,&root,now).await?.is_some(){return Err(conflict())}
        if k==Kind::Call && tx.query_opt("SELECT 1 FROM channel_voice_history WHERE call_id=$1",&[&call]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
        let name=match k {Kind::Call=>"call",Kind::Activity=>"activity",Kind::Music=>"music"};
        // Concurrent same-ID creates in different scopes cannot overwrite a call.
        if tx.execute("INSERT INTO media_calls(id,scope_id,kind,generation,closed,retain_until) VALUES($1,$2,$3,1,false,$4) ON CONFLICT DO NOTHING", &[&call,&scope,&name,&(expires+2)]).await.map_err(|_|unavailable())?!=1 {return Err(conflict());}
        if k==Kind::Music {
            let voice = if let Some((voice,_))=active_voice_call(&tx,&scope,&root,now).await? {voice} else {
                if count+2>MAX_CALLS_PER_SCOPE as i64{return Err(limited());}
                let voice=digest(&[b"pulchra:music-voice-session:v1",&call]).to_vec();
                tx.execute("INSERT INTO media_calls(id,scope_id,kind,generation,closed,retain_until) VALUES($1,$2,'call',1,false,$3)",&[&voice,&scope,&(expires+2)]).await.map_err(|_|unavailable())?;
                started_voice = Some(voice.clone());
                voice
            };
            let count=tx.execute("INSERT INTO music_streams(call_id,voice_call,source_device,installation_id)
                SELECT $1,$2,device_id,installation_id FROM bot_installations WHERE scope_id=$3 AND identity_id=$4 AND device_id=$5 AND active",
                &[&call,&voice,&root,&identity,&device]).await.map_err(|_|unavailable())?;
            if count!=1{return Err(forbidden());}
        } else if k==Kind::Call {
            started_voice = Some(call.clone());
        }
        k
    };
    if k==Kind::Call && matches!(c.action,Action::Create(_)|Action::Join|Action::Renew) {
        let bot:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM bot_identities WHERE scope_id=$1 AND identity_id=$2)",&[&root,&identity]).await.map_err(|_|unavailable())?.get(0);
        if bot{return Err(forbidden());}
    }
    reconcile(&tx,&call,&scope,&root,k,now).await?;
    if k==Kind::Music && matches!(c.action,Action::Create(_)|Action::Join|Action::Renew) && !music_member(&tx,&call,&root,&device,now).await?{return Err(forbidden());}
    let state=tx.query_one("SELECT generation,closed FROM media_calls WHERE id=$1", &[&call]).await.map_err(|_|unavailable())?;
    let generation:i64=state.get(0); let closed:bool=state.get(1);
    match c.action {
        Action::Create(_) | Action::Join | Action::Renew => channels::require_device(&tx,&scope,&root,&identity,&device,k.permission()).await?,
        Action::Remove{..}|Action::Close => channels::require_device(&tx,&scope,&root,&identity,&device,1|permissions::ADMIN).await?,
        Action::Leave=>{},
    }
    let member=tx.query_opt("SELECT expires_at FROM media_call_devices WHERE call_id=$1 AND device_id=$2", &[&call,&device]).await.map_err(|_|unavailable())?;
    let hash=digest(&[&record,&ed,&ml]).to_vec();
    tx.execute("DELETE FROM media_call_receipts WHERE call_id=$1 AND retain_until<=$2", &[&call,&now]).await.map_err(|_|unavailable())?;
    if let Some(row)=tx.query_opt("SELECT digest,generation,expires_at FROM media_call_receipts WHERE call_id=$1 AND operation_id=$2", &[&call,&operation]).await.map_err(|_|unavailable())? {
        if row.get::<_,Vec<u8>>(0)!=hash {return Err(conflict());}
        if matches!(c.action,Action::Create(_)|Action::Join|Action::Renew) && (member.is_none()||closed) {return Err(forbidden());}
        let answer=receipt(&call,row.get(1),row.get(2))?;tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::CREATED,Json(answer)));
    }
    if closed {return Err(gone());}
    if existed && (matches!(c.action,Action::Create(_)) || c.expected_generation!=generation) {return Err(conflict());}
    let count:i64=tx.query_one("SELECT count(*) FROM media_call_receipts WHERE call_id=$1", &[&call]).await.map_err(|_|unavailable())?.get(0);
    // Never evict a still-replayable receipt to admit a new operation.
    if count>=MAX_RECEIPTS as i64 {return Err(limited());}
    let mut next=generation;
    match c.action {
        Action::Create(_)|Action::Join => {
            if member.is_some(){return Err(conflict());}
            let count:i64=tx.query_one("SELECT count(*) FROM media_call_devices WHERE call_id=$1", &[&call]).await.map_err(|_|unavailable())?.get(0);
            if count>=MAX_PARTICIPANTS as i64 {return Err(limited());}
            tx.execute("INSERT INTO media_call_devices VALUES($1,$2,$3,$4,$5,$6,$7)", &[&call,&device,&identity,&expires,&record,&ed,&ml]).await.map_err(|_|unavailable())?;
            if let Some(voice) = started_voice.filter(|_| scope != root) {
                tx.execute("INSERT INTO channel_voice_history(scope_id,call_id,starter,started_ms,ends_ms)
                    SELECT scope_id,id,$2,started_at_unix_ms,$3 FROM media_calls WHERE id=$1",
                    &[&voice,&identity,&(expires*1000)]).await.map_err(|_|unavailable())?;
            }
            if existed {next=bump(&tx,&call).await?;}
        },
        Action::Renew => {
            let old=member.ok_or_else(forbidden)?.get::<_,i64>(0);
            if expires<=old {return Err(conflict());}
            tx.execute("UPDATE media_call_devices SET expires_at=$3,record=$4,ed=$5,ml=$6 WHERE call_id=$1 AND device_id=$2", &[&call,&device,&expires,&record,&ed,&ml]).await.map_err(|_|unavailable())?;
        },
        Action::Leave | Action::Remove{..} => {
            let target=if let Action::Remove{device}=c.action {device.to_vec()}else{device.clone()};
            let target_row=tx.query_opt("SELECT identity_id FROM media_call_devices WHERE call_id=$1 AND device_id=$2", &[&call,&target]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
            if matches!(c.action,Action::Remove{..}) {
                let (_,rank)=permissions::effective(&tx,&root,&identity).await?;
                let (_,target_rank)=permissions::effective(&tx,&root,&target_row.get(0)).await?;
                if rank<=target_rank {return Err(forbidden());}
            }
            tx.execute("DELETE FROM media_call_devices WHERE call_id=$1 AND device_id=$2", &[&call,&target]).await.map_err(|_|unavailable())?;
            next=bump(&tx,&call).await?;
            tx.execute("UPDATE media_calls SET closed=NOT EXISTS(SELECT 1 FROM media_call_devices WHERE call_id=$1) AND NOT EXISTS(SELECT 1 FROM music_streams s JOIN media_calls m ON m.id=s.call_id JOIN media_call_devices d ON d.call_id=s.call_id AND d.device_id=s.source_device WHERE s.voice_call=$1 AND NOT m.closed AND d.expires_at>$2) WHERE id=$1", &[&call,&now]).await.map_err(|_|unavailable())?;
        },
        Action::Close => {
            tx.execute("DELETE FROM media_call_devices WHERE call_id=$1", &[&call]).await.map_err(|_|unavailable())?;
            tx.execute("UPDATE media_calls SET closed=true WHERE id=$1", &[&call]).await.map_err(|_|unavailable())?;
            next=bump(&tx,&call).await?;
        },
    }
    tx.execute("UPDATE media_calls SET retain_until=GREATEST(retain_until,$2) WHERE id=$1", &[&call,&(expires+2)]).await.map_err(|_|unavailable())?;
    if k==Kind::Music && matches!(c.action,Action::Create(_)|Action::Join|Action::Renew){
        tx.execute("UPDATE media_calls SET retain_until=GREATEST(retain_until,$2) WHERE id=(SELECT voice_call FROM music_streams WHERE call_id=$1)",&[&call,&(expires+2)]).await.map_err(|_|unavailable())?;
    }
    if scope!=root && matches!(k,Kind::Call|Kind::Music) {refresh_history_end(&tx,&call,k).await?;}
    tx.execute("INSERT INTO media_call_receipts VALUES($1,$2,$3,$4,$5,$6)", &[&call,&operation,&hash,&next,&expires,&(expires+2)]).await.map_err(|_|unavailable())?;
    let answer=receipt(&call,next,expires)?;tx.commit().await.map_err(|_|unavailable())?;
    Ok((StatusCode::CREATED,Json(answer)))
}

pub async fn read(State(config):State<Arc<Config>>,headers:HeaderMap,Path(call):Path<String>) -> Result<Json<Value>,Error> {
    let call=parse_id("call_",&call).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if !actor.scopes.contains(&1){return Err(forbidden());}
    let scope:Vec<u8>=tx.query_opt("SELECT scope_id FROM media_calls WHERE id=$1", &[&call]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);
    let root=channels::lock(&tx,&scope,true).await?;
    channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let row=tx.query_opt("SELECT kind FROM media_calls WHERE id=$1 FOR UPDATE", &[&call]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    reconcile(&tx,&call,&scope,&root,kind(&row.get::<_,String>(0))?,auth::now()?).await?;
    let state=tx.query_one("SELECT generation,closed FROM media_calls WHERE id=$1", &[&call]).await.map_err(|_|unavailable())?;
    let mut participants=Vec::new();
    for row in tx.query("SELECT m.device_id,m.identity_id,m.expires_at,m.record,m.ed,m.ml,d.certificate,a.root_ed,a.root_ml FROM media_call_devices m JOIN devices d ON d.id=m.device_id JOIN signing_identities a ON a.id=m.identity_id WHERE m.call_id=$1 ORDER BY m.device_id", &[&call]).await.map_err(|_|unavailable())? {
        participants.push(json!({"deviceId":named("pdev_",&row.get::<_,Vec<u8>>(0))?,"identityId":named("pid_",&row.get::<_,Vec<u8>>(1))?,"expiresAt":row.get::<_,i64>(2).to_string(),"record":STANDARD.encode(row.get::<_,Vec<u8>>(3)),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(4)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(5)),"certificate":STANDARD.encode(row.get::<_,Vec<u8>>(6)),"rootEd":STANDARD.encode(row.get::<_,Vec<u8>>(7)),"rootMl":STANDARD.encode(row.get::<_,Vec<u8>>(8))}));
    }
    let closed:bool=state.get(1);
    let available:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM media_key_publications WHERE call_id=$1 AND generation=$2)", &[&call,&state.get::<_,i64>(0)]).await.map_err(|_|unavailable())?.get(0);
    let mut answer=json!({"callId":named("call_",&call)?,"sourceScopeId":named("scope_",&scope)?,"generation":state.get::<_,i64>(0).to_string(),"kind":row.get::<_,String>(0),"state":if closed{"closed"}else if available{"keys_available"}else{"pending_keys"},"publisherDevice":participants.first().map(|p|p["deviceId"].clone()),"participants":participants,"mediaService":null,"mediaCredentialsAvailable":false});
    if !closed && answer["kind"]=="call" && participants.iter().any(|p|p["deviceId"]==human_id("pdev_",&actor.device)) {
        let streams=tx.query("SELECT s.call_id,s.source_device,c.generation FROM music_streams s JOIN media_calls c ON c.id=s.call_id
            JOIN media_call_devices d ON d.call_id=s.call_id AND d.device_id=s.source_device
            WHERE s.voice_call=$1 AND NOT c.closed AND d.expires_at>$2 ORDER BY s.call_id LIMIT 8",&[&call,&auth::now()?]).await.map_err(|_|unavailable())?;
        if !streams.is_empty() {
            let mut active=Vec::new();
            for stream in streams {active.push(json!({"callId":named("call_",&stream.get::<_,Vec<u8>>(0))?,
                "sourceDevice":named("pdev_",&stream.get::<_,Vec<u8>>(1))?,"generation":stream.get::<_,i64>(2).to_string()}));}
            answer["musicStreams"]=json!(active);
        }
    }
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(answer))
}
