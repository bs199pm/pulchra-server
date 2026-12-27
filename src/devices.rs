use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage};
use crate::conversations::{fixed,counter,forbidden,conflict};
use axum::{Json,extract::{State,rejection::JsonRejection},http::{HeaderMap,StatusCode}};
use pulchra_server::{security::{PublicKey,digest,human_id},wire::{CborValue as V,decode,DecodeLimits}};
use base64::{Engine,engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value,json};
use std::sync::Arc;

pub async fn list(State(config):State<Arc<Config>>,headers:HeaderMap)->Result<Json<Value>,Error>{
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;let identity=actor.identity.to_vec();
    let revision:i64=tx.query_one("SELECT revision FROM account_control WHERE identity_id=$1 FOR SHARE",&[&identity]).await.map_err(|_|unavailable())?.get(0);
    let rows=tx.query("SELECT id,certificate,active FROM devices WHERE identity_id=$1 ORDER BY id LIMIT 100",&[&identity]).await.map_err(|_|unavailable())?;
    let mut devices=Vec::new();for row in rows{let id:Vec<u8>=row.get(0);devices.push(json!({"deviceId":human_id("pdev_",&id.as_slice().try_into().map_err(|_|unavailable())?),"certificate":STANDARD.encode(row.get::<_,Vec<u8>>(1)),"active":row.get::<_,bool>(2)}));}
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!({"revision":revision.to_string(),"devices":devices})))
}

#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Revocation{ticket:Option<String>,record:String,ed25519:String,ml_dsa65:String,root_proof:auth::Proof}
pub async fn revoke(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Revocation>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{
    let Json(request)=request.map_err(|_|invalid())?;
    let record=auth::bytes(&request.record,None)?;let ed=auth::bytes(&request.ed25519,Some(64))?;let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
    let V::Array(v)=decode(&record,DecodeLimits::bounded(16384)).map_err(|_|invalid())? else{return Err(invalid());};
    if v.len()!=10||v[0]!=V::Text("pulchra:server-device:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone())||v[7]!=V::Text("device.revoke".into()){return Err(invalid());}
    let operation=fixed(&v[4])?;let identity=fixed(&v[5])?;let approver=fixed(&v[6])?;let expected=counter(&v[8])?;let target=fixed(&v[9])?;
    let root_ed=auth::bytes(&request.root_proof.ed25519,Some(64))?;let root_ml=auth::bytes(&request.root_proof.ml_dsa65,Some(3309))?;
    let request_digest=digest(&[&record,&ed,&ml,&root_ed,&root_ml]).to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if actor.identity.as_slice()!=identity||actor.device.as_slice()!=approver{return Err(auth::unauthorized());}
    if !actor.scopes.contains(&if target==approver{4}else{1}){return Err(forbidden());}
    actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
    let revision:i64=tx.query_one("SELECT revision FROM account_control WHERE identity_id=$1 FOR UPDATE",&[&identity]).await.map_err(|_|unavailable())?.get(0);
    let result=|revision:i64|json!({"deviceId":human_id("pdev_",&target.as_slice().try_into().expect("validated ID")),"revision":revision.to_string(),"status":"revoked"});
    if let Some(prior)=tx.query_opt("SELECT request_digest,revision FROM device_events WHERE identity_id=$1 AND operation_id=$2",&[&identity,&operation]).await.map_err(|_|unavailable())?{
        if prior.get::<_,Vec<u8>>(0)!=request_digest{return Err(conflict());}
        let response=result(prior.get(1));tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::CREATED,Json(response)));
    }
    if expected!=revision{return Err(conflict());}
    if target!=approver && tx.query_opt("SELECT 1 FROM account_vaults WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?.is_some(){
        let ticket=auth::bytes(request.ticket.as_deref().ok_or_else(forbidden)?,Some(32))?;
        if tx.execute("UPDATE vault_logins l SET consumed=true FROM account_vaults b WHERE l.generation=b.generation AND b.identity_id=$1 AND l.change_device=$2 AND l.ticket_hash=$3 AND NOT l.consumed AND l.expires>$4",&[&identity,&approver,&digest(&[&ticket]).to_vec(),&auth::now()?]).await.map_err(|_|unavailable())?!=1{return Err(forbidden())}
    }
    let root=tx.query_one("SELECT root_ed,root_ml FROM accounts WHERE id=$1",&[&identity]).await.map_err(|_|unavailable())?;
    let root=PublicKey::new(&root.get::<_,Vec<u8>>(0),&root.get::<_,Vec<u8>>(1)).map_err(|_|unavailable())?;
    request.root_proof.verify(&root,&record)?;
    tx.query_opt("SELECT id FROM devices WHERE id=$1 AND identity_id=$2 AND active FOR UPDATE",&[&target,&identity]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    // Roots first, then their children; signed identity revocation is the
    // authority for derived epoch invalidation without publishing private IDs.
    let scopes=tx.query("SELECT s.id,s.kind='community' AND s.parent_id IS NULL
        FROM scopes s JOIN memberships m ON m.scope_id=COALESCE(s.parent_id,s.id)
        WHERE m.identity_id=$1 AND (s.parent_id IS NULL OR s.community_channel_key IS NULL OR s.private)
        AND NOT (s.kind='community' AND s.parent_id IS NOT NULL AND s.community_channel_key IS NULL
            AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id))
        AND (s.parent_id IS NULL OR NOT s.private OR EXISTS(SELECT 1 FROM channel_audience a WHERE a.scope_id=s.id AND a.identity_id=$1))
        ORDER BY s.parent_id NULLS FIRST,s.id FOR UPDATE OF s",&[&identity]).await.map_err(|_|unavailable())?;
    for scope in scopes{
        let id:Vec<u8>=scope.get(0);
        if scope.get::<_,bool>(1){
            // The device event below queues one signed MLS removal. The
            // remaining group advances the epoch when it commits that removal.
            tx.query_one("SELECT pg_notify('pulchra_scope_change',encode($1::bytea,'hex'))",&[&id]).await.map_err(|_|unavailable())?;
        }else{
            tx.execute("UPDATE scopes SET revision=revision+1,key_epoch=key_epoch+1 WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;
        }
    }
    tx.execute("UPDATE devices SET active=false WHERE id=$1",&[&target]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM remote_sessions WHERE device_id=$1",&[&target]).await.map_err(|_|unavailable())?;
    tx.execute("SELECT pg_notify('pulchra_session_ended',encode($1::bytea,'hex'))",&[&target]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM auth_challenges WHERE identity_id=$1 AND device_id=$2",&[&identity,&target]).await.map_err(|_|unavailable())?;
    let next=revision+1;
    tx.execute("UPDATE account_control SET revision=$2 WHERE identity_id=$1",&[&identity,&next]).await.map_err(|_|unavailable())?;
    // Existing transcript columns contain the secondary root authorization for
    // revoke records, and the new-device possession proof for authorize records.
    tx.execute("INSERT INTO device_events VALUES($1,$2,$3,$4,$5,$6,$7,$5,$8,$9,$10)",&[&identity,&next,&operation,&request_digest,&record,&ed,&ml,&root_ed,&root_ml,&target]).await.map_err(|_|unavailable())?;
    if !tx.query_one("SELECT EXISTS(SELECT 1 FROM devices WHERE identity_id=$1 AND active)",&[&identity]).await.map_err(|_|unavailable())?.get::<_,bool>(0){
        tx.execute("UPDATE account_registrations SET active=false WHERE id=$1",&[&identity]).await.map_err(|_|unavailable())?;
    }
    tx.commit().await.map_err(|_|unavailable())?;
    Ok((StatusCode::CREATED,Json(result(next))))
}

// A recipient row belongs to a leaf only during its current membership.
// Once the ordered MLS removal is committed the row is consumed atomically.
pub(crate) async fn pending_removal(tx:&tokio_postgres::Transaction<'_>,root:&[u8])->Result<Option<(Vec<u8>,Vec<u8>)>,Error>{
    let row=tx.query_opt("SELECT e.device_id,e.record,e.possession_ed,e.possession_ml,a.root_ed,a.root_ml
        FROM device_events e JOIN devices d ON d.id=e.device_id AND NOT d.active AND d.identity_id=e.identity_id
        JOIN memberships m ON m.scope_id=$1 AND m.identity_id=e.identity_id
        JOIN accounts a ON a.id=m.identity_id
        JOIN recipient_packages p ON p.scope_id=m.scope_id AND p.device_id=d.id AND p.sequence>=m.admitted_sequence
        WHERE e.possession_input=e.record AND position(convert_to('device.revoke','UTF8') IN e.record)>0
        ORDER BY e.device_id LIMIT 1",&[&root]).await.map_err(|_|unavailable())?;
    let Some(row)=row else{return Ok(None)};
    let proof=pulchra_server::wire::encode(&V::Array((1usize..=5).map(|i|V::Bytes(row.get(i))).collect()),DecodeLimits::bounded(16384)).map_err(|_|unavailable())?;
    Ok(Some((row.get(0),proof)))
}

pub(crate) async fn manage(tx:&tokio_postgres::Transaction<'_>,identity:&Vec<u8>,device:&Vec<u8>,op:&str,v:&Value,now:i64)->Result<Value,Error>{
    if op=="devices" {
        let platform=v["platform"].as_str().filter(|p|matches!(*p,"Windows"|"macOS"|"Linux"|"Other")).ok_or_else(invalid)?;
        tx.execute("INSERT INTO device_activity(device_id,platform,last_used) VALUES($1,$2,$3)
            ON CONFLICT(device_id) DO UPDATE SET platform=$2,last_used=$3 WHERE device_activity.last_used<$3-10",
            &[device,&platform,&now]).await.map_err(|_|unavailable())?;
        let rev:i64=tx.query_one("SELECT revision FROM account_control WHERE identity_id=$1 FOR SHARE",&[identity]).await.map_err(|_|unavailable())?.get(0);
        let rows=tx.query("SELECT d.id,d.authorized_at,a.label,a.platform,a.last_used,
            EXISTS(SELECT 1 FROM remote_sessions s WHERE s.device_id=d.id AND expires_at>$2)
            FROM devices d LEFT JOIN device_activity a ON a.device_id=d.id
            WHERE d.identity_id=$1 AND d.active ORDER BY d.id=$3 DESC,a.last_used DESC NULLS LAST,d.id",
            &[identity,&now,device]).await.map_err(|_|unavailable())?;
        let mut items=Vec::new();
        for row in rows{
            let id:Vec<u8>=row.get(0);
            let last=row.get::<_,Option<i64>>(4);
            let signed=row.get::<_,bool>(5);
            items.push(json!({"id":human_id("pdev_",&id.as_slice().try_into().map_err(|_|unavailable())?),
                "current":id==*device,"authorized":row.get::<_,Option<i64>>(1),"label":row.get::<_,Option<String>>(2),
                "platform":row.get::<_,Option<String>>(3),"lastUsed":last,"signedIn":signed,
                "online":signed && last.is_some_and(|t|t>=now-60)}));
        }
        return Ok(json!({"status":"devices","revision":rev.to_string(),"devices":items}))
    }
    let target=if op=="signOutOthers"{None}else{
        Some(pulchra_server::security::parse_id("pdev_",v["deviceId"].as_str().ok_or_else(invalid)?).map_err(|_|invalid())?.to_vec())
    };
    if op=="rename" {
        let label=v["label"].as_str().map(str::trim).filter(|s|!s.is_empty() && s.chars().count()<=48 && !s.chars().any(char::is_control)).ok_or_else(invalid)?;
        if tx.execute("INSERT INTO device_activity(device_id,label,last_used) SELECT id,$3,0 FROM devices WHERE identity_id=$1 AND id=$2 AND active ON CONFLICT(device_id) DO UPDATE SET label=$3",&[identity,&target,&label]).await.map_err(|_|unavailable())?!=1{return Err(forbidden())}
    }else{
        if tx.query_opt("SELECT 1 FROM account_vaults WHERE identity_id=$1",&[identity]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden())}
        let rows=tx.query("UPDATE devices SET signed_out=true WHERE identity_id=$1 AND active AND id<>$2 AND ($3::bytea IS NULL OR id=$3) RETURNING id",&[identity,device,&target]).await.map_err(|_|unavailable())?;
        if rows.is_empty() && target.is_some(){return Err(forbidden())}
        for row in rows{
            let id:Vec<u8>=row.get(0);
            tx.execute("DELETE FROM remote_sessions WHERE device_id=$1",&[&id]).await.map_err(|_|unavailable())?;
            tx.execute("SELECT pg_notify('pulchra_session_ended',encode($1::bytea,'hex'))",&[&id]).await.map_err(|_|unavailable())?;
            tx.execute("DELETE FROM vault_logins WHERE resume_device=$1 OR change_device=$1 OR approved_by=$1",&[&id]).await.map_err(|_|unavailable())?;
        }
    }
    Ok(json!({"status":"saved"}))
}
