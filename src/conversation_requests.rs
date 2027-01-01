//! Bounded discovery hints. No membership or key material is granted here.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage};
use axum::{Json,extract::{State,Query,Path,rejection::{JsonRejection,QueryRejection}},http::{HeaderMap,StatusCode}};
use pulchra_server::security::{parse_id,human_id,digest};
use serde::Deserialize;
use serde_json::{Value,json};
use std::sync::Arc;
use tokio_postgres::{Transaction,Row};
fn denied()->Error{Error(StatusCode::FORBIDDEN,"forbidden")}
fn id(prefix:&str,value:&str)->Result<Vec<u8>,Error>{parse_id(prefix,value).map(|v|v.to_vec()).map_err(|_|invalid())}
fn human(prefix:&str,value:Vec<u8>)->Result<String,Error>{Ok(human_id(prefix,&value.try_into().map_err(|_|unavailable())?))}
async fn eligible(tx:&Transaction<'_>,scope:&Vec<u8>,sender:&Vec<u8>,sender_device:&Vec<u8>,recipient:&Vec<u8>,recipient_device:&Vec<u8>)->Result<(),Error>{
 let root=crate::channels::lock(tx,scope,false).await?;
 crate::channels::require_device(tx,scope,&root,sender,sender_device,1).await?;
 let row=tx.query_opt("SELECT kind,owner_identity FROM scopes WHERE id=$1 AND NOT archived_direct",&[scope]).await.map_err(|_|unavailable())?.ok_or_else(denied)?;
 if !matches!(row.get::<_,String>(0).as_str(),"direct"|"group")||row.get::<_,Vec<u8>>(1)!=*sender||sender==recipient{return Err(denied())}
 for (identity,device) in [(sender,sender_device),(recipient,recipient_device)]{
  if tx.query_opt("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND d.identity_id=$2 AND d.active AND a.active",&[device,identity]).await.map_err(|_|unavailable())?.is_none(){return Err(denied())}
 }
 crate::bots::require_people(tx,sender,recipient).await?;
 crate::social::policy_lock(tx,recipient,false).await?;crate::social::pair_lock(tx,sender,recipient,false).await?;
 if crate::social::blocked(tx,sender,recipient).await?{return Err(denied())}
 let permission=tx.query_opt("SELECT dm_permission FROM social_policies WHERE identity_id=$1",&[recipient]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,i16>(0)).unwrap_or(0);
 if permission==2||(permission==1&&tx.query_opt("SELECT actor FROM social_edges WHERE actor=$1 AND target=$2 AND kind='follow' AND state='active'",&[sender,recipient]).await.map_err(|_|unavailable())?.is_none()){return Err(denied())}
 Ok(())
}
fn present(row:&Row)->Result<Value,Error>{
 Ok(json!({"id":human("op_",row.get("id"))?,"scopeId":human("scope_",row.get("scope_id"))?,"senderIdentity":human("pid_",row.get("sender_identity"))?,"senderDevice":human("pdev_",row.get("sender_device"))?,"recipientIdentity":human("pid_",row.get("recipient_identity"))?,"recipientDevice":human("pdev_",row.get("recipient_device"))?,"expiresAt":row.get::<_,i64>("expires_at").to_string(),"prekeyId":row.get::<_,Option<Vec<u8>>>("prekey_id").map(|v|human("prekey_",v)).transpose()?,"prekeyRequestId":row.get::<_,Option<String>>("prekey_request")}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Request{scope_id:String,recipient_identity:String,recipient_device:String}
pub(crate) async fn request(State(config):State<Arc<Config>>,headers:HeaderMap,input:Result<Json<Request>,JsonRejection>)->Result<Json<Value>,Error>{
 let Json(input)=input.map_err(|_|invalid())?;let scope=id("scope_",&input.scope_id)?;let recipient=id("pid_",&input.recipient_identity)?;let device=id("pdev_",&input.recipient_device)?;
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 if !actor.scopes.contains(&1){return Err(denied())}
 eligible(&tx,&scope,&actor.identity.to_vec(),&actor.device.to_vec(),&recipient,&device).await?;
 let lock=i64::from_be_bytes(digest(&[b"conversation-request",&actor.device])[..8].try_into().map_err(|_|invalid())?);tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&lock]).await.map_err(|_|unavailable())?;
 let now=auth::now()?;
 let prior=tx.query_opt("SELECT id,expires_at,completed FROM conversation_requests WHERE scope_id=$1 AND recipient_device=$2",&[&scope,&device]).await.map_err(|_|unavailable())?;
 let member=tx.query_opt("SELECT identity_id FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[&scope,&recipient]).await.map_err(|_|unavailable())?.is_some();
 let reuse=prior.as_ref().is_some_and(|row|row.get::<_,i64>(1)>now&&(!row.get::<_,bool>(2)||member));
 let request_id=if reuse{prior.as_ref().ok_or_else(unavailable)?.get::<_,Vec<u8>>(0)}else{
  crate::direct::invite(&tx,&scope,&actor.identity.to_vec(),&recipient).await?;
  let count:i64=tx.query_one("SELECT count(*) FROM conversation_requests WHERE sender_device=$1 AND expires_at>$2 AND NOT completed",&[&actor.device.to_vec(),&now]).await.map_err(|_|unavailable())?.get(0);if count>=200{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"limited"))}
  tx.execute("DELETE FROM conversation_requests WHERE sender_device=$1 AND expires_at<=$2",&[&actor.device.to_vec(),&now]).await.map_err(|_|unavailable())?;
  // Direct requests stay discoverable until delivered. Group invites retain their TTL.
  let direct:bool=tx.query_one("SELECT kind='direct' FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get(0);
  let expires=if direct{i64::MAX}else{now+604800};
  let mut request_id=vec![0;32];getrandom::fill(&mut request_id).map_err(|_|unavailable())?;
  tx.execute("INSERT INTO conversation_requests(id,scope_id,sender_identity,sender_device,recipient_identity,recipient_device,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(scope_id,recipient_device) DO UPDATE SET id=EXCLUDED.id,sender_identity=EXCLUDED.sender_identity,sender_device=EXCLUDED.sender_device,expires_at=EXCLUDED.expires_at,prekey_id=NULL,prekey_request=NULL,completed=false",&[&request_id,&scope,&actor.identity.to_vec(),&actor.device.to_vec(),&recipient,&device,&expires]).await.map_err(|_|unavailable())?;
  request_id
 };
 let row=tx.query_one("SELECT * FROM conversation_requests WHERE id=$1",&[&request_id]).await.map_err(|_|unavailable())?;let value=present(&row)?;tx.commit().await.map_err(|_|unavailable())?;Ok(Json(value))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page{#[serde(default)]after:String}
pub(crate) async fn list(State(config):State<Arc<Config>>,headers:HeaderMap,input:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
 let Query(input)=input.map_err(|_|invalid())?;let after=if input.after.is_empty(){vec![0;32]}else{id("op_",&input.after)?};
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 let rows=tx.query("SELECT * FROM conversation_requests WHERE (sender_device=$1 OR recipient_device=$1) AND NOT completed AND expires_at>$2 AND id>$3 ORDER BY id LIMIT 5",&[&actor.device.to_vec(),&auth::now()?,&after]).await.map_err(|_|unavailable())?;
 let more=rows.len()>4;let mut items=Vec::new();let mut next=input.after;
 for row in rows.into_iter().take(4){next=human("op_",row.get("id"))?;match eligible(&tx,&row.get("scope_id"),&row.get("sender_identity"),&row.get("sender_device"),&row.get("recipient_identity"),&row.get("recipient_device")).await{Ok(())=>items.push(present(&row)?),Err(Error(status,_)) if status==StatusCode::FORBIDDEN||status==StatusCode::NOT_FOUND||status==StatusCode::GONE=>{},Err(error)=>return Err(error)}}
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":if more{Some(next)}else{None}})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Ready{prekey_id:Option<String>,prekey_request_id:Option<String>,#[serde(default)]complete:bool}
pub(crate) async fn ready(State(config):State<Arc<Config>>,headers:HeaderMap,Path(request):Path<String>,input:Result<Json<Ready>,JsonRejection>)->Result<Json<Value>,Error>{
 let Json(input)=input.map_err(|_|invalid())?;let request=id("op_",&request)?;
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 let row=tx.query_opt("SELECT * FROM conversation_requests WHERE id=$1 AND recipient_device=$2 AND expires_at>$3 FOR UPDATE",&[&request,&actor.device.to_vec(),&auth::now()?]).await.map_err(|_|unavailable())?.ok_or_else(denied)?;
 let scope:Vec<u8>=row.get("scope_id");let sender:Vec<u8>=row.get("sender_device");eligible(&tx,&scope,&row.get("sender_identity"),&sender,&actor.identity.to_vec(),&actor.device.to_vec()).await?;
 let invited=tx.query_opt("SELECT p.device_id FROM recipient_packages p JOIN scopes s ON s.id=p.scope_id AND s.key_epoch=p.key_epoch JOIN devices d ON d.id=p.device_id JOIN memberships m ON m.scope_id=s.id AND m.identity_id=d.identity_id WHERE p.scope_id=$1 AND p.device_id=$2",&[&scope,&actor.device.to_vec()]).await.map_err(|_|unavailable())?.is_some();
 if input.complete{if input.prekey_id.is_some()||input.prekey_request_id.is_some()||!invited{return Err(denied())}tx.execute("UPDATE conversation_requests SET completed=true,expires_at=LEAST(expires_at,$2) WHERE id=$1",&[&request,&(auth::now()?+604800)]).await.map_err(|_|unavailable())?;}
 else{
  if invited{return Err(Error(StatusCode::CONFLICT,"already_invited"))}
  let prekey=id("prekey_",input.prekey_id.as_deref().ok_or_else(invalid)?)?;let rid=input.prekey_request_id.ok_or_else(invalid)?;if rid.len()!=32||!rid.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(invalid())}
  if tx.query_opt("SELECT id FROM prekey_offers WHERE id=$1 AND owner_device=$2 AND recipient_device=$3 AND record IS NOT NULL AND expires_at>$4",&[&prekey,&actor.device.to_vec(),&sender,&auth::now()?]).await.map_err(|_|unavailable())?.is_none(){return Err(denied())}
  tx.execute("UPDATE conversation_requests SET prekey_id=$2,prekey_request=$3 WHERE id=$1",&[&request,&prekey,&rid]).await.map_err(|_|unavailable())?;
 }
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"ok":true})))
}

// Only authenticated device signatures and public destinations leave custody.
pub(crate) async fn publish(State(config):State<Arc<Config>>,headers:HeaderMap,Json(items):Json<Vec<Value>>)->Result<Json<Value>,Error>{
 use pulchra_server::wire::{decode,DecodeLimits,CborValue as V};
 if items.is_empty()||items.len()>32{return Err(invalid())}
 let mut db=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=db.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 if !actor.scopes.contains(&1){return Err(denied())}
 let device=actor.device.to_vec();
 for item in items{
  let field=|name:&str,size|auth::bytes(item[name].as_str().ok_or_else(invalid)?,size);
  let bytes=field("record",None)?;
  let ed=field("ed25519",Some(64))?;
  let ml=field("mlDsa65",Some(3309))?;
  if item.as_object().is_none_or(|o|o.len()!=3)||bytes.len()>4096{return Err(invalid())}
  let V::Array(v)=decode(&bytes,DecodeLimits::bounded(4096)).map_err(|_|invalid())? else{return Err(invalid())};
  if v.len()!=9||v[0]!=V::Text("pulchra:dm-destination:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone())||v[4]!=V::Bytes(actor.identity.to_vec())||v[5]!=V::Bytes(device.clone()){return Err(invalid())}
  let (V::Bytes(id),V::Unsigned(generation),V::Bytes(dest))=(&v[6],&v[7],&v[8]) else{return Err(invalid())};
  if id.len()!=32||id[0]>=32||*generation>i64::MAX as u64{return Err(invalid())}
  let V::Array(public)=decode(dest,DecodeLimits::bounded(2048)).map_err(|_|invalid())? else{return Err(invalid())};
  if public.len()!=3||public[0]!=V::Unsigned(1)||!matches!(&public[1],V::Bytes(b) if b.len()==32)||!matches!(&public[2],V::Bytes(b) if b.len()==1184){return Err(invalid())}
  actor.signing.verify(&bytes,&ed,&ml).map_err(|_|auth::unauthorized())?;
  tx.execute("INSERT INTO dm_destinations(device_id,slot,generation,envelope) VALUES($1,$2,$3,$4)
    ON CONFLICT(device_id,slot) DO UPDATE SET generation=EXCLUDED.generation,envelope=EXCLUDED.envelope,request_id=NULL
    WHERE dm_destinations.generation<EXCLUDED.generation",&[&device,&(id[0] as i16),&(*generation as i64),&item.to_string()]).await.map_err(|_|unavailable())?;
 }
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(Json(json!({"registered":true})))
}

pub(crate) async fn claim(State(config):State<Arc<Config>>,headers:HeaderMap,Path(request):Path<String>)->Result<Json<Value>,Error>{
 let request=id("op_",&request)?;
 let mut db=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=db.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 if !actor.scopes.contains(&1){return Err(denied())}
 let row=tx.query_opt("SELECT r.* FROM conversation_requests r JOIN scopes s ON s.id=r.scope_id WHERE r.id=$1 AND r.sender_device=$2 AND NOT r.completed AND r.expires_at>$3 AND s.kind='direct' FOR UPDATE OF r",&[&request,&actor.device.to_vec(),&auth::now()?]).await.map_err(|_|unavailable())?;
 let Some(row)=row else{return Ok(Json(Value::Null))};
 let device:Vec<u8>=row.get("recipient_device");
 eligible(&tx,&row.get("scope_id"),&actor.identity.to_vec(),&actor.device.to_vec(),&row.get("recipient_identity"),&device).await?;
 // Serialize retries on the request and concurrent senders on the selected slot.
 let result=tx.query_opt("UPDATE dm_destinations SET request_id=$2 WHERE device_id=$1 AND slot=(
    SELECT slot FROM dm_destinations WHERE device_id=$1 AND (request_id=$2 OR request_id IS NULL)
    ORDER BY request_id NULLS LAST,slot LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING envelope",&[&device,&request]).await.map_err(|_|unavailable())?;
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(Json(match result{Some(r)=>serde_json::from_str(r.get(0)).map_err(|_|unavailable())?,None=>Value::Null}))
}
