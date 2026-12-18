//! Public per-message proof identities; real authorization stays private to the service.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,conversations::{fixed,counter,forbidden,conflict}};
use axum::{Json,extract::{State,rejection::JsonRejection},http::{HeaderMap,StatusCode}};
use pulchra_server::{security::{PublicKey,verify_certificate,digest},wire::{CborValue as V,decode,encode,DecodeLimits}};
use tokio_postgres::Transaction;
use std::{sync::Arc,collections::BTreeMap};
use serde::Deserialize;
use serde_json::{Value,json};
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Signed {record:String,ed25519:String,ml_dsa65:String}
pub async fn register(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Signed>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{
 let Json(request)=request.map_err(|_|invalid())?;let record=auth::bytes(&request.record,None)?;
 let V::Array(v)=decode(&record,DecodeLimits::bounded(32768)).map_err(|_|invalid())? else{return Err(invalid());};
 if v.len()!=11||v[0]!=V::Text("pulchra:server-anonymous:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone()){return Err(invalid());}
 let scope=fixed(&v[4])?;let object=fixed(&v[5])?;let identity=fixed(&v[6])?;let device=fixed(&v[7])?;
 let (V::Bytes(certificate),V::Bytes(ed),V::Bytes(ml))=(&v[8],&v[9],&v[10]) else{return Err(invalid());};
 let root_key=PublicKey::new(ed,ml).map_err(|_|invalid())?;let alias=verify_certificate(certificate,&root_key,&auth::network(&config)).map_err(|_|invalid())?;
 if !alias.scopes.contains(&1)||alias.identity_epoch!=0{return Err(invalid());}
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;if actor.identity.as_slice()!=identity||actor.device.as_slice()!=device||!actor.scopes.contains(&1){return Err(forbidden());}
 actor.signing.verify(&record,&auth::bytes(&request.ed25519,Some(64))?,&auth::bytes(&request.ml_dsa65,Some(3309))?).map_err(|_|auth::unauthorized())?;
 let root=channels::lock(&tx,&scope,true).await?;channels::require_device(&tx,&scope,&root,&identity,&device,3).await?;
 let kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get(0);if kind!="community"&&kind!="profile"&&kind!="post"{return Err(forbidden());}
 let alias_device=alias.device.to_vec();let alias_identity=alias.identity.to_vec();
 if tx.query_opt("SELECT id FROM devices WHERE id=$1 UNION ALL SELECT id FROM signing_identities WHERE id=$2",&[&alias_device,&alias_identity]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
 if let Some(row)=tx.query_opt("SELECT scope_id,object_id,author_id,certificate FROM anonymous_identities WHERE device_id=$1",&[&alias_device]).await.map_err(|_|unavailable())?{
  if row.get::<_,Vec<u8>>(0)!=scope||row.get::<_,Vec<u8>>(1)!=object||row.get::<_,Vec<u8>>(2)!=identity||row.get::<_,Vec<u8>>(3)!=*certificate{return Err(conflict());}
 }else{
  let lock=i64::from_be_bytes(digest(&[b"anonymous-quota",&identity])[..8].try_into().map_err(|_|invalid())?);tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&lock]).await.map_err(|_|unavailable())?;
  if tx.query_one("SELECT count(*) FROM anonymous_identities WHERE author_id=$1",&[&identity]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=16384{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"anonymous_identity_limit"));}
  if tx.query_opt("SELECT object_id FROM content_objects WHERE scope_id=$1 AND object_id=$2",&[&scope,&object]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
  if tx.execute("INSERT INTO anonymous_identities VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING",&[&alias_device,&alias_identity,&scope,&object,&identity,certificate,ed,ml,&device]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
 }
 tx.commit().await.map_err(|_|unavailable())?;Ok((StatusCode::CREATED,Json(json!({"registered":true}))))
}
pub async fn authorize(tx:&Transaction<'_>,config:&Config,actor:&pulchra_server::security::Certificate,identity:&Vec<u8>,device:&Vec<u8>,scope:&Vec<u8>,operation:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,record:&[u8],ed:&[u8],ml:&[u8],proof:&auth::Proof)->Result<(),Error>{
 let row=tx.query_opt("SELECT identity_id,scope_id,object_id,author_id,certificate,root_ed,root_ml FROM anonymous_identities WHERE device_id=$1",&[device]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
 if row.get::<_,Vec<u8>>(0)!=*identity||row.get::<_,Vec<u8>>(1)!=*scope||row.get::<_,Vec<u8>>(3)!=actor.identity{return Err(forbidden());}
 let object:Vec<u8>=row.get(2);
 let scope_kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);if scope_kind=="post"&&kind!="post.share"{return Err(forbidden());}
 match kind{
  "report.appeal"|"report.grant"|"prekey.publish"=>{},
  "post.share"=>{if scope_kind!="post"||fixed(&p[&0])?!=object{return Err(forbidden());}},
  "message.append"=>{if operation!=&object{return Err(invalid());}},
  "message.reply"=>{if operation!=&object{return Err(invalid());}},
  "message.edit"|"message.delete"=>{if fixed(&p[&0])?!=object{return Err(forbidden());}},
  "blob.reserve"|"blob.commit"|"blob.release"|"blob.reference"|"blob.abandon"=>{if fixed(&p[&0])?!=object||(kind=="blob.commit"&&operation!=&object){return Err(forbidden());}},
  "message.react"=>{if tx.query_opt("SELECT object_id FROM anonymous_identities WHERE scope_id=$1 AND object_id=$2",&[scope,&fixed(&p[&0])?]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden());}},
  "key.grant"=>{let sequence=counter(&p[&2])?;let source=tx.query_opt("SELECT record FROM events WHERE scope_id=$1 AND sequence=$2",&[scope,&sequence]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;let record=source.get::<_,Option<Vec<u8>>>(0).ok_or_else(forbidden)?;let V::Array(v)=decode(&record,DecodeLimits::bounded(131072)).map_err(|_|unavailable())? else{return Err(unavailable());};if v.len()!=11||fixed(&v[6])?!=*device{return Err(forbidden());}},
  _=>return Err(invalid()),
 }
 let root=PublicKey::new(&row.get::<_,Vec<u8>>(5),&row.get::<_,Vec<u8>>(6)).map_err(|_|unavailable())?;
 verify_certificate(&row.get::<_,Vec<u8>>(4),&root,&auth::network(config)).map_err(|_|unavailable())?.signing.verify(record,ed,ml).map_err(|_|auth::unauthorized())?;
 let binding=encode(&V::Array(vec![V::Text("pulchra:anonymous-admission:v1".into()),V::Bytes(actor.identity.to_vec()),V::Bytes(actor.device.to_vec()),V::Bytes(digest(&[record,ed,ml]).to_vec())]),DecodeLimits::bounded(1024)).map_err(|_|invalid())?;
 actor.signing.verify(&binding,&auth::bytes(&proof.ed25519,Some(64))?,&auth::bytes(&proof.ml_dsa65,Some(3309))?).map_err(|_|auth::unauthorized())?;Ok(())
}
pub async fn guard_normal(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,operation:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
 let source=match kind{"message.append"|"message.reply"=>Some(operation.clone()),"blob.reserve"|"blob.commit"|"blob.release"|"blob.reference"|"blob.abandon"=>Some(fixed(&p[&0])?),"post.share"|"message.edit"|"message.delete"|"message.react"=>Some(fixed(&p[&0])?),"key.grant"=>tx.query_opt("SELECT object_id FROM object_versions WHERE scope_id=$1 AND sequence=$2",&[scope,&counter(&p[&2])?]).await.map_err(|_|unavailable())?.map(|r|r.get(0)),_=>None};
 if let Some(source)=source{if let Some(row)=tx.query_opt("SELECT author_id FROM anonymous_identities WHERE scope_id=$1 AND object_id=$2",&[scope,&source]).await.map_err(|_|unavailable())?{if kind!="message.delete"||row.get::<_,Vec<u8>>(0)==*actor{return Err(forbidden());}}}Ok(())
}

// Public verification material for only the records already authorized in this page.
// Never select the private author columns. Retain keys for historical signers.
pub(crate) async fn event_certificates(tx:&Transaction<'_>,scope:&Vec<u8>,events:&mut [Value])->Result<(),Error>{
 use base64::{Engine,engine::general_purpose::STANDARD};
 if events.len()>100{return Err(unavailable());}
 let mut signers=Vec::with_capacity(events.len());let mut devices=std::collections::BTreeSet::new();
 for event in events.iter().filter(|e|e.get("withheld").is_none()){
  let envelope=if event["redacted"]==true{&event["tombstone"]}else{event};
  let raw=auth::bytes(envelope["record"].as_str().ok_or_else(unavailable)?,None)?;
  let V::Array(v)=decode(&raw,DecodeLimits::bounded(131072)).map_err(|_|unavailable())? else{return Err(unavailable());};
  if v.len()!=11||fixed(&v[8])?!=*scope{return Err(unavailable());}
  let identity=fixed(&v[5])?;let device=fixed(&v[6])?;devices.insert(device.clone());signers.push((identity,device));
 }
 if devices.is_empty(){return Ok(());}
 let devices:Vec<Vec<u8>>=devices.into_iter().collect();
 let rows=tx.query("SELECT device_id,identity_id,object_id,certificate,root_ed,root_ml FROM anonymous_identities WHERE scope_id=$1 AND device_id=ANY($2)",&[scope,&devices]).await.map_err(|_|unavailable())?;
 let mut aliases=BTreeMap::new();
 for row in rows{
  let device:Vec<u8>=row.get(0);let identity:Vec<u8>=row.get(1);let object:Vec<u8>=row.get(2);let certificate:Vec<u8>=row.get(3);let ed:Vec<u8>=row.get(4);let ml:Vec<u8>=row.get(5);
  if certificate.len()>32768||ed.len()!=32||ml.len()!=1952{return Err(unavailable());}
  let human=|prefix:&str,id:&Vec<u8>|->Result<String,Error>{Ok(pulchra_server::security::human_id(prefix,&id.as_slice().try_into().map_err(|_|unavailable())?))};
  let public=json!({"scopeId":human("scope_",scope)?,"objectId":human("obj_",&object)?,"identityId":human("pid_",&identity)?,"deviceId":human("pdev_",&device)?,"certificate":STANDARD.encode(certificate),"rootEd":STANDARD.encode(ed),"rootMl":STANDARD.encode(ml)});
  aliases.insert(device,(identity,public));
 }
 for (event,(identity,device)) in events.iter_mut().filter(|e|e.get("withheld").is_none()).zip(signers){if let Some((expected,public))=aliases.get(&device){
  if expected!=&identity{return Err(unavailable());}
  let envelope=if event["redacted"]==true{&mut event["tombstone"]}else{event};envelope["anonymousIdentity"]=public.clone();
 }}Ok(())
}

// Mutable content liveness gates new writes, never exact committed receipt lookup.
pub(crate) async fn attachments(tx:&Transaction<'_>,scope:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
 let attachments=match kind{"message.append"=>p.get(&1),"message.reply"=>p.get(&2),"message.edit"=>p.get(&3),_=>None};
 if let Some(ids)=crate::objects::attachment_ids(attachments)?{for id in ids{if tx.query_opt("SELECT b.id FROM blobs b JOIN anonymous_identities a ON a.scope_id=b.scope_id AND a.object_id=b.id WHERE b.id=$1 AND b.scope_id=$2 AND b.state='committed'",&[&id,scope]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden());}}}
 Ok(())
}
