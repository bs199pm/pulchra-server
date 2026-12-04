//! Central policy projection; publication text remains client-encrypted.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,permissions};
use crate::conversations::{fields,fixed,package,forbidden,conflict};
use pulchra_server::{wire::CborValue as V,security::{parse_id,human_id}};
use std::{collections::BTreeMap,sync::Arc};
use tokio_postgres::Transaction;
use axum::{Json,extract::{State,Path},http::HeaderMap};
use serde_json::{Value,json};

pub const MANAGE:i64=1<<11;
pub async fn require_accepted(tx:&Transaction<'_>,root:&Vec<u8>,identity:&Vec<u8>)->Result<(),Error>{
 let missing:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM community_rules r WHERE r.scope_id=$1 AND r.enabled AND NOT EXISTS(SELECT 1 FROM community_rules_acceptances a WHERE a.scope_id=r.scope_id AND a.identity_id=$2 AND a.operation_id=r.operation_id))",&[root,identity]).await.map_err(|_|unavailable())?.get(0);
 if missing{return Err(Error(axum::http::StatusCode::FORBIDDEN,"rules_acceptance_required"))}Ok(())
}
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
 match kind {
  "rules.publish"=>{fields(p,2)?;if !matches!(p[&0],V::Bool(_)){return Err(invalid())}package(&p[&1])?;},
  "rules.accept"=>{fields(p,1)?;fixed(&p[&0])?;},
  _=>return Err(invalid()),
 }Ok(())
}
pub async fn authorize(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
 if scope!=root||tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
 let (bits,_)=permissions::effective(tx,root,actor).await?;
 if bits&permissions::VIEW==0||kind=="rules.publish"&&bits&MANAGE==0{return Err(forbidden())}
 if kind=="rules.accept" {
  let revision=fixed(&p[&0])?;
  if !tx.query_one("SELECT EXISTS(SELECT 1 FROM community_rules WHERE scope_id=$1 AND operation_id=$2 AND enabled)",&[scope,&revision]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(conflict())}
 }
 Ok(())
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,operation:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,sequence:i64,epoch:i64)->Result<(),Error>{
 if kind=="rules.publish" {
  let V::Bool(enabled)=p[&0] else{return Err(invalid())};
  tx.execute("INSERT INTO community_rules VALUES($1,$2,$3,$4,$5) ON CONFLICT(scope_id) DO UPDATE SET operation_id=$2,sequence=$3,key_epoch=$4,enabled=$5",&[scope,operation,&sequence,&epoch,&enabled]).await.map_err(|_|unavailable())?;
  tx.execute("DELETE FROM community_rules_acceptances WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
 }else{
  let revision=fixed(&p[&0])?;
  tx.execute("INSERT INTO community_rules_acceptances VALUES($1,$2,$3) ON CONFLICT(scope_id,identity_id) DO UPDATE SET operation_id=$3",&[scope,actor,&revision]).await.map_err(|_|unavailable())?;
 }Ok(())
}
pub async fn read(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
 let id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&id,false).await?;
 if root!=id||tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
 channels::require_device(&tx,&id,&root,&actor.identity.to_vec(),&actor.device.to_vec(),permissions::VIEW).await?;
 let (bits,_)=permissions::effective(&tx,&root,&actor.identity.to_vec()).await?;
 let revision:i64=tx.query_one("SELECT revision FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.get(0);
 let row=tx.query_opt("SELECT r.operation_id,r.sequence,r.key_epoch,r.enabled,EXISTS(SELECT 1 FROM community_rules_acceptances a WHERE a.scope_id=r.scope_id AND a.identity_id=$2 AND a.operation_id=r.operation_id) FROM community_rules r WHERE r.scope_id=$1",&[&id,&actor.identity.to_vec()]).await.map_err(|_|unavailable())?;
 let publication=if let Some(r)=row {
  let operation:[u8;32]=r.get::<_,Vec<u8>>(0).try_into().map_err(|_|unavailable())?;
  Some(json!({"revision":human_id("op_",&operation),"sequence":r.get::<_,i64>(1).to_string(),"keyEpoch":r.get::<_,i64>(2).to_string(),"enabled":r.get::<_,bool>(3),"accepted":r.get::<_,bool>(4)}))
 }else{None};
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(Json(json!({"scopeId":scope,"communityRevision":revision.to_string(),"canManage":bits&MANAGE!=0,"publication":publication})))
}
