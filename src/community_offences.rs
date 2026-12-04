//! Versioned offence metadata uses the existing signed, client-encrypted event stream.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,permissions};
use crate::conversations::{fields,fixed,counter,package,forbidden,conflict};
use pulchra_server::{wire::CborValue as V,security::{parse_id,human_id}};
use std::{collections::BTreeMap,sync::Arc};
use tokio_postgres::Transaction;
use axum::{Json,extract::{State,Path},http::HeaderMap};
use serde_json::{Value,json};
pub const MANAGE:i64=1<<27;
pub fn validate(p:&BTreeMap<u64,V>)->Result<(),Error>{if p.len()==4{fields(p,4)?;fixed(&p[&3])?;}else{fields(p,3)?;}fixed(&p[&0])?;if counter(&p[&1])?>256{return Err(invalid())}package(&p[&2])?;Ok(())}
pub async fn authorize(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,p:&BTreeMap<u64,V>,retried:bool)->Result<(),Error>{
 if scope!=root||tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
 let (bits,_)=permissions::effective(tx,root,actor).await?;if bits&(permissions::VIEW|MANAGE)!=(permissions::VIEW|MANAGE){return Err(forbidden())}
 if let Some(link)=p.get(&3){
    if bits&(1<<33)==0{return Err(forbidden())}
    if tx.query_opt("SELECT version FROM punishment_templates WHERE root_id=$1 AND sha256(template_id || int8send(version))=$2",&[root,&fixed(link)?]).await.map_err(|_|unavailable())?.is_none(){return Err(conflict())}
 }
 if retried{return Ok(())}
 let id=fixed(&p[&0])?;let version=counter(&p[&1])?;
 let previous:i64=tx.query_one("SELECT COALESCE(MAX(version),0) FROM community_offences WHERE scope_id=$1 AND offence_id=$2",&[scope,&id]).await.map_err(|_|unavailable())?.get(0);
 if version!=previous+1{return Err(conflict())}
 if previous==0&&tx.query_one("SELECT count(DISTINCT offence_id) FROM community_offences WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=128{return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"offence_limit"))}Ok(())
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
 tx.execute("INSERT INTO community_offences(scope_id,offence_id,version,sequence,template_commitment) VALUES($1,$2,$3,$4,$5)",&[scope,&fixed(&p[&0])?,&counter(&p[&1])?,&sequence,&p.get(&3).map(fixed).transpose()?]).await.map_err(|_|unavailable())?;Ok(())
}
pub async fn read(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
 let id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&id,false).await?;if root!=id{return Err(forbidden())}
 channels::require_device(&tx,&id,&root,&actor.identity.to_vec(),&actor.device.to_vec(),permissions::VIEW).await?;
 let (bits,_)=permissions::effective(&tx,&root,&actor.identity.to_vec()).await?;let revision:i64=tx.query_one("SELECT revision FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.get(0);
 let rows=tx.query("SELECT DISTINCT ON(o.offence_id) o.offence_id,o.version,o.sequence,t.template_id,t.version FROM community_offences o LEFT JOIN punishment_templates t ON $2 AND t.root_id=o.scope_id AND sha256(t.template_id || int8send(t.version))=o.template_commitment WHERE o.scope_id=$1 ORDER BY o.offence_id,o.version DESC LIMIT 128",&[&id,&(bits&(1<<33)!=0)]).await.map_err(|_|unavailable())?;
 let mut items=Vec::new();for row in rows{let key:[u8;32]=row.get::<_,Vec<u8>>(0).try_into().map_err(|_|unavailable())?;let link=if let Some(raw)=row.get::<_,Option<Vec<u8>>>(3){let raw:[u8;32]=raw.try_into().map_err(|_|unavailable())?;Some(json!({"id":human_id("template_",&raw),"version":row.get::<_,i64>(4)}))}else{None};items.push(json!({"defaultTemplate":link,"id":human_id("offence_",&key),"version":row.get::<_,i64>(1).to_string(),"sequence":row.get::<_,i64>(2).to_string()}));}
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"scopeId":scope,"revision":revision.to_string(),"canManage":bits&MANAGE!=0,"items":items})))
}
