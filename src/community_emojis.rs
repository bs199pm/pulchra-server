//! Current catalog indices. The ordinary signed stream owns encrypted metadata.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,permissions,
 conversations::{fields,fixed,package,forbidden,conflict}};
use pulchra_server::{wire::CborValue as V,security::parse_id};
use std::{collections::BTreeMap,sync::Arc};
use tokio_postgres::Transaction;
use axum::{Json,extract::{State,Path,Query,rejection::QueryRejection},http::HeaderMap};
use serde::Deserialize;
use serde_json::{Value,json};

pub const MANAGE:i64=1<<10;
fn id(value:&V)->Result<Vec<u8>,Error>{match value{V::Bytes(b) if b.len()==14=>Ok(b.clone()),_=>Err(invalid())}}
fn text(bytes:&[u8],prefix:&str)->String{format!("{prefix}{}",bytes.iter().map(|b|format!("{b:02x}")).collect::<String>())}
fn parse(value:&str,prefix:&str)->Result<Vec<u8>,Error>{
 let hex=value.strip_prefix(prefix).ok_or_else(invalid)?;
 if hex.len()!=28||!hex.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(invalid())}
 (0..28).step_by(2).map(|i|u8::from_str_radix(&hex[i..i+2],16).map_err(|_|invalid())).collect()
}
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
 fields(p,if kind.ends_with(".put"){4}else{1})?;id(&p[&0])?;
 if kind.ends_with(".put"){package(&p[&1])?;fixed(&p[&2])?;if p[&3]!=V::Null{fixed(&p[&3])?;}}
 Ok(())
}
pub async fn authorize(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>)->Result<(),Error>{
 if scope!=root||tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}Ok(())
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
 let entry=id(&p[&0])?;let family=kind.split_once('.').ok_or_else(invalid)?.0;
 if kind.ends_with(".remove"){
  if tx.execute("DELETE FROM community_catalog_assets WHERE scope_id=$1 AND id=$2 AND kind=$3",&[scope,&entry,&family]).await.map_err(|_|unavailable())?!=1{return Err(conflict())}return Ok(())
 }
 let image=fixed(&p[&2])?;let still=if p[&3]==V::Null{None}else{Some(fixed(&p[&3])?)};
 for blob in std::iter::once(&image).chain(still.iter()){
  if tx.query_opt("SELECT id FROM blobs WHERE id=$1 AND scope_id=$2 AND state='committed' AND NOT reclaimed FOR SHARE",&[blob,scope]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden())}
 }
 if tx.query_one("SELECT count(*) FROM community_catalog_assets WHERE scope_id=$1 AND kind=$2",&[scope,&family]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=1024&&tx.query_opt("SELECT id FROM community_catalog_assets WHERE scope_id=$1 AND id=$2 AND kind=$3",&[scope,&entry,&family]).await.map_err(|_|unavailable())?.is_none(){return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"emoji_limit"))}
 tx.execute("INSERT INTO community_catalog_assets(scope_id,id,sequence,primary_file,secondary_file,kind) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(scope_id,kind,id) DO UPDATE SET sequence=$3,primary_file=$4,secondary_file=$5",&[scope,&entry,&sequence,&image,&still,&family]).await.map_err(|_|unavailable())?;Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page{#[serde(default)]after:String}
pub async fn read(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
 read_catalog(config,headers,scope,query,"emoji","ce_").await
}
pub async fn soundbites(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
 read_catalog(config,headers,scope,query,"soundbite","sb_").await
}
async fn read_catalog(config:Arc<Config>,headers:HeaderMap,scope:String,query:Result<Query<Page>,QueryRejection>,family:&str,prefix:&str)->Result<Json<Value>,Error>{
 let Query(page)=query.map_err(|_|invalid())?;let after=if page.after.is_empty(){Vec::new()}else{parse(&page.after,prefix)?};
 let scope_id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope_id,false).await?;authorize(&tx,&scope_id,&root).await?;
 channels::require_device(&tx,&scope_id,&root,&actor.identity.to_vec(),&actor.device.to_vec(),permissions::VIEW).await?;
 let revision:i64=tx.query_one("SELECT revision FROM scopes WHERE id=$1",&[&scope_id]).await.map_err(|_|unavailable())?.get(0);
 let (bits,_)=permissions::effective(&tx,&root,&actor.identity.to_vec()).await?;
 let rows=tx.query("SELECT id,sequence FROM community_catalog_assets WHERE scope_id=$1 AND id>$2 AND kind=$3 ORDER BY id LIMIT 129",&[&scope_id,&after,&family]).await.map_err(|_|unavailable())?;
 let items:Vec<Value>=rows.iter().take(128).map(|r|json!({"id":text(&r.get::<_,Vec<u8>>(0),prefix),"sequence":r.get::<_,i64>(1).to_string()})).collect();
 let next=if rows.len()>128{items.last().and_then(|r|r["id"].as_str()).map(str::to_owned)}else{None};
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"scopeId":scope,"communityRevision":revision.to_string(),"canManage":bits&MANAGE!=0,"items":items,"next":next})))
}
