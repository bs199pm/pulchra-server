//! Opt-in public metadata and a deliberately public, approval-required invite.
//! Directory visibility never grants membership, device keys or content access.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,invites,permissions,conversations::{fixed,counter,fields,forbidden,conflict}};
use axum::{Json,extract::{State,Path,Query,rejection::{JsonRejection,QueryRejection}},http::{HeaderMap,StatusCode}};
use pulchra_server::{security::{digest,parse_id,human_id},wire::{CborValue as V,decode,DecodeLimits}};
use serde::Deserialize;
use serde_json::{Value,json};
use base64::{Engine,engine::general_purpose::STANDARD};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Signed{record:String,ed25519:String,ml_dsa65:String}
fn text(value:&V,max:usize,multiline:bool)->Result<String,Error>{match value{
 V::Text(s) if s.len()<=max&&!s.chars().any(|c|c.is_control()&&!(multiline&&(c=='\n'||c=='\t')))=>Ok(s.clone()),_=>Err(invalid())}}
pub async fn update(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Signed>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{
 let Json(input)=request.map_err(|_|invalid())?;
 let record=auth::bytes(&input.record,None)?;let ed=auth::bytes(&input.ed25519,Some(64))?;let ml=auth::bytes(&input.ml_dsa65,Some(3309))?;
 let V::Array(v)=decode(&record,DecodeLimits::bounded(16384)).map_err(|_|invalid())? else{return Err(invalid())};
 if v.len()!=10||v[0]!=V::Text("pulchra:community-directory:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone()){return Err(invalid())}
 let operation=fixed(&v[4])?;let identity=fixed(&v[5])?;let device=fixed(&v[6])?;let scope=fixed(&v[7])?;let expected=counter(&v[8])?;
 let V::Map(payload)=&v[9] else{return Err(invalid())};fields(payload,5)?;
 let V::Bool(listed)=payload[&0] else{return Err(invalid())};
 let name=text(&payload[&1],128,false)?;let description=text(&payload[&2],2048,true)?;let created=counter(&payload[&3])?;
 let V::Bytes(token)=&payload[&4] else{return Err(invalid())};
 if listed {if name.is_empty()||name.trim()!=name||created<=0||created>9_007_199_254_740_991||token.len()!=32{return Err(invalid())}}
 else if !name.is_empty()||!description.is_empty()||created!=0||!token.is_empty(){return Err(invalid())}
 let verifier=digest(&[b"pulchra:server-invite:v1\0",token]).to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 if identity!=actor.identity||device!=actor.device{return Err(auth::unauthorized())}
 if !actor.scopes.contains(&1){return Err(forbidden())}actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
 let hash=digest(&[&record,&ed,&ml]).to_vec();
 let lock=i64::from_be_bytes(digest(&[b"community-listing",&identity,&device,&operation])[..8].try_into().map_err(|_|invalid())?);
 tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&lock]).await.map_err(|_|unavailable())?;
 let root=channels::lock(&tx,&scope,true).await?;
 if root!=scope||tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
 channels::require_device(&tx,&scope,&root,&identity,&device,permissions::VIEW|permissions::ADMIN).await?;
 let response=|revision:i64|json!({"scopeId":human_id("scope_",scope.as_slice().try_into().expect("fixed scope")),"revision":revision.to_string()});
 // Exact receipts remain readable by current administrators after invite expiry.
 if let Some(prior)=tx.query_opt("SELECT request_digest,revision FROM community_listing_receipts WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&identity,&device,&operation]).await.map_err(|_|unavailable())?{
  if prior.get::<_,Vec<u8>>(0)!=hash{return Err(conflict())}let result=response(prior.get(1));tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::CREATED,Json(result)))
 }
 if listed&&invites::allowed(&tx,&scope,&verifier).await?{return Err(forbidden())} // No automatic admission listings.
 let current=tx.query_opt("SELECT revision FROM community_listings WHERE scope_id=$1",&[&scope]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,i64>(0)).unwrap_or(0);
 if current!=expected{return Err(conflict())}let revision=current.checked_add(1).ok_or_else(conflict)?;
 tx.execute("INSERT INTO community_listings VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(scope_id) DO UPDATE SET revision=EXCLUDED.revision,identity_id=EXCLUDED.identity_id,device_id=EXCLUDED.device_id,listed=EXCLUDED.listed,name=EXCLUDED.name,description=EXCLUDED.description,verifier=EXCLUDED.verifier,record=EXCLUDED.record,ed=EXCLUDED.ed,ml=EXCLUDED.ml",&[&scope,&revision,&identity,&device,&listed,&name,&description,&verifier,&record,&ed,&ml]).await.map_err(|_|unavailable())?;
 tx.execute("INSERT INTO community_listing_receipts VALUES($1,$2,$3,$4,$5,$6)",&[&identity,&device,&operation,&hash,&scope,&revision]).await.map_err(|_|unavailable())?;
 tx.commit().await.map_err(|_|unavailable())?;Ok((StatusCode::CREATED,Json(response(revision))))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Search{after:String,limit:u32,q:String}
async fn read(config:Arc<Config>,headers:HeaderMap,q:Search,exact:Option<Vec<u8>>)->Result<Json<Value>,Error>{
 if !(1..=2).contains(&q.limit)||q.q.len()>128||(!q.q.is_empty()&&q.q.chars().count()<3)||q.q.chars().any(char::is_control){return Err(invalid())}
 let after=if q.after.is_empty(){vec![0;32]}else{parse_id("scope_",&q.after).map_err(|_|invalid())?.to_vec()};
 let search=format!("%{}%",q.q.to_lowercase().replace('\\',"\\\\").replace('%',"\\%").replace('_',"\\_"));
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 auth::authenticate(&tx,&config,&headers).await?;
 let rows=tx.query("SELECT l.scope_id,l.revision,l.record,l.ed,l.ml,d.certificate,a.root_ed,a.root_ml,l.verifier FROM community_listings l JOIN scopes s ON s.id=l.scope_id JOIN accounts a ON a.id=l.identity_id JOIN devices d ON d.id=l.device_id WHERE l.listed AND NOT s.deleted AND a.active AND d.active AND l.scope_id>$1 AND lower(l.name||' '||l.description) LIKE $2 AND ($4::bytea IS NULL OR l.scope_id=$4) ORDER BY l.scope_id LIMIT $3",&[&after,&search,&i64::from(q.limit),&exact]).await.map_err(|_|unavailable())?;
 let mut items=Vec::new();let mut next=None;
 for row in rows {
  let scope:Vec<u8>=row.get(0);let scope_id=human_id("scope_",scope.as_slice().try_into().map_err(|_|unavailable())?);next=Some(scope_id.clone());
  let root=match channels::lock(&tx,&scope,false).await {Ok(root)=>root,Err(e) if matches!(e.0,StatusCode::FORBIDDEN|StatusCode::GONE)=>continue,Err(e)=>return Err(e)};
  if root!=scope{return Err(unavailable())}
  match invites::allowed(&tx,&scope,&row.get(8)).await {Ok(false)=>(),Ok(true)=>continue,Err(e) if e.0==StatusCode::FORBIDDEN=>continue,Err(e)=>return Err(e)};
  // Recheck publication under the scope lock: unlisting may race initial scan.
  let current=tx.query_opt("SELECT revision FROM community_listings WHERE scope_id=$1 AND listed",&[&scope]).await.map_err(|_|unavailable())?;
  if current.is_none_or(|v|v.get::<_,i64>(0)!=row.get::<_,i64>(1)){continue}
  let member_count=active_member_count(&tx,&scope).await?;
  items.push(json!({"scopeId":scope_id,"memberCount":member_count,"revision":row.get::<_,i64>(1).to_string(),"record":STANDARD.encode(row.get::<_,Vec<u8>>(2)),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(3)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(4)),"certificate":STANDARD.encode(row.get::<_,Vec<u8>>(5)),"rootEd":STANDARD.encode(row.get::<_,Vec<u8>>(6)),"rootMl":STANDARD.encode(row.get::<_,Vec<u8>>(7))}));
 }
 tx.commit().await.map_err(|_|unavailable())?;
 if exact.is_some(){return items.pop().map(Json).ok_or(Error(StatusCode::NOT_FOUND,"community_unavailable"))}
 Ok(Json(json!({"items":items,"nextScanCursor":next,"rescanOnChange":true})))
}
pub async fn search(State(config):State<Arc<Config>>,headers:HeaderMap,q:Result<Query<Search>,QueryRejection>)->Result<Json<Value>,Error>{read(config,headers,q.map_err(|_|invalid())?.0,None).await}
pub async fn preview(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{read(config,headers,Search{after:String::new(),limit:1,q:String::new()},Some(parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec())).await}

async fn active_member_count(tx:&tokio_postgres::Transaction<'_>,scope:&Vec<u8>)->Result<u64,Error>{
 let count:i64=tx.query_one("SELECT count(*) FROM memberships m JOIN accounts a ON a.id=m.identity_id WHERE m.scope_id=$1 AND m.accepted AND a.active",&[scope]).await.map_err(|_|unavailable())?.get(0);
 if !(0..=9_007_199_254_740_991).contains(&count){return Err(unavailable())}Ok(count as u64)
}
pub async fn member_count(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Value>,Error>{
 let scope=parse_id("scope_",&id).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 let root=channels::lock(&tx,&scope,false).await?;
 if root!=scope||tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
 channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),permissions::VIEW).await?;
 let count=active_member_count(&tx,&scope).await?;tx.commit().await.map_err(|_|unavailable())?;
 Ok(Json(json!({"scopeId":id,"memberCount":count})))
}

// Bounded authorized snapshot used solely for device-side unread projection.
// No private channel identifiers or other identities' read positions escape.
pub async fn summary_state(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Value>,Error>{
 let scope=parse_id("scope_",&id).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;let identity=actor.identity.to_vec();let device=actor.device.to_vec();
 let root=channels::lock(&tx,&scope,false).await?;
 if root!=scope||tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
 channels::require_device(&tx,&scope,&root,&identity,&device,permissions::VIEW).await?;
 let children=tx.query("SELECT id FROM scopes s WHERE parent_id=$1 AND NOT deleted AND kind<>'bot_private' AND (NOT private OR EXISTS(SELECT 1 FROM channel_audience a WHERE a.scope_id=s.id AND a.identity_id=$2)) ORDER BY id LIMIT 65",&[&scope,&identity]).await.map_err(|_|unavailable())?;
 let more=children.len()>64;let mut ids=vec![scope.clone()];ids.extend(children.into_iter().take(64).map(|r|r.get::<_,Vec<u8>>(0)));
 // Pipeline the bounded unread snapshot on this transaction. The parent
 // must remain first and denied child IDs must never reach the caller.
 let reads=ids.into_iter().map(|child|{
  let (tx,scope,root,identity,device)=(&tx,&scope,&root,&identity,&device);
  async move {
  if &child!=scope{channels::lock(tx,&child,false).await?;match channels::require_device(tx,&child,root,identity,device,permissions::VIEW).await{Ok(())=>(),Err(e) if e.0==StatusCode::FORBIDDEN=>return Ok(None),Err(e)=>return Err(e)}}
  let head:i64=tx.query_one("SELECT committed_sequence FROM scopes WHERE id=$1",&[&child]).await.map_err(|_|unavailable())?.get(0);
  let state=crate::read_state::read_response(tx,&child,identity).await?;
  Ok::<_,Error>(Some(json!({"scopeId":human_id("scope_",child.as_slice().try_into().map_err(|_|unavailable())?),"head":head.to_string(),"readState":state})))
  }
 });
 let streams:Vec<_>=futures_util::future::try_join_all(reads).await?.into_iter().flatten().collect();
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"scopeId":id,"streams":streams,"hasMoreScopes":more})))
}

// Account-scoped discovery for approved devices without any local scope records.
// This is central authorization metadata, never a key package or content grant.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountPage { after:String, limit:u32 }
pub async fn account_communities(State(config):State<Arc<Config>>,headers:HeaderMap,query:Result<Query<AccountPage>,QueryRejection>)->Result<Json<Value>,Error>{
 let Query(page)=query.map_err(|_|invalid())?;
 if !(1..=32).contains(&page.limit){return Err(invalid())}
 let after=if page.after.is_empty(){vec![0;32]}else{parse_id("scope_",&page.after).map_err(|_|invalid())?.to_vec()};
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 let identity=actor.identity.to_vec();let device=actor.device.to_vec();
 let rows=tx.query("SELECT s.id FROM scopes s JOIN memberships m ON m.scope_id=s.id WHERE m.identity_id=$1 AND m.accepted AND s.parent_id IS NULL AND s.kind='community' AND NOT s.deleted AND s.id>$2 ORDER BY s.id LIMIT $3",&[&identity,&after,&(i64::from(page.limit)+1)]).await.map_err(|_|unavailable())?;
 let more=rows.len()>page.limit as usize;let mut items=Vec::new();let mut next=page.after;
 for row in rows.iter().take(page.limit as usize){
  let scope:Vec<u8>=row.get(0);next=human_id("scope_",scope.as_slice().try_into().map_err(|_|unavailable())?);
  let root=channels::lock(&tx,&scope,false).await?;
  match channels::require_device(&tx,&scope,&root,&identity,&device,permissions::VIEW).await{Ok(())=>(),Err(Error(StatusCode::FORBIDDEN,_))=>continue,Err(e)=>return Err(e)}
  let owner:Vec<u8>=tx.query_opt("SELECT identity_id FROM memberships WHERE scope_id=$1 AND role='owner' AND accepted",&[&scope]).await.map_err(|_|unavailable())?.ok_or_else(unavailable)?.get(0);
  items.push(json!({"scopeId":next,"ownerIdentity":human_id("pid_",owner.as_slice().try_into().map_err(|_|unavailable())?)}));
 }
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(Json(json!({"items":items,"next":next,"hasMore":more})))
}
