//! Central routing for report-specific public prekeys, never report plaintext.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels};
use crate::conversations::{forbidden,conflict};
use axum::{Json,extract::{State,Path,rejection::JsonRejection},http::{HeaderMap,StatusCode}};
use pulchra_server::security::{parse_id,human_id,digest};
use serde::Deserialize;use serde_json::{Value,json};use std::sync::Arc;
use tokio_postgres::Transaction;
use base64::{Engine,engine::general_purpose::STANDARD};
#[derive(Deserialize)]#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Request{report_id:String,root_scope_id:String,subject_identity:Option<String>,source_scopes:Vec<String>,#[serde(default)]image_count:u8,#[serde(default)]direct_action:bool}
fn human(prefix:&str,value:&[u8])->Result<String,Error>{Ok(human_id(prefix,&value.try_into().map_err(|_|unavailable())?))}
pub(crate) async fn credentials(tx:&Transaction<'_>,identity:&Vec<u8>,device:&Vec<u8>)->Result<Value,Error>{
 let r=tx.query_opt("SELECT a.root_ed,a.root_ml,d.certificate FROM accounts a JOIN devices d ON d.identity_id=a.id WHERE a.id=$1 AND d.id=$2 AND a.active AND d.active",&[identity,device]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
 Ok(json!({"identityId":human("pid_",identity)?,"deviceId":human("pdev_",device)?,"rootEd":STANDARD.encode(r.get::<_,Vec<u8>>(0)),"rootMl":STANDARD.encode(r.get::<_,Vec<u8>>(1)),"certificate":STANDARD.encode(r.get::<_,Vec<u8>>(2))}))
}
async fn eligible(tx:&Transaction<'_>,root:&Vec<u8>,scopes:&Vec<Vec<u8>>,identity:&Vec<u8>,device:&Vec<u8>,bits:i64)->Result<(),Error>{
 channels::require_device(tx,root,root,identity,device,bits).await?;
 for scope in scopes{if channels::lock(tx,scope,false).await?!=*root{return Err(forbidden())}channels::require_device(tx,scope,root,identity,device,1).await?;}Ok(())
}
pub async fn prepare(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Request>,JsonRejection>)->Result<Json<Value>,Error>{
 let Json(input)=request.map_err(|_|invalid())?;let id=parse_id("report_",&input.report_id).map_err(|_|invalid())?.to_vec();let root=parse_id("scope_",&input.root_scope_id).map_err(|_|invalid())?.to_vec();
 if input.image_count>4||input.source_scopes.is_empty()||input.source_scopes.len()>9{return Err(invalid())}
 let mut sources=input.source_scopes.iter().map(|s|parse_id("scope_",s).map(|v|v.to_vec()).map_err(|_|invalid())).collect::<Result<Vec<_>,_>>()?;sources.sort();sources.dedup();
 let mut subject=input.subject_identity.map(|s|parse_id("pid_",&s).map(|v|v.to_vec()).map_err(|_|invalid())).transpose()?.unwrap_or_default();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 let allocation=i64::from_be_bytes(digest(&[b"report-preparation",&actor.identity])[..8].try_into().map_err(|_|invalid())?);tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&allocation]).await.map_err(|_|unavailable())?;
 if channels::lock(&tx,&root,true).await?!=root{return Err(forbidden())}let who=actor.identity.to_vec();let device=actor.device.to_vec();if input.direct_action{
  crate::reports::direct_authority(&tx,&root,&who).await?;
  if sources!=vec![root.clone()]||subject.is_empty()||subject==who||input.image_count!=0{return Err(invalid())}
 }else{eligible(&tx,&root,&sources,&who,&device,1|(1<<24)).await?;}
 // Alias ownership is used only to exclude the subject; never returned.
 if let Some(r)=tx.query_opt("SELECT author_id FROM anonymous_identities WHERE identity_id=$1",&[&subject]).await.map_err(|_|unavailable())?{subject=r.get(0);}
 let now=auth::now()?;tx.execute("DELETE FROM report_preparations WHERE root_id=$1 AND expires_at<=$2",&[&root,&now]).await.map_err(|_|unavailable())?;
 if let Some(r)=tx.query_opt("SELECT root_id,reporter,reporter_device,subject,sources,image_count,direct_action FROM report_preparations WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?{
  if r.get::<_,Vec<u8>>(0)!=root||r.get::<_,Vec<u8>>(1)!=who||r.get::<_,Vec<u8>>(2)!=device||r.get::<_,Vec<u8>>(3)!=subject||r.get::<_,Vec<Vec<u8>>>(4)!=sources||r.get::<_,i16>(5)!=i16::from(input.image_count)||r.get::<_,bool>(6)!=input.direct_action{return Err(conflict())}
 }else{
  if tx.query_one("SELECT count(*) FROM report_preparations WHERE reporter=$1 AND expires_at>$2",&[&who,&now]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=32{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"report_preparation_limit"))}
  let rows=tx.query("SELECT m.identity_id,d.id FROM memberships m JOIN accounts a ON a.id=m.identity_id JOIN devices d ON d.identity_id=m.identity_id WHERE m.scope_id=$1 AND m.identity_id<>$2 AND m.identity_id<>$3 AND a.active AND d.active ORDER BY m.identity_id,d.id LIMIT 513",&[&root,&who,&subject]).await.map_err(|_|unavailable())?;
  if rows.len()>512{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"report_reviewer_scan_limit"))}
  let existing=tx.query_opt("SELECT reporter,root_id,expected_images,COALESCE(subject,decode('','hex')) FROM report_cases WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;
  if existing.as_ref().is_some_and(|r|r.get::<_,Vec<u8>>(0)!=who||r.get::<_,Vec<u8>>(1)!=root||r.get::<_,i16>(2)!=i16::from(input.image_count)||r.get::<_,Vec<u8>>(3)!=subject){return Err(forbidden())}
  if existing.is_some(){let stored=tx.query("SELECT DISTINCT scope_id FROM report_sources WHERE case_id=$1 ORDER BY scope_id",&[&id]).await.map_err(|_|unavailable())?.iter().map(|r|r.get::<_,Vec<u8>>(0)).collect::<Vec<_>>();if stored!=sources{return Err(forbidden())}}
  let mut readers=Vec::new();for r in rows{let identity:Vec<u8>=r.get(0);let target:Vec<u8>=r.get(1);if existing.is_some()&&tx.query_opt("SELECT identity_id FROM report_readers WHERE case_id=$1 AND identity_id=$2",&[&id,&identity]).await.map_err(|_|unavailable())?.is_none(){continue}match eligible(&tx,&root,&sources,&identity,&target,1|(1<<25)|(1<<26)).await{Ok(())=>readers.push((identity,target)),Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>{},Err(e)=>return Err(e)}if readers.len()==4{break}}
  if readers.is_empty()&&!input.direct_action{return Err(conflict())}
  tx.execute("INSERT INTO report_preparations(id,root_id,reporter,reporter_device,subject,sources,expires_at,image_count,direct_action) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",&[&id,&root,&who,&device,&subject,&sources,&(now+600),&i16::from(input.image_count),&input.direct_action]).await.map_err(|_|unavailable())?;
  for (identity,target) in readers{tx.execute("INSERT INTO report_preparation_readers VALUES($1,$2,$3)",&[&id,&identity,&target]).await.map_err(|_|unavailable())?;}
 }
 tx.execute("UPDATE report_preparations SET expires_at=$2 WHERE id=$1",&[&id,&(now+600)]).await.map_err(|_|unavailable())?;
 let mut readers=Vec::new();for r in tx.query("SELECT identity_id,device_id FROM report_preparation_readers WHERE preparation_id=$1 ORDER BY identity_id,device_id",&[&id]).await.map_err(|_|unavailable())?{let identity=r.get(0);let target=r.get(1);eligible(&tx,&root,&sources,&identity,&target,1|(1<<25)|(1<<26)).await?;readers.push(credentials(&tx,&identity,&target).await?);}
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"reportId":input.report_id,"reviewers":readers})))
}
pub async fn pending(State(config):State<Arc<Config>>,headers:HeaderMap,Path(root):Path<String>)->Result<Json<Value>,Error>{
 let root=parse_id("scope_",&root).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 channels::lock(&tx,&root,false).await?;let who=actor.identity.to_vec();let device=actor.device.to_vec();channels::require_device(&tx,&root,&root,&who,&device,1|(1<<25)|(1<<26)).await?;
 let rows=tx.query("SELECT p.id,p.reporter,p.reporter_device,p.sources,EXISTS(SELECT 1 FROM report_cases c WHERE c.id=p.id),p.direct_action FROM report_preparations p JOIN report_preparation_readers r ON r.preparation_id=p.id WHERE p.root_id=$1 AND r.identity_id=$2 AND r.device_id=$3 AND p.expires_at>$4 AND (NOT EXISTS(SELECT 1 FROM report_cases c WHERE c.id=p.id) OR EXISTS(SELECT 1 FROM report_cases c WHERE c.id=p.id AND c.expected_images>(SELECT count(*) FROM report_images i WHERE i.case_id=c.id))) ORDER BY p.id LIMIT 4",&[&root,&who,&device,&auth::now()?]).await.map_err(|_|unavailable())?;
 let mut items=Vec::new();for r in rows{let id:Vec<u8>=r.get(0);let reporter=r.get(1);let sender=r.get(2);let sources=r.get(3);
  let check=async{eligible(&tx,&root,&sources,&who,&device,1|(1<<25)|(1<<26)).await?;if r.get::<_,bool>(5){crate::reports::direct_authority(&tx,&root,&reporter).await?;}else{eligible(&tx,&root,&sources,&reporter,&sender,1|(1<<24)).await?;}credentials(&tx,&reporter,&sender).await};
  let author=match check.await{Ok(v)=>v,Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>continue,Err(e)=>return Err(e)};
  items.push(json!({"reportId":human("report_",&id)?,"scopeId":human("scope_",&id)?,"sender":author,"phase":if r.get::<_,bool>(4){"evidence"}else{"submission"}}));
 }
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items})))
}
