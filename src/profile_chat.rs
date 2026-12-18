use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,social,conversations::{fields,package,counter,forbidden,conflict}};
use pulchra_server::{wire::CborValue as V,security::{parse_id,human_id}};
use std::{collections::BTreeMap,sync::Arc};
use tokio_postgres::Transaction;
use axum::{Json,extract::{State,Path},http::{HeaderMap,StatusCode}};
use serde_json::{Value,json};
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{match kind{
 "profile-chat.create"=>{fields(p,2)?;package(&p[&0])?;if counter(&p[&1])?>2{return Err(invalid());}},
 "profile-chat.policy"=>{fields(p,1)?;if counter(&p[&0])?>2{return Err(invalid());}},
 "profile-chat.join"=>fields(p,0)?,_=>return Err(invalid()),}Ok(())}
pub async fn create(tx:&Transaction<'_>,scope:&Vec<u8>,p:&BTreeMap<u64,V>)->Result<(),Error>{let permission=counter(&p[&1])? as i16;tx.execute("UPDATE scopes SET kind='profile',chat_permission=$2 WHERE id=$1",&[scope,&permission]).await.map_err(|e|if e.code()==Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION){conflict()}else{unavailable()})?;Ok(())}
pub async fn access(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,needed:i64)->Result<(),Error>{
 let row=tx.query_one("SELECT owner_identity,chat_permission FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;let owner:Vec<u8>=row.get(0);if &owner==actor{return Ok(());}social::pair_lock(tx,actor,&owner,false).await?;if crate::bots::is_bot(tx,&owner).await? || social::blocked(tx,actor,&owner).await?{return Err(forbidden());}
 if needed&2!=0{let policy:i16=row.get(1);if policy==2||(policy==1&&tx.query_opt("SELECT actor FROM social_edges WHERE actor=$1 AND target=$2 AND kind='follow' AND state='active'",&[actor,&owner]).await.map_err(|_|unavailable())?.is_none()){return Err(forbidden());}}Ok(())
}
pub async fn join(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>)->Result<(),Error>{access(tx,scope,actor,1).await?;
 if tx.query_opt("SELECT identity_id FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[scope,actor]).await.map_err(|_|unavailable())?.is_none(){let count:i64=tx.query_one("SELECT count(*) FROM memberships WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);if count>=16384{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"profile_chat_member_limit"));}tx.execute("INSERT INTO memberships(scope_id,identity_id,role) VALUES($1,$2,'member')",&[scope,actor]).await.map_err(|_|unavailable())?;crate::history::queue_identity(tx,actor).await?;}Ok(())}
pub async fn lookup(State(config):State<Arc<Config>>,headers:HeaderMap,Path(identity):Path<String>)->Result<Json<Value>,Error>{
 let identity=parse_id("pid_",&identity).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 let row=tx.query_opt("SELECT id,revision,key_epoch,chat_permission FROM scopes WHERE owner_identity=$1 AND kind='profile' AND NOT deleted FOR SHARE",&[&identity]).await.map_err(|_|unavailable())?.ok_or(Error(StatusCode::NOT_FOUND,"not_found"))?;let id:Vec<u8>=row.get(0);access(&tx,&id,&actor.identity.to_vec(),1).await?;
 let result=json!({"scopeId":human_id("scope_",&id.as_slice().try_into().map_err(|_|unavailable())?),"revision":row.get::<_,i64>(1).to_string(),"keyEpoch":row.get::<_,i64>(2).to_string(),"postingPolicy":row.get::<_,i16>(3),"keyStatus":"client_grant_required"});tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}
