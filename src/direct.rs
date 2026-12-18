use crate::{auth::{self,Error,invalid,unavailable},conversations::{fixed,fields,package,forbidden,conflict},social,channels,config::Config,storage};
use pulchra_server::{wire::CborValue as V,security::{parse_id,human_id}};
use std::{collections::BTreeMap,sync::Arc};
use tokio_postgres::Transaction;
use axum::{Json,extract::{State,Path},http::HeaderMap};
use serde_json::{Value,json};
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{match kind{
    "dm.create"=>{fields(p,3)?;package(&p[&0])?;if !matches!(&p[&1],V::Text(k) if k=="direct"||k=="group"){return Err(invalid());}package(&p[&2])?;},
    "dm.invite"=>{fields(p,3)?;fixed(&p[&0])?;fixed(&p[&1])?;package(&p[&2])?;},
    "dm.accept"|"dm.ignore"=>fields(p,0)?,_=>return Err(invalid()),}Ok(())}
pub async fn access(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,needed:i64)->Result<(),Error>{
    let row=tx.query_one("SELECT kind,owner_identity FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;let kind:String=row.get(0);if kind=="community"{return Ok(());}let owner:Vec<u8>=row.get(1);
    if kind=="post"{return crate::posts::access(tx,scope,actor).await;}
    if kind=="profile"{return crate::profile_chat::access(tx,scope,actor,needed).await;}
    let accepted:bool=tx.query_opt("SELECT accepted FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[scope,actor]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);if needed&2!=0&&!accepted{return Err(forbidden());}
    let targets=if kind=="direct"{tx.query("SELECT identity_id FROM memberships WHERE scope_id=$1 ORDER BY identity_id LIMIT 2",&[scope]).await.map_err(|_|unavailable())?.iter().map(|r|r.get::<_,Vec<u8>>(0)).collect()}else{vec![owner]};
    for target in targets{social::pair_lock(tx,actor,&target,false).await?;if social::blocked(tx,actor,&target).await?{return Err(forbidden());}}Ok(())
}
pub async fn kind_gate(tx:&Transaction<'_>,scope:&Vec<u8>,operation:&str)->Result<(),Error>{
    let kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);
    if kind=="post"{if !matches!(operation,"post.create"|"post.join"|"post.audience"|"post.share"|"message.append"|"message.edit"|"message.delete"|"message.react"|"message.pin"|"community.delete")&&!operation.starts_with("blob.")&&!operation.starts_with("key."){return Err(invalid());}return Ok(());}
    if kind!="community"&&operation.starts_with("bot."){return Err(invalid());}
    if operation.starts_with("post."){return Err(invalid());}
    if kind=="profile"{if !operation.starts_with("message.")&&!operation.starts_with("blob.")&&!operation.starts_with("key.")&&!operation.starts_with("profile-chat.")&&operation!="community.delete"{return Err(invalid());}return Ok(());}
    if operation.starts_with("profile-chat."){return Err(invalid());}
    if kind=="community"{if operation.starts_with("dm."){return Err(invalid());}}else if operation.starts_with("role.")||operation.starts_with("invite.")||operation.starts_with("channel.")||matches!(operation,"member.admit"|"bot.admit"|"conversation.create"){return Err(invalid());}Ok(())
}
pub async fn invite(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,target:&Vec<u8>)->Result<(),Error>{
    crate::bots::require_people(tx,actor,target).await?;
    social::policy_lock(tx,target,false).await?;social::pair_lock(tx,actor,target,false).await?;
    if social::blocked(tx,actor,target).await?{return Err(forbidden());}
    let permission=tx.query_opt("SELECT dm_permission FROM social_policies WHERE identity_id=$1",&[target]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,i16>(0)).unwrap_or(0);
    if permission==2||(permission==1&&tx.query_opt("SELECT actor FROM social_edges WHERE actor=$1 AND target=$2 AND kind='follow' AND state='active'",&[actor,target]).await.map_err(|_|unavailable())?.is_none()){return Err(forbidden());}
    let kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);let count:i64=tx.query_one("SELECT count(*) FROM memberships WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);if count>=if kind=="direct"{2}else{200}{return Err(conflict());}Ok(())
}
pub async fn inspect(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope,false).await?;channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let row=tx.query_one("SELECT kind,revision,key_epoch FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?;let kind:String=row.get(0);if kind=="community"{return Err(invalid());}
    let rows=tx.query("SELECT identity_id,role,accepted,ignored_at FROM memberships WHERE scope_id=$1 ORDER BY identity_id LIMIT 200",&[&scope]).await.map_err(|_|unavailable())?;let mut members=Vec::new();for row in rows{let id:Vec<u8>=row.get(0);members.push(json!({"identityId":human_id("pid_",&id.as_slice().try_into().map_err(|_|unavailable())?),"role":row.get::<_,String>(1),"accepted":row.get::<_,bool>(2),"ignoredAt":row.get::<_,Option<i64>>(3).map(|n|n.to_string())}));}
    let result=json!({"kind":kind,"revision":row.get::<_,i64>(1).to_string(),"keyEpoch":row.get::<_,i64>(2).to_string(),"members":members});tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}
