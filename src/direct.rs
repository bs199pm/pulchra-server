use tokio_postgres::types::Type;
use crate::{auth::{self,Error,invalid,unavailable},conversations::{fixed,fields,package,forbidden,conflict},social,channels,config::Config,storage};
use pulchra_server::{wire::CborValue as V,security::{parse_id,human_id}};
use std::{collections::BTreeMap,sync::Arc};
use tokio_postgres::Transaction;
use axum::{Json,extract::{State,Path},http::HeaderMap};
use serde_json::{Value,json};
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{match kind{
    "dm.create"=>{fields(p,3)?;package(&p[&0])?;if !matches!(&p[&1],V::Text(k) if k=="direct"||k=="group"){return Err(invalid());}package(&p[&2])?;},
    "dm.invite"=>{fields(p,if p.contains_key(&3){4}else{3})?;
        if let Some(policy)=p.get(&3){invite_policy(policy)?;}fixed(&p[&0])?;fixed(&p[&1])?;package(&p[&2])?;},
    "dm.accept"|"dm.ignore"=>fields(p,0)?,_=>return Err(invalid()),}Ok(())}
pub async fn access(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,needed:i64)->Result<(),Error>{
    let row=tx.query_typed_one("SELECT kind,owner_identity FROM scopes WHERE id=$1",&[(scope,Type::BYTEA)]).await.map_err(|_|unavailable())?;let kind:String=row.get(0);if kind=="community"{return Ok(());}let owner:Vec<u8>=row.get(1);
    if kind=="post"{return crate::posts::access(tx,scope,actor).await;}
    if kind=="profile"{return crate::profile_chat::access(tx,scope,actor,needed).await;}
    let accepted:bool=tx.query_typed_opt("SELECT accepted FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[(scope,Type::BYTEA),(actor,Type::BYTEA)]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);if needed&2!=0&&!accepted{return Err(Error(axum::http::StatusCode::FORBIDDEN,"DM_MEMBERSHIP_PENDING"));}
    let targets=if kind=="direct"{tx.query_typed("SELECT identity_id FROM memberships WHERE scope_id=$1 ORDER BY identity_id LIMIT 2",&[(scope,Type::BYTEA)]).await.map_err(|_|unavailable())?.iter().map(|r|r.get::<_,Vec<u8>>(0)).collect()}else{vec![owner]};
    for target in targets{social::pair_lock(tx,actor,&target,false).await?;if social::blocked(tx,actor,&target).await?{return Err(Error(axum::http::StatusCode::FORBIDDEN,"DM_PAIR_BLOCKED"));}}Ok(())
}
pub async fn kind_gate(tx:&Transaction<'_>,scope:&Vec<u8>,operation:&str)->Result<(),Error>{
    let row=tx.query_typed_one("SELECT kind,archived_direct FROM scopes WHERE id=$1",&[(scope,Type::BYTEA)]).await.map_err(|_|unavailable())?;
    let kind:String=row.get(0);
    if row.get::<_,bool>(1) && matches!(operation,"dm.invite"|"message.append"|"message.reply"){return Err(forbidden());}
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
    let kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);let count:i64=tx.query_one("SELECT count(*) FROM memberships WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);if count>=200{return Err(conflict());}
    if kind=="direct" && count>=2 && tx.query_opt("SELECT 1 FROM memberships WHERE scope_id=$1 AND NOT accepted",&[scope]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict())}
    Ok(())
}
pub async fn inspect(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,axum::extract::RawQuery(query):axum::extract::RawQuery)->Result<Json<Value>,Error>{
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope,false).await?;channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let row=tx.query_one("SELECT kind,revision,key_epoch,archived_direct,committed_sequence FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?;let kind:String=row.get(0);if kind=="community"{return Err(invalid());}
    let rows=tx.query("SELECT identity_id,role,accepted,ignored_at FROM memberships WHERE scope_id=$1 ORDER BY identity_id LIMIT 200",&[&scope]).await.map_err(|_|unavailable())?;let mut members=Vec::new();for row in rows{let id:Vec<u8>=row.get(0);members.push(json!({"identityId":human_id("pid_",&id.as_slice().try_into().map_err(|_|unavailable())?),"role":row.get::<_,String>(1),"accepted":row.get::<_,bool>(2),"ignoredAt":row.get::<_,Option<i64>>(3).map(|n|n.to_string())}));}
    // Account deletion changes the roster without a signed DM event. Version
    // this terminal catalog view separately from the verified event sequence.
    // The survivor owns the local view only. No server permissions change.
    let mut revision=row.get::<_,i64>(1);
    if row.get::<_,bool>(3) {
        if members.len()!=1{return Err(conflict());}
        members[0]["role"]=json!("owner");
        revision=revision.checked_add(1).ok_or_else(conflict)?;
    }
    let mut result=json!({"kind":kind,"revision":revision.to_string(),"keyEpoch":row.get::<_,i64>(2).to_string(),"members":members});
    // Older hosts require an exact set of fields in the authority snapshot.
    if query.as_deref()==Some("includeThrough=true&includeArchive=true") && row.get::<_,bool>(3) {
        result["archivedDirect"]=json!(true);
    }
    if matches!(query.as_deref(),Some("includeThrough=true"|"includeThrough=true&includeArchive=true")){
        result["through"]=json!(row.get::<_,i64>(4).to_string());
    }
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}

fn invite_policy(value:&V)->Result<Option<i64>,Error>{
    let V::Array(parts)=value else{return Err(invalid())};
    let [days,V::Text(batch)]=parts.as_slice() else{return Err(invalid())};
    if batch.len()!=32 || !batch.bytes().all(|b|b.is_ascii_hexdigit()){return Err(invalid())}
    match days { V::Null=>Ok(None),V::Unsigned(n) if *n<=3650=>Ok(Some(*n as i64)),_=>Err(invalid()) }
}

// Run under the same scope lock as admission. Never convert while an invitation
// is merely pending, and never implicitly promote a legacy pair invitation.
pub async fn admit(tx:&Transaction<'_>,scope:&Vec<u8>,recipient:&Vec<u8>,sequence:i64,policy:Option<&V>)->Result<(),Error>{
    let pair=tx.query_one("SELECT kind='direct' AND (SELECT count(*) FROM memberships WHERE scope_id=$1)>2 FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,bool>(0);
    if pair {
        if policy.is_none(){return Err(conflict())}
        tx.execute("UPDATE scopes SET kind='group' WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;
    }
    let start=match policy.map(invite_policy).transpose()?.flatten(){
        None=>0,
        Some(0)=>sequence,
        Some(days)=>tx.query_one("SELECT COALESCE(max(sequence),0)+1 FROM events WHERE scope_id=$1 AND sequence<$2
            AND (accepted_at_ms IS NULL OR accepted_at_ms < (SELECT accepted_at_ms FROM events WHERE scope_id=$1 AND sequence=$2)-$3)",
            &[scope,&sequence,&(days*86400000)]).await.map_err(|_|unavailable())?.get(0),
    };
    tx.execute("UPDATE memberships SET accepted=false,history_start=$3 WHERE scope_id=$1 AND identity_id=$2",&[scope,recipient,&start]).await.map_err(|_|unavailable())?;
    Ok(())
}

pub async fn history_start(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>)->Result<i64,Error>{
    Ok(tx.query_typed_one("SELECT COALESCE(channel_history_start($1,$2),(SELECT history_start FROM memberships WHERE scope_id=$1 AND identity_id=$2),0)",&[(scope,Type::BYTEA),(actor,Type::BYTEA)]).await.map_err(|_|unavailable())?.get(0))
}
pub async fn visible_object(tx:&Transaction<'_>,scope:&Vec<u8>,object:&Vec<u8>,start:i64)->Result<bool,Error>{
    Ok(start==0 || tx.query_opt("SELECT 1 FROM object_versions WHERE scope_id=$1 AND object_id=$2 AND sequence<$3 LIMIT 1",&[scope,object,&start]).await.map_err(|_|unavailable())?.is_none())
}

// The ordered log still carries authority changes. Content and later mutations
// of inaccessible objects must never be returned to a restricted member.
pub async fn visible_event(tx:&Transaction<'_>,scope:&Vec<u8>,start:i64,n:i64,record:&[u8])->Result<bool,Error>{
    if start==0{return Ok(true)}
    use pulchra_server::wire::{decode,DecodeLimits};
    let V::Array(v)=decode(record,DecodeLimits::bounded(131072)).map_err(|_|unavailable())? else{return Err(unavailable())};
    let (Some(V::Text(kind)),Some(V::Map(p)))=(v.get(7),v.get(10)) else{return Err(unavailable())};
    if kind.starts_with("message.") {
        if n<start{return Ok(false)}
        if matches!(kind.as_str(),"message.edit"|"message.pin"|"message.react"|"message.react-cleanup"|"message.delete"){
            return visible_object(tx,scope,&fixed(p.get(&0).ok_or_else(unavailable)?)?,start).await
        }
    }
    if kind.starts_with("blob."){
        let blob=fixed(p.get(&0).ok_or_else(unavailable)?)?;
        return visible_file(tx,scope,&blob,start).await
    }
    Ok(true)
}

pub async fn visible_file(tx:&Transaction<'_>,scope:&Vec<u8>,blob:&Vec<u8>,start:i64)->Result<bool,Error>{
    Ok(start==0 || tx.query_opt("SELECT 1 FROM blobs b WHERE b.scope_id=$1 AND b.id=$2 AND
        (b.source_sequence >= $3 OR EXISTS(SELECT 1 FROM blob_references r JOIN object_versions v ON v.scope_id=b.scope_id AND v.sequence=r.sequence
         WHERE r.blob_id=b.id AND r.active AND r.sequence >= $3 AND NOT EXISTS(SELECT 1 FROM object_versions prior WHERE prior.scope_id=v.scope_id AND prior.object_id=v.object_id AND prior.sequence<$3)))",
        &[scope,blob,&start]).await.map_err(|_|unavailable())?.is_some())
}
