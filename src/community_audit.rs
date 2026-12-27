use crate::{auth::{self, Error,invalid,unavailable},channels,config::Config,permissions,storage};
use axum::{extract::{Path,State,Query},http::{HeaderMap,StatusCode},Json};
use pulchra_server::{security::{human_id,parse_id},wire::CborValue as V};
use serde::Deserialize;
use serde_json::{json,Value};
use std::{collections::BTreeMap,sync::Arc};
use tokio_postgres::Transaction;

fn identifier(prefix:&str,bytes:&[u8])->Result<String,Error>{
    Ok(human_id(prefix,bytes.try_into().map_err(|_|unavailable())?))
}

pub async fn record(tx:&Transaction<'_>,root:&Vec<u8>,scope:&Vec<u8>,actor:&Vec<u8>,op:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
    if kind=="channel.create" && (p.contains_key(&9)||matches!(p.get(&4),Some(V::Bytes(b)) if b.len()==36 && b.starts_with(b"MLSG"))){return Ok(())}
    let (action,target)=match kind {
        "conversation.create"=>("community.create","Community".into()),
        "community.appearance"|"rules.publish"|"invite.policy"=>(kind,"Community".into()),
        "invite.create"|"invite.revoke"|"invite.remove"|"invite.decide"=>(kind,"Invitation".into()),
        "owner.transfer"|"member.unban"|"member.remove"=>{
            let Some(V::Bytes(member))=p.get(&0) else{return Err(invalid())};
            (kind,identifier("pid_",member)?)
        }
        "member.leave"=>(kind,identifier("pid_",actor)?),
        "role.reorder"=>(kind,"Roles".into()),
        "group.order"=>("category.reorder","Channel groups".into()),
        "group.put"|"group.remove"|"group.overwrite"=>{
            let Some(V::Bytes(group))=p.get(&0) else{return Err(invalid())};
            let action=match kind {"group.put"=>{
                let exists:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM channel_groups WHERE scope_id=$1 AND id=$2)",&[scope,group]).await.map_err(|_|unavailable())?.get(0);
                if exists{"category.update"}else{"category.create"}
            },"group.remove"=>"category.delete",_=>"category.permissions"};
            (action,crate::channel_groups::text(group))
        }
        "role.protected"=>("role.update","Protected role".into()),
        "role.put"|"role.delete"|"role.assign"|"role.unassign"=>{
            let Some(V::Bytes(role))=p.get(&0) else{return Err(invalid())};
            let action=if kind=="role.put"{if p.get(&1)==Some(&V::Unsigned(0)){"role.create"}else{"role.update"}}else{kind};
            let role=identifier("role_",role)?;
            let target=if matches!(kind,"role.assign"|"role.unassign"){
                let Some(V::Bytes(member))=p.get(&2) else{return Err(invalid())};
                format!("{role} / {}",identifier("pid_",member)?)
            }else{role};
            (action,target)
        }
        "channel.create"|"channel.metadata"|"channel.delete"|"channel.placement"|"channel.overwrite"|"channel.grant"|"channel.anonymous"|"channel.retention"=>(kind,identifier("scope_",scope)?),
        _=>return Ok(())
    };
    tx.execute("INSERT INTO community_audit(community,scope_id,operation_id,actor,action,target,accepted_ms)
        SELECT $1,$2,$3,$4,$5,$6,e.accepted_at_ms FROM events e JOIN scopes s ON s.id=$1 WHERE e.scope_id=$2 AND e.sequence=$7 AND s.kind='community' AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=$2)",
        &[root,scope,op,actor,&action,&target,&sequence]).await.map_err(|_|unavailable())?;
    Ok(())
}

#[derive(Deserialize)]
pub struct Page {before:Option<i64>}
pub async fn read(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,Query(page):Query<Page>)->Result<Json<Value>,Error>{
    let root=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let parent=channels::lock(&tx,&root,false).await?;
    crate::channel_groups::authorize(&tx,&root,&parent).await?;
    let identity=actor.identity.to_vec();
    let device=actor.device.to_vec();
    channels::require_device(&tx,&root,&root,&identity,&device,permissions::VIEW|(1<<35)).await?;
    let owner:bool=tx.query_one("SELECT owner_identity=$2 FROM scopes WHERE id=$1",&[&root,&identity]).await.map_err(|_|unavailable())?.get(0);
    let mut visible=vec![root.clone()];
    if !owner{
        for row in tx.query("SELECT DISTINCT a.scope_id FROM community_audit a JOIN scopes s ON s.id=a.scope_id WHERE a.community=$1 AND a.scope_id<>$1 AND NOT s.deleted",&[&root]).await.map_err(|_|unavailable())?{
            let channel:Vec<u8>=row.get(0);
            channels::lock(&tx,&channel,false).await?;
            match channels::require_device(&tx,&channel,&root,&identity,&device,permissions::VIEW).await {
                Ok(())=>visible.push(channel),Err(Error(StatusCode::FORBIDDEN,_))=>(),Err(e)=>return Err(e)
            }
        }
    }
    let rows=tx.query("SELECT ordinal,operation_id,actor,action,
        CASE WHEN action='member.leave' AND EXISTS(SELECT 1 FROM account_tombstones t WHERE t.identity_id=actor)
             THEN 'Deleted account' ELSE target END,accepted_ms FROM community_audit WHERE community=$1 AND ordinal<$2 AND ($3 OR scope_id=ANY($4)) ORDER BY ordinal DESC LIMIT 129",
        &[&root,&page.before.unwrap_or(i64::MAX),&owner,&visible]).await.map_err(|_|unavailable())?;
    let mut items=Vec::new();
    for row in rows.iter().take(128){
        items.push(json!({"operation":identifier("op_",&row.get::<_,Vec<u8>>(1))?,"actor":identifier("pid_",&row.get::<_,Vec<u8>>(2))?,
            "action":row.get::<_,String>(3),"target":row.get::<_,String>(4),"acceptedMs":row.get::<_,i64>(5).to_string()}));
    }
    let next=(rows.len()>128).then(||rows[127].get::<_,i64>(0).to_string());
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!({"items":items,"next":next})))
}
