//! Directed PostgreSQL edges; pair revisions serialize blocks with follow intent.
use tokio_postgres::types::Type;
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,conversations::{fixed,counter,forbidden,conflict}};
use axum::{Json,extract::{State,Path,Query,rejection::{JsonRejection,QueryRejection}},http::{HeaderMap,StatusCode}};
use pulchra_server::{security::{digest,parse_id,human_id},wire::{CborValue as V,decode,DecodeLimits}};
use serde::Deserialize;
use serde_json::{Value,json};
use std::sync::Arc;
use tokio_postgres::Transaction;
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Signed{record:String,ed25519:String,ml_dsa65:String}
pub async fn blocked(tx:&Transaction<'_>,a:&Vec<u8>,b:&Vec<u8>)->Result<bool,Error>{Ok(tx.query_typed_one("SELECT EXISTS(SELECT 1 FROM social_edges WHERE kind='block' AND((actor=$1 AND target=$2)OR(actor=$2 AND target=$1)))",&[(a,Type::BYTEA),(b,Type::BYTEA)]).await.map_err(|_|unavailable())?.get(0))}
fn pair_ids(a:&Vec<u8>,b:&Vec<u8>)->(Vec<u8>,Vec<u8>){if a<b{(a.clone(),b.clone())}else{(b.clone(),a.clone())}}
pub(crate) async fn policy_lock(tx:&Transaction<'_>,identity:&Vec<u8>,write:bool)->Result<(),Error>{let id=i64::from_be_bytes(digest(&[b"social-policy",identity])[..8].try_into().map_err(|_|invalid())?);tx.query_one(if write{"SELECT pg_advisory_xact_lock($1)"}else{"SELECT pg_advisory_xact_lock_shared($1)"},&[&id]).await.map_err(|_|unavailable())?;Ok(())}
pub async fn update(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Signed>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{
    let Json(request)=request.map_err(|_|invalid())?;let record=auth::bytes(&request.record,None)?;let ed=auth::bytes(&request.ed25519,Some(64))?;let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
    let V::Array(v)=decode(&record,DecodeLimits::bounded(16384)).map_err(|_|invalid())? else{return Err(invalid());};
    if v.len()!=11||v[0]!=V::Text("pulchra:server-social:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone()){return Err(invalid());}
    let operation=fixed(&v[4])?;let identity=fixed(&v[5])?;let device=fixed(&v[6])?;let V::Text(kind)=&v[7] else{return Err(invalid());};let target=fixed(&v[8])?;let expected=counter(&v[9])?;let dm=if matches!(kind.as_str(),"dm.policy"|"posts.policy"|"stories.policy"){let n=counter(&v[10])?;if n>2{return Err(invalid());}n as i16}else{0};let value=if matches!(kind.as_str(),"dm.policy"|"posts.policy"|"stories.policy"){false}else{let V::Bool(value)=v[10] else{return Err(invalid());};value};
    if !matches!(kind.as_str(),"follow.policy"|"dm.policy"|"posts.policy"|"stories.policy"|"posts.sharing"|"posts.views"|"follow.set"|"follow.decide"|"follower.remove"|"block.set")||(kind=="follow.policy"||kind=="posts.sharing"||kind=="posts.views"||(matches!(kind.as_str(),"dm.policy"|"posts.policy"|"stories.policy")))!=(identity==target){return Err(invalid());}
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;if actor.identity.as_slice()!=identity||actor.device.as_slice()!=device{return Err(auth::unauthorized());}if !actor.scopes.contains(&2){return Err(forbidden());}actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
    tx.query_opt("SELECT id FROM accounts WHERE id=$1 AND active FOR SHARE",&[&target]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    if identity!=target {crate::bots::require_people(&tx,&identity,&target).await?;}
    let hash=digest(&[&record,&ed,&ml]).to_vec();let lock=i64::from_be_bytes(digest(&[b"social-operation",&identity,&device,&operation])[..8].try_into().map_err(|_|invalid())?);tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&lock]).await.map_err(|_|unavailable())?;
    let result=|revision:i64,state:&str|json!({"revision":revision.to_string(),"state":state});
    if let Some(prior)=tx.query_opt("SELECT request_digest,revision,state FROM social_events WHERE actor=$1 AND device=$2 AND operation=$3",&[&identity,&device,&operation]).await.map_err(|_|unavailable())?{if prior.get::<_,Vec<u8>>(0)!=hash{return Err(conflict());}let response=result(prior.get(1),&prior.get::<_,String>(2));tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::CREATED,Json(response)));}
    let revision;let state;
    if kind=="follow.policy"||kind=="posts.sharing"||kind=="posts.views"||(matches!(kind.as_str(),"dm.policy"|"posts.policy"|"stories.policy")){
        policy_lock(&tx,&identity,true).await?;let current=tx.query_opt("SELECT revision FROM social_policies WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,i64>(0)).unwrap_or(0);if current!=expected{return Err(conflict());}revision=current.checked_add(1).ok_or_else(conflict)?;
        if kind=="posts.views"{tx.execute("INSERT INTO social_policies(identity_id,revision,approval,post_view_counts_public) VALUES($1,$2,false,$3) ON CONFLICT(identity_id) DO UPDATE SET revision=$2,post_view_counts_public=$3",&[&identity,&revision,&value]).await.map_err(|_|unavailable())?;state=if value{"views_public"}else{"views_private"};}
        else if kind=="posts.sharing"{tx.execute("INSERT INTO social_policies(identity_id,revision,approval,post_sharing) VALUES($1,$2,false,$3) ON CONFLICT(identity_id) DO UPDATE SET revision=$2,post_sharing=$3",&[&identity,&revision,&value]).await.map_err(|_|unavailable())?;state=if value{"sharing_enabled"}else{"sharing_disabled"};}
        else if kind=="posts.policy"{tx.execute("INSERT INTO social_policies(identity_id,revision,approval,posts_permission) VALUES($1,$2,false,$3) ON CONFLICT(identity_id) DO UPDATE SET revision=$2,posts_permission=$3",&[&identity,&revision,&dm]).await.map_err(|_|unavailable())?;state="posts_policy";}
        else if kind=="stories.policy"{tx.execute("INSERT INTO social_policies(identity_id,revision,approval,stories_permission) VALUES($1,$2,false,$3) ON CONFLICT(identity_id) DO UPDATE SET revision=$2,stories_permission=$3",&[&identity,&revision,&dm]).await.map_err(|_|unavailable())?;state="stories_policy";}
        else if kind=="dm.policy"{tx.execute("INSERT INTO social_policies(identity_id,revision,approval,dm_permission) VALUES($1,$2,false,$3) ON CONFLICT(identity_id) DO UPDATE SET revision=$2,dm_permission=$3",&[&identity,&revision,&dm]).await.map_err(|_|unavailable())?;state="dm_policy";}
        else{tx.execute("INSERT INTO social_policies(identity_id,revision,approval) VALUES($1,$2,$3) ON CONFLICT(identity_id) DO UPDATE SET revision=$2,approval=$3",&[&identity,&revision,&value]).await.map_err(|_|unavailable())?;state=if value{"approval_required"}else{"automatic"};}
    }else{
        if kind=="follow.set"{policy_lock(&tx,&target,false).await?;}
        if value&&matches!(kind.as_str(),"follow.set"|"block.set") {
            let quota=i64::from_be_bytes(digest(&[b"social-quota",&identity])[..8].try_into().map_err(|_|invalid())?);
            tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&quota]).await.map_err(|_|unavailable())?;
            let edge_kind=if kind=="follow.set"{"follow"}else{"block"};
            let existing=tx.query_one("SELECT EXISTS(SELECT 1 FROM social_edges WHERE actor=$1 AND target=$2 AND kind=$3)",&[&identity,&target,&edge_kind]).await.map_err(|_|unavailable())?.get::<_,bool>(0);
            if !existing&&tx.query_one("SELECT count(*) FROM social_edges WHERE actor=$1 AND kind=$2",&[&identity,&edge_kind]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=config.social_edge_limit as i64{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"social_edge_limit"));}
        }
        pair_lock(&tx,&identity,&target,true).await?;
        let (low,high)=pair_ids(&identity,&target);tx.execute("INSERT INTO social_pairs(low_id,high_id) VALUES($1,$2) ON CONFLICT DO NOTHING",&[&low,&high]).await.map_err(|_|unavailable())?;
        let current:i64=tx.query_one("SELECT revision FROM social_pairs WHERE low_id=$1 AND high_id=$2 FOR UPDATE",&[&low,&high]).await.map_err(|_|unavailable())?.get(0);
        if expected>current{return Err(conflict());}
        if expected<current {
            // Follow A -> B is changed by A's follow.set and B's decision or removal.
            // A block invalidates both directions, but only its author can undo it.
            let (from,to)=if kind=="follow.set"{(&identity,&target)}else{(&target,&identity)};
            let independent:i64=tx.query_one(
                "SELECT count(*) FROM social_events
                 WHERE ((actor=$1 AND target=$2) OR (actor=$2 AND target=$1))
                 AND revision>$3 AND revision<=$4 AND
                 CASE WHEN $5 THEN kind<>'block.set' OR actor<>$6
                      ELSE (kind='follow.set' AND actor=$2)
                        OR (kind IN ('follow.decide','follower.remove') AND actor=$1) END",
                &[from,to,&expected,&current,&(kind=="block.set"),&identity]
            ).await.map_err(|_|unavailable())?.get(0);
            if independent!=current-expected{return Err(conflict());}
        }
        revision=current.checked_add(1).ok_or_else(conflict)?;
        if kind!="block.set"&&blocked(&tx,&identity,&target).await?{return Err(forbidden());}
        match kind.as_str(){
            "block.set"=>{
                if value{tx.execute("DELETE FROM social_edges WHERE kind='follow' AND((actor=$1 AND target=$2)OR(actor=$2 AND target=$1))",&[&identity,&target]).await.map_err(|_|unavailable())?;}
                if value{tx.execute("INSERT INTO social_edges VALUES($1,$2,'block','active') ON CONFLICT DO NOTHING",&[&identity,&target]).await.map_err(|_|unavailable())?;}else{tx.execute("DELETE FROM social_edges WHERE actor=$1 AND target=$2 AND kind='block'",&[&identity,&target]).await.map_err(|_|unavailable())?;}state=if value{"blocked"}else{"unblocked"};
            },
            "follow.set"=>{
                if value{
                    tx.query_opt("SELECT identity_id FROM profiles WHERE identity_id=$1 AND kind='profile.publish' AND listed FOR SHARE",&[&target]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
                    let approval=tx.query_opt("SELECT approval FROM social_policies WHERE identity_id=$1",&[&target]).await.map_err(|_|unavailable())?.is_some_and(|r|r.get::<_,bool>(0));
                    let active=tx.query_opt("SELECT state FROM social_edges WHERE actor=$1 AND target=$2 AND kind='follow'",&[&identity,&target]).await.map_err(|_|unavailable())?.is_some_and(|r|r.get::<_,String>(0)=="active");
                    state=if approval&&!active{"pending"}else{"active"};tx.execute("INSERT INTO social_edges VALUES($1,$2,'follow',$3) ON CONFLICT(actor,target,kind) DO UPDATE SET state=$3",&[&identity,&target,&state]).await.map_err(|_|unavailable())?;
                }else{tx.execute("DELETE FROM social_edges WHERE actor=$1 AND target=$2 AND kind='follow'",&[&identity,&target]).await.map_err(|_|unavailable())?;state="removed";}
            },
            "follow.decide"=>{
                let changed=if value{tx.execute("UPDATE social_edges SET state='active' WHERE actor=$1 AND target=$2 AND kind='follow' AND state='pending'",&[&target,&identity]).await}else{tx.execute("DELETE FROM social_edges WHERE actor=$1 AND target=$2 AND kind='follow' AND state='pending'",&[&target,&identity]).await}.map_err(|_|unavailable())?;if changed!=1{return Err(conflict());}state=if value{"active"}else{"removed"};
            },
            "follower.remove"=>{if value{return Err(invalid());}tx.execute("DELETE FROM social_edges WHERE actor=$1 AND target=$2 AND kind='follow'",&[&target,&identity]).await.map_err(|_|unavailable())?;state="removed";},
            _=>return Err(invalid()),
        }
        tx.execute("UPDATE social_pairs SET revision=$3 WHERE low_id=$1 AND high_id=$2",&[&low,&high,&revision]).await.map_err(|_|unavailable())?;
    }
    tx.execute("INSERT INTO social_events VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",&[&identity,&device,&operation,&hash,&target,kind,&revision,&state,&record,&ed,&ml]).await.map_err(|_|unavailable())?;if kind=="follow.set"&&value&&identity!=target {
      crate::notifications::record(&tx,&target,&identity,&device,&operation,if state=="pending"{"follow_request"}else{"follow"}).await?;
    }
    tx.commit().await.map_err(|_|unavailable())?;Ok((StatusCode::CREATED,Json(result(revision,state))))
}
pub async fn pair(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Value>,Error>{
    let target=parse_id("pid_",&id).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let identity=actor.identity.to_vec();if target==identity{return Err(invalid());}let (low,high)=pair_ids(&identity,&target);
    let revision=tx.query_opt("SELECT revision FROM social_pairs WHERE low_id=$1 AND high_id=$2 FOR SHARE",&[&low,&high]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,i64>(0)).unwrap_or(0);
    let rows=tx.query("SELECT actor,kind,state FROM social_edges WHERE(actor=$1 AND target=$2)OR(actor=$2 AND target=$1)",&[&identity,&target]).await.map_err(|_|unavailable())?;
    let has=|own:bool,kind:&str,state:&str|rows.iter().any(|r|(r.get::<_,Vec<u8>>(0)==identity)==own&&r.get::<_,String>(1)==kind&&r.get::<_,String>(2)==state);
    let result=json!({"revision":revision.to_string(),"following":has(true,"follow","active"),"followedBy":has(false,"follow","active"),"outgoingPending":has(true,"follow","pending"),"incomingPending":has(false,"follow","pending"),"blockedByMe":has(true,"block","active")});tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page{kind:String,after:String,limit:u32}
pub async fn edges(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
    let Query(page)=query.map_err(|_|invalid())?;if !(1..=100).contains(&page.limit)||!matches!(page.kind.as_str(),"following"|"followers"|"requests"|"sentRequests"|"blocks"){return Err(invalid());}
    let target=parse_id("pid_",&id).map_err(|_|invalid())?.to_vec();let after=if page.after.is_empty(){vec![0;32]}else{parse_id("pid_",&page.after).map_err(|_|invalid())?.to_vec()};
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let viewer=actor.identity.to_vec();let private=matches!(page.kind.as_str(),"requests"|"sentRequests"|"blocks");if private&&viewer!=target{return Err(forbidden());}
    if crate::bots::is_bot(&tx,&target).await? || blocked(&tx,&viewer,&target).await?{return Err(forbidden());}
    if viewer!=target{tx.query_opt("SELECT identity_id FROM profiles WHERE identity_id=$1 AND kind='profile.publish' AND listed",&[&target]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;}
    let (owner,other)=if matches!(page.kind.as_str(),"following"|"sentRequests"|"blocks"){("actor","target")}else{("target","actor")};let kind=if page.kind=="blocks"{"block"}else{"follow"};let state=if matches!(page.kind.as_str(),"requests"|"sentRequests"){"pending"}else{"active"};
    // Count only the same currently visible edges returned by this authorized list.
    let count_sql=format!("SELECT count(*) FROM social_edges e JOIN accounts a ON a.id=e.{other} WHERE e.{owner}=$1 AND e.kind=$2 AND e.state=$3 AND a.active AND NOT EXISTS(SELECT 1 FROM bot_identities bot WHERE bot.identity_id=a.id) AND($5 OR NOT EXISTS(SELECT 1 FROM social_edges b WHERE b.kind='block' AND((b.actor=$4 AND b.target=e.{other})OR(b.target=$4 AND b.actor=e.{other}))))");
    let total:i64=tx.query_one(&count_sql,&[&target,&kind,&state,&viewer,&(page.kind=="blocks")]).await.map_err(|_|unavailable())?.get(0);
    let sql=format!("SELECT e.{other} FROM social_edges e JOIN accounts a ON a.id=e.{other} WHERE e.{owner}=$1 AND e.kind=$2 AND e.state=$3 AND e.{other}>$4 AND a.active AND NOT EXISTS(SELECT 1 FROM bot_identities bot WHERE bot.identity_id=a.id) AND($7 OR NOT EXISTS(SELECT 1 FROM social_edges b WHERE b.kind='block' AND((b.actor=$5 AND b.target=e.{other})OR(b.target=$5 AND b.actor=e.{other})))) ORDER BY e.{other} LIMIT $6");
    let rows=tx.query(&sql,&[&target,&kind,&state,&after,&viewer,&i64::from(page.limit),&(page.kind=="blocks")]).await.map_err(|_|unavailable())?;let mut items=Vec::new();for row in rows{let id:Vec<u8>=row.get(0);items.push(human_id("pid_",&id.as_slice().try_into().map_err(|_|unavailable())?));}let next=items.last().cloned();tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":next,"rescanOnChange":true,"totalCount":total.to_string()})))
}

pub async fn pair_lock(tx:&Transaction<'_>,a:&Vec<u8>,b:&Vec<u8>,write:bool)->Result<(),Error>{
    if a==b{return Ok(());}let (low,high)=pair_ids(a,b);let lock=i64::from_be_bytes(digest(&[b"social-pair",&low,&high])[..8].try_into().map_err(|_|invalid())?);
    tx.query_typed_one(if write{"SELECT pg_advisory_xact_lock($1)"}else{"SELECT pg_advisory_xact_lock_shared($1)"},&[(&lock,Type::INT8)]).await.map_err(|_|unavailable())?;Ok(())
}
#[derive(Deserialize)]
pub struct PolicyQuery { #[serde(default)] stories:bool }
pub async fn policy(State(config):State<Arc<Config>>,headers:HeaderMap,Query(query):Query<PolicyQuery>)->Result<Json<Value>,Error>{
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
    let row=tx.query_opt("SELECT revision,approval,dm_permission,posts_permission,post_sharing,post_view_counts_public,stories_permission FROM social_policies WHERE identity_id=$1",&[&actor.identity.to_vec()]).await.map_err(|_|unavailable())?;
    let mut result=match &row{Some(row)=>json!({"revision":row.get::<_,i64>(0).to_string(),"followApprovalRequired":row.get::<_,bool>(1),"dmPermission":row.get::<_,i16>(2),"postsPermission":row.get::<_,i16>(3),"postSharingEnabled":row.get::<_,bool>(4),"postViewCountsPublic":row.get::<_,bool>(5)}),None=>json!({"revision":"0","followApprovalRequired":false,"dmPermission":0,"postsPermission":0,"postSharingEnabled":true,"postViewCountsPublic":false})};
    // Older hosts validate the exact original policy shape.
    if query.stories{result["storiesPermission"]=json!(row.map_or(0,|r|r.get::<_,i16>(6)));}
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}
