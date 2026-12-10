//! Bounded current membership for the retained member list, not an access grant.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,profiles,conversations::forbidden};
use axum::{Json,extract::{State,Path,Query,rejection::QueryRejection},http::HeaderMap};
use pulchra_server::security::{parse_id,human_id};
use serde::Deserialize;
use serde_json::{Value,json};
use std::sync::Arc;
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub struct Page{after:String,limit:u32,#[serde(default)]include_removed:bool,#[serde(default)]details:bool}
pub async fn list(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
 let Query(page)=query.map_err(|_|invalid())?;if !(1..=4).contains(&page.limit){return Err(invalid())}
 let id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
 let after=if page.after.is_empty(){vec![0;32]}else{parse_id("pid_",&page.after).map_err(|_|invalid())?.to_vec()};
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&id,false).await?;
 if tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
 if root!=id && (page.details||page.include_removed){return Err(invalid())}
 let viewer=actor.identity.to_vec();channels::require_device(&tx,&id,&root,&viewer,&actor.device.to_vec(),1).await?;
 if page.details{channels::require_device(&tx,&id,&root,&viewer,&actor.device.to_vec(),1<<22).await?;}
 if page.include_removed{channels::require_device(&tx,&id,&root,&viewer,&actor.device.to_vec(),1<<31).await?;}
 let can_read_audit=if page.details {
  match channels::require_device(&tx,&root,&root,&viewer,&actor.device.to_vec(),1<<35).await {
   Ok(())=>true,Err(Error(axum::http::StatusCode::FORBIDDEN,_))=>false,Err(err)=>return Err(err),
  }
 }else{false};
 // Only an installed bot preparing addressed command offers needs a member's public device certificate.
 let bot_view=tx.query_one("SELECT EXISTS(SELECT 1 FROM bot_installations WHERE scope_id=$1 AND identity_id=$2 AND device_id=$3 AND active AND member_content AND (permissions & 3)=3)",&[&root,&viewer,&actor.device.to_vec()]).await.map_err(|_|unavailable())?.get::<_,bool>(0);
 let revision:i64=tx.query_one("SELECT revision FROM scopes WHERE id=$1",&[&root]).await.map_err(|_|unavailable())?.get(0);
 // Reuse the same authority checks as message access, including private
 // audiences, role overrides, bot admission and moderation restrictions.
 let allowed:Option<Vec<Vec<u8>>>=if root!=id {
  let mut visible=Vec::new();
  for member in tx.query("SELECT identity_id FROM memberships WHERE scope_id=$1",&[&root]).await.map_err(|_|unavailable())? {
   let identity:Vec<u8>=member.get(0);
   match channels::require(&tx,&id,&root,&identity,1).await {
    Ok(())=>visible.push(identity),Err(Error(axum::http::StatusCode::FORBIDDEN,_))=>{},Err(err)=>return Err(err),
   }
  }
  Some(visible)
 }else{None};
 // Only opted-in public profiles are included. Missing profiles stay explicitly
 // unknown; local account names and private profile ciphertext are not disclosed.
 let directory="WITH directory AS (SELECT scope_id,identity_id,joined_at,false AS removed,false AS banned FROM memberships WHERE scope_id=$1 UNION ALL SELECT x.scope_id,x.identity_id,NULL,true,x.banned FROM member_moderation x WHERE x.scope_id=$1 AND $3 AND NOT EXISTS(SELECT 1 FROM memberships m WHERE m.scope_id=x.scope_id AND m.identity_id=x.identity_id)), visible AS (SELECT m.* FROM directory m JOIN accounts a ON a.id=m.identity_id WHERE a.active AND ($4::bytea[] IS NULL OR m.identity_id=ANY($4)) AND NOT EXISTS(SELECT 1 FROM social_edges b WHERE b.kind='block' AND ((b.actor=$2 AND b.target=m.identity_id) OR (b.target=$2 AND b.actor=m.identity_id)))) ";
 let total:i64=tx.query_one(&format!("{directory}SELECT count(*) FROM visible"),&[&root,&viewer,&page.include_removed,&allowed]).await.map_err(|_|unavailable())?.get(0);
 let rows=tx.query(&format!("{directory}SELECT m.identity_id,p.revision,p.record,p.ed_signature,p.ml_signature,d.certificate,a.root_ed,a.root_ml,EXISTS(SELECT 1 FROM bot_identities b WHERE b.scope_id=m.scope_id AND b.identity_id=m.identity_id),m.removed,m.banned,(extract(epoch from m.joined_at)*1000)::bigint,a.registered_at_unix_ms FROM visible m JOIN accounts a ON a.id=m.identity_id LEFT JOIN profiles p ON p.identity_id=m.identity_id AND p.kind='profile.publish' AND p.listed LEFT JOIN devices d ON d.id=p.device_id WHERE m.identity_id>$5 ORDER BY m.identity_id LIMIT $6"),&[&root,&viewer,&page.include_removed,&allowed,&after,&(i64::from(page.limit)+1)]).await.map_err(|_|unavailable())?;
 let has_more=rows.len()>page.limit as usize;let mut items=Vec::new();
 for row in rows.iter().take(page.limit as usize){
  let identity:Vec<u8>=row.get(0);let identity=human_id("pid_",&identity.as_slice().try_into().map_err(|_|unavailable())?);
  let profile=if row.get::<_,Option<i64>>(1).is_some(){Some(profiles::envelope(row)?)}else{None};
  let mut item=json!({"identityId":identity,"isBot":row.get::<_,bool>(8),"profile":profile,"state":if row.get::<_,bool>(9){"removed"}else{"active"},"banned":row.get::<_,bool>(10)});
  if headers.get("x-pulchra-member-dates").is_some_and(|value|value=="1") && item["state"]=="active" {
   if let Some(registered)=row.get::<_,Option<i64>>(12){item["registeredAtUnixMs"]=json!(registered);}
  }
  let joined:Option<i64>=row.get(11);
  if joined.is_some(){item["joinedAtMs"]=json!(joined);}
  if page.details && item["state"]=="active" {
   let member:Vec<u8>=row.get(0);
   let activity=tx.query(include_str!("member_activity.sql"), &[&root,&member,&can_read_audit,&viewer]).await.map_err(|_|unavailable())?;
   let mut last=joined;
   for candidate in activity {
    let channel:Vec<u8>=candidate.get(0);
    let time:i64=candidate.get(1);
    if last.is_some_and(|prior|prior>=time){break}
    match channels::require_device(&tx,&channel,&root,&viewer,&actor.device.to_vec(),1).await {
     Ok(())=>{last=Some(time);break},
     Err(Error(axum::http::StatusCode::FORBIDDEN,_))=>continue,
     Err(err)=>return Err(err),
    }
   }
   item["lastActiveAtMs"]=json!(last);
   if item["isBot"]==true {
    item["managedBotRole"]=json!(tx.query_one("SELECT EXISTS(SELECT 1 FROM bot_installations WHERE scope_id=$1 AND identity_id=$2 AND active)",&[&root,&member]).await.map_err(|_|unavailable())?.get::<_,bool>(0));
   }
  }
  if bot_view && item["profile"].is_null() && item["state"]=="active" && item["isBot"]==false{
   let member:Vec<u8>=row.get(0);
   if let Some(device)=tx.query_opt("SELECT id FROM devices WHERE identity_id=$1 AND active ORDER BY id LIMIT 1",&[&member]).await.map_err(|_|unavailable())?{
    item["commandRecipient"]=crate::report_preparations::credentials(&tx,&member,&device.get(0)).await?;
   }
  }
  items.push(item);
 }
 let next=items.last().map(|v|v["identityId"].clone());tx.commit().await.map_err(|_|unavailable())?;
 Ok(Json(json!({"scopeId":scope,"communityRevision":revision.to_string(),"items":items,"next":next,"hasMore":has_more,"totalMatches":total})))
}

