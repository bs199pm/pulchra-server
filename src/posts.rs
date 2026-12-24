use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,social,conversations::{fields,package,fixed,forbidden,conflict}};
use pulchra_server::{wire::CborValue as V,security::{parse_id,human_id}};
use std::{collections::BTreeMap,sync::Arc};use tokio_postgres::Transaction;
use axum::{Json,extract::{State,Path,Query,rejection::QueryRejection},http::HeaderMap};use serde::Deserialize;use serde_json::{Value,json};
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{match kind{
 "post.create"=>{if p.get(&2)==Some(&V::Bool(true)){fields(p,3)?;}else{fields(p,2)?;}package(&p[&0])?;if !matches!(p[&1],V::Bool(_)){return Err(invalid());}},
 "post.share"=>{fields(p,1)?;fixed(&p[&0])?;},
 "post.audience"=>{fields(p,1)?;if !matches!(p[&0],V::Bool(_)){return Err(invalid());}},"post.join"=>fields(p,0)?,_=>return Err(invalid()),}Ok(())}
#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub struct DiscardUpload {scope_id:String}

pub async fn discard_upload(State(config):State<Arc<Config>>,headers:HeaderMap,Json(input):Json<DiscardUpload>)->Result<axum::http::StatusCode,Error>{
 let scope=parse_id("scope_",&input.scope_id).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 if !actor.scopes.contains(&1){return Err(forbidden())}
 // Publication and chunk writes take the same scope lock. Once discarded,
 // the tombstone fences a late reserve, commit or publish.
 let row=tx.query_opt("SELECT post_object IS NULL AND NOT deleted FROM scopes WHERE id=$1 AND kind='post' AND owner_identity=$2 FOR UPDATE",&[&scope,&actor.identity.to_vec()]).await.map_err(|_|unavailable())?;
 if let Some(row)=row{
  if row.get::<_,bool>(0){
   tx.execute("UPDATE scopes SET deleted=true WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?;
   tx.execute("UPDATE blob_references SET active=false WHERE active AND blob_id IN (SELECT id FROM blobs WHERE scope_id=$1)",&[&scope]).await.map_err(|_|unavailable())?;
   tx.execute("UPDATE blobs SET state='deleted',source_sequence=NULL WHERE scope_id=$1 AND NOT reclaimed",&[&scope]).await.map_err(|_|unavailable())?;
  }
 }
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(axum::http::StatusCode::NO_CONTENT)
}

pub async fn create(tx:&Transaction<'_>,scope:&Vec<u8>,p:&BTreeMap<u64,V>)->Result<(),Error>{let V::Bool(followers)=p[&1] else{return Err(invalid());};tx.execute("UPDATE scopes SET kind='post',followers_only=$2,is_story=$3 WHERE id=$1",&[scope,&followers,&p.contains_key(&2)]).await.map_err(|_|unavailable())?;Ok(())}
async fn policy(tx:&Transaction<'_>,owner:&Vec<u8>,actor:&Vec<u8>)->Result<(i16,i16,bool),Error>{social::policy_lock(tx,owner,false).await?;social::pair_lock(tx,actor,owner,false).await?;if social::blocked(tx,actor,owner).await?{return Err(forbidden());}let (posts,stories)=tx.query_opt("SELECT posts_permission,stories_permission FROM social_policies WHERE identity_id=$1",&[owner]).await.map_err(|_|unavailable())?.map(|r|(r.get::<_,i16>(0),r.get::<_,i16>(1))).unwrap_or((0,0));let follower=tx.query_opt("SELECT actor FROM social_edges WHERE actor=$1 AND target=$2 AND kind='follow' AND state='active'",&[actor,owner]).await.map_err(|_|unavailable())?.is_some();Ok((posts,stories,follower))}
pub async fn access(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>)->Result<(),Error>{let row=tx.query_opt("SELECT owner_identity,followers_only,is_story FROM scopes WHERE id=$1 AND (story_expires_at_ms IS NULL OR story_expires_at_ms>floor(extract(epoch FROM statement_timestamp())*1000)::bigint)",&[scope]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;let owner:Vec<u8>=row.get(0);if &owner==actor{return Ok(());}let (posts,stories,follower)=policy(tx,&owner,actor).await?;let permission=if row.get::<_,bool>(2){stories}else{posts};if permission==2||((permission==1||row.get::<_,bool>(1))&&!follower){return Err(forbidden());}Ok(())}
pub async fn operation_gate(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,kind:&str)->Result<(),Error>{let row=tx.query_one("SELECT kind,owner_identity FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;if row.get::<_,String>(0)=="post"&&matches!(kind,"message.append"|"blob.reserve"|"blob.commit"|"blob.reference")&&row.get::<_,Vec<u8>>(1)!=*actor{return Err(forbidden());}Ok(())}
pub async fn publish(tx:&Transaction<'_>,scope:&Vec<u8>,object:&Vec<u8>,sequence:i64,payload:&BTreeMap<u64,V>)->Result<(),Error>{let row=tx.query_one("SELECT kind,post_object,is_story FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;if row.get::<_,String>(0)!="post"{return Ok(());}if row.get::<_,Option<Vec<u8>>>(1).is_some(){return Err(conflict());}if row.get::<_,bool>(2) && crate::objects::attachment_ids(payload.get(&1))?.is_none_or(|ids|ids.len()!=1){return Err(invalid())}
 tx.execute("UPDATE scopes SET post_object=$2,story_expires_at_ms=CASE WHEN is_story THEN (SELECT accepted_at_ms+86400000 FROM events WHERE scope_id=$1 AND sequence=$3) END WHERE id=$1",&[scope,object,&sequence]).await.map_err(|_|unavailable())?;
 if row.get::<_,bool>(2) {
  tx.execute("SELECT pg_notify('pulchra_story_change',encode($1::bytea,'hex'))",&[scope]).await.map_err(|_|unavailable())?;
 }
 Ok(())}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub struct Page{after:String,limit:u32,#[serde(default,rename="operationId")]operation_id:Option<String>,#[serde(default="sort_default")]sort:String,#[serde(default="direction_default")]direction:String}
fn sort_default()->String{"curated".into()}
fn direction_default()->String{"asc".into()}
fn cursor(page:&Page)->Result<Option<(i32,i64,Vec<u8>)>,Error>{
 if !matches!(page.sort.as_str(),"curated"|"age"|"reactions")||!matches!(page.direction.as_str(),"asc"|"desc"){return Err(invalid())}
 if page.after.is_empty(){return Ok(None)}if page.after.len()>128{return Err(invalid())}
 let parts=page.after.split('.').collect::<Vec<_>>();if parts.len()!=5||parts[0]!=page.sort||parts[1]!=page.direction{return Err(invalid())}
 let priority=parts[2].parse::<i32>().map_err(|_|invalid())?;let metric=parts[3].parse::<i64>().map_err(|_|invalid())?;
 if !(0..=1).contains(&priority)||metric<0||priority.to_string()!=parts[2]||metric.to_string()!=parts[3]{return Err(invalid())}
 Ok(Some((priority,metric,parse_id("scope_",parts[4]).map_err(|_|invalid())?.to_vec())))
}
pub async fn list(State(config):State<Arc<Config>>,headers:HeaderMap,Path(identity):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
 let Query(page)=query.map_err(|_|invalid())?;if !(1..=100).contains(&page.limit){return Err(invalid())}let cursor=cursor(&page)?;let object=page.operation_id.as_ref().map(|id|parse_id("op_",id).map(|v|v.to_vec()).map_err(|_|invalid())).transpose()?;if object.is_some()&&!page.after.is_empty(){return Err(invalid())}
 let owner=parse_id("pid_",&identity).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let viewer=actor.identity.to_vec();let own=viewer==owner;
 social::policy_lock(&tx,&owner,false).await?;social::pair_lock(&tx,&viewer,&owner,false).await?;if crate::bots::is_bot(&tx,&owner).await? || social::blocked(&tx,&viewer,&owner).await?{tx.commit().await.map_err(|_|unavailable())?;return Ok(Json(json!({"items":[],"next":null,"rescanOnChange":true})))}let (permission,stories,follower)=policy(&tx,&owner,&viewer).await?;
 let metric=match page.sort.as_str(){"age"=>"COALESCE(e.accepted_at_ms,0)","reactions"=>"(SELECT count(*) FROM reactions r WHERE r.scope_id=s.id AND r.object_id=s.post_object AND r.active)",_=>"COALESCE(s.post_position,9223372036854775807-COALESCE(e.accepted_at_ms,0))"};
 let priority=if page.sort=="curated"{"CASE WHEN o.pinned THEN 0 ELSE 1 END"}else{"0"};
 let (comparison,direction)=if page.direction=="asc"{(">","ASC")}else{("<","DESC")};
 // Only fixed SQL fragments selected above are interpolated. Cursor values remain parameters.
 let sql=format!("WITH visible AS (SELECT s.id,s.post_object,s.revision,s.key_epoch,s.followers_only,s.post_position,o.pinned,{metric} AS metric,{priority} AS priority,s.is_story FROM scopes s JOIN content_objects o ON o.scope_id=s.id AND o.object_id=s.post_object JOIN events e ON e.scope_id=s.id AND e.sequence=(SELECT min(v.sequence) FROM object_versions v WHERE v.scope_id=s.id AND v.object_id=s.post_object) WHERE s.owner_identity=$1 AND (NOT s.is_story OR ($10::bytea IS NOT NULL AND s.story_expires_at_ms>floor(extract(epoch FROM statement_timestamp())*1000)::bigint)) AND ($10::bytea IS NULL OR s.post_object=$10) AND s.kind='post' AND NOT s.deleted AND NOT o.deleted AND($2 OR((CASE WHEN s.is_story THEN $11::smallint ELSE $3::smallint END)<>2 AND (((CASE WHEN s.is_story THEN $11::smallint ELSE $3::smallint END)<>1 AND NOT s.followers_only)OR $4)))) SELECT * FROM visible WHERE $5 OR priority>$6 OR(priority=$6 AND (metric,id){comparison}($7,$8)) ORDER BY priority,metric {direction},id {direction} LIMIT $9");
 let (priority,metric,after)=cursor.clone().unwrap_or((0,0,vec![0;32]));
 let rows=tx.query(&sql,&[&owner,&own,&permission,&follower,&cursor.is_none(),&priority,&metric,&after,&i64::from(page.limit),&object,&stories]).await.map_err(|_|unavailable())?;
 let mut items=Vec::new();let mut next=None;
 for r in rows{let scope:Vec<u8>=r.get(0);let object:Vec<u8>=r.get(1);let scope=human_id("scope_",&scope.as_slice().try_into().map_err(|_|unavailable())?);let metric=r.get::<_,i64>(7);let priority=r.get::<_,i32>(8);
  let key=format!("{}.{}.{priority}.{metric}.{scope}",page.sort,page.direction);next=Some(key.clone());items.push(json!({"scopeId":scope,"objectId":human_id("obj_",&object.as_slice().try_into().map_err(|_|unavailable())?),"revision":r.get::<_,i64>(2).to_string(),"keyEpoch":r.get::<_,i64>(3).to_string(),"followersOnly":r.get::<_,bool>(4),"position":r.get::<_,Option<i64>>(5),"pinned":r.get::<_,bool>(6),"orderKey":key}));
  if r.get::<_,bool>(9){items.last_mut().ok_or_else(unavailable)?["story"]=json!(true);}
 }
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":next,"rescanOnChange":true})))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields,rename_all="camelCase")]pub struct Order{scope_ids:Vec<String>}
pub async fn order(State(config):State<Arc<Config>>,headers:HeaderMap,Json(input):Json<Order>)->Result<Json<Value>,Error>{
 if input.scope_ids.len()>512{return Err(invalid())}let ids=input.scope_ids.iter().map(|id|parse_id("scope_",id).map(|v|v.to_vec()).map_err(|_|invalid())).collect::<Result<Vec<_>,_>>()?;
 if ids.iter().collect::<std::collections::BTreeSet<_>>().len()!=ids.len(){return Err(invalid())}
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;if !actor.scopes.contains(&2){return Err(forbidden())}
 let owner=actor.identity.to_vec();social::policy_lock(&tx,&owner,true).await?;
 let rows=tx.query("SELECT s.id FROM scopes s JOIN content_objects o ON o.scope_id=s.id AND o.object_id=s.post_object WHERE s.owner_identity=$1 AND s.kind='post' AND NOT s.deleted AND NOT o.deleted AND NOT s.is_story AND s.id=ANY($2) FOR UPDATE OF s",&[&owner,&ids]).await.map_err(|_|unavailable())?;
 if rows.len()!=ids.len(){return Err(forbidden())}
 tx.execute("UPDATE scopes SET post_position=NULL WHERE owner_identity=$1 AND kind='post' AND post_position IS NOT NULL",&[&owner]).await.map_err(|_|unavailable())?;
 for (position,id) in ids.iter().enumerate(){tx.execute("UPDATE scopes SET post_position=$2 WHERE id=$1",&[id,&(position as i64)]).await.map_err(|_|unavailable())?;}
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"scopeIds":input.scope_ids})))
}

async fn post_object(tx:&Transaction<'_>,scope:&Vec<u8>,require_sharing:bool)->Result<(Vec<u8>,bool),Error>{let row=tx.query_one("SELECT owner_identity,post_object,kind,is_story FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;if row.get::<_,String>(2)!="post"{return Err(invalid());}let owner:Vec<u8>=row.get(0);social::policy_lock(tx,&owner,false).await?;let enabled=tx.query_opt("SELECT post_sharing FROM social_policies WHERE identity_id=$1",&[&owner]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,bool>(0)).unwrap_or(true);let enabled=enabled&&!row.get::<_,bool>(3);if require_sharing&&!enabled{return Err(forbidden());}let object=row.get::<_,Option<Vec<u8>>>(1).ok_or_else(forbidden)?;let live=tx.query_opt("SELECT object_id FROM content_objects WHERE scope_id=$1 AND object_id=$2 AND NOT deleted",&[scope,&object]).await.map_err(|_|unavailable())?;if live.is_none(){return Err(forbidden());}Ok((object,enabled))}
pub async fn share(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,p:&BTreeMap<u64,V>)->Result<(),Error>{post_object(tx,scope,true).await?;let receipt=fixed(&p[&0])?;if tx.query_opt("SELECT receipt FROM post_shares WHERE scope_id=$1 AND actor=$2 AND receipt=$3",&[scope,actor,&receipt]).await.map_err(|_|unavailable())?.is_none(){let count:i64=tx.query_one("SELECT count(*) FROM post_shares WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);if count>=65536{return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"post_share_limit"));}tx.execute("INSERT INTO post_shares VALUES($1,$2,$3)",&[scope,actor,&receipt]).await.map_err(|_|unavailable())?;}Ok(())}
pub async fn embed(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{read_post(config,headers,scope,true).await}
pub async fn read(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{read_post(config,headers,scope,false).await}
async fn read_post(config:Arc<Config>,headers:HeaderMap,scope:String,require_sharing:bool)->Result<Json<Value>,Error>{let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let root=crate::channels::lock(&tx,&scope,false).await?;if !public_copy_ready(&tx,&scope,&actor.identity.to_vec(),None).await?{crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;}let (object,sharing_enabled)=post_object(&tx,&scope,require_sharing).await?;if tx.query_opt("SELECT 1 FROM case_post_hides WHERE scope_id=$1 AND object_id=$2 LIMIT 1",&[&scope,&object]).await.map_err(|_|unavailable())?.is_some(){return Err(forbidden())}
 let row=tx.query_one("SELECT e.record,e.ed_signature,e.ml_signature,e.accepted_at_ms FROM content_objects o JOIN events e ON e.scope_id=o.scope_id AND e.sequence=o.current_sequence WHERE o.scope_id=$1 AND o.object_id=$2",&[&scope,&object]).await.map_err(|_|unavailable())?;let count:i64=tx.query_one("SELECT count(*) FROM post_shares WHERE scope_id=$1",&[&scope]).await.map_err(|_|unavailable())?.get(0);let event=crate::history::envelope(&tx,&row).await?;let mut result=json!({"objectId":human_id("obj_",&object.as_slice().try_into().map_err(|_|unavailable())?),"shareCount":count.to_string(),"event":event});
 if !require_sharing{let reactions:i64=tx.query_one("SELECT count(*) FROM reactions WHERE scope_id=$1 AND object_id=$2 AND active",&[&scope,&object]).await.map_err(|_|unavailable())?.get(0);result["viewCount"]=json!(view_count(&tx,&scope,&actor.identity.to_vec()).await?);result["reactionCount"]=json!(reactions.to_string());result["sharingEnabled"]=json!(sharing_enabled);result["updatedAtMs"]=json!(row.get::<_,Option<i64>>(3).map(|n|n.to_string()));}
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}

async fn view_count(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>)->Result<Option<u64>,Error>{
 let row=tx.query_one("SELECT s.owner_identity,COALESCE(p.post_view_counts_public,false) FROM scopes s LEFT JOIN social_policies p ON p.identity_id=s.owner_identity WHERE s.id=$1",&[scope]).await.map_err(|_|unavailable())?;
 if row.get::<_,Vec<u8>>(0)!=*actor&&!row.get::<_,bool>(1){return Ok(None)}
 let total:String=tx.query_one("SELECT COALESCE(sum(views),0)::text FROM post_views WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);
 let total=total.parse::<u64>().map_err(|_|unavailable())?;if total>9_007_199_254_740_991{return Err(unavailable())}Ok(Some(total))
}
pub async fn view(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
 let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;let root=crate::channels::lock(&tx,&scope,true).await?;let identity=actor.identity.to_vec();
 if !public_copy_ready(&tx,&scope,&identity,None).await?{crate::channels::require_device(&tx,&scope,&root,&identity,&actor.device.to_vec(),1).await?;}post_object(&tx,&scope,false).await?;
 let owner:Vec<u8>=tx.query_one("SELECT owner_identity FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get(0);let mut last=None;
 if owner!=identity{
  let now=auth::now()?;let prior=tx.query_opt("SELECT last_incremented_at FROM post_views WHERE scope_id=$1 AND actor=$2",&[&scope,&identity]).await.map_err(|_|unavailable())?;last=prior.as_ref().map(|r|r.get::<_,i64>(0));
  if last.is_none_or(|value|now.saturating_sub(value)>=86400){
   if prior.is_none(){let count:i64=tx.query_one("SELECT count(*) FROM post_views WHERE scope_id=$1",&[&scope]).await.map_err(|_|unavailable())?.get(0);if count>=65536{return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"post_view_limit"))}}
   tx.execute("INSERT INTO post_views VALUES($1,$2,$3,1) ON CONFLICT(scope_id,actor) DO UPDATE SET last_incremented_at=$3,views=post_views.views+1",&[&scope,&identity,&now]).await.map_err(|_|unavailable())?;last=Some(now);
  }
 }
 let count=view_count(&tx,&scope,&identity).await?;tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"viewCount":count,"lastIncrementedAt":last})))
}

// Discovery metadata only. Every embed/content read still authorizes its source scope.
#[derive(Deserialize)]#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct FeedPage{scope:String,#[serde(default)]after:String,#[serde(default)]operation_id:Option<String>}
pub async fn feed(State(config):State<Arc<Config>>,headers:HeaderMap,Json(input):Json<FeedPage>)->Result<Json<Value>,Error>{
 // Only these fixed SQL fragments may enter the query. The cursor pairs the
 // selected metric with the post ID, including when multiple posts tie.
 let (metric,comparison,direction)=match input.scope.as_str(){
  "stories"|"following"|"global"=>("e.accepted_at_ms","<","DESC"),
  "following-oldest"|"global-oldest"=>("e.accepted_at_ms",">","ASC"),
  "following-most-reactions"|"global-most-reactions"=>("(SELECT count(*) FROM reactions r WHERE r.scope_id=s.id AND r.object_id=s.post_object AND r.active)","<","DESC"),
  _=>return Err(invalid()),
 };
 let cursor=if input.after.is_empty(){None}else{let (time,id)=input.after.split_once('#').ok_or_else(invalid)?;if time.len()!=20||!time.bytes().all(|b|b.is_ascii_digit()){return Err(invalid())}Some((time.parse::<i64>().map_err(|_|invalid())?,parse_id("op_",id).map_err(|_|invalid())?.to_vec()))};
 let object=input.operation_id.as_ref().map(|id|parse_id("op_",id).map(|v|v.to_vec()).map_err(|_|invalid())).transpose()?;
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;let identity=actor.identity.to_vec();let (time,after)=cursor.clone().unwrap_or((0,vec![0;32]));
 let query=format!("SELECT * FROM (SELECT s.id,s.owner_identity,s.post_object,{metric} AS feed_metric FROM scopes s JOIN content_objects o ON o.scope_id=s.id AND o.object_id=s.post_object JOIN events e ON e.scope_id=s.id AND e.sequence=(SELECT min(v.sequence) FROM object_versions v WHERE v.scope_id=s.id AND v.object_id=s.post_object) JOIN profiles p ON p.identity_id=s.owner_identity AND p.kind='profile.publish' LEFT JOIN social_policies policy ON policy.identity_id=s.owner_identity WHERE s.kind='post' AND NOT s.deleted AND NOT o.deleted AND s.is_story=$7 AND (NOT s.is_story OR s.story_expires_at_ms>floor(extract(epoch FROM statement_timestamp())*1000)::bigint) AND e.accepted_at_ms IS NOT NULL AND($5::bytea IS NULL OR s.post_object=$5) AND(s.owner_identity=$1 OR(NOT EXISTS(SELECT 1 FROM social_edges b WHERE b.kind='block' AND b.state='active' AND((b.actor=$1 AND b.target=s.owner_identity)OR(b.target=$1 AND b.actor=s.owner_identity))) AND COALESCE(CASE WHEN s.is_story THEN policy.stories_permission ELSE policy.posts_permission END,0)<>2 AND((NOT s.followers_only AND COALESCE(CASE WHEN s.is_story THEN policy.stories_permission ELSE policy.posts_permission END,0)=0)OR EXISTS(SELECT 1 FROM social_edges f WHERE f.actor=$1 AND f.target=s.owner_identity AND f.kind='follow' AND f.state='active')))) AND(($7 AND s.owner_identity=$1) OR ($6 AND p.listed)OR EXISTS(SELECT 1 FROM social_edges f WHERE f.actor=$1 AND f.target=s.owner_identity AND f.kind='follow' AND f.state='active')) ) eligible WHERE ($2 OR (feed_metric,post_object) {comparison} ($3,$4)) ORDER BY feed_metric {direction},post_object {direction} LIMIT 4");
 let rows=tx.query(&query,&[&identity,&cursor.is_none(),&time,&after,&object,&(input.scope.starts_with("global") || input.scope=="stories"),&(input.scope=="stories")]).await.map_err(|_|unavailable())?;
 let mut scopes=rows.iter().map(|row|row.get::<_,Vec<u8>>(0)).collect::<Vec<_>>();scopes.sort();for scope in scopes{crate::channels::lock(&tx,&scope,false).await?;access(&tx,&scope,&identity).await?;}
 let mut items=Vec::new();let mut next=None;
 for row in rows{let owner:Vec<u8>=row.get(1);let object:Vec<u8>=row.get(2);let time:i64=row.get(3);if time<0{return Err(unavailable())}let operation=human_id("op_",&object.as_slice().try_into().map_err(|_|unavailable())?);let sort_key=format!("{time:020}#{operation}");next=Some(sort_key.clone());items.push(json!({"identityId":human_id("pid_",&owner.as_slice().try_into().map_err(|_|unavailable())?),"operationId":operation,"sortKey":sort_key}));}
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":next})))
}

// Publication is bound to the current signed version. Editing the object
// invalidates its previous public copy without an asynchronous cleanup task.
async fn public_version(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>)->Result<Option<(Vec<u8>,Vec<u8>,i64)>,Error>{
    crate::channels::lock(tx,scope,false).await?;
    let row=tx.query_opt("SELECT s.owner_identity,o.object_id,o.current_sequence,s.is_story FROM scopes s JOIN content_objects o ON o.scope_id=s.id AND o.object_id=s.post_object WHERE s.id=$1 AND s.kind='post' AND NOT s.deleted AND (NOT s.is_story OR s.story_expires_at_ms>floor(extract(epoch FROM statement_timestamp())*1000)::bigint) AND NOT s.followers_only AND NOT o.deleted AND EXISTS(SELECT 1 FROM accounts a WHERE a.id=s.owner_identity AND a.active) AND NOT EXISTS(SELECT 1 FROM case_post_hides h WHERE h.scope_id=s.id AND h.object_id=o.object_id)",&[scope]).await.map_err(|_|unavailable())?;
    let Some(row)=row else{return Ok(None)};
    let owner:Vec<u8>=row.get(0);
    if row.get::<_,bool>(3){
        access(tx,scope,actor).await?;
    }else if policy(tx,&owner,actor).await?.0!=0{return Ok(None)}
    Ok(Some((owner,row.get(1),row.get(2))))
}

pub async fn public_copy(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let mut c=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=c.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?.identity.to_vec();
    let Some((owner,object,sequence))=public_version(&tx,&scope,&actor).await? else{return Ok(Json(Value::Null))};
    let row=tx.query_one("SELECT CASE WHEN public_post_sequence=current_sequence THEN public_post_copy END FROM content_objects WHERE scope_id=$1 AND object_id=$2",&[&scope,&object]).await.map_err(|_|unavailable())?;
    let bytes:Option<Vec<u8>>=row.get(0);
    let copy:Option<Value>=bytes.as_deref().map(serde_json::from_slice).transpose().map_err(|_|unavailable())?;
    Ok(Json(json!({"sequence":sequence.to_string(),"ready":copy.is_some(),"copy":if actor==owner{None}else{copy}})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicCopy{sequence:String,copy:Value}
pub async fn store_public_copy(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,Json(input):Json<PublicCopy>)->Result<Json<Value>,Error>{
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let bytes=serde_json::to_vec(&input.copy).map_err(|_|invalid())?;
    if bytes.len()>256*1024{return Err(invalid())}
    let mut c=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=c.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?.identity.to_vec();
    let (owner,object,sequence)=public_version(&tx,&scope,&actor).await?.ok_or_else(forbidden)?;
    if owner!=actor{return Err(forbidden())}
    if sequence.to_string()!=input.sequence{return Err(conflict())}
    if tx.execute("UPDATE content_objects SET public_post_sequence=$3,public_post_copy=$4 WHERE scope_id=$1 AND object_id=$2 AND current_sequence=$3",&[&scope,&object,&sequence,&bytes]).await.map_err(|_|unavailable())?!=1{return Err(conflict())}
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!(true)))
}
pub async fn public_copy_ready(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,file:Option<&str>)->Result<bool,Error>{
    let Some((_,object,sequence))=public_version(tx,scope,actor).await? else{return Ok(false)};
    let row=tx.query_opt("SELECT CASE WHEN $4::boolean THEN public_post_copy END FROM content_objects WHERE scope_id=$1 AND object_id=$2 AND public_post_sequence=$3",&[scope,&object,&sequence,&file.is_some()]).await.map_err(|_|unavailable())?;
    let Some(row)=row else{return Ok(false)};
    if let Some(file)=file{
        let copy:Value=serde_json::from_slice(&row.get::<_,Vec<u8>>(0)).map_err(|_|unavailable())?;
        return Ok(copy["body"]["files"].get(file).is_some())
    }
    Ok(true)
}
