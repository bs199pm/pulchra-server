//! Notification transport contains only authorized opaque scope positions.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels};
use pulchra_server::security::{parse_id,human_id};use std::sync::Arc;
use axum::{Json,extract::{State,Query,rejection::QueryRejection},http::{HeaderMap,StatusCode}};use serde::Deserialize;use serde_json::{Value,json};
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub struct Page{after:String,limit:u32}
pub async fn heads(State(config):State<Arc<Config>>,headers:HeaderMap,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{let Query(page)=query.map_err(|_|invalid())?;if !(1..=100).contains(&page.limit){return Err(invalid());}let after=if page.after.is_empty(){vec![0;32]}else{parse_id("sync_",&page.after).map_err(|_|invalid())?.to_vec()};let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 // Shared channels inherit a single subscription. Keep scan positions opaque
 // even when a later permission check skips the last channel on a page.
 let rows=tx.query(concat!("SELECT scope_id,sync_cursor FROM (
    SELECT scope_id,sync_cursor FROM history_requests WHERE device_id=$1
    UNION ALL
    SELECT s.id,sha256(h.sync_cursor || s.id)
      FROM history_requests h JOIN scopes s ON s.parent_id=h.scope_id
      WHERE h.device_id=$1 AND s.kind='community' AND NOT s.deleted AND NOT s.mls_group
        AND ((s.community_channel_key IS NOT NULL AND NOT s.private)
          OR ",storage::private_admission!("$1"),")
 ) discovered WHERE sync_cursor>$2 ORDER BY sync_cursor LIMIT $3"),&[&actor.device.to_vec(),&after,&i64::from(page.limit)]).await.map_err(|_|unavailable())?;let has_more=rows.len()==page.limit as usize;let mut items=Vec::new();let mut next=None;
 for row in rows{let scope:Vec<u8>=row.get(0);let cursor:Vec<u8>=row.get(1);next=Some(human_id("sync_",&cursor.as_slice().try_into().map_err(|_|unavailable())?));let root=match channels::lock(&tx,&scope,false).await{Ok(root)=>root,Err(e) if e.0==StatusCode::FORBIDDEN||e.0==StatusCode::GONE=>continue,Err(e)=>return Err(e)};match crate::reports::sync_summary(&tx,&scope,&actor.identity.to_vec(),&actor.device.to_vec()).await{Ok(Some(summary))=>{items.push(summary);continue;},Ok(None)=>{},Err(e) if e.0==StatusCode::FORBIDDEN||e.0==StatusCode::GONE=>continue,Err(e)=>return Err(e)};match channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await{Ok(())=>{},Err(e) if e.0==StatusCode::FORBIDDEN||e.0==StatusCode::GONE=>continue,Err(e)=>return Err(e)};
 let state=tx.query_one(concat!("SELECT committed_sequence,revision,
    CASE WHEN s.mls_source IS NOT NULL THEN (SELECT key_epoch FROM scopes WHERE id=s.mls_source) WHEN s.community_channel_key IS NOT NULL AND NOT s.private THEN (SELECT key_epoch FROM scopes WHERE id=s.parent_id) ELSE key_epoch END,
    kind,CASE WHEN s.community_channel_key IS NOT NULL AND NOT s.private THEN ",crate::storage::shared_admission!("$2"),"
    ELSE ",crate::storage::epoch_package!("$2","s.key_epoch")," OR ",crate::storage::private_admission!("$2")," END FROM scopes s WHERE id=$1"),&[&scope,&actor.device.to_vec()]).await.map_err(|_|unavailable())?;items.push(json!({"scopeId":human_id("scope_",&scope.as_slice().try_into().map_err(|_|unavailable())?),"head":state.get::<_,i64>(0).to_string(),"revision":state.get::<_,i64>(1).to_string(),"keyEpoch":state.get::<_,i64>(2).to_string(),"kind":state.get::<_,String>(3),"keyStatus":if state.get::<_,bool>(4){"package_available"}else{"pending_client_grant"}}));
 }tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":next,"hasMore":has_more,"rescanOnChange":true})))
}
