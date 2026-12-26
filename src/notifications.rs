//! Recipient ordered notification references. Private content stays in encrypted sources.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage};
use axum::{Json,extract::{State,Query,rejection::QueryRejection},http::HeaderMap};
use serde::Deserialize;
use serde_json::{Value,json};
use std::sync::Arc;
use tokio_postgres::Transaction;
use base64::{Engine,engine::general_purpose::STANDARD};

pub async fn record(tx:&Transaction<'_>,recipient:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,operation:&Vec<u8>,kind:&str)->Result<(),Error>{
 // Updating this row serializes sequence allocation and commit for this recipient.
 let sequence:i64=tx.query_one("INSERT INTO notification_sequences VALUES($1,1) ON CONFLICT(identity_id) DO UPDATE SET sequence=notification_sequences.sequence+1 RETURNING sequence",&[recipient]).await.map_err(|_|unavailable())?.get(0);
 tx.execute("INSERT INTO account_notifications VALUES($1,$2,$3,$4,$5,$6,(extract(epoch FROM clock_timestamp())*1000)::bigint)",&[recipient,&sequence,actor,device,operation,&kind]).await.map_err(|_|unavailable())?;
 Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page{#[serde(default)]joins:bool,#[serde(default)]dm:bool,#[serde(default)]removals:bool,#[serde(default)]approvals:bool,before:Option<String>,limit:u32}
pub async fn list(State(config):State<Arc<Config>>,headers:HeaderMap,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
 let Query(page)=query.map_err(|_|invalid())?;
 if !(1..=4).contains(&page.limit){return Err(invalid())}
 let before=match page.before{None=>i64::MAX,Some(v)=>{let n=v.parse::<i64>().map_err(|_|invalid())?;if n<=0||n.to_string()!=v{return Err(invalid())}n}};
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let viewer=auth::authenticate(&tx,&config,&headers).await?;let recipient=viewer.identity.to_vec();
 let rows=tx.query(
  "SELECT n.sequence,n.kind,n.occurred_at_ms,COALESCE(j.record,e.record,inv.record),
          COALESCE(j.ed_signature,e.ed_signature,inv.ed_signature),COALESCE(j.ml_signature,e.ml_signature,inv.ml_signature),
          d.certificate,a.root_ed,a.root_ml,
          EXISTS(SELECT 1 FROM social_edges f WHERE f.actor=n.actor AND f.target=n.recipient AND f.kind='follow' AND f.state='pending')
   FROM account_notifications n
   JOIN accounts a ON a.id=n.actor AND a.active
   JOIN devices d ON d.id=n.device AND d.active
   LEFT JOIN social_events e ON n.kind IN ('follow','follow_request') AND (e.actor,e.device,e.operation)=(n.actor,n.device,n.operation)
   LEFT JOIN join_requests j ON n.kind='community_join_request' AND (j.identity_id,j.device_id,j.operation_id)=(n.actor,n.device,n.operation)
   LEFT JOIN scopes s ON s.id=j.scope_id AND s.owner_identity=n.recipient AND NOT s.deleted
   LEFT JOIN invitations i ON i.scope_id=j.scope_id AND i.verifier=j.verifier
   LEFT JOIN operation_receipts r ON (($5 AND n.kind='dm_request') OR ($6 AND n.kind='community_removed') OR ($7 AND n.kind='community_join_approved')) AND (r.identity_id,r.device_id,r.operation_id)=(n.actor,n.device,n.operation)
   LEFT JOIN memberships m ON n.kind='dm_request' AND (m.scope_id,m.identity_id,m.admitted_sequence)=(r.scope_id,n.recipient,r.sequence) AND NOT m.accepted AND m.ignored_at IS NULL
   LEFT JOIN scopes chat ON chat.id=m.scope_id AND NOT chat.deleted
   LEFT JOIN events inv ON inv.scope_id=r.scope_id AND inv.sequence=r.sequence AND (chat.id IS NOT NULL OR n.kind IN ('community_removed','community_join_approved'))
   WHERE n.recipient=$1 AND n.sequence<$2
     AND (inv.record IS NOT NULL OR e.operation IS NOT NULL OR ($4 AND s.id IS NOT NULL AND j.status='pending'
          AND NOT i.removed AND NOT i.revoked AND (i.expires IS NULL OR i.expires>extract(epoch FROM now()))))
     AND (n.kind='community_removed' OR NOT EXISTS(SELECT 1 FROM social_edges b WHERE b.kind='block'
          AND ((b.actor=n.actor AND b.target=$1) OR (b.actor=$1 AND b.target=n.actor))))
   ORDER BY n.sequence DESC LIMIT $3",
  &[&recipient,&before,&i64::from(page.limit+1),&page.joins,&page.dm,&page.removals,&page.approvals]
 ).await.map_err(|_|unavailable())?;
 let more=rows.len()>page.limit as usize;let mut items=Vec::new();
 for row in rows.iter().take(page.limit as usize){
  items.push(json!({"id":row.get::<_,i64>(0).to_string(),"kind":row.get::<_,String>(1),"occurredAtUnixMs":row.get::<_,i64>(2),"pending":row.get::<_,bool>(9),"source":{"record":STANDARD.encode(row.get::<_,Vec<u8>>(3)),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(4)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(5)),"certificate":STANDARD.encode(row.get::<_,Vec<u8>>(6)),"rootEd":STANDARD.encode(row.get::<_,Vec<u8>>(7)),"rootMl":STANDARD.encode(row.get::<_,Vec<u8>>(8))}}));
 }
 let next=if more{items.last().map(|v|v["id"].clone())}else{None};
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":next})))
}
