use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,objects,conversations::{fixed,counter,fields,encrypted_message,forbidden,conflict}};
use pulchra_server::{wire::CborValue as V,security::{parse_id,human_id}};
use std::{collections::BTreeMap,sync::Arc};
use tokio_postgres::Transaction;
use axum::{Json,extract::{State,Path,Query,rejection::QueryRejection},http::{HeaderMap,StatusCode}};
use serde::Deserialize;
use serde_json::{Value,json};
use base64::{Engine,engine::general_purpose::STANDARD};
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{match kind{
    "message.reply"=>{fields(p,if p.contains_key(&2){3}else{2})?;fixed(&p[&0])?;encrypted_message(&p[&1])?;objects::attachment_ids(p.get(&2))?;},
    "message.react"=>{fields(p,5)?;fixed(&p[&0])?;fixed(&p[&1])?;counter(&p[&2])?;if !matches!(p[&3],V::Bool(_)){return Err(invalid());}encrypted_message(&p[&4])?;},
    "message.react-cleanup"=>{fields(p,if p.contains_key(&6){7}else{6})?;if let Some(n)=p.get(&6){if counter(n)?==0{return Err(invalid())}}fixed(&p[&0])?;fixed(&p[&1])?;fixed(&p[&4])?;if counter(&p[&2])?==0||!(1..=100).contains(&counter(&p[&3])?)||counter(&p[&5])?==0{return Err(invalid());}},
    "message.pin"=>{fields(p,3)?;fixed(&p[&0])?;counter(&p[&1])?;if !matches!(p[&2],V::Bool(_)){return Err(invalid());}},_=>return Err(invalid()),}Ok(())}
async fn live(tx:&Transaction<'_>,scope:&Vec<u8>,object:&Vec<u8>)->Result<(),Error>{let row=tx.query_opt("SELECT deleted FROM content_objects WHERE scope_id=$1 AND object_id=$2",&[scope,object]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;if row.get::<_,bool>(0){return Err(Error(StatusCode::GONE,"object_deleted"));}Ok(())}
pub async fn cleanup(tx:&Transaction<'_>,scope:&Vec<u8>,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
    let object=fixed(&p[&0])?;let tag=fixed(&p[&1])?;let expected=counter(&p[&3])?;let source=counter(&p[&5])?;live(tx,scope,&object).await?;
    if source>=sequence{return Err(invalid());}
    let row=tx.query_opt("SELECT r.actor,r.revision,e.record FROM reactions r JOIN events e ON e.scope_id=r.scope_id AND e.sequence=r.sequence WHERE r.scope_id=$1 AND r.object_id=$2 AND r.tag=$3 AND r.sequence=$4 AND r.active",&[scope,&object,&tag,&source]).await.map_err(|_|unavailable())?.ok_or_else(conflict)?;
    let actor:Vec<u8>=row.get(0);if row.get::<_,i64>(1)!=expected{return Err(conflict());}
    let raw:Vec<u8>=row.get::<_,Option<Vec<u8>>>(2).ok_or_else(conflict)?;
    let pulchra_server::wire::CborValue::Array(original)=pulchra_server::wire::decode(&raw,pulchra_server::wire::DecodeLimits::bounded(65536)).map_err(|_|unavailable())? else{return Err(unavailable());};
    if original.len()!=11||original[7]!=V::Text("message.react".into())||fixed(&original[5])?!=fixed(&p[&4])?{return Err(conflict());}
    // Only the public signer is in the tombstone. The real anonymous actor stays
    // in the existing private reaction row and is never copied into the event.
    let old:Vec<i64>=tx.query("SELECT sequence FROM reaction_events WHERE scope_id=$1 AND object_id=$2 AND actor=$3 AND tag=$4 ORDER BY sequence LIMIT 100",&[scope,&object,&actor,&tag]).await.map_err(|_|unavailable())?.iter().map(|r|r.get(0)).collect();
    tx.execute("UPDATE events SET original_digest=COALESCE(original_digest,sha256(record||ed_signature||ml_signature)),record=NULL,ed_signature=NULL,ml_signature=NULL,redacted_by=$3 WHERE scope_id=$1 AND(sequence=ANY($2) OR redacted_by=ANY($2) OR sequence IN(SELECT grant_sequence FROM object_grants WHERE scope_id=$1 AND source_sequence=ANY($2)))",&[scope,&old,&sequence]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM object_grants WHERE scope_id=$1 AND source_sequence=ANY($2)",&[scope,&old]).await.map_err(|_|unavailable())?;
    tx.execute("UPDATE reactions SET revision=$5,active=false,sequence=$6 WHERE scope_id=$1 AND object_id=$2 AND actor=$3 AND tag=$4",&[scope,&object,&actor,&tag,&(expected+1),&sequence]).await.map_err(|_|unavailable())?;
    tx.execute("INSERT INTO reaction_events VALUES($1,$2,$3,$4,$5)",&[scope,&object,&actor,&tag,&sequence]).await.map_err(|_|unavailable())?;
    tx.execute("INSERT INTO object_versions VALUES($1,$2,$3)",&[scope,&object,&sequence]).await.map_err(|_|unavailable())?;Ok(())
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,operation:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
    let object=fixed(&p[&0])?;live(tx,scope,&object).await?;
    if kind=="message.reply"{
        if &object==operation{return Err(invalid());}
        tx.execute("UPDATE content_objects SET parent_id=$3 WHERE scope_id=$1 AND object_id=$2",&[scope,operation,&object]).await.map_err(|_|unavailable())?;
        if let Some(ids)=objects::attachment_ids(p.get(&2))?{objects::attachments(tx,scope,root,operation,actor,device,sequence,&ids,false).await?;}return Ok(());
    }
    if kind=="message.pin"{
        let expected=counter(&p[&1])?;let V::Bool(active)=p[&2] else{return Err(invalid());};
        if tx.execute("UPDATE content_objects SET pinned=$3,pin_revision=pin_revision+1,pin_sequence=$4 WHERE scope_id=$1 AND object_id=$2 AND pin_revision=$5",&[scope,&object,&active,&sequence,&expected]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}return Ok(());
    }
    let tag=fixed(&p[&1])?;let expected=counter(&p[&2])?;let V::Bool(active)=p[&3] else{return Err(invalid());};
    let current=tx.query_opt("SELECT revision FROM reactions WHERE scope_id=$1 AND object_id=$2 AND actor=$3 AND tag=$4",&[scope,&object,actor,&tag]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,i64>(0)).unwrap_or(0);if current!=expected||(!active&&current==0){return Err(conflict());}
    if current>=100{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"reaction_revision_limit"));}
    if current==0{
        let count=tx.query_one("SELECT count(*),count(*) FILTER(WHERE actor=$3) FROM reactions WHERE scope_id=$1 AND object_id=$2",&[scope,&object,actor]).await.map_err(|_|unavailable())?;if count.get::<_,i64>(0)>=16384||count.get::<_,i64>(1)>=128{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"reaction_limit"));}
    }
    if !active{
        let old:Vec<i64>=tx.query("SELECT sequence FROM reaction_events WHERE scope_id=$1 AND object_id=$2 AND actor=$3 AND tag=$4 ORDER BY sequence LIMIT 100",&[scope,&object,actor,&tag]).await.map_err(|_|unavailable())?.iter().map(|r|r.get(0)).collect();
        tx.execute("UPDATE events SET original_digest=COALESCE(original_digest,sha256(record||ed_signature||ml_signature)),record=NULL,ed_signature=NULL,ml_signature=NULL,redacted_by=$3 WHERE scope_id=$1 AND(sequence=ANY($2) OR redacted_by=ANY($2) OR sequence IN(SELECT grant_sequence FROM object_grants WHERE scope_id=$1 AND source_sequence=ANY($2)))",&[scope,&old,&sequence]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM object_grants WHERE scope_id=$1 AND source_sequence=ANY($2)",&[scope,&old]).await.map_err(|_|unavailable())?;
    }
    tx.execute("INSERT INTO reactions VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(scope_id,object_id,actor,tag) DO UPDATE SET revision=$5,active=$6,sequence=$7",&[scope,&object,actor,&tag,&(current+1),&active,&sequence]).await.map_err(|_|unavailable())?;
    tx.execute("INSERT INTO reaction_events VALUES($1,$2,$3,$4,$5)",&[scope,&object,actor,&tag,&sequence]).await.map_err(|_|unavailable())?;
    tx.execute("INSERT INTO object_versions VALUES($1,$2,$3)",&[scope,&object,&sequence]).await.map_err(|_|unavailable())?;Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page{after:String,limit:u32}
pub async fn reactions(State(config):State<Arc<Config>>,headers:HeaderMap,Path((scope,object)):Path<(String,String)>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
    let Query(page)=query.map_err(|_|invalid())?;if !(1..=100).contains(&page.limit){return Err(invalid());}let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let object=parse_id("obj_",&object).map_err(|_|invalid())?.to_vec();let after=if page.after.is_empty(){vec![0;64]}else{auth::bytes(&page.after,Some(64))?};
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope,false).await?;channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;live(&tx,&scope,&object).await?;
    if !crate::direct::visible_object(&tx,&scope,&object,crate::direct::history_start(&tx,&scope,&actor.identity.to_vec()).await?).await?{return Err(forbidden())}
    if tx.query_opt("SELECT object_id FROM anonymous_identities WHERE scope_id=$1 AND object_id=$2",&[&scope,&object]).await.map_err(|_|unavailable())?.is_some(){
        if after[..32]!=[0;32]{return Err(invalid());}
        let rows=tx.query("SELECT tag,count(*) FILTER(WHERE active),COALESCE(max(revision) FILTER(WHERE actor=$3),0),COALESCE(bool_or(active) FILTER(WHERE actor=$3),false) FROM reactions WHERE scope_id=$1 AND object_id=$2 AND tag>$4 GROUP BY tag HAVING bool_or(active) OR COALESCE(max(revision) FILTER(WHERE actor=$3),0)>0 ORDER BY tag LIMIT $5",&[&scope,&object,&actor.identity.to_vec(),&after[32..].to_vec(),&i64::from(page.limit)]).await.map_err(|_|unavailable())?;
        let mut items=Vec::new();let mut next=None;for row in rows{let tag:Vec<u8>=row.get(0);let mut cursor=vec![0;32];cursor.extend_from_slice(&tag);next=Some(STANDARD.encode(cursor));items.push(json!({"tag":STANDARD.encode(tag),"count":row.get::<_,i64>(1).to_string(),"ownRevision":row.get::<_,i64>(2).to_string(),"ownActive":row.get::<_,bool>(3)}));}
        tx.commit().await.map_err(|_|unavailable())?;return Ok(Json(json!({"items":items,"next":next,"anonymous":true,"rescanOnChange":true})));
    }
    let rows=tx.query("SELECT e.record,e.ed_signature,e.ml_signature,r.actor,r.tag,r.revision,e.accepted_at_ms FROM reactions r JOIN events e ON e.scope_id=r.scope_id AND e.sequence=r.sequence WHERE r.scope_id=$1 AND r.object_id=$2 AND r.active AND(r.actor,r.tag)>($3,$4) ORDER BY r.actor,r.tag LIMIT $5",&[&scope,&object,&after[..32].to_vec(),&after[32..].to_vec(),&i64::from(page.limit)]).await.map_err(|_|unavailable())?;
    let mut items=Vec::new();let mut next=None;for row in rows{let identity:Vec<u8>=row.get(3);let tag:Vec<u8>=row.get(4);let mut cursor=identity.clone();cursor.extend_from_slice(&tag);next=Some(STANDARD.encode(cursor));let mut event=crate::history::envelope(&tx,&row).await?;event["acceptedAtMs"]=json!(row.get::<_,Option<i64>>(6).map(|n|n.to_string()));items.push(json!({"actor":human_id("pid_",&identity.as_slice().try_into().map_err(|_|unavailable())?),"tag":STANDARD.encode(tag),"revision":row.get::<_,i64>(5).to_string(),"event":event}));}
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":next,"rescanOnChange":true})))
}
pub async fn pins(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
    let Query(page)=query.map_err(|_|invalid())?;if !(1..=100).contains(&page.limit){return Err(invalid());}let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let after=if page.after.is_empty(){vec![0;32]}else{parse_id("obj_",&page.after).map_err(|_|invalid())?.to_vec()};
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope,false).await?;channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let start=crate::direct::history_start(&tx,&scope,&actor.identity.to_vec()).await?;
    let rows=tx.query("SELECT e.record,e.ed_signature,e.ml_signature,o.object_id,o.pin_revision FROM content_objects o JOIN events e ON e.scope_id=o.scope_id AND e.sequence=o.pin_sequence WHERE o.scope_id=$1 AND o.object_id>$2 AND o.pinned AND NOT o.deleted AND NOT EXISTS(SELECT 1 FROM object_versions v WHERE v.scope_id=o.scope_id AND v.object_id=o.object_id AND v.sequence<$4) AND NOT EXISTS(SELECT 1 FROM case_post_hides h WHERE h.scope_id=o.scope_id AND h.object_id=o.object_id) ORDER BY o.object_id LIMIT $3",&[&scope,&after,&i64::from(page.limit),&start]).await.map_err(|_|unavailable())?;let mut items=Vec::new();let mut next=None;
    for row in rows{let id:Vec<u8>=row.get(3);let id=human_id("obj_",&id.as_slice().try_into().map_err(|_|unavailable())?);next=Some(id.clone());items.push(json!({"objectId":id,"pinRevision":row.get::<_,i64>(4).to_string(),"event":crate::history::envelope(&tx,&row).await?}));}tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":next,"rescanOnChange":true})))
}
