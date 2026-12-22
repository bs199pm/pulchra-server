//! Indexed object revisions and explicit signed tombstones; no body decryption.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,conversations::{fixed,counter,fields,encrypted_message,forbidden,conflict}};
use pulchra_server::{wire::CborValue as V,security::{parse_id,human_id}};
use tokio_postgres::Transaction;
use std::{collections::{BTreeMap,BTreeSet},sync::Arc};
use axum::{Json,extract::{State,Path},http::{HeaderMap,StatusCode}};
use serde_json::{Value,json};
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
    fields(p,if kind=="message.edit"{if p.contains_key(&3){4}else{3}}else if p.contains_key(&3){4}else if p.contains_key(&2){3}else{2})?;
    fixed(&p[&0])?;if counter(&p[&1])?==0{return Err(invalid());}
    if kind=="message.edit"{encrypted_message(&p[&2])?;attachment_ids(p.get(&3))?;}
    else if let Some(revision)=p.get(&2){if counter(revision)?==0{return Err(invalid());}}
    if kind=="message.delete"{if let Some(policy)=p.get(&3){if counter(policy)?==0{return Err(invalid())}}}
    Ok(())
}
/// Cleanup reuses signed deletion with an expected community revision. Current
/// rights are checked before receipt replay as well as the first commit.
pub async fn cleanup_authorize(tx:&Transaction<'_>,root:&Vec<u8>,scope:&Vec<u8>,actor:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,retried:bool)->Result<(),Error>{
    let Some(expected)=p.get(&2) else{return Ok(())};
    let row=tx.query_one("SELECT kind,revision FROM scopes WHERE id=$1",&[root]).await.map_err(|_|unavailable())?;
    if row.get::<_,String>(0)!="community"{return Err(forbidden())}
    let required=crate::permissions::ADMIN|(1<<37);
    let (bits,_)=crate::permissions::effective(tx,root,actor).await?;
    if bits&required!=required{return Err(forbidden())}
    if !retried&&counter(expected)?!=row.get::<_,i64>(1){return Err(conflict())}
    if let Some(policy)=p.get(&if kind=="message.react-cleanup"{6}else{3}){
        let row=tx.query_one("SELECT retention_days,retention_sequence FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;
        if row.get::<_,Option<i32>>(0).is_none()||row.get::<_,Option<i64>>(1)!=Some(counter(policy)?){return Err(conflict())}
    }Ok(())
}
pub async fn register(tx:&Transaction<'_>,scope:&Vec<u8>,object:&Vec<u8>,author:&Vec<u8>,sequence:i64)->Result<(),Error>{
    if tx.execute("INSERT INTO content_objects(scope_id,object_id,author,current_sequence) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",&[scope,object,author,&sequence]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
    tx.execute("INSERT INTO object_versions VALUES($1,$2,$3)",&[scope,object,&sequence]).await.map_err(|_|unavailable())?;Ok(())
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
    let object=fixed(&p[&0])?;let expected=counter(&p[&1])?;
    let row=tx.query_opt("SELECT author,revision,deleted FROM content_objects WHERE scope_id=$1 AND object_id=$2 FOR UPDATE",&[scope,&object]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    if kind=="message.edit"&&tx.query_opt("SELECT 1 FROM message_lifetimes WHERE scope_id=$1 AND object_id=$2",&[scope,&object]).await.map_err(|_|unavailable())?.is_some(){return Err(forbidden())}
    if kind=="message.edit"&&tx.query_opt("SELECT 1 FROM case_post_hides WHERE scope_id=$1 AND object_id=$2 LIMIT 1",&[scope,&object]).await.map_err(|_|unavailable())?.is_some(){return Err(forbidden());}
    if row.get::<_,bool>(2){return Err(Error(StatusCode::GONE,"object_deleted"));}
    let author:Vec<u8>=row.get(0);let revision:i64=row.get(1);if author!=*actor{if kind!="message.delete"{return Err(forbidden());}channels::require(tx,scope,root,actor,1<<8).await?;}
    if expected!=revision{return Err(conflict());}let next=revision.checked_add(1).ok_or_else(conflict)?;
    if kind=="message.edit"{
        if revision>=100{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"object_version_limit"));}
        tx.execute("INSERT INTO object_versions VALUES($1,$2,$3)",&[scope,&object,&sequence]).await.map_err(|_|unavailable())?;
        if let Some(ids)=attachment_ids(p.get(&3))?{attachments(tx,scope,root,&object,actor,device,sequence,&ids,true).await?;}
    }else{
        attachments(tx,scope,root,&object,actor,device,sequence,&[],true).await?;
        // Preserve contiguous positions and minimal digests, never false signed
        // replacement ciphertext. The separately signed tombstone is explicit.
        tx.execute("UPDATE events SET original_digest=COALESCE(original_digest,sha256(record||ed_signature||ml_signature)),record=NULL,ed_signature=NULL,ml_signature=NULL,redacted_by=$3 WHERE scope_id=$1 AND(sequence IN(SELECT sequence FROM object_versions WHERE scope_id=$1 AND object_id=$2) OR redacted_by IN(SELECT sequence FROM object_versions WHERE scope_id=$1 AND object_id=$2) OR sequence IN(SELECT g.grant_sequence FROM object_grants g JOIN object_versions v ON v.scope_id=g.scope_id AND v.sequence=g.source_sequence WHERE v.scope_id=$1 AND v.object_id=$2))",&[scope,&object,&sequence]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM reactions WHERE scope_id=$1 AND object_id=$2",&[scope,&object]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM object_grants g USING object_versions v WHERE v.scope_id=$1 AND v.object_id=$2 AND g.scope_id=v.scope_id AND g.source_sequence=v.sequence",&[scope,&object]).await.map_err(|_|unavailable())?;
    }
    tx.execute("UPDATE content_objects SET revision=$3,current_sequence=$4,deleted=$5,pinned=CASE WHEN $5 THEN false ELSE pinned END WHERE scope_id=$1 AND object_id=$2",&[scope,&object,&next,&sequence,&(kind=="message.delete")]).await.map_err(|_|unavailable())?;Ok(())
}
pub async fn get(State(config):State<Arc<Config>>,headers:HeaderMap,Path((scope,object)):Path<(String,String)>)->Result<Json<Value>,Error>{
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let object=parse_id("obj_",&object).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope,false).await?;channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    if !crate::direct::visible_object(&tx,&scope,&object,crate::direct::history_start(&tx,&scope,&actor.identity.to_vec()).await?).await?{return Err(forbidden())}
    let row=tx.query_opt("SELECT author,revision,current_sequence,deleted,parent_id,pinned,pin_revision FROM content_objects WHERE scope_id=$1 AND object_id=$2 AND NOT EXISTS(SELECT 1 FROM case_post_hides WHERE scope_id=$1 AND object_id=$2)",&[&scope,&object]).await.map_err(|_|unavailable())?.ok_or(Error(StatusCode::NOT_FOUND,"object_unavailable"))?;let sequence:i64=row.get(2);let author:Vec<u8>=row.get(0);
    let author=tx.query_opt("SELECT identity_id FROM anonymous_identities WHERE scope_id=$1 AND object_id=$2",&[&scope,&object]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,Vec<u8>>(0)).unwrap_or(author);
    let event=tx.query_one("SELECT record,ed_signature,ml_signature FROM events WHERE scope_id=$1 AND sequence=$2",&[&scope,&sequence]).await.map_err(|_|unavailable())?;let envelope=crate::history::envelope(&tx,&event).await?;
    let result=json!({"author":human_id("pid_",&author.as_slice().try_into().map_err(|_|unavailable())?),"objectRevision":row.get::<_,i64>(1).to_string(),"sequence":sequence.to_string(),"deleted":row.get::<_,bool>(3),"parent":row.get::<_,Option<Vec<u8>>>(4).map(|id|human_id("obj_",&id.as_slice().try_into().expect("stored object id"))),"pinned":row.get::<_,bool>(5),"pinRevision":row.get::<_,i64>(6).to_string(),"event":envelope});tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}


pub fn attachment_ids(value:Option<&V>)->Result<Option<Vec<Vec<u8>>>,Error>{
    let Some(value)=value else{return Ok(None);};let V::Array(values)=value else{return Err(invalid());};if values.len()>20{return Err(invalid());}
    let mut ids=BTreeSet::new();for value in values{if !ids.insert(fixed(value)?){return Err(invalid());}}Ok(Some(ids.into_iter().collect()))
}
pub async fn attachments(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,object:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,sequence:i64,ids:&[Vec<u8>],replace:bool)->Result<(),Error>{
    let mut affected=BTreeSet::new();
    if replace{
        let rows=tx.query("UPDATE blob_references r SET active=false FROM object_versions v,blobs b WHERE v.scope_id=$1 AND v.object_id=$2 AND r.sequence=v.sequence AND b.id=r.blob_id AND b.scope_id=v.scope_id AND r.active RETURNING r.blob_id",&[scope,object]).await.map_err(|_|unavailable())?;
        for row in rows{affected.insert(row.get::<_,Vec<u8>>(0));}
    }
    if ids.iter().any(|id|!affected.contains(id)){channels::require(tx,scope,root,actor,3|(1<<7)).await?;}
    for id in ids{
        let row=tx.query_opt("SELECT state FROM blobs WHERE id=$1 AND scope_id=$2 AND NOT EXISTS (SELECT FROM protected_attachments WHERE blob_id=$1 AND object_id IS DISTINCT FROM $3) FOR UPDATE",&[id,scope,object]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;if row.get::<_,String>(0)!="committed"{return Err(conflict());}
        if tx.query_one("SELECT count(*) FROM blob_references WHERE blob_id=$1 AND active",&[id]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=128{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"blob_reference_limit"));}
        tx.execute("INSERT INTO blob_references(blob_id,sequence,device_id) VALUES($1,$2,$3)",&[id,&sequence,device]).await.map_err(|_|unavailable())?;affected.insert(id.clone());
    }
    for id in affected{tx.execute("UPDATE blobs SET state='deleted',source_sequence=NULL WHERE id=$1 AND NOT EXISTS(SELECT 1 FROM blob_references WHERE blob_id=$1 AND active)",&[&id]).await.map_err(|_|unavailable())?;}
    Ok(())
}
