//! Per-object encrypted historical grants bind an existing ordered source event.
//! Provisioning work is a derived cursor, never an authorization credential.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels};
use crate::conversations::{fixed,counter,package,fields,forbidden,conflict};
use pulchra_server::{security::{parse_id,human_id},wire::{CborValue as V,decode,DecodeLimits}};
use tokio_postgres::{Transaction,Row};
use std::{collections::{BTreeMap,HashSet},sync::Arc};
use axum::{Json,extract::{State,Path,Query,rejection::{JsonRejection,QueryRejection}},http::{HeaderMap,StatusCode}};
use base64::{Engine,engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value,json};

fn source_parts(record:&[u8])->Result<(String,i64,Vec<u8>),Error>{
    let V::Array(v)=decode(record,DecodeLimits::bounded(131072)).map_err(|_|unavailable())? else{return Err(unavailable());};
    if v.len()!=11{return Err(unavailable());}
    let V::Text(kind)=&v[7] else{return Err(unavailable());};let V::Array(context)=&v[9] else{return Err(unavailable());};
    if context.len()!=2{return Err(unavailable());}
    Ok((kind.clone(),if matches!(kind.as_str(),"command.invoke"|"command.interact"){1}else{counter(&context[1])?},fixed(&v[6])?))
}
fn needs_key(kind:&str)->bool{matches!(kind,"command.invoke"|"command.interact")||kind=="message.append"||kind=="message.reply"||kind=="message.react"||kind=="message.embed-update"||kind=="message.edit"||kind=="blob.commit"}
async fn source(tx:&Transaction<'_>,scope:&Vec<u8>,sequence:i64)->Result<(Row,i64),Error>{
    let row=tx.query_opt("SELECT e.record,e.ed_signature,e.ml_signature FROM events e JOIN scopes s ON s.id=e.scope_id WHERE e.scope_id=$1 AND e.sequence=$2 AND e.sequence>s.retained_after AND NOT EXISTS(SELECT 1 FROM hidden_content_sequences h WHERE h.scope_id=e.scope_id AND h.sequence=e.sequence)",&[scope,&sequence]).await.map_err(|_|unavailable())?.ok_or(Error(StatusCode::NOT_FOUND,"source_unavailable"))?;
    let record=row.get::<_,Option<Vec<u8>>>(0).ok_or(Error(StatusCode::GONE,"object_deleted"))?;let (kind,epoch,_)=source_parts(&record)?;if !needs_key(&kind){return Err(invalid());}Ok((row,epoch))
}
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
    fields(p,if kind=="key.grant"{4}else{3})?;fixed(&p[&0])?;fixed(&p[&1])?;
    if kind=="key.grant"{if counter(&p[&2])?==0{return Err(invalid());}package(&p[&3])?;}else{package(&p[&2])?;}Ok(())
}
pub async fn eligible(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,identity:&Vec<u8>,device:&Vec<u8>)->Result<(),Error>{
    tx.query_opt("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND a.id=$2 AND d.active AND a.active FOR SHARE OF a,d",&[device,identity]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    channels::require_device(tx,scope,root,identity,device,1).await
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,sequence:i64,epoch:i64)->Result<(),Error>{
    let identity=fixed(&p[&0])?;let device=fixed(&p[&1])?;eligible(tx,scope,root,&identity,&device).await?;
    if kind=="key.grant"{
        let source_sequence=counter(&p[&2])?;let (source,source_epoch)=source(tx,scope,source_sequence).await?;
        if !crate::direct::visible_event(tx,scope,crate::direct::history_start(tx,scope,&identity).await?,source_sequence,&source.get::<_,Vec<u8>>(0)).await?{return Err(forbidden())}
        if tx.execute("INSERT INTO object_grants VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",&[scope,&source_sequence,&device,&sequence,&source_epoch]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
    }else if tx.execute("INSERT INTO recipient_packages VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",&[scope,&device,&sequence,&epoch]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
    if kind=="key.provision" && scope!=root {
        tx.query_one("SELECT pg_notify('pulchra_device_scope',encode($1::bytea,'hex')||':'||encode($2::bytea,'hex'))",&[&device,root]).await.map_err(|_|unavailable())?;
    }
    Ok(())
}
// MLS channels inherit the root cursor. A new membership only needs one
// subscription per active device, even when the identity has other scopes.
pub(crate) async fn subscribe_community(tx:&Transaction<'_>,scope:&[u8],identity:&[u8])->Result<(),Error>{
    tx.execute("INSERT INTO history_requests(scope_id,device_id)
        SELECT $1,id FROM devices WHERE identity_id=$2 AND active ON CONFLICT DO NOTHING",
        &[&scope,&identity]).await.map_err(|_|unavailable())?;
    Ok(())
}
pub async fn queue_identity(tx:&Transaction<'_>,identity:&Vec<u8>)->Result<(),Error>{
    tx.execute("INSERT INTO history_requests(scope_id,device_id) SELECT s.id,d.id FROM scopes s JOIN memberships m ON m.scope_id=COALESCE(s.parent_id,s.id) JOIN devices d ON d.identity_id=m.identity_id AND d.active WHERE d.identity_id=$1 AND (s.kind<>'community' OR s.parent_id IS NULL OR EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id)) AND (s.parent_id IS NULL OR NOT s.private OR EXISTS(SELECT 1 FROM channel_audience a WHERE a.scope_id=s.id AND a.identity_id=$1)) ON CONFLICT DO NOTHING",&[identity]).await.map_err(|_|unavailable())?;tx.execute("INSERT INTO history_requests(scope_id,device_id) SELECT c.id,d.id FROM report_cases c JOIN devices d ON d.identity_id=c.subject AND d.active WHERE c.subject=$1 AND c.state<>0 ON CONFLICT DO NOTHING",&[identity]).await.map_err(|_|unavailable())?;Ok(())
}
pub async fn queue_scope(tx:&Transaction<'_>,scope:&Vec<u8>)->Result<(),Error>{
    tx.execute("INSERT INTO history_requests(scope_id,device_id) SELECT s.id,d.id FROM scopes s JOIN memberships m ON m.scope_id=COALESCE(s.parent_id,s.id) JOIN devices d ON d.identity_id=m.identity_id AND d.active WHERE s.id=$1 AND (s.kind<>'community' OR s.parent_id IS NULL OR EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id)) AND (NOT s.private OR EXISTS(SELECT 1 FROM channel_audience a WHERE a.scope_id=s.id AND a.identity_id=d.identity_id)) ON CONFLICT DO NOTHING",&[scope]).await.map_err(|_|unavailable())?;Ok(())
}
pub(crate) async fn public_credentials(tx:&Transaction<'_>,record:&[u8])->Result<Value,Error>{
 let (_,_,device)=source_parts(record)?;
 let authority=tx.query_one("SELECT d.certificate,a.root_ed,a.root_ml FROM devices d JOIN signing_identities a ON a.id=d.identity_id WHERE d.id=$1 UNION ALL SELECT certificate,root_ed,root_ml FROM anonymous_identities WHERE device_id=$1",&[&device]).await.map_err(|_|unavailable())?;
 Ok(json!({"certificate":STANDARD.encode(authority.get::<_,Vec<u8>>(0)),"rootEd":STANDARD.encode(authority.get::<_,Vec<u8>>(1)),"rootMl":STANDARD.encode(authority.get::<_,Vec<u8>>(2))}))
}
pub(crate) async fn envelope(tx:&Transaction<'_>,row:&Row)->Result<Value,Error>{
 let record:Vec<u8>=row.get(0);let mut result=public_credentials(tx,&record).await?;
 result["record"]=json!(STANDARD.encode(record));result["ed25519"]=json!(STANDARD.encode(row.get::<_,Vec<u8>>(1)));result["mlDsa65"]=json!(STANDARD.encode(row.get::<_,Vec<u8>>(2)));Ok(result)
}

pub async fn fetch(State(config):State<Arc<Config>>,headers:HeaderMap,Path((scope,sequence)):Path<(String,String)>)->Result<(StatusCode,Json<Value>),Error>{
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let n:i64=sequence.parse().map_err(|_|invalid())?;
    if n<=0||n.to_string()!=sequence{return Err(invalid());}
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope,false).await?;
    channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let (source,epoch)=source(&tx,&scope,n).await?;
    if !crate::direct::visible_event(&tx,&scope,crate::direct::history_start(&tx,&scope,&actor.identity.to_vec()).await?,n,&source.get::<_,Vec<u8>>(0)).await?{return Err(forbidden())}
    let grant=tx.query_opt("SELECT e.record,e.ed_signature,e.ml_signature FROM object_grants g JOIN events e ON e.scope_id=g.scope_id AND e.sequence=g.grant_sequence WHERE g.scope_id=$1 AND g.source_sequence=$2 AND g.device_id=$3",&[&scope,&n,&actor.device.to_vec()]).await.map_err(|_|unavailable())?;
    let (status,result)=match grant{Some(grant)=>(StatusCode::OK,json!({"status":"available","sourceSequence":n.to_string(),"sourceEpoch":epoch.to_string(),"source":envelope(&tx,&source).await?,"grant":envelope(&tx,&grant).await?})),None=>(StatusCode::ACCEPTED,json!({"status":"pending_client_grant","sourceSequence":n.to_string(),"sourceEpoch":epoch.to_string()}))};
    tx.commit().await.map_err(|_|unavailable())?;Ok((status,Json(result)))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page{after:String,limit:u32}
pub async fn work(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
    let Query(page)=query.map_err(|_|invalid())?;if !(1..=100).contains(&page.limit){return Err(invalid());}
    let after=if page.after.is_empty(){vec![0;32]}else{parse_id("pdev_",&page.after).map_err(|_|invalid())?.to_vec()};
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope,false).await?;channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let rows=tx.query(concat!("SELECT h.device_id,d.identity_id,h.through_sequence,s.committed_sequence,d.certificate,a.root_ed,a.root_ml,s.key_epoch,(CASE WHEN s.community_channel_key IS NOT NULL AND NOT s.private THEN ",storage::shared_admission!("h.device_id")," ELSE ",storage::epoch_package!("h.device_id","s.key_epoch")," END) FROM history_requests h JOIN devices d ON d.id=h.device_id AND d.active JOIN accounts a ON a.id=d.identity_id AND a.active JOIN scopes s ON s.id=h.scope_id WHERE h.scope_id=$1 AND h.device_id>$2 AND (h.through_sequence<s.committed_sequence OR NOT (CASE WHEN s.community_channel_key IS NOT NULL AND NOT s.private THEN ",storage::shared_admission!("h.device_id")," ELSE ",storage::epoch_package!("h.device_id","s.key_epoch")," END)) ORDER BY h.device_id LIMIT $3"),&[&scope,&after,&i64::from(page.limit)]).await.map_err(|_|unavailable())?;
    let count=rows.len();let mut next=page.after;let mut work=Vec::new();
    for row in rows{let device:Vec<u8>=row.get(0);let identity:Vec<u8>=row.get(1);next=human_id("pdev_",&device.as_slice().try_into().map_err(|_|unavailable())?);
        match channels::require_device(&tx,&scope,&root,&identity,&device,1).await{Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>continue,Err(error)=>return Err(error),Ok(())=>{}}
        work.push(json!({"deviceId":next,"identityId":human_id("pid_",&identity.as_slice().try_into().map_err(|_|unavailable())?),"through":row.get::<_,i64>(2).to_string(),"head":row.get::<_,i64>(3).to_string(),"certificate":STANDARD.encode(row.get::<_,Vec<u8>>(4)),"rootEd":STANDARD.encode(row.get::<_,Vec<u8>>(5)),"rootMl":STANDARD.encode(row.get::<_,Vec<u8>>(6)),"keyEpoch":row.get::<_,i64>(7).to_string(),"keyAvailable":row.get::<_,bool>(8)}));}
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"work":work,"next":next,"hasMore":count==page.limit as usize})))
}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Advance{device_id:String,through:String}
pub async fn advance(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,request:Result<Json<Advance>,JsonRejection>)->Result<Json<Value>,Error>{
    let Json(request)=request.map_err(|_|invalid())?;let through:i64=request.through.parse().map_err(|_|invalid())?;if through<0||through.to_string()!=request.through{return Err(invalid());}
    let device=parse_id("pdev_",&request.device_id).map_err(|_|invalid())?.to_vec();let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope,true).await?;channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let identity:Vec<u8>=tx.query_opt("SELECT identity_id FROM devices WHERE id=$1",&[&device]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);eligible(&tx,&scope,&root,&identity,&device).await?;
    let state=tx.query_opt("SELECT h.through_sequence,s.committed_sequence,s.retained_after FROM history_requests h JOIN scopes s ON s.id=h.scope_id WHERE h.scope_id=$1 AND h.device_id=$2",&[&scope,&device]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let previous:i64=state.get(0);let head:i64=state.get(1);let floor:i64=state.get(2);
    if previous<floor{return Err(Error(StatusCode::GONE,"resync_required"));}
    if through>head||through.saturating_sub(previous)>100{return Err(invalid());}
    let rows=tx.query("SELECT e.sequence,CASE WHEN h.object_id IS NULL THEN e.record END FROM events e LEFT JOIN hidden_content_sequences h ON h.scope_id=e.scope_id AND h.sequence=e.sequence WHERE e.scope_id=$1 AND e.sequence>$2 AND e.sequence<=$3 ORDER BY e.sequence LIMIT 100",&[&scope,&previous,&through]).await.map_err(|_|unavailable())?;
    let existing:HashSet<i64>=tx.query("SELECT source_sequence FROM object_grants WHERE scope_id=$1 AND device_id=$2 AND source_sequence>$3 AND source_sequence<=$4",&[&scope,&device,&previous,&through]).await.map_err(|_|unavailable())?.into_iter().map(|r|r.get(0)).collect();
    let start=crate::direct::history_start(&tx,&scope,&identity).await?;
    let mut cursor=previous;for row in rows{let sequence:i64=row.get(0);if sequence!=cursor+1{return Err(Error(StatusCode::GONE,"resync_required"));}cursor=sequence;let Some(record)=row.get::<_,Option<Vec<u8>>>(1) else{continue;};let (kind,_,author)=source_parts(&record)?;
        if !crate::direct::visible_event(&tx,&scope,start,sequence,&record).await?{continue}
        if needs_key(&kind)&&author!=device&&!existing.contains(&sequence){return Err(Error(StatusCode::CONFLICT,"key_grant_pending"));}}
    if through>cursor{return Err(Error(StatusCode::GONE,"resync_required"));}
    let next=previous.max(through);tx.execute("UPDATE history_requests SET through_sequence=$3 WHERE scope_id=$1 AND device_id=$2",&[&scope,&device,&next]).await.map_err(|_|unavailable())?;
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"through":next.to_string()})))
}
