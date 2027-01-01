//! Bot execution stays on endpoints; private calls reuse ordinary encrypted scopes.
use tokio_postgres::types::Type;
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,permissions,bots,conversations::{fixed,counter,fields,package,encrypted_message,forbidden,conflict}};
use pulchra_server::{wire::{CborValue as V,decode,DecodeLimits},security::{parse_id,digest}};
use std::{collections::{BTreeMap,HashSet},sync::Arc};use tokio_postgres::Transaction;use axum::{Json,extract::{State,Path,rejection::JsonRejection},http::{HeaderMap,StatusCode}};use serde::Deserialize;use serde_json::{Value,json};use base64::{Engine,engine::general_purpose::STANDARD};
const COMMAND:i64=1<<41;
async fn source_access(tx:&Transaction<'_>,source:&Vec<u8>,root:&Vec<u8>,identity:&Vec<u8>,device:Option<&Vec<u8>>,needed:i64)->Result<(),Error>{bots::content_gate(tx,root,identity,device,needed).await?;let (bits,_)=channels::effective(tx,source,root,identity).await?;if bits&(needed|1)!=(needed|1){return Err(forbidden());}Ok(())}
pub async fn command_gate(tx:&Transaction<'_>,source:&Vec<u8>,root:&Vec<u8>,bot:&Vec<u8>,device:&Vec<u8>,needed:i64)->Result<Vec<u8>,Error>{let row=tx.query_opt("SELECT i.installation_id,i.permissions FROM bot_installations i JOIN devices d ON d.id=i.device_id JOIN accounts a ON a.id=d.identity_id WHERE i.scope_id=$1 AND i.identity_id=$2 AND i.device_id=$3 AND i.active AND d.active AND a.active FOR SHARE OF d,a",&[root,bot,device]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;if row.get::<_,i64>(1)&(needed|1)!=(needed|1){return Err(forbidden());}let (bits,_)=channels::effective(tx,source,root,bot).await?;if bits&(needed|1)!=(needed|1){return Err(forbidden());}Ok(row.get(0))}
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{let base=if kind=="command.interact"{15}else{12};
 let length=if let Some(root)=p.get(&(base as u64)){fixed(root)?;base+1}else{base};
 fields(p,length)?;if kind=="command.interact"{fixed(&p[&12])?;fixed(&p[&13])?;counter(&p[&14])?;if p[&5]!=V::Unsigned(0){return Err(invalid());}}for n in [0,2,3,4,6]{fixed(&p[&n])?;}for n in [1,5,7]{counter(&p[&n])?;}package(&p[&8])?;package(&p[&9])?;encrypted_message(&p[&10])?;let V::Array(entities)=&p[&11] else{return Err(invalid());};if entities.len()>8{return Err(invalid());}let mut seen=HashSet::new();for e in entities{if !seen.insert(fixed(e)?){return Err(invalid());}}Ok(())}
pub async fn create(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
 if let Some(row)=tx.query_opt("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?{if row.get::<_,String>(0)!="bot_private"{return Err(conflict());}return Ok(());}
 let source=fixed(&p[&0])?;let root=channels::lock(tx,&source,false).await?;if let Some(bound_root)=p.get(&if kind=="command.interact"{15}else{12}){
     if fixed(bound_root)?!=root{return Err(forbidden());}
 }
 // Commands read current access under the source lock. A channel edit does not change the command.
 let source_state=tx.query_one("SELECT kind,revision FROM scopes WHERE id=$1",&[&source]).await.map_err(|_|unavailable())?;if source_state.get::<_,String>(0)!="community"{return Err(invalid());}if !(1..=source_state.get::<_,i64>(1)).contains(&counter(&p[&1])?){return Err(conflict());}
 let bot=fixed(&p[&2])?;let bot_device=fixed(&p[&3])?;let installation=fixed(&p[&4])?;let catalog_revision=counter(&p[&5])?;let command=fixed(&p[&6])?;let expires=counter(&p[&7])?;let now=auth::now()?;if actor==&bot||expires<=now||expires>now+if kind=="command.interact"{900}else{60}{return Err(invalid());}if command_gate(tx,&source,&root,&bot,&bot_device,3).await?!=installation{return Err(conflict());}
 let required:i64=if kind=="command.interact"{crate::bot_interactions::required(tx,&source,&root,actor,device,&bot,&bot_device,&installation,p).await?}else{tx.query_opt("SELECT d.permissions FROM bot_definitions d JOIN bot_catalogs c ON c.scope_id=d.scope_id AND c.bot_id=d.bot_id WHERE c.scope_id=$1 AND c.bot_id=$2 AND c.revision=$3 AND c.installation_id=$4 AND d.command_id=$5",&[&root,&bot,&catalog_revision,&installation,&command]).await.map_err(|_|unavailable())?.ok_or_else(conflict)?.get::<_,i64>(0)|COMMAND};source_access(tx,&source,&root,actor,Some(device),3|required).await?;
 let V::Array(entities)=&p[&11] else{return Err(invalid());};for entity in entities{let entity=fixed(entity)?;let entity_root=channels::lock(tx,&entity,false).await?;if entity_root!=root{return Err(forbidden());}let kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[&entity]).await.map_err(|_|unavailable())?.get(0);if kind!="community"{return Err(forbidden());}source_access(tx,&entity,&root,actor,Some(device),1).await?;command_gate(tx,&entity,&root,&bot,&bot_device,1).await?;}
 let lock=i64::from_be_bytes(digest(&[b"bot-pending",&root,&bot])[..8].try_into().map_err(|_|invalid())?);tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&lock]).await.map_err(|_|unavailable())?;let counts=tx.query_one("SELECT count(*),count(*) FILTER(WHERE invoker_id=$3) FROM bot_invocations WHERE root_scope=$1 AND bot_id=$2 AND reply_object IS NULL AND expires_at>$4",&[&root,&bot,actor,&now]).await.map_err(|_|unavailable())?;if counts.get::<_,i64>(0)>=1024||counts.get::<_,i64>(1)>=128{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"pending_command_limit"));}
 let V::Bytes(metadata)=&p[&10] else{return Err(invalid());};tx.execute("INSERT INTO scopes(id,parent_id,private,kind,metadata) VALUES($1,$2,true,'bot_private',$3)",&[scope,&root,metadata]).await.map_err(|_|unavailable())?;tx.execute("INSERT INTO channel_audience VALUES($1,$2),($1,$3)",&[scope,actor,&bot]).await.map_err(|_|unavailable())?;tx.execute("INSERT INTO bot_invocations(scope_id,source_scope,root_scope,bot_id,bot_device,invoker_id,installation_id,catalog_revision,command_id,required_permissions,expires_at,invoker_device) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",&[scope,&source,&root,&bot,&bot_device,actor,&installation,&catalog_revision,&command,&required,&expires,device]).await.map_err(|_|unavailable())?;if kind=="command.interact"{crate::bot_interactions::bind(tx,scope,p).await?;}crate::history::queue_scope(tx,scope).await?;
 tx.query_one("SELECT pg_notify('pulchra_bot_call',encode($1::bytea,'hex')||':'||encode($2::bytea,'hex')||':'||encode($3::bytea,'hex'))",&[&bot_device,&root,scope]).await.map_err(|_|unavailable())?;
 Ok(())
}
pub async fn private_gate(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,device:Option<&Vec<u8>>,needed:i64)->Result<bool,Error>{let row=tx.query_typed_opt("SELECT source_scope,bot_id,bot_device,invoker_id,installation_id,required_permissions FROM bot_invocations WHERE scope_id=$1",&[(scope,Type::BYTEA)]).await.map_err(|_|unavailable())?;let Some(row)=row else{return Ok(false);};let source:Vec<u8>=row.get(0);let bot:Vec<u8>=row.get(1);let bot_device:Vec<u8>=row.get(2);let invoker:Vec<u8>=row.get(3);let installation:Vec<u8>=row.get(4);let required:i64=row.get(5);
 if actor==&invoker{source_access(tx,&source,root,actor,device,if needed&2!=0{needed|required}else{1}).await?;}else if actor==&bot{if device.is_some_and(|d|d!=&bot_device){return Err(forbidden());}if command_gate(tx,&source,root,&bot,&bot_device,needed).await?!=installation{return Err(forbidden());}source_access(tx,&source,root,&invoker,None,if needed&2!=0{3|required}else{1}).await?;}else{return Err(forbidden());}if needed&2!=0{crate::bot_interactions::current_source(tx,scope,&bot).await?;}Ok(true)
}
pub async fn operation_gate(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,kind:&str)->Result<(),Error>{let row=tx.query_typed_opt("SELECT bot_id,dismissed_sequence FROM bot_invocations WHERE scope_id=$1",&[(scope,Type::BYTEA)]).await.map_err(|_|unavailable())?;let Some(row)=row else{return Ok(());};if !matches!(kind,"message.embed-update"|"command.interact"|"message.controls"|"message.displayed"|"message.dismiss"|"command.invoke"|"message.append"|"message.edit"|"message.delete"|"blob.reserve"|"blob.commit"|"blob.reference"|"blob.release"|"blob.abandon"|"key.grant"|"key.provision"){return Err(forbidden());}if matches!(kind,"message.edit"|"message.embed-update"|"message.controls")&&row.get::<_,Option<i64>>(1).is_some(){return Err(forbidden());}if matches!(kind,"message.embed-update"|"message.controls"|"message.append"|"message.edit"|"message.delete")&&row.get::<_,Vec<u8>>(0)!=*actor{return Err(forbidden());}Ok(())}
pub async fn reply(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,object:&Vec<u8>)->Result<(),Error>{let row=tx.query_opt("SELECT bot_id,expires_at,reply_object FROM bot_invocations WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;let Some(row)=row else{return Ok(());};if row.get::<_,Vec<u8>>(0)!=*actor{return Err(forbidden());}if row.get::<_,Option<Vec<u8>>>(2).is_some()||row.get::<_,i64>(1)<=auth::now()?{return Err(conflict());}tx.execute("UPDATE bot_invocations SET reply_object=$2 WHERE scope_id=$1",&[scope,object]).await.map_err(|_|unavailable())?;Ok(())}
#[derive(Deserialize)]#[serde(rename_all="camelCase",deny_unknown_fields)]pub struct Signed{record:String,ed25519:String,ml_dsa65:String}
pub async fn catalog(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Signed>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{let Json(request)=request.map_err(|_|invalid())?;let record=auth::bytes(&request.record,None)?;let ed=auth::bytes(&request.ed25519,Some(64))?;let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;let V::Array(v)=decode(&record,DecodeLimits{max_total_bytes:131072,max_byte_string_bytes:65536,max_text_string_bytes:2048,max_collection_items:128,max_nodes:1024,max_nesting_depth:5}).map_err(|_|invalid())? else{return Err(invalid());};if v.len()!=11||v[0]!=V::Text("pulchra:server-operation:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone())||v[7]!=V::Text("command.catalog".into()){return Err(invalid());}let op=fixed(&v[4])?;let bot=fixed(&v[5])?;let device=fixed(&v[6])?;let scope=fixed(&v[8])?;let V::Array(context)=&v[9] else{return Err(invalid());};if context.len()!=2{return Err(invalid());}let expected_authority=counter(&context[0])?;let epoch=counter(&context[1])?;let V::Map(p)=&v[10] else{return Err(invalid());};fields(p,5)?;let installation=fixed(&p[&0])?;let expected=counter(&p[&1])?;encrypted_message(&p[&3])?;let V::Array(definitions)=&p[&2] else{return Err(invalid());};let V::Array(capsules)=&p[&4] else{return Err(invalid());};if definitions.len()>100||capsules.len()>32{return Err(invalid());}let mut commands=Vec::new();let mut ids=HashSet::new();for d in definitions{let V::Array(d)=d else{return Err(invalid());};if d.len()!=2{return Err(invalid());}let id=fixed(&d[0])?;let mask=counter(&d[1])?;if mask&!permissions::ALL!=0||!ids.insert(id.clone()){return Err(invalid());}commands.push((id,mask));}
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;if actor.identity.as_slice()!=bot||actor.device.as_slice()!=device{return Err(auth::unauthorized());}if !actor.scopes.contains(&1){return Err(forbidden());}actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;let root=channels::lock(&tx,&scope,true).await?;if root!=scope{return Err(invalid());}if command_gate(&tx,&scope,&root,&bot,&device,3).await?!=installation{return Err(conflict());}let hash=digest(&[&record,&ed,&ml]).to_vec();if let Some(row)=tx.query_opt("SELECT request_digest,revision FROM bot_catalog_receipts WHERE scope_id=$1 AND bot_id=$2 AND operation_id=$3",&[&scope,&bot,&op]).await.map_err(|_|unavailable())?{if row.get::<_,Vec<u8>>(0)!=hash{return Err(conflict());}let revision:i64=row.get(1);tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::CREATED,Json(json!({"catalogRevision":revision.to_string()}))));}
 // The catalog has its own version. The installation, key epoch and each recipient must still be current.
 let authority=tx.query_one("SELECT revision,key_epoch FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?;if !(1..=authority.get::<_,i64>(0)).contains(&expected_authority)||authority.get::<_,i64>(1)!=epoch{return Err(conflict());}let revision=tx.query_opt("SELECT revision FROM bot_catalogs WHERE scope_id=$1 AND bot_id=$2",&[&scope,&bot]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,i64>(0)).unwrap_or(0);if revision!=expected{return Err(conflict());}let next=revision.checked_add(1).ok_or_else(conflict)?;
 tx.execute("INSERT INTO bot_catalogs VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(scope_id,bot_id) DO UPDATE SET device_id=$3,installation_id=$4,revision=$5,record=$6,ed_signature=$7,ml_signature=$8,community_readable=$9",&[&scope,&bot,&device,&installation,&next,&record,&ed,&ml,&capsules.is_empty()]).await.map_err(|_|unavailable())?;tx.execute("DELETE FROM bot_definitions WHERE scope_id=$1 AND bot_id=$2",&[&scope,&bot]).await.map_err(|_|unavailable())?;tx.execute("DELETE FROM bot_catalog_keys WHERE scope_id=$1 AND bot_id=$2",&[&scope,&bot]).await.map_err(|_|unavailable())?;for (id,mask) in commands{tx.execute("INSERT INTO bot_definitions VALUES($1,$2,$3,$4)",&[&scope,&bot,&id,&mask]).await.map_err(|_|unavailable())?;}
 let mut devices=HashSet::new();for capsule in capsules{let V::Array(c)=capsule else{return Err(invalid());};if c.len()!=3{return Err(invalid());}let identity=fixed(&c[0])?;let recipient=fixed(&c[1])?;package(&c[2])?;let V::Bytes(bytes)=&c[2] else{return Err(invalid());};if !devices.insert(recipient.clone()){return Err(invalid());}crate::history::eligible(&tx,&scope,&root,&identity,&recipient).await?;tx.execute("INSERT INTO bot_catalog_keys VALUES($1,$2,$3,$4,$5)",&[&scope,&bot,&identity,&recipient,bytes]).await.map_err(|_|unavailable())?;}
 tx.execute("INSERT INTO bot_catalog_receipts VALUES($1,$2,$3,$4,$5)",&[&scope,&bot,&op,&hash,&next]).await.map_err(|_|unavailable())?;tx.commit().await.map_err(|_|unavailable())?;Ok((StatusCode::CREATED,Json(json!({"catalogRevision":next.to_string()}))))
}
pub async fn get_catalog(State(config):State<Arc<Config>>,headers:HeaderMap,Path((scope,bot)):Path<(String,String)>)->Result<(StatusCode,Json<Value>),Error>{let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let bot=parse_id("pid_",&bot).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope,false).await?;if root!=scope{return Err(invalid());}
 let result=catalog_for_device(&tx,&scope,&bot,&actor).await?;
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(result)
}

// Both endpoints enforce the root policy and device-specific key grant.
async fn catalog_for_device(tx:&Transaction<'_>,scope:&Vec<u8>,bot:&Vec<u8>,actor:&pulchra_server::security::Certificate)->Result<(StatusCode,Json<Value>),Error>{
 let row=tx.query_opt("SELECT c.record,c.ed_signature,c.ml_signature,c.device_id,c.installation_id,c.revision,c.community_readable FROM bot_catalogs c WHERE c.scope_id=$1 AND c.bot_id=$2",&[scope,bot]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;let device:Vec<u8>=row.get(3);let installation:Vec<u8>=row.get(4);if command_gate(tx,scope,scope,bot,&device,3).await?!=installation{return Err(forbidden());}if actor.identity.as_slice()==bot.as_slice(){if actor.device.as_slice()!=device{return Err(forbidden());}}else{channels::require_device(tx,scope,scope,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;}
 let capsule=tx.query_opt("SELECT capsule FROM bot_catalog_keys WHERE scope_id=$1 AND bot_id=$2 AND identity_id=$3 AND device_id=$4",&[scope,bot,&actor.identity.to_vec(),&actor.device.to_vec()]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,Vec<u8>>(0));let ready=capsule.is_some()||row.get::<_,bool>(6);let result=json!({"catalogRevision":row.get::<_,i64>(5).to_string(),"catalog":crate::history::envelope(tx,&row).await?,"keyStatus":if ready{"available"}else{"pending_client_grant"},"keyPackage":capsule.map(|b|STANDARD.encode(b))});
 Ok((if ready{StatusCode::OK}else{StatusCode::ACCEPTED},Json(result)))
}

pub fn validate_action(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{fields(p,if kind=="message.displayed"{2}else{1})?;fixed(&p[&0])?;if kind=="message.displayed"&&counter(&p[&1])?>86400000{return Err(invalid());}Ok(())}
pub async fn action_gate(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
 let row=tx.query_opt("SELECT source_scope,bot_id,bot_device,invoker_id,invoker_device,installation_id,reply_object FROM bot_invocations WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
 let bot:Vec<u8>=row.get(1);let invoker:Vec<u8>=row.get(3);
 if row.get::<_,Option<Vec<u8>>>(6).as_ref()!=Some(&fixed(&p[&0])?){return Err(forbidden());}
 if kind=="message.displayed" {if actor!=&invoker||*device!=row.get::<_,Vec<u8>>(4){return Err(forbidden());}}
 else if actor!=&invoker&&actor!=&bot{return Err(forbidden());}
 if command_gate(tx,&row.get(0),root,&bot,&row.get(2),3).await?!=row.get::<_,Vec<u8>>(5){return Err(forbidden());}Ok(())
}
pub async fn apply_action(tx:&Transaction<'_>,scope:&Vec<u8>,kind:&str,sequence:i64)->Result<(),Error>{
 let changed=if kind=="message.displayed"{tx.execute("UPDATE bot_invocations SET displayed_sequence=$2 WHERE scope_id=$1 AND displayed_sequence IS NULL AND dismissed_sequence IS NULL",&[scope,&sequence]).await}else{tx.execute("UPDATE bot_invocations SET dismissed_sequence=$2 WHERE scope_id=$1 AND dismissed_sequence IS NULL",&[scope,&sequence]).await}.map_err(|_|unavailable())?;
 if changed!=1{return Err(conflict());}Ok(())
}

#[derive(Deserialize)]#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct CatalogPageQuery{#[serde(default)]after:String}

/// Resume from durable invocations even if the bot missed every live hint.
pub async fn pending(State(config):State<Arc<Config>>, headers:HeaderMap, Path(scope):Path<String>,
    axum::extract::Query(query):axum::extract::Query<CatalogPageQuery>) -> Result<Json<Value>,Error> {
    let root = parse_id("scope_", &scope).map_err(|_|invalid())?.to_vec();
    let after = if query.after.is_empty() { Vec::new() } else { parse_id("scope_", &query.after).map_err(|_|invalid())?.to_vec() };
    let mut connection = storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx = connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor = auth::authenticate(&tx, &config, &headers).await?;
    let bot = actor.identity.to_vec();
    let device = actor.device.to_vec();
    channels::lock(&tx, &root, false).await?;
    let installation = command_gate(&tx, &root, &root, &bot, &device, 3).await?;
    let rows = tx.query("SELECT scope_id FROM bot_invocations WHERE root_scope=$1 AND bot_id=$2 AND bot_device=$3
        AND installation_id=$4 AND scope_id>$5 AND expires_at>$6 AND reply_object IS NULL ORDER BY scope_id LIMIT 33",
        &[&root,&bot,&device,&installation,&after,&auth::now()?]).await.map_err(|_|unavailable())?;
    let mut items = Vec::new();
    let mut next = None;
    for row in rows.iter().take(32) {
        let id:Vec<u8> = row.get(0);
        let label = pulchra_server::security::human_id("scope_", &id.as_slice().try_into().map_err(|_|unavailable())?);
        if rows.len()>32 { next = Some(label.clone()); }
        match private_gate(&tx,&id,&root,&bot,Some(&device),3).await {
            Ok(true) => items.push(label),
            Ok(false) | Err(Error(StatusCode::FORBIDDEN,_)) => {},
            Err(error) => return Err(error),
        }
    }
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!({"items":items,"next":next})))
}
// Discovery defaults to IDs. The first signed catalog may be requested with
// the page and requires the same device authorization as an individual read.
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct CatalogListQuery{#[serde(default)]after:String,#[serde(default)]include_first:bool}
pub async fn list_catalogs(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,axum::extract::Query(query):axum::extract::Query<CatalogListQuery>)->Result<Json<Value>,Error>{
 let source=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let after=if query.after.is_empty(){Vec::new()}else{parse_id("pid_",&query.after).map_err(|_|invalid())?.to_vec()};
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 let root=channels::lock(&tx,&source,false).await?;channels::require_device(&tx,&source,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
 let (permissions,_)=channels::effective(&tx,&source,&root,&actor.identity.to_vec()).await?;
 let rows=tx.query("SELECT c.bot_id,c.device_id,c.installation_id FROM bot_catalogs c JOIN bot_installations i ON i.scope_id=c.scope_id AND i.identity_id=c.bot_id AND i.installation_id=c.installation_id JOIN memberships m ON m.scope_id=c.scope_id AND m.identity_id=c.bot_id WHERE c.scope_id=$1 AND c.bot_id>$2 AND i.active ORDER BY c.bot_id LIMIT 9",&[&root,&after]).await.map_err(|_|unavailable())?;
 let more=rows.len()>8;let mut items=Vec::new();let mut next=None;
 for row in rows.iter().take(8){let bot:Vec<u8>=row.get(0);let device:Vec<u8>=row.get(1);let id=pulchra_server::security::human_id("pid_",&bot.as_slice().try_into().map_err(|_|unavailable())?);next=Some(id.clone());
  match command_gate(&tx,&source,&root,&bot,&device,3).await{Ok(installation) if installation==row.get::<_,Vec<u8>>(2)=>items.push(id),Ok(_)=>{},Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>{
  },Err(e)=>return Err(e)}
 }

 // Bound the optional inline response to one envelope regardless of page size.
 let first=if query.include_first && !items.is_empty(){
  let bot=parse_id("pid_",&items[0]).map_err(|_|unavailable())?.to_vec();
  let (_,Json(catalog))=catalog_for_device(&tx,&root,&bot,&actor).await?;
  Some(catalog)
 }else{None};
 tx.commit().await.map_err(|_|unavailable())?;let mut page=json!({"scopeId":scope,"rootScopeId":pulchra_server::security::human_id("scope_",&root.as_slice().try_into().map_err(|_|unavailable())?),"permissions":permissions.to_string(),"items":items,"next":if more{next}else{None}});
 if let Some(catalog)=first{page["firstCatalog"]=catalog;}
 Ok(Json(page))
}
