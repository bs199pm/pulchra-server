//! Explicit public disclosure; private fields have a separate signed ciphertext record.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,conversations::{fixed,counter,fields,forbidden,conflict}};
use axum::{Json,extract::{State,Path,Query,rejection::{JsonRejection,QueryRejection}},http::{HeaderMap,StatusCode}};
use pulchra_server::{security::{digest,parse_id,human_id},wire::{CborValue as V,decode,DecodeLimits}};
use serde::Deserialize;
use serde_json::{Value,json};
use base64::{Engine,engine::general_purpose::STANDARD};
use std::sync::Arc;
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Signed{record:String,ed25519:String,ml_dsa65:String}
fn text(v:&V,max:usize)->Result<String,Error>{match v{V::Text(s) if s.len()<=max&&!s.chars().any(char::is_control)=>Ok(s.clone()),_=>Err(invalid())}}
pub async fn update(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Signed>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{
    let Json(request)=request.map_err(|_|invalid())?;let record=auth::bytes(&request.record,None)?;let ed=auth::bytes(&request.ed25519,Some(64))?;let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
    let V::Array(v)=decode(&record,DecodeLimits::bounded(131072)).map_err(|_|invalid())? else{return Err(invalid());};
    if v.len()!=10||v[0]!=V::Text("pulchra:server-profile:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone()){return Err(invalid());}
    let op=fixed(&v[4])?;let identity=fixed(&v[5])?;let device=fixed(&v[6])?;let V::Text(kind)=&v[7] else{return Err(invalid());};let expected=counter(&v[8])?;let V::Map(p)=&v[9] else{return Err(invalid());};
    let (listed,username,name,bio)=match kind.as_str(){
        "profile.publish"=>{fields(p,if p.contains_key(&4){5}else{4})?;if let Some(v)=p.get(&4){let encoded=text(v,24576)?;let mut value:Value=serde_json::from_str(&encoded).map_err(|_|invalid())?;for section in ["profilePicture","profileTheme"]{if let Some(part)=value.get_mut(section).and_then(Value::as_object_mut){part.remove("publicImage");}}if serde_json::to_vec(&value).map_err(|_|invalid())?.len()>8192{return Err(invalid())}let object=value.as_object().ok_or_else(invalid)?;if object.keys().any(|key|!matches!(key.as_str(),"profilePicture"|"displayNameStyle"|"profileTheme"|"typingIndicator")){return Err(invalid())}}let V::Bool(listed)=p[&0] else{return Err(invalid());};let username=text(&p[&1],32)?;if username.len()<3||!username.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'_'){return Err(invalid());}let name=text(&p[&2],128)?;if name.trim().is_empty(){return Err(invalid());}let bio=text(&p[&3],2048)?;(listed,username,name,bio)},
        "profile.private"=>{fields(p,1)?;if !matches!(&p[&0],V::Bytes(b) if (16..=65536).contains(&b.len())){return Err(invalid());}(false,String::new(),String::new(),String::new())},
        _=>return Err(invalid()),
    };
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;if actor.identity.as_slice()!=identity||actor.device.as_slice()!=device{return Err(auth::unauthorized());}if !actor.scopes.contains(&2){return Err(forbidden());}actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
    let hash=digest(&[&record,&ed,&ml]).to_vec();let lock=i64::from_be_bytes(digest(&[b"profile",&identity])[..8].try_into().map_err(|_|invalid())?);tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&lock]).await.map_err(|_|unavailable())?;
    let response=|revision:i64|json!({"revision":revision.to_string(),"kind":kind});
    if let Some(prior)=tx.query_opt("SELECT request_digest,revision FROM profile_receipts WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&identity,&device,&op]).await.map_err(|_|unavailable())?{if prior.get::<_,Vec<u8>>(0)!=hash{return Err(conflict());}let result=response(prior.get(1));tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::CREATED,Json(result)));}
    let revision=tx.query_opt("SELECT revision FROM profiles WHERE identity_id=$1 AND kind=$2 FOR UPDATE",&[&identity,kind]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,i64>(0)).unwrap_or(0);if expected!=revision{return Err(conflict());}let next=revision.checked_add(1).ok_or_else(conflict)?;
    if kind=="profile.publish"{if let Some(V::Text(encoded))=p.get(&4){
        let appearance:Value=serde_json::from_str(encoded).map_err(|_|invalid())?;
        for (section,field) in [("profilePicture","imageMediaID"),("profileTheme","pageBackgroundMediaID")]{
            let image=&appearance[section];
            if let Some(descriptor)=image.get("publicImage"){
                if !listed||!descriptor.is_object(){return Err(invalid())}
                let file=parse_id("blob_",image[field].as_str().ok_or_else(invalid)?).map_err(|_|invalid())?.to_vec();
                let scope=parse_id("scope_",descriptor["scopeId"].as_str().ok_or_else(invalid)?).map_err(|_|invalid())?.to_vec();
                tx.query_opt("SELECT 1 FROM blobs b JOIN scopes s ON s.id=b.scope_id JOIN devices d ON d.id=b.owner_device
                    WHERE b.id=$1 AND s.id=$2 AND s.owner_identity=$3 AND d.identity_id=$3 AND s.kind='profile'
                    AND NOT s.deleted AND b.state='committed'",&[&file,&scope,&identity]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
            }
        }
    }}
    if listed {
        auth::lock_username(&tx,&username).await?;
        if tx.query_opt("SELECT 1 FROM accounts WHERE username=$1 AND id<>$2",&[&username,&identity]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
    }
    tx.execute("INSERT INTO profiles VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(identity_id,kind) DO UPDATE SET revision=EXCLUDED.revision,device_id=EXCLUDED.device_id,listed=EXCLUDED.listed,username=EXCLUDED.username,display_name=EXCLUDED.display_name,bio=EXCLUDED.bio,record=EXCLUDED.record,ed_signature=EXCLUDED.ed_signature,ml_signature=EXCLUDED.ml_signature",&[&identity,kind,&next,&device,&listed,&username,&name,&bio,&record,&ed,&ml]).await.map_err(|e|if e.code()==Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION){conflict()}else{unavailable()})?;
    tx.execute("INSERT INTO profile_receipts VALUES($1,$2,$3,$4,$5,$6)",&[&identity,&device,&op,&hash,kind,&next]).await.map_err(|_|unavailable())?;tx.commit().await.map_err(|_|unavailable())?;Ok((StatusCode::CREATED,Json(response(next))))
}
pub(crate) fn envelope(row:&tokio_postgres::Row)->Result<Value,Error>{
    let identity:Vec<u8>=row.get(0);Ok(json!({"identityId":human_id("pid_",&identity.as_slice().try_into().map_err(|_|unavailable())?),"revision":row.get::<_,i64>(1).to_string(),"record":STANDARD.encode(row.get::<_,Vec<u8>>(2)),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(3)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(4)),"certificate":STANDARD.encode(row.get::<_,Vec<u8>>(5)),"rootEd":STANDARD.encode(row.get::<_,Vec<u8>>(6)),"rootMl":STANDARD.encode(row.get::<_,Vec<u8>>(7))}))
}
// Registration belongs to the server account, outside the signed profile record.
fn public_envelope(row:&tokio_postgres::Row)->Result<Value,Error>{
    let mut result=envelope(row)?;
    result["registeredAtUnixMs"]=json!(row.get::<_,Option<i64>>("registered_at_unix_ms"));
    Ok(result)
}
async fn fetch(config:Arc<Config>,headers:HeaderMap,id:String,private:bool)->Result<Json<Value>,Error>{
    let identity=parse_id("pid_",&id).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let own=actor.identity.as_slice()==identity;if private&&!own{return Err(forbidden());}
    if crate::social::blocked(&tx,&actor.identity.to_vec(),&identity).await?{return Err(Error(StatusCode::NOT_FOUND,"profile_unavailable"));}
    let kind=if private{"profile.private"}else{"profile.publish"};
    let row=tx.query_opt("SELECT p.identity_id,p.revision,p.record,p.ed_signature,p.ml_signature,d.certificate,a.root_ed,a.root_ml,a.registered_at_unix_ms FROM profiles p JOIN accounts a ON a.id=p.identity_id JOIN devices d ON d.id=p.device_id WHERE p.identity_id=$1 AND p.kind=$2 AND a.active AND(p.listed OR $3) FOR SHARE OF p,a",&[&identity,&kind,&own]).await.map_err(|_|unavailable())?.ok_or(Error(StatusCode::NOT_FOUND,"profile_unavailable"))?;
    let result=if private{envelope(&row)?}else{public_envelope(&row)?};tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}
pub async fn public(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Value>,Error>{fetch(config,headers,id,false).await}
pub async fn private(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Value>,Error>{fetch(config,headers,id,true).await}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Search{after:String,limit:u32,q:String}
pub async fn directory(State(config):State<Arc<Config>>,headers:HeaderMap,query:Result<Query<Search>,QueryRejection>)->Result<Json<Value>,Error>{
    let Query(q)=query.map_err(|_|invalid())?;if !(1..=50).contains(&q.limit)||q.q.len()>128||(!q.q.is_empty()&&q.q.chars().count()<3)||q.q.chars().any(char::is_control){return Err(invalid());}
    let after=if q.after.is_empty(){vec![0;32]}else{parse_id("pid_",&q.after).map_err(|_|invalid())?.to_vec()};
    let search=format!("%{}%",q.q.to_lowercase().replace('\\',"\\\\").replace('%',"\\%").replace('_',"\\_"));
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
    let rows=tx.query("SELECT p.identity_id,p.revision,p.record,p.ed_signature,p.ml_signature,d.certificate,a.root_ed,a.root_ml,a.registered_at_unix_ms FROM profiles p JOIN accounts a ON a.id=p.identity_id JOIN devices d ON d.id=p.device_id WHERE p.kind='profile.publish' AND p.listed AND a.active AND NOT EXISTS(SELECT 1 FROM bot_identities bot WHERE bot.identity_id=p.identity_id) AND p.identity_id>$1 AND NOT EXISTS(SELECT 1 FROM social_edges b WHERE b.kind='block' AND((b.actor=$4 AND b.target=p.identity_id)OR(b.target=$4 AND b.actor=p.identity_id))) AND lower(p.username||' '||p.display_name) LIKE $2 ORDER BY p.identity_id LIMIT $3 FOR SHARE OF p,a",&[&after,&search,&i64::from(q.limit),&actor.identity.to_vec()]).await.map_err(|_|unavailable())?;
    let items=rows.iter().map(public_envelope).collect::<Result<Vec<_>,_>>()?;let next=items.last().map(|item|item["identityId"].clone());tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":next,"rescanOnChange":true})))
}

// Server-owned registration metadata is separate from signed public profile claims.
pub async fn own_metadata(State(config):State<Arc<Config>>,headers:HeaderMap)->Result<Json<Value>,Error>{
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 let row=tx.query_one("SELECT registered_at_unix_ms,EXISTS(SELECT 1 FROM profiles p WHERE p.identity_id=a.id AND p.kind='profile.publish') FROM accounts a WHERE a.id=$1",&[&actor.identity.to_vec()]).await.map_err(|_|unavailable())?;
 let result=json!({"identityId":human_id("pid_",&actor.identity),"registeredAtUnixMs":row.get::<_,Option<i64>>(0),"published":row.get::<_,bool>(1)});
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}
