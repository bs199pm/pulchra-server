//! Short-lived hints are process-local leases, not durable history or reachability.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,social,conversations::{fixed,counter,fields,encrypted_message,forbidden,conflict}};
use pulchra_server::{wire::{CborValue as V,decode,DecodeLimits},security::{parse_id,human_id,digest}};
use std::{collections::HashMap,sync::{Arc,Mutex,OnceLock}};
use axum::{Json,extract::{State,Path,Query,rejection::{JsonRejection,QueryRejection}},http::{HeaderMap,StatusCode}};use serde::Deserialize;use serde_json::{Value,json};use base64::{Engine,engine::general_purpose::STANDARD};
type Key=(Vec<u8>,Vec<u8>,String);
#[derive(Clone)]struct Signal{identity:Vec<u8>,revision:i64,expires:i64,retain_until:i64,active:bool,record:Vec<u8>,ed:Vec<u8>,ml:Vec<u8>,hash:[u8;32]}
static BOOT:OnceLock<[u8;32]>=OnceLock::new();static SIGNALS:OnceLock<Mutex<HashMap<Key,Signal>>>=OnceLock::new();
fn boot()->Result<&'static [u8;32],Error>{if BOOT.get().is_none(){let mut bytes=[0;32];getrandom::fill(&mut bytes).map_err(|_|unavailable())?;let _=BOOT.set(bytes);}BOOT.get().ok_or_else(unavailable)}
// One order for each lease and authenticated reader session within this server boot.
const ORDERED_BASE:u64=1 << 40;
static ORDER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(ORDERED_BASE);
pub(crate) fn fence()->Result<Value,Error>{
 let order=ORDER.fetch_update(std::sync::atomic::Ordering::Relaxed,std::sync::atomic::Ordering::Relaxed,|n|(n<i64::MAX as u64).then_some(n+1)).map_err(|_|unavailable())?;
 Ok(json!({"bootId":STANDARD.encode(boot()?),"order":order.to_string()}))
}
#[derive(Deserialize)] pub struct LeaseOptions { ordered:Option<bool> }
fn entries()->&'static Mutex<HashMap<Key,Signal>>{SIGNALS.get_or_init(||Mutex::new(HashMap::new()))}
fn ttl(kind:&str)->Result<i64,Error>{match kind{"typing"=>Ok(8),"presence"|"call"|"activity"|"viewing"=>Ok(30),_=>Err(invalid())}}
pub(crate) fn permission(kind:&str)->i64 {match kind {"typing"=>3,"call"=>1|(1<<6),"activity"=>1|(1<<14),_=>1}}
pub async fn session(State(config):State<Arc<Config>>,Query(options):Query<LeaseOptions>,headers:HeaderMap)->Result<Json<Value>,Error>{let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;auth::authenticate(&tx,&config,&headers).await?;tx.commit().await.map_err(|_|unavailable())?;let mut lease=json!({"bootId":STANDARD.encode(boot()?),"serverTime":auth::now()?.to_string(),"typingSeconds":8,"presenceSeconds":30,"callSeconds":30,"activitySeconds":30,"mediaService":null,"mediaCredentialsAvailable":false});if options.ordered==Some(true){lease["order"]=fence()?["order"].clone();}Ok(Json(lease))}
#[derive(Deserialize)]#[serde(rename_all="camelCase",deny_unknown_fields)]pub struct Signed{record:String,ed25519:String,ml_dsa65:String}
pub async fn publish(State(config):State<Arc<Config>>,axum::Extension(changes):axum::Extension<crate::change_stream::Changes>,headers:HeaderMap,request:Result<Json<Signed>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{let Json(request)=request.map_err(|_|invalid())?;let record=auth::bytes(&request.record,None)?;let ed=auth::bytes(&request.ed25519,Some(64))?;let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;let V::Array(v)=decode(&record,DecodeLimits::bounded(16384)).map_err(|_|invalid())? else{return Err(invalid());};if v.len()!=12||v[0]!=V::Text("pulchra:server-signal:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone()){return Err(invalid());}let instance=fixed(&v[4])?;let identity=fixed(&v[5])?;let device=fixed(&v[6])?;let scope=fixed(&v[7])?;let V::Text(kind)=&v[8] else{return Err(invalid());};let seconds=ttl(kind)?;let revision=counter(&v[9])?;let issued=counter(&v[10])?;let V::Map(p)=&v[11] else{return Err(invalid());};fields(p,2)?;let V::Bool(active)=p[&0] else{return Err(invalid());};if !matches!(&p[&1],V::Bytes(b) if b.len()<=4096){return Err(invalid());}if kind=="presence"{
 let V::Bytes(encoded)=&p[&1] else{return Err(invalid())};
 let V::Array(plain)=decode(encoded,DecodeLimits::bounded(256)).map_err(|_|invalid())? else{return Err(invalid())};
 if scope!=identity||plain.len()!=4||plain[..3]!=[V::Unsigned(1),V::Text("presence".into()),V::Bool(active)]{return Err(invalid())}
 if active{if !matches!(&plain[3],V::Text(status) if matches!(status.as_str(),"online"|"away"|"busy"|"offline")){return Err(invalid())}}else if plain[3]!=V::Null{return Err(invalid())}
 }else{encrypted_message(&p[&1])?;}
 if matches!(kind.as_str(),"typing"|"presence"|"viewing") && revision as u64>=ORDER.load(std::sync::atomic::Ordering::Relaxed){return Err(invalid())}
 if instance.as_slice()!=boot()?{return Err(Error(axum::http::StatusCode::CONFLICT,"SIGNAL_SERVER_RESTARTED"));}
 let now=auth::now()?;let expires=issued.checked_add(seconds).ok_or_else(invalid)?;
 if revision==0{return Err(invalid());}
 if issued>now+2{return Err(Error(axum::http::StatusCode::BAD_REQUEST,"SIGNAL_TIMESTAMP_FUTURE"));}
 if expires<=now{return Err(Error(axum::http::StatusCode::BAD_REQUEST,"SIGNAL_LEASE_EXPIRED"));}
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;if actor.identity.as_slice()!=identity||actor.device.as_slice()!=device{return Err(auth::unauthorized());}if !actor.scopes.contains(&1){return Err(forbidden());}actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;if kind!="presence"{let root=channels::lock(&tx,&scope,false).await?;channels::require_device(&tx,&scope,&root,&identity,&device,permission(kind)).await?;}
 let hash=digest(&[&record,&ed,&ml]);let key=(scope.clone(),device.clone(),kind.clone());{
  let mut entries=entries().lock().map_err(|_|unavailable())?;entries.retain(|_,s|s.retain_until>now);
  if let Some(prior)=entries.get(&key){if revision<prior.revision||(revision==prior.revision&&hash!=prior.hash){return Err(conflict());}}
  if !entries.contains_key(&key)&&(entries.len()>=4096||entries.keys().filter(|k|k.0==scope).count()>=128||entries.values().filter(|s|s.identity==identity).count()>=64){return Err(Error(StatusCode::TOO_MANY_REQUESTS,"signal_limit"));}
  entries.insert(key,Signal{identity:identity.clone(),revision,expires,retain_until:now+seconds+2,active,record,ed,ml,hash});
 }tx.commit().await.map_err(|_|unavailable())?;if kind=="presence"{changes.presence(&identity);}else{changes.signal(&connection.client,&scope,kind,identity,device).await;}Ok((StatusCode::CREATED,Json(json!({"revision":revision.to_string(),"expiresAt":expires.to_string(),"durable":false}))))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub struct Page{kind:String,after:String,limit:u32}
pub async fn list(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{let Query(page)=query.map_err(|_|invalid())?;ttl(&page.kind)?;if !(1..=100).contains(&page.limit){return Err(invalid());}let scope=parse_id(if page.kind=="presence"{"pid_"}else{"scope_"},&scope).map_err(|_|invalid())?.to_vec();let after=if page.after.is_empty(){vec![0;32]}else{parse_id("pdev_",&page.after).map_err(|_|invalid())?.to_vec()};let now=auth::now()?;
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let viewer=actor.identity.to_vec();let root=if page.kind=="presence"{
  presence_visible(&tx,&viewer,&scope).await?;None
 }else{let root=channels::lock(&tx,&scope,false).await?;channels::require_device(&tx,&scope,&root,&viewer,&actor.device.to_vec(),1).await?;Some(root)};
 let mut candidates={let mut entries=entries().lock().map_err(|_|unavailable())?;entries.retain(|_,s|s.retain_until>now);entries.iter().filter(|(k,s)|k.0==scope&&k.2==page.kind&&k.1>after&&s.active&&s.expires>now).map(|(k,s)|(k.1.clone(),s.clone())).collect::<Vec<_>>()};candidates.sort_by(|a,b|a.0.cmp(&b.0));let mut items=Vec::new();
 for (device,s) in candidates{let authority=tx.query_opt("SELECT d.certificate,a.root_ed,a.root_ml FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND a.id=$2 AND d.active AND a.active FOR SHARE OF d,a",&[&device,&s.identity]).await.map_err(|_|unavailable())?;let Some(authority)=authority else{continue;};if let Some(root)=&root{match channels::require_device(&tx,&scope,root,&s.identity,&device,permission(&page.kind)).await{Ok(())=>{},Err(e) if e.0==StatusCode::FORBIDDEN||e.0==StatusCode::GONE=>continue,Err(e)=>return Err(e)}}social::pair_lock(&tx,&viewer,&s.identity,false).await?;if social::blocked(&tx,&viewer,&s.identity).await?{continue;}
  items.push(json!({"deviceId":human_id("pdev_",&device.as_slice().try_into().map_err(|_|unavailable())?),"expiresAt":s.expires.to_string(),"record":STANDARD.encode(s.record),"ed25519":STANDARD.encode(s.ed),"mlDsa65":STANDARD.encode(s.ml),"certificate":STANDARD.encode(authority.get::<_,Vec<u8>>(0)),"rootEd":STANDARD.encode(authority.get::<_,Vec<u8>>(1)),"rootMl":STANDARD.encode(authority.get::<_,Vec<u8>>(2))}));if items.len()>=page.limit as usize{break;}
 }let next=items.last().map(|v|v["deviceId"].clone());tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"items":items,"next":next,"bootId":STANDARD.encode(boot()?),"rescanOnChange":true,"absence":"unknown"})))
}

pub(crate) async fn presence_visible(tx:&tokio_postgres::Transaction<'_>,viewer:&Vec<u8>,identity:&Vec<u8>)->Result<(),Error>{
 let visible=viewer==identity||tx.query_one("SELECT EXISTS(SELECT 1 FROM profiles WHERE identity_id=$1 AND kind='profile.publish' AND listed) OR EXISTS(SELECT 1 FROM memberships a JOIN memberships b USING(scope_id) WHERE a.identity_id=$1 AND b.identity_id=$2 AND a.accepted AND b.accepted)
 OR EXISTS(SELECT 1 FROM join_requests j JOIN scopes s ON s.id=j.scope_id JOIN invitations i ON i.scope_id=j.scope_id AND i.verifier=j.verifier
 WHERE j.identity_id=$1 AND s.owner_identity=$2 AND NOT s.deleted AND j.status='pending' AND NOT i.revoked AND NOT i.removed
 AND (i.expires IS NULL OR i.expires>extract(epoch FROM now())))",&[identity,viewer]).await.map_err(|_|unavailable())?.get::<_,bool>(0);
 if visible{Ok(())}else{Err(Error(axum::http::StatusCode::FORBIDDEN,"PRESENCE_NOT_VISIBLE"))}
}
