//! Current-generation opaque packages only. Signatures bind packet hashes, so a
//! read can disclose only its recipient's packet without disclosing other packets.
use super::*;
use pulchra_server::wire::{CborValue as V,decode,encode,DecodeLimits};
use crate::conversations::{fixed,counter};
#[derive(Deserialize)]#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Packet {device_id:String,package:String}
#[derive(Deserialize)]#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Publication {record:String,ed25519:String,ml_dsa65:String,packages:Vec<Packet>}

pub(crate) async fn fence(tx:&Transaction<'_>,call:&Vec<u8>,actor:&pulchra_server::security::Certificate)->Result<(Vec<u8>,i64,Vec<(Vec<u8>,Vec<u8>)>,[u8;32]),Error>{
 fence_inner(tx,call,actor,true).await
}
pub(crate) async fn transport_fence(tx:&Transaction<'_>,call:&Vec<u8>,actor:&pulchra_server::security::Certificate)->Result<(Vec<u8>,i64,Vec<(Vec<u8>,Vec<u8>)>,[u8;32]),Error>{
 fence_inner(tx,call,actor,false).await
}
async fn fence_inner(tx:&Transaction<'_>,call:&Vec<u8>,actor:&pulchra_server::security::Certificate,reconcile:bool)->Result<(Vec<u8>,i64,Vec<(Vec<u8>,Vec<u8>)>,[u8;32]),Error>{
 if !actor.scopes.contains(&1){return Err(forbidden());}
 let scope:Vec<u8>=tx.query_opt("SELECT scope_id FROM media_calls WHERE id=$1",&[call]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);
 let root=channels::lock(tx,&scope,reconcile).await?;
 channels::require_device(tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
 let row=tx.query_opt(if reconcile{"SELECT kind FROM media_calls WHERE id=$1 FOR UPDATE"}else{"SELECT kind FROM media_calls WHERE id=$1 FOR SHARE"},&[call]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
 validate_roster(tx,call,&scope,&root,kind(&row.get::<_,String>(0))?,auth::now()?,reconcile).await?;
 let row=tx.query_one("SELECT generation,closed FROM media_calls WHERE id=$1",&[call]).await.map_err(|_|unavailable())?;
 if row.get::<_,bool>(1){return Err(gone());}let generation:i64=row.get(0);
 let members=tx.query("SELECT identity_id,device_id FROM media_call_devices WHERE call_id=$1 ORDER BY device_id",&[call]).await.map_err(|_|unavailable())?.into_iter().map(|r|(r.get(0),r.get(1))).collect::<Vec<(Vec<u8>,Vec<u8>)>>();
 if !members.iter().any(|(i,d)|i.as_slice()==actor.identity&&d.as_slice()==actor.device){return Err(forbidden());}
 let roster=encode(&V::Array(vec![V::Text("pulchra:media-roster:v1".into()),V::Bytes(call.clone()),V::Unsigned(generation as u64),V::Array(members.iter().map(|(i,d)|V::Array(vec![V::Bytes(i.clone()),V::Bytes(d.clone())])).collect())]),DecodeLimits::bounded(4096)).map_err(|_|unavailable())?;
 Ok((scope,generation,members,digest(&[&roster])))
}
pub async fn publish(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>,request:Result<Json<Publication>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{
 let call=parse_id("call_",&id).map_err(|_|invalid())?.to_vec();let Json(input)=request.map_err(|_|invalid())?;
 let record=auth::bytes(&input.record,None)?;let ed=auth::bytes(&input.ed25519,Some(64))?;let ml=auth::bytes(&input.ml_dsa65,Some(3309))?;
 let V::Array(v)=decode(&record,DecodeLimits{max_collection_items:48,max_nodes:128,max_nesting_depth:4,..DecodeLimits::bounded(16384)}).map_err(|_|invalid())? else{return Err(invalid())};
 if v.len()!=14||v[0]!=V::Text("pulchra:media-keys:v1".into())||v[1]!=V::Unsigned(1)||fixed(&v[2])?!=auth::network(&config)||v[3]!=V::Text(config.public_origin.clone())||fixed(&v[8])?!=call{return Err(invalid());}
 fixed(&v[4])?;let issued=counter(&v[13])?;let now=auth::now()?;if issued>now+2||issued.checked_add(30).is_none_or(|expires|expires<=now){return Err(conflict());}
 let V::Array(manifest)=&v[12] else{return Err(invalid())};if input.packages.is_empty()||input.packages.len()>16||manifest.len()!=input.packages.len(){return Err(invalid());}
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;if fixed(&v[5])?!=actor.identity||fixed(&v[6])?!=actor.device{return Err(auth::unauthorized());}actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
 let (scope,generation,members,roster)=fence(&tx,&call,&actor).await?;
 if members.first().is_none_or(|(_,d)|d.as_slice()!=actor.device){return Err(forbidden());}
 if fixed(&v[7])?!=scope||counter(&v[9])?!=generation||fixed(&v[10])?!=roster||members.len()!=manifest.len(){return Err(conflict());}let commitment=fixed(&v[11])?;
 let mut packets=Vec::new();
 for (((identity,device),entry),packet) in members.iter().zip(manifest).zip(input.packages){
  let V::Array(entry)=entry else{return Err(invalid())};if entry.len()!=3||fixed(&entry[0])?!=*identity||fixed(&entry[1])?!=*device||parse_id("pdev_",&packet.device_id).map_err(|_|invalid())?.as_slice()!=device{return Err(invalid());}
  let bytes=auth::bytes(&packet.package,None)?;if bytes.is_empty()||bytes.len()>16384||fixed(&entry[2])?!=digest(&[&bytes]){return Err(invalid());}packets.push((device.clone(),bytes));
 }
 let fingerprint=digest(&[&record,&ed,&ml]).to_vec();
 if let Some(row)=tx.query_opt("SELECT digest FROM media_key_publications WHERE call_id=$1",&[&call]).await.map_err(|_|unavailable())?{if row.get::<_,Vec<u8>>(0)!=fingerprint{return Err(conflict());}}
 else{
  tx.execute("INSERT INTO media_key_publications VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",&[&call,&generation,&actor.device.to_vec(),&roster.to_vec(),&commitment,&record,&ed,&ml,&fingerprint]).await.map_err(|_|unavailable())?;
  for (device,bytes) in packets{tx.execute("INSERT INTO media_key_packages VALUES($1,$2,$3)",&[&call,&device,&bytes]).await.map_err(|_|unavailable())?;}
 }
 tx.commit().await.map_err(|_|unavailable())?;Ok((StatusCode::CREATED,Json(json!({"callId":id,"generation":generation.to_string(),"rosterDigest":STANDARD.encode(roster),"commitment":STANDARD.encode(commitment)}))))
}
pub async fn read(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Value>,Error>{
 let call=parse_id("call_",&id).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 let (_,generation,_,roster)=fence(&tx,&call,&actor).await?;
 let row=tx.query_opt("SELECT p.commitment,p.record,p.ed,p.ml,k.package,d.certificate,a.root_ed,a.root_ml FROM media_key_publications p JOIN media_key_packages k ON k.call_id=p.call_id JOIN devices d ON d.id=p.publisher JOIN signing_identities a ON a.id=d.identity_id WHERE p.call_id=$1 AND p.generation=$2 AND k.device_id=$3",&[&call,&generation,&actor.device.to_vec()]).await.map_err(|_|unavailable())?;
 let answer=if let Some(r)=row{json!({"callId":id,"generation":generation.to_string(),"rosterDigest":STANDARD.encode(roster),"commitment":STANDARD.encode(r.get::<_,Vec<u8>>(0)),"record":STANDARD.encode(r.get::<_,Vec<u8>>(1)),"ed25519":STANDARD.encode(r.get::<_,Vec<u8>>(2)),"mlDsa65":STANDARD.encode(r.get::<_,Vec<u8>>(3)),"keyPackage":STANDARD.encode(r.get::<_,Vec<u8>>(4)),"certificate":STANDARD.encode(r.get::<_,Vec<u8>>(5)),"rootEd":STANDARD.encode(r.get::<_,Vec<u8>>(6)),"rootMl":STANDARD.encode(r.get::<_,Vec<u8>>(7)),"status":"available"})}else{json!({"callId":id,"generation":generation.to_string(),"status":"pending_keys"})};
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(answer))
}
