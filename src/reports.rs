//! Explicit client-encrypted disclosure. Case authority never supplies decryption keys.
use tokio_postgres::types::Type;
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,conversations::{fixed,counter,fields,package,encrypted_message,forbidden,conflict}};
use pulchra_server::{security::{digest,parse_id},wire::{CborValue as V,decode,DecodeLimits}};
use axum::{Json,extract::{State,Path,Query,rejection::{JsonRejection,QueryRejection}},http::{HeaderMap,StatusCode}};
use tokio_postgres::Transaction;
use std::{sync::Arc,collections::{BTreeMap,HashSet}};
use serde::Deserialize;use serde_json::{Value,json};use base64::{Engine,engine::general_purpose::STANDARD};
const SUBMIT:i64=1<<24;const READ:i64=1<<25;const REVIEW:i64=1<<26;
#[derive(Deserialize)]#[serde(rename_all="camelCase",deny_unknown_fields)]pub struct Signed{record:String,ed25519:String,ml_dsa65:String,anonymous_proof:Option<auth::Proof>,removal:Option<crate::conversations::Envelope>}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]pub struct Page{after:String,limit:u32}
struct Case{root:Vec<u8>,reporter:Vec<u8>,subject:Vec<u8>,public_identity:Vec<u8>,public_device:Vec<u8>,head:i64,state:i16,appeal:i16,content_key:Option<Vec<u8>>,decision_report:Option<Vec<u8>>,expected_images:i16,appeal_target:Option<i64>,direct:bool}
async fn case(tx:&Transaction<'_>,id:&Vec<u8>)->Result<Case,Error>{let r=tx.query_opt("SELECT root_id,reporter,COALESCE(subject,decode('','hex')),COALESCE(subject_identity,decode('','hex')),COALESCE(subject_device,decode('','hex')),head,state,appeal,content_key,decision_report,expected_images,appeal_target,direct_action FROM report_cases WHERE id=$1",&[id]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;Ok(Case{root:r.get(0),reporter:r.get(1),subject:r.get(2),public_identity:r.get(3),public_device:r.get(4),head:r.get(5),state:r.get(6),appeal:r.get(7),content_key:r.get(8),decision_report:r.get(9),expected_images:r.get(10),appeal_target:r.get(11),direct:r.get(12)})}
async fn sources_access(tx:&Transaction<'_>,id:&Vec<u8>,actor:&Vec<u8>,device:Option<&Vec<u8>>)->Result<(),Error>{for r in tx.query("SELECT DISTINCT scope_id FROM report_sources WHERE case_id=$1 ORDER BY scope_id",&[id]).await.map_err(|_|unavailable())?{let source:Vec<u8>=r.get(0);let root=channels::lock(tx,&source,false).await?;if let Some(device)=device{channels::require_device(tx,&source,&root,actor,device,1).await?;}else{channels::require(tx,&source,&root,actor,1).await?;}}Ok(())}
async fn staff(tx:&Transaction<'_>,id:&Vec<u8>,c:&Case,actor:&Vec<u8>,device:Option<&Vec<u8>>,write:bool)->Result<(),Error>{
 if actor==&c.subject{return Err(forbidden());}
 if c.direct && actor==&c.reporter{
  direct_authority(tx,&c.root,actor).await?;
  return sources_access(tx,id,actor,device).await
 }
 if tx.query_opt("SELECT identity_id FROM report_readers WHERE case_id=$1 AND identity_id=$2",&[id,actor]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden());}
 let needed=1|READ|if write{REVIEW}else{0};if let Some(device)=device{channels::require_device(tx,&c.root,&c.root,actor,device,needed).await?;}else{channels::require(tx,&c.root,&c.root,actor,needed).await?;}sources_access(tx,id,actor,device).await
}
// Ordinary channel custody is reused; only case authority chooses its audience.
pub async fn discussion_create_authorize(tx:&Transaction<'_>,id:&Vec<u8>,root:&Vec<u8>,scope:&Vec<u8>,actor:&Vec<u8>)->Result<(),Error>{
 let c=case(tx,id).await?;if &c.root!=root{return Err(forbidden())}channels::lock(tx,id,true).await?;staff(tx,id,&c,actor,None,true).await?;
 if let Some(row)=tx.query_opt("SELECT discussion_scope_id FROM report_cases WHERE id=$1 AND discussion_scope_id IS NOT NULL",&[id]).await.map_err(|_|unavailable())?{if row.get::<_,Vec<u8>>(0)!=*scope{return Err(conflict())}}Ok(())
}
pub async fn discussion_permissions(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,device:Option<&Vec<u8>>)->Result<Option<i64>,Error>{
 let Some(row)=tx.query_typed_opt("SELECT id FROM report_cases WHERE discussion_scope_id=$1",&[(scope,Type::BYTEA)]).await.map_err(|_|unavailable())? else{return Ok(None)};
 let id:Vec<u8>=row.get(0);let c=case(tx,&id).await?;staff(tx,&id,&c,actor,device,false).await?;
 let writable=match staff(tx,&id,&c,actor,device,true).await{Ok(())=>true,Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>false,Err(e)=>return Err(e)};
 Ok(Some(if writable{1|2|4|8|32|128|(1<<41)|(1<<42)|(1<<43)|(1<<45)|(1<<46)|(1<<47)|(1<<48)|(1<<49)}else{1}))
}
// Called from channel authority; original sources cannot themselves be report scopes.
pub async fn private_gate(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,device:Option<&Vec<u8>>,needed:i64)->Result<bool,Error>{
 let kind=tx.query_typed_one("SELECT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=$1),EXISTS(SELECT 1 FROM report_cases WHERE id=$1)",&[(scope,Type::BYTEA)]).await.map_err(|_|unavailable())?;
 if kind.get::<_,bool>(0){
  let bits=discussion_permissions(tx,scope,actor,device).await?.ok_or_else(forbidden)?;
  if bits&needed!=needed{return Err(forbidden())}return Ok(true)
 }
 if !kind.get::<_,bool>(1){return Ok(false);}let c=case(tx,scope).await?;
 if actor==&c.reporter{let required=1|if needed&!1!=0{SUBMIT}else{0};if let Some(device)=device{channels::require_device(tx,&c.root,&c.root,actor,device,required).await?;}else{channels::require(tx,&c.root,&c.root,actor,required).await?;}sources_access(tx,scope,actor,device).await?;}else{staff(tx,scope,&c,actor,device,needed&!1!=0).await?;}Ok(true)
}
pub async fn operation_gate(tx:&Transaction<'_>,scope:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
 if tx.query_typed_opt("SELECT id FROM report_cases WHERE discussion_scope_id=$1",&[(scope,Type::BYTEA)]).await.map_err(|_|unavailable())?.is_some(){
  if kind.starts_with("message.")||kind.starts_with("blob.")||matches!(kind,"channel.create"|"channel.grant"|"key.grant"|"key.provision"){return Ok(())}return Err(forbidden())
 }
 if tx.query_typed_opt("SELECT id FROM report_cases WHERE id=$1",&[(scope,Type::BYTEA)]).await.map_err(|_|unavailable())?.is_none(){return Ok(());}
 if !matches!(kind,"blob.reserve"|"blob.commit"|"blob.reference"|"blob.release"|"blob.abandon"|"key.grant"|"key.provision"|"message.delete"){return Err(forbidden());}
 if matches!(kind,"blob.release"|"blob.abandon"|"message.delete") {let id=fixed(&p[&0])?;if tx.query_one("SELECT EXISTS(SELECT 1 FROM report_images i JOIN blobs b ON b.id=i.blob_id WHERE i.case_id=$1 AND (i.blob_id=$2 OR b.source_sequence IN(SELECT sequence FROM object_versions WHERE scope_id=$1 AND object_id=$2)))",&[scope,&id]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(forbidden());}}Ok(())
}
fn capsules(v:&V)->Result<Vec<(Vec<u8>,Vec<u8>,Vec<u8>)>,Error>{let V::Array(values)=v else{return Err(invalid());};if values.is_empty()||values.len()>32{return Err(invalid());}let mut seen=HashSet::new();let mut result=Vec::new();for entry in values{let V::Array(e)=entry else{return Err(invalid());};if e.len()!=3{return Err(invalid());}let identity=fixed(&e[0])?;let device=fixed(&e[1])?;package(&e[2])?;let V::Bytes(key)=&e[2] else{return Err(invalid());};if !seen.insert(device.clone()){return Err(invalid());}result.push((identity,device,key.clone()));}Ok(result)}
async fn active(tx:&Transaction<'_>,identity:&Vec<u8>,device:&Vec<u8>)->Result<(),Error>{tx.query_opt("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND a.id=$2 AND d.active AND a.active FOR SHARE OF d,a",&[device,identity]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;Ok(())}
async fn recipient(tx:&Transaction<'_>,id:&Vec<u8>,c:&Case,identity:&Vec<u8>,device:&Vec<u8>,section:i16)->Result<(),Error>{
 if section>=2&&identity==&c.public_identity&&(c.public_identity==c.subject||device==&c.public_device){
  if c.public_identity==c.subject{active(tx,&c.subject,device).await?;}else{let r=tx.query_opt("SELECT author_device FROM anonymous_identities WHERE identity_id=$1 AND device_id=$2 AND author_id=$3",&[identity,device,&c.subject]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;active(tx,&c.subject,&r.get(0)).await?;}return Ok(());
 }
 active(tx,identity,device).await?;if section==0&&identity==&c.reporter{channels::require_device(tx,&c.root,&c.root,identity,device,1).await?;sources_access(tx,id,identity,Some(device)).await?;}else{staff(tx,id,c,identity,Some(device),false).await?;}Ok(())
}
fn expected_images(p:&BTreeMap<u64,V>)->Result<i16,Error>{
 if p.len()==5{fields(p,5)?;return Ok(0)}fields(p,6)?;
 match p.get(&5){Some(V::Unsigned(n)) if *n<=4=>Ok(*n as i16),_=>Err(invalid())}
}
async fn images_ready(tx:&Transaction<'_>,id:&Vec<u8>,c:&Case)->Result<bool,Error>{
 Ok(tx.query_one("SELECT count(*) FROM report_images WHERE case_id=$1",&[id]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=i64::from(c.expected_images))
}
pub(crate) async fn direct_authority(tx:&Transaction<'_>,root:&Vec<u8>,actor:&Vec<u8>)->Result<i64,Error>{
 let (bits,rank)=crate::permissions::effective(tx,root,actor).await?;
 if bits&1==0||bits&((1<<29)|(1<<30)|(1<<31))==0{return Err(forbidden())}Ok(rank)
}
async fn create(tx:&Transaction<'_>,id:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,p:&BTreeMap<u64,V>,epoch:i64,direct:bool)->Result<(),Error>{
 let image_count=expected_images(p)?;let root=fixed(&p[&0])?;if channels::lock(tx,&root,true).await?!=root{return Err(invalid());}if direct{direct_authority(tx,&root,actor).await?;}else{channels::require_device(tx,&root,&root,actor,device,1|SUBMIT).await?;}
 let r=tx.query_one("SELECT kind,revision,key_epoch FROM scopes WHERE id=$1",&[&root]).await.map_err(|_|unavailable())?;if r.get::<_,String>(0)!="community"{return Err(invalid());}if r.get::<_,i64>(1)!=counter(&p[&1])?||r.get::<_,i64>(2)!=epoch{return Err(conflict());}
 let V::Array(sources)=&p[&2] else{return Err(invalid());};if sources.is_empty()||sources.len()>9{return Err(invalid());}let mut captured=Vec::new();let mut target=None;let mut seen=HashSet::new();
 for s in sources{let V::Array(v)=s else{return Err(invalid());};let (kind,offset)=match v.len(){4=>(0i16,0),5=>{let k=counter(&v[0])?;if k!=2&&k!=3{return Err(invalid());}(k as i16,1)},6 if counter(&v[0])?==1=>(1,1),_=>return Err(invalid())};let scope=fixed(&v[offset])?;let object=fixed(&v[offset+1])?;let revision=counter(&v[offset+2])?;let fingerprint=fixed(&v[offset+3])?;let file=if kind==1{Some(fixed(&v[5])?)}else{None};if !seen.insert((kind,scope.clone(),object.clone(),file.clone())){return Err(invalid());}if channels::lock(tx,&scope,false).await?!=root{return Err(forbidden());}
  let authority=tx.query_one("SELECT kind,revision FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?;if authority.get::<_,String>(0)!="community"{return Err(forbidden());}channels::require_device(tx,&scope,&root,actor,device,1).await?;
  let subject=if kind<=1{
   let r=tx.query_opt("SELECT o.author,o.revision,e.record,e.ed_signature,e.ml_signature FROM content_objects o JOIN events e ON e.scope_id=o.scope_id AND e.sequence=o.current_sequence WHERE o.scope_id=$1 AND o.object_id=$2 AND NOT o.deleted AND NOT EXISTS(SELECT 1 FROM case_post_hides h WHERE h.scope_id=o.scope_id AND h.object_id=o.object_id)",&[&scope,&object]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
   if let Some(blob)=&file{if tx.query_opt("SELECT 1 FROM blobs b JOIN blob_references r ON r.blob_id=b.id JOIN object_versions v ON v.scope_id=b.scope_id AND v.sequence=r.sequence WHERE b.id=$1 AND b.scope_id=$2 AND v.object_id=$3 AND r.active AND b.state='committed' LIMIT 1",&[blob,&scope,&object]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden());}}
   let record:Vec<u8>=r.get(2);if r.get::<_,i64>(1)!=revision||fingerprint!=digest(&[&record,&r.get::<_,Vec<u8>>(3),&r.get::<_,Vec<u8>>(4)]){return Err(conflict());}
   let V::Array(v)=decode(&record,DecodeLimits::bounded(131072)).map_err(|_|unavailable())? else{return Err(unavailable());};Some((r.get::<_,Vec<u8>>(0),fixed(&v[5])?,fixed(&v[6])?))
  }else{
   if authority.get::<_,i64>(1)!=revision||fingerprint!=digest(&[b"pulchra:report-authority-target:v1\0",&[kind as u8],&scope,&object,&revision.to_be_bytes()]){return Err(conflict());}
   if kind==2{if scope!=root{return Err(invalid());}let member=tx.query_opt("SELECT d.id FROM memberships m JOIN accounts a ON a.id=m.identity_id JOIN devices d ON d.identity_id=a.id WHERE m.scope_id=$1 AND m.identity_id=$2 AND a.active AND d.active ORDER BY d.id LIMIT 1",&[&root,&object]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;Some((object.clone(),object.clone(),member.get::<_,Vec<u8>>(0)))}else{if object!=scope{return Err(invalid());}None}
  };
  if captured.is_empty(){target=subject;}captured.push((scope,object,revision,fingerprint,kind,file));
 }
 let keys=capsules(&p[&3])?;let mut readers=HashSet::new();let mut owns=false;
 for (identity,recipient_device,_) in &keys{active(tx,identity,recipient_device).await?;if identity==actor{owns=true;}else{if target.as_ref().is_some_and(|(subject,_,_)|subject==identity){return Err(forbidden());}channels::require_device(tx,&root,&root,identity,recipient_device,1|READ).await?;readers.insert(identity.clone());}for (source,_,_,_,_,_) in &captured{channels::require_device(tx,source,&root,identity,recipient_device,1).await?;}}
 if direct{
  let Some((subject,_,_))=&target else{return Err(invalid())};
  if image_count!=0||captured.len()!=1||captured[0].4!=2||actor==subject||direct_authority(tx,&root,actor).await?<=crate::permissions::effective(tx,&root,subject).await?.1{return Err(forbidden())}
  readers.insert(actor.clone());
 }
 if readers.is_empty()||!owns{return Err(invalid());}
 // Root locking serializes creation and decisions for a content group. Member
 // allegations remain independent, matching the retained product behavior.
 let (source,object,_,_,kind,file)=captured.first().ok_or_else(invalid)?;
 let content_key=digest(&[b"pulchra:report-content:v1\0",&root,&kind.to_be_bytes(),source,if *kind==2{id}else{object},file.as_deref().unwrap_or_default()]).to_vec();
 let inherited=tx.query_opt("SELECT state,appeal,decision_report FROM report_cases WHERE root_id=$1 AND content_key=$2 AND decision_report IS NOT NULL LIMIT 1",&[&root,&content_key]).await.map_err(|_|unavailable())?;
 let inherited_state=if direct{1}else{inherited.as_ref().map(|r|r.get::<_,i16>(0)).unwrap_or(0)};let inherited_appeal=inherited.as_ref().map(|r|r.get::<_,i16>(1)).unwrap_or(0);let decision=inherited.as_ref().and_then(|r|r.get::<_,Option<Vec<u8>>>(2));
 tx.execute("INSERT INTO report_usage(root_id) VALUES($1) ON CONFLICT DO NOTHING",&[&root]).await.map_err(|_|unavailable())?;if inherited_state==0&&tx.query_one("SELECT open_cases FROM report_usage WHERE root_id=$1",&[&root]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=10000{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"report_limit"));}
 if tx.execute("INSERT INTO scopes(id,parent_id,private,kind,revision,key_epoch) VALUES($1,$2,true,'report',1,$3) ON CONFLICT DO NOTHING",&[id,&root,&epoch]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
 let (subject,public_identity,public_device)=match target{Some((s,i,d))=>(Some(s),Some(i),Some(d)),None=>(None,None,None)};
 tx.execute("INSERT INTO report_cases(id,root_id,reporter,subject,subject_identity,subject_device,content_key,state,appeal,decision_report,expected_images,direct_action) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",&[id,&root,actor,&subject,&public_identity,&public_device,&content_key,&inherited_state,&inherited_appeal,&decision,&image_count,&direct]).await.map_err(|_|unavailable())?;
 for (n,(scope,object,revision,fingerprint,kind,file)) in captured.iter().enumerate(){tx.execute("INSERT INTO report_sources VALUES($1,$2,$3,$4,$5,$6,$7,$8)",&[id,&(n as i16),scope,object,revision,fingerprint,kind,file]).await.map_err(|_|unavailable())?;}
 for reader in &readers{tx.execute("INSERT INTO report_readers VALUES($1,$2)",&[id,reader]).await.map_err(|_|unavailable())?;}
 readers.insert(actor.clone());for reader in readers{tx.execute("INSERT INTO channel_audience VALUES($1,$2)",&[id,&reader]).await.map_err(|_|unavailable())?;}
 tx.execute("UPDATE report_usage SET open_cases=open_cases+$2 WHERE root_id=$1",&[&root,&if inherited_state==0{1i64}else{0i64}]).await.map_err(|_|unavailable())?;crate::history::queue_scope(tx,id).await?;Ok(())
}
pub async fn operation(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Signed>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{
 let Json(request)=request.map_err(|_|invalid())?;let record=auth::bytes(&request.record,None)?;let ed=auth::bytes(&request.ed25519,Some(64))?;let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
 let V::Array(v)=decode(&record,DecodeLimits::bounded(131072)).map_err(|_|invalid())? else{return Err(invalid());};if v.len()!=11||v[0]!=V::Text("pulchra:server-operation:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone()){return Err(invalid());}
 let op=fixed(&v[4])?;let public_identity=fixed(&v[5])?;let public_device=fixed(&v[6])?;let V::Text(kind)=&v[7] else{return Err(invalid());};let id=fixed(&v[8])?;let V::Array(context)=&v[9] else{return Err(invalid());};if context.len()!=2{return Err(invalid());}let expected=counter(&context[0])?;let epoch=counter(&context[1])?;let V::Map(p)=&v[10] else{return Err(invalid());};
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let identity=actor.identity.to_vec();let device=actor.device.to_vec();if !actor.scopes.contains(&1){return Err(forbidden());}
 if let Some(proof)=&request.anonymous_proof{if kind!="report.appeal"&&kind!="report.grant"{return Err(forbidden());}let alias=tx.query_opt("SELECT scope_id,object_id FROM anonymous_identities WHERE device_id=$1",&[&public_device]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;crate::anonymous::authorize(&tx,&config,&actor,&public_identity,&public_device,&alias.get(0),&alias.get(1),kind,p,&record,&ed,&ml,proof).await?;}
 else{if identity!=public_identity||device!=public_device{return Err(auth::unauthorized());}actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;}
 let exists=tx.query_opt("SELECT root_id FROM report_cases WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;
 if let Some(r)=exists{channels::lock(&tx,&r.get(0),true).await?;channels::lock(&tx,&id,true).await?;}else{if !matches!(kind.as_str(),"report.submit"|"punishment.direct")||expected!=0{return Err(forbidden());}create(&tx,&id,&identity,&device,p,epoch,kind=="punishment.direct").await?;}
 let c=case(&tx,&id).await?;
 let removing=kind=="report.restrict"&&crate::report_restrictions::is_removal(p.get(&2));
 if removing!=request.removal.is_some()||removing&&(c.public_identity!=c.subject||c.subject.is_empty()){return Err(invalid())}
 // A read acknowledgement is private account state. It adds no case event
 // and publishes no identifying signature for an anonymous subject.
 if kind=="report.warning-read" {
  if identity!=c.subject||request.anonymous_proof.is_some(){return Err(forbidden())}
  fields(p,0)?;
  if epoch!=tx.query_one("SELECT key_epoch FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.get::<_,i64>(0){return Err(conflict())}
  if tx.execute("UPDATE report_packets SET acknowledged=true,acknowledged_at=COALESCE(acknowledged_at,clock_timestamp()) WHERE case_id=$1 AND sequence=$2 AND section=4",&[&id,&expected]).await.map_err(|_|unavailable())?!=1{return Err(forbidden())}
  tx.commit().await.map_err(|_|unavailable())?;
  return Ok((StatusCode::CREATED,Json(json!({"sequence":expected.to_string(),"acknowledged":true}))))
 }
 let section:i16=match kind.as_str(){"report.grant"=>{fields(p,5)?;if identity==c.subject&&public_identity!=c.public_identity{return Err(forbidden());}let allowed=sections(&tx,&id,&c,&identity,&device).await?;let section:i16=tx.query_opt("SELECT section FROM report_packets WHERE case_id=$1 AND sequence=$2",&[&id,&counter(&p[&0])?]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);if !allowed.contains(&section){return Err(forbidden());}section},"punishment.direct"=>{if !c.direct||identity!=c.reporter{return Err(forbidden())}direct_authority(&tx,&c.root,&identity).await?;0},"report.submit"|"report.evidence"=>{if identity!=c.reporter{return Err(forbidden());}channels::require_device(&tx,&c.root,&c.root,&identity,&device,1|SUBMIT).await?;sources_access(&tx,&id,&identity,Some(&device)).await?;0},"report.note"|"report.resolve"|"report.appeal-resolve"=>{staff(&tx,&id,&c,&identity,Some(&device),true).await?;if identity==c.subject&&kind!="report.note"{return Err(forbidden());}1},"report.warning"|"report.restrict"|"report.revoke"=>{
  staff(&tx,&id,&c,&identity,Some(&device),true).await?;
  let (bits,authority)=crate::permissions::effective(&tx,&c.root,&identity).await?;
  let subject_rank=match crate::permissions::effective(&tx,&c.root,&c.subject).await{
   Ok((_,rank))=>rank,
   Err(Error(status,_)) if status==StatusCode::FORBIDDEN && (removing||kind=="report.revoke"&&tx.query_opt("SELECT 1 FROM case_removals WHERE case_id=$1 AND sequence=$2",&[&id,&counter(p.get(&0).ok_or_else(invalid)?)?]).await.map_err(|_|unavailable())?.is_some())=>0,
   Err(error)=>return Err(error),
  };
  let required=match kind.as_str(){"report.warning"=>1<<29,"report.restrict"=>crate::report_restrictions::permission(p.get(&2).ok_or_else(invalid)?)?,_=>1<<32};
  if bits&required==0||authority<=subject_rank||identity==c.subject{return Err(forbidden())}
  4
 },"report.outcome"=>{if c.subject.is_empty(){return Err(forbidden());}staff(&tx,&id,&c,&identity,Some(&device),true).await?;2},"report.appeal"=>{if identity!=c.subject||public_identity!=c.public_identity||public_device!=c.public_device{return Err(forbidden());}3},_=>return Err(invalid())};
 let fingerprint=digest(&[&record,&ed,&ml]).to_vec();if let Some(r)=tx.query_opt("SELECT case_id,request_digest,sequence FROM report_receipts WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&identity,&device,&op]).await.map_err(|_|unavailable())?{if r.get::<_,Vec<u8>>(0)!=id||r.get::<_,Vec<u8>>(1)!=fingerprint{return Err(conflict());}let sequence:i64=r.get(2);let mut result=json!({"sequence":sequence.to_string(),"revision":sequence.to_string()});
 if let Some(envelope)=request.removal{result["removal"]=crate::case_removals::replay(&tx,&id,sequence,&identity,&device,&op,envelope).await?;}
 tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::CREATED,Json(result)));}
 let stored_epoch:i64=tx.query_one("SELECT key_epoch FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.get(0);if c.head!=expected||stored_epoch!=epoch{return Err(conflict());}if c.head>=128{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"report_event_limit"));}

 if kind=="report.grant"{
  let source=counter(&p[&0])?;let expected_digest=fixed(&p[&1])?;let target_identity=fixed(&p[&2])?;let target_device=fixed(&p[&3])?;package(&p[&4])?;let V::Bytes(capsule)=&p[&4] else{return Err(invalid());};
  let r=tx.query_one("SELECT record,ed_signature,ml_signature FROM report_packets WHERE case_id=$1 AND sequence=$2",&[&id,&source]).await.map_err(|_|unavailable())?;if expected_digest!=digest(&[&r.get::<_,Vec<u8>>(0),&r.get::<_,Vec<u8>>(1),&r.get::<_,Vec<u8>>(2)]){return Err(conflict());}
  recipient(&tx,&id,&c,&target_identity,&target_device,section).await?;
  if tx.query_opt("SELECT device_id FROM report_capsules WHERE case_id=$1 AND sequence=$2 AND device_id=$3",&[&id,&source,&target_device]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
  let size=(record.len()+ed.len()+ml.len()) as i64;if tx.execute("UPDATE report_usage SET stored_bytes=stored_bytes+$2 WHERE root_id=$1 AND stored_bytes+$2<=268435456",&[&c.root,&size]).await.map_err(|_|unavailable())?!=1{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"report_storage_limit"));}
  let sequence=c.head+1;tx.execute("INSERT INTO report_grants VALUES($1,$2,$3,$4,$5)",&[&id,&sequence,&record,&ed,&ml]).await.map_err(|_|unavailable())?;
  tx.execute("INSERT INTO report_capsules VALUES($1,$2,$3,$4,$5,$6)",&[&id,&source,&target_identity,&target_device,capsule,&sequence]).await.map_err(|_|unavailable())?;
  tx.execute("UPDATE report_cases SET head=$2 WHERE id=$1",&[&id,&sequence]).await.map_err(|_|unavailable())?;tx.execute("INSERT INTO report_receipts VALUES($1,$2,$3,$4,$5,$6)",&[&identity,&device,&op,&id,&fingerprint,&sequence]).await.map_err(|_|unavailable())?;
 tx.query_one("SELECT pg_notify('pulchra_report_change',encode($1::bytea,'hex'))",&[&id]).await.map_err(|_|unavailable())?;
  tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::CREATED,Json(json!({"sequence":sequence.to_string(),"revision":sequence.to_string()}))));
 }
 let (body_index,keys_index)=match kind.as_str(){"report.submit"|"punishment.direct"=>{if c.head!=0{return Err(conflict());}if expected_images(p)?!=c.expected_images{return Err(conflict())}(4,3)},"report.resolve"|"report.appeal-resolve"|"report.revoke"=>{fields(p,3)?;(1,2)},"report.appeal" if p.contains_key(&2)=>{fields(p,3)?;counter(&p[&2])?;(0,1)},"report.evidence"|"report.restrict"=>{fields(p,3)?;(0,1)},_=>{fields(p,2)?;(0,1)}};
 encrypted_message(&p[&body_index])?;let V::Bytes(body)=&p[&body_index] else{return Err(invalid());};let V::Array(body)=decode(body,DecodeLimits::bounded(65536)).map_err(|_|invalid())? else{return Err(invalid());};let commitment=fixed(&body[3])?;
 if tx.query_opt("SELECT sequence FROM report_packets WHERE case_id=$1 AND key_commitment=$2",&[&id,&commitment]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
 let keys=capsules(&p[&keys_index])?;let mut subject_key=false;for (who,target,_) in &keys{recipient(&tx,&id,&c,who,target,section).await?;subject_key|=who==&c.public_identity&&(c.public_identity==c.subject||target==&c.public_device);}if section>=2&&!subject_key{return Err(invalid());}
 let mut open_delta=0i64;
 if kind=="report.resolve"{if c.state!=0||!images_ready(&tx,&id,&c).await?{return Err(conflict());}let state=counter(&p[&0])?;if state!=1&&state!=2{return Err(invalid());}let affected=tx.execute("UPDATE report_cases SET state=$4,decision_report=$2 WHERE root_id=$1 AND (id=$2 OR content_key=$3) AND state=0",&[&c.root,&id,&c.content_key,&(state as i16)]).await.map_err(|_|unavailable())?;open_delta=-i64::try_from(affected).map_err(|_|unavailable())?;tx.execute("INSERT INTO history_requests(scope_id,device_id) SELECT c.id,d.id FROM report_cases c JOIN devices d ON d.identity_id=c.subject AND d.active WHERE c.root_id=$1 AND (c.id=$2 OR c.content_key=$3) ON CONFLICT DO NOTHING",&[&c.root,&id,&c.content_key]).await.map_err(|_|unavailable())?;}
 if matches!(kind.as_str(),"report.warning"|"report.restrict")&&(c.state!=1||c.decision_report.as_ref().is_some_and(|decision|decision!=&id)){return Err(conflict())}
 if kind=="report.outcome"&&c.state==0{return Err(conflict());}
 if kind=="report.appeal"{if c.direct&&!p.contains_key(&2)||c.state!=1||c.appeal!=0||c.decision_report.as_ref().is_some_and(|decision|decision!=&id){return Err(conflict());}if let Some(target)=p.get(&2){
  let seq=counter(target)?;
  if tx.query_opt("SELECT sequence FROM report_packets WHERE case_id=$1 AND sequence=$2 AND section=4 AND reverses IS NULL AND reversed_by IS NULL AND acknowledged_at >= statement_timestamp()-interval '30 days'",&[&id,&seq]).await.map_err(|_|unavailable())?.is_none(){return Err(conflict())}
  tx.execute("UPDATE report_cases SET appeal=1,appeal_target=$2 WHERE id=$1",&[&id,&seq]).await.map_err(|_|unavailable())?;
 }else{
  tx.execute("UPDATE report_cases SET appeal=1 WHERE root_id=$1 AND (id=$2 OR content_key=$3)",&[&c.root,&id,&c.content_key]).await.map_err(|_|unavailable())?;
 }open_delta=1;}
 if kind=="report.appeal-resolve"{if !independent(&tx,&id,&c,&identity).await?{return Err(forbidden())}if c.state!=1||c.appeal!=1||c.decision_report.as_ref().is_some_and(|decision|decision!=&id){return Err(conflict());}let verdict=counter(&p[&0])?;if verdict!=2&&verdict!=3{return Err(invalid());}if let Some(target)=c.appeal_target {
  tx.execute("UPDATE report_cases SET appeal=$2 WHERE id=$1",&[&id,&(verdict as i16)]).await.map_err(|_|unavailable())?;
  if verdict==3{crate::case_removals::reverse(&tx,&id,target).await?;tx.execute("DELETE FROM case_post_hides WHERE case_id=$1 AND sequence=$2",&[&id,&target]).await.map_err(|_|unavailable())?;tx.execute("DELETE FROM case_attachment_hides WHERE case_id=$1 AND sequence=$2",&[&id,&target]).await.map_err(|_|unavailable())?;tx.execute("UPDATE report_restrictions SET reversed_at=COALESCE(reversed_at,statement_timestamp()) WHERE case_id=$1 AND sequence=$2",&[&id,&target]).await.map_err(|_|unavailable())?;}
 }else{tx.execute("UPDATE report_cases SET appeal=$4::smallint,state=CASE WHEN $4::smallint=3 THEN 2::smallint ELSE state END WHERE root_id=$1 AND (id=$2 OR content_key=$3)",&[&c.root,&id,&c.content_key,&(verdict as i16)]).await.map_err(|_|unavailable())?;}open_delta=-1;}
 if kind=="report.evidence"{if (c.state!=0&&images_ready(&tx,&id,&c).await?)||identity!=c.reporter{return Err(forbidden());}let V::Array(images)=&p[&2] else{return Err(invalid());};if images.len()>4{return Err(invalid());}for image in images{let blob=fixed(image)?;if tx.query_opt("SELECT id FROM blobs WHERE id=$1 AND scope_id=$2 AND state='committed'",&[&blob,&id]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden());}tx.execute("INSERT INTO report_images VALUES($1,$2) ON CONFLICT DO NOTHING",&[&id,&blob]).await.map_err(|_|unavailable())?;}if tx.query_one("SELECT count(*) FROM report_images WHERE case_id=$1",&[&id]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>4{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"report_image_limit"));}}
 let size=(record.len()+ed.len()+ml.len()) as i64;if tx.execute("UPDATE report_usage SET stored_bytes=stored_bytes+$2,open_cases=open_cases+$3 WHERE root_id=$1 AND stored_bytes+$2<=268435456 AND open_cases+$3<=10000",&[&c.root,&size,&open_delta]).await.map_err(|_|unavailable())?!=1{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"report_storage_limit"));}
 let sequence=c.head+1;if section==4||kind=="report.appeal-resolve"&&c.appeal_target.is_some(){tx.execute("UPDATE report_usage SET moderation_revision=moderation_revision+1 WHERE root_id=$1",&[&c.root]).await.map_err(|_|unavailable())?;}tx.execute("INSERT INTO report_packets(case_id,sequence,section,record,ed_signature,ml_signature,key_commitment) VALUES($1,$2,$3,$4,$5,$6,$7)",&[&id,&sequence,&section,&record,&ed,&ml,&commitment]).await.map_err(|_|unavailable())?;
 if kind=="report.revoke"{
  let original=counter(&p[&0])?;
  if original>=sequence||tx.execute("UPDATE report_packets SET reversed_by=$3 WHERE case_id=$1 AND sequence=$2 AND section=4 AND reversed_by IS NULL AND reverses IS NULL",&[&id,&original,&sequence]).await.map_err(|_|unavailable())?!=1{return Err(conflict())}
  tx.execute("UPDATE report_packets SET reverses=$3 WHERE case_id=$1 AND sequence=$2",&[&id,&sequence,&original]).await.map_err(|_|unavailable())?;
  crate::case_removals::reverse(&tx,&id,original).await?;tx.execute("DELETE FROM case_post_hides WHERE case_id=$1 AND sequence=$2",&[&id,&original]).await.map_err(|_|unavailable())?;tx.execute("DELETE FROM case_attachment_hides WHERE case_id=$1 AND sequence=$2",&[&id,&original]).await.map_err(|_|unavailable())?;
  tx.execute("UPDATE report_restrictions SET reversed_at=clock_timestamp() WHERE case_id=$1 AND sequence=$2",&[&id,&original]).await.map_err(|_|unavailable())?;
 }
 let mut result=json!({"sequence":sequence.to_string(),"revision":sequence.to_string()});
 if let Some(envelope)=request.removal{
  if tx.query_opt("SELECT 1 FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[&c.root,&c.subject]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden())}
  result["removal"]=crate::case_removals::apply(&tx,&config,&headers,&id,sequence,&op,&c.root,&c.subject,envelope).await?;
 }else if kind=="report.restrict"{
  crate::report_restrictions::apply(&tx,&id,sequence,&c.root,&c.subject,&identity,&p[&2]).await?;
 }
 for (who,target,key) in keys{tx.execute("INSERT INTO report_capsules VALUES($1,$2,$3,$4,$5)",&[&id,&sequence,&who,&target,&key]).await.map_err(|_|unavailable())?;}
 tx.execute("UPDATE report_cases SET head=$2 WHERE id=$1",&[&id,&sequence]).await.map_err(|_|unavailable())?;
 tx.execute("INSERT INTO report_receipts VALUES($1,$2,$3,$4,$5,$6)",&[&identity,&device,&op,&id,&fingerprint,&sequence]).await.map_err(|_|unavailable())?;
 tx.query_one("SELECT pg_notify('pulchra_report_change',encode($1::bytea,'hex'))",&[&id]).await.map_err(|_|unavailable())?;tx.commit().await.map_err(|_|unavailable())?;Ok((StatusCode::CREATED,Json(result)))
}
async fn sections(tx:&Transaction<'_>,id:&Vec<u8>,c:&Case,actor:&Vec<u8>,device:&Vec<u8>)->Result<Vec<i16>,Error>{
 let warned=tx.query_opt("SELECT sequence FROM report_packets WHERE case_id=$1 AND section=4 LIMIT 1",&[id]).await.map_err(|_|unavailable())?.is_some();
 match staff(tx,id,c,actor,Some(device),false).await{Ok(())=>return Ok(if warned{vec![0,1,2,3,4]}else{vec![0,1,2,3]}),Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>{},Err(error)=>return Err(error)}
 if actor==&c.reporter{channels::require_device(tx,&c.root,&c.root,actor,device,1).await?;sources_access(tx,id,actor,Some(device)).await?;return Ok(if actor==&c.subject&&c.state!=0{if warned{vec![0,2,3,4]}else{vec![0,2,3]}}else{vec![0]});}
 if actor==&c.subject&&c.state!=0{return Ok(if warned{vec![2,3,4]}else{vec![2,3]});}Err(forbidden())
}
// Current fixed readers and the public subject endpoint only; never the private
// account behind an anonymous publication. Reporter-only access gets no roster.
async fn independent(tx:&Transaction<'_>,id:&Vec<u8>,case:&Case,actor:&Vec<u8>)->Result<bool,Error>{
 if decision_author(tx,id).await?.as_ref()==Some(actor){return Ok(false)}
 if let Some(target)=case.appeal_target{
  if crate::permissions::effective(tx,&case.root,actor).await?.0&(1<<34)==0{return Ok(false)}
  let row=tx.query_one("SELECT record FROM report_packets WHERE case_id=$1 AND sequence=$2",&[id,&target]).await.map_err(|_|unavailable())?;
  let record:Vec<u8>=row.get(0);
  let V::Array(parts)=decode(&record,DecodeLimits::bounded(131072)).map_err(|_|unavailable())? else{return Err(unavailable())};
  return Ok(fixed(parts.get(5).ok_or_else(unavailable)?)?!=*actor)
 }
 Ok(true)
}
async fn decision_author(tx:&Transaction<'_>,id:&Vec<u8>)->Result<Option<Vec<u8>>,Error>{
 for row in tx.query("SELECT record FROM report_packets WHERE case_id=$1 AND section=1 ORDER BY sequence LIMIT 128",&[id]).await.map_err(|_|unavailable())?{
  let record:Vec<u8>=row.get(0);let V::Array(fields)=decode(&record,DecodeLimits::bounded(65536)).map_err(|_|unavailable())? else{return Err(unavailable())};
  if fields.len()!=11{return Err(unavailable())}if fields[7]==V::Text("report.resolve".into()){return Ok(Some(fixed(&fields[5])?))}
 }Ok(None)
}
async fn exchange(tx:&Transaction<'_>,id:&Vec<u8>,c:&Case,actor:&Vec<u8>,visible:&[i16])->Result<Value,Error>{
 if !visible.contains(&1)&&actor!=&c.subject{return Ok(Value::Null)}
 let rows=tx.query("SELECT r.identity_id,d.id FROM report_readers r JOIN devices d ON d.identity_id=r.identity_id WHERE r.case_id=$1 AND d.active ORDER BY r.identity_id,d.id LIMIT 9",&[id]).await.map_err(|_|unavailable())?;
 if rows.len()>8{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"report_reader_limit"))}
 let mut readers=Vec::new();for row in rows{let identity:Vec<u8>=row.get(0);let device:Vec<u8>=row.get(1);match staff(tx,id,c,&identity,Some(&device),false).await{Ok(())=>readers.push(crate::report_preparations::credentials(tx,&identity,&device).await?),Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>{},Err(e)=>return Err(e)}}
 let subject=if c.subject.is_empty(){Value::Null}else if c.public_identity==c.subject{crate::report_preparations::credentials(tx,&c.public_identity,&c.public_device).await?}else{
  let r=tx.query_one("SELECT root_ed,root_ml,certificate,scope_id,object_id FROM anonymous_identities WHERE identity_id=$1 AND device_id=$2",&[&c.public_identity,&c.public_device]).await.map_err(|_|unavailable())?;
  let human=|prefix,value:&Vec<u8>|->Result<String,Error>{Ok(pulchra_server::security::human_id(prefix,&value.as_slice().try_into().map_err(|_|unavailable())?))};
  json!({"identityId":human("pid_",&c.public_identity)?,"deviceId":human("pdev_",&c.public_device)?,"rootEd":STANDARD.encode(r.get::<_,Vec<u8>>(0)),"rootMl":STANDARD.encode(r.get::<_,Vec<u8>>(1)),"certificate":STANDARD.encode(r.get::<_,Vec<u8>>(2)),"scopeId":human("scope_",&r.get(3))?,"operationId":human("op_",&r.get(4))?,"anonymous":true})
 };
 Ok(json!({"readers":readers,"subject":subject,"ownSubject":actor==&c.subject}))
}
// Explicit case-qualified discovery can address an alias, without exposing its
// physical owner through ordinary prekey discovery or the returned record.
pub(crate) async fn exchange_owner(tx:&Transaction<'_>,id:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,owner:&Vec<u8>)->Result<(Vec<u8>,Vec<u8>,Vec<u8>),Error>{
 let c=case(tx,id).await?;channels::lock(tx,&c.root,false).await?;channels::lock(tx,id,false).await?;
 let visible=sections(tx,id,&c,actor,device).await?;let roster=exchange(tx,id,&c,actor,&visible).await?;
 let mut targets=roster["readers"].as_array().ok_or_else(forbidden)?.clone();if actor!=&c.subject&&c.state!=0&&!roster["subject"].is_null(){targets.push(roster["subject"].clone());}
 let owner_text=pulchra_server::security::human_id("pdev_",&owner.as_slice().try_into().map_err(|_|invalid())?);
 let target=targets.iter().find(|v|v["deviceId"]==owner_text).ok_or_else(forbidden)?;
 let identity=parse_id("pid_",target["identityId"].as_str().ok_or_else(unavailable)?).map_err(|_|unavailable())?.to_vec();
 let physical=if target["anonymous"]==true{tx.query_one("SELECT author_device FROM anonymous_identities WHERE identity_id=$1 AND device_id=$2",&[&identity,owner]).await.map_err(|_|unavailable())?.get(0)}else{owner.clone()};
 let recipient=if actor==&c.subject{c.public_device}else{device.clone()};Ok((physical,identity,recipient))
}
pub async fn events(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
 let id=parse_id("report_",&id).map_err(|_|invalid())?.to_vec();let Query(page)=query.map_err(|_|invalid())?;let after:i64=page.after.parse().map_err(|_|invalid())?;if after<0||after.to_string()!=page.after||!(1..=100).contains(&page.limit){return Err(invalid());}
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let c=case(&tx,&id).await?;channels::lock(&tx,&c.root,false).await?;channels::lock(&tx,&id,false).await?;
 let visible=sections(&tx,&id,&c,&actor.identity.to_vec(),&actor.device.to_vec()).await?;
 let rows=tx.query("SELECT record,ed_signature,ml_signature,sequence,section FROM report_packets WHERE case_id=$1 AND sequence>$2 AND section=ANY($3) ORDER BY sequence LIMIT $4",&[&id,&after,&visible,&i64::from(page.limit)]).await.map_err(|_|unavailable())?;let count=rows.len();let mut next=after;let mut items=Vec::new();
 for row in rows{let sequence:i64=row.get(3);next=sequence;let envelope=crate::history::envelope(&tx,&row).await?;let key=tx.query_opt("SELECT capsule,grant_sequence FROM report_capsules WHERE case_id=$1 AND sequence=$2 AND ((identity_id=$3 AND device_id=$4) OR ($3=$5 AND $6<>$5 AND identity_id=$6 AND device_id=$7))",&[&id,&sequence,&actor.identity.to_vec(),&actor.device.to_vec(),&c.subject,&c.public_identity,&c.public_device]).await.map_err(|_|unavailable())?;let mut grant=Value::Null;if let Some(number)=key.as_ref().and_then(|r|r.get::<_,Option<i64>>(1)){let row=tx.query_one("SELECT record,ed_signature,ml_signature FROM report_grants WHERE case_id=$1 AND sequence=$2",&[&id,&number]).await.map_err(|_|unavailable())?;grant=crate::history::envelope(&tx,&row).await?;}
 items.push(json!({"sequence":sequence.to_string(),"section":row.get::<_,i16>(4),"event":envelope,"keyStatus":if key.is_some(){"available"}else{"pending_client_grant"},"keyPackage":key.map(|k|STANDARD.encode(k.get::<_,Vec<u8>>(0))),"grant":grant}));}
 let can_review=match staff(&tx,&id,&c,&actor.identity.to_vec(),Some(&actor.device.to_vec()),true).await{Ok(())=>images_ready(&tx,&id,&c).await?,Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>false,Err(error)=>return Err(error)};
 let decision_report=if let Some(decision)=&c.decision_report{let target=case(&tx,decision).await?;match sections(&tx,decision,&target,&actor.identity.to_vec(),&actor.device.to_vec()).await{Ok(_)=>Some(pulchra_server::security::human_id("report_",&decision.as_slice().try_into().map_err(|_|unavailable())?)),Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>None,Err(error)=>return Err(error)}}else{None};
 let can_decide_appeal=can_review&&c.appeal==1&&independent(&tx,&id,&c,&actor.identity.to_vec()).await?;
 let exchange=exchange(&tx,&id,&c,&actor.identity.to_vec(),&visible).await?;
 let discussion=if visible.contains(&1){tx.query_opt("SELECT discussion_scope_id FROM report_cases WHERE id=$1 AND discussion_scope_id IS NOT NULL",&[&id]).await.map_err(|_|unavailable())?.map(|r|{let bytes:Vec<u8>=r.get(0);Ok::<_,Error>(pulchra_server::security::human_id("scope_",&bytes.as_slice().try_into().map_err(|_|unavailable())?))}).transpose()?}else{None};
 let discussion_creator=if let Some(scope)=&discussion{let scope=parse_id("scope_",scope).map_err(|_|unavailable())?.to_vec();let r=tx.query_one("SELECT identity_id,device_id FROM operation_receipts WHERE scope_id=$1 AND sequence=1",&[&scope]).await.map_err(|_|unavailable())?;Some(crate::report_preparations::credentials(&tx,&r.get(0),&r.get(1)).await?)}else{None};
 let packets=tx.query("SELECT p.sequence,p.section,p.acknowledged,p.reversed_by,p.reverses,(extract(epoch FROM r.expires_at)*1000)::bigint,COALESCE(r.expires_at<=statement_timestamp(),false),p.acknowledged_at>=statement_timestamp()-interval '30 days' FROM report_packets p LEFT JOIN report_restrictions r USING(case_id,sequence) WHERE p.case_id=$1 AND p.section=ANY($2) ORDER BY p.sequence LIMIT 128",&[&id,&visible]).await.map_err(|_|unavailable())?.into_iter().map(|r|{let section:i16=r.get(1);let mut packet=json!({"sequence":r.get::<_,i64>(0).to_string(),"section":section});if section==4{packet["acknowledged"]=json!(r.get::<_,bool>(2));for (column,name) in [(3,"reversedBy"),(4,"reverses"),(5,"expiresAtMs")]{if let Some(n)=r.get::<_,Option<i64>>(column){packet[name]=json!(n.to_string())}}packet["expired"]=json!(r.get::<_,bool>(6));packet["canAppeal"]=json!(actor.identity.as_slice()==c.subject.as_slice()&&c.state==1&&c.appeal==0&&r.get::<_,Option<i64>>(3).is_none()&&r.get::<_,Option<i64>>(4).is_none()&&r.get::<_,Option<bool>>(7)==Some(true))}packet}).collect::<Vec<_>>();
 let epoch:i64=tx.query_one("SELECT key_epoch FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.get(0);tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"rootScopeId":pulchra_server::security::human_id("scope_",&c.root.as_slice().try_into().map_err(|_|unavailable())?),"canReview":can_review,"canDecideAppeal":can_decide_appeal,"directAction":c.direct,"appealTarget":c.appeal_target.map(|seq|seq.to_string()),"exchange":exchange,"discussionScopeId":discussion,"discussionCreator":discussion_creator,"sections":visible,"decisionReportId":decision_report,"packets":packets,"items":items,"next":next.to_string(),"hasMore":count==page.limit as usize,"revision":c.head.to_string(),"keyEpoch":epoch.to_string(),"state":c.state,"appeal":c.appeal})))
}

// Report heads have their own counter and visibility; they never grant blob access.
pub async fn sync_summary(tx:&Transaction<'_>,id:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>)->Result<Option<Value>,Error>{
 if tx.query_opt("SELECT id FROM report_cases WHERE id=$1",&[id]).await.map_err(|_|unavailable())?.is_none(){return Ok(None);}
 let c=case(tx,id).await?;sections(tx,id,&c,actor,device).await?;
 let epoch:i64=tx.query_one("SELECT key_epoch FROM scopes WHERE id=$1",&[id]).await.map_err(|_|unavailable())?.get(0);
 Ok(Some(json!({"reportId":pulchra_server::security::human_id("report_",&id.as_slice().try_into().map_err(|_|unavailable())?),"head":c.head.to_string(),"keyEpoch":epoch.to_string(),"kind":"report","reportOnly":true,"state":c.state,"appeal":c.appeal})))
}

// Explicit signed report context permits only subject <-> current fixed reviewer prekeys.
pub async fn prekey_access(tx:&Transaction<'_>,id:&Vec<u8>,owner:&Vec<u8>,recipient:&Vec<u8>)->Result<(),Error>{
 let c=case(tx,id).await?;channels::lock(tx,&c.root,false).await?;channels::lock(tx,id,false).await?;
 if c.state==0||c.public_identity==c.subject||c.subject.is_empty(){return Err(forbidden());}
 let other=if owner==&c.public_device{recipient}else if recipient==&c.public_device{owner}else{return Err(forbidden());};
 let reviewer:Vec<u8>=tx.query_opt("SELECT identity_id FROM devices WHERE id=$1 AND active",&[other]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);
 staff(tx,id,&c,&reviewer,Some(other),false).await?;
 let device:Vec<u8>=tx.query_opt("SELECT author_device FROM anonymous_identities WHERE device_id=$1 AND author_id=$2",&[&c.public_device,&c.subject]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);active(tx,&c.subject,&device).await
}

// Discovery returns only cases already visible under the packet API's current
// authorization. It grants neither report access nor decryption material.
pub async fn catalog(State(config):State<Arc<Config>>,headers:HeaderMap,Path(root):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
 let root=parse_id("scope_",&root).map_err(|_|invalid())?.to_vec();let Query(page)=query.map_err(|_|invalid())?;
 if !(1..=50).contains(&page.limit){return Err(invalid())}
 let after=if page.after.is_empty(){vec![0;32]}else{parse_id("report_",&page.after).map_err(|_|invalid())?.to_vec()};
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;channels::lock(&tx,&root,false).await?;
 let identity=actor.identity.to_vec();let device=actor.device.to_vec();
 let rows=tx.query("SELECT c.id FROM report_cases c WHERE c.root_id=$1 AND c.id>$2 AND (c.reporter=$3 OR (c.subject=$3 AND c.state<>0) OR EXISTS(SELECT 1 FROM report_readers r WHERE r.case_id=c.id AND r.identity_id=$3)) ORDER BY c.id LIMIT 513",&[&root,&after,&identity]).await.map_err(|_|unavailable())?;
 let scanned=rows.len();let mut items=Vec::new();let mut next=String::new();let mut more=false;
 for row in rows.iter().take(512){
  let id:Vec<u8>=row.get(0);let c=case(&tx,&id).await?;channels::lock(&tx,&id,false).await?;
  let visible=match sections(&tx,&id,&c,&identity,&device).await{Ok(v)=>v,Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>continue,Err(e)=>return Err(e)};
  if items.len()==page.limit as usize{more=true;break}
  let can_review=images_ready(&tx,&id,&c).await?&&match staff(&tx,&id,&c,&identity,Some(&device),true).await{Ok(())=>true,Err(Error(status,_)) if status==StatusCode::FORBIDDEN=>false,Err(e)=>return Err(e)};
  let epoch:i64=tx.query_one("SELECT key_epoch FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.get(0);
  next=pulchra_server::security::human_id("report_",&id.as_slice().try_into().map_err(|_|unavailable())?);
  items.push(json!({"reportId":next,"rootScopeId":pulchra_server::security::human_id("scope_",&root.as_slice().try_into().map_err(|_|unavailable())?),"revision":c.head.to_string(),"keyEpoch":epoch.to_string(),"state":c.state,"appeal":c.appeal,"sections":visible,"canReview":can_review,"directAction":c.direct}));
 }
 // Never expose a hidden case ID as a cursor or silently omit a tail.
 if !more&&scanned>512{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"report_catalog_scan_limit"))}
 let moderation_revision:i64=tx.query_opt("SELECT moderation_revision FROM report_usage WHERE root_id=$1",&[&root]).await.map_err(|_|unavailable())?.map(|row|row.get(0)).unwrap_or(1);
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"moderationRevision":moderation_revision.to_string(),"items":items,"next":if more{Some(next)}else{None},"hasMore":more})))
}
