//! Invitation secrets are presented over the configured authenticated transport,
//! hashed for comparison, and never persisted in an event or log.
use crate::{auth::{self,Error,invalid,unavailable},storage::{self,ValidatedAppend,Receipt},permissions};
use crate::conversations::{fixed,counter,fields,forbidden,conflict};
use pulchra_server::{wire::CborValue as V,security::digest};
use std::collections::BTreeMap;
use tokio_postgres::Transaction;
const MAX:i64=9_007_199_254_740_991;
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Withdraw {operation_id:String}

/// Reads only this authenticated device's existing request; grants no membership.
pub async fn decision(
 axum::extract::State(config):axum::extract::State<std::sync::Arc<crate::config::Config>>,
 headers:axum::http::HeaderMap,
 axum::extract::Query(query):axum::extract::Query<PreviewQuery>,
 body:Result<axum::Json<Withdraw>,axum::extract::rejection::JsonRejection>,
)->Result<axum::Json<serde_json::Value>,Error>{
 use pulchra_server::security::{parse_id,human_id};
 let axum::Json(input)=body.map_err(|_|invalid())?;
 let operation=parse_id("op_",&input.operation_id).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 let row=tx.query_opt("SELECT scope_id,status FROM join_requests WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&actor.identity.to_vec(),&actor.device.to_vec(),&operation]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
 let scope:Vec<u8>=row.get(0);let status:String=row.get(1);
 let mut response=serde_json::json!({"scopeId":human_id("scope_",scope.as_slice().try_into().map_err(|_|unavailable())?),"operationId":input.operation_id,"status":status});
 if query.artwork && status=="pending" {response["artwork"]=serde_json::Value::Object(invite_artwork(&tx,&scope).await?);}
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(axum::Json(response))
}
/// Cancels only this authenticated device's existing pending request. Approval
/// and withdrawal lock the same community row before changing request status.
pub async fn withdraw(
 axum::extract::State(config):axum::extract::State<std::sync::Arc<crate::config::Config>>,
 headers:axum::http::HeaderMap,
 body:Result<axum::Json<Withdraw>,axum::extract::rejection::JsonRejection>,
)->Result<axum::Json<serde_json::Value>,Error>{
 use pulchra_server::security::{parse_id,human_id};
 let axum::Json(input)=body.map_err(|_|invalid())?;
 let operation=parse_id("op_",&input.operation_id).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 let identity=actor.identity.to_vec();let device=actor.device.to_vec();
 let row=tx.query_opt("SELECT scope_id FROM join_requests WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&identity,&device,&operation]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
 let scope:Vec<u8>=row.get(0);
 // Even a deleted community may have a pending request to clean up. No content
 // access or membership is granted by this terminal transition.
 tx.query_one("SELECT id FROM scopes WHERE id=$1 FOR UPDATE",&[&scope]).await.map_err(|_|unavailable())?;
 let changed=tx.execute("UPDATE join_requests SET status='withdrawn' WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3 AND status IN ('pending','withdrawn')",&[&identity,&device,&operation]).await.map_err(|_|unavailable())?;
 if changed!=1{return Err(conflict())}
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(axum::Json(serde_json::json!({"scopeId":human_id("scope_",scope.as_slice().try_into().map_err(|_|unavailable())?),"operationId":input.operation_id,"status":"withdrawn"})))
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub(crate) struct Inspect {scope_id:String,token:String}
impl Drop for Inspect {fn drop(&mut self){use zeroize::Zeroize;self.token.zeroize();}}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
pub(crate) enum LinkLookup { Token(String), Slug(String) }

fn valid_slug(slug:&str)->bool {
    (3..=32).contains(&slug.len()) && slug.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c==b'-')
}

// Resolve only on the authenticated deployment. A standard link's seed never leaves the device.
pub async fn resolve(axum::extract::State(config):axum::extract::State<std::sync::Arc<crate::config::Config>>,
    headers:axum::http::HeaderMap, axum::Json(input):axum::Json<LinkLookup>
)->Result<axum::Json<serde_json::Value>,Error>{
    use pulchra_server::security::human_id;
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    auth::authenticate(&tx,&config,&headers).await?;
    let (scope,verifier,seed):(Vec<u8>,Vec<u8>,Option<Vec<u8>>)=match input {
        LinkLookup::Token(token)=>{
            let bytes=zeroize::Zeroizing::new(auth::bytes(&token,Some(32))?);
            let verifier=digest(&[b"pulchra:server-invite:v1\0",&bytes]).to_vec();
            let row=tx.query_opt("SELECT scope_id FROM invitations WHERE verifier=$1",&[&verifier]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
            (row.get(0),verifier,None)
        }
        LinkLookup::Slug(slug) if valid_slug(&slug)=>{
            let row=tx.query_opt("SELECT scope_id,verifier,public_seed FROM community_invite_slugs WHERE slug=$1",&[&slug]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
            (row.get(0),row.get(1),Some(row.get(2)))
        }
        _=>return Err(invalid())
    };
    allowed(&tx,&scope,&verifier).await?;
    use base64::Engine;
    Ok(axum::Json(serde_json::json!({"scopeId":human_id("scope_",scope.as_slice().try_into().map_err(|_|invalid())?),
        "publicSeed":seed.map(|v|base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v))})))
}

/// Possession check only: does not redeem, consume a use or grant membership.
#[derive(serde::Deserialize)]
pub(crate) struct PreviewQuery { #[serde(default)] artwork:bool }
pub async fn inspect(
 axum::extract::State(config):axum::extract::State<std::sync::Arc<crate::config::Config>>,
 headers:axum::http::HeaderMap,
 axum::extract::Query(query):axum::extract::Query<PreviewQuery>,
 body:Result<axum::Json<Inspect>,axum::extract::rejection::JsonRejection>,
)->Result<axum::Json<serde_json::Value>,Error>{
 use pulchra_server::security::{parse_id,human_id};
 let axum::Json(input)=body.map_err(|_|invalid())?;
 let scope=parse_id("scope_",&input.scope_id).map_err(|_|invalid())?.to_vec();
 let secret=zeroize::Zeroizing::new(auth::bytes(&input.token,Some(32))?);
 let verifier=digest(&[b"pulchra:server-invite:v1\0",&secret]).to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 auth::authenticate(&tx,&config,&headers).await?;
 let root=crate::channels::lock(&tx,&scope,false).await?;if root!=scope{return Err(invalid())}
 let automatic=allowed(&tx,&scope,&verifier).await?;
 let row=tx.query_one("SELECT issuer,issuer_device,expires,encrypted_preview FROM invitations WHERE scope_id=$1 AND verifier=$2",&[&scope,&verifier]).await.map_err(|_|unavailable())?;
 let issuer:Vec<u8>=row.get(0);let device:Vec<u8>=row.get(1);
 let mut response=serde_json::json!({"scopeId":input.scope_id,"inviteId":human_id("invite_",verifier.as_slice().try_into().map_err(|_|unavailable())?),"issuerIdentity":human_id("pid_",issuer.as_slice().try_into().map_err(|_|unavailable())?),"issuerDevice":human_id("pdev_",device.as_slice().try_into().map_err(|_|unavailable())?),"expires":row.get::<_,Option<i64>>(2),"approvalRequired":!automatic,"encryptedPreview":row.get::<_,Option<Vec<u8>>>(3).map(|v|{use base64::Engine;base64::engine::general_purpose::STANDARD.encode(v)})});
 if query.artwork {
  response.as_object_mut().ok_or_else(unavailable)?.extend(invite_artwork(&tx,&scope).await?);
 }
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(axum::Json(response))
}
async fn invite_artwork(tx:&Transaction<'_>,scope:&[u8])->Result<serde_json::Map<String,serde_json::Value>,Error>{
 use base64::{Engine,engine::general_purpose::STANDARD};
 let mut artwork=serde_json::Map::new();
 if let Some(row)=tx.query_opt("SELECT invite_avatar, invite_banner FROM scopes WHERE id=$1 AND NOT deleted",&[&scope]).await.map_err(|_|unavailable())?{
  for (index,key) in ["avatarDataUrl","bannerDataUrl"].into_iter().enumerate(){
   if let Some(bytes)=row.get::<_,Option<Vec<u8>>>(index){
    artwork.insert(key.into(),serde_json::Value::String(format!("data:image/webp;base64,{}",STANDARD.encode(bytes))));
   }
  }
 }
 Ok(artwork)
}
fn boolean(v:&V)->Result<bool,Error>{if let V::Bool(b)=v{Ok(*b)}else{Err(invalid())}}
fn optional(v:&V)->Result<Option<i64>,Error>{if *v==V::Null{Ok(None)}else{let n=counter(v)?;if n==0||n>MAX{return Err(invalid());}Ok(Some(n))}}
#[derive(serde::Serialize)]
#[serde(rename_all="camelCase")]
struct Policy{enabled:bool,approval:bool,automatic:bool,max_duration:Option<i64>,max_uses:Option<i64>,default_duration:Option<i64>,default_uses:Option<i64>,no_expiry:bool,unlimited:bool}
impl Policy{
    fn parse(p:&BTreeMap<u64,V>)->Result<Self,Error>{
        fields(p,9)?;let result=Self{enabled:boolean(&p[&0])?,approval:boolean(&p[&1])?,automatic:boolean(&p[&2])?,max_duration:optional(&p[&3])?,max_uses:optional(&p[&4])?,default_duration:optional(&p[&5])?,default_uses:optional(&p[&6])?,no_expiry:boolean(&p[&7])?,unlimited:boolean(&p[&8])?};
        if result.enabled&&!result.approval&&!result.automatic{return Err(invalid());}
        for (maximum,default,unlimited) in [(result.max_duration,result.default_duration,result.no_expiry),(result.max_uses,result.default_uses,result.unlimited)]{
            if (!unlimited&&(maximum.is_none()||default.is_none()))||maximum.zip(default).is_some_and(|(max,value)|value>max){return Err(invalid());}}
        Ok(result)
    }
    async fn load(tx:&Transaction<'_>,scope:&Vec<u8>)->Result<Self,Error>{
        let Some(r)=tx.query_opt("SELECT enabled,approval,automatic,max_duration,max_uses,default_duration,default_uses,no_expiry,unlimited FROM invite_policies WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())? else {
            return Ok(Self{enabled:true,approval:true,automatic:false,max_duration:None,max_uses:None,default_duration:Some(86400),default_uses:Some(1),no_expiry:true,unlimited:true});
        };
        Ok(Self{enabled:r.get(0),approval:r.get(1),automatic:r.get(2),max_duration:r.get(3),max_uses:r.get(4),default_duration:r.get(5),default_uses:r.get(6),no_expiry:r.get(7),unlimited:r.get(8)})
    }
    fn permits(&self,automatic:bool,issued:i64,expires:Option<i64>,uses:Option<i64>)->bool{
        self.enabled&&(if automatic{self.automatic}else{self.approval})
        &&match expires{None=>self.no_expiry,Some(e)=>e.checked_sub(issued).is_some_and(|d|d>0&&self.max_duration.is_none_or(|m|d<=m))}
        &&match uses{None=>self.unlimited,Some(u)=>u>0&&self.max_uses.is_none_or(|m|u<=m)}
    }
}
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
    match kind{
        "invite.policy"=>{Policy::parse(p)?;},
        "invite.create"=>{if !matches!(p.len(),5|6|8){return Err(invalid())}fields(p,p.len() as u64)?;
            if p.len()==8 {
                let (V::Text(slug),V::Bytes(seed))=(&p[&6],&p[&7]) else{return Err(invalid())};
                if !valid_slug(slug)||seed.len()!=16||p[&2]!=V::Null||p[&3]!=V::Null{return Err(invalid())}
                let token=digest(&[b"pulchra:invite-code:token:v1",seed]);
                if fixed(&p[&0])? != digest(&[b"pulchra:server-invite:v1\0",&token]).to_vec(){return Err(invalid())}
            }
            if let Some(preview)=p.get(&5){if !matches!(preview,V::Bytes(v) if (28..=65536).contains(&v.len())){return Err(invalid())}}fixed(&p[&0])?;counter(&p[&1])?;optional(&p[&2])?;optional(&p[&3])?;boolean(&p[&4])?;},
        "invite.redeem"=>{if p.keys().any(|k|*k>2){return Err(invalid())}crate::conversations::package(p.get(&2).ok_or_else(invalid)?)?;fixed(p.get(&0).ok_or_else(invalid)?)?;if let Some(value)=p.get(&1){let mask=counter(value)?;if mask&1==0||mask&!permissions::ALL!=0{return Err(invalid());}}},
        "invite.revoke"|"invite.remove"=>{fields(p,1)?;fixed(&p[&0])?;},
        "invite.decide"=>{fields(p,if p.get(&3)==Some(&V::Bool(true)){6}else{4})?;if p.get(&3)==Some(&V::Bool(true)){crate::conversations::package(&p[&5])?;}
            if let Some(grant)=p.get(&4).filter(|v|**v!=V::Null){let V::Map(grant)=grant else{return Err(invalid());};crate::bots::validate("bot.propose",grant)?;if p[&3]!=V::Bool(true)||grant[&0]!=p[&0]||grant[&1]!=p[&1]||grant[&4]!=V::Bool(true){return Err(invalid());}}
            fixed(&p[&0])?;fixed(&p[&1])?;fixed(&p[&2])?;boolean(&p[&3])?;},
        _=>return Err(invalid()),
    }Ok(())
}
pub fn required(kind:&str)->i64{1<<match kind{"invite.policy"=>15,"invite.create"=>13,"invite.revoke"|"invite.remove"=>14,"invite.decide"=>17,_=>63}}
pub async fn allowed(tx:&Transaction<'_>,scope:&Vec<u8>,verifier:&Vec<u8>)->Result<bool,Error>{
    let row=tx.query_opt("SELECT issued,expires,max_uses,uses,automatic,revoked,issuer,issuer_device FROM invitations WHERE scope_id=$1 AND verifier=$2",&[scope,verifier]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let issuer:Vec<u8>=row.get(6);let issuer_device:Vec<u8>=row.get(7);
    let (mask,_)=permissions::effective(tx,scope,&issuer).await?;if mask&(1<<13)==0{return Err(forbidden());}
    tx.query_opt("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND a.id=$2 AND d.active AND a.active FOR SHARE OF a,d",&[&issuer_device,&issuer]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let expires:Option<i64>=row.get(1);let max_uses:Option<i64>=row.get(2);let automatic:bool=row.get(4);
    if row.get::<_,bool>(5)||expires.is_some_and(|e|e<=auth::now().unwrap_or(i64::MAX))||max_uses.is_some_and(|max|row.get::<_,i64>(3)>=max)
        ||!Policy::load(tx,scope).await?.permits(automatic,row.get(0),expires,max_uses){return Err(forbidden());}
    Ok(automatic)
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
    let (mask,_)=permissions::effective(tx,scope,actor).await?;if mask&required(kind)==0{return Err(forbidden());}
    match kind{
        "invite.policy"=>{let v=Policy::parse(p)?;tx.execute("INSERT INTO invite_policies VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(scope_id) DO UPDATE SET enabled=$2,approval=$3,automatic=$4,max_duration=$5,max_uses=$6,default_duration=$7,default_uses=$8,no_expiry=$9,unlimited=$10",&[scope,&v.enabled,&v.approval,&v.automatic,&v.max_duration,&v.max_uses,&v.default_duration,&v.default_uses,&v.no_expiry,&v.unlimited]).await.map_err(|_|unavailable())?;},
        "invite.create"=>{
            let verifier=fixed(&p[&0])?;let issued=counter(&p[&1])?;let expires=optional(&p[&2])?;let uses=optional(&p[&3])?;let automatic=boolean(&p[&4])?;
            let now=auth::now()?;if issued>now||now-issued>60||expires.is_some_and(|e|e<=now)||!Policy::load(tx,scope).await?.permits(automatic,issued,expires,uses){return Err(forbidden());}
            if let (Some(V::Text(slug)),Some(V::Bytes(seed)))=(p.get(&6),p.get(&7)){
                if mask & required("invite.policy")==0{return Err(forbidden())}
                if let Some(previous)=tx.query_opt("SELECT verifier,slug FROM community_invite_slugs WHERE scope_id=$1 FOR UPDATE",&[scope]).await.map_err(|_|unavailable())?{
                    if previous.get::<_,String>(1)==*slug && previous.get::<_,Vec<u8>>(0)==verifier {
                        let changed=tx.execute("UPDATE invitations SET automatic=$3 WHERE scope_id=$1 AND verifier=$2 AND NOT revoked AND NOT removed",&[scope,&verifier,&automatic]).await.map_err(|_|unavailable())?;
                        return if changed==1{Ok(())}else{Err(conflict())}
                    }
                    tx.execute("UPDATE invitations SET revoked=true WHERE scope_id=$1 AND verifier=$2",&[scope,&previous.get::<_,Vec<u8>>(0)]).await.map_err(|_|unavailable())?;
                }
                tx.execute("INSERT INTO community_invite_slugs(scope_id,slug,verifier,public_seed) VALUES($1,$2,$3,$4) ON CONFLICT(scope_id) DO UPDATE SET slug=excluded.slug,verifier=excluded.verifier,public_seed=excluded.public_seed",
                    &[scope,slug,&verifier,seed]).await.map_err(|e|if e.code()==Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION){conflict()}else{unavailable()})?;
            }
            if tx.execute("INSERT INTO invitations(scope_id,verifier,issued,expires,max_uses,automatic,issuer,issuer_device,encrypted_preview) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING",&[scope,&verifier,&issued,&expires,&uses,&automatic,actor,device,&p.get(&5).and_then(|v|if let V::Bytes(v)=v{Some(v.clone())}else{None})]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
        },
        "invite.revoke"=>{if tx.execute("UPDATE invitations SET revoked=true WHERE scope_id=$1 AND verifier=$2",&[scope,&fixed(&p[&0])?]).await.map_err(|_|unavailable())?!=1{return Err(forbidden());}},
        "invite.remove"=>{if tx.execute("UPDATE invitations SET removed=true WHERE scope_id=$1 AND verifier=$2 AND revoked AND NOT removed",&[scope,&fixed(&p[&0])?]).await.map_err(|_|unavailable())?!=1{return Err(forbidden());}},
        "invite.decide"=>{
            let identity=fixed(&p[&0])?;let device=fixed(&p[&1])?;let operation=fixed(&p[&2])?;let approve=boolean(&p[&3])?;
            let request=tx.query_opt("SELECT verifier,status,record,ed_signature,ml_signature FROM join_requests WHERE scope_id=$1 AND identity_id=$2 AND device_id=$3 AND operation_id=$4",&[scope,&identity,&device,&operation]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
            if request.get::<_,String>(1)!="pending"{return Err(conflict());}
            if approve{
                // An ordinary approval cannot silently turn a declared bot into a human member.
                let raw:Vec<u8>=request.get(2);
                let V::Array(verified)=pulchra_server::wire::decode(&raw,pulchra_server::wire::DecodeLimits::bounded(65536)).map_err(|_|invalid())? else{return Err(invalid());};
                let Some(V::Map(requested))=verified.get(10) else{return Err(invalid());};
                let grant=match p.get(&4){Some(V::Map(values))=>Some(values),Some(V::Null)|None=>None,_=>return Err(invalid())};
                if !matches!(requested.get(&2),Some(V::Bytes(_))){return Err(forbidden());}
                if requested.get(&1)!=grant.and_then(|g|g.get(&3)){return Err(forbidden());}
                if grant.is_some(){
                    tx.query_opt("SELECT 1 FROM memberships WHERE scope_id=$1 AND identity_id=$2 AND role='owner'", &[scope,actor]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
                }
                crate::removal::require_unbanned(tx,scope,&identity).await?;
                let verifier:Vec<u8>=request.get(0);allowed(tx,scope,&verifier).await?;
                tx.query_opt("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND a.id=$2 AND d.active AND a.active FOR SHARE OF a,d",&[&device,&identity]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
                if tx.execute("INSERT INTO memberships(scope_id,identity_id,role) SELECT id,$2,CASE WHEN owner_identity=$2 THEN 'owner' ELSE 'member' END FROM scopes WHERE id=$1 ON CONFLICT DO NOTHING",&[scope,&identity]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
                tx.execute("UPDATE memberships SET admitted_sequence=(SELECT committed_sequence FROM scopes WHERE id=$1) WHERE scope_id=$1 AND identity_id=$2",&[scope,&identity]).await.map_err(|_|unavailable())?;
                if grant.is_some(){tx.execute("INSERT INTO bot_identities(scope_id,identity_id) VALUES($1,$2) ON CONFLICT DO NOTHING",&[scope,&identity]).await.map_err(|_|unavailable())?;}
                crate::history::subscribe_community(tx,scope,&identity).await?;
                tx.execute("UPDATE invitations SET uses=uses+1 WHERE scope_id=$1 AND verifier=$2",&[scope,&verifier]).await.map_err(|_|unavailable())?;
                let request_digest=digest(&[&request.get::<_,Vec<u8>>(2),&request.get::<_,Vec<u8>>(3),&request.get::<_,Vec<u8>>(4)]).to_vec();
                tx.execute("INSERT INTO operation_receipts SELECT $1,$2,$3,$4,id,committed_sequence,revision+1,key_epoch FROM scopes WHERE id=$5",&[&identity,&device,&operation,&request_digest,scope]).await.map_err(|_|unavailable())?;
            }
            tx.execute("UPDATE join_requests SET status=$4 WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&identity,&device,&operation,&if approve{"approved"}else{"rejected"}]).await.map_err(|_|unavailable())?;
            // The applicant may still be a nonmember; invalidate only their account snapshot.
            tx.query_one("SELECT pg_notify('pulchra_authority_change',encode($1::bytea,'hex'))",&[&identity]).await.map_err(|_|unavailable())?;
        },_=>return Err(invalid()),
    }Ok(())
}

pub async fn redeem(tx:&Transaction<'_>,input:&mut ValidatedAppend,token:&str,p:&BTreeMap<u64,V>)->Result<Option<Receipt>,Error>{
    let verifier=fixed(&p[&0])?;let secret=auth::bytes(token,Some(32))?;
    if digest(&[b"pulchra:server-invite:v1\0",&secret]).as_slice()!=verifier{return Err(forbidden());}
    let scope=&input.scope;
    let row=tx.query_opt("SELECT revision,key_epoch,parent_id,deleted,owner_identity FROM scopes WHERE id=$1 FOR UPDATE",&[scope]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    if row.get::<_,bool>(3){return Err(Error(axum::http::StatusCode::GONE,"scope_deleted"));}
    if row.get::<_,Option<Vec<u8>>>(2).is_some(){return Err(invalid());}
    if input.revision!=Some(0)||input.epoch!=0{return Err(invalid());}
    input.revision=Some(row.get(0));input.epoch=row.get(1);
    crate::removal::require_unbanned(tx,scope,&input.identity).await?;
    let prior=tx.query_opt("SELECT record,ed_signature,ml_signature,status FROM join_requests WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&input.identity,&input.device,&input.operation]).await.map_err(|_|unavailable())?;
    if let Some(prior)=prior{
        if prior.get::<_,Vec<u8>>(0)!=input.record||prior.get::<_,Vec<u8>>(1)!=input.ed||prior.get::<_,Vec<u8>>(2)!=input.ml{return Err(conflict());}
        if matches!(prior.get::<_,String>(3).as_str(),"rejected"|"withdrawn"){return Err(forbidden());}
        if prior.get::<_,String>(3)=="approved"{return storage::append(tx,input).await.map(Some).map_err(|_|conflict());}
        allowed(tx,scope,&verifier).await?;return Ok(None);
    }
    let receipt=tx.query_opt("SELECT operation_id FROM operation_receipts WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&input.identity,&input.device,&input.operation]).await.map_err(|_|unavailable())?;
    if receipt.is_some(){return storage::append(tx,input).await.map(Some).map_err(|_|conflict());}
    let automatic=allowed(tx,scope,&verifier).await?;
    if tx.query_opt("SELECT identity_id FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[scope,&input.identity]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
    if !automatic || p.contains_key(&1){
        // A signed request for bot permissions identifies the account before review.
        // Membership and installation still require approval.
        if p.contains_key(&1){
            tx.execute("INSERT INTO bot_identities(scope_id,identity_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
                &[scope,&input.identity]).await.map_err(|_|unavailable())?;
        }
        tx.execute("INSERT INTO join_requests VALUES($1,$2,$3,$4,$5,$6,$7,$8,'pending')",&[scope,&verifier,&input.identity,&input.device,&input.operation,&input.record,&input.ed,&input.ml]).await.map_err(|_|unavailable())?;
        let owner:Vec<u8>=row.get(4);
        crate::notifications::record(tx,&owner,&input.identity,&input.device,&input.operation,"community_join_request").await?;
        return Ok(None);
    }
    tx.execute("INSERT INTO memberships(scope_id,identity_id,role) SELECT id,$2,CASE WHEN owner_identity=$2 THEN 'owner' ELSE 'member' END FROM scopes WHERE id=$1",&[scope,&input.identity]).await.map_err(|_|unavailable())?;
    crate::history::subscribe_community(tx,scope,&input.identity).await?;
    let mut receipt=storage::append(tx,input).await.map_err(|_|conflict())?;
    tx.execute("UPDATE memberships SET admitted_sequence=$3 WHERE scope_id=$1 AND identity_id=$2",&[scope,&input.identity,&receipt.sequence]).await.map_err(|_|unavailable())?;
    receipt.revision=tx.query_one("UPDATE scopes SET revision=revision+1 WHERE id=$1 RETURNING revision",&[scope]).await.map_err(|_|unavailable())?.get(0);
    tx.execute("UPDATE operation_receipts SET revision=$4 WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&input.identity,&input.device,&input.operation,&receipt.revision]).await.map_err(|_|unavailable())?;
    tx.execute("UPDATE invitations SET uses=uses+1 WHERE scope_id=$1 AND verifier=$2",&[scope,&verifier]).await.map_err(|_|unavailable())?;
    Ok(Some(receipt))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page{after:u32,limit:u32,#[serde(default)] include_decided:bool}
pub async fn pending(
    axum::extract::State(config):axum::extract::State<std::sync::Arc<crate::config::Config>>,
    headers:axum::http::HeaderMap,axum::extract::Path(scope):axum::extract::Path<String>,
    query:Result<axum::extract::Query<Page>,axum::extract::rejection::QueryRejection>,
)->Result<axum::Json<serde_json::Value>,Error>{
    use base64::{Engine,engine::general_purpose::STANDARD};
    let axum::extract::Query(page)=query.map_err(|_|invalid())?;
    if page.after>10000||!(1..=100).contains(&page.limit){return Err(invalid());}
    let scope=pulchra_server::security::parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let root=crate::channels::lock(&tx,&scope,false).await?;if root!=scope{return Err(invalid());}
    crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1|(1<<16)).await?;
    let (mask,_)=permissions::effective(&tx,&scope,&actor.identity.to_vec()).await?;
    if mask&(1<<16)==0{return Err(forbidden());}
    let rows=tx.query("SELECT j.record,j.ed_signature,j.ml_signature,d.certificate,a.root_ed,a.root_ml,i.expires,a.registered_at_unix_ms,j.status,a.username FROM join_requests j JOIN devices d ON d.id=j.device_id JOIN accounts a ON a.id=j.identity_id JOIN invitations i ON i.scope_id=j.scope_id AND i.verifier=j.verifier WHERE j.scope_id=$1 AND j.status<>'withdrawn' AND ($4 OR j.status='pending') ORDER BY j.identity_id,j.device_id,j.operation_id OFFSET $2 LIMIT $3",&[&scope,&i64::from(page.after),&i64::from(page.limit),&page.include_decided]).await.map_err(|_|unavailable())?;
    let count=rows.len();let requests:Vec<_>=rows.into_iter().map(|r|serde_json::json!({"record":STANDARD.encode(r.get::<_,Vec<u8>>(0)),"ed25519":STANDARD.encode(r.get::<_,Vec<u8>>(1)),"mlDsa65":STANDARD.encode(r.get::<_,Vec<u8>>(2)),"certificate":STANDARD.encode(r.get::<_,Vec<u8>>(3)),"rootEd":STANDARD.encode(r.get::<_,Vec<u8>>(4)),"rootMl":STANDARD.encode(r.get::<_,Vec<u8>>(5)),"expires":r.get::<_,Option<i64>>(6),"registeredAtUnixMs":r.get::<_,Option<i64>>(7),"status":r.get::<_,String>(8),"username":r.get::<_,String>(9)})).collect();
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(axum::Json(serde_json::json!({"requests":requests,"next":page.after+count as u32,"hasMore":count==page.limit as usize,"rescanOnChange":true,"canReview":mask&(1<<17)!=0})))
}


/// Current central policy, read under the same scope lock as permission checks.
/// Communities without a saved policy use the approval-required defaults.
pub async fn policy(
    axum::extract::State(config):axum::extract::State<std::sync::Arc<crate::config::Config>>,
    headers:axum::http::HeaderMap,axum::extract::Path(scope_id):axum::extract::Path<String>,
)->Result<axum::Json<serde_json::Value>,Error>{
    let scope=pulchra_server::security::parse_id("scope_",&scope_id).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let root=crate::channels::lock(&tx,&scope,false).await?;if root!=scope{return Err(invalid());}
    crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let (mask,_)=permissions::effective(&tx,&scope,&actor.identity.to_vec()).await?;
    if mask&((1<<12)|(1<<13)|(1<<14)|(1<<15)|(1<<16)|(1<<17))==0{return Err(forbidden());}
    let revision:i64=tx.query_one("SELECT revision FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get(0);
    let value=Policy::load(&tx,&scope).await?;
    let listing=tx.query_opt("SELECT listed,revision FROM community_listings WHERE scope_id=$1",&[&scope]).await.map_err(|_|unavailable())?;
    let listed=listing.as_ref().is_some_and(|r|r.get::<_,bool>(0));
    let listing_revision=listing.as_ref().map(|r|r.get::<_,i64>(1)).unwrap_or(0);
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(axum::Json(serde_json::json!({"scopeId":scope_id,"revision":revision.to_string(),"canManage":mask&(1<<15)!=0,"listed":listed,"listingRevision":listing_revision.to_string(),"policy":value})))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogPage{pub after:String,pub limit:u32}
pub async fn catalog(
 axum::extract::State(config):axum::extract::State<std::sync::Arc<crate::config::Config>>,
 headers:axum::http::HeaderMap,axum::extract::Path(scope_id):axum::extract::Path<String>,
 query:Result<axum::extract::Query<CatalogPage>,axum::extract::rejection::QueryRejection>,
)->Result<axum::Json<serde_json::Value>,Error>{
 use pulchra_server::security::{parse_id,human_id};
 let axum::extract::Query(page)=query.map_err(|_|invalid())?;
 if !(1..=32).contains(&page.limit){return Err(invalid())}
 let after=if page.after.is_empty(){Vec::new()}else{parse_id("invite_",&page.after).map_err(|_|invalid())?.to_vec()};
 let scope=parse_id("scope_",&scope_id).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 let root=crate::channels::lock(&tx,&scope,false).await?;if root!=scope{return Err(invalid())}
 crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1|(1<<12)).await?;
 let rows=tx.query("SELECT verifier,issuer,issuer_device,issued,expires,max_uses,uses,automatic,revoked,(SELECT slug FROM community_invite_slugs s WHERE s.scope_id=invitations.scope_id AND s.verifier=invitations.verifier) FROM invitations WHERE scope_id=$1 AND NOT removed AND verifier>$2 ORDER BY verifier LIMIT $3",&[&scope,&after,&(i64::from(page.limit)+1)]).await.map_err(|_|unavailable())?;
 let has_more=rows.len()>page.limit as usize;let mut items=Vec::new();let mut next=None;
 for row in rows.into_iter().take(page.limit as usize){
  let verifier:Vec<u8>=row.get(0);let issuer:Vec<u8>=row.get(1);let device:Vec<u8>=row.get(2);
  let id=human_id("invite_",verifier.as_slice().try_into().map_err(|_|unavailable())?);next=Some(id.clone());
  items.push(serde_json::json!({"inviteId":id,"issuerIdentity":human_id("pid_",issuer.as_slice().try_into().map_err(|_|unavailable())?),"issuerDevice":human_id("pdev_",device.as_slice().try_into().map_err(|_|unavailable())?),"issued":row.get::<_,i64>(3),"expires":row.get::<_,Option<i64>>(4),"maxUses":row.get::<_,Option<i64>>(5),"uses":row.get::<_,i64>(6),"automatic":row.get::<_,bool>(7),"revoked":row.get::<_,bool>(8),"slug":row.get::<_,Option<String>>(9)}));
 }
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(axum::Json(serde_json::json!({"scopeId":scope_id,"items":items,"next":if has_more{next}else{None},"rescanOnChange":true})))
}
