//! Public prekey transport only. All decapsulation and ratchet state is client-side.
pub(crate) mod window;
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage};
use axum::{Json,extract::{State,Path,Query,rejection::{JsonRejection,QueryRejection}},http::{HeaderMap,StatusCode}};
use base64::{Engine,engine::general_purpose::STANDARD};
use pulchra_server::{security::{digest,parse_id,human_id},wire::{CborValue as V,decode,DecodeLimits}};
use serde::Deserialize;
use serde_json::{Value,json};
use std::sync::Arc;
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Offer { record:String,ed25519:String,ml_dsa65:String,anonymous_proof:Option<auth::Proof> }
fn forbidden()->Error {Error(StatusCode::FORBIDDEN,"forbidden")}
fn conflict()->Error {Error(StatusCode::CONFLICT,"conflict")}
fn fixed(v:&V)->Result<Vec<u8>,Error> {match v {V::Bytes(v) if v.len()==32=>Ok(v.clone()),_=>Err(invalid())}}

// The snapshot never changes membership, the ordered stream or rules acceptance.
pub(crate) async fn community_presentation(State(config):State<Arc<Config>>,headers:HeaderMap,Json(request):Json<Offer>)->Result<StatusCode,Error>{
    let record=auth::bytes(&request.record,None)?;
    let ed=auth::bytes(&request.ed25519,Some(64))?;
    let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
    let V::Array(v)=decode(&record,DecodeLimits::bounded(65536)).map_err(|_|invalid())? else{return Err(invalid())};
    if v.len()!=9||v[0]!=V::Text("pulchra:community-presentation:v1".into())
        ||v[1]!=V::Bytes(auth::network(&config).to_vec())||v[2]!=V::Text(config.public_origin.clone())
        ||!matches!(&v[7],V::Bytes(b) if b.len()==12)||!matches!(&v[8],V::Bytes(b) if b.len()>=16){return Err(invalid())}
    let scope=fixed(&v[3])?;let epoch=crate::conversations::counter(&v[4])?;
    let owner=fixed(&v[5])?;let device=fixed(&v[6])?;
    let mut db=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=db.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if epoch<2||!actor.scopes.contains(&1)||actor.identity.as_slice()!=owner||actor.device.as_slice()!=device{return Err(forbidden())}
    actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
    let root=crate::channels::lock(&tx,&scope,false).await?;
    crate::channels::require_device(&tx,&scope,&root,&owner,&device,1).await?;
    if root!=scope{return Err(forbidden())}
    let n=tx.execute("INSERT INTO community_presentation(scope_id,epoch,record,ed,ml) SELECT id,key_epoch,$4,$5,$6 FROM scopes
        WHERE id=$1 AND kind='community' AND owner_identity=$2 AND key_epoch=$3
        ON CONFLICT(scope_id) DO UPDATE SET epoch=excluded.epoch,record=excluded.record,ed=excluded.ed,ml=excluded.ml
        WHERE community_presentation.epoch<excluded.epoch",
        &[&scope,&owner,&epoch,&record,&ed,&ml]).await.map_err(|_|unavailable())?;
    if n==0{return Err(conflict())}
    tx.query("SELECT pg_notify('pulchra_scope_change',encode($1::bytea,'hex'))",&[&scope]).await.map_err(|_|unavailable())?;
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn community_destination(State(config):State<Arc<Config>>,headers:HeaderMap,Json(requests):Json<Vec<Offer>>)->Result<StatusCode,Error>{
    // A catalog page is one transaction. Keep the signed proof for each
    // independent MLS admission and never reuse a KeyPackage across groups.
    if !(1..=32).contains(&requests.len()){return Err(invalid())}
    let mut db=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=db.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if !actor.scopes.contains(&1){return Err(forbidden())}
    let device=actor.device.to_vec();
    let identity=actor.identity.to_vec();
    let mut batch=std::collections::BTreeMap::new();
    for request in requests{
        let record=auth::bytes(&request.record,None)?;
        let ed=auth::bytes(&request.ed25519,Some(64))?;
        let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
        let V::Array(v)=decode(&record,DecodeLimits::bounded(16384)).map_err(|_|invalid())? else{return Err(invalid())};
        if v.len()!=11||v[0]!=V::Text("pulchra:server-operation:v1".into())||v[1]!=V::Unsigned(1)
            ||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone())
            ||v[7]!=V::Text("mls.request".into())||v[9]!=V::Null||!matches!(&v[10],V::Bytes(b) if !b.is_empty()&&b.len()<=8192 && v[4]==V::Bytes(digest(&[b]).to_vec())){return Err(invalid())}
        if device!=fixed(&v[6])?||identity!=fixed(&v[5])?{return Err(forbidden())}
        actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
        if batch.insert(fixed(&v[8])?,(record,ed,ml)).is_some(){return Err(invalid())}
    }
    let mut scopes=Vec::new();let mut records=Vec::new();let mut eds=Vec::new();let mut mls=Vec::new();
    for (scope,(record,ed,ml)) in batch{scopes.push(scope);records.push(record);eds.push(ed);mls.push(ml);}
    let root=crate::channels::lock(&tx,&scopes[0],false).await?;
    crate::channels::require_device(&tx,&root,&root,&identity,&device,1).await?;
    // Lock parent first and children in canonical order. A lost permission
    // between listing and submission only drops that channel.
    tx.query("SELECT id FROM scopes WHERE parent_id=$1 AND id=ANY($2::bytea[]) ORDER BY id FOR SHARE",&[&root,&scopes]).await.map_err(|_|unavailable())?;
    tx.query(concat!("WITH queued AS (
        INSERT INTO community_destinations(scope_id,device_id,epoch,record,ed,ml)
        SELECT s.id,$2,m.admitted_sequence,b.record,b.ed,b.ml
        FROM unnest($4::bytea[],$5::bytea[],$6::bytea[],$7::bytea[]) b(id,record,ed,ml)
        JOIN scopes s ON s.id=b.id JOIN memberships m ON m.scope_id=$1 AND m.identity_id=$3
        WHERE s.kind='community' AND NOT s.deleted AND (s.id=$1 OR (s.parent_id=$1 AND s.community_channel_key IS NULL
          AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id) AND ",crate::channels::private_candidate!("$3"),"))
        AND NOT EXISTS(SELECT 1 FROM recipient_packages p WHERE p.scope_id=s.id AND p.device_id=$2 AND (s.parent_id IS NOT NULL OR p.sequence>=m.admitted_sequence))
        ORDER BY s.id
        ON CONFLICT(scope_id,device_id) DO UPDATE SET epoch=excluded.epoch,record=excluded.record,ed=excluded.ed,ml=excluded.ml
        WHERE community_destinations.epoch<excluded.epoch OR (community_destinations.epoch=excluded.epoch AND community_destinations.record<>excluded.record)
        RETURNING scope_id)
        SELECT pg_notify('pulchra_scope_change',encode(scope_id,'hex')) FROM queued"),
        &[&root,&device,&identity,&scopes,&records,&eds,&mls]).await.map_err(|_|unavailable())?;
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

// Devices request one admission per membership. Supply the signed KeyPackage
// and its certificate to a current leaf, without disclosing profile metadata.
pub(crate) async fn next_device(tx:&tokio_postgres::Transaction<'_>,scope:&[u8])->Result<Option<Vec<u8>>,Error>{
    let row=tx.query_opt(concat!("SELECT q.record,q.ed,q.ml,d.certificate,a.root_ed,a.root_ml
        FROM community_destinations q JOIN devices d ON d.id=q.device_id AND d.active
        JOIN accounts a ON a.id=d.identity_id AND a.active
        JOIN scopes s ON s.id=q.scope_id AND s.kind='community' AND NOT s.deleted
          JOIN memberships m ON m.scope_id=COALESCE(s.parent_id,s.id) AND m.identity_id=d.identity_id AND m.admitted_sequence=q.epoch
        WHERE q.scope_id=$1 AND (s.parent_id IS NULL OR (s.community_channel_key IS NULL
              AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id) AND
              ",crate::channels::private_candidate!("d.identity_id"),"))
          AND NOT EXISTS(SELECT 1 FROM recipient_packages p WHERE p.scope_id=q.scope_id AND p.device_id=q.device_id AND (s.parent_id IS NOT NULL OR p.sequence>=m.admitted_sequence))
        ORDER BY q.device_id LIMIT 1"),&[&scope]).await.map_err(|_|unavailable())?;
    let Some(row)=row else{return Ok(None)};
    Ok(Some(pulchra_server::wire::encode(&V::Array((0usize..6).map(|i|V::Bytes(row.get(i))).collect()),DecodeLimits::bounded(32768)).map_err(|_|unavailable())?))
}

pub(crate) async fn publish(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Offer>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error> {
    let Json(request)=request.map_err(|_|invalid())?;
    let record=auth::bytes(&request.record,None)?;let ed=auth::bytes(&request.ed25519,Some(64))?;let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
    let V::Array(v)=decode(&record,DecodeLimits {max_total_bytes:32768,max_byte_string_bytes:16384,max_text_string_bytes:2048,max_collection_items:12,max_nodes:20,max_nesting_depth:2}).map_err(|_|invalid())? else {return Err(invalid());};
    if (v.len()!=10&&v.len()!=11)||v[0]!=V::Text("pulchra:server-prekey:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone()){return Err(invalid());}
    let id=fixed(&v[4])?;let identity=fixed(&v[5])?;let owner=fixed(&v[6])?;let recipient=fixed(&v[7])?;
    if !matches!(&v[8],V::Bytes(b) if !b.is_empty()&&b.len()<=16384){return Err(invalid());}
    let V::Unsigned(expires)=v[9] else {return Err(invalid());};
    let expires=i64::try_from(expires).map_err(|_|invalid())?;
    let current=auth::now()?;
    if expires<=current||expires>current+600 {return Err(invalid());}
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if !actor.scopes.contains(&1){return Err(forbidden());}
    let report_context=if v.len()==11{Some(fixed(&v[10])?)}else{None};
    if let Some(case)=&report_context{crate::reports::prekey_access(&tx,case,&owner,&recipient).await?;}
    let owner=if let Some(proof)=&request.anonymous_proof{
        let alias=tx.query_opt("SELECT scope_id,object_id FROM anonymous_identities WHERE device_id=$1",&[&owner]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;let scope:Vec<u8>=alias.get(0);
        crate::anonymous::authorize(&tx,&config,&actor,&identity,&owner,&scope,&alias.get(1),"prekey.publish",&std::collections::BTreeMap::new(),&record,&ed,&ml,proof).await?;
        if report_context.is_none(){let root=crate::channels::lock(&tx,&scope,false).await?;crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;}
        actor.device.to_vec()
    }else{if actor.identity.as_slice()!=identity||actor.device.as_slice()!=owner{return Err(auth::unauthorized());}actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;owner};
    let recipient=if let Some(alias)=tx.query_opt("SELECT author_id,author_device,scope_id FROM anonymous_identities WHERE device_id=$1",&[&recipient]).await.map_err(|_|unavailable())?{
        let identity:Vec<u8>=alias.get(0);let device:Vec<u8>=alias.get(1);let scope:Vec<u8>=alias.get(2);if report_context.is_none(){let root=crate::channels::lock(&tx,&scope,false).await?;
        crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
        crate::channels::require_device(&tx,&scope,&root,&identity,&device,1).await?;}device
    }else{recipient};
    tx.query_opt("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND d.active AND a.active FOR SHARE OF d,a",&[&recipient]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    // Per-owner allocation bound; no global service lock. Expired IDs remain
    // tombstones so delayed retries cannot replace an old offer's exact bytes.
    let lock=i64::from_be_bytes(digest(&[b"prekey-offer",&owner])[..8].try_into().map_err(|_|invalid())?);
    tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&lock]).await.map_err(|_|unavailable())?;
    let fingerprint=digest(&[&record,&ed,&ml]).to_vec();
    if let Some(row)=tx.query_opt("SELECT request_digest FROM prekey_offers WHERE id=$1",&[&id]).await.map_err(|_|unavailable())? {
        if row.get::<_,Vec<u8>>(0)!=fingerprint{return Err(conflict());}
    } else {
        // Bound both live storage and issuance, including deliberately short
        // expirations. A busy device can keep operating after old offers expire.
        let limits=tx.query_one(
            "SELECT (SELECT count(*) FROM prekey_offers WHERE owner_device=$1 AND record IS NOT NULL AND expires_at>$2),
                    (SELECT count(*) FROM prekey_offers WHERE owner_device=$1 AND issued_at>$3)",
            &[&owner,&current,&(current-300)]).await.map_err(|_|unavailable())?;
        if limits.get::<_,i64>(0)>=256 || limits.get::<_,i64>(1)>=256{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"limited"));}
        tx.execute("UPDATE prekey_offers SET record=NULL,ed_signature=NULL,ml_signature=NULL,command_window=NULL WHERE owner_device=$1 AND expires_at<=$2 AND record IS NOT NULL",&[&owner,&current]).await.map_err(|_|unavailable())?;
        tx.execute("INSERT INTO prekey_offers(id,owner_device,recipient_device,record,ed_signature,ml_signature,expires_at,request_digest,issued_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",&[&id,&owner,&recipient,&record,&ed,&ml,&expires,&fingerprint,&current]).await.map_err(|_|unavailable())?;
        tx.query("SELECT pg_notify('pulchra_prekey_change',encode($1::bytea,'hex')) WHERE EXISTS
            (SELECT 1 FROM channel_overwrites WHERE pending_view AND subject_kind=2 AND subject_id=$2)",&[&recipient,&identity]).await.map_err(|_|unavailable())?;
        // A post join can wake the author before the reader's offer exists.
        // Wake the addressed device again once it can actually provision the key.
        tx.query("SELECT pg_notify('pulchra_device_scope',encode($1::bytea,'hex')||':'||encode(s.id,'hex'))
            FROM history_requests h JOIN scopes s ON s.id=h.scope_id
            JOIN devices author ON author.identity_id=s.owner_identity AND author.id=$1
            WHERE h.device_id=$2 AND s.kind='post' AND NOT s.deleted
              AND NOT EXISTS (SELECT 1 FROM recipient_packages k WHERE k.scope_id=s.id
                  AND k.device_id=h.device_id AND k.key_epoch=s.key_epoch)",&[&recipient,&owner]).await.map_err(|_|unavailable())?;
    }
    tx.commit().await.map_err(|_|unavailable())?;
    Ok((StatusCode::CREATED,Json(json!({"id":STANDARD.encode(id)}))))
}
pub(crate) async fn fetch(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Value>,Error> {
    let id=parse_id("prekey_",&id).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let row=tx.query_opt("SELECT p.record,p.ed_signature,p.ml_signature FROM prekey_offers p JOIN devices d ON d.id=p.owner_device JOIN accounts a ON a.id=d.identity_id WHERE p.id=$1 AND p.recipient_device=$2 AND p.record IS NOT NULL AND p.expires_at>$3 AND d.active AND a.active FOR SHARE OF p,d,a",&[&id,&actor.device.to_vec(),&auth::now()?]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let bytes:Vec<u8>=row.get(0);let V::Array(v)=decode(&bytes,DecodeLimits::bounded(32768)).map_err(|_|unavailable())? else{return Err(unavailable());};if v.len()==11{crate::reports::prekey_access(&tx,&fixed(&v[10])?,&fixed(&v[6])?,&fixed(&v[7])?).await?;}
    let result=json!({"record":STANDARD.encode(row.get::<_,Vec<u8>>(0)),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(1)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(2))});
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Discover{owner_device:String,after:String,limit:u32,#[serde(default)]report_id:Option<String>}
pub(crate) async fn discover(State(config):State<Arc<Config>>,headers:HeaderMap,query:Result<Query<Discover>,QueryRejection>)->Result<Json<Value>,Error>{
    let Query(query)=query.map_err(|_|invalid())?;
    if !(1..=4).contains(&query.limit){return Err(invalid());}
    let owner=parse_id("pdev_",&query.owner_device).map_err(|_|invalid())?.to_vec();
    let after=if query.after.is_empty(){vec![0;32]}else{parse_id("prekey_",&query.after).map_err(|_|invalid())?.to_vec()};
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let report=query.report_id.as_ref().map(|s|parse_id("report_",s).map(|v|v.to_vec()).map_err(|_|invalid())).transpose()?;
    let exchange=if let Some(case)=&report{Some(crate::reports::exchange_owner(&tx,case,&actor.identity.to_vec(),&actor.device.to_vec(),&owner).await?)}else{None};
    let physical_owner=exchange.as_ref().map(|v|&v.0).unwrap_or(&owner);
    // The live offer cap is 256 per owner. Scan one owner only using its
    // existing index; hidden report offers never become visible cursor values.
    let rows=tx.query("SELECT p.id,p.record,p.ed_signature,p.ml_signature,d.identity_id FROM prekey_offers p JOIN devices d ON d.id=p.owner_device JOIN accounts a ON a.id=d.identity_id WHERE p.owner_device=$1 AND p.recipient_device=$2 AND p.id>$3 AND p.record IS NOT NULL AND p.expires_at>$4 AND d.active AND a.active ORDER BY p.id LIMIT 256 FOR SHARE OF p,d,a",&[physical_owner,&actor.device.to_vec(),&after,&auth::now()?]).await.map_err(|_|unavailable())?;
    let mut offers=Vec::new();let mut next=query.after;let mut more=false;let mut credential=None;
    for row in rows{
        let record:Vec<u8>=row.get(1);let V::Array(v)=decode(&record,DecodeLimits::bounded(32768)).map_err(|_|unavailable())? else{return Err(unavailable());};
        if v.len()!=10&&v.len()!=11{return Err(unavailable());}
        // Do not turn a physical-owner lookup into an anonymous-author oracle.
        // Alias-authored offers retain the existing explicit-ID delivery path.
        let identity:Vec<u8>=exchange.as_ref().map(|v|v.1.clone()).unwrap_or_else(||row.get(4));
        if fixed(&v[6])?!=owner||fixed(&v[5])?!=identity{continue;}
        if let Some((_,_,recipient))=&exchange{if fixed(&v[7])?!=*recipient||report.as_ref().is_some_and(|case|v.len()==11&&v[10]!=V::Bytes(case.clone())){continue}}
        if v.len()==11{match crate::reports::prekey_access(&tx,&fixed(&v[10])?,&fixed(&v[6])?,&fixed(&v[7])?).await{
            Err(Error(status,_)) if status==StatusCode::FORBIDDEN||status==StatusCode::NOT_FOUND||status==StatusCode::GONE=>continue,
            Err(error)=>return Err(error),Ok(())=>{}
        }}
        if offers.len()==query.limit as usize{more=true;break;}
        let id:Vec<u8>=row.get(0);next=human_id("prekey_",&id.as_slice().try_into().map_err(|_|unavailable())?);
        // Only the authenticated addressee of an ordinary, named offer receives its public signer certificate.
        if credential.is_none() && report.is_none() && v.len()==10{
            credential=Some(crate::report_preparations::credentials(&tx,&identity,&owner).await?);
        }
        offers.push(json!({"prekeyId":next,"offer":{"record":STANDARD.encode(record),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(2)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(3))}}));
    }
    let mut page=json!({"offers":offers,"next":next,"hasMore":more});
    if let Some(credential)=credential{page["ownerCredential"]=credential}
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(page))
}
