use crate::{
    auth::{self, invalid, unavailable, Error},
    channels,
    config::Config,
    conversations::{conflict, counter, encrypted_message, fields, fixed, forbidden},
    permissions, storage,
};
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use pulchra_server::{
    security::{human_id, parse_id},
    wire::{decode, CborValue as V, DecodeLimits},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashSet, sync::Arc};
use tokio_postgres::Transaction;

const MANAGE: i64 = 1 << 33;
const READ: i64 = MANAGE;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Signed {
    record: String,
    ed25519: String,
    ml_dsa65: String,
}

async fn access(
    tx: &Transaction<'_>,
    root: &Vec<u8>,
    identity: &Vec<u8>,
    device: &Vec<u8>,
    required: i64,
) -> Result<(), Error> {
    channels::require_device(tx, root, root, identity, device, permissions::VIEW).await?;
    if permissions::effective(tx, root, identity).await?.0 & required == 0 {
        return Err(forbidden());
    }
    Ok(())
}

async fn community(tx: &Transaction<'_>, root: &Vec<u8>, write: bool) -> Result<(), Error> {
    if channels::lock(tx, root, write).await? != *root {
        return Err(forbidden());
    }
    let row = tx
        .query_one("SELECT kind FROM scopes WHERE id=$1", &[root])
        .await
        .map_err(|_| unavailable())?;
    if row.get::<_, String>(0) != "community" {
        return Err(forbidden());
    }
    Ok(())
}

// Role changes share the community lock with publication. Derive the reader
// set from current authority, never from the posting host's proposed audience.
async fn readers(tx: &Transaction<'_>, root: &Vec<u8>) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Error> {
    let rows=tx.query("SELECT m.identity_id,d.id FROM memberships m JOIN accounts a ON a.id=m.identity_id AND a.active JOIN devices d ON d.identity_id=a.id AND d.active WHERE m.scope_id=$1 ORDER BY m.identity_id,d.id",&[root]).await.map_err(|_|unavailable())?;
    let mut result=Vec::new();
    for row in rows{
        let identity:Vec<u8>=row.get(0);let device:Vec<u8>=row.get(1);
        match access(tx,root,&identity,&device,READ).await{
            Ok(())=>result.push((identity,device)),
            Err(Error(status,_)) if status==axum::http::StatusCode::FORBIDDEN=>continue,
            Err(error)=>return Err(error),
        }
        if result.len()>32{return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"template_reader_limit"))}
    }
    Ok(result)
}

pub async fn save(
    State(config): State<Arc<Config>>,
    headers: HeaderMap,
    Path(scope): Path<String>,
    Json(input): Json<Signed>,
) -> Result<Json<Value>, Error> {
    let root = parse_id("scope_", &scope).map_err(|_| invalid())?.to_vec();
    let bytes = auth::bytes(&input.record, None)?;
    let ed = auth::bytes(&input.ed25519, Some(64))?;
    let ml = auth::bytes(&input.ml_dsa65, Some(3309))?;
    let V::Array(record) = decode(&bytes, DecodeLimits::bounded(65536)).map_err(|_| invalid())?
    else {
        return Err(invalid());
    };
    if record.len() != 11
        || record[0] != V::Text("pulchra:server-operation:v1".into())
        || record[1] != V::Unsigned(1)
        || record[2] != V::Bytes(auth::network(&config).to_vec())
        || record[3] != V::Text(config.public_origin.clone())
        || record[7] != V::Text("punishment.template".into())
        || record[8] != V::Bytes(root.clone())
    {
        return Err(invalid());
    }
    let operation = fixed(&record[4])?;
    let V::Array(context) = &record[9] else {
        return Err(invalid());
    };
    if context.len() != 2 {
        return Err(invalid());
    }
    let expected = counter(&context[0])?;
    let epoch = counter(&context[1])?;
    let V::Map(body) = &record[10] else {
        return Err(invalid());
    };
    fields(body, 4)?;
    let template = fixed(&body[&0])?;
    let version = counter(&body[&1])?;
    if !(1..=256).contains(&version) {
        return Err(invalid());
    }
    encrypted_message(&body[&2])?;
    let V::Array(capsules) = &body[&3] else {
        return Err(invalid());
    };
    if capsules.len() > 32 {
        return Err(invalid());
    }
    let mut db = storage::connect_ready(&config)
        .await
        .map_err(|_| unavailable())?;
    let tx = db.client.transaction().await.map_err(|_| unavailable())?;
    let actor = auth::authenticate(&tx, &config, &headers).await?;
    let identity = actor.identity.to_vec();
    let device = actor.device.to_vec();
    if !actor.scopes.contains(&1) || fixed(&record[5])? != identity || fixed(&record[6])? != device
    {
        return Err(forbidden());
    }
    actor
        .signing
        .verify(&bytes, &ed, &ml)
        .map_err(|_| auth::unauthorized())?;
    community(&tx, &root, true).await?;
    access(&tx, &root, &identity, &device, MANAGE).await?;
    if let Some(old)=tx.query_opt("SELECT record,ed_signature,ml_signature FROM punishment_templates WHERE root_id=$1 AND operation_id=$2",&[&root,&operation]).await.map_err(|_|unavailable())?{
        if old.get::<_,Vec<u8>>(0)!=bytes||old.get::<_,Vec<u8>>(1)!=ed||old.get::<_,Vec<u8>>(2)!=ml{return Err(conflict());}
        return Ok(Json(json!({"version":version.to_string(),"replayed":true})));
    }
    let state = tx
        .query_one(
            "SELECT revision,key_epoch FROM scopes WHERE id=$1",
            &[&root],
        )
        .await
        .map_err(|_| unavailable())?;
    // The audience and template version are compared below under the community lock.
    if !(1..=state.get::<_, i64>(0)).contains(&expected) || state.get::<_, i64>(1) != epoch {
        return Err(conflict());
    }
    let mut seen = HashSet::new();
    for capsule in capsules {
        let V::Array(parts) = capsule else {
            return Err(invalid());
        };
        if parts.len() != 3 {
            return Err(invalid());
        }
        let reader = fixed(&parts[0])?;
        let endpoint = fixed(&parts[1])?;
        delivery_package(&parts[2])?;
        if !seen.insert(endpoint.clone()) {
            return Err(invalid());
        }
        crate::report_preparations::credentials(&tx, &reader, &endpoint).await?;
        access(&tx, &root, &reader, &endpoint, READ).await?;
    }
    let required: HashSet<_> = readers(&tx, &root)
        .await?
        .into_iter()
        .map(|(_, d)| d)
        .collect();
    if required != seen {
        return Err(conflict());
    }
    let previous:i64=tx.query_one("SELECT COALESCE(MAX(version),0) FROM punishment_templates WHERE root_id=$1 AND template_id=$2",&[&root,&template]).await.map_err(|_|unavailable())?.get(0);
    if version != previous + 1 {
        return Err(conflict());
    }
    if previous == 0
        && tx
            .query_one(
                "SELECT count(*) FROM punishment_templates WHERE root_id=$1 AND version=1",
                &[&root],
            )
            .await
            .map_err(|_| unavailable())?
            .get::<_, i64>(0)
            >= 128
    {
        return Err(conflict());
    }
    tx.execute(
        "INSERT INTO punishment_templates VALUES ($1,$2,$3,$4,$5,$6,$7)",
        &[&root, &template, &version, &operation, &bytes, &ed, &ml],
    )
    .await
    .map_err(|_| unavailable())?;
    for recipient in seen {
        tx.execute("INSERT INTO punishment_template_keys(root_id,template_id,version,device_id) VALUES($1,$2,$3,$4)",&[&root,&template,&version,&recipient]).await.map_err(|_|unavailable())?;
    }
    tx.query_one("SELECT pg_notify('pulchra_scope_change',encode($1::bytea,'hex'))", &[&root])
        .await.map_err(|_| unavailable())?;
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(Json(
        json!({"version":version.to_string(),"replayed":false}),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Selection {
    template_id: Option<String>,
    version: Option<i64>,
}

pub async fn read(
    State(config): State<Arc<Config>>,
    headers: HeaderMap,
    Path(scope): Path<String>,
    Query(query): Query<Selection>,
) -> Result<Json<Value>, Error> {
    let root = parse_id("scope_", &scope).map_err(|_| invalid())?.to_vec();
    let mut db = storage::connect_ready(&config)
        .await
        .map_err(|_| unavailable())?;
    let tx = db.client.transaction().await.map_err(|_| unavailable())?;
    let actor = auth::authenticate(&tx, &config, &headers).await?;
    if !actor.scopes.contains(&1) {
        return Err(forbidden());
    }
    community(&tx, &root, false).await?;
    access(
        &tx,
        &root,
        &actor.identity.to_vec(),
        &actor.device.to_vec(),
        READ,
    )
    .await?;
    let result = match (query.template_id, query.version) {
        (None, None) => {
            let rows=tx.query("SELECT template_id,max(version) FROM punishment_templates WHERE root_id=$1 GROUP BY template_id ORDER BY template_id LIMIT 128",&[&root]).await.map_err(|_|unavailable())?;
            let mut items = Vec::new();
            for row in rows {
                let id: [u8; 32] = row
                    .get::<_, Vec<u8>>(0)
                    .try_into()
                    .map_err(|_| unavailable())?;
                let version=row.get::<_,i64>(1);
                let complete=tx.query("SELECT device_id FROM punishment_template_keys WHERE root_id=$1 AND template_id=$2 GROUP BY device_id HAVING count(*)=$3",&[&root,&id.to_vec(),&version]).await.map_err(|_|unavailable())?;
                let delivered:Vec<String>=complete.iter().map(|r|human_id("pdev_",&r.get::<_,Vec<u8>>(0).try_into().unwrap())).collect();
                items.push(json!({"templateId":human_id("template_",&id),"version":version.to_string(),"deliveredTo":delivered}));
            }
            let mut audience = Vec::new();
            for (identity, device) in readers(&tx, &root).await? {
                let mut credential=crate::report_preparations::credentials(&tx,&identity,&device).await?;
                let destination=tx.query_opt("SELECT record,ed_signature,ml_signature FROM template_destinations WHERE device_id=$1",&[&device]).await.map_err(|_|unavailable())?.ok_or(Error(axum::http::StatusCode::CONFLICT,"template_destination_missing"))?;
                credential["destination"]=envelope(&destination);
                audience.push(credential);
            }
            let state = tx
                .query_one(
                    "SELECT revision,key_epoch FROM scopes WHERE id=$1",
                    &[&root],
                )
                .await
                .map_err(|_| unavailable())?;
            json!({"scopeId":scope,"items":items,"readers":audience,"revision":state.get::<_,i64>(0).to_string(),"keyEpoch":state.get::<_,i64>(1).to_string()})
        }
        (Some(id), Some(version)) if (1..=256).contains(&version) => {
            let id = parse_id("template_", &id).map_err(|_| invalid())?.to_vec();
            let row=tx.query_opt("SELECT record,ed_signature,ml_signature FROM punishment_templates WHERE root_id=$1 AND template_id=$2 AND version=$3",&[&root,&id,&version]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
            let mut value=authenticated_envelope(&tx,&row).await?;
            let keys=tx.query("SELECT device_id FROM punishment_template_keys WHERE root_id=$1 AND template_id=$2 AND version=$3",&[&root,&id,&version]).await.map_err(|_|unavailable())?;
            value["deliveredTo"]=json!(keys.iter().map(|r|human_id("pdev_",&r.get::<_,Vec<u8>>(0).try_into().unwrap())).collect::<Vec<_>>());
            if let Some(grant)=tx.query_opt("SELECT record,ed_signature,ml_signature FROM punishment_template_keys WHERE root_id=$1 AND template_id=$2 AND version=$3 AND device_id=$4 AND record IS NOT NULL",&[&root,&id,&version,&actor.device.to_vec()]).await.map_err(|_|unavailable())?{
                value["keyGrant"]=authenticated_envelope(&tx,&grant).await?;
            }
            value
        }
        _ => return Err(invalid()),
    };
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(Json(result))
}


fn envelope(row:&tokio_postgres::Row)->Value{
    json!({"record":STANDARD.encode(row.get::<_,Vec<u8>>(0)),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(1)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(2))})
}
async fn authenticated_envelope(tx:&Transaction<'_>,row:&tokio_postgres::Row)->Result<Value,Error>{
    let mut result=envelope(row);
    let V::Array(record)=decode(&row.get::<_,Vec<u8>>(0),DecodeLimits::bounded(65536)).map_err(|_|unavailable())? else{return Err(unavailable())};
    let identity=fixed(&record[5])?;let device=fixed(&record[6])?;
    // Historical signatures remain verifiable when their author is offline or revoked.
    let cert=tx.query_one("SELECT a.root_ed,a.root_ml,d.certificate FROM devices d JOIN signing_identities a ON a.id=d.identity_id WHERE d.id=$1 AND a.id=$2",&[&device,&identity]).await.map_err(|_|unavailable())?;
    result["rootEd"]=json!(STANDARD.encode(cert.get::<_,Vec<u8>>(0)));result["rootMl"]=json!(STANDARD.encode(cert.get::<_,Vec<u8>>(1)));result["certificate"]=json!(STANDARD.encode(cert.get::<_,Vec<u8>>(2)));Ok(result)
}
fn delivery_package(value:&V)->Result<(),Error>{
    let V::Bytes(bytes)=value else{return Err(invalid())};
    let V::Array(parts)=decode(bytes,DecodeLimits::bounded(4096)).map_err(|_|invalid())? else{return Err(invalid())};
    if parts.len()!=5||parts[0]!=V::Unsigned(3)||!matches!(&parts[1],V::Bytes(b) if b.len()==32)||!matches!(&parts[2],V::Bytes(b) if b.len()==1088)||!matches!(&parts[3],V::Bytes(b) if b.len()==12)||!matches!(&parts[4],V::Bytes(b) if b.len()==48){return Err(invalid())}Ok(())
}
pub async fn destination(State(config):State<Arc<Config>>,headers:HeaderMap,Json(input):Json<Signed>)->Result<Json<Value>,Error>{
    let bytes=auth::bytes(&input.record,None)?;let ed=auth::bytes(&input.ed25519,Some(64))?;let ml=auth::bytes(&input.ml_dsa65,Some(3309))?;
    let V::Array(v)=decode(&bytes,DecodeLimits::bounded(4096)).map_err(|_|invalid())? else{return Err(invalid())};
    if v.len()!=7||v[0]!=V::Text("pulchra:template-destination:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone()){return Err(invalid())}
    let identity=fixed(&v[4])?;let device=fixed(&v[5])?;
    let V::Bytes(destination)=&v[6] else{return Err(invalid())};
    let V::Array(public)=decode(destination,DecodeLimits::bounded(2048)).map_err(|_|invalid())? else{return Err(invalid())};
    if public.len()!=3||public[0]!=V::Unsigned(1)||!matches!(&public[1],V::Bytes(b) if b.len()==32)||!matches!(&public[2],V::Bytes(b) if b.len()==1184){return Err(invalid())}
    let mut db=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=db.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if !actor.scopes.contains(&1)||actor.identity.as_slice()!=identity||actor.device.as_slice()!=device{return Err(forbidden())}
    actor.signing.verify(&bytes,&ed,&ml).map_err(|_|auth::unauthorized())?;
    tx.execute("INSERT INTO template_destinations VALUES($1,$2,$3,$4) ON CONFLICT(device_id) DO NOTHING",&[&device,&bytes,&ed,&ml]).await.map_err(|_|unavailable())?;
    let stored:Vec<u8>=tx.query_one("SELECT record FROM template_destinations WHERE device_id=$1",&[&device]).await.map_err(|_|unavailable())?.get(0);
    if stored!=bytes{return Err(conflict())}
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"registered":true})))
}
pub async fn grant(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,Json(input):Json<Signed>)->Result<Json<Value>,Error>{
    let root=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let bytes=auth::bytes(&input.record,None)?;let ed=auth::bytes(&input.ed25519,Some(64))?;let ml=auth::bytes(&input.ml_dsa65,Some(3309))?;
    let V::Array(v)=decode(&bytes,DecodeLimits::bounded(8192)).map_err(|_|invalid())? else{return Err(invalid())};
    if v.len()!=11||v[0]!=V::Text("pulchra:server-operation:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone())||v[7]!=V::Text("punishment.template.key".into())||v[8]!=V::Bytes(root.clone()){return Err(invalid())}
    fixed(&v[4])?;let author=fixed(&v[5])?;let device=fixed(&v[6])?;
    let V::Map(p)=&v[10] else{return Err(invalid())};fields(p,6)?;
    let template=fixed(&p[&0])?;let version=counter(&p[&1])?;let source=fixed(&p[&2])?;let recipient=fixed(&p[&3])?;let target=fixed(&p[&4])?;delivery_package(&p[&5])?;
    let V::Array(context)=&v[9] else{return Err(invalid())};if context.len()!=2{return Err(invalid())}
    let revision=counter(&context[0])?;let epoch=counter(&context[1])?;
    let mut db=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=db.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if !actor.scopes.contains(&1)||actor.identity.as_slice()!=author||actor.device.as_slice()!=device{return Err(forbidden())}
    actor.signing.verify(&bytes,&ed,&ml).map_err(|_|auth::unauthorized())?;
    community(&tx,&root,true).await?;access(&tx,&root,&author,&device,MANAGE).await?;access(&tx,&root,&recipient,&target,READ).await?;
    crate::report_preparations::credentials(&tx,&recipient,&target).await?;
    let state=tx.query_one("SELECT revision,key_epoch FROM scopes WHERE id=$1",&[&root]).await.map_err(|_|unavailable())?;
    if !(1..=state.get::<_,i64>(0)).contains(&revision)||state.get::<_,i64>(1)!=epoch{return Err(conflict())}
    if tx.query_opt("SELECT 1 FROM punishment_templates t JOIN punishment_template_keys k USING(root_id,template_id,version) WHERE t.root_id=$1 AND t.template_id=$2 AND t.version=$3 AND t.operation_id=$4 AND k.device_id=$5",&[&root,&template,&version,&source,&device]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden())}
    tx.execute("INSERT INTO punishment_template_keys VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(root_id,template_id,version,device_id) DO NOTHING",&[&root,&template,&version,&target,&bytes,&ed,&ml]).await.map_err(|_|unavailable())?;
    tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"saved":true})))
}
