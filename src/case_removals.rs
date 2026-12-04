//! A private notice and an ordinary signed membership removal commit together.
use crate::{auth::{self,invalid,unavailable,Error},config::Config,conversations::{self,conflict,forbidden,Envelope}};
use axum::http::HeaderMap;
use tokio_postgres::Transaction;
use pulchra_server::{security::digest,wire::{decode,CborValue as V,DecodeLimits}};
use serde_json::Value;

pub async fn apply(tx:&Transaction<'_>,config:&Config,headers:&HeaderMap,case:&Vec<u8>,sequence:i64,case_operation:&[u8],root:&Vec<u8>,subject:&Vec<u8>,envelope:Envelope)->Result<Value,Error>{
    if envelope.anonymous_proof.is_some()||envelope.invitation_token.is_some(){return Err(invalid())}
    let record=auth::bytes(&envelope.record,None)?;
    let V::Array(fields)=decode(&record,DecodeLimits::bounded(65536)).map_err(|_|invalid())? else{return Err(invalid())};
    let operation=digest(&[b"pulchra:case-removal:v1\0",case_operation]);
    if fields.len()!=11||fields[4]!=V::Bytes(operation.to_vec())||fields[7]!=V::Text("member.remove".into())||fields[8]!=V::Bytes(root.clone()){return Err(forbidden())}
    let V::Map(payload)=&fields[10] else{return Err(invalid())};
    if payload.get(&0)!=Some(&V::Bytes(subject.clone()))||payload.get(&3)!=Some(&V::Bool(true)){return Err(forbidden())}
    let (_,receipt)=conversations::apply_operation(config,headers,envelope,Some(tx)).await?;
    let encoded=serde_json::to_string(&receipt.0).map_err(|_|unavailable())?;
    tx.execute("INSERT INTO case_removals VALUES($1,$2,$3::text::jsonb)",&[case,&sequence,&encoded]).await.map_err(|_|unavailable())?;
    if tx.execute("UPDATE member_moderation SET removal_case=$3,removal_sequence=$4 WHERE scope_id=$1 AND identity_id=$2 AND banned", &[root,subject,case,&sequence]).await.map_err(|_|unavailable())?!=1{return Err(conflict())}
    Ok(receipt.0)
}

pub async fn reverse(tx:&Transaction<'_>,case:&Vec<u8>,sequence:i64)->Result<(),Error>{
    // A later independent ban supersedes this case. Only release our own ban.
    tx.execute("UPDATE member_moderation SET banned=false,removal_case=NULL,removal_sequence=NULL WHERE removal_case=$1 AND removal_sequence=$2",&[case,&sequence]).await.map_err(|_|unavailable())?;
    Ok(())
}

pub async fn replay(tx:&Transaction<'_>,case:&Vec<u8>,sequence:i64,actor:&Vec<u8>,device:&Vec<u8>,case_operation:&[u8],envelope:Envelope)->Result<Value,Error>{
    if envelope.anonymous_proof.is_some()||envelope.invitation_token.is_some(){return Err(invalid())}
    let operation=digest(&[b"pulchra:case-removal:v1\0",case_operation]).to_vec();
    let fingerprint=digest(&[&auth::bytes(&envelope.record,None)?,&auth::bytes(&envelope.ed25519,Some(64))?,&auth::bytes(&envelope.ml_dsa65,Some(3309))?]).to_vec();
    let row=tx.query_opt("SELECT c.removal_receipt::text FROM case_removals c WHERE c.case_id=$1 AND c.sequence=$2 AND EXISTS(SELECT 1 FROM operation_receipts WHERE identity_id=$3 AND device_id=$4 AND operation_id=$5 AND request_digest=$6)",&[case,&sequence,actor,device,&operation,&fingerprint]).await.map_err(|_|unavailable())?.ok_or_else(conflict)?;
    serde_json::from_str(&row.get::<_,String>(0)).map_err(|_|unavailable())
}
