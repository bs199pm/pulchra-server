//! The server stores the minimum metadata needed to enforce a signed restriction.
use tokio_postgres::types::Type;
use crate::auth::{invalid,unavailable,Error};
use crate::conversations::forbidden;
use pulchra_server::{security::parse_id,wire::CborValue};
use serde::Deserialize;
use tokio_postgres::Transaction;

#[derive(Deserialize)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
enum Rule {
    Restriction{denied:String,channel:Option<String>,duration_seconds:Option<String>},
    HideContent,
    RequestSuspension,
    RequestRemoval,
    ChannelBan{channel:String,duration_seconds:Option<String>},
}
fn number(raw:&str)->Result<i64,Error>{
    let n:i64=raw.parse().map_err(|_|invalid())?;
    if n.to_string()!=raw{return Err(invalid())}
    Ok(n)
}
pub fn permission(wire:&CborValue)->Result<i64,Error>{
    let CborValue::Bytes(bytes)=wire else{return Err(invalid())};
    if bytes.len()>512{return Err(invalid())}
    let rule:Rule=serde_json::from_slice(bytes).map_err(|_|invalid())?;
    Ok(if matches!(rule,Rule::RequestSuspension|Rule::RequestRemoval){1<<31}else{1<<30})
}
pub async fn apply(tx:&Transaction<'_>,case:&Vec<u8>,sequence:i64,root:&Vec<u8>,subject:&Vec<u8>,actor:&Vec<u8>,wire:&CborValue)->Result<(),Error>{
    let CborValue::Bytes(bytes)=wire else{return Err(invalid())};
    if bytes.len()>512{return Err(invalid())}
    let rule:Rule=serde_json::from_slice(bytes).map_err(|_|invalid())?;
    let suspension=matches!(rule,Rule::RequestSuspension);
    let (denied,channel,duration)=match rule{
        Rule::HideContent=>{
            let source=tx.query_opt("SELECT scope_id,attachment_id,object_id FROM report_sources WHERE case_id=$1 AND ordinal=0 AND source_kind IN(0,1)", &[case]).await.map_err(|_|unavailable())?.ok_or_else(invalid)?;
            let scope:Vec<u8>=source.get(0);
            let blob:Option<Vec<u8>>=source.get(1);
            crate::channels::lock(tx,&scope,true).await?;
            let Some(blob)=blob else{
                let object:Vec<u8>=source.get(2);
                tx.execute("INSERT INTO case_post_hides VALUES($1,$2,$3,$4)",&[case,&sequence,&scope,&object]).await.map_err(|_|unavailable())?;
                if tx.query_one("SELECT (SELECT count(DISTINCT object_id) FROM case_post_hides WHERE scope_id=$1)>256 OR (SELECT count(*) FROM hidden_content_files WHERE scope_id=$1)>256",&[&scope]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"visibility_limit"))}
                return Ok(())
            };
            // A full visibility set travels with catch-up, including when no messages changed.
            // Reject new entries before the set exceeds the host's bounded response.
            if tx.query_one("SELECT count(DISTINCT blob_id) FROM hidden_content_files WHERE scope_id=$1 AND blob_id<>$2",&[&scope,&blob]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=256{return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"visibility_limit"))}
            tx.execute("INSERT INTO case_attachment_hides VALUES($1,$2,$3,$4)",&[case,&sequence,&scope,&blob]).await.map_err(|_|unavailable())?;
            return Ok(())
        }
        Rule::RequestRemoval=>return Err(invalid()),
        Rule::RequestSuspension=>(crate::permissions::ALL,None,None),
        Rule::Restriction{denied,channel,duration_seconds}=>(number(&denied)?,channel,duration_seconds),
        Rule::ChannelBan{channel,duration_seconds}=>(crate::permissions::VIEW,Some(channel),duration_seconds),
    };
    let authority=crate::permissions::effective(tx,root,actor).await?.0;
    if denied<=0||denied & !crate::permissions::ALL!=0||(!suspension && denied & !authority!=0)||(suspension && authority&(1<<31)==0){return Err(forbidden())}
    let duration=duration.as_deref().map(number).transpose()?;
    if duration.is_some_and(|seconds|!(60..=31536000).contains(&seconds)){return Err(invalid())}
    let channel=channel.as_deref().map(|scope|parse_id("scope_",scope).map(|id|id.to_vec()).map_err(|_|invalid())).transpose()?;
    if let Some(scope)=&channel{
        let row=tx.query_opt("SELECT id FROM scopes WHERE id=$1 AND parent_id=$2 AND kind='community' AND NOT deleted FOR SHARE",&[scope,root]).await.map_err(|_|unavailable())?;
        if row.is_none(){return Err(forbidden())}
        crate::channels::require(tx,scope,root,actor,crate::permissions::VIEW).await?;
    }
    tx.execute("INSERT INTO report_restrictions(case_id,sequence,root_id,subject,channel_id,denied,expires_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()+($7::bigint * interval '1 second'))",&[case,&sequence,root,subject,&channel,&denied,&duration]).await.map_err(|_|unavailable())?;
    Ok(())
}
pub async fn denied(tx:&Transaction<'_>,root:&Vec<u8>,identity:&Vec<u8>,channel:Option<&Vec<u8>>)->Result<i64,Error>{
    Ok(tx.query_typed_one("SELECT COALESCE(bit_or(denied),0) FROM report_restrictions WHERE root_id=$1 AND subject=$2 AND (channel_id IS NULL OR channel_id=$3) AND reversed_at IS NULL AND (expires_at IS NULL OR expires_at>statement_timestamp())",&[(root,Type::BYTEA),(identity,Type::BYTEA),(&channel,Type::BYTEA)]).await.map_err(|_|unavailable())?.get(0))
}

pub fn is_removal(wire:Option<&CborValue>)->bool{
    matches!(wire,Some(CborValue::Bytes(bytes)) if bytes.len()<=512 && matches!(serde_json::from_slice::<Rule>(bytes),Ok(Rule::RequestRemoval)))
}
