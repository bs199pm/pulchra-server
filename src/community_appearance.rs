//! Current protected asset references; appearance plaintext stays on devices.
use crate::{auth::{Error,invalid,unavailable},conversations::{fields,forbidden,conflict}};
use pulchra_server::wire::CborValue as V;
use std::collections::BTreeMap;
use tokio_postgres::Transaction;
fn image(v:&V)->Result<Option<Vec<u8>>,Error>{match v{V::Null=>Ok(None),V::Bytes(b) if b.len()==32=>Ok(Some(b.clone())),_=>Err(invalid())}}
pub fn validate(p:&BTreeMap<u64,V>)->Result<(),Error>{
 if !matches!(p.len(),1|5){return Err(invalid())}fields(p,p.len() as u64)?;
 if !matches!(&p[&0],V::Bytes(b) if !b.is_empty()&&b.len()<=16384){return Err(invalid())}
 if p.len()==5{for(main,still)in[(1,2),(3,4)]{let main=image(&p[&main])?;let still=image(&p[&still])?;if still.is_some()&&(main.is_none()||main==still){return Err(invalid())}}}Ok(())
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,p:&BTreeMap<u64,V>)->Result<(),Error>{
 if p.len()==1{
  if tx.query_one("SELECT icon_id IS NOT NULL OR icon_still_id IS NOT NULL OR banner_id IS NOT NULL OR banner_still_id IS NOT NULL FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(conflict())}return Ok(())
 }
 let refs=(1..=4).map(|i|image(&p[&i])).collect::<Result<Vec<_>,_>>()?;
 for id in refs.iter().flatten(){if tx.query_opt("SELECT id FROM blobs WHERE id=$1 AND scope_id=$2 AND state='committed' FOR UPDATE",&[id,scope]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden())}}
 tx.execute("UPDATE scopes SET icon_id=$2,icon_still_id=$3,banner_id=$4,banner_still_id=$5 WHERE id=$1",&[scope,&refs[0],&refs[1],&refs[2],&refs[3]]).await.map_err(|_|unavailable())?;Ok(())
}

#[derive(serde::Deserialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
pub(crate) struct InviteArtwork { scope_id:String, file_id:String, banner:bool, webp:String }

pub async fn publish_artwork(
    axum::extract::State(config):axum::extract::State<std::sync::Arc<crate::config::Config>>,
    headers:axum::http::HeaderMap, axum::Json(input):axum::Json<InviteArtwork>,
)->Result<axum::http::StatusCode,Error>{
    use pulchra_server::security::parse_id;
    let scope=parse_id("scope_",&input.scope_id).map_err(|_|invalid())?.to_vec();
    let file=parse_id("blob_",&input.file_id).map_err(|_|invalid())?.to_vec();
    if input.webp.len()>43692{return Err(invalid())}
    let bytes=crate::auth::bytes(&input.webp,None)?;
    if !(20..=32768).contains(&bytes.len()) || &bytes[..4]!=b"RIFF" || &bytes[8..12]!=b"WEBP" ||
        u32::from_le_bytes(bytes[4..8].try_into().map_err(|_|invalid())?) as usize!=bytes.len()-8{return Err(invalid())}
    let mut connection=crate::storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=crate::auth::authenticate(&tx,&config,&headers).await?;
    let root=crate::channels::lock(&tx,&scope,true).await?;
    if root!=scope{return Err(invalid())}
    crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1<<10).await?;
    let sql=if input.banner {
        "UPDATE scopes SET invite_banner=$3 WHERE id=$1 AND coalesce(banner_still_id,banner_id)=$2"
    }else{
        "UPDATE scopes SET invite_avatar=$3 WHERE id=$1 AND coalesce(icon_still_id,icon_id)=$2"
    };
    if tx.execute(sql,&[&scope,&file,&bytes]).await.map_err(|_|unavailable())?!=1{return Err(conflict())}
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}
