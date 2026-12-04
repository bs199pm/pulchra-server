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
