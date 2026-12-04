use crate::{auth::{Error,invalid,unavailable},conversations::{fixed,counter,fields,forbidden,conflict},ownership,removal};
use pulchra_server::wire::CborValue as V;
use std::collections::BTreeMap;
use tokio_postgres::Transaction;

pub fn validate(p:&BTreeMap<u64,V>)->Result<(),Error>{fields(p,2)?;counter(&p[&0])?;if p[&1]!=V::Null{fixed(&p[&1])?;}Ok(())}
pub async fn successor(tx:&Transaction<'_>,scope:&Vec<u8>,owner:&Vec<u8>)->Result<Option<Vec<u8>>,Error>{
    let row=tx.query_opt("SELECT m.identity_id FROM memberships m JOIN accounts a ON a.id=m.identity_id LEFT JOIN LATERAL (SELECT r.position,ra.granted_sequence FROM role_assignments ra JOIN roles r ON r.scope_id=ra.scope_id AND r.id=ra.role_id WHERE ra.scope_id=m.scope_id AND ra.identity_id=m.identity_id ORDER BY r.position DESC LIMIT 1) highest ON true WHERE m.scope_id=$1 AND m.identity_id<>$2 AND a.active AND EXISTS(SELECT 1 FROM devices d WHERE d.identity_id=a.id AND d.active) AND NOT EXISTS(SELECT 1 FROM bot_identities b WHERE b.scope_id=m.scope_id AND b.identity_id=m.identity_id) ORDER BY COALESCE(highest.position,0) DESC,COALESCE(NULLIF(highest.granted_sequence,0),NULLIF(m.admitted_sequence,0),9223372036854775807),m.identity_id LIMIT 1",&[scope,owner]).await.map_err(|_|unavailable())?;
    Ok(row.map(|row|row.get(0)))
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,p:&BTreeMap<u64,V>)->Result<(),Error>{
    let row=tx.query_one("SELECT parent_id,key_epoch,owner_identity FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;
    if row.get::<_,Option<Vec<u8>>>(0).is_some(){return Err(invalid());}
    let epoch:i64=row.get(1);let next=counter(&p[&0])?;if epoch.checked_add(1)!=Some(next){return Err(conflict());}
    let role:String=tx.query_opt("SELECT role FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[scope,actor]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);
    let kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);if kind=="direct"||(kind=="group"&&role=="owner"){return Err(forbidden());}
    let proposed=if p[&1]==V::Null{None}else{Some(fixed(&p[&1])?)};
    if role=="owner"{
        let selected=successor(tx,scope,actor).await?;if selected!=proposed{return Err(conflict());}
        if let Some(target)=selected{ownership::transfer(tx,scope,actor,&target).await?;}
        // No eligible successor means no transfer, exactly as the original host.
        // Keep the historical owner pointer; do not invent an owner or deletion.
    }else if proposed.is_some(){return Err(invalid());}
    removal::remove_membership(tx,scope,actor).await?;
    tx.execute("UPDATE scopes SET key_epoch=$2 WHERE id=$1",&[scope,&next]).await.map_err(|_|unavailable())?;
    Ok(())
}
