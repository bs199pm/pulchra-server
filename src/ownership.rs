use crate::{auth::{Error,unavailable},conversations::{forbidden,conflict}};
use tokio_postgres::Transaction;

pub async fn transfer(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,target:&Vec<u8>)->Result<(),Error>{
    if actor==target{return Err(forbidden());}
    let kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);
    if kind=="direct"{return Err(forbidden());}
    if kind=="group"&&!tx.query_opt("SELECT accepted FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[scope,target]).await.map_err(|_|unavailable())?.is_some_and(|r|r.get::<_,bool>(0)){return Err(forbidden());}
    let eligible=tx.query_opt("SELECT m.identity_id FROM memberships m JOIN accounts a ON a.id=m.identity_id WHERE m.scope_id=$1 AND m.identity_id=$2 AND a.active AND EXISTS(SELECT 1 FROM devices d WHERE d.identity_id=a.id AND d.active) AND NOT EXISTS(SELECT 1 FROM bot_identities b WHERE b.scope_id=m.scope_id AND b.identity_id=m.identity_id)",&[scope,target]).await.map_err(|_|unavailable())?;
    if eligible.is_none(){return Err(forbidden());}
    if tx.execute("UPDATE memberships SET role='member' WHERE scope_id=$1 AND identity_id=$2 AND role='owner'",&[scope,actor]).await.map_err(|_|unavailable())?!=1{return Err(forbidden());}
    if tx.execute("UPDATE memberships SET role='owner' WHERE scope_id=$1 AND identity_id=$2 AND role='member'",&[scope,target]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
    tx.execute("UPDATE scopes SET owner_identity=$2 WHERE id=$1",&[scope,target]).await.map_err(|_|unavailable())?;
    Ok(())
}


pub async fn inspect(
    axum::extract::State(config):axum::extract::State<std::sync::Arc<crate::config::Config>>,
    headers:axum::http::HeaderMap,axum::extract::Path(scope):axum::extract::Path<String>,
)->Result<axum::Json<serde_json::Value>,Error>{
    let scope=pulchra_server::security::parse_id("scope_",&scope).map_err(|_|crate::auth::invalid())?.to_vec();
    let mut connection=crate::storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=crate::auth::authenticate(&tx,&config,&headers).await?;let root=crate::channels::lock(&tx,&scope,false).await?;if root!=scope{return Err(crate::auth::invalid());}
    crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let row=tx.query_one("SELECT s.owner_identity,s.revision,s.key_epoch,EXISTS(SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.identity_id WHERE m.scope_id=s.id AND m.identity_id=s.owner_identity AND m.role='owner' AND a.active) FROM scopes s WHERE s.id=$1",&[&scope]).await.map_err(|_|unavailable())?;
    let owner:Vec<u8>=row.get(0);let successor=crate::departure::successor(&tx,&scope,&owner).await?;
    let id=|value:&Vec<u8>|->Result<String,Error>{Ok(pulchra_server::security::human_id("pid_",&value.as_slice().try_into().map_err(|_|unavailable())?))};
    let result=serde_json::json!({"owner":id(&owner)?,"ownerActive":row.get::<_,bool>(3),"revision":row.get::<_,i64>(1).to_string(),"keyEpoch":row.get::<_,i64>(2).to_string(),"successor":successor.as_ref().map(id).transpose()?});
    tx.commit().await.map_err(|_|unavailable())?;Ok(axum::Json(result))
}
