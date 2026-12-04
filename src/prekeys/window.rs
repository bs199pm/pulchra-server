use super::*;
use tokio_postgres::Transaction;

#[derive(serde::Serialize, Deserialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
pub(crate) struct Envelope { record:String, ed25519:String, ml_dsa65:String }

// The signed record binds both named endpoints, installation, original offer
// and deployment to an opaque PQXDH initial message. No command is submitted.
async fn authorize(tx:&Transaction<'_>, config:&Config, fields:&[V], id:&Vec<u8>,
                   owner:&Vec<u8>, recipient:&Vec<u8>, expires:i64)->Result<(),Error>{
    if fields.len()!=13 || fields[0]!=V::Text("pulchra:bot-window-setup:v1".into())
        || fields[1]!=V::Bytes(auth::network(config).to_vec()) || fields[2]!=V::Text(config.public_origin.clone())
        || fixed(&fields[3])?!=*id || fixed(&fields[7])?!=*recipient || fixed(&fields[9])?!=*owner
        || fields[10]!=V::Unsigned(expires as u64)
        || !matches!(&fields[12], V::Bytes(b) if !b.is_empty() && b.len()<=32768) {return Err(invalid());}
    fixed(&fields[11])?;
    let root=fixed(&fields[4])?;
    if crate::channels::lock(tx,&root,false).await?!=root{return Err(forbidden());}
    crate::channels::require_device(tx,&root,&root,&fixed(&fields[6])?,recipient,1).await?;
    let installation=crate::bot_commands::command_gate(tx,&root,&root,&fixed(&fields[8])?,owner,0).await?;
    if installation!=fixed(&fields[5])?{return Err(forbidden());}
    Ok(())
}

fn decode_fields(record:&[u8])->Result<Vec<V>,Error>{
    match decode(record,DecodeLimits::bounded(49152)).map_err(|_|invalid())?{
        V::Array(fields)=>Ok(fields), _=>Err(invalid())
    }
}

pub(crate) async fn publish(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>,
    Json(envelope):Json<Envelope>)->Result<StatusCode,Error>{
    let id=parse_id("prekey_",&id).map_err(|_|invalid())?.to_vec();
    let record=auth::bytes(&envelope.record,None)?;
    let fields=decode_fields(&record)?;
    let data=serde_json::to_vec(&envelope).map_err(|_|invalid())?;
    if data.len()>65536{return Err(invalid());}
    let mut conn=storage::pooled_connection(&config).await.map_err(|_|unavailable())?;
    let tx=conn.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if !actor.scopes.contains(&1) || fields.get(6)!=Some(&V::Bytes(actor.identity.to_vec())){return Err(forbidden());}
    let device=actor.device.to_vec();
    let row=tx.query_opt("SELECT owner_device,expires_at,command_window,record FROM prekey_offers WHERE id=$1 AND recipient_device=$2 AND expires_at>$3 AND record IS NOT NULL FOR UPDATE",
        &[&id,&device,&auth::now()?]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let owner:Vec<u8>=row.get(0);
    let offer=decode_fields(&row.get::<_,Vec<u8>>(3))?;
    if offer.len()!=10 || fixed(&offer[6])?!=owner || fixed(&offer[7])?!=device{return Err(forbidden());}
    authorize(&tx,&config,&fields,&id,&owner,&device,row.get(1)).await?;
    actor.signing.verify(&record,&auth::bytes(&envelope.ed25519,Some(64))?,&auth::bytes(&envelope.ml_dsa65,Some(3309))?).map_err(|_|auth::unauthorized())?;
    if let Some(old)=row.get::<_,Option<Vec<u8>>>(2){
        let old:Envelope=serde_json::from_slice(&old).map_err(|_|unavailable())?;
        if old.record!=envelope.record{return Err(conflict());}
    }else{
        tx.execute("UPDATE prekey_offers SET command_window=$2 WHERE id=$1",&[&id,&data]).await.map_err(|_|unavailable())?;
        tx.query_one("SELECT pg_notify('pulchra_command_window',encode($1::bytea,'hex')||':'||encode($2::bytea,'hex'))",&[&owner,&id]).await.map_err(|_|unavailable())?;
    }
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn fetch(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Envelope>,Error>{
    let id=parse_id("prekey_",&id).map_err(|_|invalid())?.to_vec();
    let mut conn=storage::pooled_connection(&config).await.map_err(|_|unavailable())?;
    let tx=conn.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let device=actor.device.to_vec();
    if !actor.scopes.contains(&1){return Err(forbidden());}
    let row=tx.query_opt("SELECT p.recipient_device,p.expires_at,p.command_window FROM prekey_offers p JOIN devices d ON d.id=p.recipient_device JOIN accounts a ON a.id=d.identity_id WHERE p.id=$1 AND p.owner_device=$2 AND p.expires_at>$3 AND p.command_window IS NOT NULL AND d.active AND a.active FOR SHARE OF p,d,a",
        &[&id,&device,&auth::now()?]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let envelope:Envelope=serde_json::from_slice(&row.get::<_,Vec<u8>>(2)).map_err(|_|unavailable())?;
    let fields=decode_fields(&auth::bytes(&envelope.record,None)?)?;
    authorize(&tx,&config,&fields,&id,&device,&row.get(0),row.get(1)).await?;
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(envelope))
}
