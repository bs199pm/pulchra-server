//! Signed lifecycle fences; server ciphertext removal never erases client copies.
use crate::auth::{Error,unavailable};
use tokio_postgres::Transaction;
pub async fn community(tx:&Transaction<'_>,scope:&Vec<u8>,sequence:i64)->Result<(),Error>{
    tx.execute("DELETE FROM community_audit WHERE community=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM category_overwrites WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM channel_groups WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM community_invite_slugs WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM community_offences WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM community_catalog_assets WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM community_rules WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM community_listings WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM report_cases WHERE root_id=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM report_usage WHERE root_id=$1",&[scope]).await.map_err(|_|unavailable())?;
    // Parent already locked exclusively: child readers/writers cannot pass it.
    let rows=tx.query("SELECT id FROM scopes WHERE id=$1 OR parent_id=$1 ORDER BY id FOR UPDATE",&[scope]).await.map_err(|_|unavailable())?;
    for row in rows {
        let id:Vec<u8>=row.get(0);
        for table in ["insights_intervals","insights_interactions"] {
            tx.execute(&format!("DELETE FROM {table} WHERE scope_id=$1"),&[&id]).await.map_err(|_|unavailable())?;
        }
        tx.execute("UPDATE blob_references SET active=false WHERE blob_id IN(SELECT id FROM blobs WHERE scope_id=$1)",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE blobs SET state='deleted',source_sequence=NULL WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        for table in ["object_grants","recipient_packages","history_requests","channel_overwrites","channel_audience","role_assignments","roles","protected_role_metadata","memberships","join_requests","invitations","invite_policies"] {
            tx.execute(&format!("DELETE FROM {table} WHERE scope_id=$1"),&[&id]).await.map_err(|_|unavailable())?;
        }
        for table in ["anonymous_identities","bot_invocations","bot_catalog_keys","bot_definitions","bot_catalogs","bot_catalog_receipts"]{tx.execute(&format!("DELETE FROM {table} WHERE scope_id=$1"),&[&id]).await.map_err(|_|unavailable())?;}
        tx.execute("DELETE FROM bot_installations WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM read_states WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM forward_sources WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM post_shares WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM reaction_events WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM reactions WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM object_versions WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM bot_controls WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM content_objects WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM events WHERE scope_id=$1 AND NOT(scope_id=$2 AND sequence=$3)",&[&id,scope,&sequence]).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE scopes SET deleted=true,metadata=NULL,retained_after=committed_sequence,key_epoch=key_epoch+1 WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;
    }
    tx.execute("DELETE FROM community_storage_daily WHERE community=$1",&[scope]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM insights_membership WHERE community=$1",&[scope]).await.map_err(|_|unavailable())?;
    Ok(())
}


use crate::{auth,config::Config,storage,conversations::{fixed,counter,forbidden,conflict}};
use axum::{Json,extract::{State,rejection::JsonRejection},http::{HeaderMap,StatusCode}};
use pulchra_server::{security::{PublicKey,digest,human_id},wire::{CborValue as V,decode,DecodeLimits}};
use serde::Deserialize;
use serde_json::{Value,json};
use std::sync::Arc;
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct AccountDelete{record:String,ed25519:String,ml_dsa65:String,root_proof:auth::Proof}
pub async fn account(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<AccountDelete>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error>{
    let Json(request)=request.map_err(|_|auth::invalid())?;
    let record=auth::bytes(&request.record,None)?;let ed=auth::bytes(&request.ed25519,Some(64))?;let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
    let re=auth::bytes(&request.root_proof.ed25519,Some(64))?;let rm=auth::bytes(&request.root_proof.ml_dsa65,Some(3309))?;
    let V::Array(v)=decode(&record,DecodeLimits::bounded(16384)).map_err(|_|auth::invalid())? else{return Err(auth::invalid());};
    if v.len()!=9||v[0]!=V::Text("pulchra:server-account:v1".into())||v[1]!=V::Unsigned(1)||v[2]!=V::Bytes(auth::network(&config).to_vec())||v[3]!=V::Text(config.public_origin.clone())||v[7]!=V::Text("account.delete".into()){return Err(auth::invalid());}
    fixed(&v[4])?;let identity=fixed(&v[5])?;let device=fixed(&v[6])?;let expected=counter(&v[8])?;
    let hash=digest(&[&record,&ed,&ml,&re,&rm]).to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    // Account lock precedes authority checks, fencing concurrent enrollment,
    // admission and approved-device mutations that share-lock the active account.
    let root=tx.query_opt("SELECT root_ed,root_ml FROM signing_identities WHERE id=$1 FOR UPDATE",&[&identity]).await.map_err(|_|unavailable())?.ok_or_else(auth::unauthorized)?;
    let response=|revision:i64|json!({"identityId":human_id("pid_",&identity.as_slice().try_into().expect("validated ID")),"revision":revision.to_string(),"status":"deleted"});
    if let Some(prior)=tx.query_opt("SELECT request_digest,revision FROM account_tombstones WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?{
        // Exact already-signed request can recover only its own acknowledgment;
        // the revoked session is never re-enabled or used for any other route.
        if prior.get::<_,Vec<u8>>(0)!=hash{return Err(conflict());}
        let result=response(prior.get(1));tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::CREATED,Json(result)));
    }
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if actor.identity.as_slice()!=identity||actor.device.as_slice()!=device{return Err(auth::unauthorized());}
    if !actor.scopes.contains(&1){return Err(forbidden());}
    actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
    let root=PublicKey::new(&root.get::<_,Vec<u8>>(0),&root.get::<_,Vec<u8>>(1)).map_err(|_|unavailable())?;request.root_proof.verify(&root,&record)?;
    let revision:i64=tx.query_one("SELECT revision FROM account_control WHERE identity_id=$1 FOR UPDATE",&[&identity]).await.map_err(|_|unavailable())?.get(0);
    if revision!=expected{return Err(conflict());}
    // Community peers need the signed leave event to advance their key epoch.
    // Private chats and profile/post subscriptions have no community leave route.
    let memberships=tx.query("SELECT s.id,s.kind,m.role FROM memberships m JOIN scopes s ON s.id=m.scope_id
        WHERE m.identity_id=$1 ORDER BY s.id FOR UPDATE OF s",&[&identity]).await.map_err(|_|unavailable())?;
    for membership in memberships {
        let scope:Vec<u8>=membership.get(0);
        let kind:String=membership.get(1);
        if kind=="community" {return Err(Error(StatusCode::CONFLICT,"complete_signed_departures_first"));}
        if kind=="group" && membership.get::<_,String>(2)=="owner" {
            if let Some(target)=crate::departure::successor(&tx,&scope,&identity).await? {
                crate::ownership::transfer(&tx,&scope,&identity,&target).await?;
            }
        }
        crate::removal::remove_membership(&tx,&scope,&identity).await?;
        if kind=="direct" {
            tx.execute("UPDATE scopes SET archived_direct=true WHERE id=$1 AND EXISTS
                (SELECT 1 FROM memberships WHERE scope_id=$1 AND accepted)",&[&scope]).await.map_err(|_|unavailable())?;
        }
    }
    let next=revision.checked_add(1).ok_or_else(conflict)?;
    tx.execute("INSERT INTO account_tombstones(identity_id,request_digest,revision) VALUES($1,$2,$3)",&[&identity,&hash,&next]).await.map_err(|_|unavailable())?;
    tx.execute("UPDATE blobs SET state='deleted' WHERE state='uploading' AND owner_device IN(SELECT id FROM devices WHERE identity_id=$1)",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM social_edges WHERE actor=$1 OR target=$1",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM social_policies WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM read_states WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM account_notifications WHERE recipient=$1 OR actor=$1",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM notification_sequences WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("UPDATE devices SET active=false WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?;
    for table in ["remote_sessions","recipient_packages","object_grants","history_requests"] {
        tx.execute(&format!("DELETE FROM {table} WHERE device_id IN(SELECT id FROM devices WHERE identity_id=$1)"),&[&identity]).await.map_err(|_|unavailable())?;
    }
    tx.execute("DELETE FROM auth_challenges WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM prekey_offers WHERE owner_device IN(SELECT id FROM devices WHERE identity_id=$1) OR recipient_device IN(SELECT id FROM devices WHERE identity_id=$1)",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("DELETE FROM join_requests WHERE identity_id=$1",&[&identity]).await.map_err(|_|unavailable())?;
    tx.execute("UPDATE invitations SET revoked=true WHERE issuer=$1",&[&identity]).await.map_err(|_|unavailable())?;
    tx.query_one("SELECT erase_registration($1)",&[&identity]).await.map_err(|_|unavailable())?;
    tx.commit().await.map_err(|_|unavailable())?;Ok((StatusCode::CREATED,Json(response(next))))
}
