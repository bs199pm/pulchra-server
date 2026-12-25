use crate::{auth::{Error,invalid,unavailable},permissions,channels};
use crate::conversations::{fixed,counter,package,fields,forbidden,conflict};
use pulchra_server::wire::CborValue as V;
use std::collections::BTreeMap;
use tokio_postgres::Transaction;

pub fn validate(p:&BTreeMap<u64,V>)->Result<(),Error>{fields(p,if p.contains_key(&3){4}else{3})?;fixed(&p[&0])?;counter(&p[&1])?;package(&p[&2])?;if p.get(&3).is_some_and(|v|!matches!(v,V::Bool(true))){return Err(invalid());}Ok(())}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
    let target=fixed(&p[&0])?;let next=counter(&p[&1])?;
    let (_,rank)=permissions::effective(tx,root,actor).await?;
    let target_rank=target_rank(tx,root,&target).await?;
    if actor==&target||target_rank>=rank{return Err(forbidden());}
    let epoch:i64=tx.query_one("SELECT key_epoch FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);
    if epoch.checked_add(1)!=Some(next){return Err(conflict());}
    if kind=="member.remove"{
        if scope!=root{return Err(invalid());}
        channels::require(tx,scope,root,actor,1<<31).await?;
        let banned=p.get(&3)==Some(&V::Bool(true));
        if !banned&&tx.query_opt("SELECT identity_id FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[root,&target]).await.map_err(|_|unavailable())?.is_none(){return Err(conflict());}
        if tx.query_opt("SELECT identity_id FROM member_moderation WHERE scope_id=$1 AND identity_id=$2 AND banned",&[root,&target]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
        tx.query_opt("SELECT id FROM accounts WHERE id=$1 AND active",&[&target]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
        tx.execute("INSERT INTO member_moderation(scope_id,identity_id,banned) VALUES($1,$2,$3) ON CONFLICT(scope_id,identity_id) DO UPDATE SET banned=$3,removal_case=NULL,removal_sequence=NULL",&[root,&target,&banned]).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE join_requests SET status='rejected' WHERE scope_id=$1 AND identity_id=$2 AND status='pending'",&[root,&target]).await.map_err(|_|unavailable())?;
        remove_membership(tx,root,&target).await?;
    }else{
        if scope==root||p.contains_key(&3){return Err(invalid());}
        channels::require(tx,scope,root,actor,1<<5).await?;
        let private:bool=tx.query_one("SELECT private FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);
        if !private{return Err(invalid());}
        if tx.execute("DELETE FROM channel_audience WHERE scope_id=$1 AND identity_id=$2",&[scope,&target]).await.map_err(|_|unavailable())?!=1{return Err(forbidden());}
    }
    tx.execute("UPDATE scopes SET key_epoch=$2 WHERE id=$1",&[scope,&next]).await.map_err(|_|unavailable())?;
    Ok(())
}

pub async fn remove_membership(tx:&Transaction<'_>,root:&Vec<u8>,target:&Vec<u8>)->Result<(),Error>{
        tx.execute("UPDATE bot_installations SET active=false WHERE scope_id=$1 AND identity_id=$2",&[root,target]).await.map_err(|_|unavailable())?;
        // Root lock excludes all child operations. Invalidate every channel the
        // departing identity could have accessed before removing its audience.
        // No private channel IDs are placed in the public community event.
        tx.execute("UPDATE scopes s SET key_epoch=key_epoch+1,revision=revision+1 WHERE parent_id=$1 AND (NOT private OR EXISTS(SELECT 1 FROM channel_audience a WHERE a.scope_id=s.id AND a.identity_id=$2))",&[root,target]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM channel_audience a USING scopes s WHERE a.scope_id=s.id AND s.parent_id=$1 AND a.identity_id=$2",&[root,target]).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE channel_overwrites o SET pending_view=false FROM scopes s WHERE o.scope_id=s.id AND s.parent_id=$1 AND o.subject_kind=2 AND o.subject_id=$2 AND o.pending_view",&[root,target]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM role_assignments WHERE scope_id=$1 AND identity_id=$2",&[root,target]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[root,target]).await.map_err(|_|unavailable())?;
    Ok(())
}

/// Called under the same root lock and transaction as the membership change.
// Synced category rules are materialized in channel_overwrites.
pub async fn inherit_channels(tx:&Transaction<'_>,root:&Vec<u8>,sequence:i64,epoch:i64,wrapped:&[u8],sender:&Vec<u8>)->Result<(),Error>{
    let recoverable=wrapped.starts_with(b"PCH1R002");
    if recoverable && wrapped.len()!=40 {
        if wrapped.len()<=112{return Err(invalid())}
        let identity=wrapped[40..72].to_vec();
        let device=wrapped[72..104].to_vec();
        let from=i64::from_be_bytes(wrapped[104..112].try_into().map_err(|_|invalid())?);
        if &device==sender||from<1||from>=epoch{return Err(invalid())}
        crate::history::eligible(tx,root,root,&identity,&device).await?;
        if tx.execute("INSERT INTO recipient_packages(scope_id,device_id,sequence,key_epoch)
            SELECT scope_id,device_id,$3,$4 FROM community_destinations
            WHERE scope_id=$1 AND device_id=$2 AND epoch=$5",
            &[root,&device,&sequence,&epoch,&from]).await.map_err(|_|unavailable())?!=1{return Err(conflict())}
    }
    inherit_public(tx,root,sequence,epoch,recoverable).await
}

pub async fn inherit_public(tx:&Transaction<'_>,root:&Vec<u8>,sequence:i64,epoch:i64,recoverable:bool)->Result<(),Error>{
    tx.execute("INSERT INTO channel_epochs(channel_id,key_epoch,parent_epoch,removal_sequence,boundary,revision)
        SELECT s.id,s.key_epoch,$2,$3,s.committed_sequence,s.revision FROM scopes s
        JOIN scopes r ON r.id=s.parent_id
        WHERE s.parent_id=$1 AND r.kind='community' AND s.kind='community' AND NOT s.private AND NOT s.deleted
        AND s.community_channel_key IS NOT NULL AND NOT s.anonymous_only
        AND ($4 OR NOT EXISTS (SELECT 1 FROM memberships m JOIN devices d ON d.identity_id=m.identity_id AND d.active
            JOIN accounts a ON a.id=m.identity_id AND a.active
            WHERE m.scope_id=$1 AND NOT EXISTS (SELECT 1 FROM community_destinations dest
                WHERE dest.scope_id=$1 AND dest.device_id=d.id)))
        AND NOT EXISTS(SELECT 1 FROM protected_role_metadata WHERE scope_id=$1 AND kind=1 AND permissions & 1=0)
        AND NOT EXISTS(SELECT 1 FROM channel_overwrites WHERE scope_id=s.id AND deny_bits & 1<>0)
        AND NOT EXISTS(SELECT 1 FROM report_restrictions WHERE root_id=$1 AND (channel_id IS NULL OR channel_id=s.id)
            AND reversed_at IS NULL AND denied & 1<>0 AND (expires_at IS NULL OR expires_at>statement_timestamp()))",
        &[root,&epoch,&sequence,&recoverable]).await.map_err(|_|unavailable())?;
    Ok(())
}

// All admission paths use this same authoritative community gate.
pub async fn require_unbanned(tx:&Transaction<'_>,scope:&Vec<u8>,identity:&Vec<u8>)->Result<(),Error>{
 if tx.query_opt("SELECT identity_id FROM member_moderation WHERE scope_id=$1 AND identity_id=$2 AND banned",&[scope,identity]).await.map_err(|_|unavailable())?.is_some(){return Err(forbidden());}Ok(())
}
pub async fn unban(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,p:&BTreeMap<u64,V>)->Result<(),Error>{
 let target=fixed(&p[&0])?;let (_,rank)=permissions::effective(tx,scope,actor).await?;let target_rank=target_rank(tx,scope,&target).await?;
 if actor==&target||target_rank>=rank{return Err(forbidden());}
 channels::require(tx,scope,scope,actor,1<<31).await?;
 if tx.execute("UPDATE member_moderation SET banned=false,removal_case=NULL,removal_sequence=NULL WHERE scope_id=$1 AND identity_id=$2 AND banned",&[scope,&target]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
 Ok(())
}

async fn target_rank(tx:&Transaction<'_>,scope:&Vec<u8>,target:&Vec<u8>)->Result<i64,Error>{
 if tx.query_opt("SELECT identity_id FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[scope,target]).await.map_err(|_|unavailable())?.is_none(){return Ok(0)}
 Ok(permissions::effective(tx,scope,target).await?.1)
}
