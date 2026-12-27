use crate::{auth::{Error,invalid,unavailable},permissions,channels};
use crate::conversations::{fixed,counter,package,fields,forbidden,conflict};
use pulchra_server::wire::CborValue as V;
use std::collections::BTreeMap;
use tokio_postgres::Transaction;

pub fn validate(p:&BTreeMap<u64,V>)->Result<(),Error>{fields(p,if p.contains_key(&3){4}else{3})?;fixed(&p[&0])?;counter(&p[&1])?;package(&p[&2])?;if p.get(&3).is_some_and(|v|!matches!(v,V::Bool(true))){return Err(invalid());}Ok(())}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,p:&BTreeMap<u64,V>)->Result<(),Error>{
    let target=fixed(&p[&0])?;let next=counter(&p[&1])?;
    let (_,rank)=permissions::effective(tx,root,actor).await?;
    let target_rank=target_rank(tx,root,&target).await?;
    if actor==&target||target_rank>=rank{return Err(forbidden());}
    let epoch:i64=tx.query_one("SELECT key_epoch FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);
    if epoch.checked_add(1)!=Some(next){return Err(conflict());}
    {
        if scope!=root{return Err(invalid());}
        channels::require(tx,scope,root,actor,1<<31).await?;
        let banned=p.get(&3)==Some(&V::Bool(true));
        if !banned&&tx.query_opt("SELECT identity_id FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[root,&target]).await.map_err(|_|unavailable())?.is_none(){return Err(conflict());}
        if tx.query_opt("SELECT identity_id FROM member_moderation WHERE scope_id=$1 AND identity_id=$2 AND banned",&[root,&target]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
        tx.query_opt("SELECT id FROM accounts WHERE id=$1 AND active",&[&target]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
        tx.execute("INSERT INTO member_moderation(scope_id,identity_id,banned) VALUES($1,$2,$3) ON CONFLICT(scope_id,identity_id) DO UPDATE SET banned=$3,removal_case=NULL,removal_sequence=NULL",&[root,&target,&banned]).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE join_requests SET status='rejected' WHERE scope_id=$1 AND identity_id=$2 AND status='pending'",&[root,&target]).await.map_err(|_|unavailable())?;
        remove_membership(tx,root,&target).await?;
    }
    tx.execute("UPDATE scopes SET key_epoch=$2 WHERE id=$1",&[scope,&next]).await.map_err(|_|unavailable())?;
    Ok(())
}

pub async fn remove_membership(tx:&Transaction<'_>,root:&Vec<u8>,target:&Vec<u8>)->Result<(),Error>{
        tx.execute("UPDATE bot_installations SET active=false WHERE scope_id=$1 AND identity_id=$2",&[root,target]).await.map_err(|_|unavailable())?;
        // Public channel traffic follows the root epoch under the same root lock.
        // Restricted channels still require a separate audience transition.
        tx.execute("UPDATE scopes s SET key_epoch=key_epoch+1,revision=revision+1
            WHERE parent_id=$1 AND ((kind<>'community' AND NOT private AND community_channel_key IS NULL) OR
              (private AND EXISTS(SELECT 1 FROM report_cases c WHERE c.discussion_scope_id=s.id)
               AND EXISTS(SELECT 1 FROM channel_audience a WHERE a.scope_id=s.id AND a.identity_id=$2)))",&[root,target]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM channel_audience a USING scopes s WHERE a.scope_id=s.id AND s.parent_id=$1 AND a.identity_id=$2",&[root,target]).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE channel_overwrites o SET pending_view=false FROM scopes s WHERE o.scope_id=s.id AND s.parent_id=$1 AND o.subject_kind=2 AND o.subject_id=$2 AND o.pending_view",&[root,target]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM role_assignments WHERE scope_id=$1 AND identity_id=$2",&[root,target]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[root,target]).await.map_err(|_|unavailable())?;
    Ok(())
}

// A root exit removes VIEW immediately. The unconsumed grant is also the
// durable work item until a remaining reader commits the private transition.
// Sequence, subject, optional revoked device and optional role withdrawal mask.
pub type PrivateExit=(i64,Vec<u8>,Option<Vec<u8>>,Option<Vec<u8>>);

// Use the same sorted identity roster as the clients, irrespective of
// the number of devices held by a reader. Only outstanding grants whose
// VIEW has already been withdrawn can be retired by a role transition.
async fn role_batch(tx:&Transaction<'_>,scope:&[u8],root:&[u8],role:&[u8],sequence:i64)->Result<(Vec<u8>,Vec<Vec<u8>>),Error>{
    // Resolve membership at the signed permission edit. A later unassignment
    // must not move a pending exit to a different root event.
    let role_id=pulchra_server::security::human_id("role_",role.try_into().map_err(|_|unavailable())?);
    let holders=tx.query("SELECT DISTINCT ON (a.target) split_part(a.target,' / ',2),a.action
        FROM community_audit a JOIN operation_receipts r
          ON r.scope_id=a.community AND r.identity_id=a.actor AND r.operation_id=a.operation_id
        WHERE a.community=$1 AND a.scope_id=$1 AND a.action IN ('role.assign','role.unassign')
          AND split_part(a.target,' / ',1)=$2 AND r.sequence<$3
        ORDER BY a.target,r.sequence DESC",&[&root,&role_id,&sequence]).await.map_err(|_|unavailable())?;
    let mut assigned=std::collections::BTreeSet::new();
    for row in holders{
        if row.get::<_,&str>(1)=="role.assign"{
            assigned.insert(pulchra_server::security::parse_id("pid_",row.get(0)).map_err(|_|unavailable())?.to_vec());
        }
    }
    let rows=private_roster(tx,scope).await?;
    let mut mask=vec![0u8;rows.len().div_ceil(8)];
    let mut removed=Vec::new();
    for (i,row) in rows.iter().enumerate(){
        let id:Vec<u8>=row.get(0);
        if row.get::<_,bool>(1) && assigned.contains(&id){
            mask[i/8]|=1<<(i%8);
            removed.push(id);
        }
    }
    Ok((mask,removed))
}

pub async fn private_roster(tx:&Transaction<'_>,scope:&[u8])->Result<Vec<tokio_postgres::Row>,Error>{
    tx.query("SELECT DISTINCT d.identity_id, a.identity_id IS NULL
        FROM recipient_packages p JOIN devices d ON d.id=p.device_id
        LEFT JOIN channel_audience a ON a.scope_id=p.scope_id AND a.identity_id=d.identity_id
        WHERE p.scope_id=$1 ORDER BY d.identity_id",&[&scope]).await.map_err(|_|unavailable())
}
pub async fn pending_private(tx:&Transaction<'_>,scope:&[u8])->Result<Option<PrivateExit>,Error>{
    let Some(row)=tx.query_opt("SELECT s.parent_id,d.identity_id,CASE WHEN a.identity_id IS NOT NULL THEN d.id END,CASE WHEN s.category_synced THEN s.channel_group_id END FROM scopes s
        JOIN recipient_packages p ON p.scope_id=s.id JOIN devices d ON d.id=p.device_id
        LEFT JOIN channel_audience a ON a.scope_id=s.id AND a.identity_id=d.identity_id
        WHERE s.id=$1 AND s.community_channel_key IS NULL AND s.kind='community' AND s.parent_id IS NOT NULL
        AND NOT EXISTS(SELECT 1 FROM report_cases c WHERE c.discussion_scope_id=s.id)
        AND (a.identity_id IS NULL OR NOT d.active)
        ORDER BY p.sequence,d.id LIMIT 1",&[&scope]).await.map_err(|_|unavailable())? else{return Ok(None)};
    let root:Vec<u8>=row.get(0);
    let id:Vec<u8>=row.get(1);
    if let Some(device)=row.get::<_,Option<Vec<u8>>>(2){
        let operation=pulchra_server::security::digest(&[b"pulchra:mls:revoke:v1",&root,&device]);
        // A zero sequence blocks stale writes until root sync commits the proof.
        let seq=tx.query_opt("SELECT r.sequence FROM operation_receipts r JOIN events e ON e.scope_id=r.scope_id AND e.sequence=r.sequence
            WHERE r.scope_id=$1 AND r.operation_id=$2 AND position(convert_to('mls.revoke','UTF8') IN e.record)>0
            ORDER BY r.sequence LIMIT 1",&[&root,&&operation[..]]).await.map_err(|_|unavailable())?.map_or(0,|r|r.get(0));
        return Ok(Some((seq,id,Some(device),None)))
    }
    let target=pulchra_server::security::human_id("pid_",id.as_slice().try_into().map_err(|_|unavailable())?);
    let group=row.get::<_,Option<Vec<u8>>>(3).map(|g|crate::channel_groups::text(&g));
    // The audit index narrows the search. Match the actual signed category
    // subject before selecting a proof, even for repeated changes.
    let rows=tx.query_raw("SELECT o.sequence,a.action,e.record FROM community_audit a JOIN operation_receipts o
        ON o.scope_id=a.community AND o.identity_id=a.actor AND o.operation_id=a.operation_id
        JOIN events e ON e.scope_id=o.scope_id AND e.sequence=o.sequence
        WHERE a.community=$1 AND a.scope_id=$1 AND ((a.action IN ('member.leave','member.remove','role.assign','role.unassign')
        AND (a.target=$2 OR (a.action IN ('role.assign','role.unassign') AND split_part(a.target,' / ',2)=$2)))
        OR (a.action='category.permissions' AND a.target=$3))
        ORDER BY o.sequence DESC",[&root as &(dyn tokio_postgres::types::ToSql+Sync),&target,&group]).await.map_err(|_|unavailable())?;
    use futures_util::{TryStreamExt,pin_mut};
    use pulchra_server::wire::{decode,DecodeLimits};
    pin_mut!(rows);
    let seq=loop{
        let r=rows.try_next().await.map_err(|_|unavailable())?.ok_or_else(unavailable)?;
        let action=r.get::<_,&str>(1);
        if action=="category.permissions" || matches!(action,"role.assign"|"role.unassign"){
            let V::Array(fields)=decode(r.get(2),DecodeLimits::bounded(65536)).map_err(|_|unavailable())? else{return Err(unavailable())};
            let Some(V::Map(p))=fields.get(10) else{return Err(unavailable())};
            if action!="category.permissions"{
                let role=fixed(p.get(&0).ok_or_else(unavailable)?)?;
                if tx.query_opt("SELECT 1 FROM channel_overwrites WHERE scope_id=$1 AND subject_kind=1 AND subject_id=$2
                    AND ((CASE WHEN $3::boolean THEN deny_bits ELSE allow_bits END) & 1)=1",&[&scope,&role,&(action=="role.assign")]).await.map_err(|_|unavailable())?.is_some(){break r.get(0)}
                continue
            }
            if !matches!(p.get(&3),Some(V::Unsigned(allow)) if allow&1==0){continue}
            if p.get(&1)==Some(&V::Unsigned(1)) && let Some(V::Bytes(role))=p.get(&2){
                let (mask,removed)=role_batch(tx,scope,&root,role,r.get(0)).await?;
                if removed.contains(&id){return Ok(Some((r.get(0),role.clone(),None,Some(mask))))}
                continue
            }
            if p.get(&1)!=Some(&V::Unsigned(2)) || p.get(&2)!=Some(&V::Bytes(id.clone())){continue}
        }
        break r.get(0)
    };
    Ok(Some((seq,id,None,None)))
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
