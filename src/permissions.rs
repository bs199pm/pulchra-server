//! Current role projections; permission bits and delegation rules preserve the
//! original community_admin model/evaluator, without peer materialization.
use tokio_postgres::types::Type;
use crate::auth::{Error,invalid,unavailable};
use crate::conversations::{fixed,counter,package,fields,forbidden,conflict};
use pulchra_server::wire::CborValue as V;
use std::collections::BTreeMap;
use tokio_postgres::Transaction;

pub const ALL:i64=((1i64<<50)-1)&!(1<<23)&!(1<<40);
pub const EVERYONE:i64=3|(1<<18)|(1<<22)|(1<<42)|(1<<45)|(1<<49);
pub const ADMIN:i64=1<<39;
pub const VIEW:i64=1;
pub const POST:i64=2;
pub const MANAGE_ROLES:i64=1<<19;
pub const ASSIGN_ROLES:i64=1<<20;
pub const MANAGE_CHANNEL_RETENTION:i64=1<<44;

// Called under the community write lock before applying a role operation.
// A role assignment can also activate a channel-specific allow or deny.
pub(crate) async fn affects_view(tx:&Transaction<'_>,scope:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<bool,Error>{
    let bits=VIEW|ADMIN;
    match kind {
        "role.put"=>{
            if counter(&p[&1])?==0{return Ok(false)}
            let next=counter(&p[&3])?;
            let current=tx.query_opt("SELECT permissions FROM roles WHERE scope_id=$1 AND id=$2",
                &[scope,&fixed(&p[&0])?]).await.map_err(|_|unavailable())?.ok_or_else(conflict)?;
            Ok((current.get::<_,i64>(0)^next)&bits!=0)
        }
        "role.protected"=>Ok(p[&0]==V::Unsigned(1) &&
            (special(tx,scope,"protected:1").await?.2^counter(&p[&4])?)&bits!=0),
        "role.assign"|"role.unassign"=>Ok(tx.query_one("SELECT EXISTS(
            SELECT 1 FROM roles WHERE scope_id=$1 AND id=$2 AND (permissions & $3)<>0
        ) OR EXISTS(
            SELECT 1 FROM channel_overwrites o JOIN scopes s ON s.id=o.scope_id
            WHERE s.parent_id=$1 AND o.subject_kind=1 AND o.subject_id=$2
              AND ((o.allow_bits | o.deny_bits) & 1)=1
        )",&[scope,&fixed(&p[&0])?,&bits]).await.map_err(|_|unavailable())?.get(0)),
        _=>Ok(false),
    }
}

pub async fn effective(tx:&Transaction<'_>,scope:&Vec<u8>,identity:&Vec<u8>)->Result<(i64,i64),Error> {
    let member=tx.query_typed_opt("SELECT m.role,i.permissions,i.role_position FROM memberships m LEFT JOIN bot_installations i ON i.scope_id=m.scope_id AND i.identity_id=m.identity_id AND i.active AND i.member_content WHERE m.scope_id=$1 AND m.identity_id=$2",&[(scope,Type::BYTEA),(identity,Type::BYTEA)]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    if member.get::<_,String>(0)=="owner" {return Ok((ALL,4294967295));}
    // Independent reads on the same locked scope can share a database round trip.
    let params:[(&(dyn tokio_postgres::types::ToSql+Sync),Type);2]=[(scope,Type::BYTEA),(identity,Type::BYTEA)];
    let (roles,everyone,denied)=tokio::join!(
        tx.query_typed("SELECT r.permissions,r.position FROM roles r JOIN role_assignments a ON a.scope_id=r.scope_id AND a.role_id=r.id WHERE a.scope_id=$1 AND a.identity_id=$2",&params),
        special(tx,scope,"protected:1"),
        crate::report_restrictions::denied(tx,scope,identity,None)
    );
    let roles=roles.map_err(|_|unavailable())?;
    let everyone=everyone?;
    let mut permissions=everyone.2;let mut highest=everyone.0;
    for role in roles {permissions|=role.get::<_,i64>(0);highest=highest.max(role.get(1));}
    if permissions&ADMIN!=0 {permissions=ALL;}
    // An owner-approved, device-accepted installation supplies the managed role.
    // Its approved mask also caps delegation through ordinary assigned roles.
    if let Some(grant)=member.get::<_,Option<i64>>(1) {
        permissions=grant;
        highest=member.get::<_,i64>(2);
    }
    let denied=denied?;
    Ok((permissions & !denied,highest))
}

pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error> {
    match kind {
        "role.reorder"=>{reorder(p)?;},
        "role.protected"=>{fields(p,5)?;if !matches!(counter(&p[&0])?,1|5){return Err(invalid());}counter(&p[&1])?;package(&p[&2])?;if counter(&p[&3])?>4294967295||counter(&p[&4])?&!ALL!=0{return Err(invalid());}},
        "role.put"=>{fields(p,5)?;fixed(&p[&0])?;counter(&p[&1])?;let rank=counter(&p[&2])?;let mask=counter(&p[&3])?;package(&p[&4])?;
            if rank>=4294967295||mask&!ALL!=0{return Err(invalid());}},
        "role.delete"=>{fields(p,2)?;fixed(&p[&0])?;counter(&p[&1])?;},
        "role.assign"|"role.unassign"=>{fields(p,3)?;fixed(&p[&0])?;counter(&p[&1])?;fixed(&p[&2])?;},
        _=>return Err(invalid()),
    }
    Ok(())
}

// Ordered IDs receive the sorted set of their existing positions. No new ranks
// or metadata enter this operation; protected roles have no custom-role IDs.
fn reorder(p:&BTreeMap<u64,V>)->Result<Vec<(String,i64)>,Error>{
    fields(p,1)?;let V::Array(items)=&p[&0] else{return Err(invalid());};
    if items.len()<2{return Err(invalid());}
    let mut seen=std::collections::BTreeSet::new();let mut result=Vec::new();
    for item in items{let V::Array(pair)=item else{return Err(invalid());};
        if pair.len()!=2{return Err(invalid());}let V::Text(id)=&pair[0] else{return Err(invalid())};valid_role_ref(id)?;let id=id.clone();let revision=counter(&pair[1])?;
        if revision==i64::MAX||!seen.insert(id.clone()){return Err(invalid());}result.push((id,revision));
    }Ok(result)
}

// Caller holds the community scope lock for permission check + event + mutation.
// Retried operations skip this mutation only after the same current access check.
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error> {
    let (delegable,highest)=effective(tx,scope,actor).await?;
    let required=if kind=="role.assign"||kind=="role.unassign" {ASSIGN_ROLES}else{MANAGE_ROLES};
    if delegable&required==0{return Err(forbidden());}
    if kind=="role.reorder" {
        let ordered=reorder(p)?;
        let owner=highest==4294967295;
        let mut ids=Vec::new();let mut ranks=Vec::new();let mut occupied=std::collections::BTreeSet::new();
        for row in tx.query("SELECT position FROM roles WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?{occupied.insert(row.get::<_,i64>(0));}
        for (id,expected) in ordered{
            let (rank,revision,mask)=role_state(tx,scope,&id).await?;
            if revision!=expected{return Err(conflict());}
            if rank>=highest||mask&!delegable!=0||id.starts_with("bot:")&&!owner{return Err(forbidden());}
            ids.push(id);ranks.push(rank);
        }
        ranks.sort_unstable();if ranks.windows(2).any(|p|p[0]==p[1]){return Err(conflict())}
        // Free custom-role slots first; the community lock makes the swap atomic.
        let temporary:Vec<i64>=(1..4294967295i64).filter(|rank|!occupied.contains(rank)).take(ids.len()).collect();
        if temporary.len()!=ids.len(){return Err(unavailable());}
        for (id,rank) in ids.iter().zip(&temporary){if id.starts_with("role_"){let raw=role_bytes(id)?;tx.execute("UPDATE roles SET position=$3 WHERE scope_id=$1 AND id=$2",&[scope,&raw,rank]).await.map_err(|_|unavailable())?;}}
        for (id,rank) in ids.iter().zip(&ranks){
            if id.starts_with("role_"){let raw=role_bytes(id)?;tx.execute("UPDATE roles SET position=$3,revision=revision+1 WHERE scope_id=$1 AND id=$2",&[scope,&raw,rank]).await.map_err(|_|unavailable())?;}
            else if id=="protected:1"{tx.execute("INSERT INTO protected_role_metadata(scope_id,kind,revision,position,permissions) VALUES($1,1,1,$2,$3) ON CONFLICT(scope_id,kind) DO UPDATE SET position=$2,revision=protected_role_metadata.revision+1",&[scope,rank,&EVERYONE]).await.map_err(|_|unavailable())?;}
            else{let raw=bot_bytes(id)?;tx.execute("UPDATE bot_installations SET role_position=$3,role_revision=role_revision+1 WHERE scope_id=$1 AND identity_id=$2",&[scope,&raw,rank]).await.map_err(|_|unavailable())?;}
        }
        return Ok(());
    }
    if kind=="role.protected" {
        let kind=counter(&p[&0])? as i16;let expected=counter(&p[&1])?;let V::Bytes(metadata)=&p[&2] else{return Err(invalid());};
        let rank=counter(&p[&3])?;let mask=counter(&p[&4])?;
        let (prior_rank,prior_revision,_)=special(tx,scope,if kind==1{"protected:1"}else{"protected:5"}).await?;
        if prior_revision!=expected{return Err(conflict())}
        if kind==5{if highest!=4294967295||rank!=4294967295||mask!=ALL{return Err(forbidden())}}
        else if prior_rank>=highest||rank!=prior_rank||mask&!delegable!=0{return Err(forbidden())}
        tx.execute("INSERT INTO protected_role_metadata(scope_id,kind,revision,metadata,position,permissions) VALUES($1,$2,1,$3,$4,$5) ON CONFLICT(scope_id,kind) DO UPDATE SET revision=protected_role_metadata.revision+1,metadata=$3,permissions=$5",&[scope,&kind,metadata,&rank,&mask]).await.map_err(|_|unavailable())?;
        return Ok(());
    }
    let id=fixed(&p[&0])?;let expected=counter(&p[&1])?;
    let current=tx.query_opt("SELECT revision,position,permissions FROM roles WHERE scope_id=$1 AND id=$2",&[scope,&id]).await.map_err(|_|unavailable())?;
    if current.as_ref().map_or(0,|r|r.get::<_,i64>(0))!=expected{return Err(conflict());}
    if current.as_ref().is_some_and(|r|r.get::<_,i64>(1)>=highest){return Err(forbidden());}
    match kind {
        "role.put"=>{
            let rank=counter(&p[&2])?;let mask=counter(&p[&3])?;let V::Bytes(metadata)=&p[&4] else {return Err(invalid());};
            if rank>=highest||mask&!delegable!=0{return Err(forbidden());}
            if tx.query_opt("SELECT id FROM roles WHERE scope_id=$1 AND position=$2 AND id<>$3",&[scope,&rank,&id]).await.map_err(|_|unavailable())?.is_some()||special(tx,scope,"protected:1").await?.0==rank||tx.query_opt("SELECT identity_id FROM bot_installations WHERE scope_id=$1 AND role_position=$2",&[scope,&rank]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
            tx.execute("INSERT INTO roles VALUES($1,$2,$3,$4,$5,1) ON CONFLICT(scope_id,id) DO UPDATE SET position=$3,permissions=$4,metadata=$5,revision=roles.revision+1",&[scope,&id,&rank,&mask,metadata]).await.map_err(|_|unavailable())?;
        },
        "role.delete"=>{
            if current.is_none(){return Err(conflict());}
            if tx.query_opt("SELECT 1 FROM category_overwrites o JOIN channel_groups g ON (g.scope_id,g.id)=(o.scope_id,o.group_id) WHERE o.scope_id=$1 AND NOT g.deleted AND subject_kind=1 AND subject_id=$2 LIMIT 1",&[scope,&id]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
            if tx.query_opt("SELECT o.scope_id FROM channel_overwrites o JOIN scopes s ON s.id=o.scope_id WHERE s.parent_id=$1 AND o.subject_kind=1 AND o.subject_id=$2 LIMIT 1",&[scope,&id]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
            if tx.query_opt("SELECT role_id FROM role_assignments WHERE scope_id=$1 AND role_id=$2 LIMIT 1",&[scope,&id]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
            tx.execute("DELETE FROM roles WHERE scope_id=$1 AND id=$2",&[scope,&id]).await.map_err(|_|unavailable())?;
        },
        "role.assign"|"role.unassign"=>{
            let Some(current)=current else {return Err(conflict());};let target=fixed(&p[&2])?;
            tx.query_opt("SELECT identity_id FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[scope,&target]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
            if kind=="role.assign" {
                if current.get::<_,i64>(2)&!delegable!=0{return Err(forbidden());}
                if tx.execute("INSERT INTO role_assignments(scope_id,role_id,identity_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",&[scope,&id,&target]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
                tx.execute("UPDATE role_assignments SET granted_sequence=(SELECT committed_sequence FROM scopes WHERE id=$1) WHERE scope_id=$1 AND role_id=$2 AND identity_id=$3",&[scope,&id,&target]).await.map_err(|_|unavailable())?;
            }else{
                if tx.execute("DELETE FROM role_assignments WHERE scope_id=$1 AND role_id=$2 AND identity_id=$3",&[scope,&id,&target]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
            }
            // Assigning a deny and withdrawing a grant can both remove View.
            // Keep independent grants and let the pending MLS exit fence writes.
            // The role event wakes the parent, but the remaining channel
            // readers must also sync to finish the exit before a regrant.
            tx.execute(concat!("WITH removed AS (DELETE FROM channel_audience a USING scopes s,channel_overwrites co
                WHERE a.scope_id=s.id AND s.parent_id=$1 AND s.community_channel_key IS NULL AND s.kind='community' AND a.identity_id=$3
                AND co.scope_id=s.id AND co.subject_kind=1 AND co.subject_id=$2 AND ((CASE WHEN $4::boolean THEN co.deny_bits ELSE co.allow_bits END) & 1)=1
                AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id)
                AND NOT EXISTS(SELECT 1 FROM operation_receipts r WHERE r.scope_id=s.id AND r.sequence=1 AND r.identity_id=$3)
                AND NOT EXISTS(SELECT 1 FROM channel_overwrites o WHERE o.scope_id=s.id AND o.subject_kind=2 AND o.subject_id=$3 AND (o.allow_bits & 1)=1)
                AND NOT ",crate::channels::implicit_view!("$3")," AND NOT ",crate::channels::role_view!("$3"),"
                RETURNING a.scope_id)
                SELECT pg_notify('pulchra_scope_change',encode(scope_id,'hex')) FROM removed"),&[scope,&id,&target,&(kind=="role.assign")]).await.map_err(|_|unavailable())?;
        },
        _=>return Err(invalid()),
    }
    Ok(())
}

fn role_bytes(id:&str)->Result<Vec<u8>,Error>{pulchra_server::security::parse_id("role_",id).map(|v|v.to_vec()).map_err(|_|invalid())}
fn bot_bytes(id:&str)->Result<Vec<u8>,Error>{pulchra_server::security::parse_id("pid_",id.strip_prefix("bot:").ok_or_else(invalid)?).map(|v|v.to_vec()).map_err(|_|invalid())}
fn valid_role_ref(id:&str)->Result<(),Error>{if id=="protected:1"{return Ok(())}if id.starts_with("bot:"){bot_bytes(id)?;}else{role_bytes(id)?;}Ok(())}
async fn special(tx:&Transaction<'_>,scope:&Vec<u8>,id:&str)->Result<(i64,i64,i64),Error>{
 let kind=if id=="protected:1"{1i16}else{5};
 let row=tx.query_typed_opt("SELECT position,revision,permissions FROM protected_role_metadata WHERE scope_id=$1 AND kind=$2",&[(scope,Type::BYTEA),(&kind,Type::INT2)]).await.map_err(|_|unavailable())?;
 Ok(row.map(|r|(r.get(0),r.get(1),r.get(2))).unwrap_or(if kind==1{(0,0,EVERYONE)}else{(4294967295,0,ALL)}))
}
async fn role_state(tx:&Transaction<'_>,scope:&Vec<u8>,id:&str)->Result<(i64,i64,i64),Error>{
 if id=="protected:1"{return special(tx,scope,id).await}
 let row=if id.starts_with("bot:"){tx.query_opt("SELECT role_position,role_revision,permissions FROM bot_installations WHERE scope_id=$1 AND identity_id=$2",&[scope,&bot_bytes(id)?]).await}
 else{tx.query_opt("SELECT position,revision,permissions FROM roles WHERE scope_id=$1 AND id=$2",&[scope,&role_bytes(id)?]).await}.map_err(|_|unavailable())?.ok_or_else(conflict)?;
 Ok((row.get(0),row.get(1),row.get(2)))
}
pub async fn next_bot_position(tx:&Transaction<'_>,scope:&Vec<u8>)->Result<i64,Error>{
 let rows=tx.query("SELECT position FROM roles WHERE scope_id=$1 UNION ALL SELECT role_position FROM bot_installations WHERE scope_id=$1 UNION ALL SELECT position FROM protected_role_metadata WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
 let used:std::collections::BTreeSet<i64>=rows.iter().map(|r|r.get(0)).collect();
 (1..4294967295i64).rev().find(|rank|!used.contains(rank)).ok_or_else(unavailable)
}
