use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,permissions as p};
use crate::conversations::{fixed,counter,package,fields,forbidden,conflict};
use pulchra_server::{security::{parse_id,human_id},wire::CborValue as V};
use tokio_postgres::Transaction;
use std::{collections::BTreeMap,sync::Arc};
use axum::{Json,extract::{State,Path,Query,rejection::QueryRejection},http::HeaderMap};
use serde::Deserialize;
use serde_json::{Value,json};
use base64::{Engine,engine::general_purpose::STANDARD};
const CHANNEL:i64=((1<<9)-1)|(1<<41)|(1<<42)|(1<<43)|(1<<45)|(1<<46)|(1<<47)|(1<<48)|(1<<49);

fn slowmode(value:&V)->Result<i32,Error>{let seconds=counter(value)?;if !matches!(seconds,0|60|300|600|1800|3600|10800|28800|86400){return Err(invalid())}Ok(seconds as i32)}

fn optional_blob(value:&V)->Result<Option<Vec<u8>>,Error>{if matches!(value,V::Null){Ok(None)}else{fixed(value).map(Some)}}

pub fn validate(kind:&str,payload:&BTreeMap<u64,V>)->Result<(),Error>{
    match kind {
        "channel.anonymous"=>fields(payload,0)?,
        "channel.placement"=>{if !matches!(payload.len(),2|4)||payload.get(&2).is_some_and(|v|!matches!(v,V::Bool(_))||payload.get(&0)==Some(&V::Null)){return Err(invalid())}fields(payload,payload.len() as u64)?;if payload[&0]!=V::Null{crate::channel_groups::id(&payload[&0])?;}if counter(&payload[&1])?>10000{return Err(invalid())}},
        "channel.metadata"=>{if !matches!(payload.len(),1|3|4|5){return Err(invalid())}fields(payload,payload.len() as u64)?;match &payload[&0]{V::Bytes(bytes) if !bytes.is_empty()&&bytes.len()<=16384=>{},_=>return Err(invalid())}if payload.len()>=3{let icon=optional_blob(&payload[&1])?;let still=optional_blob(&payload[&2])?;if still.is_some()&&(icon.is_none()||icon==still){return Err(invalid())}}if payload.len()>=4{slowmode(&payload[&3])?;}if payload.len()==5&&!matches!(payload[&4],V::Bool(_)){return Err(invalid())}},
        "channel.retention"=>{fields(payload,1)?;if counter(&payload[&0])?>36500{return Err(invalid())}},
        "channel.create"=>{if !matches!(payload.len(),5|6|7|9|10){return Err(invalid())}fields(payload,payload.len() as u64)?;if [5,6].iter().any(|k|payload.get(k).is_some_and(|v|!matches!(v,V::Bool(_)))){return Err(invalid())}fixed(&payload[&0])?;counter(&payload[&1])?;if !matches!(payload[&2],V::Bool(_)){return Err(invalid());}package(&payload[&3])?;package(&payload[&4])?;if payload.len()>=9{if payload[&7]!=V::Null{crate::channel_groups::id(&payload[&7])?;}if counter(&payload[&8])?>10000{return Err(invalid())}}if payload.len()==10{fixed(&payload[&9])?;if payload[&2]!=V::Bool(true)||payload[&5]!=V::Bool(false)||payload[&6]!=V::Bool(false)||payload[&7]!=V::Null{return Err(invalid())}}},
        "channel.grant"=>{fields(payload,3)?;fixed(&payload[&0])?;fixed(&payload[&1])?;package(&payload[&2])?;},
        "channel.overwrite"=>{if !matches!(payload.len(),4|5){return Err(invalid())}fields(payload,payload.len() as u64)?;if let Some(rev)=payload.get(&4){counter(rev)?;}let kind=counter(&payload[&0])?;let subject=fixed(&payload[&1])?;let allow=counter(&payload[&2])?;let deny=counter(&payload[&3])?;
            if kind>2||(kind==0&&subject!=vec![0;32])||(allow|deny)&!CHANNEL!=0||allow&deny!=0{return Err(invalid());}},
        _=>return Err(invalid()),
    }Ok(())
}

/// Parent is immutable. Always lock parent before child, so changes to community
/// roles/membership cannot race an authorization decision or a child commit.
pub async fn lock(tx:&Transaction<'_>,scope:&Vec<u8>,write:bool)->Result<Vec<u8>,Error>{
    let row=tx.query_opt("SELECT parent_id FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let parent:Option<Vec<u8>>=row.get(0);
    if let Some(parent)=&parent {tx.query_one("SELECT id FROM scopes WHERE id=$1 FOR SHARE",&[parent]).await.map_err(|_|unavailable())?;}
    tx.query_one(if write{"SELECT id FROM scopes WHERE id=$1 FOR UPDATE"}else{"SELECT id FROM scopes WHERE id=$1 FOR SHARE"},&[scope]).await.map_err(|_|unavailable())?;
    let root=parent.unwrap_or_else(||scope.clone());
    if tx.query_one("SELECT EXISTS(SELECT 1 FROM scopes WHERE (id=$1 OR id=$2) AND (deleted OR story_expires_at_ms<=floor(extract(epoch FROM statement_timestamp())*1000)::bigint))",&[scope,&root]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(Error(axum::http::StatusCode::GONE,"scope_deleted"));}
    Ok(root)
}

// Ordinary private channels require a named View grant for an installed bot.
async fn private_bot_allowed(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,identity:&Vec<u8>)->Result<bool,Error>{
    tx.query_one("SELECT NOT EXISTS(SELECT 1 FROM bot_identities WHERE scope_id=$2 AND identity_id=$3)
        OR EXISTS(SELECT 1 FROM channel_overwrites WHERE scope_id=$1 AND subject_kind=2 AND subject_id=$3 AND (allow_bits & 1)=1)",
        &[scope,root,identity]).await.map(|row|row.get(0)).map_err(|_|unavailable())
}

pub async fn effective(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>)->Result<(i64,i64),Error>{
    let (mut bits,rank)=p::effective(tx,root,actor).await?;
    if let Some(bits)=Box::pin(crate::reports::discussion_permissions(tx,scope,actor,None)).await?{return Ok((bits,rank))}
    if scope==root{let kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[root]).await.map_err(|_|unavailable())?.get(0);if kind!="community"{bits|=(1<<2)|(1<<7);}return Ok((bits,rank));}
    let channel=tx.query_one("SELECT private,kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;
    let private:bool=channel.get(0);
    if private&&tx.query_opt("SELECT identity_id FROM channel_audience WHERE scope_id=$1 AND identity_id=$2",&[scope,actor]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden());}
    if private && channel.get::<_,String>(1)=="community" && !private_bot_allowed(tx,scope,root,actor).await?{return Err(forbidden())}
    if bits&p::ADMIN==0 {
        let rows=tx.query("SELECT subject_kind,allow_bits,deny_bits FROM channel_overwrites o WHERE scope_id=$1 AND (subject_kind=0 OR (subject_kind=2 AND subject_id=$2) OR (subject_kind=1 AND EXISTS(SELECT 1 FROM role_assignments a WHERE a.scope_id=$3 AND a.identity_id=$2 AND a.role_id=o.subject_id))) ORDER BY subject_kind",&[scope,actor,root]).await.map_err(|_|unavailable())?;
        for stage in 0i16..=2 {let mut allow=0;let mut deny=0;for row in &rows {if row.get::<_,i16>(0)==stage{allow|=row.get::<_,i64>(1);deny|=row.get::<_,i64>(2);}}bits=(bits&!deny)|allow;}
    }
    bits &= !crate::report_restrictions::denied(tx,root,actor,Some(scope)).await?;
    if bits&p::VIEW==0{bits&=!CHANNEL;}
    if bits&p::POST==0{bits&=!((1<<7)|(1<<43));}
    Ok((bits,rank))
}

pub async fn require(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,needed:i64)->Result<(),Error>{require_inner(tx,scope,root,actor,None,needed).await.map(|_|())}
pub async fn require_device(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,needed:i64)->Result<(),Error>{require_inner(tx,scope,root,actor,Some(device),needed).await.map(|_|())}
async fn require_inner(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,device:Option<&Vec<u8>>,needed:i64)->Result<Option<i64>,Error>{
    if needed&(1<<6)!=0&&!tx.query_one("SELECT calling_enabled FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(forbidden())}
    if Box::pin(crate::reports::private_gate(tx,scope,actor,device,needed)).await?{return Ok(None);}
    if !crate::bot_commands::private_gate(tx,scope,root,actor,device,needed).await?{crate::bots::content_gate(tx,root,actor,device,needed).await?;}
    crate::direct::access(tx,root,actor,needed).await?;
    let (bits,_)=effective(tx,scope,root,actor).await?;
    if bits&needed!=needed||bits&p::VIEW==0{return Err(forbidden());}Ok(Some(bits))
}

/// Caller holds the channel write lock. This mutation commits with the message,
/// so rejected/rolled-back sends consume no slot and deletion cannot reset it.
pub async fn message_cooldown(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>)->Result<(),Error>{
    if scope==root{return Ok(())}
    let row=tx.query_one("SELECT kind,slowmode_seconds FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;
    if row.get::<_,String>(0)!="community"{return Ok(())}
    let seconds:i32=row.get(1);
    let now:i64=tx.query_one("SELECT floor(extract(epoch from clock_timestamp())*1000)::bigint",&[]).await.map_err(|_|unavailable())?.get(0);
    let prior=tx.query_opt("SELECT accepted_at_ms FROM channel_message_cooldowns WHERE scope_id=$1 AND identity_id=$2",&[scope,actor]).await.map_err(|_|unavailable())?;
    let (permissions,_)=effective(tx,scope,root,actor).await?;
    if seconds>0&&permissions&(1i64<<48)==0&&prior.is_some_and(|row|now.saturating_sub(row.get::<_,i64>(0))<i64::from(seconds)*1000){
        return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"slowmode"));
    }
    tx.execute("INSERT INTO channel_message_cooldowns(scope_id,identity_id,accepted_at_ms) VALUES($1,$2,$3) ON CONFLICT(scope_id,identity_id) DO UPDATE SET accepted_at_ms=GREATEST(channel_message_cooldowns.accepted_at_ms,EXCLUDED.accepted_at_ms)",&[scope,actor,&now]).await.map_err(|_|unavailable())?;
    Ok(())
}

pub async fn create(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,payload:&BTreeMap<u64,V>,wrapped:Option<&[u8]>)->Result<(),Error>{
    let parent=fixed(&payload[&0])?;let expected=counter(&payload[&1])?;
    let row=tx.query_opt("SELECT revision,parent_id,key_epoch FROM scopes WHERE id=$1 FOR SHARE",&[&parent]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    if row.get::<_,Option<Vec<u8>>>(1).is_some(){return Err(invalid());}
    let parent_kind:String=tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[&parent]).await.map_err(|_|unavailable())?.get(0);if parent_kind!="community"{return Err(invalid());}
    let (mask,_)=p::effective(tx,&parent,actor).await?;
    if let Some(value)=payload.get(&9){crate::reports::discussion_create_authorize(tx,&fixed(value)?,&parent,scope,actor).await?;}else{crate::bots::content_gate(tx,&parent,actor,None,1|(1<<4)).await?;if mask&(1<<4)==0{return Err(forbidden());}}
    let anonymous=matches!(payload.get(&5),Some(V::Bool(true)));if anonymous&&mask&(1<<5)==0{return Err(forbidden())}
    let existing=tx.query_opt("SELECT parent_id FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;
    if existing.is_none()&&row.get::<_,i64>(0)!=expected{return Err(conflict());}
    let V::Bool(private)=payload[&2] else {return Err(invalid());};let V::Bytes(metadata)=&payload[&3] else {return Err(invalid());};
    let calling=!matches!(payload.get(&6),Some(V::Bool(false)));
    let group=match payload.get(&7){None|Some(V::Null)=>None,Some(value)=>Some(crate::channel_groups::id(value)?)};
    let position=payload.get(&8).map(counter).transpose()?.unwrap_or(0) as i32;
    if existing.is_none(){if let Some(group)=&group{if tx.query_opt("SELECT id FROM channel_groups WHERE scope_id=$1 AND id=$2 AND NOT deleted",&[&parent,group]).await.map_err(|_|unavailable())?.is_none(){return Err(conflict())}}}
    let inserted=tx.execute("INSERT INTO scopes(id,parent_id,private,metadata,anonymous_only,calling_enabled,channel_group_id,channel_position) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING",&[scope,&parent,&private,metadata,&anonymous,&calling,&group,&position]).await.map_err(|_|unavailable())?;
    if inserted==1{if let Some(group)=&group{copy_category(tx,scope,&parent,group).await?;}tx.execute("INSERT INTO channel_audience VALUES($1,$2)",&[scope,actor]).await.map_err(|_|unavailable())?;if let Some(value)=payload.get(&9){tx.execute("UPDATE report_cases SET discussion_scope_id=$2 WHERE id=$1",&[&fixed(value)?,scope]).await.map_err(|_|unavailable())?;tx.execute("INSERT INTO channel_audience SELECT $1,identity_id FROM report_readers WHERE case_id=$2 ON CONFLICT DO NOTHING",&[scope,&fixed(value)?]).await.map_err(|_|unavailable())?;}}
    if inserted==1 {
        let restricted:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM channel_overwrites WHERE scope_id=$1 AND (deny_bits & 1)<>0)", &[scope]).await.map_err(|_|unavailable())?.get(0);
        if wrapped.is_some()!=(!private && !restricted){return Err(conflict())}
        if let Some(bytes)=wrapped {
            let epoch=row.get::<_,i64>(2);
            if bytes.get(..8)!=Some(epoch.to_be_bytes().as_slice()){return Err(conflict())}
            tx.execute("UPDATE scopes SET community_channel_key=$2 WHERE id=$1",&[scope,&bytes]).await.map_err(|_|unavailable())?;

        }
    }
    if inserted==1 && group.is_some(){require(tx,scope,&parent,actor,p::VIEW).await?;}
    crate::history::queue_scope(tx,scope).await?;
    Ok(())
}

/// Catalog readers re-read their authorized list. Private channel changes
/// only wake devices in their audience and carry no channel metadata.
pub async fn wake_catalog(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>)->Result<(),Error>{
    let row=tx.query_one("SELECT private,kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;
    if row.get::<_,String>(1)!="community"{return Ok(())}
    if row.get::<_,bool>(0){
        tx.query("SELECT pg_notify('pulchra_device_scope',encode(d.id,'hex')||':'||encode($2::bytea,'hex')) FROM channel_audience a JOIN devices d ON d.identity_id=a.identity_id AND d.active WHERE a.scope_id=$1",&[scope,root]).await.map_err(|_|unavailable())?;
    }else{
        tx.query_one("SELECT pg_notify('pulchra_scope_change',encode($1::bytea,'hex'))",&[root]).await.map_err(|_|unavailable())?;
    }
    Ok(())
}

pub(crate) async fn check_subject(tx:&Transaction<'_>,root:&Vec<u8>,actor:&Vec<u8>,bits:i64,rank:i64,kind:i16,id:&Vec<u8>,mask:i64)->Result<(),Error>{
            if mask&!bits!=0{return Err(forbidden());}
            if kind==1 {
                let row=tx.query_opt("SELECT position FROM roles WHERE scope_id=$1 AND id=$2",&[root,id]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
                if row.get::<_,i64>(0)>=rank{return Err(forbidden());}
            }else if kind==2 {
                let (_,target_rank)=p::effective(tx,root,id).await?;
                if id==actor||target_rank>=rank{return Err(forbidden());}
            }
    Ok(())
}

async fn copy_category(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,group:&Vec<u8>)->Result<(),Error>{
    tx.execute("INSERT INTO channel_overwrites(scope_id,subject_kind,subject_id,allow_bits,deny_bits) SELECT $1,subject_kind,subject_id,allow_bits,deny_bits FROM category_overwrites WHERE scope_id=$2 AND group_id=$3",&[scope,root,group]).await.map_err(|_|unavailable())?;
    tx.execute("UPDATE scopes SET category_synced=true WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;
    Ok(())
}

pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,kind:&str,payload:&BTreeMap<u64,V>)->Result<(),Error>{
    if scope==root{return Err(invalid());}
    match kind {
        "channel.placement"=>{
            if tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
            require(tx,scope,root,actor,1<<4).await?;
            let group=if payload[&0]==V::Null{None}else{Some(crate::channel_groups::id(&payload[&0])?)};
            if let Some(group)=&group{if tx.query_opt("SELECT id FROM channel_groups WHERE scope_id=$1 AND id=$2 AND NOT deleted",&[root,group]).await.map_err(|_|unavailable())?.is_none(){return Err(conflict())}}
            let position=counter(&payload[&1])? as i32;
            tx.execute("UPDATE scopes SET category_synced=category_synced AND channel_group_id IS NOT DISTINCT FROM $2,channel_group_id=$2,channel_position=$3 WHERE id=$1",&[scope,&group,&position]).await.map_err(|_|unavailable())?;
            if let Some(V::Bool(sync))=payload.get(&2){
                require(tx,scope,root,actor,1<<21).await?;
                if counter(&payload[&3])?!=tx.query_one("SELECT revision FROM scopes WHERE id=$1",&[root]).await.map_err(|_|unavailable())?.get::<_,i64>(0){return Err(conflict())}
                if !sync{tx.execute("UPDATE scopes SET category_synced=false WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;return Ok(())}
                let group=group.as_ref().ok_or_else(invalid)?;
                // Channel access gates the operation; community authority caps delegation.
                let (bits,rank)=p::effective(tx,root,actor).await?;
                let rules=tx.query("SELECT subject_kind,subject_id,allow_bits,deny_bits FROM channel_overwrites WHERE scope_id=$1 UNION SELECT subject_kind,subject_id,allow_bits,deny_bits FROM category_overwrites WHERE scope_id=$2 AND group_id=$3",&[scope,root,group]).await.map_err(|_|unavailable())?;
                for r in rules {check_subject(tx,root,actor,bits,rank,r.get(0),&r.get(1),r.get::<_,i64>(2)|r.get::<_,i64>(3)).await?;}
                tx.execute("DELETE FROM channel_overwrites WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
                copy_category(tx,scope,root,group).await?;
            }
        },
        "channel.metadata"=>{
            if tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
            require(tx,scope,root,actor,1<<4).await?;
            let V::Bytes(metadata)=&payload[&0] else{return Err(invalid())};
            // Old forms cannot represent an enabled policy; never silently clear it.
            let seconds=if payload.len()>=4{slowmode(&payload[&3])?}else{
                let current:i32=tx.query_one("SELECT slowmode_seconds FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);
                if current!=0{return Err(invalid())}0
            };
            let calling=if let Some(V::Bool(value))=payload.get(&4){*value}else{
                if !tx.query_one("SELECT calling_enabled FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(invalid())}true
            };
            if payload.len()>=3{
                let icon=optional_blob(&payload[&1])?;let still=optional_blob(&payload[&2])?;
                for id in [&icon,&still].into_iter().flatten(){
                    if tx.query_opt("SELECT id FROM blobs WHERE id=$1 AND scope_id=$2 AND state='committed' FOR UPDATE",&[id,scope]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden())}
                }
                tx.execute("UPDATE scopes SET metadata=$2,icon_id=$3,icon_still_id=$4,slowmode_seconds=$5,calling_enabled=$6 WHERE id=$1",&[scope,metadata,&icon,&still,&seconds,&calling]).await.map_err(|_|unavailable())?;
            }else{tx.execute("UPDATE scopes SET metadata=$2 WHERE id=$1",&[scope,metadata]).await.map_err(|_|unavailable())?;}

        },
        "channel.retention"=>{
            if tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}
            require(tx,scope,root,actor,p::ADMIN|(1<<37)).await?;
            let days=counter(&payload[&0])?;let days=if days==0{None}else{Some(days as i32)};
            tx.execute("UPDATE scopes SET retention_days=$2,retention_sequence=committed_sequence WHERE id=$1",&[scope,&days]).await.map_err(|_|unavailable())?;
        },
        "channel.anonymous"=>{require(tx,scope,root,actor,1<<5).await?;tx.execute("UPDATE scopes SET anonymous_only=true WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?;},
        "channel.grant"=>{
            require(tx,scope,root,actor,1<<5).await?;
            let identity=fixed(&payload[&0])?;
            crate::reports::discussion_permissions(tx,scope,&identity,Some(&fixed(&payload[&1])?)).await?;
            p::effective(tx,root,&identity).await?;
            if tx.query_one("SELECT private AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=$1) FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,bool>(0){
                if !private_bot_allowed(tx,scope,root,&identity).await?{return Err(forbidden())}
                crate::bots::content_gate(tx,root,&identity,Some(&fixed(&payload[&1])?),p::VIEW).await?;
            }
            tx.execute("INSERT INTO channel_audience VALUES($1,$2) ON CONFLICT DO NOTHING",&[scope,&identity]).await.map_err(|_|unavailable())?;
            tx.query_one("SELECT pg_notify('pulchra_device_scope',encode($1::bytea,'hex')||':'||encode($2::bytea,'hex'))",&[&fixed(&payload[&1])?,root]).await.map_err(|_|unavailable())?;
            tx.execute("UPDATE channel_overwrites SET pending_view=false WHERE scope_id=$1 AND subject_kind=2 AND subject_id=$2 AND pending_view",&[scope,&identity]).await.map_err(|_|unavailable())?;
            crate::history::queue_scope(tx,scope).await?;
        },
        "channel.overwrite"=>{
            require(tx,scope,root,actor,1<<21).await?;
            // Channel access gates the operation; community authority caps delegation.
                let (bits,rank)=p::effective(tx,root,actor).await?;
            let kind=counter(&payload[&0])? as i16;let id=fixed(&payload[&1])?;let allow=counter(&payload[&2])?;let deny=counter(&payload[&3])?;
            if let Some(expected)=payload.get(&4){if counter(expected)?!=tx.query_one("SELECT revision FROM scopes WHERE id=$1",&[root]).await.map_err(|_|unavailable())?.get::<_,i64>(0){return Err(conflict())}}
            let previous=tx.query_opt("SELECT allow_bits,deny_bits FROM channel_overwrites WHERE scope_id=$1 AND subject_kind=$2 AND subject_id=$3",&[scope,&kind,&id]).await.map_err(|_|unavailable())?;
            let previous_mask=previous.map_or(0,|r|r.get::<_,i64>(0)|r.get::<_,i64>(1));
            check_subject(tx,root,actor,bits,rank,kind,&id,previous_mask|allow|deny).await?;
            tx.execute("UPDATE scopes SET category_synced=false WHERE id=$1 AND category_synced",&[scope]).await.map_err(|_|unavailable())?;
            if allow==0&&deny==0{tx.execute("DELETE FROM channel_overwrites WHERE scope_id=$1 AND subject_kind=$2 AND subject_id=$3",&[scope,&kind,&id]).await.map_err(|_|unavailable())?;}
            else{
                let count:i64=tx.query_one("SELECT count(*) FROM channel_overwrites WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?.get(0);
                if count>=256&&tx.query_opt("SELECT subject_id FROM channel_overwrites WHERE scope_id=$1 AND subject_kind=$2 AND subject_id=$3",&[scope,&kind,&id]).await.map_err(|_|unavailable())?.is_none(){return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"overwrite_limit"));}
                tx.execute("INSERT INTO channel_overwrites VALUES($1,$2,$3,$4,$5) ON CONFLICT(scope_id,subject_kind,subject_id) DO UPDATE SET allow_bits=$4,deny_bits=$5",&[scope,&kind,&id,&allow,&deny]).await.map_err(|_|unavailable())?;
            }
            if kind==2 {
                let pending=allow & p::VIEW != 0;
                let invited=tx.execute("UPDATE channel_overwrites SET pending_view=$3 WHERE scope_id=$1 AND subject_kind=2 AND subject_id=$2
                    AND EXISTS(SELECT 1 FROM scopes WHERE id=$1 AND private AND kind='community')
                    AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=$1)
                    AND NOT EXISTS(SELECT 1 FROM channel_audience WHERE scope_id=$1 AND identity_id=$2)",&[scope,&id,&pending]).await.map_err(|_|unavailable())?;
                if invited>0 && pending {
                tx.query_one("SELECT pg_notify('pulchra_authority_change',encode($1::bytea,'hex'))",&[&id]).await.map_err(|_|unavailable())?;
                }
            }
        },_=>return Err(invalid()),
    }Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page{after:u32,limit:u32,#[serde(default)] unread:bool}
/// A current UI hint, never an authorization token. Mutations still evaluate
/// current membership, device access and permissions under their own locks.
#[derive(Deserialize, Default)]
pub(crate) struct CapabilityQuery { #[serde(default)] artwork: bool }
pub async fn capabilities(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,Query(query):Query<CapabilityQuery>)->Result<Json<Value>,Error>{
    let id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let root=lock(&tx,&id,false).await?;
    let kinds=tx.query("SELECT kind,id,revision FROM scopes WHERE id=$1 OR id=$2",&[&id,&root]).await.map_err(|_|unavailable())?;
    if kinds.iter().any(|r|r.get::<_,String>(0)!="community"){return Err(forbidden());}
    require_device(&tx,&id,&root,&actor.identity.to_vec(),&actor.device.to_vec(),p::VIEW).await?;
    let (permissions,rank)=effective(&tx,&id,&root,&actor.identity.to_vec()).await?;
    let revision=kinds.iter().find(|r|r.get::<_,Vec<u8>>(1)==root).ok_or_else(unavailable)?.get::<_,i64>(2);
    let mut value=json!({"scopeId":scope,"permissions":permissions,"highestRolePosition":rank,"communityRevision":revision.to_string()});
    if query.artwork && root==id && permissions&(1<<10)!=0 {
        let row=tx.query_one("SELECT icon_id IS NOT NULL AND invite_avatar IS NULL, banner_id IS NOT NULL AND invite_banner IS NULL FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;
        value["missingAvatar"]=json!(row.get::<_,bool>(0));
        value["missingBanner"]=json!(row.get::<_,bool>(1));
    }
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(value))
}
pub async fn list(State(config):State<Arc<Config>>,headers:HeaderMap,Path(root):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
    let Query(page)=query.map_err(|_|invalid())?;if page.after>10000||!(1..=100).contains(&page.limit){return Err(invalid());}
    let root=parse_id("scope_",&root).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;let identity=actor.identity.to_vec();
    lock(&tx,&root,false).await?;require_device(&tx,&root,&root,&identity,&actor.device.to_vec(),1).await?;
    // Hard audience filter precedes paging: hidden private IDs/metadata never
    // become cursors. Soft-denied rows can produce a short bounded page.
    let rows=tx.query("SELECT s.id,s.metadata,s.revision,s.key_epoch,s.channel_group_id,s.channel_position,
        (s.private AND a.identity_id IS NULL AND d.id IS NULL) AS pending
        FROM scopes s LEFT JOIN channel_audience a ON a.scope_id=s.id AND a.identity_id=$2
        LEFT JOIN report_cases d ON d.discussion_scope_id=s.id
        WHERE s.parent_id=$1 AND NOT s.deleted AND s.kind='community'
        AND (NOT s.private OR a.identity_id IS NOT NULL
             OR EXISTS(SELECT 1 FROM report_readers r WHERE r.case_id=d.id AND r.identity_id=$2)
             OR (d.id IS NULL AND EXISTS(SELECT 1 FROM channel_overwrites o WHERE o.scope_id=s.id AND o.subject_kind=2 AND o.subject_id=$2 AND o.pending_view AND (o.allow_bits & 1)=1)))
        ORDER BY s.id OFFSET $3 LIMIT $4",&[&root,&identity,&i64::from(page.after),&i64::from(page.limit)]).await.map_err(|_|unavailable())?;
    let scanned=rows.len();
    // Pipeline the bounded page on one transaction. Keep per-channel authorization
    // and the original scan order, including gaps left by denied channels.
    let checks=rows.into_iter().map(|row| {
        let (tx,root,identity,actor)=(&tx,&root,&identity,&actor);
        async move {
            let scope:Vec<u8>=row.get(0);
            lock(tx,&scope,false).await?;
            if row.get::<_,bool>(6){
                let bytes:[u8;32]=scope.try_into().map_err(|_|unavailable())?;
                return Ok(Some(json!({"scope":human_id("scope_",&bytes),"pendingGrant":true})));
            }
            let permissions=match require_inner(tx,&scope,root,identity,Some(&actor.device.to_vec()),p::VIEW).await {Err(Error(status,_)) if status==axum::http::StatusCode::FORBIDDEN=>return Ok(None),Err(error)=>return Err(error),Ok(Some(bits))=>bits,Ok(None)=>effective(tx,&scope,root,identity).await?.0};
            let bytes:[u8;32]=scope.as_slice().try_into().map_err(|_|unavailable())?;
            let mut item=json!({"scope":human_id("scope_",&bytes),"permissions":permissions,"metadata":STANDARD.encode(row.get::<_,Vec<u8>>(1)),"revision":row.get::<_,i64>(2).to_string(),"keyEpoch":row.get::<_,i64>(3).to_string(),"groupId":row.get::<_,Option<Vec<u8>>>(4).map(|id|format!("cg_{}",id.iter().map(|b|format!("{b:02x}")).collect::<String>())),"position":row.get::<_,i32>(5)});
            if page.unread {
                // Same audience and device checks as the standalone read-state request.
                let range=tx.query_one("SELECT retained_after,committed_sequence FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?;
                item["readState"]=crate::read_state::read_response(tx,&scope,identity).await?;
                item["retainedAfter"]=json!(range.get::<_,i64>(0).to_string());
                item["head"]=json!(range.get::<_,i64>(1).to_string());
            }
            Ok::<_,Error>(Some(item))
        }
    });
    let channels:Vec<_>=futures_util::future::try_join_all(checks).await?.into_iter().flatten().collect();
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!({"channels":channels,"next":page.after+scanned as u32,"hasMore":scanned==page.limit as usize,"rescanOnChange":true})))
}

pub async fn policy(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
 let id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;
 let root=lock(&tx,&id,false).await?;
 if root==id{return Err(invalid())}
 require_device(&tx,&id,&root,&actor.identity.to_vec(),&actor.device.to_vec(),p::VIEW).await?;
 let state=tx.query_one("SELECT category_synced,committed_sequence,channel_group_id,channel_position FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;
 let mut rules=BTreeMap::new();
 for r in tx.query("SELECT subject_kind,subject_id,allow_bits,deny_bits FROM channel_overwrites WHERE scope_id=$1",&[&id]).await.map_err(|_|unavailable())?{
  rules.insert(format!("{}:{}",r.get::<_,i16>(0),STANDARD.encode(r.get::<_,Vec<u8>>(1))),json!({"allow":r.get::<_,i64>(2),"deny":r.get::<_,i64>(3)}));
 }
 tx.commit().await.map_err(|_|unavailable())?;
 Ok(Json(json!({"scopeId":scope,"categorySynced":state.get::<_,bool>(0),"groupId":state.get::<_,Option<Vec<u8>>>(2).map(|id|crate::channel_groups::text(&id)),"position":state.get::<_,i32>(3),"parentScopeId":human_id("scope_",&root.as_slice().try_into().map_err(|_|invalid())?),"confirmedThrough":state.get::<_,i64>(1).to_string(),"overwrites":rules})))
}
/// Named posts before activation retain their original authors. Activation is one-way.
pub async fn posting_mode(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
 let id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;
 let root=lock(&tx,&id,false).await?;if root==id{return Err(invalid())}
 require_device(&tx,&id,&root,&actor.identity.to_vec(),&actor.device.to_vec(),p::VIEW).await?;
 let (bits,_)=effective(&tx,&id,&root,&actor.identity.to_vec()).await?;
 let row=tx.query_one("SELECT revision,anonymous_only,kind FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;
 if row.get::<_,String>(2)!="community"{return Err(invalid())}
 let result=json!({"scopeId":scope,"scopeRevision":row.get::<_,i64>(0).to_string(),"anonymousOnly":row.get::<_,bool>(1),"canPost":bits&p::POST!=0,"canEnable":bits&(1<<5)!=0});
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}

/// A fixed cleanup boundary, not a membership or decryption grant.
pub async fn cleanup_snapshot(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
 let id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;let identity=actor.identity.to_vec();
 // Child mutations take a parent share lock. This short root lock fixes the
 // directory and every captured head while current authorization is checked.
 let root=lock(&tx,&id,true).await?;if root!=id{return Err(forbidden())}
 let row=tx.query_one("SELECT kind,revision FROM scopes WHERE id=$1",&[&root]).await.map_err(|_|unavailable())?;
 if row.get::<_,String>(0)!="community"{return Err(forbidden())}
 require_device(&tx,&root,&root,&identity,&actor.device.to_vec(),p::ADMIN|(1<<37)).await?;
 let rows=tx.query("SELECT id,committed_sequence FROM scopes s WHERE NOT deleted AND (id=$1 OR (parent_id=$1 AND kind='community' AND (NOT private OR EXISTS(SELECT 1 FROM channel_audience a WHERE a.scope_id=s.id AND a.identity_id=$2) OR EXISTS(SELECT 1 FROM report_cases d JOIN report_readers r ON r.case_id=d.id WHERE d.discussion_scope_id=s.id AND r.identity_id=$2)))) ORDER BY (id=$1) DESC,id LIMIT 4098",&[&root,&identity]).await.map_err(|_|unavailable())?;
 if rows.is_empty()||rows.len()>4097{return Err(invalid())}
 let mut scopes=Vec::new();for item in rows{let id:Vec<u8>=item.get(0);scopes.push(json!({"scopeId":human_id("scope_",&id.try_into().map_err(|_|unavailable())?),"through":item.get::<_,i64>(1).to_string()}));}
 let now:i64=tx.query_one("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint",&[]).await.map_err(|_|unavailable())?.get(0);
 let revision:i64=row.get(1);tx.commit().await.map_err(|_|unavailable())?;
 Ok(Json(json!({"communityId":scope,"communityRevision":revision.to_string(),"observedAtMs":now.to_string(),"scopes":scopes})))
}

pub async fn retention(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<Json<Value>,Error>{
 let id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
 let tx=connection.client.transaction().await.map_err(|_|unavailable())?;let actor=auth::authenticate(&tx,&config,&headers).await?;let root=lock(&tx,&id,false).await?;if root==id{return Err(invalid())}
 require_device(&tx,&id,&root,&actor.identity.to_vec(),&actor.device.to_vec(),p::VIEW).await?;
 let (bits,_)=effective(&tx,&id,&root,&actor.identity.to_vec()).await?;
 let row=tx.query_one("SELECT revision,retention_days,retention_sequence FROM scopes WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;
 let result=json!({"scopeId":scope,"scopeRevision":row.get::<_,i64>(0).to_string(),"days":row.get::<_,Option<i32>>(1),"sequence":row.get::<_,Option<i64>>(2).map(|n|n.to_string()),"canManage":bits&(p::ADMIN|(1<<37))==(p::ADMIN|(1<<37))});
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}


// Only the bot that created a public channel may be addressed by its automatic key request.
pub(crate) async fn bot_creator(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>)->Result<Option<(Vec<u8>,Value)>,Error>{
 if scope==root{return Ok(None)}
 let Some(row)=tx.query_opt("SELECT e.record,e.ed_signature,e.ml_signature FROM events e JOIN scopes s ON s.id=e.scope_id WHERE e.scope_id=$1 AND e.sequence=1 AND NOT s.private AND NOT s.deleted AND s.kind='community'",&[scope]).await.map_err(|_|unavailable())? else{return Ok(None)};
 let record:Vec<u8>=row.get(0);
 let V::Array(v)=pulchra_server::wire::decode(&record,pulchra_server::wire::DecodeLimits::bounded(65536)).map_err(|_|unavailable())? else{return Err(unavailable())};
 if v.len()!=11||v[7]!=V::Text("channel.create".into()){return Ok(None)}
 let identity=fixed(&v[5])?;let device=fixed(&v[6])?;
 let active=tx.query_opt("SELECT 1 FROM bot_installations WHERE scope_id=$1 AND identity_id=$2 AND device_id=$3 AND active",&[root,&identity,&device]).await.map_err(|_|unavailable())?.is_some();
 if !active{return Ok(None)}
 match require_device(tx,scope,root,&identity,&device,p::VIEW).await{
  Ok(())=>Ok(Some((device,crate::history::envelope(tx,&row).await?))),
  Err(Error(status,_)) if status==axum::http::StatusCode::FORBIDDEN=>Ok(None),Err(e)=>Err(e)
 }
}
