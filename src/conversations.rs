//! Signed central authority. Ciphertext is opaque; recipients validate and open it.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage::{self,ValidatedAppend}};
use axum::{Json,extract::{State,Path,Query,rejection::{JsonRejection,QueryRejection}},http::{HeaderMap,StatusCode}};
use base64::{Engine,engine::general_purpose::STANDARD};
use pulchra_server::{security::{digest,parse_id},wire::{CborValue as V,decode,DecodeLimits}};
use serde::Deserialize;
use serde_json::{Value,json};
use std::{collections::BTreeMap,sync::Arc};

#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Envelope { pub(crate) expiring_content:Option<String>, pub(crate) record:String,pub(crate) ed25519:String,pub(crate) ml_dsa65:String,pub(crate) community_channel_key:Option<String>,pub(crate) invitation_token:Option<String>,pub(crate) anonymous_proof:Option<auth::Proof> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page { after:String,limit:u32 }
pub(crate) fn forbidden()->Error { Error(StatusCode::FORBIDDEN,"forbidden") }
pub(crate) fn conflict()->Error { Error(StatusCode::CONFLICT,"conflict") }
pub(crate) fn fixed(value:&V)->Result<Vec<u8>,Error> {
    match value { V::Bytes(bytes) if bytes.len()==32=>Ok(bytes.clone()),_=>Err(invalid()) }
}
pub(crate) fn counter(value:&V)->Result<i64,Error> {
    match value { V::Unsigned(value)=>i64::try_from(*value).map_err(|_|invalid()),_=>Err(invalid()) }
}
pub(crate) fn package(value:&V)->Result<(),Error> {
    match value { V::Bytes(bytes) if !bytes.is_empty()&&bytes.len()<=64*1024=>Ok(()),_=>Err(invalid()) }
}
pub(crate) fn fields(map:&BTreeMap<u64,V>,count:u64)->Result<(),Error> {
    if map.keys().copied().eq(0..count) { Ok(()) } else { Err(invalid()) }
}
pub(crate) fn encrypted_message(value:&V)->Result<(),Error> {
    let V::Bytes(bytes)=value else {return Err(invalid());};
    let V::Array(fields)=decode(bytes,DecodeLimits {max_total_bytes:65536,max_byte_string_bytes:65400,max_text_string_bytes:0,max_collection_items:4,max_nodes:5,max_nesting_depth:1}).map_err(|_|invalid())? else {return Err(invalid());};
    if fields.len()!=4||fields[0]!=V::Unsigned(1)||!matches!(&fields[1],V::Bytes(b) if b.len()==12)
        ||!matches!(&fields[2],V::Bytes(b) if b.len()>=16)||!matches!(&fields[3],V::Bytes(b) if b.len()==32) {return Err(invalid());}
    Ok(())
}

pub(crate) async fn operation(State(config):State<Arc<Config>>,headers:HeaderMap,request:Result<Json<Envelope>,JsonRejection>)->Result<(StatusCode,Json<Value>),Error> {
    let Json(request)=request.map_err(|_|invalid())?;
    apply_operation(&config,&headers,request,None).await
}

pub(crate) async fn apply_operation(config:&Config,headers:&HeaderMap,request:Envelope,shared:Option<&tokio_postgres::Transaction<'_>>)->Result<(StatusCode,Json<Value>),Error>{
    let record=auth::bytes(&request.record,None)?;
    let ed=auth::bytes(&request.ed25519,Some(64))?;
    let ml=auth::bytes(&request.ml_dsa65,Some(3309))?;
    // Collection sizes are bounded by the envelope byte budget, not a role count.
    let limits=DecodeLimits { max_total_bytes:128*1024,max_byte_string_bytes:64*1024,max_text_string_bytes:2048,max_collection_items:128*1024,max_nodes:128*1024,max_nesting_depth:4 };
    let V::Array(values)=decode(&record,limits).map_err(|_|invalid())? else { return Err(invalid()); };
    if values.len()!=11||values[0]!=V::Text("pulchra:server-operation:v1".into())||values[1]!=V::Unsigned(1)
        ||values[2]!=V::Bytes(auth::network(&config).to_vec())||values[3]!=V::Text(config.public_origin.clone()) { return Err(invalid()); }
    let operation=fixed(&values[4])?;let identity=fixed(&values[5])?;let device=fixed(&values[6])?;let scope=fixed(&values[8])?;
    let V::Text(kind)=&values[7] else { return Err(invalid()); };
    let V::Array(context)=&values[9] else { return Err(invalid()); };
    if context.len()!=2 { return Err(invalid()); }
    let revision=counter(&context[0])?;let epoch=counter(&context[1])?;
    let V::Map(payload)=&values[10] else { return Err(invalid()); };
    let wrapped=request.community_channel_key.as_deref().map(|v|auth::bytes(v,Some(68))).transpose()?;
    if let Some(bytes)=&wrapped{
        if kind!="channel.create" || payload.get(&2)!=Some(&V::Bool(false)) || payload.get(&4)!=Some(&V::Bytes(digest(&[bytes]).to_vec())){return Err(invalid())}
    }
    let (recipient_identity,recipient_device)=match kind.as_str() {
        "message.embed-update"=>{crate::bot_interactions::validate_update(payload)?;(identity.clone(),device.clone())},
        "message.controls"=>{crate::bot_interactions::validate(payload)?;(identity.clone(),device.clone())},
        "message.displayed"|"message.dismiss"=>{crate::bot_commands::validate_action(kind,payload)?;(identity.clone(),device.clone())},
        "command.invoke"|"command.interact"=>{crate::bot_commands::validate(kind,payload)?;if revision!=0||epoch!=0{return Err(invalid());}(fixed(&payload[&2])?,fixed(&payload[&3])?)},
        "bot.propose"|"bot.accept"=>{crate::bots::validate(kind,payload)?;(identity.clone(),device.clone())},
        "source.register"=>{crate::forward_sources::validate(payload)?;(identity.clone(),device.clone())},
        "post.create"=>{crate::posts::validate(kind,payload)?;if revision!=0||epoch!=0{return Err(invalid());}(identity.clone(),device.clone())},
        "post.join"|"post.audience"|"post.share"=>{crate::posts::validate(kind,payload)?;(identity.clone(),device.clone())},
        "profile-chat.create"=>{crate::profile_chat::validate(kind,payload)?;if revision!=0||epoch!=0{return Err(invalid());}(identity.clone(),device.clone())},
        "profile-chat.join"|"profile-chat.policy"=>{crate::profile_chat::validate(kind,payload)?;(identity.clone(),device.clone())},
        "dm.create"=>{crate::direct::validate(kind,payload)?;if revision!=0||epoch!=0{return Err(invalid());}(identity.clone(),device.clone())},
        "dm.invite"=>{crate::direct::validate(kind,payload)?;(fixed(&payload[&0])?,fixed(&payload[&1])?)},
        "dm.accept"|"dm.ignore"=>{crate::direct::validate(kind,payload)?;(identity.clone(),device.clone())},
        "conversation.create"=>{ fields(payload,1)?;package(&payload[&0])?;if revision!=0||epoch!=0 { return Err(invalid()); } (identity.clone(),device.clone()) },
        "blob.reserve"|"blob.commit"|"blob.reference"|"blob.release"|"blob.abandon"|"blob.cleanup"=>{crate::blobs::validate(kind,payload)?;(identity.clone(),device.clone())},
        "community.delete"|"channel.delete"=>{fields(payload,0)?;(identity.clone(),device.clone())},
        "member.leave"=>{crate::departure::validate(payload)?;(identity.clone(),device.clone())},
        "owner.transfer"=>{fields(payload,1)?;fixed(&payload[&0])?;(identity.clone(),device.clone())},
        "member.admit"|"bot.admit"=>{ fields(payload,3)?;package(&payload[&2])?;(fixed(&payload[&0])?,fixed(&payload[&1])?) },
        "message.reply"|"message.react"|"message.pin"|"message.react-cleanup"=>{crate::interactions::validate(kind,payload)?;(identity.clone(),device.clone())},
        "message.edit"|"message.delete"=>{crate::objects::validate(kind,payload)?;(identity.clone(),device.clone())},
        "message.append"=>{crate::lifetimes::validate(payload,0)?;encrypted_message(&payload[&0])?;crate::objects::attachment_ids(payload.get(&1))?;(identity.clone(),device.clone())},
        "key.grant"|"key.provision"=>{crate::history::validate(kind,payload)?;(fixed(&payload[&0])?,fixed(&payload[&1])?)},
        "member.unban"=>{fields(payload,1)?;fixed(&payload[&0])?;(identity.clone(),device.clone())},
        "member.remove"|"channel.remove"=>{crate::removal::validate(payload)?;(identity.clone(),device.clone())},
        "invite.policy"|"invite.create"|"invite.revoke"|"invite.remove"|"invite.decide"|"invite.redeem"=>{crate::invites::validate(kind,payload)?;(identity.clone(),device.clone())},
        "channel.create"=>{crate::channels::validate(kind,payload)?;if revision!=0||epoch!=0{return Err(invalid());}(identity.clone(),device.clone())},
        "channel.grant"=>{crate::channels::validate(kind,payload)?;(fixed(&payload[&0])?,fixed(&payload[&1])?)},
        "community.appearance"=>{crate::community_appearance::validate(payload)?;(identity.clone(),device.clone())},
        "group.overwrite"|"group.put"|"group.remove"|"group.order"=>{crate::channel_groups::validate(kind,payload)?;(identity.clone(),device.clone())},
        "emoji.put"|"emoji.remove"|"soundbite.put"|"soundbite.remove"=>{crate::community_emojis::validate(kind,payload)?;(identity.clone(),device.clone())},
        "offence.publish"=>{crate::community_offences::validate(payload)?;(identity.clone(),device.clone())},
        "rules.publish"|"rules.accept"=>{crate::community_rules::validate(kind,payload)?;(identity.clone(),device.clone())},
        "channel.anonymous"|"channel.retention"|"channel.metadata"|"channel.placement"=>{crate::channels::validate(kind,payload)?;(identity.clone(),device.clone())},
        "channel.overwrite"=>{crate::channels::validate(kind,payload)?;(identity.clone(),device.clone())},
        "role.reorder"|"role.protected"|"role.put"|"role.delete"|"role.assign"|"role.unassign"=>{crate::permissions::validate(kind,payload)?;(identity.clone(),device.clone())},
        _=>return Err(invalid()),
    };
    if (kind=="invite.redeem")!=request.invitation_token.is_some(){return Err(invalid());}
    let mut connection;
    let local=if shared.is_none(){
        connection=storage::connect_ready(config).await.map_err(|_|unavailable())?;
        Some(connection.client.transaction().await.map_err(|_|unavailable())?)
    }else{None};
    let tx=shared.or(local.as_ref()).ok_or_else(unavailable)?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let anonymous=request.anonymous_proof.is_some();
    if let Some(proof)=&request.anonymous_proof {crate::anonymous::authorize(&tx,&config,&actor,&identity,&device,&scope,&operation,kind,payload,&record,&ed,&ml,proof).await?;}
    else {if identity!=actor.identity||device!=actor.device { return Err(auth::unauthorized()); }actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;}
    let (recipient_identity,recipient_device)=if anonymous&&recipient_identity==identity&&recipient_device==device{(actor.identity.to_vec(),actor.device.to_vec())}else{(recipient_identity,recipient_device)};
    let identity=actor.identity.to_vec();let device=actor.device.to_vec();
    if !actor.scopes.contains(&1) { return Err(forbidden()); }
    // Serialize one retry key across scopes, without serializing unrelated work.
    let lock=i64::from_be_bytes(digest(&[&identity,&device,&operation])[..8].try_into().map_err(|_|invalid())?);
    tx.query_one("SELECT pg_advisory_xact_lock($1)",&[&lock]).await.map_err(|_|unavailable())?;
    if kind=="member.leave"||kind=="community.delete"||kind=="channel.delete" {
        if let Some(prior)=tx.query_opt("SELECT request_digest,scope_id,sequence,revision,key_epoch FROM operation_receipts WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&identity,&device,&operation]).await.map_err(|_|unavailable())?{
            if prior.get::<_,Vec<u8>>(0)!=digest(&[&record,&ed,&ml]).to_vec()||prior.get::<_,Vec<u8>>(1)!=scope{return Err(conflict());}
            let result=json!({"operationId":STANDARD.encode(&operation),"scope":STANDARD.encode(&scope),"sequence":prior.get::<_,i64>(2).to_string(),"revision":prior.get::<_,i64>(3).to_string(),"keyEpoch":prior.get::<_,i64>(4).to_string()});
            if let Some(local)=local{local.commit().await.map_err(|_|unavailable())?;}return Ok((StatusCode::CREATED,Json(result)));
        }
    }
    if kind=="invite.redeem" {
        let mut input=ValidatedAppend{scope:scope.clone(),identity,device,operation:operation.clone(),revision:Some(revision),epoch,record,ed,ml};
        let receipt=crate::invites::redeem(&tx,&mut input,request.invitation_token.as_deref().ok_or_else(invalid)?,payload).await?;
        if let Some(local)=local{local.commit().await.map_err(|_|unavailable())?;}
        return Ok(match receipt {
            Some(r)=>(StatusCode::CREATED,Json(json!({"operationId":STANDARD.encode(operation),"scope":STANDARD.encode(scope),"sequence":r.sequence.to_string(),"revision":r.revision.to_string(),"keyEpoch":r.epoch.to_string(),"status":"admitted","keyStatus":"pending_client_grant"}))),
            None=>(StatusCode::ACCEPTED,Json(json!({"operationId":STANDARD.encode(operation),"status":"pending_approval","keyStatus":"pending_client_grant"}))),
        });
    }
    if tx.query_opt("SELECT operation_id FROM join_requests WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&identity,&device,&operation]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict());}
    if kind=="conversation.create"||kind=="dm.create"||kind=="profile-chat.create"||kind=="post.create" {
        let inserted=tx.execute("INSERT INTO scopes(id,owner_identity) VALUES($1,$2) ON CONFLICT DO NOTHING",&[&scope,&identity]).await.map_err(|_|unavailable())?;
        if inserted==1 {
            if kind=="post.create"{crate::posts::create(&tx,&scope,payload).await?;}
            if kind=="profile-chat.create"{crate::profile_chat::create(&tx,&scope,payload).await?;}
            if kind=="dm.create"{let V::Text(mode)=&payload[&1] else{return Err(invalid());};let V::Bytes(metadata)=&payload[&2] else{return Err(invalid());};tx.execute("UPDATE scopes SET kind=$2,metadata=$3 WHERE id=$1",&[&scope,mode,metadata]).await.map_err(|_|unavailable())?;}
            tx.execute("INSERT INTO memberships(scope_id,identity_id,role) VALUES($1,$2,'owner')",&[&scope,&identity]).await.map_err(|_|unavailable())?;
            crate::history::queue_identity(&tx,&identity).await?;
        }
    }
    if matches!(kind.as_str(),"command.invoke"|"command.interact"){crate::bot_commands::create(&tx,&scope,&identity,&device,kind,payload).await?;}
    if kind=="channel.create" {crate::channels::create(&tx,&scope,&identity,payload,wrapped.as_deref()).await?;}
    let root=crate::channels::lock(&tx,&scope,true).await?;
    crate::direct::kind_gate(&tx,&root,kind).await?;
    crate::posts::operation_gate(&tx,&root,&identity,kind).await?;
    if kind=="post.join"{crate::posts::access(&tx,&scope,&identity).await?;crate::profile_chat::join(&tx,&scope,&identity).await?;}
    if kind=="profile-chat.join"{crate::profile_chat::join(&tx,&scope,&identity).await?;}
    crate::bot_commands::operation_gate(&tx,&scope,&identity,kind).await?;
    crate::reports::operation_gate(&tx,&scope,kind,payload).await?;
    if !anonymous{crate::anonymous::guard_normal(&tx,&scope,&identity,&operation,kind,payload).await?;}
    if kind=="community.appearance"{crate::channel_groups::authorize(&tx,&scope,&root).await?;}
    if kind.starts_with("group."){crate::channel_groups::authorize(&tx,&scope,&root).await?;}
    let catalog_asset=matches!(kind.as_str(),"emoji.put"|"emoji.remove"|"soundbite.put"|"soundbite.remove");
    if catalog_asset{crate::community_emojis::authorize(&tx,&scope,&root).await?;}
    if kind.starts_with("rules."){crate::community_rules::authorize(&tx,&scope,&root,&identity,kind,payload).await?;}
    if kind.starts_with("message.")||kind.starts_with("blob.")||kind=="source.register"||matches!(kind.as_str(),"command.invoke"|"command.interact"){
        crate::community_rules::require_accepted(&tx,&root,&identity).await?;
    }
    let needed=match kind.as_str(){"group.overwrite"=>1|(1<<21),"community.appearance"=>1|(1<<10),"group.put"|"group.remove"|"group.order"=>1|crate::channel_groups::MANAGE,"channel.retention"=>crate::permissions::ADMIN|(1<<37),"emoji.put"|"emoji.remove"|"soundbite.put"|"soundbite.remove"=>1|crate::community_emojis::MANAGE,"command.invoke"|"command.interact"=>3,"invite.policy"|"invite.create"|"invite.revoke"|"invite.remove"|"invite.decide"=>1|crate::invites::required(kind),"role.assign"|"role.unassign"=>1|crate::permissions::ASSIGN_ROLES,"role.reorder"|"role.put"|"role.delete"|"role.protected"=>1|crate::permissions::MANAGE_ROLES,"message.append"|"message.reply"|"message.edit"|"message.displayed"|"message.dismiss"|"message.controls"|"message.embed-update"=>3,"message.react"=>7,"message.pin"=>1<<3,"blob.reserve"|"blob.commit"|"blob.reference"=>3|(1<<7),"channel.metadata"|"channel.delete"|"channel.placement"=>1<<4,"channel.grant"|"channel.anonymous"=>1<<5,"channel.overwrite"=>1<<21,"member.remove"|"member.unban"=>1<<31,"channel.remove"=>1<<5,_=>1};
    // Named files in anonymous-only channels are administrative assets. Anonymous
    // messages may reference only alias-owned blobs (anonymous::attachments).
    let named_channel_asset = !anonymous && matches!(kind.as_str(),"blob.reserve"|"blob.commit")
        && tx.query_one("SELECT anonymous_only FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get::<_,bool>(0);
    let needed = if named_channel_asset {1 | (1<<4)} else {needed};
    if kind=="bot.accept"||kind=="member.leave"{crate::permissions::effective(&tx,&root,&identity).await?;}else{crate::channels::require_device(&tx,&scope,&root,&identity,&device,needed).await?;}
    if scope!=root&&(kind.starts_with("bot.")||kind.starts_with("role.")||kind.starts_with("invite.")||kind=="member.admit"||kind=="bot.admit"||kind=="owner.transfer"||kind=="member.leave"||kind=="community.delete"||kind=="member.remove"||kind=="member.unban"||kind=="conversation.create"){return Err(invalid());}
    if kind=="channel.delete"&&(scope==root||tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"){return Err(invalid());}
    let membership=tx.query_opt("SELECT role FROM memberships WHERE scope_id=$1 AND identity_id=$2",&[&root,&identity]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let retried=tx.query_opt("SELECT operation_id FROM operation_receipts WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&identity,&device,&operation]).await.map_err(|_|unavailable())?.is_some();
    if kind=="offence.publish"{crate::community_offences::authorize(&tx,&scope,&root,&identity,payload,retried).await?;}
    if kind=="message.delete"||kind=="blob.cleanup"||kind=="message.react-cleanup"{crate::objects::cleanup_authorize(&tx,&root,&scope,&identity,kind,payload,retried).await?;}
    if !anonymous&&!retried&&matches!(kind.as_str(),"message.append"|"message.reply"){
        if tx.query_one("SELECT anonymous_only FROM scopes WHERE id=$1",&[&scope]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(Error(StatusCode::FORBIDDEN,"anonymous_post_required"));}
    }
    if anonymous&&!retried{crate::anonymous::attachments(&tx,&scope,kind,payload).await?;}
    if kind.starts_with("invite.") {
        let (mask,_)=crate::permissions::effective(&tx,&scope,&identity).await?;
        if mask&crate::invites::required(kind)==0{return Err(forbidden());}
    } else if kind.starts_with("role.") {
        let (mask,_)=crate::permissions::effective(&tx,&scope,&identity).await?;
        let required=if kind=="role.assign"||kind=="role.unassign" {crate::permissions::ASSIGN_ROLES}else{crate::permissions::MANAGE_ROLES};
        if mask&required==0{return Err(forbidden());}
    } else if kind!="community.appearance"&&kind!="offence.publish"&&!kind.starts_with("group.")&&!catalog_asset&&!kind.starts_with("rules.")&&!kind.starts_with("channel.")&&!kind.starts_with("message.")&&kind!="member.remove"&&kind!="member.unban"&&kind!="member.leave"&&!matches!(kind.as_str(),"command.invoke"|"command.interact")&&kind!="bot.accept"&&kind!="dm.accept"&&kind!="dm.ignore"&&kind!="profile-chat.join"&&kind!="post.join"&&kind!="post.share"&&kind!="source.register"&&!kind.starts_with("blob.")&&!kind.starts_with("key.")&&!(kind=="owner.transfer"&&retried)&&membership.get::<_,String>(0)!="owner" { return Err(forbidden()); }
    let recipient=tx.query_opt("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND a.id=$2 AND d.active AND a.active FOR SHARE OF a,d",&[&recipient_device,&recipient_identity]).await.map_err(|_|unavailable())?;
    if recipient.is_none() { return Err(forbidden()); }
    if (kind=="message.append"||kind=="message.reply"||kind=="message.react"||kind=="blob.commit")&&tx.query_opt("SELECT 1 WHERE has_channel_package($1,$2,$3)",&[&scope,&device,&epoch]).await.map_err(|_|unavailable())?.is_none(){return Err(Error(StatusCode::CONFLICT,"key_grant_pending"));}
    if matches!(kind.as_str(),"message.displayed"|"message.dismiss"){crate::bot_commands::action_gate(&tx,&scope,&root,&identity,&device,kind,payload).await?;}
    if !retried&&matches!(kind.as_str(),"message.append"|"message.reply"){crate::channels::message_cooldown(&tx,&scope,&root,&identity).await?;}
    // Asset operations bind to the encryption epoch. Their transaction checks current access.
    let independent_asset = revision == 0 && (catalog_asset || matches!(kind.as_str(), "blob.reserve" | "blob.commit"));
    let input=ValidatedAppend { scope:scope.clone(),identity:identity.clone(),device,operation:operation.clone(),revision:(!independent_asset).then_some(revision),epoch:if kind=="conversation.create"||kind=="dm.create"||kind=="profile-chat.create"||kind=="post.create"||matches!(kind.as_str(),"command.invoke"|"command.interact")||kind=="channel.create" {1}else{epoch},record,ed,ml };
    let mut receipt=storage::append(&tx,&input).await.map_err(|error|match error {
        "operation collision"|"stale authority"=>conflict(),"forbidden"=>forbidden(),_=>unavailable(),
    })?;
    if !retried {crate::community_audit::record(tx,&root,&scope,&identity,&operation,kind,payload,receipt.sequence).await?;}
    if !retried && matches!(kind.as_str(),"channel.create"|"channel.metadata"|"channel.placement"|"channel.overwrite"|"channel.remove"|"channel.delete"){
        crate::channels::wake_catalog(tx,&scope,&root).await?;
    }
    if !retried && matches!(kind.as_str(),"message.append"|"message.reply"|"message.react") {
        crate::contributions::record(tx,&scope,&root,&identity,kind,payload,anonymous).await?;
    }
    if !retried&&matches!(kind.as_str(),"message.append"|"message.reply"|"command.invoke"|"command.interact"|"blob.commit"){crate::objects::register(&tx,&scope,&operation,&identity,receipt.sequence).await?;}
    if !retried && matches!(kind.as_str(),"message.append"|"message.reply"){
        crate::lifetimes::register(&tx,&scope,&operation,&input.device,payload,u64::from(kind=="message.reply"),anonymous,config,request.expiring_content.as_deref()).await?;
    }
    if !retried&&kind=="message.append"{crate::bot_commands::reply(&tx,&scope,&identity,&operation).await?;}
    if !retried&&kind.starts_with("group."){crate::channel_groups::apply(&tx,&scope,&identity,&input.device,kind,payload,receipt.sequence).await?;}
    if !retried&&catalog_asset{crate::community_emojis::apply(&tx,&scope,kind,payload,receipt.sequence).await?;}
    if !retried&&kind=="offence.publish"{crate::community_offences::apply(&tx,&scope,payload,receipt.sequence).await?;}
    if !retried&&kind.starts_with("rules."){crate::community_rules::apply(&tx,&scope,&identity,&operation,kind,payload,receipt.sequence,receipt.epoch).await?;}
    if !retried&&kind=="message.append"{crate::posts::publish(&tx,&scope,&operation,receipt.sequence,payload).await?;}
    if !retried&&kind=="message.append"{if let Some(ids)=crate::objects::attachment_ids(payload.get(&1))?{crate::objects::attachments(&tx,&scope,&root,&operation,&identity,&input.device,receipt.sequence,&ids,false).await?;}}
    if !retried&&matches!(kind.as_str(),"message.edit"|"message.delete"){crate::objects::apply(&tx,&scope,&root,&identity,&input.device,kind,payload,receipt.sequence).await?;}
    if !retried&&matches!(kind.as_str(),"message.reply"|"message.react"|"message.pin"){crate::interactions::apply(&tx,&scope,&root,&identity,&input.device,&operation,kind,payload,receipt.sequence).await?;}
    if !retried&&kind=="message.react-cleanup"{crate::interactions::cleanup(&tx,&scope,payload,receipt.sequence).await?;}
    if !retried&&kind.starts_with("blob."){crate::blobs::apply(&tx,&config,&scope,&input.device,kind,payload,receipt.sequence).await?;}
    if !retried && kind=="key.provision" {
        if let V::Bytes(package)=&payload[&2] && (package.starts_with(b"PCK1")||package.starts_with(b"PCK2")) {
            if scope!=root || package.len()<=20{return Err(invalid())}
            let removal=i64::from_be_bytes(package[4..12].try_into().map_err(|_|invalid())?);
            let from=i64::from_be_bytes(package[12..20].try_into().map_err(|_|invalid())?);
            let peer=package.starts_with(b"PCK2");
            if from<1||from>receipt.epoch||(!peer&&from==receipt.epoch){return Err(invalid())}
            let row=tx.query_opt("SELECT e.record,s.owner_identity FROM recipient_packages p
                JOIN scopes s ON s.id=p.scope_id
                JOIN events e ON e.scope_id=p.scope_id AND e.sequence=$4
                JOIN community_destinations d ON d.scope_id=p.scope_id AND d.device_id=$5 AND d.epoch=$6
                WHERE p.scope_id=$1 AND p.device_id=$2 AND p.key_epoch=$3 AND ($7 OR p.sequence=$4)",
                &[&scope,&input.device,&receipt.epoch,&removal,&recipient_device,&from,&peer]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
            let raw=row.get::<_,Option<Vec<u8>>>(0).ok_or_else(forbidden)?;
            let V::Array(fields)=decode(&raw,DecodeLimits::bounded(65536)).map_err(|_|invalid())? else{return Err(invalid())};
            let Some(V::Map(body))=fields.get(10) else{return Err(forbidden())};
            let committed=matches!(body.get(&2),Some(V::Bytes(b)) if b.starts_with(b"PCH1R002")&&b.len()>=40);
            if fields.get(7)==Some(&V::Text("member.leave".into())){
                if !peer||row.get::<_,Option<Vec<u8>>>(1).as_ref()!=Some(&identity)
                    ||body.get(&0)!=Some(&V::Unsigned(receipt.epoch as u64))
                    ||fields.get(5)==Some(&payload[&0]){return Err(forbidden())}
            }else if fields.get(7)!=Some(&V::Text("member.remove".into()))||body.get(&1)!=Some(&V::Unsigned(receipt.epoch as u64))
                ||(!(peer&&committed)&&fields.get(6)!=Some(&V::Bytes(input.device.clone()))){return Err(forbidden())}
        }
    }
    if !retried&&kind.starts_with("key."){crate::history::apply(&tx,&scope,&root,kind,payload,receipt.sequence,receipt.epoch).await?;}
    if !retried&&kind=="message.embed-update"{crate::bot_interactions::update(&tx,&scope,&root,&identity,&input.device,payload,receipt.sequence).await?;}
    if !retried&&kind=="message.controls"{crate::bot_interactions::controls(&tx,&scope,&root,&identity,&input.device,payload,receipt.sequence).await?;}
    if !retried&&kind=="source.register"{crate::forward_sources::register(&tx,&scope,&identity,payload).await?;}
    if !retried&&matches!(kind.as_str(),"message.displayed"|"message.dismiss"){crate::bot_commands::apply_action(&tx,&scope,kind,receipt.sequence).await?;}
    if !retried&&kind=="post.share"{crate::posts::share(&tx,&scope,&identity,payload).await?;}
    if !retried&&!independent_asset&&kind!="rules.accept"&&kind!="post.share"&&kind!="source.register"&&!kind.starts_with("message.")&&!kind.starts_with("blob.")&&!kind.starts_with("key.") {
        if kind=="bot.propose"||kind=="bot.accept"{crate::bots::apply(&tx,&scope,&identity,&input.device,kind,payload,receipt.sequence,&input.record,&input.ed,&input.ml).await?;}
        if kind=="community.appearance"{crate::community_appearance::apply(&tx,&scope,payload).await?;}
        if kind=="community.delete"||kind=="channel.delete"{crate::deletion::community(&tx,&scope,receipt.sequence).await?;}
        if kind=="member.leave"{
            crate::departure::apply(&tx,&scope,&identity,payload).await?;
            crate::removal::inherit_public(tx,&root,receipt.sequence,counter(&payload[&0])?,true).await?;
        }
        if kind=="owner.transfer"{crate::ownership::transfer(&tx,&scope,&identity,&fixed(&payload[&0])?).await?;}
        if kind=="member.unban"{crate::removal::unban(&tx,&scope,&identity,payload).await?;}
        if kind=="member.remove"||kind=="channel.remove"{crate::removal::apply(&tx,&scope,&root,&identity,kind,payload).await?;}
        if kind=="member.remove"{
            if let V::Bytes(b)=&payload[&2] && b.starts_with(b"PCH1"){
                crate::removal::inherit_channels(tx,&root,receipt.sequence,counter(&payload[&1])?,b,&input.device).await?;
            }
            crate::notifications::record(tx,&fixed(&payload[&0])?,&identity,&input.device,&operation,"community_removed").await?;
        }
        if kind.starts_with("invite."){
            crate::invites::apply(&tx,&scope,&identity,&input.device,kind,payload).await?;
            if kind=="invite.decide" && payload.get(&3)==Some(&V::Bool(true)) {
                let recipient=fixed(&payload[&1])?;
                if !matches!(payload.get(&4),Some(V::Map(_))){
                    crate::notifications::record(tx,&fixed(&payload[&0])?,&identity,&input.device,&operation,"community_join_approved").await?;
                }
                tx.execute("INSERT INTO recipient_packages(scope_id,device_id,sequence,key_epoch) VALUES($1,$2,$3,$4)",&[&scope,&recipient,&receipt.sequence,&receipt.epoch]).await.map_err(|_|unavailable())?;
            }
            if kind=="invite.decide" {if let Some(V::Map(grant))=payload.get(&4){
                crate::bots::apply(&tx,&scope,&identity,&input.device,"bot.propose",grant,receipt.sequence,&input.record,&input.ed,&input.ml).await?;
                let bot=fixed(&grant[&0])?;
                tx.execute("UPDATE bot_installations SET active=true,accepted_sequence=$3 WHERE scope_id=$1 AND identity_id=$2",&[&scope,&bot,&receipt.sequence]).await.map_err(|_|unavailable())?;
            }}
        }
        if kind=="channel.grant"||kind=="channel.overwrite"||kind=="channel.anonymous"||kind=="channel.retention"||kind=="channel.metadata"||kind=="channel.placement"{crate::channels::apply(&tx,&scope,&root,&identity,kind,payload).await?;}
        if kind.starts_with("role."){crate::permissions::apply(&tx,&scope,&identity,kind,payload).await?;}
        if kind=="post.audience"{let V::Bool(followers)=payload[&0] else{return Err(invalid());};tx.execute("UPDATE scopes SET followers_only=$2 WHERE id=$1",&[&scope,&followers]).await.map_err(|_|unavailable())?;}
        if kind=="profile-chat.policy"{let permission=counter(&payload[&0])? as i16;tx.execute("UPDATE scopes SET chat_permission=$2 WHERE id=$1",&[&scope,&permission]).await.map_err(|_|unavailable())?;}
        if matches!(kind.as_str(),"dm.accept"|"dm.ignore"){
            tx.query_one("SELECT pg_notify('pulchra_inbox_change',encode($1::bytea,'hex'))",&[&identity]).await.map_err(|_|unavailable())?;
        }
        if kind=="dm.accept"{tx.execute("UPDATE memberships SET accepted=true,ignored_at=NULL WHERE scope_id=$1 AND identity_id=$2",&[&scope,&identity]).await.map_err(|_|unavailable())?;}
        if kind=="dm.ignore"{tx.execute("UPDATE memberships SET ignored_at=$3 WHERE scope_id=$1 AND identity_id=$2",&[&scope,&identity,&(receipt.sequence-1)]).await.map_err(|_|unavailable())?;}
        if kind=="member.admit"||kind=="bot.admit"||kind=="dm.invite" {
            if kind!="dm.invite"{crate::removal::require_unbanned(&tx,&scope,&recipient_identity).await?;}
            if kind=="dm.invite"{crate::direct::invite(&tx,&scope,&identity,&recipient_identity).await?;}
            let inserted=tx.execute("INSERT INTO memberships(scope_id,identity_id,role) SELECT id,$2,CASE WHEN owner_identity=$2 THEN 'owner' ELSE 'member' END FROM scopes WHERE id=$1 ON CONFLICT DO NOTHING",&[&scope,&recipient_identity]).await.map_err(|_|unavailable())?;
            if inserted!=1 { return Err(conflict()); }
            if kind=="dm.invite"{crate::notifications::record(&tx,&recipient_identity,&identity,&input.device,&operation,"dm_request").await?;crate::direct::admit(&tx,&scope,&recipient_identity,receipt.sequence,payload.get(&3)).await?;}
            if kind=="bot.admit"{tx.execute("INSERT INTO bot_identities VALUES($1,$2) ON CONFLICT DO NOTHING",&[&scope,&recipient_identity]).await.map_err(|_|unavailable())?;}
            crate::history::queue_identity(&tx,&recipient_identity).await?;
        }
        if matches!(kind.as_str(),"conversation.create"|"post.create"|"profile-chat.create"|"dm.create"|"dm.invite"|"member.admit"|"bot.admit"){
            tx.execute("UPDATE memberships SET admitted_sequence=$3 WHERE scope_id=$1 AND identity_id=$2",&[&scope,&recipient_identity,&receipt.sequence]).await.map_err(|_|unavailable())?;
        }
        let authority=tx.query_one("UPDATE scopes SET revision=revision+1 WHERE id=$1 RETURNING revision,key_epoch",&[&scope]).await.map_err(|_|unavailable())?;
        receipt.revision=authority.get(0);receipt.epoch=authority.get(1);
        tx.execute("UPDATE operation_receipts SET revision=$4,key_epoch=$5 WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",&[&identity,&input.device,&operation,&receipt.revision,&receipt.epoch]).await.map_err(|_|unavailable())?;
        if let Some(bytes)=wrapped {
            let parent=fixed(&payload[&0])?;
            let epoch=i64::from_be_bytes(bytes[..8].try_into().map_err(|_|invalid())?);
            tx.execute("INSERT INTO recipient_packages(scope_id,device_id,sequence,key_epoch)
                SELECT $1,p.device_id,1,1 FROM recipient_packages p JOIN devices d ON d.id=p.device_id AND d.active
                JOIN memberships m ON m.scope_id=p.scope_id AND m.identity_id=d.identity_id
                WHERE p.scope_id=$2 AND p.key_epoch=$3 ON CONFLICT DO NOTHING",&[&scope,&parent,&epoch]).await.map_err(|_|unavailable())?;
        }
        if matches!(kind.as_str(),"command.invoke"|"command.interact"){tx.execute("INSERT INTO recipient_packages VALUES($1,$2,$3,$4),($1,$5,$3,$4)",&[&scope,&input.device,&receipt.sequence,&receipt.epoch,&recipient_device]).await.map_err(|_|unavailable())?;}
        if matches!(kind.as_str(),"conversation.create"|"post.create"|"profile-chat.create"|"dm.create"|"dm.invite"|"member.admit"|"bot.admit"|"channel.create"|"channel.grant"|"member.remove"|"channel.remove"){tx.execute("INSERT INTO recipient_packages VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",&[&scope,&recipient_device,&receipt.sequence,&receipt.epoch]).await.map_err(|_|unavailable())?;}
    }
    if let Some(local)=local{local.commit().await.map_err(|_|unavailable())?;}
    Ok((StatusCode::CREATED,Json(json!({"operationId":STANDARD.encode(operation),"scope":STANDARD.encode(scope),"sequence":receipt.sequence.to_string(),"revision":receipt.revision.to_string(),"keyEpoch":receipt.epoch.to_string()}))))
}

/// Prefer the authenticated device's current package, then its assigned public
/// channel creation package. Both retain the original signatures and epoch.
pub(crate) async fn key_package(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>)->Result<(StatusCode,Json<Value>),Error> {
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let root=crate::channels::lock(&tx,&scope,false).await?;
    crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    // Creation records recipients already holding the parent key. A device admitted
    // later can open the same signed package once it holds that wrapping epoch.
    if scope!=root {
        tx.execute("INSERT INTO recipient_packages(scope_id,device_id,sequence,key_epoch)
            SELECT child.id,parent.device_id,1,1 FROM scopes child
            JOIN recipient_packages parent ON parent.scope_id=child.parent_id
            WHERE child.id=$1 AND parent.device_id=$2 AND NOT child.private
              AND (child.key_epoch=1 OR EXISTS (SELECT 1 FROM channel_epochs c WHERE c.channel_id=child.id AND c.key_epoch=child.key_epoch))
              AND substring(child.community_channel_key FROM 1 FOR 8)=int8send(parent.key_epoch)
            ON CONFLICT DO NOTHING",&[&scope,&actor.device.to_vec()]).await.map_err(|_|unavailable())?;
    }
    // A device offline at channel creation may still need its assigned
    // creation package to verify the catalog and request the current key.
    // Keep the current VIEW check and prefer the device's current package.
    // Legacy rotations have no channel_epochs row. Do not create a new
    // assignment for those channels or report the old key as current.
    let row=tx.query_opt("SELECT e.record,e.ed_signature,e.ml_signature,e.sequence,p.key_epoch,CASE WHEN e.sequence=1 THEN s.community_channel_key END FROM scopes s JOIN recipient_packages p ON p.scope_id=s.id
        JOIN events e ON e.scope_id=p.scope_id AND e.sequence=p.sequence
        WHERE s.id=$1 AND p.device_id=$2 AND (p.key_epoch=s.key_epoch OR
          (p.key_epoch=1 AND p.sequence=1 AND NOT s.private AND s.community_channel_key IS NOT NULL))
        ORDER BY p.key_epoch DESC LIMIT 1",&[&scope,&actor.device.to_vec()]).await.map_err(|_|unavailable())?;
    let Some(row)=row else{
        let mut pending=json!({"status":"pending_client_grant"});
        if let Some((sender,genesis))=crate::channels::bot_creator(&tx,&scope,&root).await?{
            if sender!=actor.device{pending["botGenesis"]=genesis;}
        }
        tx.commit().await.map_err(|_|unavailable())?;return Ok((StatusCode::ACCEPTED,Json(pending)));
    };
    let mut result=json!({"record":STANDARD.encode(row.get::<_,Vec<u8>>(0)),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(1)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(2)),"sequence":row.get::<_,i64>(3).to_string(),"keyEpoch":row.get::<_,i64>(4).to_string()});
    let V::Array(record)=decode(&row.get::<_,Vec<u8>>(0),DecodeLimits::bounded(65536)).map_err(|_|invalid())? else{return Err(invalid())};
    if record.get(7)==Some(&V::Text("invite.decide".into()))||row.get::<_,Option<Vec<u8>>>(5).is_some(){
        let signed=crate::history::envelope(&tx,&row).await?;
        result.as_object_mut().unwrap().extend(signed.as_object().unwrap().clone());
    }
    if let Some(bytes)=row.get::<_,Option<Vec<u8>>>(5){
        result["communityChannelKey"]=json!(STANDARD.encode(bytes));
    }
    tx.commit().await.map_err(|_|unavailable())?;
    Ok((StatusCode::OK,Json(result)))
}

pub(crate) async fn events(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error> {
    let Query(page)=query.map_err(|_|invalid())?;
    let after:i64=page.after.parse().map_err(|_|invalid())?;
    if after<0||after.to_string()!=page.after||!(1..=100).contains(&page.limit){return Err(invalid());}
    let scope=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    // A bounded shared lock couples authorization, retained range and head.
    // Writers serialize on this same scope; rows after head cannot leak in.
    let root=crate::channels::lock(&tx,&scope,false).await?;
    crate::channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
    let state=tx.query_opt("SELECT committed_sequence,retained_after,revision,key_epoch,visibility_revision FROM scopes WHERE id=$1 FOR SHARE",&[&scope]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let head:i64=state.get(0);let floor:i64=state.get(1);
    let community_delivery=scope==root && tx.query_one("SELECT kind='community' AND parent_id IS NULL AND NOT EXISTS
        (SELECT 1 FROM community_destinations d WHERE d.scope_id=s.id AND d.device_id=$2 AND d.epoch=s.key_epoch)
        FROM scopes s WHERE id=$1",&[&scope,&actor.device.to_vec()]).await.map_err(|_|unavailable())?.get::<_,bool>(0);
    let recovery:Option<i64>=if scope==root && state.get::<_,i64>(3)>1 {
        tx.query_one("SELECT CASE WHEN min(p.sequence) IS NOT NULL THEN COALESCE(
            (SELECT sequence FROM community_departure_epochs WHERE community=$1 AND key_epoch=$3 LIMIT 1),
            min(p.sequence)) END FROM recipient_packages p WHERE p.scope_id=$1 AND p.key_epoch=$3
            AND EXISTS(SELECT 1 FROM recipient_packages WHERE scope_id=$1 AND device_id=$2 AND key_epoch=$3)
            AND EXISTS(SELECT 1 FROM community_destinations dest JOIN devices d ON d.id=dest.device_id AND d.active
                JOIN memberships m ON m.identity_id=d.identity_id AND m.scope_id=dest.scope_id
                WHERE dest.scope_id=$1 AND NOT EXISTS(SELECT 1 FROM recipient_packages k
                    WHERE k.scope_id=$1 AND k.device_id=d.id AND k.key_epoch=$3))",
            &[&scope,&actor.device.to_vec(),&state.get::<_,i64>(3)]).await.map_err(|_|unavailable())?.get(0)
    }else{None};
    let mut channel_epochs=Vec::new();
    if scope!=root && state.get::<_,i64>(3)>1 {
        for row in tx.query("SELECT key_epoch,parent_epoch,removal_sequence,boundary,revision FROM channel_epochs
            WHERE channel_id=$1 AND boundary BETWEEN $2 AND $3 ORDER BY key_epoch LIMIT 100",
            &[&scope,&after,&after.saturating_add(i64::from(page.limit))]).await.map_err(|_|unavailable())? {
            let n=|i:usize|row.get::<_,i64>(i).to_string();
            channel_epochs.push(json!({"epoch":n(0),"parentEpoch":n(1),"sequence":n(2),"boundary":n(3),"revision":n(4)}));
        }
    }
    if after<floor||after>head {return Err(Error(StatusCode::GONE,"resync_required"));}
    let rows=tx.query("SELECT e.sequence,e.record,e.ed_signature,e.ml_signature,e.redacted_by,e.original_digest,t.record,t.ed_signature,t.ml_signature,e.accepted_at_ms,h.object_id,l.object_id,l.expires_at_ms FROM events e
        LEFT JOIN object_versions v ON v.scope_id=e.scope_id AND v.sequence=e.sequence
        LEFT JOIN message_lifetimes l ON l.scope_id=v.scope_id AND l.object_id=v.object_id AND l.expires_at_ms IS NOT NULL
        LEFT JOIN hidden_content_sequences h ON h.scope_id=e.scope_id AND h.sequence=e.sequence LEFT JOIN events t ON t.scope_id=e.scope_id AND t.sequence=e.redacted_by WHERE e.scope_id=$1 AND e.sequence>$2 AND e.sequence<=$3 ORDER BY e.sequence LIMIT $4",&[&scope,&after,&head,&i64::from(page.limit)]).await.map_err(|_|unavailable())?;
    let start=crate::direct::history_start(&tx,&scope,&actor.identity.to_vec()).await?;
    let mut next=after;let mut events=Vec::with_capacity(rows.len());
    for row in rows {
        let sequence:i64=row.get(0);
        // Never advance through an unexplained storage gap.
        if sequence!=next+1{return Err(Error(StatusCode::GONE,"resync_required"));}
        next=sequence;
        if start>0 {
            let visible=match row.get::<_,Option<Vec<u8>>>(1) {
                Some(record)=>crate::direct::visible_event(&tx,&scope,start,sequence,&record).await?,
                None=>sequence>=start && crate::direct::visible_event(&tx,&scope,start,sequence,&row.get::<_,Vec<u8>>(6)).await?,
            };
            if !visible{
                events.push(json!({"sequence":sequence.to_string(),"withheld":null,"dmHistory":true}));
                continue
            }
        }
        if let Some(object)=row.get::<_,Option<Vec<u8>>>(10).filter(|_|row.get::<_,Option<i64>>(4).is_none()){
            let record:Vec<u8>=row.get(1);
            let object:[u8;32]=object.try_into().map_err(|_|unavailable())?;
            events.push(json!({"sequence":sequence.to_string(),"withheld":pulchra_server::security::human_id("op_",&object),"digest":STANDARD.encode(digest(&[&record]))}));
            continue
        }
        if let Some(record)=row.get::<_,Option<Vec<u8>>>(1){events.push(json!({"sequence":sequence.to_string(),"record":STANDARD.encode(record),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(2)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(3))}));}
        else{events.push(json!({"sequence":sequence.to_string(),"redacted":true,"originalDigest":STANDARD.encode(row.get::<_,Vec<u8>>(5)),"tombstoneSequence":row.get::<_,i64>(4).to_string(),"tombstone":{"record":STANDARD.encode(row.get::<_,Vec<u8>>(6)),"ed25519":STANDARD.encode(row.get::<_,Vec<u8>>(7)),"mlDsa65":STANDARD.encode(row.get::<_,Vec<u8>>(8))}}));}
        // This is central server observation metadata. Signature verification still
        // covers the original record; old rows remain explicitly unknown.
        if let Some(expiry)=row.get::<_,Option<i64>>(12) {
            let event=events.last_mut().ok_or_else(unavailable)?;
            if event["redacted"]!=true{
                let id:Vec<u8>=row.get(11);
                event["expiringContent"]=crate::lifetimes::read_body(&config,&scope,&id,expiry).await?;
            }
        }
        let accepted:Option<i64>=row.get(9);
        events.last_mut().ok_or_else(unavailable)?["acceptedAtMs"]=json!(accepted.map(|n|n.to_string()));
    }
    if events.is_empty()&&after<head{return Err(Error(StatusCode::GONE,"resync_required"));}
    // Public signer material accompanies authorized history; no profile disclosure or key grant.
    for event in events.iter_mut().filter(|event|event.get("withheld").is_none()){
        let envelope=if event["redacted"]==true{&mut event["tombstone"]}else{event};
        let record=auth::bytes(envelope["record"].as_str().ok_or_else(unavailable)?,None)?;
        let credentials=crate::history::public_credentials(&tx,&record).await?;
        for field in ["certificate","rootEd","rootMl"]{envelope[field]=credentials[field].clone();}
    }
    crate::anonymous::event_certificates(&tx,&scope,&mut events).await?;
    let hidden_posts=tx.query("SELECT DISTINCT object_id FROM case_post_hides WHERE scope_id=$1 ORDER BY object_id",&[&scope]).await.map_err(|_|unavailable())?.into_iter()
        .map(|row|{let id:[u8;32]=row.get::<_,Vec<u8>>(0).try_into().map_err(|_|unavailable())?;Ok(pulchra_server::security::human_id("op_",&id))}).collect::<Result<Vec<_>,Error>>()?;
    let hidden_files=tx.query("SELECT DISTINCT blob_id FROM hidden_content_files WHERE scope_id=$1 ORDER BY blob_id",&[&scope]).await.map_err(|_|unavailable())?.into_iter()
        .map(|r|{let id:[u8;32]=r.get::<_,Vec<u8>>(0).try_into().map_err(|_|unavailable())?;Ok(pulchra_server::security::human_id("blob_",&id))}).collect::<Result<Vec<_>,Error>>()?;
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!({"channelEpochs":channel_epochs,"communityRecovery":recovery.map(|n|n.to_string()),"communityDelivery":community_delivery,"hiddenPosts":hidden_posts,"visibilityRevision":state.get::<_,i64>(4).to_string(),"hiddenFiles":hidden_files,"events":events,"next":next.to_string(),"head":head.to_string(),"hasMore":next<head,"revision":state.get::<_,i64>(2).to_string(),"keyEpoch":state.get::<_,i64>(3).to_string()})))
}
