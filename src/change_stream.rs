//! Ephemeral wakeups. All durable positions and record reads stay on the ordered API.
use axum::{Extension,extract::State,http::{HeaderMap,StatusCode},response::sse::{Event,KeepAlive,Sse}};
use futures_util::{Stream,stream};
use std::{collections::HashMap,convert::Infallible,sync::{Arc,Mutex},time::Duration};
use tokio::sync::broadcast;
use crate::{auth::{self,Error,unavailable},channels,config::Config,storage};

#[derive(Clone)]
enum Hint {
    AuthorityChanged,
    SessionEnded,
    Insights {scope:Vec<u8>,root:Vec<u8>},
    Report {case:Vec<u8>,root:Vec<u8>},
    Inbox,
    Stories,
    Conversations,
    Presence(Vec<u8>),
    BotCall {root:Vec<u8>,scope:Vec<u8>},
    CommandWindow(Vec<u8>),
    ChannelKey(Vec<u8>),
    Scope(Vec<u8>),
    Signal {scope:Vec<u8>,kind:String,author:Vec<u8>,device:Vec<u8>},
}
// Resolve the subscription once for the changed scope. The outgoing stream
// authorizes every hint against the original channel before delivery.
macro_rules! listeners_for_scope {
    ($scope:literal) => { concat!("SELECT h.device_id, ", $scope, " FROM history_requests h
        WHERE h.scope_id=COALESCE((SELECT s.parent_id FROM scopes s
            WHERE s.id=", $scope, " AND s.community_channel_key IS NOT NULL AND NOT s.private), ", $scope, ")
        AND h.device_id=ANY($2)
        UNION ALL
        SELECT online.device_id,s.id FROM scopes s CROSS JOIN unnest($2::bytea[]) AS online(device_id)
        WHERE s.id=", $scope, " AND NOT s.deleted AND NOT s.mls_group
          AND ", storage::private_admission!("online.device_id")) };
}

type Listeners = HashMap<Vec<u8>,broadcast::Sender<Hint>>;
#[derive(serde::Deserialize)]
pub struct Options {detailed:Option<bool>,signals:Option<bool>,viewing:Option<bool>,inbox:Option<bool>,stories:Option<bool>,channel_keys:Option<bool>,bot_calls:Option<bool>,command_windows:Option<bool>,conversations:Option<bool>,presence:Option<String>}
#[derive(Clone,Default)]
pub struct Changes(Arc<Mutex<Option<Listeners>>>,Arc<Mutex<HashMap<Vec<u8>,HashMap<Vec<u8>,usize>>>>);

struct PresenceInterest {changes:Changes,device:Vec<u8>,identities:Vec<Vec<u8>>}
impl Drop for PresenceInterest {
    fn drop(&mut self){
        let mut interests=self.changes.1.lock().unwrap();
        for identity in &self.identities {
            if let Some(devices)=interests.get_mut(identity){
                if let Some(count)=devices.get_mut(&self.device){*count-=1;if *count==0{devices.remove(&self.device);}}
                if devices.is_empty(){interests.remove(identity);}
            }
        }
    }
}

impl Changes {
    pub fn presence(&self,identity:&Vec<u8>){
        let devices=self.1.lock().unwrap().get(identity).map(|devices|devices.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
        let listeners=self.0.lock().unwrap();
        for device in devices {
            if let Some(tx)=listeners.as_ref().and_then(|listeners|listeners.get(&device)){let _=tx.send(Hint::Presence(identity.clone()));}
        }
    }
    pub async fn signal(&self,client:&tokio_postgres::Client,scope:&Vec<u8>,kind:&str,author:Vec<u8>,device:Vec<u8>){
        let online:Vec<_>=self.0.lock().unwrap().iter().flat_map(|listeners|listeners.keys().cloned()).collect();
        if online.is_empty(){return;}
        let Ok(rows)=client.query(listeners_for_scope!("$1::bytea"),&[scope,&online]).await else{self.close();return};
        let guard=self.0.lock().unwrap();
        let Some(listeners)=guard.as_ref() else{return};
        let hint=Hint::Signal{scope:scope.clone(),kind:kind.into(),author,device};
        for row in rows{if let Some(tx)=listeners.get(&row.get::<_,Vec<u8>>(0)){let _=tx.send(hint.clone());}}
    }
    pub fn close(&self){if let Some(readers)=self.0.lock().unwrap().as_mut(){readers.clear();}}
}

pub fn start(config:Config)->Changes {
    let changes=Changes::default();
    let worker=changes.clone();
    tokio::spawn(async move {
        loop {
            let _=listen(&config,&worker).await;
            crate::account_vault::decision_changed(String::new());
            // Closing every receiver forces a catch-up after any listener gap.
            *worker.0.lock().unwrap()=None;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    changes
}

// The opaque offer itself is checked by the recipient host against the channel.
async fn pending_channel_keys(client:&tokio_postgres::Client,device:&[u8])->Result<Vec<Hint>,Error>{
    let now=auth::now()?;
    let rows=client.query("SELECT DISTINCT o.scope_id FROM prekey_offers p JOIN devices d ON d.id=p.owner_device
        JOIN channel_overwrites o ON o.subject_id=d.identity_id AND o.subject_kind=2 AND o.pending_view
        JOIN channel_audience a ON a.scope_id=o.scope_id
        JOIN devices g ON g.identity_id=a.identity_id AND g.id=p.recipient_device AND g.active
        WHERE p.recipient_device=$1 AND p.record IS NOT NULL AND p.expires_at>$2 AND d.active
        ORDER BY o.scope_id LIMIT 256",&[&device,&now]).await.map_err(|_|unavailable())?;
    Ok(rows.into_iter().map(|r|Hint::ChannelKey(r.get(0))).collect())
}

async fn listen(config:&Config, changes:&Changes)->Result<(),()> {
    let (client,mut socket)=storage::settings(config).map_err(|_|())?.connect(tokio_postgres::NoTls).await.map_err(|_|())?;
    let (sender,mut receiver)=tokio::sync::mpsc::channel(128);
    let driver=tokio::spawn(async move {
        while let Some(Ok(message))=std::future::poll_fn(|cx|socket.poll_message(cx)).await {
            if let tokio_postgres::AsyncMessage::Notification(n)=message {
                if sender.try_send((n.channel().to_owned(),n.payload().to_owned())).is_err(){break;}
            }
        }
    });
    client.batch_execute("LISTEN pulchra_vault_decision; LISTEN pulchra_session_ended; LISTEN pulchra_insights_change; LISTEN pulchra_report_change; LISTEN pulchra_scope_change; LISTEN pulchra_authority_change; LISTEN pulchra_inbox_change; LISTEN pulchra_story_change; LISTEN pulchra_prekey_change; LISTEN pulchra_device_scope; LISTEN pulchra_bot_call; LISTEN pulchra_command_window; LISTEN pulchra_conversation_request").await.map_err(|_|())?;
    *changes.0.lock().unwrap()=Some(HashMap::new());
    crate::account_vault::decision_changed(String::new());
    while let Some((channel,id))=receiver.recv().await {
        if channel=="pulchra_vault_decision"{crate::account_vault::decision_changed(id);continue;}
        let online:Vec<Vec<u8>>=changes.0.lock().unwrap().as_ref().unwrap().iter()
            .filter(|(_,tx)|tx.receiver_count()>0).map(|(id,_)|id.clone()).collect();
        if online.is_empty(){continue;}
        if channel=="pulchra_session_ended" {
            if let Some(target)=online.iter().find(|d|d.iter().map(|b|format!("{b:02x}")).collect::<String>()==id){
                if let Some(tx)=changes.0.lock().unwrap().as_ref().and_then(|m|m.get(target)){
                    let _=tx.send(Hint::SessionEnded);
                }
            }
            continue;
        }
        if channel=="pulchra_story_change" {
            // Match the stories feed audience. Only a content-free wakeup leaves the server.
            let rows=client.query("SELECT d.id FROM scopes s
                JOIN profiles p ON p.identity_id=s.owner_identity AND p.kind='profile.publish'
                LEFT JOIN social_policies policy ON policy.identity_id=s.owner_identity
                JOIN devices d ON d.active AND d.id=ANY($2)
                WHERE s.id=decode($1,'hex') AND s.is_story AND NOT s.deleted
                AND (d.identity_id=s.owner_identity OR (
                    COALESCE(policy.stories_permission,0)<>2
                    AND NOT EXISTS (SELECT 1 FROM social_edges b WHERE b.kind='block' AND b.state='active'
                        AND ((b.actor=d.identity_id AND b.target=s.owner_identity) OR (b.target=d.identity_id AND b.actor=s.owner_identity)))
                    AND ((p.listed AND NOT s.followers_only AND COALESCE(policy.stories_permission,0)=0)
                        OR EXISTS (SELECT 1 FROM social_edges f WHERE f.actor=d.identity_id AND f.target=s.owner_identity
                            AND f.kind='follow' AND f.state='active'))))",&[&id,&online]).await.map_err(|_|())?;
            let listeners=changes.0.lock().unwrap();
            for row in rows {
                if let Some(tx)=listeners.as_ref().and_then(|m|m.get(&row.get::<_,Vec<u8>>(0))) {
                    let _=tx.send(Hint::Stories);
                }
            }
            continue;
        }
        if channel=="pulchra_insights_change" {
            if let Some((root,scope))=id.split_once(':') {
                let rows=client.query("SELECT h.device_id,c.id,c.parent_id FROM history_requests h JOIN scopes c ON c.parent_id=h.scope_id WHERE h.scope_id=decode($1,'hex') AND c.id=decode($2,'hex') AND h.device_id=ANY($3)",&[&root,&scope,&online]).await.map_err(|_|())?;
                let listeners=changes.0.lock().unwrap();
                for row in rows {if let Some(tx)=listeners.as_ref().and_then(|m|m.get(&row.get::<_,Vec<u8>>(0))){let _=tx.send(Hint::Insights{scope:row.get(1),root:row.get(2)});}}
            }
            continue;
        }
        if channel=="pulchra_report_change" {
            let rows=client.query("SELECT DISTINCT d.id,c.id,c.root_id FROM report_cases c JOIN devices d ON d.active AND (d.identity_id=c.reporter OR d.identity_id=c.subject OR EXISTS(SELECT 1 FROM report_readers r WHERE r.case_id=c.id AND r.identity_id=d.identity_id)) WHERE c.id=decode($1,'hex') AND d.id=ANY($2)",&[&id,&online]).await.map_err(|_|())?;
            let listeners=changes.0.lock().unwrap();
            for row in rows {if let Some(tx)=listeners.as_ref().and_then(|m|m.get(&row.get::<_,Vec<u8>>(0))){let _=tx.send(Hint::Report{case:row.get(1),root:row.get(2)});}}
            continue;
        }
        if channel=="pulchra_conversation_request" {
            if let Some(device)=online.iter().find(|d|d.iter().map(|b|format!("{b:02x}")).collect::<String>()==id){
                if let Some(tx)=changes.0.lock().unwrap().as_ref().and_then(|m|m.get(device)){
                    let _=tx.send(Hint::Conversations);
                }
            }
            continue;
        }
        if channel=="pulchra_bot_call" {
            let parts:Vec<_>=id.split(':').collect();
            if parts.len()==3 {
                let ids:Option<Vec<Vec<u8>>>=parts.into_iter().map(|s|{
                    if s.len()!=64 || !s.is_ascii(){return None;}
                    (0..64).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).ok()).collect()
                }).collect();
                if let Some(ids)=ids {
                    if let Some(tx)=changes.0.lock().unwrap().as_ref().and_then(|m|m.get(&ids[0])){
                        let _=tx.send(Hint::BotCall{root:ids[1].clone(),scope:ids[2].clone()});
                    }
                }
            }
            continue;
        }
        if channel=="pulchra_device_scope" || channel=="pulchra_command_window"{
            if let Some((device,scope))=id.split_once(':'){
                if let Some(target)=online.iter().find(|d|d.iter().map(|b|format!("{b:02x}")).collect::<String>()==device){
                    if scope.len()==64&&scope.is_ascii(){
                        let scope=(0..64).step_by(2).map(|i|u8::from_str_radix(&scope[i..i+2],16)).collect::<Result<Vec<_>,_>>();
                        if let (Ok(scope),Some(tx))=(scope,changes.0.lock().unwrap().as_ref().and_then(|m|m.get(target).cloned())){let _=tx.send(if channel=="pulchra_command_window"{Hint::CommandWindow(scope)}else{Hint::Scope(scope)});}
                    }
                }
            }
            continue;
        }
        if channel=="pulchra_prekey_change"{
            if let Some(device)=online.iter().find(|d|d.iter().map(|b|format!("{b:02x}")).collect::<String>()==id){
                let hints=pending_channel_keys(&client,device).await.map_err(|_|())?;
                if let Some(tx)=changes.0.lock().unwrap().as_ref().and_then(|m|m.get(device)){
                    for hint in hints{let _=tx.send(hint);}
                }
            }
            continue;
        }
        if channel!="pulchra_scope_change" {
            let devices=client.query("SELECT id FROM devices WHERE identity_id=decode($1,'hex') AND id=ANY($2)",&[&id,&online]).await.map_err(|_|())?;
            let mut guard=changes.0.lock().unwrap();
            let listeners=guard.as_mut().ok_or(())?;
            for device in devices{
                let id=device.get::<_,Vec<u8>>(0);
                if channel=="pulchra_inbox_change" {
                    if let Some(tx)=listeners.get(&id){let _=tx.send(Hint::Inbox);}
                }else if let Some(tx)=listeners.get(&id){let _=tx.send(Hint::AuthorityChanged);}
            }
            continue;
        }
        let rows=client.query(listeners_for_scope!("decode($1,'hex')"),&[&id,&online]).await.map_err(|_|())?;
        let listeners=changes.0.lock().unwrap();
        for row in rows {
            if let Some(tx)=listeners.as_ref().unwrap().get(&row.get::<_,Vec<u8>>(0)){let _=tx.send(Hint::Scope(row.get(1)));}
        }
    }
    driver.abort();Err(())
}

async fn allowed(config:&Config,headers:&HeaderMap,hint:&Hint)->Result<bool,Error>{
    let mut conn=storage::pooled_connection(config).await.map_err(|_|unavailable())?;
    let tx=conn.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,config,headers).await?;
    let result=async {
        let scope=match hint{Hint::Insights{scope,root}=>{
            if channels::lock(&tx,scope,false).await?!=*root{return Err(crate::conversations::forbidden())}
            channels::require_device(&tx,root,root,&actor.identity.to_vec(),&actor.device.to_vec(),1|(1<<36)).await?;
            return channels::require_device(&tx,scope,root,&actor.identity.to_vec(),&actor.device.to_vec(),1|(1<<36)).await
        },Hint::Report{case,..}=>{
            return crate::reports::sync_summary(&tx,case,&actor.identity.to_vec(),&actor.device.to_vec()).await?.map(|_|()).ok_or_else(crate::conversations::forbidden)
        },Hint::Presence(identity)=>{
            crate::signals::presence_visible(&tx,&actor.identity.to_vec(),identity).await?;
            crate::social::pair_lock(&tx,&actor.identity.to_vec(),identity,false).await?;
            if crate::social::blocked(&tx,&actor.identity.to_vec(),identity).await?{return Err(crate::conversations::forbidden())}
            return Ok(())
        },Hint::SessionEnded|Hint::AuthorityChanged|Hint::Inbox|Hint::Stories|Hint::Conversations=>return Ok(()),Hint::CommandWindow(id)=>{
            let live=tx.query_opt("SELECT 1 FROM prekey_offers WHERE id=$1 AND owner_device=$2 AND command_window IS NOT NULL AND expires_at>$3",
                &[id,&actor.device.to_vec(),&auth::now()?]).await.map_err(|_|unavailable())?;
            return live.map(|_|()).ok_or_else(crate::conversations::forbidden)
        },Hint::Scope(scope)|Hint::ChannelKey(scope)|Hint::BotCall{scope,..}|Hint::Signal{scope,..}=>scope};
        let root=channels::lock(&tx,scope,false).await?;
        if matches!(hint,Hint::ChannelKey(_)){
            return channels::require_device(&tx,scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1<<5).await;
        }
        if let Hint::Signal{kind,author,device,..}=hint{
            let live:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM devices d JOIN accounts a ON a.id=d.identity_id WHERE d.id=$1 AND d.identity_id=$2 AND d.active AND a.active)",&[device,author]).await.map_err(|_|unavailable())?.get(0);
            if !live{return Err(crate::conversations::forbidden())}
            channels::require_device(&tx,scope,&root,author,device,crate::signals::permission(kind)).await?;
            crate::social::pair_lock(&tx,&actor.identity.to_vec(),author,false).await?;
            if crate::social::blocked(&tx,&actor.identity.to_vec(),author).await?{return Err(crate::conversations::forbidden());}
        }
        if crate::reports::sync_summary(&tx,scope,&actor.identity.to_vec(),&actor.device.to_vec()).await?.is_none(){
            channels::require_device(&tx,scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;
        }
        Ok(())
    }.await;
    match result {Ok(())=>Ok(true),Err(Error(StatusCode::FORBIDDEN|StatusCode::GONE,_))=>Ok(false),Err(e)=>Err(e)}
}

pub async fn open(State(config):State<Arc<Config>>,Extension(changes):Extension<Changes>,axum::extract::Query(options):axum::extract::Query<Options>,headers:HeaderMap)
->Result<Sse<impl Stream<Item=Result<Event,Infallible>>>,Error>{
    let mut identities=Vec::new();
    if let Some(presence)=&options.presence {
        if presence.len()>64*57{return Err(auth::invalid())}
        for identity in presence.split(',').filter(|id|!id.is_empty()){
            let identity=pulchra_server::security::parse_id("pid_",identity).map_err(|_|auth::invalid())?.to_vec();
            if !identities.contains(&identity){identities.push(identity);}
        }
        if identities.len()>64{return Err(auth::invalid())}
    }
    let mut conn=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=conn.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    tx.commit().await.map_err(|_|unavailable())?;
    let receiver={
        let mut guard=changes.0.lock().unwrap();
        let listeners=guard.as_mut().ok_or_else(unavailable)?;
        listeners.retain(|_,tx|tx.receiver_count()>0);
        if listeners.len()>=4096{return Err(unavailable());}
        let tx=listeners.entry(actor.device.to_vec()).or_insert_with(||broadcast::channel(64).0);
        if tx.receiver_count()>=4{return Err(unavailable());}
        tx.subscribe()
    };
    {
        let mut interests=changes.1.lock().unwrap();
        for identity in &identities{*interests.entry(identity.clone()).or_default().entry(actor.device.to_vec()).or_default()+=1;}
    }
    let interest=PresenceInterest{changes:changes.clone(),device:actor.device.to_vec(),identities};
    let calls=options.bot_calls==Some(true);
    let keys=options.channel_keys==Some(true);
    let windows=options.command_windows==Some(true);
    let mut pending=if keys{pending_channel_keys(&conn.client,&actor.device).await?}else{Vec::new()};
    if windows{
        let rows=conn.client.query("SELECT id FROM prekey_offers WHERE owner_device=$1 AND expires_at>$2 AND command_window IS NOT NULL ORDER BY id LIMIT 256",
            &[&actor.device.to_vec(),&auth::now()?]).await.map_err(|_|unavailable())?;
        pending.extend(rows.into_iter().map(|row|Hint::CommandWindow(row.get(0))));
    }
    let detailed=options.detailed==Some(true);
    let signals=options.signals==Some(true);
    let stories=options.stories==Some(true);
    let inbox=options.inbox==Some(true);
    let conversations=options.conversations==Some(true);
    let deadline=tokio::time::Instant::now()+Duration::from_secs(3600);
    let events=stream::unfold((true,pending.into_iter(),receiver,config,headers,interest),move |(ready,mut pending,mut rx,config,headers,interest)|async move{
        let value=if ready{"ready".to_owned()}else{loop{
            let hint=match pending.next(){Some(hint)=>hint,None=>tokio::time::timeout_at(deadline,rx.recv()).await.ok()?.ok()?};
            if let Hint::Presence(identity)=&hint{if !interest.identities.contains(identity){continue;}}
            if matches!(&hint,Hint::CommandWindow(_))&&!windows{continue;}
            if matches!(&hint,Hint::BotCall{..})&&!calls{continue;}
            if matches!(&hint,Hint::ChannelKey(_))&&!keys{continue;}
            if matches!(&hint,Hint::Stories)&&!stories{continue;}
            if matches!(&hint,Hint::Inbox)&&!inbox{continue;}
            if matches!(&hint,Hint::Conversations)&&!conversations{continue;}
            if matches!(&hint,Hint::Signal{kind,..} if kind=="viewing") && options.viewing!=Some(true){continue;}
            if matches!(&hint,Hint::Signal{..})&&!signals{continue;}
            // A deleted session cannot pass allowed(). Only send a content-free wakeup.
            if matches!(hint,Hint::SessionEnded){break "session-ended".to_owned()}
            if allowed(&config,&headers,&hint).await.ok()?{
                let (scope,kind)=match hint{Hint::SessionEnded=>return None,Hint::Insights{root,..}=>{let root=pulchra_server::security::human_id("scope_",&root.as_slice().try_into().ok()?);break if detailed{format!("insights/{root}")}else{root}},Hint::Report{root,..}=>break pulchra_server::security::human_id("scope_",&root.as_slice().try_into().ok()?),Hint::Presence(identity)=>break format!("presence/{}",pulchra_server::security::human_id("pid_",&identity.as_slice().try_into().ok()?)),Hint::Conversations=>break "conversations".to_owned(),Hint::AuthorityChanged=>{
                    // A scope-neutral refresh preserves the live subscription and any
                    // queued hints. Every named hint still passes current authorization.
                    if keys{
                        let conn=storage::pooled_connection(&config).await.ok()?;
                        let offers=pending_channel_keys(&conn.client,&actor.device).await.ok()?;
                        pending=offers.into_iter().chain(pending).collect::<Vec<_>>().into_iter();
                    }
                    break "ready".to_owned()
                },Hint::CommandWindow(id)=>break format!("window/{}",pulchra_server::security::human_id("prekey_",&id.as_slice().try_into().ok()?)),Hint::BotCall{root,scope}=>break format!("bot-call/{}/{}",pulchra_server::security::human_id("scope_",&root.as_slice().try_into().ok()?),pulchra_server::security::human_id("scope_",&scope.as_slice().try_into().ok()?)),Hint::ChannelKey(scope)=>break format!("keys/{}",pulchra_server::security::human_id("scope_",&scope.as_slice().try_into().ok()?)),Hint::Stories=>break "stories".to_owned(),Hint::Inbox=>break "inbox".to_owned(),Hint::Scope(scope)=>(scope,None),Hint::Signal{scope,kind,..}=>(scope,Some(kind))};
                let id=pulchra_server::security::human_id("scope_",&scope.as_slice().try_into().ok()?);
                break kind.map_or_else(||id.clone(),|k|format!("signal/{k}/{id}"));
            }
        }};
        Some((Ok(Event::default().data(value)),(false,pending,rx,config,headers,interest)))
    });
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}
