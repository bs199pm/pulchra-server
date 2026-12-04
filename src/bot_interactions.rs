//! Source/version authority is visible; form content and viewer values stay encrypted.
use crate::{auth::{Error,invalid,unavailable},channels,bot_commands,permissions,conversations::{fixed,counter,fields,forbidden,conflict}};
use pulchra_server::wire::CborValue as V;
use std::collections::{BTreeMap,HashSet};
use tokio_postgres::Transaction;
pub fn validate(p:&BTreeMap<u64,V>)->Result<(),Error>{
 fields(p,3)?;fixed(&p[&0])?;if counter(&p[&1])?==0{return Err(invalid());}
 let V::Array(actions)=&p[&2] else{return Err(invalid());};if actions.is_empty()||actions.len()>32{return Err(invalid());}
 let mut seen=HashSet::new();for action in actions{let V::Array(a)=action else{return Err(invalid());};if a.len()!=2||!seen.insert(fixed(&a[0])?)||counter(&a[1])?&!permissions::ALL!=0{return Err(invalid());}}Ok(())
}
async fn object(tx:&Transaction<'_>,scope:&Vec<u8>,object:&Vec<u8>,revision:i64,bot:&Vec<u8>)->Result<(),Error>{
 let row=tx.query_opt("SELECT o.author,o.revision,o.deleted,b.dismissed_sequence FROM content_objects o LEFT JOIN bot_invocations b ON b.scope_id=o.scope_id WHERE o.scope_id=$1 AND o.object_id=$2",&[scope,object]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
 if row.get::<_,Vec<u8>>(0)!=*bot||row.get::<_,bool>(2)||row.get::<_,Option<i64>>(3).is_some(){return Err(forbidden());}if row.get::<_,i64>(1)!=revision{return Err(conflict());}Ok(())
}
pub async fn controls(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,bot:&Vec<u8>,device:&Vec<u8>,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
 let obj=fixed(&p[&0])?;let revision=counter(&p[&1])?;object(tx,scope,&obj,revision,bot).await?;
 let source=tx.query_opt("SELECT source_scope FROM bot_invocations WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?.map(|r|r.get::<_,Vec<u8>>(0)).unwrap_or_else(||scope.clone());
 let installation=bot_commands::command_gate(tx,&source,root,bot,device,3).await?;
 if tx.query_one("SELECT EXISTS(SELECT 1 FROM bot_controls WHERE scope_id=$1 AND object_id=$2 AND object_revision=$3)",&[scope,&obj,&revision]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(conflict());}
 let V::Array(actions)=&p[&2] else{return Err(invalid());};for action in actions{let V::Array(a)=action else{return Err(invalid());};tx.execute("INSERT INTO bot_controls VALUES($1,$2,$3,$4,$5,$6,$7,$8)",&[scope,&obj,&revision,&fixed(&a[0])?,&counter(&a[1])?,&installation,device,&sequence]).await.map_err(|_|unavailable())?;}Ok(())
}
pub async fn required(tx:&Transaction<'_>,source:&Vec<u8>,root:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,bot:&Vec<u8>,bot_device:&Vec<u8>,installation:&Vec<u8>,p:&BTreeMap<u64,V>)->Result<i64,Error>{
 let scope=fixed(&p[&12])?;let obj=fixed(&p[&13])?;let revision=counter(&p[&14])?;
 if channels::lock(tx,&scope,false).await?!=*root{return Err(forbidden());}
 if &scope!=source{
  let row=tx.query_opt("SELECT source_scope,invoker_id FROM bot_invocations WHERE scope_id=$1",&[&scope]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
  if row.get::<_,Vec<u8>>(0)!=*source||row.get::<_,Vec<u8>>(1)!=*actor{return Err(forbidden());}
 }
 channels::require_device(tx,&scope,root,actor,device,3|(1<<42)).await?;
 object(tx,&scope,&obj,revision,bot).await?;
 let mask=tx.query_opt("SELECT permissions FROM bot_controls WHERE scope_id=$1 AND object_id=$2 AND object_revision=$3 AND action_id=$4 AND installation_id=$5 AND bot_device=$6",&[&scope,&obj,&revision,&fixed(&p[&6])?,installation,bot_device]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get::<_,i64>(0);
 Ok(mask|(1<<42))
}
pub async fn bind(tx:&Transaction<'_>,scope:&Vec<u8>,p:&BTreeMap<u64,V>)->Result<(),Error>{tx.execute("UPDATE bot_invocations SET embed_scope=$2,embed_object=$3,embed_revision=$4 WHERE scope_id=$1",&[scope,&fixed(&p[&12])?,&fixed(&p[&13])?,&counter(&p[&14])?]).await.map_err(|_|unavailable())?;Ok(())}
pub async fn current_source(tx:&Transaction<'_>,scope:&Vec<u8>,bot:&Vec<u8>)->Result<(),Error>{
 let row=tx.query_one("SELECT embed_scope,embed_object,embed_revision FROM bot_invocations WHERE scope_id=$1",&[scope]).await.map_err(|_|unavailable())?;
 if let Some(source)=row.get::<_,Option<Vec<u8>>>(0){channels::lock(tx,&source,false).await?;object(tx,&source,&row.get(1),row.get(2),bot).await?;}Ok(())
}

pub fn validate_update(p:&BTreeMap<u64,V>)->Result<(),Error>{fields(p,if p.contains_key(&4){5}else{4})?;crate::objects::attachment_ids(p.get(&4))?;fixed(&p[&0])?;counter(&p[&1])?;crate::conversations::encrypted_message(&p[&2])?;fixed(&p[&3])?;Ok(())}
pub async fn update(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>,bot:&Vec<u8>,device:&Vec<u8>,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
 let interaction=fixed(&p[&3])?;if channels::lock(tx,&interaction,true).await?!=*root{return Err(forbidden());}
 let row=tx.query_opt("SELECT embed_scope,embed_object,embed_revision,bot_id FROM bot_invocations WHERE scope_id=$1",&[&interaction]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
 if row.get::<_,Option<Vec<u8>>>(0).as_ref()!=Some(scope)||row.get::<_,Option<Vec<u8>>>(1).as_ref()!=Some(&fixed(&p[&0])?)||row.get::<_,Option<i64>>(2)!=Some(counter(&p[&1])?)||row.get::<_,Vec<u8>>(3)!=*bot{return Err(forbidden());}
 bot_commands::private_gate(tx,&interaction,root,bot,Some(device),3).await?;
 bot_commands::reply(tx,&interaction,bot,&fixed(&p[&0])?).await?;
 let mut object_payload:BTreeMap<u64,V>=p.iter().filter(|(key,_)|**key<3).map(|(k,v)|(*k,v.clone())).collect();if let Some(attachments)=p.get(&4){object_payload.insert(3,attachments.clone());}
 crate::objects::apply(tx,scope,root,bot,device,"message.edit",&object_payload,sequence).await
}
