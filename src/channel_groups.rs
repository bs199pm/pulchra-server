//! Current catalog indices. The ordinary signed stream owns encrypted metadata.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,permissions,
 conversations::{fields,package,forbidden,conflict}};
use pulchra_server::{wire::CborValue as V,security::parse_id};
use std::{collections::BTreeMap,sync::Arc};
use tokio_postgres::Transaction;
use axum::{Json,extract::{State,Path,Query,rejection::QueryRejection},http::HeaderMap};
use serde::Deserialize;
use serde_json::{Value,json};

pub const MANAGE:i64=1<<4;
pub(crate) fn id(value:&V)->Result<Vec<u8>,Error>{match value{V::Bytes(b) if b.len()==16=>Ok(b.clone()),_=>Err(invalid())}}
pub(crate) fn text(bytes:&[u8])->String{format!("cg_{}",bytes.iter().map(|b|format!("{b:02x}")).collect::<String>())}
fn parse(value:&str)->Result<Vec<u8>,Error>{
 let hex=value.strip_prefix("cg_").ok_or_else(invalid)?;
 if hex.len()!=32||!hex.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(invalid())}
 (0..32).step_by(2).map(|i|u8::from_str_radix(&hex[i..i+2],16).map_err(|_|invalid())).collect()
}
fn order(p:&BTreeMap<u64,V>)->Result<Vec<Vec<u8>>,Error>{
 fields(p,1)?;let V::Array(items)=&p[&0] else{return Err(invalid())};if items.len()>1024{return Err(invalid())}
 let ids=items.iter().map(id).collect::<Result<Vec<_>,_>>()?;
 if ids.iter().collect::<std::collections::BTreeSet<_>>().len()!=ids.len(){return Err(invalid())}Ok(ids)
}
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
 if kind=="group.overwrite"{fields(p,5)?;id(&p[&0])?;return channels::validate("channel.overwrite",&p.range(1..).map(|(k,v)|(k-1,v.clone())).collect())}
 if kind=="group.order"{order(p)?;return Ok(())}
 if kind=="group.remove"{if !matches!(p.len(),1|2){return Err(invalid())}fields(p,p.len() as u64)?;if p.get(&1).is_some_and(|v|!matches!(v,V::Bool(_))){return Err(invalid())}}
 else{fields(p,3)?;}id(&p[&0])?;
 if kind=="group.put"{package(&p[&1])?;if !matches!(p[&2],V::Unsigned(n) if n<=10000){return Err(invalid())}}
 Ok(())
}
pub async fn authorize(tx:&Transaction<'_>,scope:&Vec<u8>,root:&Vec<u8>)->Result<(),Error>{
 if scope!=root||tx.query_one("SELECT kind FROM scopes WHERE id=$1",&[scope]).await.map_err(|_|unavailable())?.get::<_,String>(0)!="community"{return Err(forbidden())}Ok(())
}
pub async fn apply(tx:&Transaction<'_>,scope:&Vec<u8>,actor:&Vec<u8>,device:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
 if kind=="group.order"{
  let ids=order(p)?;let mut sorted=ids.clone();sorted.sort();
  let current=tx.query("SELECT id FROM channel_groups WHERE scope_id=$1 AND NOT deleted ORDER BY id",&[scope]).await.map_err(|_|unavailable())?.into_iter().map(|row|row.get::<_,Vec<u8>>(0)).collect::<Vec<_>>();
  if sorted!=current{return Err(conflict())}
  tx.execute("UPDATE channel_groups g SET position=(o.position-1)::integer FROM unnest($2::bytea[]) WITH ORDINALITY AS o(id,position) WHERE g.scope_id=$1 AND g.id=o.id",&[scope,&ids]).await.map_err(|_|unavailable())?;return Ok(())
 }
 let group=id(&p[&0])?;
 if kind=="group.overwrite" {
  if tx.query_opt("SELECT id FROM channel_groups WHERE scope_id=$1 AND id=$2 AND NOT deleted",&[scope,&group]).await.map_err(|_|unavailable())?.is_none(){return Err(conflict())}
  let subject=crate::conversations::fixed(&p[&2])?;
  let kind=crate::conversations::counter(&p[&1])? as i16;
  let allow=crate::conversations::counter(&p[&3])?;let deny=crate::conversations::counter(&p[&4])?;
  let old=tx.query_opt("SELECT allow_bits,deny_bits FROM category_overwrites WHERE scope_id=$1 AND group_id=$2 AND subject_kind=$3 AND subject_id=$4",&[scope,&group,&kind,&subject]).await.map_err(|_|unavailable())?;
  let mask=old.as_ref().map_or(0,|r|r.get::<_,i64>(0)|r.get::<_,i64>(1))|allow|deny;
  let (bits,rank)=permissions::effective(tx,scope,actor).await?;
  channels::check_subject(tx,scope,actor,bits,rank,kind,&subject,mask).await?;
  let children=tx.query("SELECT id FROM scopes WHERE parent_id=$1 AND channel_group_id=$2 AND category_synced AND NOT deleted ORDER BY id LIMIT 10001",&[scope,&group]).await.map_err(|_|unavailable())?;
  if children.len()>10000{return Err(invalid())}
  for child in &children{
   let id:Vec<u8>=child.get(0);
   channels::require_device(tx,&id,scope,actor,device,permissions::VIEW|(1<<21)).await?;
   channels::check_subject(tx,scope,actor,bits,rank,kind,&subject,mask).await?;
  }
  if allow|deny==0{
   tx.execute("DELETE FROM category_overwrites WHERE scope_id=$1 AND group_id=$2 AND subject_kind=$3 AND subject_id=$4",&[scope,&group,&kind,&subject]).await.map_err(|_|unavailable())?;
  }else{
   if old.is_none() && tx.query_one("SELECT count(*) FROM category_overwrites WHERE scope_id=$1 AND group_id=$2",&[scope,&group]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=256{return Err(invalid())}
   tx.execute("INSERT INTO category_overwrites VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(scope_id,group_id,subject_kind,subject_id) DO UPDATE SET allow_bits=$5,deny_bits=$6",&[scope,&group,&kind,&subject,&allow,&deny]).await.map_err(|_|unavailable())?;
  }
  let ids=children.into_iter().map(|r|r.get::<_,Vec<u8>>(0)).collect::<Vec<_>>();
  if allow|deny==0{
   tx.execute("DELETE FROM channel_overwrites WHERE scope_id=ANY($1::bytea[]) AND subject_kind=$2 AND subject_id=$3",&[&ids,&kind,&subject]).await.map_err(|_|unavailable())?;
  }else{
   tx.execute("INSERT INTO channel_overwrites(scope_id,subject_kind,subject_id,allow_bits,deny_bits,pending_view)
      SELECT s.id,$2,$3,$4,$5,s.community_channel_key IS NULL AND $2::smallint=2 AND ($4::bigint & 1)=1
      AND NOT EXISTS(SELECT 1 FROM channel_audience a WHERE a.scope_id=s.id AND a.identity_id=$3)
      FROM scopes s WHERE s.id=ANY($1::bytea[])
      ON CONFLICT(scope_id,subject_kind,subject_id) DO UPDATE SET allow_bits=$4,deny_bits=$5,pending_view=excluded.pending_view",
      &[&ids,&kind,&subject,&allow,&deny]).await.map_err(|_|unavailable())?;
  }
  if kind==1 && allow&permissions::VIEW==0 && (deny&permissions::VIEW!=0 || old.as_ref().is_some_and(|r|r.get::<_,i64>(0)&permissions::VIEW!=0)){
   // Only the final VIEW grant matters. Keep creators and independent
   // member/role grants, even when the removed role covers many readers.
   tx.execute(concat!("DELETE FROM channel_audience a USING scopes s,role_assignments ra
       WHERE s.id=ANY($1::bytea[]) AND s.community_channel_key IS NULL AND s.kind='community' AND a.scope_id=s.id
       AND ra.scope_id=s.parent_id AND ra.role_id=$2 AND ra.identity_id=a.identity_id
       AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id)
       AND NOT EXISTS(SELECT 1 FROM operation_receipts r WHERE r.scope_id=s.id AND r.sequence=1 AND r.identity_id=a.identity_id)
       AND NOT EXISTS(SELECT 1 FROM channel_overwrites o WHERE o.scope_id=s.id AND o.subject_kind=2 AND o.subject_id=a.identity_id AND (o.allow_bits & 1)=1)
       AND NOT ",channels::implicit_view!("a.identity_id")," AND NOT ",channels::role_view!("a.identity_id")),&[&ids,&subject]).await.map_err(|_|unavailable())?;
  }
  if kind==2 && allow&permissions::VIEW==0 && (deny&permissions::VIEW!=0 || old.as_ref().is_some_and(|r|r.get::<_,i64>(0)&permissions::VIEW!=0)){
   // Remove access immediately. The outstanding device grants keep writes
   // blocked until a surviving reader has applied the signed category change.
   tx.execute(concat!("DELETE FROM channel_audience a USING scopes s
       WHERE s.id=ANY($1::bytea[]) AND s.community_channel_key IS NULL AND a.scope_id=s.id AND a.identity_id=$2
       AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id)
       AND NOT EXISTS(SELECT 1 FROM operation_receipts r WHERE r.scope_id=s.id AND r.sequence=1 AND r.identity_id=$2)
       AND NOT ",channels::implicit_view!("a.identity_id")," AND NOT ",channels::role_view!("$2")),&[&ids,&subject]).await.map_err(|_|unavailable())?;
  }
  return Ok(())
 }
 if kind=="group.remove"{
  if tx.query_opt("SELECT id FROM channel_groups WHERE scope_id=$1 AND id=$2 AND NOT deleted",&[scope,&group]).await.map_err(|_|unavailable())?.is_none(){return Err(conflict())}
  let children=tx.query("SELECT id FROM scopes WHERE parent_id=$1 AND channel_group_id=$2 AND NOT deleted ORDER BY id LIMIT 10001 FOR UPDATE",&[scope,&group]).await.map_err(|_|unavailable())?;
  if children.len()>10000{return Err(invalid())}
  // Parent write lock fences creation and child writes. Authorize all children
  // before any destructive effect; a hidden private child rejects the whole transaction.
  for child in &children{let id:Vec<u8>=child.get(0);channels::require_device(tx,&id,scope,actor,device,permissions::VIEW|MANAGE).await?;}
  if matches!(p.get(&1),Some(V::Bool(true))){for child in children{crate::deletion::community(tx,&child.get::<_,Vec<u8>>(0),0).await?;}}
  else{tx.execute("UPDATE scopes SET channel_group_id=NULL,category_synced=false WHERE parent_id=$1 AND channel_group_id=$2 AND NOT deleted",&[scope,&group]).await.map_err(|_|unavailable())?;}
  tx.execute("UPDATE channel_groups SET deleted=true,sequence=$3 WHERE scope_id=$1 AND id=$2",&[scope,&group,&sequence]).await.map_err(|_|unavailable())?;return Ok(())
 }
 if tx.query_opt("SELECT id FROM channel_groups WHERE scope_id=$1 AND id=$2 AND deleted",&[scope,&group]).await.map_err(|_|unavailable())?.is_some(){return Err(conflict())}

 if tx.query_one("SELECT count(*) FROM channel_groups WHERE scope_id=$1 AND NOT deleted",&[scope]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=1024&&tx.query_opt("SELECT id FROM channel_groups WHERE scope_id=$1 AND id=$2",&[scope,&group]).await.map_err(|_|unavailable())?.is_none(){return Err(Error(axum::http::StatusCode::TOO_MANY_REQUESTS,"group_limit"))}
 let V::Unsigned(position)=p[&2] else{return Err(invalid())};
 tx.execute("INSERT INTO channel_groups(scope_id,id,sequence,position) VALUES($1,$2,$3,$4) ON CONFLICT(scope_id,id) DO UPDATE SET sequence=$3,position=$4",&[scope,&group,&sequence,&(position as i32)]).await.map_err(|_|unavailable())?;Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page{#[serde(default)]after:String}
pub async fn read(State(config):State<Arc<Config>>,headers:HeaderMap,Path(scope):Path<String>,query:Result<Query<Page>,QueryRejection>)->Result<Json<Value>,Error>{
 let Query(page)=query.map_err(|_|invalid())?;let after=if page.after.is_empty(){Vec::new()}else{parse(&page.after)?};
 let scope_id=parse_id("scope_",&scope).map_err(|_|invalid())?.to_vec();
 let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
 let actor=auth::authenticate(&tx,&config,&headers).await?;let root=channels::lock(&tx,&scope_id,false).await?;authorize(&tx,&scope_id,&root).await?;
 channels::require_device(&tx,&scope_id,&root,&actor.identity.to_vec(),&actor.device.to_vec(),permissions::VIEW).await?;
 let revision:i64=tx.query_one("SELECT revision FROM scopes WHERE id=$1",&[&scope_id]).await.map_err(|_|unavailable())?.get(0);
 let (bits,_)=permissions::effective(&tx,&root,&actor.identity.to_vec()).await?;
 let identity=actor.identity.to_vec();
 let device=actor.device.to_vec();
 // For View alone the highest matching stage wins (member, roles, Everyone).
 // Within a stage, an allow wins over a deny, as in channels::effective.
 let rows=tx.query("SELECT g.id,g.sequence,COALESCE((
     SELECT bool_or((o.allow_bits & 1) <> 0) FROM category_overwrites o
     WHERE o.scope_id=g.scope_id AND o.group_id=g.id AND ((o.allow_bits | o.deny_bits) & 1) <> 0
       AND (o.subject_kind=0 OR (o.subject_kind=2 AND o.subject_id=$3) OR
         (o.subject_kind=1 AND EXISTS(SELECT 1 FROM role_assignments a WHERE a.scope_id=g.scope_id
           AND a.identity_id=$3 AND a.role_id=o.subject_id)))
     GROUP BY o.subject_kind ORDER BY o.subject_kind DESC LIMIT 1),TRUE)
   FROM channel_groups g WHERE g.scope_id=$1 AND NOT g.deleted AND g.id>$2 ORDER BY g.id",
   &[&scope_id,&after,&identity]).await.map_err(|_|unavailable())?;
 let mut items=Vec::new();
 let mut next=None;
 for row in rows{
  let group:Vec<u8>=row.get(0);
  if bits&permissions::ADMIN==0 && !row.get::<_,bool>(2){
   // An independent channel can remain visible inside an otherwise hidden category.
   let children=tx.query("SELECT id FROM scopes WHERE parent_id=$1 AND channel_group_id=$2 AND kind='community' AND NOT deleted AND NOT category_synced",&[&scope_id,&group]).await.map_err(|_|unavailable())?;
   let mut visible=false;
   for child in children{
    match channels::require_device(&tx,&child.get(0),&root,&identity,&device,permissions::VIEW).await{
     Ok(())=>{visible=true;break},
     Err(Error(axum::http::StatusCode::FORBIDDEN,_))=>{},
     Err(error)=>return Err(error),
    }
   }
   if !visible{continue}
  }
  if items.len()==128{next=items.last().and_then(|item:&Value|item["id"].as_str()).map(str::to_owned);break}
  items.push(json!({"id":text(&group),"sequence":row.get::<_,i64>(1).to_string()}));
 }
 tx.commit().await.map_err(|_|unavailable())?;Ok(Json(json!({"scopeId":scope,"communityRevision":revision.to_string(),"canManage":bits&MANAGE!=0,"items":items,"next":next})))
}
