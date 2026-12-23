//! Opaque bounded chunks. Files are flushed before the database publishes them.
use crate::{auth::{self,Error,invalid,unavailable},config::Config,storage,channels,conversations::{fixed,counter,fields,forbidden,conflict,encrypted_message}};
use pulchra_server::{security::{parse_id,digest},wire::CborValue as V};
use axum::{Json,body::Bytes,extract::{State,Path},http::{HeaderMap,StatusCode}};
use serde_json::{Value,json};
use std::{collections::BTreeMap,sync::Arc,path::PathBuf,io::{Read,Write}};
use tokio_postgres::Transaction;
use sha2::{Sha256,Digest};
pub const CHUNK:usize=65536;
//100MiB plaintext plus100 retained1MiB AEAD tags; server sees ciphertext only.
pub const MAX_BLOB_BYTES:i64=100*1024*1024+100*16;
pub const MAX_BLOB_CHUNKS:usize=(MAX_BLOB_BYTES as usize).div_ceil(CHUNK);
pub fn validate(kind:&str,p:&BTreeMap<u64,V>)->Result<(),Error>{
    fixed(p.get(&0).ok_or_else(invalid)?)?;
    if kind=="blob.reserve"{fields(p,if p.get(&3)==Some(&V::Bool(true)){4}else{3})?;let n=counter(&p[&1])?;if !(1..=MAX_BLOB_BYTES).contains(&n){return Err(Error(StatusCode::PAYLOAD_TOO_LARGE,"blob_size"));}fixed(&p[&2])?;}
    else if kind=="blob.cleanup"{fields(p,if p.contains_key(&3){4}else{3})?;if let Some(n)=p.get(&3){if counter(n)?==0{return Err(invalid())}}cleanup_references(&p[&1])?;if counter(&p[&2])?==0{return Err(invalid());}}
    else if kind=="blob.abandon"||kind=="blob.reference"{fields(p,1)?;}
    else if kind=="blob.release"{fields(p,2)?;if counter(&p[&1])?==0{return Err(invalid());}}
    else{fields(p,if p.get(&2)==Some(&V::Bool(true)){3}else{2})?;encrypted_message(&p[&1])?;}Ok(())
}
fn cleanup_references(value:&V)->Result<Vec<i64>,Error>{
 let V::Array(values)=value else{return Err(invalid())};if values.is_empty()||values.len()>128{return Err(invalid())}
 let mut result=Vec::new();for value in values{let n=counter(value)?;if n==0||result.last().is_some_and(|prior|*prior>=n){return Err(invalid())}result.push(n);}Ok(result)
}
fn path(config:&Config,id:&[u8],index:usize,protected:bool)->Result<PathBuf,Error>{
    if protected{return Ok(crate::lifetimes::directory(config)?.join(format!("{}-{index}.chunk",pulchra_server::security::human_id("blob_",id.try_into().map_err(|_|invalid())?))))}
    let meta=std::fs::symlink_metadata(&config.blob_dir).map_err(|_|unavailable())?;
    if !meta.is_dir()||meta.file_type().is_symlink(){return Err(unavailable());}
    let name:String=id.iter().map(|b|format!("{b:02x}")).collect();Ok(config.blob_dir.join(format!("{name}-{index}.chunk")))
}
fn read(path:&PathBuf,expected:usize)->Result<Vec<u8>,Error>{
    let meta=std::fs::symlink_metadata(path).map_err(|_|unavailable())?;
    if !meta.is_file()||meta.file_type().is_symlink()||meta.len()!=expected as u64{return Err(unavailable());}
    let mut bytes=Vec::with_capacity(expected);std::fs::File::open(path).map_err(|_|unavailable())?.take(expected as u64+1).read_to_end(&mut bytes).map_err(|_|unavailable())?;
    if bytes.len()!=expected{return Err(unavailable());}Ok(bytes)
}
pub async fn apply(tx:&Transaction<'_>,config:&Config,scope:&Vec<u8>,device:&Vec<u8>,kind:&str,p:&BTreeMap<u64,V>,sequence:i64)->Result<(),Error>{
    let id=fixed(&p[&0])?;
    if kind=="blob.reserve"{
        let length=counter(&p[&1])?;let hash=fixed(&p[&2])?;
        if tx.execute("INSERT INTO blobs(id,scope_id,owner_device,length,ciphertext_hash) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",&[&id,scope,device,&length,&hash]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
        if p.contains_key(&3){tx.execute("INSERT INTO protected_attachments(blob_id,scope_id) VALUES($1,$2)",&[&id,scope]).await.map_err(|_|unavailable())?;}
        return Ok(());
    }
    let row=tx.query_opt("SELECT length,ciphertext_hash,owner_device,state,EXISTS(SELECT FROM protected_attachments WHERE blob_id=$1) FROM blobs WHERE id=$1 AND scope_id=$2 FOR UPDATE",&[&id,scope]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
    let protected:bool=row.get(4);
    if protected && kind=="blob.reference"{return Err(forbidden())}
    if kind=="blob.cleanup"{
        if row.get::<_,String>(3)!="committed"{return Err(conflict());}
        let references=cleanup_references(&p[&1])?;
        if references.iter().any(|n|*n>=sequence){return Err(invalid());}
        if tx.query_one("SELECT EXISTS(SELECT 1 FROM community_catalog_assets WHERE primary_file=$1 OR secondary_file=$1) OR EXISTS(SELECT 1 FROM scopes WHERE NOT deleted AND (icon_id=$1 OR icon_still_id=$1 OR banner_id=$1 OR banner_still_id=$1))",&[&id]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(conflict());}
        let count=tx.execute("UPDATE blob_references SET active=false WHERE blob_id=$1 AND sequence=ANY($2) AND active",&[&id,&references]).await.map_err(|_|unavailable())?;
        if count!=references.len() as u64{return Err(conflict());}
        tx.execute("UPDATE blobs SET state='deleted',source_sequence=NULL WHERE id=$1 AND NOT EXISTS(SELECT 1 FROM blob_references WHERE blob_id=$1 AND active)",&[&id]).await.map_err(|_|unavailable())?;return Ok(());
    }
    if row.get::<_,Vec<u8>>(2)!=*device{return Err(forbidden());}
    let state:String=row.get(3);
    if kind=="blob.reference"{
        if state!="committed"{return Err(conflict());}
        if tx.query_one("SELECT count(*) FROM blob_references WHERE blob_id=$1 AND active",&[&id]).await.map_err(|_|unavailable())?.get::<_,i64>(0)>=128{return Err(Error(StatusCode::TOO_MANY_REQUESTS,"blob_reference_limit"));}
        tx.execute("INSERT INTO blob_references(blob_id,sequence,device_id) VALUES($1,$2,$3)",&[&id,&sequence,device]).await.map_err(|_|unavailable())?;return Ok(());
    }
    if kind=="blob.release"{
        if tx.query_one("SELECT EXISTS(SELECT 1 FROM community_catalog_assets WHERE primary_file=$1 OR secondary_file=$1) OR EXISTS(SELECT 1 FROM scopes WHERE NOT deleted AND (icon_id=$1 OR icon_still_id=$1 OR banner_id=$1 OR banner_still_id=$1))",&[&id]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Err(conflict());}
        if state!="committed"{return Err(conflict());}
        if tx.execute("UPDATE blob_references SET active=false WHERE blob_id=$1 AND sequence=$2 AND device_id=$3 AND active",&[&id,&counter(&p[&1])?,device]).await.map_err(|_|unavailable())?!=1{return Err(conflict());}
        if tx.query_one("SELECT EXISTS(SELECT 1 FROM blob_references WHERE blob_id=$1 AND active)",&[&id]).await.map_err(|_|unavailable())?.get::<_,bool>(0){return Ok(());}
        tx.execute("UPDATE blobs SET state='deleted',source_sequence=NULL WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;return Ok(());
    }
    if state!="uploading"{return Err(conflict());}
    if kind=="blob.abandon"{tx.execute("UPDATE blobs SET state='deleted' WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;return Ok(());}
    let length=row.get::<_,i64>(0) as usize;let expected:Vec<u8>=row.get(1);let count=length.div_ceil(CHUNK);
    let rows=tx.query("SELECT chunk_index,ciphertext_hash FROM blob_chunks WHERE blob_id=$1 ORDER BY chunk_index LIMIT 1601",&[&id]).await.map_err(|_|unavailable())?;
    if rows.len()!=count{return Err(Error(StatusCode::CONFLICT,"upload_incomplete"));}
    let mut paths=Vec::new();for (i,row) in rows.iter().enumerate(){if row.get::<_,i32>(0)!=i as i32{return Err(unavailable());}paths.push((path(config,&id,i,protected)?,row.get::<_,Vec<u8>>(1)));}
    tokio::task::spawn_blocking(move||{let mut hash=Sha256::new();for (index,(file,chunk_hash)) in paths.iter().enumerate(){let bytes=read(file,(length-index*CHUNK).min(CHUNK))?;if digest(&[&bytes]).as_slice()!=chunk_hash{return Err(unavailable());}hash.update(bytes);}if hash.finalize().as_slice()!=expected{return Err(Error(StatusCode::CONFLICT,"ciphertext_hash_mismatch"));}Ok(())}).await.map_err(|_|unavailable())??;
    if p.contains_key(&2)!=protected{return Err(invalid())}
    tx.execute("UPDATE blobs SET state='committed',source_sequence=$2 WHERE id=$1",&[&id,&sequence]).await.map_err(|_|unavailable())?;
    tx.execute("INSERT INTO blob_references(blob_id,sequence,device_id) VALUES($1,$2,$3)",&[&id,&sequence,device]).await.map_err(|_|unavailable())?;Ok(())
}
pub async fn chunk(State(config):State<Arc<Config>>,headers:HeaderMap,Path((id,index)):Path<(String,String)>,body:Bytes)->Result<StatusCode,Error>{
    let id=parse_id("blob_",&id).map_err(|_|invalid())?.to_vec();let n:usize=index.parse().map_err(|_|invalid())?;if n>=MAX_BLOB_CHUNKS||n.to_string()!=index||body.is_empty()||body.len()>CHUNK{return Err(invalid());}
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;if !actor.scopes.contains(&1){return Err(forbidden());}
    let scope:Vec<u8>=tx.query_opt("SELECT scope_id FROM blobs WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);
    let root=channels::lock(&tx,&scope,false).await?;
    let named_channel_asset:bool=tx.query_one("SELECT anonymous_only AND NOT EXISTS(SELECT 1 FROM anonymous_identities WHERE scope_id=$1 AND object_id=$2) FROM scopes WHERE id=$1",&[&scope,&id]).await.map_err(|_|unavailable())?.get(0);
    let needed=if named_channel_asset {1 | (1<<4)} else {3 | (1<<7)};
    channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),needed).await?;
    let row=tx.query_one("SELECT length,owner_device,state,EXISTS(SELECT FROM protected_attachments WHERE blob_id=$1) FROM blobs WHERE id=$1 FOR UPDATE",&[&id]).await.map_err(|_|unavailable())?;
    if row.get::<_,Vec<u8>>(1)!=actor.device{return Err(forbidden());}if row.get::<_,String>(2)!="uploading"{return Err(conflict());}
    let length=row.get::<_,i64>(0) as usize;if n*CHUNK>=length||body.len()!=(length-n*CHUNK).min(CHUNK){return Err(invalid());}
    let hash=digest(&[&body]).to_vec();let file=path(&config,&id,n,row.get(3))?;let wanted=hash.clone();
    let accepted=tx.query_opt("SELECT ciphertext_hash FROM blob_chunks WHERE blob_id=$1 AND chunk_index=$2",&[&id,&(n as i32)]).await.map_err(|_|unavailable())?;
    if accepted.as_ref().is_some_and(|r|r.get::<_,Vec<u8>>(0)!=hash){return Err(conflict());}
    let orphan=accepted.is_none();
    // Orphan file from an earlier rolled-back commit is accepted only if exact.
    tokio::task::spawn_blocking(move||{match std::fs::OpenOptions::new().write(true).create_new(true).open(&file){
        Ok(mut output)=>{output.write_all(&body).map_err(|_|unavailable())?;output.sync_all().map_err(|_|unavailable())?;},
        Err(error) if error.kind()==std::io::ErrorKind::AlreadyExists=>{
            let meta=std::fs::symlink_metadata(&file).map_err(|_|unavailable())?;
            if !meta.is_file()||meta.file_type().is_symlink(){return Err(unavailable());}
            if orphan&&meta.len()<(body.len() as u64){
                // An unacknowledged partial write has no trusted chunk record.
                // Under the blob row lock the authenticated uploader may repair it.
                let mut output=std::fs::OpenOptions::new().write(true).truncate(true).open(&file).map_err(|_|unavailable())?;
                output.write_all(&body).map_err(|_|unavailable())?;output.sync_all().map_err(|_|unavailable())?;
            }else{
                if digest(&[&read(&file,body.len())?]).as_slice()!=wanted{return Err(conflict());}
                std::fs::OpenOptions::new().write(true).open(&file).map_err(|_|unavailable())?.sync_all().map_err(|_|unavailable())?;
            }
        },
        Err(_)=>return Err(unavailable()),
    }Ok(())}).await.map_err(|_|unavailable())??;
    if let Some(row)=tx.query_opt("SELECT ciphertext_hash FROM blob_chunks WHERE blob_id=$1 AND chunk_index=$2",&[&id,&(n as i32)]).await.map_err(|_|unavailable())?{if row.get::<_,Vec<u8>>(0)!=hash{return Err(conflict());}}
    else{tx.execute("INSERT INTO blob_chunks VALUES($1,$2,$3)",&[&id,&(n as i32),&hash]).await.map_err(|_|unavailable())?;}
    tx.commit().await.map_err(|_|unavailable())?;Ok(StatusCode::CREATED)
}
pub async fn status(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Value>,Error>{
    let id=parse_id("blob_",&id).map_err(|_|invalid())?.to_vec();let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;let scope:Vec<u8>=tx.query_opt("SELECT scope_id FROM blobs WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);
    let root=channels::lock(&tx,&scope,false).await?;channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await?;

    if tx.query_opt("SELECT 1 FROM hidden_content_files WHERE blob_id=$1 LIMIT 1",&[&id]).await.map_err(|_|unavailable())?.is_some(){return Err(forbidden())}
    let row=tx.query_one("SELECT length,state,source_sequence,owner_device FROM blobs WHERE id=$1 FOR SHARE",&[&id]).await.map_err(|_|unavailable())?;
    if row.get::<_,Vec<u8>>(3)!=actor.device{return Err(forbidden());}
    let chunks=tx.query("SELECT chunk_index FROM blob_chunks WHERE blob_id=$1 ORDER BY chunk_index LIMIT 1601",&[&id]).await.map_err(|_|unavailable())?.iter().map(|r|r.get::<_,i32>(0).to_string()).collect::<Vec<_>>();
    let result=json!({"length":row.get::<_,i64>(0).to_string(),"state":row.get::<_,String>(1),"sourceSequence":row.get::<_,Option<i64>>(2).map(|n|n.to_string()),"receivedChunks":chunks});tx.commit().await.map_err(|_|unavailable())?;Ok(Json(result))
}



pub async fn download(State(config):State<Arc<Config>>,headers:HeaderMap,Path((id,index)):Path<(String,String)>)->Result<([(axum::http::HeaderName,&'static str);2],Vec<u8>),Error>{
    let id=parse_id("blob_",&id).map_err(|_|invalid())?.to_vec();let n:usize=index.parse().map_err(|_|invalid())?;if n>=MAX_BLOB_CHUNKS||n.to_string()!=index{return Err(invalid());}
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let scope:Vec<u8>=tx.query_opt("SELECT scope_id FROM blobs WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?.get(0);
    let root=channels::lock(&tx,&scope,false).await?;
    if let Err(error)=channels::require_device(&tx,&scope,&root,&actor.identity.to_vec(),&actor.device.to_vec(),1).await{
        if error.0!=StatusCode::FORBIDDEN{return Err(error)}
        let file=pulchra_server::security::human_id("blob_",id.as_slice().try_into().map_err(|_|invalid())?);
        if !crate::posts::public_copy_ready(&tx,&scope,&actor.identity.to_vec(),Some(&file)).await?{
            // Only the exact image currently selected by the owner of this profile
            // is readable outside the chat. Other files retain scope authorization.
            let row=tx.query_opt("SELECT p.record,p.identity_id FROM scopes s JOIN profiles p ON p.identity_id=s.owner_identity
                JOIN accounts a ON a.id=p.identity_id AND a.active
                JOIN devices d ON d.identity_id=p.identity_id JOIN blobs b ON b.owner_device=d.id AND b.scope_id=s.id
                WHERE s.id=$1 AND s.kind='profile' AND b.id=$2 AND p.listed AND p.kind='profile.publish' FOR SHARE OF p",
                &[&scope,&id]).await.map_err(|_|unavailable())?.ok_or_else(forbidden)?;
            let owner:Vec<u8>=row.get(1);
            if crate::social::blocked(&tx,&actor.identity.to_vec(),&owner).await?{return Err(forbidden())}
            let V::Array(record)=pulchra_server::wire::decode(&row.get::<_,Vec<u8>>(0),pulchra_server::wire::DecodeLimits::bounded(32768)).map_err(|_|invalid())? else{return Err(forbidden())};
            let Some(V::Map(fields))=record.get(9) else{return Err(forbidden())};
            let Some(V::Text(appearance))=fields.get(&4) else{return Err(forbidden())};
            let appearance:Value=serde_json::from_str(appearance).map_err(|_|invalid())?;
            let file=pulchra_server::security::human_id("blob_",id.as_slice().try_into().map_err(|_|invalid())?);
            if ![("profilePicture","imageMediaID"),("profileTheme","pageBackgroundMediaID")].iter().any(|&(section,field)|appearance[section]["publicImage"].is_object()&&appearance[section][field]==file){return Err(forbidden())}
        }
    }
    if tx.query_opt("SELECT 1 FROM hidden_content_files WHERE blob_id=$1 LIMIT 1",&[&id]).await.map_err(|_|unavailable())?.is_some(){return Err(forbidden())}
    if !crate::direct::visible_file(&tx,&scope,&id,crate::direct::history_start(&tx,&scope,&actor.identity.to_vec()).await?).await?{return Err(forbidden())}
    let row=tx.query_one("SELECT length,state,EXISTS(SELECT FROM protected_attachments WHERE blob_id=$1) FROM blobs WHERE id=$1 FOR SHARE",&[&id]).await.map_err(|_|unavailable())?;
    if row.get::<_,String>(1)!="committed"{return Err(Error(StatusCode::CONFLICT,"blob_unavailable"));}
    crate::lifetimes::authorize_chunk(&tx,&id,&actor.identity,&actor.device,&headers).await?;
    let length=row.get::<_,i64>(0) as usize;if n*CHUNK>=length{return Err(invalid());}
    let expected:Vec<u8>=tx.query_opt("SELECT ciphertext_hash FROM blob_chunks WHERE blob_id=$1 AND chunk_index=$2",&[&id,&(n as i32)]).await.map_err(|_|unavailable())?.ok_or_else(unavailable)?.get(0);
    let file=path(&config,&id,n,row.get(2))?;
    let bytes=tokio::task::spawn_blocking(move||{let bytes=read(&file,(length-n*CHUNK).min(CHUNK))?;if digest(&[&bytes]).as_slice()!=expected{return Err(unavailable());}Ok(bytes)}).await.map_err(|_|unavailable())??;
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(([(axum::http::header::CONTENT_TYPE,"application/octet-stream"),(axum::http::header::CACHE_CONTROL,"no-store")],bytes))
}


/// One bounded maintenance batch. Retrying a filesystem/DB interruption is safe:
/// a missing already-removed file is success; quota is released only at commit.
pub async fn maintain(config:&Config,discarded_posts_only:bool)->Result<usize,Error>{
    let mut connection=storage::connect_ready(config).await.map_err(|_|unavailable())?;
    // Reads reject expired stories immediately. Retire their public copies and
    // media references in small batches before the normal blob reclamation pass.
    connection.client.batch_execute("WITH expired AS (
        UPDATE scopes SET deleted=true WHERE id IN (
          SELECT id FROM scopes WHERE is_story AND NOT deleted
            AND story_expires_at_ms<=floor(extract(epoch FROM statement_timestamp())*1000)::bigint
          ORDER BY story_expires_at_ms LIMIT 32 FOR UPDATE SKIP LOCKED
        ) RETURNING id
      ), copies AS (
        UPDATE content_objects SET public_post_copy=NULL,public_post_sequence=NULL WHERE scope_id IN (SELECT id FROM expired)
      ), retired AS (
        UPDATE blobs SET state='deleted',source_sequence=NULL WHERE scope_id IN (SELECT id FROM expired) AND NOT reclaimed RETURNING id
      )
      UPDATE blob_references SET active=false WHERE active AND blob_id IN (SELECT id FROM retired)").await.map_err(|_|unavailable())?;
    let candidates=connection.client.query("SELECT id FROM blobs WHERE NOT reclaimed AND (NOT $2::boolean OR EXISTS(SELECT FROM protected_attachments WHERE blob_id=blobs.id) OR (state='deleted' AND EXISTS(SELECT 1 FROM scopes WHERE scopes.id=blobs.scope_id AND kind='post' AND deleted AND (post_object IS NULL OR is_story)))) AND (state='deleted' OR(state='uploading' AND created_at<now()-($1::bigint*interval '1 second'))) ORDER BY created_at,id LIMIT 32",&[&(config.blob_upload_ttl_seconds as i64),&discarded_posts_only]).await.map_err(|_|unavailable())?;
    let mut count=0;
    for candidate in candidates{
        let id:Vec<u8>=candidate.get(0);let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
        let row=tx.query_opt("SELECT length,EXISTS(SELECT FROM protected_attachments WHERE blob_id=$1) FROM blobs WHERE id=$1 AND NOT reclaimed AND (state='deleted' OR(state='uploading' AND created_at<now()-($2::bigint*interval '1 second'))) FOR UPDATE",&[&id,&(config.blob_upload_ttl_seconds as i64)]).await.map_err(|_|unavailable())?;
        let Some(row)=row else{continue;};
        if tx.query_one("SELECT EXISTS(SELECT 1 FROM blob_references WHERE blob_id=$1 AND active)",&[&id]).await.map_err(|_|unavailable())?.get::<_,bool>(0){continue;}
        let mut paths=Vec::new();for n in 0..(row.get::<_,i64>(0) as usize).div_ceil(CHUNK){paths.push(path(config,&id,n,row.get(1))?);}
        tokio::task::spawn_blocking(move||{for file in paths{match std::fs::symlink_metadata(&file){
            Ok(meta)=>{if !meta.is_file()||meta.file_type().is_symlink(){return Err(unavailable());}std::fs::remove_file(&file).map_err(|_|unavailable())?;},
            Err(error) if error.kind()==std::io::ErrorKind::NotFound=>{},Err(_)=>return Err(unavailable()),
        }}Ok(())}).await.map_err(|_|unavailable())??;
        tx.execute("DELETE FROM blob_chunks WHERE blob_id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.execute("UPDATE blobs SET state='deleted',source_sequence=NULL,reclaimed=true WHERE id=$1",&[&id]).await.map_err(|_|unavailable())?;
        tx.commit().await.map_err(|_|unavailable())?;count+=1;
    }Ok(count)
}
