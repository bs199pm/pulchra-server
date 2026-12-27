//! Rebuild the public OpenMLS tree at the exact admission sequence.
//! No private state is stored here. Clients verify the result against Welcome.
use crate::auth::{Error, invalid, unavailable};
use pulchra_server::wire::{CborValue as V, DecodeLimits, decode};
use futures_util::{TryStreamExt, pin_mut};
use std::collections::BTreeMap;
use tokio_postgres::Transaction;

const MAX_NODES: usize = 32767;
const MAX_BYTES: usize = 32 * 1024 * 1024;

// Size, signed digest, and whether the object carries a fresh group's Welcome and tree.
type Reference = (usize,[u8;32],bool);

fn split_delta(bytes:&[u8])->Result<BTreeMap<u64,V>,Error>{
    let V::Array(mut fields)=decode(bytes,DecodeLimits::bounded(24*1024*1024)).map_err(|_|invalid())? else{return Err(invalid())};
    let Some(V::Map(nodes))=fields.pop() else{return Err(invalid())};
    let [V::Bytes(welcome)]=fields.as_slice() else{return Err(invalid())};
    let Some(V::Unsigned(n))=nodes.get(&0) else{return Err(invalid())};
    if welcome.is_empty() || *n>MAX_NODES as u64 || n%2==0 || nodes.len()!=*n as usize+1 ||
        nodes.iter().skip(1).any(|(pos,node)|pos>n || !matches!(node,V::Bytes(b) if !b.is_empty())){
        return Err(invalid())
    }
    Ok(nodes)
}
fn delta(kind: &str, payload: &BTreeMap<u64,V>) -> Result<Option<(BTreeMap<u64,V>,Option<Reference>)>,Error> {
    let (slot, label, size) = match kind {
        "invite.decide" | "mls.device" if payload.get(&3)==Some(&V::Bool(true)) => (5,"mls-add",6),
        "mls.refresh" => (1,"mls-refresh",3),
        "mls.separate" => (2,"mls-prune",6),
        "channel.overwrite"|"channel.placement"|"mls.prune" if payload.contains_key(&5) => (5,"mls-prune",6),
        "member.remove" | "mls.departure" | "mls.revoke" => (2,"mls-remove",5),
        _ => return Ok(None),
    };
    let Some(V::Bytes(bytes))=payload.get(&slot) else{return Err(invalid())};
    let V::Array(mut package)=decode(bytes,DecodeLimits::bounded(65536)).map_err(|_|invalid())?
        else{return Err(invalid())};
    let relink=kind=="mls.prune" && package.first()==Some(&V::Text("mls-relink".into()));
    if package.len()!=size || (!relink && package[0]!=V::Text(label.into())){return Err(invalid())}
    if label=="mls-prune" && package[3..5].iter().any(|v|!matches!(v,V::Bytes(bytes) if bytes.len()==60)){
        return Err(invalid())
    }
    let Some(V::Map(changes))=package.pop() else{return Err(invalid())};
    if relink{
        if !changes.is_empty()||package[1]!=V::Null||!matches!(&package[2],V::Bytes(b) if b.len()==32){return Err(invalid())}
        return Ok(Some((changes,None)))
    }
    if changes.is_empty() && matches!(kind,"mls.device"|"channel.overwrite"|"mls.prune") && package[2]==V::Bool(true){
        let V::Array(fields)=&package[1] else{return Err(invalid())};
        let [V::Unsigned(size),V::Bytes(hash)]=fields.as_slice() else{return Err(invalid())};
        if !(8193..=25165824).contains(size){return Err(invalid())}
        return Ok(Some((changes,Some((*size as usize,hash.as_slice().try_into().map_err(|_|invalid())?,true)))))
    }
    let Some(V::Unsigned(n))=changes.get(&0) else{return Err(invalid())};
    if *n>MAX_NODES as u64 || n%2==0 || changes.len()<2 ||
        changes.iter().skip(1).any(|(pos,node)|pos>n || !matches!(node,V::Bytes(b) if !b.is_empty())) {
        return Err(invalid())
    }
    let reference=match &package[1] {
        V::Null if label=="mls-prune" && *n==1 && package[2]==V::Null => None,
        V::Bytes(bytes) if !bytes.is_empty() && bytes.len()<=32768 => None,
        V::Array(fields) => {
            let [V::Unsigned(n),V::Bytes(hash)]=fields.as_slice() else{return Err(invalid())};
            if !(1..=25165824).contains(n){return Err(invalid())}
            Some((*n as usize,hash.as_slice().try_into().map_err(|_|invalid())?,false))
        }
        _ => return Err(invalid()),
    };
    Ok(Some((changes,reference)))
}

pub(crate) fn validate(kind:&str, payload:&BTreeMap<u64,V>)->Result<Option<Reference>,Error>{
    Ok(delta(kind,payload)?.and_then(|(_,r)|r))
}

fn file(config:&crate::config::Config,hash:&[u8;32])->Result<std::path::PathBuf,Error>{
    let metadata=std::fs::symlink_metadata(&config.blob_dir).map_err(|_|unavailable())?;
    if !metadata.is_dir() || metadata.file_type().is_symlink(){return Err(unavailable())}
    Ok(config.blob_dir.join(pulchra_server::security::human_id("mls_",hash)))
}

fn matches_ref(bytes:&[u8],(size,hash,_):Reference)->bool{
    bytes.len()==size && pulchra_server::security::digest(&[b"pulchra:mls:commit:v1",bytes])==hash
}

// Only publish after the signed operation and all permission checks succeeded.
// An interrupted write is invisible to readers until its transaction commits.
pub(crate) async fn persist(config:&crate::config::Config,reference:Option<Reference>,encoded:Option<&str>)->Result<(),Error>{
    let (reference,encoded)=match (reference,encoded){
        (None,None)=>return Ok(()),
        (Some(r),Some(s)) if s.len()==r.0.div_ceil(3)*4=>(r,s),
        _=>return Err(invalid()),
    };
    let bytes=crate::auth::bytes(encoded,Some(reference.0))?;
    if !matches_ref(&bytes,reference){return Err(invalid())}
    if reference.2{split_delta(&bytes)?;}
    let path=file(config,&reference.1)?;
    tokio::task::spawn_blocking(move||{
        use std::io::Write;
        let mut out=match std::fs::OpenOptions::new().write(true).create_new(true).open(&path){
            Ok(f)=>f,
            Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{
                let meta=std::fs::symlink_metadata(&path).map_err(|_|unavailable())?;
                if !meta.is_file() || meta.len()>reference.0 as u64{return Err(unavailable())}
                let existing=std::fs::read(&path).map_err(|_|unavailable())?;
                if !bytes.starts_with(&existing){return Err(unavailable())}
                let f=std::fs::OpenOptions::new().write(true).open(path).map_err(|_|unavailable())?;
                if existing==bytes{return f.sync_all().map_err(|_|unavailable())}
                f
            }
            Err(_)=>return Err(unavailable()),
        };
        out.write_all(&bytes).and_then(|_|out.sync_all()).map_err(|_|unavailable())
    }).await.map_err(|_|unavailable())?
}

pub(crate) fn reference(record:&[u8])->Result<Option<Reference>,Error>{
    if !record.windows(4).any(|w|w==b"mls-"){return Ok(None)}
    let V::Array(fields)=decode(record,DecodeLimits::bounded(131072)).map_err(|_|unavailable())? else{return Err(unavailable())};
    let (Some(V::Text(kind)),Some(V::Map(payload)))=(fields.get(7),fields.get(10)) else{return Err(unavailable())};
    validate(kind,payload)
}

pub(crate) async fn load(config:&crate::config::Config,r:Reference)->Result<String,Error>{
    use base64::{Engine,engine::general_purpose::STANDARD};
    Ok(STANDARD.encode(load_bytes(config,r).await?))
}

async fn load_bytes(config:&crate::config::Config,r:Reference)->Result<Vec<u8>,Error>{
    let path=file(config,&r.1)?;
    let meta=tokio::fs::symlink_metadata(&path).await.map_err(|_|unavailable())?;
    if !meta.is_file() || meta.len()!=r.0 as u64{return Err(unavailable())}
    let bytes=tokio::fs::read(path).await.map_err(|_|unavailable())?;
    if !matches_ref(&bytes,r){return Err(unavailable())}
    Ok(bytes)
}

pub(crate) async fn at(config:&crate::config::Config,tx:&Transaction<'_>,scope:&[u8],through:i64,need_tree:bool)->Result<(Vec<u8>,Vec<u8>),Error>{
    let mut links=Vec::new();
    // The byte filter only reduces traffic. Inspect the typed, ordered event
    // and application package before using any node. Stream bounded rows.
    let rows=tx.query_raw("SELECT record FROM events WHERE scope_id=$1 AND sequence<=$2
        AND position(convert_to('mls-','UTF8') IN record)>0 ORDER BY sequence",
        [&scope as &(dyn tokio_postgres::types::ToSql+Sync), &through])
        .await.map_err(|_|unavailable())?;
    pin_mut!(rows);
    let mut nodes:Vec<Vec<u8>>=Vec::new();
    let mut total=0usize;
    while let Some(row)=rows.try_next().await.map_err(|_|unavailable())?{
        let V::Array(event)=decode(row.get::<_,&[u8]>(0),DecodeLimits::bounded(65536))
            .map_err(|_|unavailable())? else{return Err(unavailable())};
        let (Some(V::Text(kind)),Some(V::Map(payload)))=(event.get(7),event.get(10)) else{continue};
        let Some((mut changes,reference))=delta(kind,payload)? else{continue};
        // The two opaque links are authenticated by the receiving host against
        // the current MLS admission and the preceding channel epoch.
        if matches!(kind.as_str(),"channel.overwrite"|"channel.placement"|"mls.prune"|"mls.separate"){
            let Some(V::Bytes(bytes))=payload.get(if kind=="mls.separate"{&2}else{&5}) else{return Err(invalid())};
            let V::Array(fields)=decode(bytes,DecodeLimits::bounded(65536)).map_err(|_|invalid())? else{return Err(invalid())};
            if fields[2]==V::Bool(false){
                if !links.is_empty() || kind=="mls.prune"{return Err(invalid())}
                let history=match (&fields[1],reference){
                    (V::Bytes(bytes),None)=>bytes.clone(),
                    (V::Array(_),Some(r))=>load_bytes(config,r).await?,
                    _=>return Err(invalid()),
                };
                links.extend_from_slice(&(history.len() as u32).to_be_bytes());
                links.extend_from_slice(&history);
            }
            for field in &fields[3..5]{
                let V::Bytes(link)=field else{return Err(invalid())};
                links.extend_from_slice(link);
            }
            if links.len()>MAX_BYTES{return Err(invalid())}
        }
        if need_tree && let Some(r@(_,_,true))=reference{
            changes=split_delta(&load_bytes(config,r).await?)?;
        }
        if changes.is_empty(){nodes.clear();total=0;continue}
        if !need_tree{continue}
        let Some(V::Unsigned(n))=changes.remove(&0) else{return Err(invalid())};
        while nodes.len()>n as usize {
            total-=nodes.pop().ok_or_else(invalid)?.len();
        }
        nodes.resize_with(n as usize,Vec::new);
        for (pos,value) in changes{
            let V::Bytes(node)=value else{return Err(invalid())};
            let slot=&mut nodes[pos as usize-1];
            total=total-slot.len()+node.len();
            if total>MAX_BYTES{return Err(invalid())}
            *slot=node;
        }
    }
    if need_tree && (nodes.is_empty() || nodes.iter().any(Vec::is_empty)){return Err(unavailable())}
    Ok((nodes.concat(),links))
}
