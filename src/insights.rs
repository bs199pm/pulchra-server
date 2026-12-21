//! Signed daily snapshots. The body contains channel-key ciphertext only.
use crate::{auth::{self, Error, invalid, unavailable}, channels, config::Config,
    conversations::{conflict, counter, fixed, forbidden}, permissions, storage};
use axum::{extract::{Path, Query, State}, http::HeaderMap, Json};
use base64::{engine::general_purpose::STANDARD, Engine};
use pulchra_server::{security::parse_id, wire::{decode, CborValue as V, DecodeLimits}};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio_postgres::Transaction;
use std::collections::BTreeMap;

async fn channel_root(tx: &Transaction<'_>, scope: &Vec<u8>) -> Result<Vec<u8>, Error> {
    let root = channels::lock(tx, scope, false).await?;
    if root == *scope { return Err(forbidden()); }
    crate::channel_groups::authorize(tx, &root, &root).await?;
    if tx.query_opt("SELECT 1 FROM report_cases WHERE discussion_scope_id=$1", &[scope])
        .await.map_err(|_| unavailable())?.is_some() { return Err(forbidden()); }
    Ok(root)
}

#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Envelope { record:String, ed25519:String, ml_dsa65:String }

pub async fn publish(State(config):State<Arc<Config>>, headers:HeaderMap, Json(input):Json<Envelope>)
    -> Result<Json<Value>,Error> {
    let record=auth::bytes(&input.record,None)?;
    let ed=auth::bytes(&input.ed25519,Some(64))?;
    let ml=auth::bytes(&input.ml_dsa65,Some(3309))?;
    let V::Array(v)=decode(&record,DecodeLimits::bounded(32768)).map_err(|_|invalid())? else{return Err(invalid())};
    if v.len()!=10 || v[0]!=V::Text("pulchra:insights:intervals:v1".into())
        || v[1]!=V::Bytes(auth::network(&config).to_vec()) || v[2]!=V::Text(config.public_origin.clone()) {
        return Err(invalid());
    }
    let scope=fixed(&v[3])?;
    let identity=fixed(&v[4])?;
    let device=fixed(&v[5])?;
    let day=counter(&v[6])?;
    let epoch=counter(&v[7])?;
    let revision=counter(&v[8])?;
    let today=auth::now()?/86400;
    if !(today-1..=today).contains(&day) || revision==0 ||
        !matches!(&v[9], V::Bytes(b) if b.len()==12+1+2*10800+16) {return Err(invalid())}
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    if !actor.scopes.contains(&1) || identity!=actor.identity || device!=actor.device {return Err(forbidden())}
    actor.signing.verify(&record,&ed,&ml).map_err(|_|auth::unauthorized())?;
    let root=channel_root(&tx,&scope).await?;
    channels::require_device(&tx,&scope,&root,&identity,&device,permissions::VIEW).await?;
    if tx.query_opt("SELECT 1 FROM scopes WHERE id=$1 AND key_epoch=$2
        AND NOT EXISTS(SELECT 1 FROM bot_identities WHERE scope_id=$3 AND identity_id=$4)",
        &[&scope,&epoch,&root,&identity]).await.map_err(|_|unavailable())?.is_none(){return Err(forbidden())}
    let stored=tx.execute("INSERT INTO insights_intervals(scope_id,device,day,revision,record,ed_signature,ml_signature,epoch)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(scope_id,device,day,epoch) DO UPDATE SET
        revision=EXCLUDED.revision,record=EXCLUDED.record,ed_signature=EXCLUDED.ed_signature,ml_signature=EXCLUDED.ml_signature
        WHERE insights_intervals.revision<EXCLUDED.revision OR
        (insights_intervals.revision=EXCLUDED.revision AND insights_intervals.record=EXCLUDED.record)",
        &[&scope,&device,&day,&revision,&record,&ed,&ml,&epoch]).await.map_err(|_|unavailable())?;
    if stored!=1{return Err(conflict())}
    // One cleanup per UTC day of collection. 104 days covers the longest
    // dashboard period plus its 14-day retention cohort.
    if tx.execute("UPDATE insights_coverage SET pruned_day=$1 WHERE pruned_day<$1",&[&today])
        .await.map_err(|_|unavailable())?==1 {
        let first=today-103;
        tx.execute("DELETE FROM insights_intervals WHERE day<$1",&[&first]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM insights_interactions WHERE day<date '1970-01-01'+$1::bigint::integer",&[&first]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM insights_membership WHERE occurred_at<to_timestamp($1::bigint*86400)",&[&first]).await.map_err(|_|unavailable())?;
    }
    tx.query_one("SELECT pg_notify('pulchra_insights_change',encode($1::bytea,'hex')||':'||encode($2::bytea,'hex'))",&[&root,&scope]).await.map_err(|_|unavailable())?;
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!({"revision":revision.to_string()})))
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactsPage{part:String,after:i64}

// Mirror deletion::community and its cascading deletes. This estimates reusable
// row space and file bytes, excluding shared pages, indexes and retained
// tombstones. Only the aggregate crosses the community insights boundary.
#[derive(Default)]
struct Storage {
    bytes: Option<i64>,
    payload: Option<Vec<i64>>,
}

async fn community_storage(tx:&mut Transaction<'_>, root:&Vec<u8>, ttl:i64)->Result<Storage,Error>{
    let mut sql=String::from("WITH owned AS (SELECT id FROM scopes WHERE id=$1 OR parent_id=$1),
        cases AS (SELECT id FROM report_cases WHERE root_id=$1)
        , totals AS (SELECT COALESCE(sum(bytes),0)::bigint AS bytes FROM (
        SELECT sum(pg_column_size(metadata)) AS bytes FROM scopes WHERE id IN (SELECT id FROM owned)
        UNION ALL
        SELECT sum(LEAST($2::bigint,b.length-c.chunk_index::bigint*$2)+pg_column_size(c))
        FROM blobs b JOIN blob_chunks c ON c.blob_id=b.id
        WHERE b.scope_id IN (SELECT id FROM owned) AND NOT b.reclaimed
          AND (b.state='committed' OR (b.state='uploading' AND b.created_at>=now()-($3::bigint*interval '1 second')))");
    // Fixed identifiers only. Count a file once whatever its reference count,
    // and only count chunks already accepted for an incomplete upload.
    for (predicate,tables) in [
        ("scope_id IN (SELECT id FROM owned)", &[
            "events","insights_intervals","insights_interactions","object_grants","recipient_packages",
            "history_requests","channel_overwrites","channel_audience","role_assignments","roles",
            "protected_role_metadata","memberships","join_requests","invitations","invite_policies",
            "anonymous_identities","bot_invocations","bot_catalog_keys","bot_definitions","bot_catalogs",
            "bot_catalog_receipts","bot_installations","read_states","state_receipts","forward_sources",
            "post_shares","reaction_events","reactions","object_versions","bot_controls","content_objects",
        ][..]),
        ("scope_id=$1", &["channel_groups","community_catalog_assets","community_rules",
            "community_rules_acceptances","community_listings"][..]),
        ("community=$1", &["community_audit","insights_membership"][..]),
        ("root_id=$1", &["report_cases","report_usage"][..]),
        ("case_id IN (SELECT id FROM cases)", &["report_grants","report_images","report_packets",
            "report_readers","report_receipts","report_sources","case_attachment_hides","case_post_hides",
            "report_capsules","report_restrictions"][..]),
    ] {
        for table in tables {
            sql.push_str(&format!(" UNION ALL SELECT sum(pg_column_size(t)) FROM {table} t WHERE {predicate}"));
        }
    }
    sql.push_str(") AS sizes) ");
    sql.push_str(include_str!("storage_forecast.sql"));
    let chunk=crate::blobs::CHUNK as i64;
    // A large community can exceed the server statement deadline. Roll back
    // only this measurement so the rest of Insights remains available.
    let measurement=tx.transaction().await.map_err(|_|unavailable())?;
    match measurement.query_one(&sql,&[root,&chunk,&ttl]).await {
        Ok(row)=>{
            measurement.commit().await.map_err(|_|unavailable())?;
            Ok(Storage{bytes:row.get(0),payload:row.get(1)})
        }
        Err(error) if error.code()==Some(&tokio_postgres::error::SqlState::QUERY_CANCELED)=>{
            measurement.rollback().await.map_err(|_|unavailable())?;
            Ok(Storage::default())
        }
        Err(_)=>Err(unavailable()),
    }
}

// Bounded daily collection runs even when nobody has opened Insights.
// Share-lock the root against deletion while measuring a single community.
pub async fn sample_storage(config:&Config)->Result<(),Error>{
    let day=auth::now()?/86400;
    let mut connection=storage::connect_ready(config).await.map_err(|_|unavailable())?;
    let candidates=connection.client.query(
        "SELECT id FROM scopes s WHERE parent_id IS NULL AND kind='community' AND NOT deleted
         AND NOT EXISTS (SELECT 1 FROM community_storage_daily d WHERE d.community=s.id AND d.day=$1)
         ORDER BY id LIMIT 8",&[&day]).await.map_err(|_|unavailable())?;
    for row in candidates {
        let root:Vec<u8>=row.get(0);
        let mut tx=connection.client.transaction().await.map_err(|_|unavailable())?;
        if tx.query_opt("SELECT id FROM scopes WHERE id=$1 AND NOT deleted FOR SHARE SKIP LOCKED",
            &[&root]).await.map_err(|_|unavailable())?.is_none(){continue;}
        let sample=community_storage(&mut tx,&root,config.blob_upload_ttl_seconds as i64).await?;
        tx.execute("INSERT INTO community_storage_daily (community,day,bytes,payload_bytes) VALUES ($1,$2,$3,$4)
            ON CONFLICT DO NOTHING",&[&root,&day,&sample.bytes,&sample.payload.as_ref().map(|v|v[0])]).await.map_err(|_|unavailable())?;
        tx.execute("DELETE FROM community_storage_daily WHERE community=$1 AND day<$2",
            &[&root,&(day-89)]).await.map_err(|_|unavailable())?;
        tx.commit().await.map_err(|_|unavailable())?;
    }
    Ok(())
}

pub async fn facts(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>,Query(page):Query<FactsPage>)
    ->Result<Json<Value>,Error>{
    let scope=parse_id("scope_",&id).map_err(|_|invalid())?.to_vec();
    if page.after<0 {return Err(invalid())}
    let mut connection=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let mut tx=connection.client.transaction().await.map_err(|_|unavailable())?;
    let actor=auth::authenticate(&tx,&config,&headers).await?;
    let root=channels::lock(&tx,&scope,false).await?;
    crate::channel_groups::authorize(&tx,&root,&root).await?;
    let channel=(scope!=root).then_some(&scope);
    if channel.is_some() && page.part=="members"{return Err(invalid())}
    let identity=actor.identity.to_vec();
    let device=actor.device.to_vec();
    channels::require_device(&tx,&root,&root,&identity,&device,permissions::VIEW|(1<<36)).await?;
    if channel.is_some(){
        channels::require_device(&tx,&scope,&root,&identity,&device,permissions::VIEW|(1<<36)).await?;
    }
    let first=auth::now()?/86400-if channel.is_some(){13}else{103};
    let mut items=Vec::new();
    let mut next=None;
    let mut visible=BTreeMap::new();
    let (sql,limit)=match page.part.as_str(){
        "members"=>("SELECT ordinal, actor, (extract(epoch from occurred_at)*1000)::bigint, joined FROM insights_membership i
            WHERE community=$1 AND ordinal>$2 AND occurred_at>=to_timestamp($3::bigint*86400)
            AND NOT EXISTS(SELECT 1 FROM bot_identities WHERE scope_id=$1 AND identity_id=i.actor) ORDER BY ordinal LIMIT 129",128),
        "counts"=>("SELECT i.ordinal,i.scope_id,i.actor,(day-date '1970-01-01')::bigint,messages,reactions FROM insights_interactions i
            JOIN scopes s ON s.id=i.scope_id WHERE s.parent_id=$1 AND NOT s.deleted AND i.ordinal>$2
            AND ($4::bytea IS NULL OR i.scope_id=$4) AND day>=date '1970-01-01'+$3::bigint::integer ORDER BY i.ordinal LIMIT 129",128),
        "reports"=>("SELECT i.ordinal,i.scope_id,i.record,i.ed_signature,i.ml_signature,d.certificate,a.root_ed,a.root_ml FROM insights_intervals i
            JOIN scopes s ON s.id=i.scope_id JOIN devices d ON d.id=i.device JOIN signing_identities a ON a.id=d.identity_id
            WHERE s.parent_id=$1 AND NOT s.deleted AND i.ordinal>$2 AND ($4::bytea IS NULL OR i.scope_id=$4) AND day>=$3 ORDER BY i.ordinal LIMIT 5",4),
        _=>return Err(invalid())
    };
    let rows=if page.part=="members"{tx.query(sql,&[&root,&page.after,&first]).await}
        else{tx.query(sql,&[&root,&page.after,&first,&channel]).await}.map_err(|_|unavailable())?;
    for row in rows.iter().take(limit){
        if page.part=="members"{
            items.push(json!([STANDARD.encode(row.get::<_,Vec<u8>>(1)),row.get::<_,i64>(2),row.get::<_,bool>(3)]));
            continue;
        }
        let channel:Vec<u8>=row.get(1);
        if !visible.contains_key(&channel){
            let allowed=match channels::require_device(&tx,&channel,&root,&identity,&device,permissions::VIEW).await{
                Ok(())=>true,Err(Error(axum::http::StatusCode::FORBIDDEN,_))=>false,Err(e)=>return Err(e)
            };
            visible.insert(channel.clone(),allowed);
        }
        if !visible[&channel]{continue}
        let encode=|i:usize| STANDARD.encode(row.get::<_,Vec<u8>>(i));
        if page.part=="counts"{
            items.push(json!([encode(1),encode(2),row.get::<_,i64>(3),row.get::<_,i64>(4),row.get::<_,i64>(5)]));
        }else{
            items.push(json!({"scope":encode(1),"record":encode(2),"ed25519":encode(3),"mlDsa65":encode(4),
                "certificate":encode(5),"rootEd":encode(6),"rootMl":encode(7)}));
        }
    }
    if rows.len()>limit {next=Some(rows[limit-1].get::<_,i64>(0).to_string())}
    let summary=tx.query_one("SELECT (SELECT count(*) FROM memberships m WHERE scope_id=$1
        AND NOT EXISTS(SELECT 1 FROM bot_identities WHERE scope_id=$1 AND identity_id=m.identity_id)),
        GREATEST(start_ms,created_ms),COALESCE(created_ms>=start_ms,false) FROM
        (SELECT (extract(epoch from started_at)*1000)::bigint AS start_ms,
            (SELECT accepted_ms FROM community_audit WHERE community=$1 AND action='community.create'
                ORDER BY ordinal LIMIT 1) AS created_ms FROM insights_coverage) AS coverage",&[&root]).await.map_err(|_|unavailable())?;
    // The members page is community-only. Run once, independent of the
    // activity period and the number of continuations or visible channels.
    let mut storage_history=Vec::new();
    let sample=if page.part=="members" && page.after==0 {
        let today=auth::now()?/86400;
        for row in tx.query("SELECT day,bytes,payload_bytes FROM community_storage_daily
            WHERE community=$1 AND day >= $2 AND day < $3 AND bytes IS NOT NULL ORDER BY day",
            &[&root,&(today-89),&today]).await.map_err(|_|unavailable())? {
            storage_history.push((row.get::<_,i64>(0),row.get::<_,i64>(1),row.get::<_,Option<i64>>(2)));
        }
        community_storage(&mut tx,&root,config.blob_upload_ttl_seconds as i64).await?
    }else{Storage::default()};
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!({"storageHistory":storage_history,"storageBytes":sample.bytes,"storagePayload":sample.payload,"items":items,"next":next,"totalMembers":summary.get::<_,i64>(0),
        "coverageMs":summary.get::<_,i64>(1),"coveredSinceCreation":summary.get::<_,bool>(2)})))
}
