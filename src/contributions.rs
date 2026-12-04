use crate::{auth::{self, Error, invalid, unavailable}, config::Config, conversations::fixed, social, storage};
use axum::{Json, extract::{Path, State}, http::{HeaderMap, StatusCode}};
use pulchra_server::{security::{human_id, parse_id}, wire::CborValue as V};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tokio_postgres::Transaction;

// Called under the operation's scope lock, before applying its state change.
// A later authorization or validation failure rolls back the counter as well.
pub async fn record(tx:&Transaction<'_>, scope:&Vec<u8>, root:&Vec<u8>, actor:&Vec<u8>,
                    kind:&str, payload:&BTreeMap<u64,V>, anonymous:bool)->Result<(),Error>{
    let row=tx.query_one("SELECT s.kind, s.followers_only, COALESCE(p.posts_permission,0)::smallint
        FROM scopes s LEFT JOIN social_policies p ON p.identity_id=s.owner_identity WHERE s.id=$1",
        &[scope]).await.map_err(|_|unavailable())?;
    let family:String=row.get(0);
    if !matches!(family.as_str(),"community"|"direct"|"group"|"profile"|"post"){return Ok(())}
    let mut public=!anonymous && (family=="profile" || (family=="post" && !row.get::<_,bool>(1) && row.get::<_,i16>(2)==0));
    let category=match kind {
        "message.append" if family=="post"=>"posts",
        "message.append"|"message.reply"=>"messages",
        "message.react"=>{
            if payload.get(&3)!=Some(&V::Bool(true)){return Ok(())}
            let object=fixed(&payload[&0])?;
            let tag=fixed(&payload[&1])?;
            if tx.query_opt("SELECT 1 FROM reactions WHERE scope_id=$1 AND object_id=$2 AND actor=$3 AND tag=$4 AND active",
                &[scope,&object,actor,&tag]).await.map_err(|_|unavailable())?.is_some(){return Ok(())}
            if public && tx.query_opt("SELECT 1 FROM anonymous_identities WHERE scope_id=$1 AND object_id=$2",
                &[scope,&object]).await.map_err(|_|unavailable())?.is_some(){public=false;}
            "reactions"
        },
        "emoji.put"=>{
            let Some(V::Bytes(entry))=payload.get(&0) else{return Err(invalid())};
            if tx.query_opt("SELECT 1 FROM community_catalog_assets WHERE scope_id=$1 AND kind='emoji' AND id=$2",
                &[scope,entry]).await.map_err(|_|unavailable())?.is_some(){return Ok(())}
            "emojisAdded"
        },
        _=>return Ok(())
    };
    let group=if family=="community"{root.as_slice()}else{&[]};
    if family=="community" && scope!=root && matches!(category,"messages"|"reactions") {
        // Anonymous posts contribute to volume without attributing a person.
        let person=if anonymous {&[][..]}else{actor.as_slice()};
        tx.execute("INSERT INTO insights_interactions(scope_id,day,actor,messages,reactions)
            SELECT $1,(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date,$2,$3,$4
            WHERE NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=$1)
            AND NOT EXISTS(SELECT 1 FROM bot_identities WHERE scope_id=$5 AND identity_id=$6)
            ON CONFLICT(scope_id,day,actor) DO UPDATE SET messages=insights_interactions.messages+EXCLUDED.messages,
                reactions=insights_interactions.reactions+EXCLUDED.reactions",
            &[scope,&person,&i64::from(category=="messages"),&i64::from(category=="reactions"),root,actor]).await.map_err(|_|unavailable())?;
    }
    tx.execute("INSERT INTO profile_contributions VALUES ($1,$2,$3,$4,1)
        ON CONFLICT(identity_id,community_id,public,category) DO UPDATE SET amount=profile_contributions.amount+1",
        &[actor,&group,&public,&category]).await.map_err(|_|unavailable())?;
    Ok(())
}

pub async fn read(State(config):State<Arc<Config>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<Value>,Error>{
    let identity=parse_id("pid_",&id).map_err(|_|invalid())?.to_vec();
    let mut conn=storage::connect_ready(&config).await.map_err(|_|unavailable())?;
    let tx=conn.client.transaction().await.map_err(|_|unavailable())?;
    let viewer=auth::authenticate(&tx,&config,&headers).await?.identity.to_vec();
    let own=identity==viewer;
    if !own {
        social::pair_lock(&tx,&viewer,&identity,false).await?;
        if social::blocked(&tx,&viewer,&identity).await? || tx.query_opt("SELECT 1 FROM profiles p JOIN accounts a ON a.id=p.identity_id
            WHERE p.identity_id=$1 AND p.kind='profile.publish' AND p.listed AND a.active FOR SHARE OF p,a",
            &[&identity]).await.map_err(|_|unavailable())?.is_none(){return Err(Error(StatusCode::NOT_FOUND,"profile_unavailable"))}
    }
    let rows=tx.query("SELECT CASE WHEN $2 AND m.identity_id IS NOT NULL AND NOT s.deleted THEN c.community_id ELSE ''::bytea END AS bucket,
        c.category, sum(c.amount)::bigint FROM profile_contributions c
        LEFT JOIN memberships m ON m.scope_id=c.community_id AND m.identity_id=c.identity_id
        LEFT JOIN scopes s ON s.id=c.community_id
        WHERE c.identity_id=$1 AND ($2 OR c.public) GROUP BY bucket,c.category ORDER BY bucket,c.category",
        &[&identity,&own]).await.map_err(|_|unavailable())?;
    let mut groups=BTreeMap::new();
    for row in rows{
        let group:Vec<u8>=row.get(0);
        let id=if group.is_empty(){String::new()}else{human_id("scope_",&group.try_into().map_err(|_|unavailable())?)};
        let counts=groups.entry(id).or_insert_with(||json!({"messages":0,"reactions":0,"posts":0,"emojisAdded":0}));
        counts[row.get::<_,String>(1)]=json!(row.get::<_,i64>(2));
    }
    let items:Vec<_>=groups.into_iter().map(|(scope_id,counts)|json!({"scopeId":scope_id,"counts":counts})).collect();
    tx.commit().await.map_err(|_|unavailable())?;
    Ok(Json(json!({"visibility":if own{"all"}else{"public"},"items":items})))
}
