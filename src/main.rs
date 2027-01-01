mod gifs;
mod update_signature;
mod reports;
mod report_preparations;
mod community_directory;
mod community_appearance;
mod anonymous;
mod bot_interactions;
mod admission;
mod error_reports;
mod bot_commands;
mod bots;
mod sync;
mod change_stream;
mod signals;
mod media_calls;
mod media_transport;
mod read_state;
mod forward_sources;
mod posts;
mod profile_chat;
mod config;
mod storage;
mod auth;
mod conversations;
mod prekeys;
mod permissions;
mod channels;
mod community_rules;
mod community_offences;
mod punishment_templates;
mod report_restrictions;
mod case_removals;
mod community_emojis;
mod community_audit;
mod community_tree;
mod insights;
mod channel_groups;
mod community_members;
mod invites;
mod removal;
mod devices;
mod account_vault;
mod history;
mod ownership;
mod departure;
mod deletion;
mod blobs;
mod lifetimes;
mod profiles;
mod contributions;
mod social;
mod notifications;
mod direct;
mod conversation_requests;
mod objects;
mod interactions;

use axum::{Json, Router, extract::{DefaultBodyLimit, State}, http::StatusCode, routing::{get,post}};
use config::Config;
use serde_json::{Value, json};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    if let Err(message) = run().await {
        eprintln!("pulchra-server: {message}");
        std::process::exit(2);
    }
}

mod route_identity;
async fn run() -> Result<(), &'static str> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.first().is_some_and(|arg| arg == "--verify-update") {
        return update_signature::verify(&arguments[1..]);
    }
    let migration = arguments.first().is_some_and(|arg| arg == "--migrate");
    let maintenance=arguments.first().is_some_and(|arg|arg=="--maintenance");
    let arguments = if migration||maintenance { &arguments[1..] } else { &arguments[..] };
    if arguments.len() != 2 || arguments[0] != "--config" {
        return Err("usage: pulchra-server [--migrate] --config <configuration.json>");
    }
    let mut config = Config::load(std::path::Path::new(&arguments[1]))?;
    if migration {
        storage::migrate(&config).await?;
        println!("schema ready");
        return Ok(());
    }
    if maintenance {
        let reclaimed=blobs::maintain(&config,false).await.map_err(|_|"blob maintenance failed")?;
        println!("{}",json!({"reclaimed":reclaimed,"batchLimit":32}));return Ok(());
    }
    tokio::fs::create_dir_all(&config.blob_dir).await.map_err(|_| "blob directory unavailable")?;
    let listener = tokio::net::TcpListener::bind(config.bind).await.map_err(|_| "listen address unavailable")?;
    let address = listener.local_addr().map_err(|_| "listen address unavailable")?;
    let key_path=std::path::Path::new(&arguments[1]).with_file_name("klipy.key");
    if key_path.exists() {
        if let Ok(key)=std::fs::read_to_string(key_path) {
            config.gifs=gifs::Provider::connect(key.trim()).await.map(Arc::new);
        }
        if config.gifs.is_none(){eprintln!("GIF discovery disabled: KLIPY verification failed");}
    }
    lifetimes::drain(&config).await.map_err(|_|"message expiration unavailable")?;
    let expiry_config=config.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if lifetimes::drain(&expiry_config).await.is_err(){eprintln!("Message expiration will retry");}
        }
    });
    let changes=change_stream::start(config.clone());
    let media=media_transport::Service::start(config.media.as_ref()).await?;
    // Each address forwarding to this running server can answer the same fresh challenge.
    let mut route_secret = [0u8; 32];
    getrandom::fill(&mut route_secret).map_err(|_| "route verification unavailable")?;
    let maintenance_config=config.clone();
    let app = Router::new()
        .route("/v1/route-proof/{nonce}", get(move |axum::extract::Path(nonce): axum::extract::Path<String>| async move {
            use base64::{Engine, engine::general_purpose::STANDARD};
            if nonce.len() != 64 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(StatusCode::BAD_REQUEST);
            }
            let proof = pulchra_server::security::digest(&[b"pulchra:route:v1", nonce.as_bytes(), &route_secret]);
            Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], STANDARD.encode(proof)))
        }))
        .route("/health/live", get(|| async { Json(json!({"status": "live"})) }))
        .route("/health/ready", get(readiness))
        .route("/v1/gifs",post(gifs::browse))
        .route("/v1/capabilities", get(capabilities))
        .route("/v1/error-reports",post(error_reports::receive).layer(DefaultBodyLimit::max(256)))
        .route("/v1/anonymous-identities",post(anonymous::register))
        .route("/v1/reports",post(reports::operation))
        .route("/v1/reports/prepare",post(report_preparations::prepare))
        .route("/v1/scopes/{scope}/report-preparations",get(report_preparations::pending))
        .route("/v1/reports/{case}/events",get(reports::events))
        .route("/v1/scopes/{scope}/reports",get(reports::catalog))
        .route("/v1/auth/challenges",post(auth::challenge))
        .route("/v1/accounts",post(auth::enroll))
        .route("/v1/account/vault/watch",post(account_vault::watch).layer(DefaultBodyLimit::max(1024)))
        .route("/v1/account/vault",post(account_vault::handle).layer(DefaultBodyLimit::max(16*1024*1024)))
        .route("/v1/profiles",post(profiles::update).get(profiles::directory))
        .route("/v1/account/communities",get(community_directory::account_communities))
        .route("/v1/community-directory",post(community_directory::update).get(community_directory::search))
        .route("/v1/community-directory/{scope}",get(community_directory::preview))
        .route("/v1/scopes/{scope}/member-count",get(community_directory::member_count))
        .route("/v1/scopes/{scope}/summary-state",get(community_directory::summary_state))
        .route("/v1/social",post(social::update))
        .route("/v1/social-policy",get(social::policy))
        .route("/v1/scopes/{scope}/direct",get(direct::inspect))
        .route("/v1/social/{id}",get(social::pair))
        .route("/v1/social/{id}/edges",get(social::edges))
        .route("/v1/profiles/{id}",get(profiles::public))
        .route("/v1/profiles/{id}/contributions",get(contributions::read))
        .route("/v1/profiles/{id}/chat",get(profile_chat::lookup))
        .route("/v1/profiles/{id}/posts",get(posts::list))
        .route("/v1/post-feed",post(posts::feed))
        .route("/v1/posts/discard-upload",post(posts::discard_upload))
        .route("/v1/posts/order",post(posts::order))
        .route("/v1/scopes/{scope}/public-post",get(posts::public_copy).post(posts::store_public_copy))
        .route("/v1/scopes/{scope}/post-embed",get(posts::embed))
        .route("/v1/scopes/{scope}/post",get(posts::read))
        .route("/v1/scopes/{scope}/post-view",post(posts::view))
        .route("/v1/forward-sources/{token}",get(forward_sources::resolve))
        .route("/v1/bot-catalogs",post(bot_commands::catalog))
        .route("/v1/scopes/{scope}/bot-calls",get(bot_commands::pending))
        .route("/v1/scopes/{scope}/bot-catalogs",get(bot_commands::list_catalogs))
        .route("/v1/scopes/{scope}/bots/{bot}/catalog",get(bot_commands::get_catalog))
        .route("/v1/scopes/{scope}/bots/{bot}",get(bots::inspect))
        .route("/v1/changes",get(change_stream::open))
        .route("/v1/sync",get(sync::heads))
        .route("/v1/signals/session",get(signals::session))
        .route("/v1/scopes/{scope}/active-call",get(media_calls::active))
        .route("/v1/scopes/{scope}/voice-history/{before}",get(media_calls::history))
        .route("/v1/calls",post(media_calls::operate).layer(DefaultBodyLimit::max(32768)))
        .route("/v1/calls/{call}",get(media_calls::read))
        .route("/v1/calls/{call}/keys",post(media_calls::keys::publish).layer(DefaultBodyLimit::max(524288)))
        .route("/v1/calls/{call}/transport",post(media_transport::offer).layer(DefaultBodyLimit::max(131072)))
        .route("/v1/calls/{call}/key",get(media_calls::keys::read))
        .route("/v1/signals",post(signals::publish))
        .route("/v1/scopes/{scope}/signals",get(signals::list))
        .route("/v1/read-states",post(read_state::update))
        .route("/v1/scopes/{scope}/read-state",get(read_state::get))
        .route("/v1/profiles/{id}/private",get(profiles::private))
        .route("/v1/account/delete",post(deletion::account))
        .route("/v1/sessions",post(auth::session))
        .route("/v1/session",get(auth::current_session))
        .route("/v1/account/profile",get(profiles::own_metadata))
        .route("/v1/devices/revoke",post(devices::revoke))
        .route("/v1/devices",get(devices::list))
        .route("/v1/operations",post(conversations::operation))
        .route("/v1/community-operations",post(conversations::mls_operation).layer(DefaultBodyLimit::max(33*1024*1024)))
        .route("/v1/blobs/{id}",get(blobs::status))
        .route("/v1/blobs/{id}/chunks/{index}",axum::routing::put(blobs::chunk).get(blobs::download))
        .route("/v1/scopes/{scope}/key-package",get(conversations::key_package))
        .route("/v1/scopes/{scope}/events",get(conversations::events))
        .route("/v1/scopes/{scope}/objects/{object}",get(objects::get))
        .route("/v1/scopes/{scope}/objects/{object}/gallery",post(lifetimes::gallery))
        .route("/v1/scopes/{scope}/objects/{object}/reactions",get(interactions::reactions))
        .route("/v1/scopes/{scope}/pins",get(interactions::pins))
        .route("/v1/scopes/{scope}/channels",get(channels::list))
        .route("/v1/scopes/{scope}/capabilities",get(channels::capabilities))
        .route("/v1/scopes/{scope}/cleanup-snapshot",get(channels::cleanup_snapshot))
        .route("/v1/scopes/{scope}/channel-policy",get(channels::policy))
        .route("/v1/scopes/{scope}/posting-mode",get(channels::posting_mode))
        .route("/v1/scopes/{scope}/retention",get(channels::retention))
        .route("/v1/scopes/{scope}/rules",get(community_rules::read))
        .route("/v1/scopes/{scope}/punishment-templates",get(punishment_templates::read).post(punishment_templates::save))
        .route("/v1/template-destination",post(punishment_templates::destination))
        .route("/v1/scopes/{scope}/punishment-template-keys",post(punishment_templates::grant))
        .route("/v1/scopes/{scope}/offences",get(community_offences::read))
        .route("/v1/scopes/{scope}/emojis",get(community_emojis::read))
        .route("/v1/scopes/{scope}/soundbites",get(community_emojis::soundbites))
        .route("/v1/scopes/{scope}/audit",get(community_audit::read))
        .route("/v1/insights/intervals",post(insights::publish).layer(DefaultBodyLimit::max(65536)))
        .route("/v1/scopes/{scope}/insights",get(insights::facts))
        .route("/v1/scopes/{scope}/groups",get(channel_groups::read))
        .route("/v1/scopes/{scope}/members",get(community_members::list))
        .route("/v1/scopes/{scope}/join-requests",get(invites::pending))
        .route("/v1/scopes/{scope}/invite-policy",get(invites::policy))
        .route("/v1/scopes/{scope}/invites",get(invites::catalog))
        .route("/v1/invites/resolve",post(invites::resolve))
        .route("/v1/invites/inspect",post(invites::inspect))
        .route("/v1/invites/artwork",post(community_appearance::publish_artwork))
        .route("/v1/join-requests/withdraw",post(invites::withdraw))
        .route("/v1/join-requests/decision",post(invites::decision))
        .route("/v1/account/notifications",get(notifications::list))
        .route("/v1/scopes/{scope}/key-grants/{sequence}",get(history::fetch))
        .route("/v1/scopes/{scope}/history-work",get(history::work).post(history::advance))
        .route("/v1/scopes/{scope}/ownership",get(ownership::inspect))
        .route("/v1/dm-destinations",post(conversation_requests::publish))
        .route("/v1/dm-destinations/{request}",post(conversation_requests::claim))
        .route("/v1/conversation-requests",get(conversation_requests::list).post(conversation_requests::request))
        .route("/v1/conversation-requests/{request}",post(conversation_requests::ready))
        .route("/v1/community-destinations",post(prekeys::community_destination))
        .route("/v1/community-presentation",post(prekeys::community_presentation))
        .route("/v1/prekeys",post(prekeys::publish).get(prekeys::discover))
        .route("/v1/prekeys/{id}",get(prekeys::fetch))
        .route("/v1/prekeys/{id}/command-window",post(prekeys::window::publish).get(prekeys::window::fetch))
        .fallback(|| async { (StatusCode::NOT_FOUND, Json(json!({"error": "unsupported_route"}))) })
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::Extension(media))
        .layer(axum::Extension(changes.clone()))
        .with_state(Arc::new(config));
    let app = route_identity::attach(app, &maintenance_config.blob_dir)?
        .layer(axum::middleware::from_fn(admission::limit))
        .layer(axum::middleware::from_fn(admission::diagnose));
    tokio::spawn(async {loop{tokio::time::sleep(std::time::Duration::from_secs(5)).await;admission::snapshot();}});
    tokio::spawn(async move {
        loop {
            if insights::sample_storage(&maintenance_config).await.is_err(){eprintln!("Storage sampling will retry");}
            if blobs::maintain(&maintenance_config,true).await.is_err(){eprintln!("Blob maintenance will retry");}
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            error_reports::flush();
        }
    });
    println!("listening {address}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {shutdown().await;changes.close();})
        .await.map_err(|_| "HTTP service stopped unexpectedly")
}

async fn readiness(State(config): State<Arc<Config>>) -> (StatusCode, Json<Value>) {
    let ready = storage::ready(&config).await.is_ok();
    let writable = blob_probe(&config).await;
    (if ready&&writable{StatusCode::OK}else{StatusCode::SERVICE_UNAVAILABLE},Json(json!({
        "status":if ready&&writable{"ready"}else{"unavailable"},
        "database":if ready{"available"}else{"unavailable"},
        "blobStorage":if writable{"writable"}else{"unavailable"},
        "inFlightRequests":admission::pressure(),"requestLimit":64
    })))
}
async fn blob_probe(config:&Config)->bool {
    let mut id=[0u8;16];if getrandom::fill(&mut id).is_err(){return false;}
    let name=id.iter().map(|b|format!("{b:02x}")).collect::<String>();
    let path=config.blob_dir.join(format!(".readiness-{name}"));
    let result=async {
        let file=tokio::fs::OpenOptions::new().write(true).create_new(true).open(&path).await?;
        file.sync_all().await
    }.await;
    let removed=tokio::fs::remove_file(&path).await;
    result.is_ok()&&removed.is_ok()
}

// The package release is assigned after the server executable is qualified.
fn release_version() -> Option<String> {
    let manifest = std::env::current_exe().ok()?.with_file_name("provenance.json");
    let bytes = std::fs::read(manifest).ok()?;
    let metadata: Value = serde_json::from_slice(&bytes).ok()?;
    let version = metadata.get("version")?.as_str()?;
    let mut parts = version.split('.');
    for _ in 0..3 {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    parts.next().is_none().then(|| version.to_owned())
}

async fn capabilities(State(config): State<Arc<Config>>) -> impl axum::response::IntoResponse {
    static RELEASE: std::sync::LazyLock<String> = std::sync::LazyLock::new(||
        release_version().unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned()));
    // Older hosts strictly validate the JSON fields and the wire version.
    let mut result=json!({
        "version": 1, "networkId": config.network_id, "origin": config.public_origin,
        "callControl": {"version":1,"maxDevices":16,"maxRetainedCallsPerScope":8,"leaseSeconds":30,"maxLiveReceipts":64,"keyDistributionAvailable":true,"mediaTransportAvailable":config.media.is_some()},
        "operations": ["account.register","auth.challenge-time","session.create","session.inspect","call.control","call.read","call.keys.publish","call.key.read","conversation.create","key-package.read","prekey.publish","prekey.read","prekeys.list","message.append","events.read","events.watch","signals.watch","inbox.watch","role.put","role.reorder","role.delete","role.assign","role.unassign","role.protected","channel.create","channel.grant","channel.overwrite","channels.list","channels.list-permissions","read-state.head","invite.policy","invite.create","invite.revoke","invite.remove","invite.redeem","invite.decide","join-requests.list","member.remove","member.unban","devices.list","device.revoke","key.grant","key.provision","key-grants.read","history-work.list","history-work.advance","owner.transfer"], "maxRequestBytes": 1024 * 1024, "maxPageSize": 100
    });
    if config.gifs.is_some() {
        result["operations"].as_array_mut().unwrap().extend(["gif.search","gif.trending","gif.categories"].map(Value::from));
    }
    ([("pulchra-server-version", RELEASE.as_str())], Json(result))
}

async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("install termination handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
    }
    #[cfg(windows)]
    {
        let mut interrupt = tokio::signal::windows::ctrl_break().expect("install break handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = interrupt.recv() => {} }
    }
    admission::snapshot();
}
