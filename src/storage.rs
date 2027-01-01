//! Ordered storage foundation. Only cryptographically verified API operations
//! may call append. No network write route exists until identity/device gates do.
//! Row-lock semantics: https://www.postgresql.org/docs/18/explicit-locking.html
use tokio_postgres::types::Type;
use crate::config::Config;

// Scope alias s. A public channel shares the device admission for the entire
// membership interval. The caller must separately check current VIEW rights.
macro_rules! shared_admission {
    ($device:literal) => { $crate::storage::shared_admission!($device,"s.parent_id") };
    ($device:literal,$root:literal) => { concat!("EXISTS(
        SELECT 1 FROM recipient_packages p
        JOIN devices d ON d.id=p.device_id AND d.active
        JOIN memberships m ON m.scope_id=p.scope_id AND m.identity_id=d.identity_id
        WHERE p.scope_id=", $root, " AND p.device_id=", $device, "
        AND p.sequence>=COALESCE(m.admitted_sequence,0))") };
}
pub(crate) use shared_admission;

// Community members advance through ordered MLS commits after admission.
// Report discussions and non-community scopes still require an exact grant.
macro_rules! epoch_package {
    ($device:literal,$epoch:literal) => { concat!("(CASE WHEN s.kind='community' AND s.parent_id IS NULL
        AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id)
        THEN s.key_epoch=", $epoch, " AND ",$crate::storage::shared_admission!($device,"s.id"),"
        ELSE EXISTS(SELECT 1 FROM recipient_packages exact_grant
        WHERE exact_grant.scope_id=s.id AND exact_grant.device_id=", $device, " AND exact_grant.key_epoch=", $epoch, ") END)") };
}
pub(crate) use epoch_package;

// A category denial fences the shared epoch under the parent lock. Only
// the first authorized reader's signed separation may advance the channel.
macro_rules! pending_category {
    () => { "CASE WHEN s.kind='community' AND s.parent_id IS NOT NULL AND s.category_synced
        AND s.community_channel_key IS NOT NULL AND EXISTS(
            SELECT 1 FROM channel_overwrites o WHERE o.scope_id=s.id AND (o.deny_bits & 1)=1)
        THEN s.channel_group_id END" };
}
pub(crate) use pending_category;

// A private MLS admission remains valid across ordered commits. Removing a
// reader deletes only their grant. The caller also checks current VIEW.
macro_rules! private_admission {
    ($device:literal) => { concat!("(s.kind='community' AND s.community_channel_key IS NULL AND s.parent_id IS NOT NULL
        AND NOT EXISTS(SELECT 1 FROM report_cases WHERE discussion_scope_id=s.id)
        AND EXISTS(SELECT 1 FROM recipient_packages grant_row JOIN devices d ON d.id=grant_row.device_id AND d.active
        JOIN channel_audience a ON a.scope_id=grant_row.scope_id AND a.identity_id=d.identity_id
        WHERE grant_row.scope_id=COALESCE(s.mls_source,s.id) AND grant_row.device_id=", $device, "))") };
}
pub(crate) use private_admission;

use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_postgres::{Client, NoTls, Transaction};

const MIGRATIONS: &[&str] = &[include_str!("../migrations/0001_baseline.sql"),include_str!("../migrations/0002_call_started_at.sql"),include_str!("../migrations/0003_conversation_request_events.sql"),include_str!("../migrations/0004_join_request_notifications.sql"),include_str!("../migrations/0005_invite_artwork.sql"),include_str!("../migrations/0006_reset_profile_contributions.sql"),include_str!("../migrations/0007_voice_history.sql"),include_str!("../migrations/0008_dm_request_notifications.sql"),include_str!("../migrations/0009_public_post_copy.sql"),include_str!("../migrations/0010_removal_notifications.sql"),include_str!("../migrations/0011_erase_registration.sql"),include_str!("../migrations/0012_remove_emoji_contributions.sql"),include_str!("../migrations/0013_dm_history.sql"),include_str!("../migrations/0014_community_storage.sql"),include_str!("../migrations/0015_storage_payload.sql"),include_str!("../migrations/0016_message_lifetimes.sql"),include_str!("../migrations/0017_stories.sql"),include_str!("../migrations/0018_story_privacy.sql"),include_str!("../migrations/0019_channel_epochs.sql"),include_str!("../migrations/0020_account_vault.sql"),include_str!("../migrations/0021_device_management.sql"),include_str!("../migrations/0022_approval_device.sql"),include_str!("../migrations/0023_departure_channels.sql"),include_str!("../migrations/0024_direct_account_deletion.sql"),include_str!("../migrations/0025_join_approval_notifications.sql"),include_str!("../migrations/0026_community_presentation.sql"),include_str!("../migrations/0027_channel_bootstrap.sql"),include_str!("../migrations/0028_channel_history.sql"),include_str!("../migrations/0029_channel_mls_source.sql"),include_str!("../migrations/0030_dm_destinations.sql")];
type Result<T> = std::result::Result<T, &'static str>;

pub(crate) struct Connection {
    pub client: Client,
    driver: JoinHandle<()>,
}

impl Drop for Connection {
    fn drop(&mut self) { self.driver.abort(); }
}

// Reuse configured PostgreSQL sessions within this deployment. Transactions
// remain scoped to one request. Dedicated LISTEN and migration connections
// are opened separately and never enter the pool.
pub(crate) type IdleConnections = std::sync::Mutex<Vec<Connection>>;
pub(crate) struct ReadyConnection {
    connection: Option<Connection>,
    idle: std::sync::Arc<IdleConnections>,
}
impl std::ops::Deref for ReadyConnection {
    type Target = Connection;
    fn deref(&self) -> &Connection { self.connection.as_ref().expect("checked out connection") }
}
impl std::ops::DerefMut for ReadyConnection {
    fn deref_mut(&mut self) -> &mut Connection { self.connection.as_mut().expect("checked out connection") }
}
impl Drop for ReadyConnection {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            if !connection.client.is_closed() {
                if let Ok(mut idle) = self.idle.lock() {
                    if idle.len() < 16 { idle.push(connection); }
                }
            }
        }
    }
}

pub(crate) fn settings(config: &Config) -> Result<tokio_postgres::Config> {
    let settings: tokio_postgres::Config = config.database_url.parse().map_err(|_| "invalid database configuration")?;
    // Never silently send credentials without TLS to a remote database. Remote
    // TLS configuration will be an explicit operational feature, not a fallback.
    if settings.get_hosts().len() != 1 || !settings.get_hosts().iter().all(|host|
        matches!(host, tokio_postgres::config::Host::Tcp(value) if value.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()))
    ) {
        return Err("initial database transport requires a literal loopback address");
    }
    Ok(settings)
}

pub(crate) async fn connect(config: &Config) -> Result<Connection> {
    let settings=settings(config)?;
    let (client, connection) = tokio::time::timeout(Duration::from_secs(3), settings.connect(NoTls))
        .await.map_err(|_| "database connection timed out")?
        .map_err(|_| "database unavailable")?;
    let driver = tokio::spawn(async move { let _ = connection.await; });
    let connection = Connection { client, driver };
    connection.client.batch_execute("SET statement_timeout = '3s'; SET lock_timeout = '2s'; SET idle_in_transaction_session_timeout = '5s'")
        .await.map_err(|_| "database session configuration failed")?;
    Ok(connection)
}

fn schema_digest(schema: &str) -> String {
    Sha256::digest(schema.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

fn validate_versions(rows: &[tokio_postgres::Row], config: &Config) -> Result<()> {
    if rows.len() > MIGRATIONS.len() { return Err("unsupported future schema"); }
    static CHECKSUMS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let checksums = CHECKSUMS.get_or_init(|| MIGRATIONS.iter().map(|sql| schema_digest(sql)).collect());
    for (index, row) in rows.iter().enumerate() {
        if row.get::<_,i32>(0) != (index+1) as i32 || row.get::<_,String>(1) != checksums[index]
            || row.get::<_,String>(2) != config.network_id {
            return Err("unsupported schema or deployment network mismatch");
        }
    }
    Ok(())
}

pub(crate) async fn migrate(config: &Config) -> Result<()> {
    let mut connection = connect(config).await?;
    let transaction = connection.client.transaction().await.map_err(|_| "migration transaction failed")?;
    transaction.batch_execute("SELECT pg_advisory_xact_lock(720186014); CREATE TABLE IF NOT EXISTS service_schema (version integer PRIMARY KEY, checksum text NOT NULL, network_id text NOT NULL)")
        .await.map_err(|_| "migration lock failed")?;
    let rows = transaction.query("SELECT version, checksum, network_id FROM service_schema ORDER BY version", &[])
        .await.map_err(|_| "schema inspection failed")?;
    validate_versions(&rows,config)?;
    for (index, migration) in MIGRATIONS.iter().enumerate().skip(rows.len()) {
        transaction.batch_execute(migration).await.map_err(|_| "schema migration failed")?;
        if index+1==10 { backfill_removals(&transaction).await?; }
        transaction.execute("INSERT INTO service_schema VALUES ($1, $2, $3)", &[&((index+1) as i32), &schema_digest(migration), &config.network_id])
            .await.map_err(|_| "schema version write failed")?;
    }
    transaction.commit().await.map_err(|_| "schema commit failed")
}

pub(crate) async fn ready(config: &Config) -> Result<()> {
    let _connection = connect_ready(config).await?;
    Ok(())
}

pub(crate) async fn pooled_connection(config: &Config) -> Result<ReadyConnection> {
    let cached = config.idle_connections.lock().map_err(|_| "database pool unavailable")?.pop();
    let connection = match cached {
        Some(connection) if !connection.client.is_closed() => connection,
        _ => connect(config).await?,
    };
    Ok(ReadyConnection { connection: Some(connection), idle: config.idle_connections.clone() })
}

pub(crate) async fn connect_ready(config: &Config) -> Result<ReadyConnection> {
    check_connection(config).await.inspect_err(crate::admission::database_failure)
}
async fn check_connection(config: &Config) -> Result<ReadyConnection> {
    let connection = pooled_connection(config).await?;
    let rows = connection.client.query_typed("SELECT version, checksum, network_id FROM service_schema ORDER BY version", &[])
        .await.map_err(|_| "schema not initialized")?;
    validate_versions(&rows,config)?;
    if rows.len() != MIGRATIONS.len() { return Err("schema migration required"); }
    Ok(connection)
}

// This storage input is private to the executable. The future API verifier must
// supply it only after signature, certificate, session and revocation checks.
// Test fixtures exercise database mechanics, not authentication or ciphertext.
#[allow(dead_code)]
pub(crate) struct ValidatedAppend {
    pub departure: Option<(i64,Vec<u8>)>,
    pub scope: Vec<u8>, pub identity: Vec<u8>, pub device: Vec<u8>, pub operation: Vec<u8>,
    pub revision: Option<i64>, pub epoch: i64, pub record: Vec<u8>, pub ed: Vec<u8>, pub ml: Vec<u8>,
}

#[derive(Debug, PartialEq)]
pub(crate) struct Receipt { pub sequence: i64, pub revision: i64, pub epoch: i64 }

#[allow(dead_code)]
pub(crate) async fn append(transaction: &Transaction<'_>, input: &ValidatedAppend) -> Result<Receipt> {
    append_checked(transaction,input,None,None,None).await
}
pub(crate) async fn append_checked(transaction:&Transaction<'_>,input:&ValidatedAppend,revocation:Option<&[u8]>,prune:Option<crate::removal::PrivateExit>,separate:Option<&[u8]>)->Result<Receipt>{
    let scope = transaction.query_opt(concat!("SELECT revision, CASE WHEN revision>0 AND mls_source IS NOT NULL THEN (SELECT r.key_epoch FROM scopes r WHERE r.id=s.mls_source) WHEN revision>0 AND community_channel_key IS NOT NULL AND NOT private
        THEN (SELECT r.key_epoch FROM scopes r WHERE r.id=s.parent_id) ELSE key_epoch END,
        CASE WHEN kind='community' AND (parent_id IS NULL OR (community_channel_key IS NOT NULL AND NOT private))
            THEN COALESCE(parent_id,id) END,community_channel_key IS NULL AND kind='community' AND parent_id IS NOT NULL
        ,",pending_category!(),",mls_source FROM scopes s WHERE id=$1 FOR UPDATE"), &[&input.scope])
        .await.map_err(|_| "scope lock failed")?.ok_or("forbidden")?;
    if transaction.query_typed_opt("SELECT m.role FROM memberships m JOIN scopes s ON m.scope_id=COALESCE(s.parent_id,s.id) WHERE s.id=$1 AND m.identity_id=$2",&[(&input.scope,Type::BYTEA),(&input.identity,Type::BYTEA)])
        .await.map_err(|_| "authorization lookup failed")?.is_none()
    {
        return Err("forbidden");
    }
    let mut digest = Sha256::new();
    digest.update(&input.record); digest.update(&input.ed); digest.update(&input.ml);
    let digest = digest.finalize().to_vec();
    if let Some(receipt) = transaction.query_opt(
        "SELECT request_digest, scope_id, sequence, revision, key_epoch FROM operation_receipts WHERE identity_id=$1 AND device_id=$2 AND operation_id=$3",
        &[&input.identity, &input.device, &input.operation]).await.map_err(|_| "receipt lookup failed")?
    {
        if receipt.get::<_, Vec<u8>>(0) != digest || receipt.get::<_, Vec<u8>>(1) != input.scope {
            return Err("operation collision");
        }
        return Ok(Receipt { sequence: receipt.get(2), revision: receipt.get(3), epoch: receipt.get(4) });
    }
    let revision: i64 = scope.get(0); let epoch: i64 = scope.get(1);
    if input.revision.is_some_and(|expected| expected != revision) || epoch != input.epoch { return Err("stale authority"); }
    if scope.get::<_,Option<Vec<u8>>>(4).as_deref()!=separate{return Err("stale authority")}
    if scope.get::<_,bool>(3) {
        let source:Option<Vec<u8>>=scope.get(5);
        if crate::removal::pending_private(transaction,source.as_ref().unwrap_or(&input.scope)).await.map_err(|_|"private departure lookup failed")?!=prune{return Err("stale authority")}
    }else if prune.is_some(){return Err("forbidden")}
    // A signed community leave reserves the very next root event for one
    // remaining device. The root lock serializes contenders. Retries with a
    // committed receipt returned above before inspecting the current head.
    let pending = transaction.query_opt("SELECT o.sequence,a.actor
        FROM scopes s JOIN scopes r ON r.id=COALESCE(s.parent_id,s.id)
        JOIN community_audit a ON a.community=r.id AND a.scope_id=r.id AND a.action='member.leave'
        JOIN operation_receipts o ON o.identity_id=a.actor AND o.operation_id=a.operation_id
            AND o.scope_id=r.id AND o.sequence=r.committed_sequence AND o.key_epoch=r.key_epoch
        WHERE s.id=$1 AND r.kind='community' AND r.key_epoch>1", &[&input.scope])
        .await.map_err(|_| "departure lookup failed")?
        .map(|row|(row.get::<_,i64>(0),row.get::<_,Vec<u8>>(1)));
    if pending != input.departure {return Err("stale authority");}
    if let Some(root)=scope.get::<_,Option<Vec<u8>>>(2) {
        if pending.is_none(){
            let removal=crate::devices::pending_removal(transaction,&root).await.map_err(|_|"revocation lookup failed")?;
            if removal.as_ref().map(|(_,proof)|proof.as_slice())!=revocation{return Err("stale authority")}
            if let Some((target,_))=removal{
                if root!=input.scope || input.operation!=pulchra_server::security::digest(&[b"pulchra:mls:revoke:v1",&root,&target]){return Err("forbidden")}
                transaction.execute("DELETE FROM recipient_packages WHERE scope_id=$1 AND device_id=$2",&[&root,&target]).await.map_err(|_|"device removal failed")?;
                transaction.execute("UPDATE scopes SET key_epoch=key_epoch+1 WHERE id=$1",&[&root]).await.map_err(|_|"device rotation failed")?;
            }
        }
    }else if revocation.is_some(){return Err("forbidden")}
    let sequence: i64 = transaction.query_one("UPDATE scopes SET committed_sequence=committed_sequence+1 WHERE id=$1 RETURNING committed_sequence", &[&input.scope])
        .await.map_err(|_| "sequence allocation failed")?.get(0);
    transaction.execute("INSERT INTO events VALUES ($1,$2,$3,$4,$5)", &[&input.scope, &sequence, &input.record, &input.ed, &input.ml])
        .await.map_err(|_| "event write failed")?;
    transaction.execute("INSERT INTO operation_receipts VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        &[&input.identity, &input.device, &input.operation, &digest, &input.scope, &sequence, &revision, &epoch])
        .await.map_err(|_| "receipt write failed")?;
    // The caller must commit before exposing this receipt to a network client.
    Ok(Receipt { sequence, revision, epoch })
}

// Older releases recorded the signed removal and its target only in community history.
async fn backfill_removals(tx:&Transaction<'_>)->Result<()> {
    let mut after=0i64;
    loop {
        let rows=tx.query("SELECT a.ordinal,a.target,a.actor,r.device_id,a.operation_id,a.accepted_ms
            FROM community_audit a JOIN operation_receipts r ON r.scope_id=a.scope_id
              AND r.operation_id=a.operation_id AND r.identity_id=a.actor
            JOIN events e ON e.scope_id=r.scope_id AND e.sequence=r.sequence
            WHERE a.action='member.remove' AND a.ordinal>$1 AND e.record IS NOT NULL
            ORDER BY a.ordinal LIMIT 128",&[&after]).await.map_err(|_|"removal history read failed")?;
        if rows.is_empty(){return Ok(())}
        for row in rows {
            after=row.get(0);
            let recipient=pulchra_server::security::parse_id("pid_",row.get(1)).map_err(|_|"invalid removal target")?.to_vec();
            tx.execute("WITH next AS (
                INSERT INTO notification_sequences VALUES($1,1) ON CONFLICT(identity_id)
                DO UPDATE SET sequence=notification_sequences.sequence+1 RETURNING sequence)
                INSERT INTO account_notifications SELECT $1,sequence,$2,$3,$4,'community_removed',$5 FROM next
                WHERE EXISTS(SELECT 1 FROM accounts WHERE id=$1) ON CONFLICT DO NOTHING",
                &[&recipient,&row.get::<_,Vec<u8>>(2),&row.get::<_,Vec<u8>>(3),&row.get::<_,Vec<u8>>(4),&row.get::<_,i64>(5)])
                .await.map_err(|_|"removal notification backfill failed")?;
        }
    }
}
