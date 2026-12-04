use serde::Deserialize;
use std::{net::SocketAddr, path::PathBuf};
use url::Url;

#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaConfig {
    pub bind: SocketAddr,
    pub advertised_address: SocketAddr,
}

// Deliberately no Debug: database credentials must not appear in diagnostics.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub bind: SocketAddr,
    #[serde(default)]
    pub media: Option<MediaConfig>,
    pub public_origin: String,
    pub network_id: String,
    pub blob_dir: PathBuf,
    pub database_url: String,
    #[serde(skip)]
    pub(crate) idle_connections: std::sync::Arc<crate::storage::IdleConnections>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    #[serde(default)]
    pub behind_tls_proxy: bool,
    #[serde(default = "challenge_lifetime")]
    pub challenge_ttl_seconds: u32,
    #[serde(default="blob_quota")]
    pub blob_account_quota_bytes:u64,
    #[serde(default="blob_ttl")]
    pub blob_upload_ttl_seconds:u32,
    #[serde(default="social_limit")]
    pub social_edge_limit:u32,
}

fn social_limit()->u32 {16384}
fn blob_quota()->u64 {16777216}
fn blob_ttl()->u32 {86400}

fn challenge_lifetime() -> u32 { 60 }

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self, &'static str> {
        let file = std::fs::File::open(path).map_err(|_| "configuration file unavailable")?;
        if file.metadata().map_err(|_| "configuration metadata unavailable")?.len() > 64 * 1024 {
            return Err("configuration too large");
        }
        let config: Self = serde_json::from_reader(file).map_err(|_| "invalid configuration schema")?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), &'static str> {
        if !(1..=16384).contains(&self.social_edge_limit){return Err("invalid social edge limit");}
        if self.blob_account_quota_bytes==0||self.blob_account_quota_bytes>1099511627776||!(1..=604800).contains(&self.blob_upload_ttl_seconds){return Err("invalid blob quota/expiry bounds");}
        if !(1..=60).contains(&self.challenge_ttl_seconds) { return Err("challenge lifetime must be 1..60 seconds"); }
        if let Some(media)=&self.media {
            let address=media.advertised_address;
            if address.ip().is_unspecified() || address.ip().is_multicast() || address.port()==0 || address.is_ipv4()!=media.bind.is_ipv4() {
                return Err("invalid advertised WebRTC UDP address");
            }
        }
        let origin = Url::parse(&self.public_origin).map_err(|_| "invalid public origin")?;
        if origin.host_str().is_none() || !origin.username().is_empty()
            || origin.password().is_some() || origin.query().is_some()
            || origin.fragment().is_some() || origin.path() != "/"
        {
            return Err("public origin must contain only scheme, host and optional port");
        }
        let origin_loopback = origin.host_str().is_some_and(|host| {
            host.trim_matches(['[', ']']).parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
        });
        match origin.scheme() {
            "http" if self.allow_loopback_http && self.bind.ip().is_loopback()
                && origin_loopback && !self.behind_tls_proxy => {},
            "https" if self.behind_tls_proxy && self.bind.ip().is_loopback() => {},
            _ => return Err("use explicit loopback HTTP for local tests or a loopback TLS proxy origin"),
        }
        if self.network_id.len() != 64
            || !self.network_id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("network_id must be 32 bytes of lowercase hexadecimal");
        }
        if !self.blob_dir.is_absolute() {
            return Err("blob_dir must be an absolute persistent directory path");
        }
        let database = Url::parse(&self.database_url).map_err(|_| "invalid database URL")?;
        if !matches!(database.scheme(), "postgres" | "postgresql") || database.host_str().is_none() {
            return Err("database URL must select PostgreSQL");
        }
        Ok(())
    }
}
