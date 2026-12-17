//! Anonymous, untrusted counters. Never persist request bodies or peer information.
use axum::{Json, extract::rejection::JsonRejection, http::StatusCode};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::{LazyLock, Mutex}};

#[derive(Deserialize, Serialize, Eq, PartialEq, Hash)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Report {
    version: String,
    host_version: String,
    os: String,
    component: String,
    area: String,
    failure: String,
}

fn version(value: &str) -> bool {
    let mut parts = value.split('.');
    (0..3).all(|_| parts.next().is_some_and(|p| {
        p.parse::<u16>().is_ok_and(|n| n.to_string() == p)
    })) && parts.next().is_none()
}

impl Report {
    fn valid(&self) -> bool {
        version(&self.version) && version(&self.host_version)
            && matches!(self.os.as_str(), "win32" | "darwin" | "linux")
            && matches!(self.component.as_str(), "app" | "host")
            && matches!(self.area.as_str(), "account" | "communities" | "messages" | "media"
                | "notifications" | "profiles" | "updates" | "startup" | "runtime" | "other")
            && matches!(self.failure.as_str(), "internal" | "unavailable" | "timeout" | "network"
                | "type" | "range" | "reference" | "crash" | "restart" | "unexpected")
    }
}

static COUNTS: LazyLock<Mutex<HashMap<Report,u32>>> = LazyLock::new(Mutex::default);

pub async fn receive(body: Result<Json<Report>,JsonRejection>) -> StatusCode {
    let Ok(Json(report)) = body else { return StatusCode::BAD_REQUEST };
    if !report.valid() { return StatusCode::BAD_REQUEST }
    let Ok(mut counts) = COUNTS.try_lock() else { return StatusCode::TOO_MANY_REQUESTS };
    if counts.len() >= 256 && !counts.contains_key(&report) { return StatusCode::TOO_MANY_REQUESTS }
    let count = counts.entry(report).or_default();
    *count = count.saturating_add(1);
    StatusCode::NO_CONTENT
}

pub fn flush() {
    let batch = match COUNTS.lock() {
        Ok(mut counts) => std::mem::take(&mut *counts),
        Err(_) => return,
    };
    for (report,count) in batch {
        eprintln!("{}",serde_json::json!({"event":"desktop_error_count","report":report,"count":count}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn only_aggregate_known_fields() {
        let mut value = serde_json::json!({"version":"0.1.53","hostVersion":"0.1.13","os":"darwin",
            "component":"host","area":"messages","failure":"unavailable"});
        for _ in 0..2 {
            assert_eq!(receive(Ok(Json(serde_json::from_value(value.clone()).unwrap()))).await,StatusCode::NO_CONTENT);
        }
        assert_eq!(COUNTS.lock().unwrap().values().copied().collect::<Vec<_>>(),vec![2]);
        for key in ["version","hostVersion","component","os","area","failure","message"] {
            let mut bad=value.clone();
            bad[key]=serde_json::json!("private");
            assert!(!serde_json::from_value::<Report>(bad).is_ok_and(|report|report.valid()));
        }
        value["version"]=serde_json::json!("1.0.0-beta");
        assert!(!serde_json::from_value::<Report>(value).unwrap().valid());
        flush();
        assert!(COUNTS.lock().unwrap().is_empty());
    }
}
