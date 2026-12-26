//! Fixed in-flight admission bounds body parsing, verification and database work.
use axum::{extract::Request,middleware::Next,response::{Response,IntoResponse},http::StatusCode,Json};
use std::sync::atomic::{AtomicUsize,AtomicU64,Ordering};
static ACTIVE:AtomicUsize=AtomicUsize::new(0);
static REQUESTS:AtomicU64=AtomicU64::new(0);
static DENIED:AtomicU64=AtomicU64::new(0);
static OVERLOAD:AtomicU64=AtomicU64::new(0);
static FAILURES:AtomicU64=AtomicU64::new(0);
static TOTAL_US:AtomicU64=AtomicU64::new(0);
static MAX_US:AtomicU64=AtomicU64::new(0);
pub fn pressure()->usize {ACTIVE.load(Ordering::Relaxed)}
pub fn snapshot(){eprintln!("{}",serde_json::json!({"event":"request_metrics","requests":REQUESTS.load(Ordering::Relaxed),"authorizationFailures":DENIED.load(Ordering::Relaxed),"overload":OVERLOAD.load(Ordering::Relaxed),"failures":FAILURES.load(Ordering::Relaxed),"totalMicros":TOTAL_US.load(Ordering::Relaxed),"maxMicros":MAX_US.load(Ordering::Relaxed),"inFlight":pressure(),"limit":64}));}
struct Permit;
#[derive(Clone)]
pub(crate) struct Reason(pub &'static str);
static LOG_WINDOW: AtomicU64 = AtomicU64::new(0);
static LOG_COUNT: AtomicU64 = AtomicU64::new(0);
tokio::task_local! {
    static DATABASE: std::cell::Cell<Option<&'static str>>;
}
pub(crate) fn database_failure(reason: &&'static str) {
    let code = match *reason {
        "database connection timed out" => "DATABASE_CONNECTION_TIMEOUT",
        "database unavailable" => "DATABASE_UNAVAILABLE",
        "database pool unavailable" => "DATABASE_POOL_UNAVAILABLE",
        "database session configuration failed" => "DATABASE_SESSION_CONFIGURATION",
        "schema migration required" => "DATABASE_MIGRATION_REQUIRED",
        _ => "DATABASE_SCHEMA_CHECK",
    };
    let _ = DATABASE.try_with(|v| v.set(Some(code)));
}

// Log matched templates only. Concrete paths, query parameters, bodies and
// underlying database/transport exception strings may contain account data.
pub async fn diagnose(request: Request, next: Next) -> Response {
    let started = std::time::Instant::now();
    let route = request.extensions().get::<axum::extract::MatchedPath>().cloned();
    let method = match request.method().as_str() {
        "GET" => "GET", "POST" => "POST", "PUT" => "PUT", "DELETE" => "DELETE", _ => "OTHER"
    };
    let (mut response, database) = DATABASE.scope(std::cell::Cell::new(None), async {
        (next.run(request).await, DATABASE.with(std::cell::Cell::get))
    }).await;
    if response.headers().contains_key("x-pulchra-request-id") { return response; }
    // Issue an opaque reference even for success so observers of the outer
    // transport cannot distinguish encrypted failures by header presence.
    let mut bytes = [0u8;16];
    let id = if getrandom::fill(&mut bytes).is_ok() {
        let id = format!("{:032x}", u128::from_le_bytes(bytes));
        if let Ok(value) = id.parse() { response.headers_mut().insert("x-pulchra-request-id",value); }
        Some(id)
    } else { None };
    let status = response.status().as_u16();
    if status >= 400 {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        if LOG_WINDOW.swap(now.as_secs(), Ordering::Relaxed) != now.as_secs() {
            LOG_COUNT.store(0, Ordering::Relaxed);
        }
        // Keep a burst of invalid requests from filling the diagnostic log.
        if LOG_COUNT.fetch_add(1, Ordering::Relaxed) < 32 {
            let code = match response.extensions().get::<Reason>() {
                Some(Reason("unavailable")) => database.unwrap_or("UNAVAILABLE").to_owned(),
                Some(reason) => reason.0.to_ascii_uppercase(),
                None if status == 504 => "REQUEST_TIMEOUT".to_owned(),
                None if status == 429 => "REQUEST_LIMIT".to_owned(),
                None => format!("HTTP_{status}")
            };
            eprintln!("{}",serde_json::json!({"event":"request_failed","timestampMs":now.as_millis(),
                "requestId":id,"method":method,"route":route.as_ref().map(|r|r.as_str()).unwrap_or("unmatched"),
                "status":status,"code":code,"durationMs":started.elapsed().as_millis(),
                "transient":matches!(status,429|502..=504),"version":env!("CARGO_PKG_VERSION")}));
        }
    }
    response
}
impl Drop for Permit {fn drop(&mut self){ACTIVE.fetch_sub(1,Ordering::Relaxed);}}
pub async fn limit(request:Request,next:Next)->Response {
    REQUESTS.fetch_add(1,Ordering::Relaxed);
    if ACTIVE.fetch_update(Ordering::Relaxed,Ordering::Relaxed,|n|if n<64{Some(n+1)}else{None}).is_err(){OVERLOAD.fetch_add(1,Ordering::Relaxed);return (StatusCode::TOO_MANY_REQUESTS,Json(serde_json::json!({"error":"request_limit"}))).into_response();}
    let _permit=Permit;
    let start=std::time::Instant::now();
    let response=match tokio::time::timeout(std::time::Duration::from_secs(10),next.run(request)).await {
        Ok(response)=>response,
        Err(_)=>(StatusCode::GATEWAY_TIMEOUT,Json(serde_json::json!({"error":"request_timeout","retry":"reuse identical signed operation; acceptance may be uncertain"}))).into_response()
    };
    let micros=start.elapsed().as_micros().min(u64::MAX as u128) as u64;
    TOTAL_US.fetch_add(micros,Ordering::Relaxed);MAX_US.fetch_max(micros,Ordering::Relaxed);
    if matches!(response.status().as_u16(),401|403){DENIED.fetch_add(1,Ordering::Relaxed);}
    if response.status().is_server_error(){FAILURES.fetch_add(1,Ordering::Relaxed);}
    response
}
