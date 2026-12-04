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
