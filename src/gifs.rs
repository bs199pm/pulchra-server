use crate::{
    auth::{self, Error, invalid, unavailable},
    config::Config,
    storage,
};
use axum::{Json, extract::State, http::HeaderMap};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

pub struct Provider {
    client: reqwest::Client,
    key: String,
    slots: tokio::sync::Semaphore,
}

impl Provider {
    pub async fn connect(key: &str) -> Option<Self> {
        if key.is_empty()
            || key.len() > 256
            || !key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return None;
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6))
            .build()
            .ok()?;
        let provider = Self {
            client,
            key: key.into(),
            slots: tokio::sync::Semaphore::new(4),
        };
        provider.fetch("trending", "").await?;
        Some(provider)
    }

    async fn fetch(&self, operation: &str, query: &str) -> Option<Value> {
        let _permit = self.slots.try_acquire().ok()?;
        let mut url = url::Url::parse("https://api.klipy.com/api/v1/").ok()?;
        url.path_segments_mut()
            .ok()?
            .pop_if_empty()
            .extend([self.key.as_str(), "gifs", operation]);
        if operation != "categories" {
            url.query_pairs_mut()
                .append_pair("per_page", "20")
                .append_pair("page", "1");
        }
        if operation == "search" {
            url.query_pairs_mut().append_pair("q", query);
        }
        // Never propagate provider errors (the request URL contains the key).
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if bytes.len() + chunk.len() > 2_000_000 {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        delivery(serde_json::from_slice(&bytes).ok()?, &self.key)
    }
}

// Keep the entire provider envelope, including ordering, duplicate rows,
// tracking fields and media variants. Never return provider error bodies.
fn delivery(body: Value, key: &str) -> Option<Value> {
    if body["result"] == false || body.to_string().contains(key) {
        return None;
    }
    let data = &body["data"];
    if !data.is_array() && !data["data"].is_array() && !data["categories"].is_array() {
        return None;
    }
    Some(json!({"enabled":true, "delivery":body}))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Browse {
    operation: String,
    query: String,
}

pub async fn browse(
    State(config): State<Arc<Config>>,
    headers: HeaderMap,
    Json(input): Json<Browse>,
) -> Result<Json<Value>, Error> {
    let provider = config.gifs.as_ref().ok_or_else(unavailable)?;
    if !matches!(
        input.operation.as_str(),
        "trending" | "categories" | "search"
    ) || input.query.len() > 256
        || (input.operation == "search" && input.query.trim().is_empty())
    {
        return Err(invalid());
    }
    {
        let mut connection = storage::connect_ready(&config)
            .await
            .map_err(|_| unavailable())?;
        let tx = connection
            .client
            .transaction()
            .await
            .map_err(|_| unavailable())?;
        auth::authenticate(&tx, &config, &headers).await?;
        tx.commit().await.map_err(|_| unavailable())?;
    }
    provider
        .fetch(&input.operation, input.query.trim())
        .await
        .map(Json)
        .ok_or_else(unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_delivery_and_rejects_errors_and_key_echoes() {
        let url = "https://static2.klipy.com/cat/md.gif?token=abc%2Fdef&v=2&v=3";
        let mut rows:Vec<_>=(0..45).map(|i|json!({"id":i,"slug":"cat","tracking":{"position":i},"file":{"md":{"gif":{"url":url}}}})).collect();
        rows.insert(1, rows[0].clone());
        rows.insert(2, json!({"id":"new-format","extra":true}));
        let body = json!({"result":true,"data":{"data":rows,"has_next":true},"request_id":"abc"});
        let key = "test-key";
        assert_eq!(delivery(body.clone(), key).unwrap()["delivery"], body);
        assert!(delivery(json!({"result":false,"data":[]}), key).is_none());
        assert!(delivery(json!({"error":"invalid key"}), key).is_none());
        assert!(delivery(json!({"data":[],"debug":key}), key).is_none());
        let categories = json!({"data":{"categories":[{"category":"Cats","extra":1}]}});
        assert_eq!(
            delivery(categories.clone(), key).unwrap()["delivery"],
            categories
        );
    }
}
