//! Credentials scoped to one resource. This type never crosses the operator API.
use super::{Error, json_body, network};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Deserialize, Serialize)]
pub(in crate::connectors) struct Grant {
    #[serde(skip)]
    pub(super) refresh_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub(super) client_id: String,
    pub(super) resource: String,
    pub(super) token_endpoint: String,
    access_token: String,
    refresh_token: Option<String>,
    expires_at: Option<u64>,
}

#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    token_type: String,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Grant {
    pub(in crate::connectors) fn access(&self) -> &str {
        &self.access_token
    }
    pub(in crate::connectors) fn expired(&self) -> bool {
        self.expires_at.is_some_and(|t| t <= now())
    }
    pub(super) async fn exchange(
        client: &Client,
        discovery: &super::discovery::Discovery,
        client_id: String,
        verifier: &str,
        redirect: &str,
        code: &str,
    ) -> Result<Self, Error> {
        let grant = Self {
            refresh_lock: std::sync::Arc::default(),
            client_id,
            resource: discovery.resource.clone(),
            token_endpoint: discovery.issuer.token_endpoint.clone(),
            access_token: String::new(),
            refresh_token: None,
            expires_at: None,
        };
        grant
            .request(
                client,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", redirect),
                    ("code_verifier", verifier),
                ],
            )
            .await
    }
    pub(in crate::connectors) async fn refresh(&self, client: &Client) -> Result<Self, Error> {
        let token = self
            .refresh_token
            .as_deref()
            .ok_or(Error::Invalid("The connector requires authorization again"))?;
        self.request(
            client,
            &[("grant_type", "refresh_token"), ("refresh_token", token)],
        )
        .await
    }
    async fn request(&self, client: &Client, fields: &[(&str, &str)]) -> Result<Self, Error> {
        let mut fields = fields.to_vec();
        fields.extend([
            ("client_id", self.client_id.as_str()),
            ("resource", self.resource.as_str()),
        ]);
        let response = client
            .post(&self.token_endpoint)
            .form(&fields)
            .send()
            .await
            .map_err(network)?;
        let tokens: Tokens = json_body(response).await?;
        if !tokens.token_type.eq_ignore_ascii_case("bearer")
            || tokens.access_token.is_empty()
            || !tokens.access_token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::Invalid(
                "OAuth server returned an unusable access token",
            ));
        }
        Ok(Self {
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token.or_else(|| self.refresh_token.clone()),
            expires_at: tokens.expires_in.map(|t| now().saturating_add(t)),
            ..self.clone()
        })
    }
}
