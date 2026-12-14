//! A one-shot IPv4 loopback redirect for a public native OAuth client.
use super::{Error, discovery::Discovery, https_url, json_body, network, token::Grant};
use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, Url};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, fs, io, net::Ipv4Addr, path::Path, sync::Arc};
use tokio::{net::TcpListener, sync::mpsc};
use uuid::Uuid;

pub(super) struct Login {
    listener: TcpListener,
    discovery: Discovery,
    client_id: String,
    verifier: String,
    state: String,
    path: String,
    address: String,
}

#[derive(Deserialize)]
struct Registration {
    client_id: String,
    token_endpoint_auth_method: Option<String>,
}

async fn register(
    client: &Client,
    discovery: &Discovery,
    redirect: &str,
    directory: &Path,
) -> Result<String, Error> {
    match fs::read(directory.join("oauth-clients.json")) {
        Ok(bytes) => {
            let clients: BTreeMap<String, String> = serde_json::from_slice(&bytes)
                .map_err(|_| Error::Invalid("Invalid OAuth client configuration"))?;
            if let Some(id) = clients
                .get(&discovery.issuer.issuer)
                .filter(|id| !id.is_empty())
            {
                return Ok(id.clone());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::Io("read OAuth client configuration", e)),
    }
    let endpoint = discovery
        .issuer
        .registration_endpoint
        .as_deref()
        .ok_or(Error::Invalid(
            "The authorization server requires a pre-registered Abyss client",
        ))?;
    let registration_request = serde_json::json!({
        "client_name": "Abyss",
        "application_type": "native",
        "redirect_uris": [redirect],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    });
    let response = client
        .post(https_url(endpoint)?)
        .json(&registration_request)
        .send()
        .await
        .map_err(network)?;
    let registration: Registration = json_body(response).await?;
    if registration.client_id.is_empty()
        || registration
            .token_endpoint_auth_method
            .as_deref()
            .is_some_and(|v| v != "none")
    {
        return Err(Error::Invalid(
            "OAuth registration did not return a public client",
        ));
    }
    Ok(registration.client_id)
}

impl Login {
    pub(super) async fn prepare(
        client: &Client,
        discovery: Discovery,
        directory: &Path,
    ) -> Result<(Self, Url), Error> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| Error::Io("open OAuth browser callback", e))?;
        let address = listener
            .local_addr()
            .map_err(|e| Error::Io("read OAuth callback address", e))?
            .to_string();
        // Distinct redirect paths also bind providers that do not support RFC 9207.
        let path = format!(
            "/oauth/callback/{}",
            URL_SAFE_NO_PAD.encode(Sha256::digest(discovery.issuer.issuer.as_bytes()))
        );
        let redirect = format!("http://{address}{path}");
        let client_id = register(client, &discovery, &redirect, directory).await?;
        let state = Uuid::new_v4().simple().to_string();
        let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = https_url(&discovery.issuer.authorization_endpoint)?;
        let params = [
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", &redirect),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("resource", &discovery.resource),
        ];
        if url
            .query_pairs()
            .any(|(key, _)| key == "scope" || params.iter().any(|(reserved, _)| key == *reserved))
        {
            return Err(Error::Invalid("Ambiguous OAuth authorization endpoint"));
        }
        url.query_pairs_mut().extend_pairs(params);
        if let Some(scope) = &discovery.scope {
            url.query_pairs_mut().append_pair("scope", scope);
        }
        Ok((
            Self {
                listener,
                discovery,
                client_id,
                verifier,
                state,
                path,
                address,
            },
            url,
        ))
    }

    pub(super) async fn finish(self, client: &Client) -> Result<Grant, Error> {
        let (send, mut receive) = mpsc::channel(1);
        let redirect = format!("http://{}{}", self.address, self.path);
        let callback = Callback {
            state: self.state,
            host: self.address,
            issuer: self.discovery.issuer.issuer.clone(),
            require_issuer: self
                .discovery
                .issuer
                .authorization_response_iss_parameter_supported,
            send,
        };
        let router = Router::new()
            .route(&self.path, get(return_from_browser))
            .with_state(Arc::new(callback));
        let server = std::future::IntoFuture::into_future(axum::serve(self.listener, router));
        let result =
            match futures_util::future::select(Box::pin(receive.recv()), Box::pin(server)).await {
                futures_util::future::Either::Left((result, _)) => result,
                futures_util::future::Either::Right(_) => {
                    return Err(Error::Unavailable("OAuth browser callback stopped"));
                }
            };
        let code = result
            .flatten()
            .ok_or(Error::Invalid("Authorization was declined"))?;
        Grant::exchange(
            client,
            &self.discovery,
            self.client_id,
            &self.verifier,
            &redirect,
            &code,
        )
        .await
    }
}

struct Callback {
    state: String,
    host: String,
    issuer: String,
    require_issuer: bool,
    send: mpsc::Sender<Option<String>>,
}

#[derive(Deserialize)]
struct Parameters {
    state: String,
    code: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}

async fn return_from_browser(
    State(session): State<Arc<Callback>>,
    headers: HeaderMap,
    Query(params): Query<Parameters>,
) -> (StatusCode, &'static str) {
    if headers.get("host").and_then(|v| v.to_str().ok()) != Some(session.host.as_str())
        || params.state != session.state
        || params
            .iss
            .as_deref()
            .is_some_and(|iss| iss != session.issuer)
        || session.require_issuer && params.iss.is_none()
        || params.code.is_some() == params.error.is_some()
        || params.code.as_deref() == Some("")
    {
        return (StatusCode::BAD_REQUEST, "Invalid authorization response.");
    }
    let denied = params.error.is_some();
    if session.send.try_send(params.code).is_err() {
        return (StatusCode::GONE, "Authorization is no longer pending.");
    }
    (
        StatusCode::OK,
        if denied {
            "Authorization declined. Return to Abyss."
        } else {
            "Authorization received. Return to Abyss."
        },
    )
}
