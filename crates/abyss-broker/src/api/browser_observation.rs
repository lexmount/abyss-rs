//! The native host can use a per-process Web-settings credential without sending the admin token.
use super::{AppState, AuthState, authorize_request};
use crate::error::BrokerError;
use abyss_agent_hook::{BrowserEdit, BrowserObservation, HooksConfig};
use abyss_mitm::TlsDecryptionDecision;
use axum::{Json, Router, extract::State, middleware, routing::get};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;
use std::fmt::Write as _;

pub(super) fn routes(auth: &AuthState) -> Router<AppState> {
    let mut mac = Hmac::<Sha256>::new_from_slice(auth.bearer_token.as_bytes())
        .expect("HMAC accepts arbitrary key lengths");
    mac.update(b"abyss.browser-observation.v1");
    let token =
        mac.finalize()
            .into_bytes()
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                write!(&mut out, "{byte:02x}").expect("writing to a String cannot fail");
                out
            });
    Router::new()
        .route("/v1/browser/observation", get(read).patch(edit))
        .route_layer(middleware::from_fn_with_state(
            AuthState {
                bearer_token: token.into(),
            },
            authorize_request,
        ))
}

#[derive(Serialize)]
struct BrowserStatus {
    #[serde(flatten)]
    settings: BrowserObservation,
    tls_ready: bool,
}

fn status(state: &AppState, hooks: &HooksConfig) -> BrowserStatus {
    BrowserStatus {
        settings: hooks.browser_observation(),
        tls_ready: matches!(
            state
                .runtime_config
                .mitm_config()
                .tls_decryption
                .decide(Some("chatgpt.com")),
            TlsDecryptionDecision::Intercept { .. }
        ),
    }
}
async fn read(State(state): State<AppState>) -> Json<BrowserStatus> {
    Json(status(&state, &state.runtime_config.hooks_config()))
}
async fn edit(
    State(state): State<AppState>,
    Json(change): Json<BrowserEdit>,
) -> Result<Json<BrowserStatus>, BrokerError> {
    let hooks = state.runtime_config.edit_browser(change).await?;
    Ok(Json(status(&state, &hooks)))
}
