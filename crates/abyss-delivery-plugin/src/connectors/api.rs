//! Connector management is served only on the delivery plugin's loopback listener.
use super::{ConnectorChange, Connectors, RegistryError, control};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse as _, Response},
    routing::get,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use subtle::ConstantTimeEq as _;

pub fn router(token_path: &Path, endpoint: Option<String>) -> Router {
    let home = std::env::var_os("ABYSS_HOME").map_or_else(
        || {
            token_path
                .parent()
                .expect("control token has parent")
                .to_owned()
        },
        PathBuf::from,
    );
    let registry = control::issue(token_path).and_then(|token| {
        Connectors::open(home.join("connectors/registry.json"), endpoint)
            .map(|registry| (token, Arc::new(registry)))
            .map_err(std::io::Error::other)
    });
    match registry {
        Ok((token, registry)) => Router::new()
            .route("/v1/connectors", get(list).post(change))
            .route_layer(middleware::from_fn_with_state(token, authorize))
            .with_state(registry),
        Err(error) => {
            eprintln!("Connector management unavailable: {error}");
            let unavailable = || async { StatusCode::SERVICE_UNAVAILABLE };
            Router::new().route("/v1/connectors", get(unavailable).post(unavailable))
        }
    }
}

async fn authorize(State(token): State<Arc<str>>, request: Request, next: Next) -> Response {
    if request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|v| bool::from(v.as_bytes().ct_eq(token.as_bytes())))
    {
        next.run(request).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

impl axum::response::IntoResponse for RegistryError {
    fn into_response(self) -> Response {
        match self {
            Self::Invalid(reason) => (StatusCode::BAD_REQUEST, reason).into_response(),
            Self::Busy | Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Self::Io(..) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

async fn list(
    State(registry): State<Arc<Connectors>>,
) -> Result<Json<Box<[super::ConnectorInfo]>>, RegistryError> {
    registry.list().await.map(Json)
}

async fn change(
    State(registry): State<Arc<Connectors>>,
    Json(change): Json<ConnectorChange>,
) -> Result<Json<Box<[super::ConnectorInfo]>>, RegistryError> {
    registry.change(change).await.map(Json)
}
