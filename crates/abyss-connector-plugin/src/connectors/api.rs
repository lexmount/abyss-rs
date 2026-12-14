//! Connector management is served only on the connector plugin's loopback listener.
use super::{ConnectorChange, Connectors, RegistryError};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse as _, Response},
    routing::get,
};
use std::sync::Arc;
use subtle::ConstantTimeEq as _;

pub(super) fn router(token: Arc<str>, registry: Arc<Connectors>) -> Router {
    Router::new()
        .route("/v1/connectors", get(list).post(change))
        .route("/v1/connectors/setup", axum::routing::post(setup))
        .route_layer(middleware::from_fn_with_state(token, authorize))
        .with_state(registry)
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

async fn setup(
    State(registry): State<Arc<Connectors>>,
    Json(change): Json<super::SetupRequest>,
) -> Result<Json<super::SetupReply>, RegistryError> {
    registry.setup(change).await.map(Json)
}
