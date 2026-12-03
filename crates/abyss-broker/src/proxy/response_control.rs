//! Runs the selected response plugins in registration order after Agent parsing.

use std::sync::Arc;

use abyss_agent_hook::{AgentResponseParser, ResponseScope, ResponseTurn};
use abyss_mitm::{
    FlowContext, HttpExchange, InspectionFuture, LocalRejection, ResponseInspection,
    WebSocketMessage,
};
use abyss_plugin_protocol::{event::AgentEvent, inspection::AgentResponseContext};
use axum::http::{Request, StatusCode};

use crate::plugin::{InspectionDecision, InspectionError, InspectionPlan, PluginClient};

#[derive(Clone)]
pub(super) struct RequestId(pub(super) String);

pub(super) struct ResponseControl {
    plugins: PluginClient,
    plan: InspectionPlan,
    parser: Arc<AgentResponseParser>,
    scope: ResponseScope,
    turn: ResponseTurn,
    request_id: String,
    related_request_id: Option<String>,
    stream_id: Option<String>,
    flow_id: String,
    method: String,
    path: String,
}

impl ResponseControl {
    pub(super) fn new(
        plugins: PluginClient,
        plan: InspectionPlan,
        parser: Arc<AgentResponseParser>,
        scope: ResponseScope,
        transport: abyss_mitm::ResponseTransport<'_>,
        flow: &FlowContext,
        head: &Request<()>,
    ) -> Self {
        let (stream_id, related_request_id) = match transport {
            abyss_mitm::ResponseTransport::WebSocket { stream_id, body } => (
                stream_id.map(str::to_owned),
                body.and_then(|b| b.extensions().get::<RequestId>())
                    .map(|id| id.0.clone()),
            ),
            _ => (None, None),
        };
        Self {
            stream_id,
            related_request_id,
            plugins,
            plan,
            parser,
            scope,
            turn: ResponseTurn::default(),
            request_id: uuid::Uuid::new_v4().to_string(),
            flow_id: flow.flow_id.to_string(),
            method: head.method().to_string(),
            path: head
                .uri()
                .path_and_query()
                .map_or("/", |target| target.as_str())
                .to_owned(),
        }
    }

    fn reject(
        &self,
        status: StatusCode,
        code: &'static str,
        reason: impl Into<String>,
    ) -> LocalRejection {
        LocalRejection::new(status, code, reason, self.request_id.clone())
    }

    async fn decide(
        &self,
        status: StatusCode,
        events: Box<[AgentEvent]>,
    ) -> Result<(), LocalRejection> {
        let context = Arc::new(AgentResponseContext {
            request_id: self.request_id.clone(),
            flow_id: self.flow_id.clone(),
            method: self.method.clone(),
            path: self.path.clone(),
            status: status.as_u16(),
            events: events.into_vec().into_iter().map(Arc::new).collect(),
            related_request_id: self.related_request_id.clone(),
            stream_id: self.stream_id.clone(),
            harness: self.scope.harness().to_owned(),
        });
        for participant in self.plan.participants() {
            match self.plugins.inspect(participant, context.clone()).await {
                Ok(InspectionDecision::Allow) => {}
                Ok(InspectionDecision::Block(reason)) => {
                    return Err(self.reject(
                        StatusCode::FORBIDDEN,
                        "agent_response_blocked",
                        reason,
                    ));
                }
                Ok(_) => {
                    return Err(self.reject(
                        StatusCode::BAD_GATEWAY,
                        "invalid_response_decision",
                        "Response inspection requires allow or block",
                    ));
                }
                Err(InspectionError::PayloadTooLarge) => {
                    return Err(self.reject(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "inspection_body_too_large",
                        "Response context exceeds the plugin frame limit",
                    ));
                }
                Err(error) => {
                    return Err(self.reject(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "inspection_unavailable",
                        error.to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl ResponseInspection for ResponseControl {
    fn http<'a>(&'a mut self, exchange: &'a HttpExchange) -> InspectionFuture<'a, ()> {
        Box::pin(async move {
            self.related_request_id = exchange
                .request
                .body()
                .extensions()
                .get::<RequestId>()
                .map(|id| id.0.clone());
            if exchange.response.body().decoding_status()
                != abyss_mitm::BodyDecodingStatus::Complete
            {
                return Err(self.reject(
                    StatusCode::BAD_GATEWAY,
                    "invalid_response_body",
                    "Response could not be decoded completely",
                ));
            }
            let events = self
                .parser
                .inspect_http(exchange, &self.scope)
                .map_err(|e| {
                    self.reject(
                        StatusCode::BAD_GATEWAY,
                        "invalid_response_event",
                        e.to_string(),
                    )
                })?;
            self.decide(exchange.response.status(), events).await
        })
    }

    fn websocket<'a>(
        &'a mut self,
        message: &'a WebSocketMessage,
        terminal: bool,
    ) -> InspectionFuture<'a, ()> {
        Box::pin(async move {
            let events = self
                .turn
                .push(&self.parser, &self.scope, message)
                .map_err(|e| {
                    self.reject(
                        StatusCode::BAD_GATEWAY,
                        "invalid_response_event",
                        e.to_string(),
                    )
                })?;
            if terminal {
                self.decide(
                    message.upgrade_response.status(),
                    events.unwrap_or_default(),
                )
                .await?;
            }
            Ok(())
        })
    }
}
