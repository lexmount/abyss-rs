//! Runs the selected response plugins in registration order after Agent parsing.

use std::sync::Arc;

use abyss_agent_hook::{AgentResponseParser, ResponseTurn};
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
    turn: ResponseTurn,
    request_id: String,
    related_request_id: Option<String>,
    flow_id: String,
    method: String,
    path: String,
}

impl ResponseControl {
    pub(super) fn new(
        plugins: PluginClient,
        plan: InspectionPlan,
        parser: Arc<AgentResponseParser>,
        flow: &FlowContext,
        head: &Request<()>,
    ) -> Self {
        Self {
            related_request_id: None,
            plugins,
            plan,
            parser,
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
        scope: &abyss_agent_hook::ResponseScope,
    ) -> Result<(), LocalRejection> {
        let context = Arc::new(AgentResponseContext {
            request_id: self.request_id.clone(),
            flow_id: self.flow_id.clone(),
            method: self.method.clone(),
            path: self.path.clone(),
            status: status.as_u16(),
            events: events.into_vec().into_iter().map(Arc::new).collect(),
            related_request_id: self.related_request_id.clone(),
            harness: scope.harness().to_owned(),
        });
        if scope.publish() {
            for event in &context.events {
                self.plugins.publish_event(event.clone());
            }
        }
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

    fn correlate(&mut self, body: &abyss_mitm::CapturedBody) {
        if let Some(id) = body.extensions().get::<RequestId>() {
            self.related_request_id.get_or_insert_with(|| id.0.clone());
        }
    }
}

impl ResponseInspection for ResponseControl {
    fn http<'a>(
        &'a mut self,
        exchange: &'a HttpExchange,
    ) -> InspectionFuture<'a, axum::http::Extensions> {
        Box::pin(async move {
            self.correlate(exchange.request.body());
            if exchange.response.body().decoding_status()
                != abyss_mitm::BodyDecodingStatus::Complete
            {
                return Err(self.reject(
                    StatusCode::BAD_GATEWAY,
                    "invalid_response_body",
                    "Response could not be decoded completely",
                ));
            }
            let scope = self
                .parser
                .scope(&exchange.flow, &exchange.request, true)
                .ok_or_else(|| {
                    self.reject(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "inspection_unavailable",
                        "Harness scope changed during response inspection",
                    )
                })?;
            let events = self.parser.inspect_http(exchange, &scope).map_err(|e| {
                self.reject(
                    StatusCode::BAD_GATEWAY,
                    "invalid_response_event",
                    e.to_string(),
                )
            })?;
            self.decide(exchange.response.status(), events, &scope)
                .await?;
            let mut annotations = axum::http::Extensions::new();
            annotations.insert(abyss_agent_hook::ParsedDuringInspection);
            Ok(annotations)
        })
    }

    fn websocket<'a>(
        &'a mut self,
        message: &'a mut WebSocketMessage,
    ) -> InspectionFuture<'a, bool> {
        Box::pin(async move {
            message
                .upgrade_response
                .extensions_mut()
                .insert(abyss_agent_hook::ParsedDuringInspection);
            if let Some(body) = &message.captured_body {
                self.correlate(body);
            }
            let scope = self
                .parser
                .scope(&message.flow, &message.upgrade_request, true)
                .ok_or_else(|| {
                    self.reject(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "inspection_unavailable",
                        "Harness scope changed during response inspection",
                    )
                })?;
            let Some(events) = self.turn.push(&self.parser, &scope, message).map_err(|e| {
                self.reject(
                    StatusCode::BAD_GATEWAY,
                    "invalid_response_event",
                    e.to_string(),
                )
            })?
            else {
                return Ok(false);
            };
            self.decide(message.upgrade_response.status(), events, &scope)
                .await?;
            Ok(true)
        })
    }
}
