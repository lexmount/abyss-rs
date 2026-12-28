//! Request-side parsing and forwarding decisions, using only the plugin channel client.
//! The plugin service receives prepared context and owns all session interaction.

mod limits;

use std::sync::Arc;

use abyss_agent_hook::{AgentRequestParser, HooksRuntimeConfig, InferenceRoute, RequestActions};
use abyss_mitm::{
    LocalRejection, RequestEditor, RequestForwardingControl, RequestForwardingResult, RequestView,
};
use abyss_plugin_protocol::inspection::ModifyAction;
use axum::http::StatusCode;

use crate::plugin::{
    InspectionContext, InspectionDecision, InspectionError, InspectionPlan, PluginClient,
};

#[derive(Clone)]
pub(super) struct RequestControl {
    configured_upstream: bool,
    plugins: PluginClient,
    hooks: HooksRuntimeConfig,
    parser: Arc<abyss_agent_hook::AgentResponseParser>,
}

impl RequestControl {
    pub(super) const fn new(
        plugins: PluginClient,
        hooks: HooksRuntimeConfig,
        parser: Arc<abyss_agent_hook::AgentResponseParser>,
    ) -> Self {
        Self {
            configured_upstream: false,
            plugins,
            hooks,
            parser,
        }
    }

    pub(super) const fn for_flow(mut self, configured_upstream: bool) -> Self {
        self.configured_upstream = configured_upstream;
        self
    }
}

// Keep the upstream captured at accept time, including on redirected HTTP/2
// streams. A plugin may still edit the destination and the rest of the request.
fn flow_actions(list: Box<[ModifyAction]>, configured_upstream: bool) -> Box<[ModifyAction]> {
    if configured_upstream {
        let mut actions = list.into_vec();
        actions.retain(|a| !matches!(a, ModifyAction::SetUpstreamProxy(_)));
        return actions.into_boxed_slice();
    }
    list
}

/// Cache one representation across consecutive readers until an edit.
/// The caller's process identity remains fixed across edits and format changes.
#[derive(Default)]
struct Projection {
    cached: Option<(bool, InspectionContext)>,
    peer_pid: tokio::sync::OnceCell<Option<u32>>,
}

impl Projection {
    async fn context(
        &mut self,
        stream: bool,
        view: &RequestView<'_>,
        parsed: &abyss_agent_hook::ParsedAgentRequest,
        config: &abyss_agent_hook::HarnessUsageConfig,
        request_id: &str,
        actions: &RequestActions,
    ) -> InspectionContext {
        if let Some((previous, context)) = &self.cached
            && *previous == stream
        {
            return context.clone();
        }
        let mut projected = AgentRequestParser::for_inspection(
            parsed,
            view,
            config,
            request_id.to_owned(),
            actions,
            stream,
        );
        let peer_pid = self
            .peer_pid
            .get_or_init(|| async {
                if projected.harness.is_some()
                    && projected.source_process.is_none()
                    && matches!(
                        view.flow.ingress,
                        abyss_mitm::FlowIngress::ExplicitProxy { .. }
                    )
                {
                    super::explicit_peer::lookup(view.flow.peer_addr, view.flow.local_addr).await
                } else {
                    None
                }
            })
            .await;
        if let Some(pid) = *peer_pid {
            projected.source_process = Some(super::explicit_peer::source(pid));
        }
        let context = if stream {
            InspectionContext::Stream {
                projection: projected.agent.take().map(Arc::new),
                metadata: Arc::new(projected),
                body: view.body.bytes_ref().clone(),
                parse_json: view.body.json().is_some(),
            }
        } else {
            InspectionContext::Request(Arc::new(projected))
        };
        self.cached = Some((stream, context.clone()));
        context
    }
}

fn inspection_rejection(error: &InspectionError, request_id: &str) -> LocalRejection {
    let (status, code) = match error {
        InspectionError::PayloadTooLarge => {
            (StatusCode::PAYLOAD_TOO_LARGE, "inspection_body_too_large")
        }
        InspectionError::Encoding | InspectionError::Unavailable => {
            (StatusCode::SERVICE_UNAVAILABLE, "inspection_unavailable")
        }
    };
    LocalRejection::new(status, code, error.to_string(), request_id.to_owned())
}

impl RequestForwardingControl for RequestControl {
    type Plan = InspectionPlan;

    // A compressed conversation and its decoded form must each fit before
    // any participant can decide. Observation alone keeps its smaller budget.
    const HTTP_INSPECTION_BYTES: Option<usize> = Some(64 * 1024 * 1024);

    fn http_inspection_bytes(&self, head: &axum::http::Request<()>) -> Option<usize> {
        InferenceRoute::http(head)
            .and_then(limits::inference_bytes)
            .or(Self::HTTP_INSPECTION_BYTES)
    }

    fn websocket_request_bytes(&self, head: &axum::http::Request<()>) -> Option<usize> {
        InferenceRoute::websocket(head).and_then(limits::inference_bytes)
    }

    fn plan(&self) -> Option<Self::Plan> {
        self.plugins.inspection_plan()
    }

    fn websocket_turns(
        &self,
        _flow: &abyss_mitm::FlowContext,
        head: &axum::http::Request<()>,
    ) -> Option<abyss_mitm::WebSocketClassifier> {
        abyss_agent_hook::ResponseTurn::classifier(head)
    }

    async fn response_inspection(
        &self,
        flow: &abyss_mitm::FlowContext,
        head: &axum::http::Request<()>,
        transport: abyss_mitm::ResponseTransport<'_>,
    ) -> Option<Box<dyn abyss_mitm::ResponseInspection>> {
        let plan = self.plugins.response_plan()?;
        let scope = self.parser.inspection_scope(flow, head, transport).await?;
        Some(Box::new(super::response_control::ResponseControl::new(
            self.plugins.clone(),
            plan,
            self.parser.clone(),
            scope,
            transport,
            flow,
            head,
        )))
    }

    async fn before_forward(
        &self,
        plan: Self::Plan,
        request: RequestView<'_>,
    ) -> Result<RequestForwardingResult, LocalRejection> {
        let request_id = uuid::Uuid::new_v4().to_string();
        let mut request = RequestEditor::new(request);
        let mut actions = RequestActions::new(&request.view());
        let config = self.hooks.snapshot();
        let mut parsed = AgentRequestParser::prepare(&request.view());
        let mut projection = Projection::default();
        for participant in plan.participants() {
            let view = request.view();
            let context = projection
                .context(
                    participant
                        .use_body_stream(view.body.bytes())
                        .map_err(|error| inspection_rejection(&error, &request_id))?,
                    &view,
                    &parsed,
                    &config.harness_usage.config,
                    &request_id,
                    &actions,
                )
                .await;
            match self.plugins.inspect(participant, context).await {
                Ok(InspectionDecision::Allow) => {}
                Ok(InspectionDecision::Modify(list)) => {
                    let list = flow_actions(list, self.configured_upstream);
                    if list.is_empty() {
                        continue;
                    }
                    actions.apply(&mut request, list).map_err(|error| {
                        LocalRejection::new(
                            StatusCode::BAD_GATEWAY,
                            "invalid_agent_request_edit",
                            error.to_string(),
                            request_id.clone(),
                        )
                    })?;
                    parsed = AgentRequestParser::prepare(&request.view());
                    projection.cached = None;
                }
                Ok(InspectionDecision::Block(reason)) => {
                    return Err(LocalRejection::new(
                        StatusCode::FORBIDDEN,
                        "agent_request_blocked",
                        reason,
                        request_id,
                    ));
                }
                Ok(_) => {
                    return Err(LocalRejection::new(
                        StatusCode::BAD_GATEWAY,
                        "invalid_agent_request_edit",
                        "Unsupported request decision",
                        request_id,
                    ));
                }
                Err(error) => return Err(inspection_rejection(&error, &request_id)),
            }
        }
        Ok(request
            .finish(parsed)
            .with_annotation(super::response_control::RequestId(request_id)))
    }
}

#[test]
fn configured_upstream_takes_precedence_over_request_proxy() {
    use abyss_plugin_protocol::upstream_proxy::{ProxyProtocol, ProxySettings};
    let proxy = || {
        ModifyAction::SetUpstreamProxy(ProxySettings {
            protocol: ProxyProtocol::Http,
            host: "other.test".into(),
            port: 3128,
            username: None,
            password: None,
        })
    };
    let host = || ModifyAction::SetUpstreamHost("provider.test".into());
    let edits = || vec![proxy(), host(), proxy()].into_boxed_slice();
    assert_eq!(flow_actions(edits(), false), edits());
    assert_eq!(&*flow_actions(edits(), true), &[host()]);
}
