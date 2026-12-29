//! Channel-only handle for event publication and synchronous plugin decisions.
//! Session membership, IPC encoding and decision dispatch belong to `PluginServer`.

use std::{convert::Infallible, future::Future, sync::Arc};

use abyss_agent_hook::AgentEventSink;
use abyss_plugin_protocol::event::AgentEvent;
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::{Instant, timeout_at},
};
#[cfg(test)]
use uuid::Uuid;

use super::{
    inspection::DECISION_TIMEOUT,
    message::{
        InspectionContext, InspectionDecision, InspectionError, InspectionParticipant,
        InspectionPlan, PluginCommand,
    },
};

#[derive(Debug, Clone)]
pub struct PluginClient {
    observed: crate::traffic::ObservedAgents,
    commands: mpsc::Sender<PluginCommand>,
    participants: watch::Receiver<Arc<[InspectionParticipant]>>,
    responses: watch::Receiver<Arc<[InspectionParticipant]>>,
}

impl PluginClient {
    pub(super) const fn new(
        commands: mpsc::Sender<PluginCommand>,
        participants: watch::Receiver<Arc<[InspectionParticipant]>>,
        responses: watch::Receiver<Arc<[InspectionParticipant]>>,
        observed: crate::traffic::ObservedAgents,
    ) -> Self {
        Self {
            observed,
            commands,
            participants,
            responses,
        }
    }

    /// Reads the server-published snapshot without a request/response round trip.
    pub fn inspection_plan(&self) -> Option<InspectionPlan> {
        let participants = self.participants.borrow();
        (!self.commands.is_closed() && !participants.is_empty()).then(|| InspectionPlan {
            sessions: participants.clone(),
        })
    }

    /// Selects response callbacks independently of request editors.
    pub fn response_plan(&self) -> Option<InspectionPlan> {
        let sessions = self.responses.borrow();
        (!sessions.is_empty()).then(|| InspectionPlan {
            sessions: sessions.clone(),
        })
    }

    /// Submits already parsed context to one selected participant.
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "a bounded per-session timeout fits the monotonic clock"
    )]
    pub(crate) async fn inspect(
        &self,
        participant: InspectionParticipant,
        context: impl Into<InspectionContext>,
    ) -> Result<InspectionDecision, InspectionError> {
        let context = context.into();
        let first_deadline = Instant::now() + decision_timeout(&context);
        let (reply, response) = oneshot::channel();
        timeout_at(first_deadline, async {
            self.commands
                .send(PluginCommand::InspectRequest {
                    participant,
                    context,
                    first_deadline,
                    reply,
                })
                .await
                .map_err(|_| InspectionError::Unavailable)?;
            response.await.map_err(|_| InspectionError::Unavailable)?
        })
        .await
        .map_err(|_| InspectionError::Unavailable)?
    }
}

/// Encoding the decoded body and its projections, sending them and parsing
/// them in the SDK all consume this same deadline. Only large request content
/// gets extra time. Response decisions retain their existing deadline.
fn decision_timeout(context: &InspectionContext) -> std::time::Duration {
    use abyss_plugin_protocol::inspection::DecodedContent;

    let size = match context {
        InspectionContext::Stream { body, .. } => body.len(),
        InspectionContext::Request(request) => match &request.body {
            DecodedContent::Utf8(text) | DecodedContent::Base64(text) => text.len(),
            _ => 0,
        },
        InspectionContext::Response(_) => 0,
    };
    if size > 64 * 1024 * 1024 {
        std::time::Duration::from_secs(60)
    } else if size > abyss_mitm::DEFAULT_MAX_HTTP1_BODY_BYTES {
        std::time::Duration::from_secs(15)
    } else {
        DECISION_TIMEOUT
    }
}

impl AgentEventSink for PluginClient {
    type Error = Infallible;

    fn publish(&self, event: AgentEvent) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.observed.observe(&event.agent.name);
        // Live audit publication never waits for plugin service or socket capacity.
        let _sent = self
            .commands
            .try_send(PluginCommand::PublishEvent(Arc::new(event)));
        std::future::ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_context() -> Arc<abyss_plugin_protocol::inspection::AgentRequestContext> {
        let message = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../specs/broker-plugin-protocol/v1/fixtures/inspect-request.json"
        )))
        .unwrap();
        let abyss_plugin_protocol::message::BrokerMessage::InspectRequest { context } = message
        else {
            panic!("fixture");
        };
        context
    }

    #[tokio::test(start_paused = true)]
    async fn large_request_deadline_is_finite_and_includes_queueing() {
        let (commands, mut receiver) = mpsc::channel(1);
        let (_participants, snapshot) = watch::channel(Arc::from([InspectionParticipant {
            id: Uuid::new_v4(),
            stream: false,
            frame_bytes: abyss_plugin_protocol::MAX_JSON_FRAME_BYTES,
        }]));
        let client = PluginClient::new(
            commands,
            snapshot.clone(),
            snapshot,
            crate::traffic::ObservedAgents::default(),
        );
        let mut context = request_context();
        for (size, seconds) in [
            (16 * 1024 * 1024, 5),
            (16 * 1024 * 1024 + 1, 15),
            (64 * 1024 * 1024 + 1, 60),
        ] {
            Arc::get_mut(&mut context).unwrap().body =
                abyss_plugin_protocol::inspection::DecodedContent::Utf8("x".repeat(size));
            let participant = client
                .inspection_plan()
                .unwrap()
                .participants()
                .next()
                .unwrap();
            let started = Instant::now();
            assert_eq!(
                client.inspect(participant, context.clone()).await,
                Err(InspectionError::Unavailable)
            );
            assert_eq!(
                Instant::now() - started,
                std::time::Duration::from_secs(seconds)
            );
            let PluginCommand::InspectRequest { reply, .. } = receiver.try_recv().unwrap() else {
                panic!("inspection");
            };
            assert!(reply.is_closed());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn event_publication_is_best_effort_and_inspection_queueing_has_a_deadline() {
        let (commands, mut receiver) = mpsc::channel(1);
        let (_participants, snapshot) = watch::channel(Arc::from([InspectionParticipant {
            id: Uuid::new_v4(),
            stream: false,
            frame_bytes: abyss_plugin_protocol::MAX_JSON_FRAME_BYTES,
        }]));
        let observed = crate::traffic::ObservedAgents::default();
        let client = PluginClient::new(commands, snapshot.clone(), snapshot, observed.clone());
        for name in ["codex", "hermes"] {
            let mut event: AgentEvent =
                serde_json::from_str(include_str!("fixtures/agent-event.json")).unwrap();
            name.clone_into(&mut event.agent.name);
            client.publish(event).await.unwrap();
        }
        assert_eq!(&*observed.names(), &["hermes", "codex"]);
        let context = request_context();
        let started = Instant::now();
        assert_eq!(
            client
                .inspect(
                    client
                        .inspection_plan()
                        .unwrap()
                        .participants()
                        .next()
                        .unwrap(),
                    context.clone()
                )
                .await,
            Err(InspectionError::Unavailable)
        );
        assert_eq!(Instant::now() - started, DECISION_TIMEOUT);
        assert!(matches!(
            receiver.try_recv().unwrap(),
            PluginCommand::PublishEvent(_)
        ));
        assert!(
            receiver.try_recv().is_err(),
            "cancelled sends must not enter the queue"
        );

        // A submitted command is also bounded when the server does not reply.
        let started = Instant::now();
        assert_eq!(
            client
                .inspect(
                    client
                        .inspection_plan()
                        .unwrap()
                        .participants()
                        .next()
                        .unwrap(),
                    context
                )
                .await,
            Err(InspectionError::Unavailable)
        );
        assert_eq!(Instant::now() - started, DECISION_TIMEOUT);
        let PluginCommand::InspectRequest { reply, .. } = receiver.try_recv().unwrap() else {
            panic!("inspection");
        };
        assert!(reply.is_closed());
        drop(receiver);
        assert!(client.inspection_plan().is_none());
    }
}
