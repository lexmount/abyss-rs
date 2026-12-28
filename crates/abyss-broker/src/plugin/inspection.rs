//! Server-owned inspection tasks and connected-session decisions.
//! Callers submit context through the plugin command channel; sessions never escape it.

mod parts;
#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use abyss_plugin_protocol::inspection::{InspectResponse, PluginCapability};
use abyss_plugin_protocol::message::BrokerMessage;
use parking_lot::Mutex;
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::Instant,
};
use uuid::Uuid;

use super::message::{
    InspectionContext, InspectionDecision, InspectionError, InspectionParticipant,
};

/// A decision includes queueing and reply time. There are no retries.
pub(super) const DECISION_TIMEOUT: Duration = Duration::from_secs(5);
const SESSION_CAPACITY: usize = 64;

/// Encoded context for one selected participant. Oversized contexts fail before writes.
pub(super) struct InspectionRequest {
    pub(super) request_id: String,
    frame: super::codec::EncodedFrame,
    parts: Option<parts::RequestParts>,
}

fn request_frame_bytes(capabilities: &[PluginCapability]) -> u32 {
    if capabilities.contains(&PluginCapability::LargeRequestFrames) {
        abyss_plugin_protocol::MAX_REQUEST_FRAME_BYTES
    } else {
        abyss_plugin_protocol::MAX_JSON_FRAME_BYTES
    }
}

impl InspectionRequest {
    fn new(
        context: InspectionContext,
        capabilities: &[PluginCapability],
    ) -> Result<Self, super::codec::PluginFrameError> {
        let (request_id, message) = match context {
            InspectionContext::Stream {
                metadata,
                body,
                parse_json,
                projection,
            } => {
                let parts = parts::RequestParts::prepare(body, projection.as_deref())?;
                let request_id = metadata.request_id.clone();
                let header = BrokerMessage::InspectRequestStream {
                    context: metadata,
                    parse_json,
                };
                return Ok(Self {
                    request_id,
                    frame: super::codec::EncodedFrame::new(
                        &header,
                        abyss_plugin_protocol::MAX_JSON_FRAME_BYTES,
                    )?,
                    parts: Some(parts),
                });
            }
            InspectionContext::Request(context) => (
                context.request_id.clone(),
                BrokerMessage::InspectRequest { context },
            ),
            InspectionContext::Response(context) => (
                context.request_id.clone(),
                BrokerMessage::InspectAgentResponse { context },
            ),
        };
        // Never send an extended frame to an older participant. Disconnecting
        // it here would also remove its policy from subsequent requests.
        let maximum = if matches!(message, BrokerMessage::InspectRequest { .. }) {
            request_frame_bytes(capabilities)
        } else {
            abyss_plugin_protocol::MAX_JSON_FRAME_BYTES
        };
        let frame = super::codec::EncodedFrame::new(&message, maximum)?;
        Ok(Self {
            request_id,
            frame,
            parts: None,
        })
    }

    /// One session writer owns all three sections, including on cancellation.
    pub(super) async fn write<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), super::codec::PluginFrameError> {
        self.frame.write(writer).await?;
        if let Some(parts) = &self.parts {
            parts.write(writer).await?;
        }
        Ok(())
    }
}

pub(super) struct InspectionRegistry {
    sessions: Mutex<Vec<Arc<InspectionSession>>>,
    participants: watch::Sender<Arc<[InspectionParticipant]>>,
    responses: watch::Sender<Arc<[InspectionParticipant]>>,
}

impl Default for InspectionRegistry {
    fn default() -> Self {
        Self {
            sessions: Mutex::new(Vec::new()),
            participants: watch::channel(Arc::from([])).0,
            responses: watch::channel(Arc::from([])).0,
        }
    }
}

pub(super) struct InspectionSession {
    id: Uuid,
    capabilities: Box<[PluginCapability]>,
    sender: mpsc::Sender<Arc<InspectionRequest>>,
    pending: Mutex<HashMap<String, oneshot::Sender<InspectResponse>>>,
    closed: AtomicBool,
}

pub(super) struct SessionRegistration {
    registry: Arc<InspectionRegistry>,
    pub(super) session: Arc<InspectionSession>,
}

impl InspectionRegistry {
    pub(super) fn subscribe(&self) -> watch::Receiver<Arc<[InspectionParticipant]>> {
        self.participants.subscribe()
    }

    pub(super) fn subscribe_responses(&self) -> watch::Receiver<Arc<[InspectionParticipant]>> {
        self.responses.subscribe()
    }

    fn publish_participants(&self, sessions: &[Arc<InspectionSession>]) {
        let selected = |capability| {
            sessions
                .iter()
                .filter(|session| session.capabilities.contains(&capability))
                .map(|session| session.participant())
                .collect()
        };
        self.participants
            .send_replace(selected(PluginCapability::AgentRequest));
        self.responses
            .send_replace(selected(PluginCapability::AgentResponse));
    }

    fn select(
        &self,
        participant: &InspectionParticipant,
    ) -> Result<Arc<InspectionSession>, InspectionError> {
        self.sessions
            .lock()
            .iter()
            .find(|session| session.id == participant.id)
            .cloned()
            .ok_or(InspectionError::Unavailable)
    }

    pub(super) fn register(
        self: &Arc<Self>,
        capabilities: &[PluginCapability],
    ) -> (SessionRegistration, mpsc::Receiver<Arc<InspectionRequest>>) {
        let (sender, receiver) = mpsc::channel(SESSION_CAPACITY);
        let session = Arc::new(InspectionSession {
            id: Uuid::new_v4(),
            capabilities: capabilities.into(),
            sender,
            pending: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        });
        {
            let mut sessions = self.sessions.lock();
            sessions.push(session.clone());
            self.publish_participants(&sessions);
            drop(sessions);
        }
        (
            SessionRegistration {
                registry: self.clone(),
                session,
            },
            receiver,
        )
    }
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        self.session.closed.store(true, Ordering::Release);
        {
            let mut sessions = self.registry.sessions.lock();
            sessions.retain(|session| session.id != self.session.id);
            self.registry.publish_participants(&sessions);
            drop(sessions);
        }
        self.session.pending.lock().clear();
    }
}

struct PendingDecision<'a> {
    session: &'a InspectionSession,
    request_id: String,
}

impl Drop for PendingDecision<'_> {
    fn drop(&mut self) {
        self.session.pending.lock().remove(&self.request_id);
    }
}

impl InspectionSession {
    fn participant(&self) -> InspectionParticipant {
        InspectionParticipant {
            id: self.id,
            frame_bytes: request_frame_bytes(&self.capabilities),
            stream: self
                .capabilities
                .contains(&PluginCapability::RequestBodyStream),
        }
    }

    pub(super) fn is_pending(&self, request_id: &str) -> bool {
        self.pending.lock().contains_key(request_id)
    }

    pub(super) fn reply(&self, response: InspectResponse) {
        let waiter = self.pending.lock().remove(&response.request_id);
        if let Some(waiter) = waiter {
            let _sent = waiter.send(response);
        }
    }

    async fn inspect(
        &self,
        context: Arc<InspectionRequest>,
        deadline: Instant,
    ) -> Result<InspectResponse, ()> {
        let (sender, receiver) = oneshot::channel();
        {
            let mut pending = self.pending.lock();
            if self.closed.load(Ordering::Acquire) || pending.len() >= SESSION_CAPACITY {
                return Err(());
            }
            pending.insert(context.request_id.clone(), sender);
        }
        // Dropping the request future (timeout or caller cancellation) removes its waiter.
        let _pending = PendingDecision {
            session: self,
            request_id: context.request_id.clone(),
        };
        tokio::time::timeout_at(deadline, async {
            self.sender.send(context).await.map_err(|_| ())?;
            receiver.await.map_err(|_| ())
        })
        .await
        .map_err(|_| ())?
    }
}

/// One server-dispatched command; the server owns its task and cancellation.
pub(super) struct InspectionTask {
    session: Result<Arc<InspectionSession>, InspectionError>,
    context: InspectionContext,
    first_deadline: Instant,
    reply: oneshot::Sender<Result<InspectionDecision, InspectionError>>,
}

impl InspectionTask {
    pub(super) fn new(
        registry: &InspectionRegistry,
        participant: &InspectionParticipant,
        context: InspectionContext,
        first_deadline: Instant,
        reply: oneshot::Sender<Result<InspectionDecision, InspectionError>>,
    ) -> Self {
        Self {
            session: registry.select(participant),
            context,
            first_deadline,
            reply,
        }
    }

    #[expect(
        clippy::integer_division_remainder_used,
        reason = "tokio::select! expansion uses remainder internally"
    )]
    pub(super) async fn run(self) {
        let Self {
            session,
            context,
            first_deadline,
            mut reply,
        } = self;
        let result = tokio::select! {
            biased;
            () = reply.closed() => return,
            result = Self::decide(session, context, first_deadline) => result,
        };
        let _sent = reply.send(result);
    }

    async fn decide(
        session: Result<Arc<InspectionSession>, InspectionError>,
        context: InspectionContext,
        deadline: Instant,
    ) -> Result<InspectionDecision, InspectionError> {
        let session = session?;
        let request = Arc::new(
            InspectionRequest::new(context, &session.capabilities).map_err(
                |error| match error {
                    super::codec::PluginFrameError::PayloadTooLarge { .. } => {
                        InspectionError::PayloadTooLarge
                    }
                    _ => InspectionError::Encoding,
                },
            )?,
        );
        let response = session
            .inspect(request, deadline)
            .await
            .map_err(|()| InspectionError::Unavailable)?;
        Ok(response.decision)
    }
}
