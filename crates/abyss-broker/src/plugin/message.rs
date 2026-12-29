//! In-process plugin commands and caller-visible decisions, independent of network forwarding.

use std::sync::Arc;

use abyss_plugin_protocol::{
    event::AgentEvent,
    inspection::{AgentRequestContext, AgentResponseContext},
};
use thiserror::Error;
use tokio::{sync::oneshot, time::Instant};
use uuid::Uuid;

/// Immutable connection identities selected before request retention.
/// Callers cannot address sessions or replace the participants of a plan.
pub struct InspectionPlan {
    pub(super) sessions: Arc<[InspectionParticipant]>,
}

/// Opaque participant selected for one request; session ownership stays in the server.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct InspectionParticipant {
    pub(super) id: Uuid,
    pub(super) frame_bytes: u32,
    pub(super) stream: bool,
}

impl InspectionParticipant {
    /// Only a negotiated reader can reconstruct the JSON view from shared bytes.
    pub(crate) fn use_body_stream(&self, bytes: &[u8]) -> Result<bool, InspectionError> {
        if self.stream
            && bytes.len() > abyss_mitm::DEFAULT_MAX_HTTP1_BODY_BYTES
            && std::str::from_utf8(bytes).is_ok()
        {
            return Ok(true);
        }
        // The envelope cannot fit if its content alone fills the frame.
        // Avoid building another full JSON tree for an older reader.
        if u32::try_from(bytes.len()).unwrap_or(u32::MAX) >= self.frame_bytes {
            return Err(InspectionError::PayloadTooLarge);
        }
        Ok(false)
    }
}

impl InspectionPlan {
    /// Iterates the request's fixed registration order without selecting new sessions.
    pub fn participants(&self) -> impl Iterator<Item = InspectionParticipant> + '_ {
        self.sessions.iter().copied()
    }
}

pub use abyss_plugin_protocol::inspection::RequestDecision as InspectionDecision;

/// Plugin-service failures; the caller owns their HTTP or WebSocket representation.
#[derive(Debug, Error, PartialEq)]
pub enum InspectionError {
    #[error("Request context exceeds the plugin frame limit")]
    PayloadTooLarge,
    #[error("Request context could not be encoded")]
    Encoding,
    #[error("Request inspection unavailable")]
    Unavailable,
}

#[derive(Clone)]
pub enum InspectionContext {
    Request(Arc<AgentRequestContext>),
    Stream {
        metadata: Arc<AgentRequestContext>,
        body: axum::body::Bytes,
        parse_json: bool,
        projection: Option<Arc<abyss_plugin_protocol::inspection::AgentRequestProjection>>,
    },
    Response(Arc<AgentResponseContext>),
}

impl From<Arc<AgentRequestContext>> for InspectionContext {
    fn from(context: Arc<AgentRequestContext>) -> Self {
        Self::Request(context)
    }
}

impl From<Arc<AgentResponseContext>> for InspectionContext {
    fn from(context: Arc<AgentResponseContext>) -> Self {
        Self::Response(context)
    }
}

pub(super) enum PluginCommand {
    PublishEvent(Arc<AgentEvent>),
    InspectRequest {
        participant: InspectionParticipant,
        context: InspectionContext,
        first_deadline: Instant,
        reply: oneshot::Sender<Result<InspectionDecision, InspectionError>>,
    },
}
