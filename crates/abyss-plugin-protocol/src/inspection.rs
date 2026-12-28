//! Request-only Agent inspection values exchanged on a broker plugin session.

use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct as _};
use serde_json::Value;

pub use crate::upstream_proxy::{ProxyProtocol, ProxySettings};

use crate::event::{Conversation, EventPurpose, ImageAttachment, LlmProvider};

/// Capabilities selected by a plugin for this connection.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PluginCapability {
    /// Receive the existing observation event stream.
    AgentEvents,
    /// Decide on complete plaintext requests before forwarding.
    AgentRequest,
    /// Accept expanded `inspect_request` frames alongside `AgentRequest`.
    LargeRequestFrames,
    /// Accept a request metadata frame followed by content and projection.
    RequestBodyStream,
    /// Decide on parsed Agent responses before delivery.
    AgentResponse,
}

/// Normalized request and response events for one pre-delivery decision.
/// Events use the same content policy and redaction as the observation stream.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentResponseContext {
    /// Named Responses WebSocket stream. HTTP and the default stream omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<String>,
    /// Correlation identity for the decision.
    pub request_id: String,
    /// Earlier request callback for this exchange, when one ran.
    pub related_request_id: Option<String>,
    /// Detected Harness, including when parsing produced no events.
    pub harness: String,
    /// Connection on which the exchange took place.
    pub flow_id: String,
    /// Request method and target, including the upgrade target for WebSocket.
    pub method: String,
    /// Path of the corresponding request.
    pub path: String,
    /// Response status or WebSocket upgrade status.
    pub status: u16,
    /// Parsed sides in request/response order.
    pub events: Box<[std::sync::Arc<crate::event::AgentEvent>]>,
}

/// Permitted outcomes for a response that has already been produced.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum ResponseDecision {
    /// Deliver the provider response.
    Allow,
    /// Deliver a local error with the supplied reason.
    Block { reason: String },
}

impl From<ResponseDecision> for RequestDecision {
    fn from(value: ResponseDecision) -> Self {
        match value {
            ResponseDecision::Allow => Self::Allow,
            ResponseDecision::Block { reason } => Self::Block(reason),
        }
    }
}

/// Complete decoded bytes, without a lossy UTF-8 conversion.
#[derive(Debug, Deserialize, Serialize)]
#[serde(
    tag = "encoding",
    content = "content",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[non_exhaustive]
pub enum DecodedContent {
    /// UTF-8 text, including JSON and unknown text protocols.
    Utf8(String),
    /// Base64 of a binary payload.
    Base64(String),
}

/// Result of projecting a decoded request onto known Agent protocols.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RequestParsingStatus {
    /// Recognized protocol with a decoded JSON request.
    Parsed,
    /// No known protocol matched; complete content remains available.
    UnknownProtocol,
    /// A known protocol did not contain a valid JSON request.
    InvalidPayload,
}

/// Reassembled WebSocket payload type, independent of content encoding.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RequestMessageType {
    Text,
    Binary,
}

// Request fields in the v1 schema can be nullable but are still required.
// An explicit Option deserializer distinguishes null from a missing key.
/// OS-attributed source metadata, including identifiable loopback explicit-proxy clients.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestSourceProcess {
    /// OS process identifier.
    #[serde(deserialize_with = "Option::deserialize")]
    pub pid: Option<u32>,
    /// OS process incarnation identifier.
    #[serde(deserialize_with = "Option::deserialize")]
    pub pid_version: Option<u32>,
    /// Process name.
    #[serde(deserialize_with = "Option::deserialize")]
    pub name: Option<String>,
    /// Executable path.
    #[serde(deserialize_with = "Option::deserialize")]
    pub executable_path: Option<String>,
    /// Platform application identity.
    #[serde(deserialize_with = "Option::deserialize")]
    pub application_id: Option<String>,
    /// Script or runtime-qualified module entry.
    #[serde(deserialize_with = "crate::object::nullable_strings")]
    pub entry_point: Option<crate::process::ProcessEntry>,
    /// Working directory.
    #[serde(deserialize_with = "Option::deserialize")]
    pub working_directory: Option<String>,
}

/// Request-side Harness recognition and declarations, independent of audit policy.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestHarness {
    /// Recognized Harness name.
    pub id: String,
    /// Recognized version.
    #[serde(deserialize_with = "Option::deserialize")]
    pub version: Option<String>,
    /// Root user turn declared by the client, including for subagent requests.
    #[serde(deserialize_with = "Option::deserialize")]
    pub turn_id: Option<String>,
    /// Subagent identity explicitly declared by this client.
    #[serde(deserialize_with = "Option::deserialize")]
    pub subagent_id: Option<String>,
    /// Subagent that spawned this one, if declared.
    #[serde(deserialize_with = "Option::deserialize")]
    pub parent_subagent_id: Option<String>,
    /// Declared request purpose.
    #[serde(deserialize_with = "crate::label::nullable")]
    pub purpose: Option<EventPurpose>,
}

/// Request-only model projection. Response IDs, output and usage are not invented.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRequestProjection {
    /// Known wire dialect.
    pub protocol: String,
    /// Provider resolved from request routing.
    pub provider: LlmProvider,
    /// Model requested by the caller.
    #[serde(deserialize_with = "Option::deserialize")]
    pub model: Option<String>,
    /// Ordered protocol entries, including instructions, tool calls and results.
    #[serde(deserialize_with = "crate::object::required")]
    pub conversation: Conversation,
    /// Embedded image content; referenced attachments remain in the original JSON.
    #[serde(deserialize_with = "crate::object::list")]
    pub attachments: Vec<ImageAttachment>,
    /// Provider tool definitions, retaining provider-specific schemas.
    #[serde(deserialize_with = "Option::deserialize")]
    pub tools: Option<Value>,
    /// Response that this request continues, if declared.
    #[serde(deserialize_with = "Option::deserialize")]
    pub previous_response_id: Option<String>,
}

impl AgentRequestProjection {
    /// Decode the nullable projection section of a streamed inspection.
    ///
    /// # Errors
    /// Returns an error if the section is neither an object of this type nor null.
    pub fn from_stream_section(bytes: &[u8]) -> serde_json::Result<Option<Self>> {
        let mut input = serde_json::Deserializer::from_slice(bytes);
        let projection = crate::object::nullable(&mut input)?;
        input.end()?;
        Ok(projection)
    }
}

/// Complete decision context for one HTTP request or client WebSocket data message.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRequestContext {
    /// Stable physical flow identity.
    pub flow_id: String,
    /// Unique request/message correlation identity.
    pub request_id: String,
    /// Transport ingress source label.
    pub ingress: String,
    /// Platform process identity, when available.
    #[serde(deserialize_with = "crate::object::nullable")]
    pub source_process: Option<RequestSourceProcess>,
    /// Original destination address.
    pub destination: String,
    /// Destination host recovered by ingress.
    #[serde(deserialize_with = "Option::deserialize")]
    pub destination_host: Option<String>,
    /// TLS SNI, when present.
    #[serde(deserialize_with = "Option::deserialize")]
    pub server_name: Option<String>,
    /// Request authority.
    #[serde(deserialize_with = "Option::deserialize")]
    pub authority: Option<String>,
    /// Credential-free next-hop proxy authority.
    #[serde(deserialize_with = "Option::deserialize")]
    pub proxy_endpoint: Option<String>,
    /// HTTP request or upgrade method.
    pub method: String,
    /// HTTP path and query.
    pub path: String,
    /// Whether content is a complete WebSocket data message.
    pub websocket: bool,
    /// HTTP request number (1) or client data-message number within this flow.
    pub sequence: u64,
    /// Original WebSocket type; null for HTTP, including upgrade requests.
    #[serde(deserialize_with = "crate::label::nullable")]
    pub message_type: Option<RequestMessageType>,
    /// Headers as name/value pairs, preserving duplicates. Headers recognized by
    /// the MITM credential-header predicate are omitted.
    pub headers: Vec<(String, String)>,
    /// Complete decoded content.
    #[serde(deserialize_with = "crate::object::strings")]
    pub body: DecodedContent,
    /// Complete parsed JSON when present, including unrecognized fields.
    #[serde(deserialize_with = "Option::deserialize")]
    pub json: Option<Value>,
    /// Projection outcome, also supplied for unknown requests.
    #[serde(deserialize_with = "crate::label::required")]
    pub parsing_status: RequestParsingStatus,
    /// Available request-side Harness identity and declarations.
    #[serde(deserialize_with = "crate::object::nullable")]
    pub harness: Option<RequestHarness>,
    /// Selected model-service credential, without its authentication scheme prefix.
    #[serde(deserialize_with = "Option::deserialize")]
    pub auth_token: Option<String>,
    /// Whether token actions can be applied at this forwarding boundary.
    pub auth_token_writable: bool,
    /// Whether model actions have a supported protocol write-back location.
    pub model_writable: bool,
    /// Known Agent request projection.
    #[serde(deserialize_with = "crate::object::nullable")]
    pub agent: Option<AgentRequestProjection>,
}

impl std::fmt::Debug for AgentRequestContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentRequestContext")
            .field("request_id", &self.request_id)
            .field("parsing_status", &self.parsing_status)
            .finish_non_exhaustive()
    }
}

/// Plugin reply correlated to one inspection on this connection.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InspectResponse {
    /// Broker request identifier from the inspection context.
    pub request_id: String,
    /// Explicit forwarding decision and optional semantic actions.
    pub decision: RequestDecision,
}

/// HTTP credential scheme used when replacing a model-service token.
#[derive(Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthTokenScheme {
    /// Keep the request's detected authentication header and scheme.
    #[default]
    Existing,
    /// Use the Authorization header with the Bearer scheme.
    Bearer,
}

impl AuthTokenScheme {
    const fn is_existing(&self) -> bool {
        matches!(self, Self::Existing)
    }
}

// Single-value actions keep the public {"op": ..., "value": ...} wire shape.
fn serialize_action_value<T: Serialize, S: Serializer>(
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut action = serializer.serialize_struct("ActionValue", 1)?;
    action.serialize_field("value", value)?;
    action.end()
}

/// Semantic edits supported by the broker; values are never included in Debug.
#[derive(Serialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ModifyAction {
    /// Select the next hostname for this HTTP request using its existing network route.
    #[serde(serialize_with = "serialize_action_value")]
    SetUpstreamHost(String),
    /// Use a private next hop for this HTTP exchange.
    #[serde(serialize_with = "serialize_action_value")]
    SetUpstreamProxy(ProxySettings),
    /// Replace the HTTP path, preserving the authority and query.
    #[serde(serialize_with = "serialize_action_value")]
    SetRequestPath(String),
    /// Replace the writable credential using the selected scheme.
    SetAuthToken {
        /// Raw credential, without a scheme prefix.
        value: String,
        /// Omit the scheme on the wire to retain the detected binding.
        #[serde(skip_serializing_if = "AuthTokenScheme::is_existing")]
        scheme: AuthTokenScheme,
    },
    /// Remove the selected credential.
    RemoveAuthToken,
    /// Set the requested model without changing the target or protocol.
    #[serde(serialize_with = "serialize_action_value")]
    SetModel(String),
    /// Remove the model member, including an explicit null.
    RemoveModel,
}

impl<'de> Deserialize<'de> for ModifyAction {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
        #[expect(
            clippy::empty_enum_variants_with_brackets,
            reason = "serde unit variants ignore extra fields; empty struct variants enforce the wire schema"
        )]
        enum WireAction {
            SetUpstreamHost {
                value: String,
            },
            SetUpstreamProxy {
                value: ProxySettings,
            },
            SetRequestPath {
                value: String,
            },
            SetAuthToken {
                value: String,
                #[serde(default)]
                scheme: AuthTokenScheme,
            },
            RemoveAuthToken {},
            SetModel {
                value: String,
            },
            RemoveModel {},
        }
        Ok(match WireAction::deserialize(deserializer)? {
            WireAction::SetUpstreamProxy { value } => Self::SetUpstreamProxy(value),
            WireAction::SetUpstreamHost { value } => Self::SetUpstreamHost(value),
            WireAction::SetRequestPath { value } => Self::SetRequestPath(value),
            WireAction::SetAuthToken { value, scheme } => Self::SetAuthToken { value, scheme },
            WireAction::RemoveAuthToken {} => Self::RemoveAuthToken,
            WireAction::SetModel { value } => Self::SetModel(value),
            WireAction::RemoveModel {} => Self::RemoveModel,
        })
    }
}

impl std::fmt::Debug for ModifyAction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::SetUpstreamProxy(_) => "SetUpstreamProxy(<redacted>)",
            Self::SetUpstreamHost(_) => "SetUpstreamHost(<redacted>)",
            Self::SetRequestPath(_) => "SetRequestPath(<redacted>)",
            Self::SetAuthToken { .. } => "SetAuthToken(<redacted>)",
            Self::RemoveAuthToken => "RemoveAuthToken",
            Self::SetModel(_) => "SetModel(<redacted>)",
            Self::RemoveModel => "RemoveModel",
        })
    }
}

/// Decision returned by SDK request handlers. Context remains read-only.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestDecision {
    /// Continue without editing the current request.
    Allow,
    /// Reject this request with a safe explanation.
    Block(String),
    /// Apply the ordered actions before invoking the next plugin.
    Modify(Box<[ModifyAction]>),
}

impl RequestDecision {
    /// Encodes a handler decision for its original request.
    #[must_use]
    pub const fn into_response(self, request_id: String) -> InspectResponse {
        InspectResponse {
            request_id,
            decision: self,
        }
    }
}

impl Serialize for RequestDecision {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = if matches!(self, Self::Allow) { 1 } else { 2 };
        let mut object = serializer.serialize_struct("RequestDecision", fields)?;
        match self {
            Self::Allow => object.serialize_field("action", "allow")?,
            Self::Block(reason) => {
                object.serialize_field("action", "block")?;
                object.serialize_field("reason", reason)?;
            }
            Self::Modify(actions) => {
                object.serialize_field("action", "modify")?;
                object.serialize_field("actions", actions)?;
            }
        }
        object.end()
    }
}

impl<'de> Deserialize<'de> for RequestDecision {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
        #[expect(
            clippy::empty_enum_variants_with_brackets,
            reason = "serde unit variants ignore extra fields; empty struct variants enforce the wire schema"
        )]
        enum WireDecision {
            Allow {},
            Block { reason: String },
            Modify { actions: Box<[ModifyAction]> },
        }
        Ok(match WireDecision::deserialize(deserializer)? {
            WireDecision::Allow {} => Self::Allow,
            WireDecision::Block { reason } => Self::Block(reason),
            WireDecision::Modify { actions } => Self::Modify(actions),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decisions_round_trip_explicit_actions_without_context() {
        for value in [
            json!({"action":"allow"}),
            json!({"action":"block","reason":"policy"}),
            json!({"action":"modify","actions":[]}),
            json!({"action":"modify","actions":[{"op":"set_auth_token","value":"private-token","scheme":"bearer"}]}),
            json!({"action":"modify","actions":[{"op":"set_auth_token","value":"private-token"},{"op":"remove_auth_token"},{"op":"set_model","value":"new"},{"op":"remove_model"}]}),
        ] {
            let decision: RequestDecision = serde_json::from_value(value.clone()).unwrap();
            assert!(!format!("{decision:?}").contains("private-token"));
            assert_eq!(serde_json::to_value(decision).unwrap(), value);
        }
        for invalid in [
            json!({"action":"allow","actions":[]}),
            json!({"action":"block"}),
            json!({"action":"modify","actions":[{"op":"set_auth_token"}]}),
            json!({"action":"modify","actions":[{"op":"set_auth_token","value":null}]}),
            json!({"action":"modify","actions":[{"op":"set_auth_token","value":"test","scheme":"unknown"}]}),
            json!({"action":"modify","actions":[{"op":"set_model","value":"test","scheme":"bearer"}]}),
            json!({"action":"modify","actions":[{"op":"remove_model","value":"bad"}]}),
            json!({"action":"modify","actions":[{"op":"remove_model","value":null}]}),
            json!({"action":"modify","actions":[{"op":"replace_body","value":"bad"}]}),
        ] {
            assert!(
                serde_json::from_value::<RequestDecision>(invalid.clone()).is_err(),
                "unexpectedly accepted {invalid}"
            );
        }
    }
}
