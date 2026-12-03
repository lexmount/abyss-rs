//! Decodes the Claude Desktop Code session stream into individual model calls.

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, SystemTime},
};

use abyss_mitm::{DEFAULT_MAX_HTTP1_BODY_BYTES, FlowContext};
use abyss_plugin_protocol::event::{Conversation, EventPurpose};
use http::Request;
use serde_json::{Map, Value};

use crate::protocol::{
    model::{image::ParsedImageAttachment, usage::TokenUsage},
    shared::http::{flow_server_name, request_host},
};

use super::shared::{
    conversation::{AnthropicRequest, AnthropicResponse},
    images::extract_anthropic_request_images,
    usage::UsageCounters,
};

pub fn matches_request<B>(flow: &FlowContext, request: &Request<B>) -> bool {
    session_segment(request).is_some()
        && matches!(
            request_host(request.headers(), request.uri())
                .or_else(|| flow_server_name(flow))
                .as_deref(),
            Some("claude.ai")
        )
}

pub fn session_segment<B>(request: &Request<B>) -> Option<&str> {
    request
        .uri()
        .path()
        .strip_prefix("/v1/code/sessions/")?
        .strip_suffix("/events/stream")
}

pub struct ParsedClaudeCodeCall {
    pub session_id: String,
    /// The provider's message id, or the worker's id for the call's output
    /// when the stream gives no message id.
    pub message_id: String,
    /// The call this one continues after: the last call of the same agent that
    /// had finished in the stream when this one started.
    pub previous_message_id: Option<String>,
    /// The user message the call works for, from `user_message_uuid`.
    pub turn_id: Option<String>,
    /// The subagent that made the call, from `agent_id`; absent for the main
    /// agent.
    pub subagent_id: Option<String>,
    /// What the call was for, when the worker's event says so.
    pub purpose: Option<EventPurpose>,
    pub model: Option<String>,
    pub request_conversation: Conversation,
    pub request_images: Vec<ParsedImageAttachment>,
    pub response_conversation: Conversation,
    pub usage: TokenUsage,
    pub request_at: SystemTime,
    pub response_at: SystemTime,
}

/// A session stream holds each agent's inputs observed since its last call
/// started and the calls still in progress. Dropping the stream drops both.
///
/// Agents are told apart by `agent_id`, absent for the main agent. The main
/// agent's calls arrive as raw Messages stream events from `message_start` to
/// `message_stop`. A subagent's calls arrive only as `assistant` events, one
/// per finished content block, so a subagent call ends when the same agent
/// starts another call or the worker reports that its task ended.
///
/// A call takes its agent's inputs observed before it started. The worker
/// writes one agent's calls in the order it makes them, so a call continues
/// after the last call of its agent that finished earlier in the stream. A
/// turn starts at the main agent call that names its `user_message_uuid` and
/// ends at the worker's `result`.
///
/// The worker shows some calls only in part, through events of its own: the
/// next-prompt suggestion, the post-turn summary, the task summary, the
/// compaction summary, and the side question with its answer. Each becomes a
/// call holding just what the stream shows. The worker's id for the output
/// stands in for the message id; the model is unknown and the usage is zero. A
/// call shows its input only when the stream does.
pub struct ClaudeCodeSession {
    session_id: String,
    inputs: HashMap<Option<String>, Documents>,
    streamed: VecDeque<PendingResponse>,
    subagent_calls: HashMap<String, PendingResponse>,
    finished: HashMap<Option<String>, String>,
    turn: Option<String>,
    /// The latest compaction boundary until its summary arrives.
    compaction: Option<Compaction>,
    /// Side questions awaiting their answers, by control request id.
    side_questions: HashMap<String, (Value, SystemTime)>,
}

impl ClaudeCodeSession {
    pub fn new(session: &str) -> Self {
        Self {
            session_id: session
                .strip_prefix("cse_")
                .map_or_else(|| session.to_owned(), |suffix| format!("session_{suffix}")),
            inputs: HashMap::new(),
            streamed: VecDeque::new(),
            subagent_calls: HashMap::new(),
            finished: HashMap::new(),
            turn: None,
            compaction: None,
            side_questions: HashMap::new(),
        }
    }

    pub fn reset(&mut self) {
        self.inputs.clear();
        self.streamed.clear();
        self.subagent_calls.clear();
        self.finished.clear();
        self.turn = None;
        self.compaction = None;
        self.side_questions.clear();
    }

    pub fn push(&mut self, data: &str, at: SystemTime) -> Option<ParsedClaudeCodeCall> {
        let mut document: Value = serde_json::from_str(data).ok()?;
        let payload = document.get_mut("payload")?;
        let agent = payload["agent_id"].as_str().map(str::to_owned);
        match payload["type"].as_str()? {
            "user" => {
                let message = payload.get_mut("message")?.take();
                let summary = self
                    .compaction
                    .take_if(|compaction| payload["uuid"] == compaction.summary)
                    .map(|compaction| {
                        PartialCall::output(
                            &compaction.identity,
                            blocks(&message["content"]),
                            Some(EventPurpose::Compaction),
                        )
                    });
                self.inputs
                    .entry(agent)
                    .or_default()
                    .push(message, data.len());
                summary.map(|call| self.partial(call, at))
            }
            // The main agent's calls are read from their stream events.
            "assistant" => {
                let message = payload.get_mut("message")?.take();
                self.push_blocks(agent?, &message, data.len(), at)
            }
            "stream_event" => {
                let event = payload.get_mut("event")?.take();
                let message_id = payload["api_message_id"].as_str()?;
                let start = (event["type"] == "message_start").then(|| CallStart {
                    agent,
                    user_message: payload["user_message_uuid"].as_str().map(str::to_owned),
                    ttft_ms: payload["ttft_ms"].as_u64(),
                });
                self.push_response(message_id, event, data.len(), at, start)
            }
            "result" => {
                self.turn = None;
                None
            }
            "system"
                if payload["subtype"] == "task_updated"
                    && payload["patch"].get("end_time").is_some() =>
            {
                let task = payload["task_id"].as_str()?.to_owned();
                self.inputs.remove(&Some(task.clone()));
                let call = self.subagent_calls.remove(&task)?;
                let response_at = call.last_at;
                Some(self.finish(call, response_at))
            }
            _ => {
                let call = self.partially_shown(payload, at)?;
                Some(self.partial(call, at))
            }
        }
    }

    /// The worker events that show a call only in part, and where each keeps
    /// the call's identity, input and output. Events that only open such a
    /// call are kept until the event that completes it.
    fn partially_shown(&mut self, payload: &mut Value, at: SystemTime) -> Option<PartialCall> {
        match (payload["type"].as_str()?, payload["subtype"].as_str()) {
            ("prompt_suggestion", _) => Some(PartialCall::output(
                payload["uuid"].as_str()?,
                blocks(&payload["suggestion"]),
                None,
            )),
            ("system", Some("post_turn_summary")) => {
                let envelope = ["type", "subtype", "uuid", "session_id", "summarizes_uuid"];
                let summary = payload
                    .as_object()?
                    .iter()
                    .filter(|(name, _)| !envelope.contains(&name.as_str()))
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect::<Map<_, _>>();
                Some(PartialCall::output(
                    payload["uuid"].as_str()?,
                    blocks(&Value::from(Value::Object(summary).to_string())),
                    None,
                ))
            }
            ("system", Some("task_summary")) => Some(PartialCall::output(
                payload["uuid"].as_str()?,
                blocks(&payload["detail"]),
                None,
            )),
            ("system", Some("compact_boundary")) => {
                self.compaction = Some(Compaction {
                    identity: payload["uuid"].as_str()?.to_owned(),
                    summary: payload["compact_metadata"]["preserved_segment"]["anchor_uuid"]
                        .as_str()?
                        .to_owned(),
                });
                None
            }
            ("control_request", _) if payload["request"]["subtype"] == "side_question" => {
                let question = payload["request"]["question"].take();
                self.side_questions
                    .insert(payload["request_id"].as_str()?.to_owned(), (question, at));
                None
            }
            ("control_response", _) => {
                let response = &mut payload["response"];
                let id = response["request_id"].as_str()?;
                let (question, asked_at) = self.side_questions.remove(id)?;
                Some(PartialCall {
                    identity: id.to_owned(),
                    input: Some(question),
                    output: blocks(&response["response"]["response"].take()),
                    purpose: None,
                    asked_at: Some(asked_at),
                })
            }
            _ => None,
        }
    }

    fn push_response(
        &mut self,
        message_id: &str,
        event: Value,
        bytes: usize,
        at: SystemTime,
        start: Option<CallStart>,
    ) -> Option<ParsedClaudeCodeCall> {
        let kind = event["type"].as_str()?;
        if kind == "message_start" {
            let mut call =
                self.start_call(message_id, &event["message"], at, start?, Assembly::Stream);
            call.documents.push(event, bytes);
            self.streamed.push_back(call);
            return None;
        }
        let index = self
            .streamed
            .iter()
            .position(|response| response.message_id == message_id)?;
        match kind {
            "content_block_start" | "content_block_delta" => {
                self.streamed[index].documents.push(event, bytes);
            }
            "message_delta" => {
                self.streamed[index].usage.merge_fields(&event["usage"]);
            }
            "message_stop" => {
                let call = self.streamed.remove(index)?;
                return Some(self.finish(call, at));
            }
            _ => {}
        }
        None
    }

    /// Adds one subagent `assistant` event. Its blocks extend the agent's call
    /// in progress, or end that call and start the next one.
    fn push_blocks(
        &mut self,
        agent: String,
        message: &Value,
        bytes: usize,
        at: SystemTime,
    ) -> Option<ParsedClaudeCodeCall> {
        let message_id = message["id"].as_str()?;
        let blocks = message["content"].as_array()?;
        if let Some(call) = self.subagent_calls.get_mut(&agent)
            && call.message_id == message_id
        {
            call.push_blocks(blocks, bytes, at);
            return None;
        }
        let previous = self.subagent_calls.remove(&agent).map(|call| {
            let response_at = call.last_at;
            self.finish(call, response_at)
        });
        let start = CallStart {
            agent: Some(agent.clone()),
            user_message: None,
            ttft_ms: None,
        };
        let mut call = self.start_call(message_id, message, at, start, Assembly::Blocks);
        call.push_blocks(blocks, bytes, at);
        self.subagent_calls.insert(agent, call);
        previous
    }

    fn start_call(
        &mut self,
        message_id: &str,
        message: &Value,
        at: SystemTime,
        start: CallStart,
        assembly: Assembly,
    ) -> PendingResponse {
        if start.agent.is_none() && start.user_message.is_some() {
            self.turn = start.user_message;
        }
        let mut usage = UsageCounters::default();
        usage.merge_fields(&message["usage"]);
        PendingResponse {
            assembly,
            documents: Documents::default(),
            inputs: self.inputs.remove(&start.agent).unwrap_or_default(),
            message_id: message_id.to_owned(),
            previous_message_id: self.finished.get(&start.agent).cloned(),
            turn_id: self.turn.clone(),
            agent: start.agent,
            model: message["model"].as_str().map(str::to_owned),
            usage,
            request_at: start
                .ttft_ms
                .and_then(|ms| at.checked_sub(Duration::from_millis(ms))),
            last_at: at,
        }
    }

    /// A call the stream shows only in part.
    fn partial(&self, call: PartialCall, at: SystemTime) -> ParsedClaudeCodeCall {
        let input = call.input.map(|content| {
            Value::Object(Map::from_iter([
                ("role".to_owned(), Value::from("user")),
                ("content".to_owned(), content),
            ]))
        });
        let request = Value::Object(Map::from_iter([(
            "messages".to_owned(),
            Value::Array(input.into_iter().collect()),
        )]));
        let response = Value::Object(Map::from_iter([(
            "content".to_owned(),
            Value::Array(call.output),
        )]));
        ParsedClaudeCodeCall {
            session_id: self.session_id.clone(),
            message_id: call.identity,
            previous_message_id: None,
            turn_id: None,
            subagent_id: None,
            purpose: call.purpose,
            model: None,
            request_conversation: AnthropicRequest::parse(&request, false).conversation(),
            request_images: extract_anthropic_request_images(&request),
            response_conversation: AnthropicResponse::assemble(&[response], false).conversation(),
            usage: TokenUsage::default(),
            request_at: call.asked_at.unwrap_or(at),
            response_at: at,
        }
    }

    fn finish(&mut self, call: PendingResponse, response_at: SystemTime) -> ParsedClaudeCodeCall {
        self.finished
            .insert(call.agent.clone(), call.message_id.clone());
        call.finish(&self.session_id, response_at)
    }
}

/// What the worker shows of a call it makes without Messages events.
struct PartialCall {
    /// The worker's id for the call's output.
    identity: String,
    /// The content the call was asked with, when shown.
    input: Option<Value>,
    /// The output content blocks.
    output: Vec<Value>,
    purpose: Option<EventPurpose>,
    /// When the input appeared; the output's time when it did not.
    asked_at: Option<SystemTime>,
}

impl PartialCall {
    fn output(identity: &str, output: Vec<Value>, purpose: Option<EventPurpose>) -> Self {
        Self {
            identity: identity.to_owned(),
            input: None,
            output,
            purpose,
            asked_at: None,
        }
    }
}

/// A `compact_boundary`, waiting for the summary message it anchors on.
struct Compaction {
    identity: String,
    summary: String,
}

/// Content blocks from a message `content` value: a string is one text block.
fn blocks(content: &Value) -> Vec<Value> {
    match content {
        Value::Array(blocks) => blocks.clone(),
        Value::String(text) => vec![Value::Object(Map::from_iter([
            ("type".to_owned(), Value::from("text")),
            ("text".to_owned(), Value::from(text.as_str())),
        ]))],
        _ => Vec::new(),
    }
}

/// What the event opening a call says about it.
struct CallStart {
    agent: Option<String>,
    user_message: Option<String>,
    ttft_ms: Option<u64>,
}

/// How a call's response documents form its assistant message.
enum Assembly {
    /// Messages stream events, from `message_start` on.
    Stream,
    /// Whole content blocks, in order.
    Blocks,
}

struct PendingResponse {
    assembly: Assembly,
    documents: Documents,
    inputs: Documents,
    message_id: String,
    previous_message_id: Option<String>,
    turn_id: Option<String>,
    agent: Option<String>,
    model: Option<String>,
    usage: UsageCounters,
    request_at: Option<SystemTime>,
    /// When the call's latest response document arrived.
    last_at: SystemTime,
}

impl PendingResponse {
    fn push_blocks(&mut self, blocks: &[Value], bytes: usize, at: SystemTime) {
        for block in blocks {
            self.documents.push(block.clone(), bytes);
        }
        self.last_at = at;
    }

    fn finish(self, session_id: &str, response_at: SystemTime) -> ParsedClaudeCodeCall {
        let request = Value::Object(Map::from_iter([(
            "messages".to_owned(),
            Value::Array(self.inputs.values),
        )]));
        let response = match self.assembly {
            Assembly::Stream => {
                AnthropicResponse::assemble(&self.documents.values, self.documents.truncated)
            }
            Assembly::Blocks => AnthropicResponse::assemble(
                &[Value::Object(Map::from_iter([(
                    "content".to_owned(),
                    Value::Array(self.documents.values),
                )]))],
                self.documents.truncated,
            ),
        };
        ParsedClaudeCodeCall {
            session_id: session_id.to_owned(),
            message_id: self.message_id,
            previous_message_id: self.previous_message_id,
            turn_id: self.turn_id,
            subagent_id: self.agent,
            purpose: None,
            model: self.model,
            request_conversation: AnthropicRequest::parse(&request, self.inputs.truncated)
                .conversation(),
            request_images: extract_anthropic_request_images(&request),
            response_conversation: response.conversation(),
            usage: self.usage.into_usage(),
            request_at: self.request_at.unwrap_or(response_at),
            response_at,
        }
    }
}

/// Once a side reaches its budget, preserve only the observed prefix.
#[derive(Default)]
struct Documents {
    values: Vec<Value>,
    bytes: usize,
    truncated: bool,
}

impl Documents {
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "The remaining-budget check keeps the retained byte count within the limit."
    )]
    fn push(&mut self, value: Value, bytes: usize) {
        if self.truncated || bytes > DEFAULT_MAX_HTTP1_BODY_BYTES - self.bytes {
            self.truncated = true;
            return;
        }
        self.bytes += bytes;
        self.values.push(value);
    }
}

#[cfg(test)]
mod tests {
    use abyss_plugin_protocol::event::ContentCompleteness;
    use serde_json::json;

    use super::*;

    #[test]
    fn session_id_rewrites_only_the_cse_prefix() {
        for (segment, id) in [
            ("cse_test", "session_test"),
            ("session_test", "session_test"),
            ("other_test", "other_test"),
        ] {
            assert_eq!(ClaudeCodeSession::new(segment).session_id, id);
        }
    }

    #[test]
    fn request_entries_become_partial_when_capture_reaches_its_budget() {
        let mut stream = ClaudeCodeSession::new("session_test");
        let input = json!({"role":"user","content":"retained"});
        let inputs = stream.inputs.entry(None).or_default();
        inputs.push(input.clone(), DEFAULT_MAX_HTTP1_BODY_BYTES);
        inputs.push(input, 1);
        stream.push_response(
            "msg_test",
            json!({"type":"message_start","message":{"id":"msg_test"}}),
            1,
            SystemTime::UNIX_EPOCH,
            Some(CallStart {
                agent: None,
                user_message: None,
                ttft_ms: None,
            }),
        );
        let call = stream
            .push_response(
                "msg_test",
                json!({"type":"message_stop"}),
                1,
                SystemTime::UNIX_EPOCH,
                None,
            )
            .unwrap();
        assert_eq!(
            call.request_conversation.completeness,
            ContentCompleteness::Partial
        );
        assert_eq!(call.request_conversation.entries.len(), 1);
    }
}
