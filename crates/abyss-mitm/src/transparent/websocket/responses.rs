//! Correlates Responses calls by the provider's stream ID and FIFO order within that stream.
//! Only response bytes awaiting permission to be delivered are retained here.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use futures_util::{FutureExt as _, future::BoxFuture, stream::FuturesUnordered};
use tokio_tungstenite::tungstenite::Message;

use crate::transparent::{
    FlowId, LocalRejection, ResponseInspection, WebSocketMessage, WebSocketRoute,
    engine::DEFAULT_MAX_HTTP1_BODY_BYTES,
};

type StreamId = Option<String>;
pub(super) type Decision = (StreamId, u64, Result<(), LocalRejection>);

pub(super) type Output = (Vec<Message>, Option<LocalRejection>);

enum Delivery {
    Streaming,
    Inspecting(Box<dyn ResponseInspection>),
    Waiting,
    Decided(Result<(), LocalRejection>),
}

impl Delivery {
    const fn receiving(&self) -> bool {
        matches!(self, Self::Streaming | Self::Inspecting(_))
    }
}

struct Call {
    request: u64,
    delivery: Delivery,
    frames: Vec<Message>,
    frame_bytes: usize,
}

#[derive(Default)]
pub(super) struct Responses {
    calls: HashMap<StreamId, VecDeque<Call>>,
    retained: usize,
    pub(super) decisions: FuturesUnordered<BoxFuture<'static, Decision>>,
}

#[expect(
    clippy::arithmetic_side_effects,
    reason = "All retained sizes are bounded by the message and connection limits. Release subtracts only charged bytes."
)]
impl Responses {
    fn reserve(&mut self, bytes: usize, flow: &FlowId) -> Result<(), LocalRejection> {
        if bytes > DEFAULT_MAX_HTTP1_BODY_BYTES - self.retained {
            return Err(LocalRejection::new(
                http::StatusCode::PAYLOAD_TOO_LARGE,
                "inspection_body_too_large",
                "WebSocket responses exceed the retention limit",
                flow.to_string(),
            ));
        }
        self.retained += bytes;
        Ok(())
    }

    /// Client frames are forwarded immediately. Only their association with a call is saved.
    pub(super) async fn client(
        &mut self,
        route: WebSocketRoute,
        message: &mut WebSocketMessage,
        inspector: Option<Box<dyn ResponseInspection>>,
    ) -> Result<(), LocalRejection> {
        let key = route.stream_id;
        if route.boundary {
            self.reserve(
                size_of::<Call>() + key.as_ref().map_or(0, String::len),
                &message.flow.flow_id,
            )?;
            self.calls.entry(key.clone()).or_default().push_back(Call {
                request: message.sequence,
                delivery: inspector.map_or(Delivery::Streaming, Delivery::Inspecting),
                frames: Vec::new(),
                frame_bytes: 0,
            });
        }
        if let Some(call) = self
            .calls
            .get_mut(&key)
            .and_then(|calls| calls.back_mut())
            .filter(|c| c.delivery.receiving())
        {
            message.request_sequence = Some(call.request);
            if let Delivery::Inspecting(inspector) = &mut call.delivery {
                inspector.websocket(message, false).await?;
            }
        }
        Ok(())
    }

    /// Incoming server frames belong to the first unfinished wire response on this stream.
    pub(super) fn request(&self, key: &StreamId) -> Option<u64> {
        self.calls
            .get(key)?
            .iter()
            .find(|c| c.delivery.receiving())
            .map(|c| c.request)
    }

    pub(super) async fn provider(
        &mut self,
        route: WebSocketRoute,
        message: Arc<WebSocketMessage>,
        wire: Message,
    ) -> Result<Output, LocalRejection> {
        let key = route.stream_id;
        let Some(index) = self
            .calls
            .get(&key)
            .and_then(|calls| calls.iter().position(|c| c.delivery.receiving()))
        else {
            return Ok((vec![wire], None));
        };
        let immediate =
            index == 0 && matches!(self.calls[&key][index].delivery, Delivery::Streaming);
        let bytes = wire.len() + size_of::<Message>();
        if !immediate {
            self.reserve(bytes, &message.flow.flow_id)?;
        }
        let call = &mut self.calls.get_mut(&key).expect("matched provider stream")[index];
        let mut ready = Vec::new();
        if immediate {
            ready.push(wire);
        } else {
            call.frames.push(wire);
            call.frame_bytes += bytes;
        }
        if route.boundary {
            if let Delivery::Inspecting(mut inspector) =
                std::mem::replace(&mut call.delivery, Delivery::Decided(Ok(())))
            {
                call.delivery = Delivery::Waiting;
                let stream = key.clone();
                let sequence = call.request;
                self.decisions.push(
                    async move {
                        let decision = inspector.websocket(&message, true).await;
                        (stream, sequence, decision)
                    }
                    .boxed(),
                );
            }
            let (frames, rejection) = self.release(&key);
            ready.extend(frames);
            return Ok((ready, rejection));
        } else if let Delivery::Inspecting(inspector) = &mut call.delivery {
            inspector.websocket(&message, false).await?;
        }
        Ok((ready, None))
    }

    pub(super) fn decided(&mut self, (key, request, decision): Decision) -> Output {
        let call = self
            .calls
            .get_mut(&key)
            .and_then(|calls| calls.iter_mut().find(|call| call.request == request))
            .expect("in-flight decision owns a pending call");
        call.delivery = Delivery::Decided(decision);
        self.release(&key)
    }

    /// Later decisions can finish first. Only ordering within this stream constrains delivery.
    fn release(&mut self, key: &StreamId) -> Output {
        let calls = self.calls.get_mut(key).expect("releasing a known stream");
        let mut frames = Vec::new();
        while let Some(call) = calls.front_mut() {
            match call.delivery {
                Delivery::Waiting | Delivery::Inspecting(_) => break,
                Delivery::Streaming => {
                    frames.append(&mut call.frames);
                    self.retained -= std::mem::take(&mut call.frame_bytes);
                    break;
                }
                Delivery::Decided(_) => {}
            }
            let mut call = calls.pop_front().expect("front is a decided call");
            self.retained -=
                call.frame_bytes + size_of::<Call>() + key.as_ref().map_or(0, String::len);
            if let Delivery::Decided(Err(rejection)) = call.delivery {
                return (frames, Some(rejection));
            }
            frames.append(&mut call.frames);
        }
        if calls.is_empty() {
            self.calls.remove(key);
        }
        (frames, None)
    }
}
