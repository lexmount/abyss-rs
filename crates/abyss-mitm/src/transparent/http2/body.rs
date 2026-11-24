//! Flow-controlled HTTP/2 bodies and bounded observation capture.

use std::{future::poll_fn, task::Poll};

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::HeaderMap;

use super::super::{
    CapturedBody, content_encoding::ContentDecoder, response_observation::ResponseObservation,
};

/// Retains only a prefix while all DATA and trailing headers continue on the wire.
pub(super) struct BodyCapture {
    bytes: Vec<u8>,
    limit: usize,
    truncated: bool,
}

impl BodyCapture {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            truncated: false,
        }
    }

    pub(super) fn append(&mut self, bytes: &[u8]) {
        let retained = bytes.len().min(self.limit.saturating_sub(self.bytes.len()));
        self.bytes.extend_from_slice(&bytes[..retained]);
        self.truncated |= retained < bytes.len();
    }

    pub(super) fn finish(self, headers: &HeaderMap) -> CapturedBody {
        let mut body = if self.truncated {
            CapturedBody::from_truncated_bytes(self.bytes.into())
        } else {
            CapturedBody::from_bytes(self.bytes.into())
        }
        .with_decode_limit(self.limit);
        ContentDecoder::prepare_body(headers, &mut body);
        body
    }

    pub(super) fn prefix(&self, headers: &HeaderMap) -> CapturedBody {
        let mut body = CapturedBody::from_truncated_bytes(Bytes::copy_from_slice(&self.bytes))
            .with_decode_limit(self.limit);
        ContentDecoder::prepare_body(headers, &mut body);
        body
    }

    /// Keep one bounded upload capture accessible while its flow-controlled send is pending.
    pub(super) async fn relay_request(
        capture: &parking_lot::Mutex<Self>,
        mut source: RecvStream,
        mut destination: SendStream<Bytes>,
        headers: &HeaderMap,
    ) -> Result<CapturedBody, h2::Error> {
        Self::forward(&mut source, &mut destination, |bytes| {
            capture.lock().append(bytes);
        })
        .await?;
        let complete = {
            let mut capture = capture.lock();
            let limit = capture.limit;
            std::mem::replace(&mut *capture, Self::new(limit))
        };
        Ok(complete.finish(headers))
    }

    /// A streaming client may cancel after receiving an application-level final
    /// event. Retain what was observed, with an explicit incomplete-body marker,
    /// instead of discarding the request and every response byte on cancellation.
    pub(super) async fn relay_response(
        mut self,
        mut source: RecvStream,
        mut destination: SendStream<Bytes>,
        headers: &HeaderMap,
        observation: Option<ResponseObservation>,
    ) -> CapturedBody {
        let mut observation = observation;
        if let Err(error) = Self::forward(&mut source, &mut destination, |bytes| {
            self.append(bytes);
            ResponseObservation::push_if_active(&mut observation, bytes);
        })
        .await
        {
            self.truncated |= !source.is_end_stream();
            tracing::debug!(%error, captured_bytes = self.bytes.len(), incomplete = self.truncated, "HTTP/2 response forwarding ended early");
            destination.send_reset(error.reason().unwrap_or(h2::Reason::CANCEL));
        }
        // Dropping the origin receive stream propagates cancellation immediately;
        // observation never drains a canceled or stalled provider response.
        self.finish(headers)
    }

    async fn forward(
        source: &mut RecvStream,
        destination: &mut SendStream<Bytes>,
        mut capture: impl FnMut(&[u8]),
    ) -> Result<(), h2::Error> {
        while let Some(chunk) = poll_fn(|cx| {
            if let Poll::Ready(reset) = destination.poll_reset(cx) {
                return Poll::Ready(Some(Err(reset
                    .err()
                    .unwrap_or_else(|| h2::Reason::CANCEL.into()))));
            }
            source.poll_data(cx)
        })
        .await
        {
            let chunk = chunk?;
            let length = chunk.len();
            capture(&chunk);
            send_data(destination, chunk).await?;
            // Release receive capacity only after downstream has accepted the bytes.
            // Otherwise a slow receiver could accumulate an unbounded relay queue.
            source.flow_control().release_capacity(length)?;
        }
        if let Some(trailers) = source.trailers().await? {
            destination.send_trailers(trailers)?;
        } else {
            destination.send_data(Bytes::new(), true)?;
        }
        Ok(())
    }
}

/// The original HTTP/2 representation and trailers withheld until inspection succeeds.
pub(super) struct RetainedResponse {
    bytes: Bytes,
    trailers: Option<HeaderMap>,
    ended_on_headers: bool,
}

impl RetainedResponse {
    pub(super) async fn read(
        mut source: RecvStream,
        respond: &mut h2::server::SendResponse<Bytes>,
        limit: usize,
        flow: &super::super::FlowContext,
        headers: &HeaderMap,
        mut observation: Option<ResponseObservation>,
    ) -> (
        CapturedBody,
        Result<Self, super::super::TransparentFlowError>,
    ) {
        let ended_on_headers = source.is_end_stream();
        let mut bytes = Vec::new();
        let trailers = async {
            while let Some(chunk) = poll_fn(|cx| {
                if let Poll::Ready(reset) = respond.poll_reset(cx) {
                    return Poll::Ready(Some(Err(reset
                        .err()
                        .unwrap_or_else(|| h2::Reason::CANCEL.into()))));
                }
                source.poll_data(cx)
            })
            .await
            {
                let chunk = chunk.map_err(super::error)?;
                ResponseObservation::push_if_active(&mut observation, &chunk);
                let available = limit.saturating_sub(bytes.len());
                bytes.extend_from_slice(&chunk[..chunk.len().min(available)]);
                if chunk.len() > available {
                    return Err(super::super::LocalRejection::new(
                        http::StatusCode::PAYLOAD_TOO_LARGE,
                        "inspection_body_too_large",
                        "Response exceeds inspection limit",
                        flow.flow_id.to_string(),
                    )
                    .into());
                }
                source
                    .flow_control()
                    .release_capacity(chunk.len())
                    .map_err(super::error)?;
            }
            source.trailers().await.map_err(super::error)
        }
        .await;
        let bytes = Bytes::from(bytes);
        let mut capture = if trailers.is_ok() {
            CapturedBody::from_bytes(bytes.clone())
        } else {
            CapturedBody::from_truncated_bytes(bytes.clone())
        }
        .with_decode_limit(limit);
        ContentDecoder::prepare_body(headers, &mut capture);
        (
            capture,
            trailers.map(|trailers| Self {
                bytes,
                trailers,
                ended_on_headers,
            }),
        )
    }

    pub(super) async fn deliver(
        self,
        respond: &mut h2::server::SendResponse<Bytes>,
        head: http::Response<()>,
    ) -> Result<(), h2::Error> {
        let mut stream = respond.send_response(head, self.ended_on_headers)?;
        if !self.ended_on_headers {
            send_data(&mut stream, self.bytes).await?;
            if let Some(trailers) = self.trailers {
                stream.send_trailers(trailers)?;
            } else {
                stream.send_data(Bytes::new(), true)?;
            }
        }
        Ok(())
    }
}

pub(in crate::transparent) async fn send_data(
    stream: &mut SendStream<Bytes>,
    mut bytes: Bytes,
) -> Result<(), h2::Error> {
    while !bytes.is_empty() {
        stream.reserve_capacity(bytes.len());
        let capacity = poll_fn(|cx| stream.poll_capacity(cx))
            .await
            .ok_or_else(|| h2::Error::from(h2::Reason::CANCEL))??;
        let length = capacity.min(bytes.len());
        stream.send_data(bytes.split_to(length), false)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_limit_marks_only_observation_as_truncated() {
        let mut capture = BodyCapture::new(3);
        capture.append(b"ab");
        capture.append(b"cdef");
        let body = capture.finish(&HeaderMap::new());
        assert_eq!(body.raw_bytes(), b"abc");
        assert!(
            body.raw_truncated(),
            "excess bytes must mark the capture incomplete"
        );
    }

    #[test]
    fn exact_limit_and_empty_bodies_are_complete() {
        for (limit, bytes) in [(0, &b""[..]), (3, &b"abc"[..])] {
            let mut capture = BodyCapture::new(limit);
            capture.append(bytes);
            let body = capture.finish(&HeaderMap::new());
            assert_eq!(body.raw_bytes(), bytes);
            assert!(!body.raw_truncated(), "an exact fit is complete");
        }
    }
}
