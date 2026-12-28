//! Raw HTTP capture and the separately decoded observation view.
//! Original headers describe raw bytes; content decoding never changes wire traffic.

use std::sync::Arc;

use bytes::Bytes;
use serde_json::Value;

/// State of the content-decoded observation view, independent of network relay.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum BodyDecodingStatus {
    /// Encoded content has been captured but not yet processed by the hook worker.
    Pending,
    /// The full representation was decoded, or required no content decoding.
    Complete,
    /// Only a prefix is available after a capture limit or interrupted transport.
    Truncated,
    /// The content coding is unsupported.
    UnsupportedEncoding,
    /// The encoding header is malformed.
    InvalidEncoding,
    /// A transfer coding other than chunked was not decoded by the relay.
    UnsupportedTransferEncoding,
    /// The encoded representation is corrupt or incomplete on the wire.
    InvalidData,
    /// The coding chain or processing time exceeded the decoder budget.
    BudgetExceeded,
}

/// Captured HTTP body made available to hooks.
///
/// The bytes may be a configured-size prefix of the decoded HTTP body when the
/// original message exceeded the relay capture budget. Network relay remains
/// independent from this representation and still forwards the full body.
#[derive(Debug, Clone)]
pub struct CapturedBody {
    /// Consumer-owned results carried with this capture, never serialized onto the wire.
    extensions: http::Extensions,
    raw_bytes: Bytes,
    raw_truncated: bool,
    pub(super) decode_limit: usize,
    status: BodyDecodingStatus,
    /// Whether content coding has already been applied to this immutable capture.
    content_decoded: bool,
    /// Decoded HTTP body bytes retained for hooks.
    bytes: Bytes,
    /// Whether the observation is incomplete because of capture limits or decoding state.
    truncated: bool,
    /// Best-effort structured view for JSON object/array payloads.
    ///
    /// Non-JSON payloads stay available through `bytes`; hooks should treat this
    /// as optional enrichment rather than a replacement for the raw body.
    json: Option<Arc<Value>>,
}

impl CapturedBody {
    /// Builds a captured body and parses JSON when the bytes represent a JSON
    /// object or array.
    #[must_use]
    pub fn from_bytes(bytes: Bytes) -> Self {
        Self {
            extensions: http::Extensions::new(),
            raw_bytes: bytes.clone(),
            raw_truncated: false,
            decode_limit: super::engine::DEFAULT_MAX_HTTP1_BODY_BYTES,
            status: BodyDecodingStatus::Complete,
            content_decoded: false,
            json: parse_json_body(&bytes),
            bytes,
            truncated: false,
        }
    }

    /// Builds a captured prefix after a capture limit or interrupted transport.
    #[must_use]
    pub fn from_truncated_bytes(bytes: Bytes) -> Self {
        Self {
            extensions: http::Extensions::new(),
            raw_bytes: bytes.clone(),
            raw_truncated: true,
            decode_limit: super::engine::DEFAULT_MAX_HTTP1_BODY_BYTES,
            status: BodyDecodingStatus::Truncated,
            content_decoded: false,
            json: parse_json_body(&bytes),
            bytes,
            truncated: true,
        }
    }

    /// Content-decoded bytes for observers; empty while pending or on decode failure.
    ///
    /// Original HTTP headers continue to describe [`Self::raw_bytes`]. Do not
    /// apply their content coding a second time to this view.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Shared content-decoded bytes for observers.
    #[must_use]
    pub const fn bytes_ref(&self) -> &Bytes {
        &self.bytes
    }

    /// Decode a captured request on a worker for payload-based protocol detection.
    ///
    /// # Errors
    /// Reports a cancelled decoder worker.
    pub async fn decode_request(
        mut self,
        headers: http::HeaderMap,
    ) -> Result<Self, tokio::task::JoinError> {
        tokio::task::spawn_blocking(move || {
            super::content_encoding::ContentDecoder::decode_body(&headers, &mut self, false);
            self
        })
        .await
    }

    /// Parsed JSON body when the payload is a JSON object or array.
    #[must_use]
    pub fn json(&self) -> Option<&Value> {
        self.json.as_deref()
    }

    /// Consumer annotations retained with this decoded body for later observation.
    #[must_use]
    pub const fn extensions(&self) -> &http::Extensions {
        &self.extensions
    }

    /// Attaches consumer annotations without adding a protocol dependency to MITM.
    pub const fn extensions_mut(&mut self) -> &mut http::Extensions {
        &mut self.extensions
    }

    /// Whether the observation view is incomplete, including decoding failures.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    /// Original body bytes after HTTP transfer framing removal, before content decoding.
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw_bytes
    }

    /// Whether the encoded capture was cut short by a limit or interrupted transport.
    #[must_use]
    pub const fn raw_truncated(&self) -> bool {
        self.raw_truncated
    }

    /// Returns the content decoding outcome.
    #[must_use]
    pub const fn decoding_status(&self) -> BodyDecodingStatus {
        self.status
    }

    pub(super) fn with_decode_limit(mut self, limit: usize) -> Self {
        self.decode_limit = limit.min(super::engine::DEFAULT_MAX_HTTP1_BODY_BYTES);
        self
    }

    /// Selected requests must keep their complete decoded view and parser
    /// annotations when the observation worker later sees the same capture.
    pub(super) const fn with_inspection_limit(mut self, limit: usize) -> Self {
        self.decode_limit = limit;
        self
    }

    pub(super) fn encoded_bytes(&self) -> Bytes {
        self.raw_bytes.clone()
    }

    pub(super) const fn content_decoded(&self) -> bool {
        self.content_decoded
    }

    pub(super) fn set_decoded(&mut self, bytes: Bytes, status: BodyDecodingStatus) {
        self.extensions.clear();
        self.content_decoded = status != BodyDecodingStatus::Pending;
        self.json = if matches!(
            status,
            BodyDecodingStatus::Complete | BodyDecodingStatus::Truncated
        ) {
            parse_json_body(&bytes)
        } else {
            None
        };
        self.bytes = bytes;
        self.status = status;
        self.truncated = status != BodyDecodingStatus::Complete;
    }
}

fn parse_json_body(bytes: &[u8]) -> Option<Arc<Value>> {
    let trimmed = trim_ascii_whitespace(bytes);
    if !matches!(trimmed.first(), Some(b'{' | b'[')) {
        return None;
    }
    serde_json::from_slice(trimmed).ok().map(Arc::new)
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let leading = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let trailing = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(leading, |index| index.saturating_add(1));
    &bytes[leading..trailing]
}
