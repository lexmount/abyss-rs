//! Stable digests used by parsed protocol identifiers and retained content.

use sha2::{Digest, Sha256};

/// Returns a lowercase SHA-256 hex digest for text.
#[must_use]
pub fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Correlates both sides of a request without a client session identifier.
pub fn flow_session_id(request_hash: &str) -> String {
    format!("flow-{}", &request_hash[..16])
}

/// Returns a lowercase SHA-256 hex digest for arbitrary bytes.
#[must_use]
pub fn sha256_bytes_hex(value: &[u8]) -> String {
    hex::encode(Sha256::digest(value))
}
