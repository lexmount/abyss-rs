//! Independent broker plugin for operator-configured HTTPS callbacks.
#![expect(
    clippy::multiple_crate_versions,
    reason = "the SDK and the HTTPS client use distinct transitive TLS dependencies"
)]

mod connectors;
#[cfg(windows)]
mod sys;
pub use connectors::*;
