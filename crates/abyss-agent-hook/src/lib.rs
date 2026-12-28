//! Harness detection and LLM usage MITM pipeline.
//!
//! This crate transforms decoded HTTP exchanges from `abyss-mitm` into typed
//! Agent events. Harness, protocol, provider, and normalization
//! remain independent internal dimensions behind one Broker hook.

#![expect(
    clippy::multiple_crate_versions,
    reason = "abyss-mitm's TLS and WebSocket dependency graph requires distinct transitive versions."
)]

mod chatgpt;
mod config;
mod copilot_cli;
mod crush;
mod delivery;
mod droid;
pub(crate) mod event;
mod goose;
mod grok_build;
pub(crate) mod harness;
mod hook;
mod http_metadata;
mod kilocode;
mod kimi_code;
mod pi;
pub(crate) mod protocol;
pub(crate) mod provider;
mod qwen_code;
mod request;

pub use config::{
    CaptureChange, DeviceIdentity, HarnessConfig, HarnessMatcherConfig, HarnessUsageConfig,
    HarnessUsageContentConfig, HarnessUsageHookConfig, HookConfig, HooksConfig, HooksRuntimeConfig,
    platform_device_identity,
};
pub use delivery::AgentEventSink;
pub use event::AgentEventConversionError;
pub use harness::{BuiltInHarness, HarnessId};
pub use hook::{AgentResponseParser, HarnessUsageHook, ResponseScope, ResponseTurn};
pub use request::{AgentRequestParser, InferenceRoute, RequestActionError, RequestActions};

pub use protocol::model::request::ParsedAgentRequest;
