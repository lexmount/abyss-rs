//! Shared Rust wire contract for the Abyss broker plugin protocol.
//!
//! This crate contains payload types and protocol constants only. Broker
//! runtime behavior and SDK client behavior remain in their owning crates.

pub mod event;
pub mod inspection;
pub mod message;
pub mod process;
pub mod upstream_proxy;

/// Default UTF-8 JSON payload limit for version 1 frames.
pub const MAX_JSON_FRAME_BYTES: u32 = 64 * 1024 * 1024;

/// Opt-in broker-to-inspector limit for the full body, JSON and projection.
pub const MAX_REQUEST_FRAME_BYTES: u32 = 256 * 1024 * 1024;
