//! Shared Rust wire contract for the Abyss broker plugin protocol.
//!
//! This crate contains payload types and protocol constants only. Broker
//! runtime behavior and SDK client behavior remain in their owning crates.

pub mod event;
pub mod inspection;
mod label;
pub mod message;
mod object;
pub mod process;
pub mod upstream_proxy;

/// Default UTF-8 JSON payload limit for version 1 frames.
pub const MAX_JSON_FRAME_BYTES: u32 = 64 * 1024 * 1024;

/// Opt-in broker-to-inspector limit for the full body, JSON and projection.
pub const MAX_REQUEST_FRAME_BYTES: u32 = 256 * 1024 * 1024;

/// Largest documented inline request, in decimal bytes.
pub const MAX_STREAM_BODY_BYTES: u32 = 512_000_000;

/// Bound the projection independently, including room for normalized metadata.
/// Keep each UTF-8 section below the Node.js single-string limit.
pub const MAX_STREAM_PROJECTION_BYTES: u32 = 528_000_000;
