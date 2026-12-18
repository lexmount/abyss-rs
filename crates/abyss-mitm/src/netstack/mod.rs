//! Async packet IO and stream ownership shared by ingress and outbound stacks.
//!
//! This layer owns transport plumbing only. TUN admission, `WireGuard` keys,
//! destination selection, and MITM policy belong to their respective callers.

mod stream;

pub use abyss_wireguard::PacketDevice;
pub use stream::OwnedStream;

#[cfg(test)]
mod tests;
