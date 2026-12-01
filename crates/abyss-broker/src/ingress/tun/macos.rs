//! Native macOS utun allocation. The kernel chooses an unused unit on each start.

use std::io;

use abyss_mitm::TransparentFlowSource;
use tun_rs::{AsyncDevice, DeviceBuilder};

pub(super) const FLOW_SOURCE: TransparentFlowSource = TransparentFlowSource::MacosTun;

/// Requests a fresh kernel-assigned interface.
#[derive(Debug, Clone, PartialEq)]
pub struct IngressEndpoint;

impl super::TunEndpoint for IngressEndpoint {
    fn endpoint_label(&self) -> String {
        "utun (automatic)".to_owned()
    }

    fn open(&self) -> io::Result<AsyncDevice> {
        // tun-rs translates the address-family prefix to bare IP datagrams.
        DeviceBuilder::new().build_async()
    }
}
