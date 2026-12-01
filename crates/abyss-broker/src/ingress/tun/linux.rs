//! Attach to a persistent Linux TUN without changing its configuration.

use std::{io, path::Path};

use abyss_mitm::TransparentFlowSource;
use tun_rs::{AsyncDevice, DeviceBuilder};

pub(super) const FLOW_SOURCE: TransparentFlowSource = TransparentFlowSource::LinuxTransparent;

/// Validated administrator-provisioned TUN endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct IngressEndpoint {
    device_name: String,
}

impl IngressEndpoint {
    /// Creates an endpoint after startup configuration validates its name.
    pub const fn new(device_name: String) -> Self {
        Self { device_name }
    }
}

impl super::TunEndpoint for IngressEndpoint {
    fn endpoint_label(&self) -> String {
        self.device_name.clone()
    }

    fn open(&self) -> io::Result<AsyncDevice> {
        let name = &self.device_name;
        // Refuse to create an unconfigured interface even if the broker was
        // accidentally launched with CAP_NET_ADMIN. Names are validated by config.
        let flags =
            std::fs::read_to_string(Path::new("/sys/class/net").join(name).join("tun_flags"))?;
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
            .map_err(io::Error::other)?;
        if flags & 1 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "device must be a TUN, not a TAP",
            ));
        }
        DeviceBuilder::new()
            .name(name)
            .inherit_enable_state()
            .build_async()
    }
}
