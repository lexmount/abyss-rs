//! Accepted transparent TCP flow wrapper.
//!
//! Platform ingress code hands the MITM pipeline duplex byte IO plus the
//! destination captured before interception changed the connection path. This
//! type keeps those pieces together as the flow enters protocol detection.

use std::{net::SocketAddr, sync::Arc};

use tokio::net::TcpStream;

use super::{
    BoxedDuplexStream, DestinationAddress, DuplexStream, FlowId, FlowIngress, OriginalDestination,
    SourceProcess, TrafficDirection, TrafficObserver, TransparentFlowError, TransparentFlowSource,
    io::{ObservedStream, PrefixedDuplexStream},
};

/// How the MITM pipeline obtains the upstream TCP stream.
pub(super) enum UpstreamConnection {
    /// Connect to the normalized original destination inside the MITM pipeline.
    Deferred,
    /// Resolve and connect the selected logical target after policy evaluation.
    Direct {
        target: crate::TargetAuthority,
        excluded_listener: Option<SocketAddr>,
    },
    /// Reuse an established upstream stream supplied by an embedded caller.
    Prepared(BoxedDuplexStream),
    /// A configured next hop; target DNS and routing belong to that proxy.
    Proxied {
        proxy: crate::outbound::UpstreamProxy,
        target: crate::TargetAuthority,
        request_hop: Option<super::RequestProxyHop>,
    },
}

impl UpstreamConnection {
    pub(super) fn target_port(&self, flow: &super::FlowContext) -> Option<u16> {
        match self {
            Self::Direct { target, .. } | Self::Proxied { target, .. } => Some(target.port()),
            // Explicit proxy clients supply the destination port in the request
            // authority. Transparent ingress gets it from the original socket address.
            Self::Deferred | Self::Prepared(_) => flow
                .ingress
                .proxy_target()
                .map(crate::TargetAuthority::port)
                .or_else(|| {
                    flow.original_destination
                        .socket_addr()
                        .map(|address| address.port())
                }),
        }
    }

    pub(super) fn redirect(
        self,
        host: &str,
        flow: &super::FlowContext,
    ) -> Result<Self, TransparentFlowError> {
        let port = self
            .target_port(flow)
            .ok_or_else(|| TransparentFlowError::Io {
                operation: super::FlowOperation::ConnectProviderTcp,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "redirect requires the original destination port",
                ),
            })?;
        let target = crate::TargetAuthority::from_host_port(host, port).map_err(|source| {
            TransparentFlowError::Io {
                operation: super::FlowOperation::ConnectProviderTcp,
                source: std::io::Error::new(std::io::ErrorKind::InvalidInput, source),
            }
        })?;
        Ok(match self {
            Self::Proxied {
                proxy, request_hop, ..
            } => Self::Proxied {
                proxy,
                target,
                request_hop,
            },
            Self::Direct {
                excluded_listener, ..
            } => Self::Direct {
                target,
                excluded_listener,
            },
            Self::Deferred | Self::Prepared(_) => Self::Direct {
                target,
                excluded_listener: None,
            },
        })
    }

    /// TLS SNI supplies a logical hostname only when platform metadata had an IP.
    /// The original destination port remains authoritative.
    pub(super) fn with_server_name(
        self,
        server_name: Option<&str>,
    ) -> Result<Self, TransparentFlowError> {
        if let Self::Proxied {
            proxy,
            target,
            request_hop,
        } = self
        {
            let target = match server_name {
                // A scoped route may have selected the numeric destination specifically.
                // Keep HTTP Host and TLS SNI separate from that dial target.
                Some(name) if !proxy.is_pinned() && target.host().as_ip_addr().is_some() => {
                    crate::TargetAuthority::from_host_port(name, target.port()).map_err(|_| {
                        TransparentFlowError::Io {
                            operation: super::FlowOperation::ProxyConnectHandshake,
                            source: std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "invalid logical target hostname",
                            ),
                        }
                    })?
                }
                _ => target,
            };
            Ok(Self::Proxied {
                proxy,
                target,
                request_hop,
            })
        } else {
            Ok(self)
        }
    }
}

/// Accepted transparent flow plus metadata needed by MITM processing.
pub struct AcceptedTcpFlow {
    pub(super) flow_id: FlowId,
    pub(super) stream: BoxedDuplexStream,
    pub(super) peer_addr: Option<SocketAddr>,
    pub(super) local_addr: Option<SocketAddr>,
    pub(super) original_destination: DestinationAddress,
    pub(super) destination_host: Option<String>,
    pub(super) source_process: Option<SourceProcess>,
    pub(super) ingress: FlowIngress,
    pub(super) upstream: UpstreamConnection,
    pub(super) traffic_observer: Option<Arc<dyn TrafficObserver>>,
}

impl AcceptedTcpFlow {
    /// Routes this flow through a validated protocol-specific next hop.
    /// Target TLS validation and capture policy remain independent of routing.
    #[must_use]
    pub fn with_upstream_proxy(
        mut self,
        proxy: crate::outbound::UpstreamProxy,
        target: crate::TargetAuthority,
    ) -> Self {
        self.upstream = UpstreamConnection::Proxied {
            proxy,
            target,
            request_hop: None,
        };
        self
    }

    /// Creates a transparent flow from platform byte IO and metadata.
    #[must_use]
    pub fn new<S>(
        stream: S,
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        original_destination: OriginalDestination,
    ) -> Self
    where
        S: DuplexStream + 'static,
    {
        Self::from_boxed_parts(
            Box::new(stream),
            Some(peer_addr),
            Some(local_addr),
            original_destination,
            None,
        )
    }

    /// Creates a transparent flow from boxed platform byte IO.
    #[must_use]
    pub fn from_boxed(
        stream: BoxedDuplexStream,
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        original_destination: OriginalDestination,
    ) -> Self {
        Self::from_boxed_parts(
            stream,
            Some(peer_addr),
            Some(local_addr),
            original_destination,
            None,
        )
    }

    /// Creates a transparent flow from boxed platform byte IO and normalized metadata.
    #[must_use]
    pub fn from_boxed_parts(
        stream: BoxedDuplexStream,
        peer_addr: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        original_destination: OriginalDestination,
        source_process: Option<SourceProcess>,
    ) -> Self {
        Self::from_destination_parts(
            stream,
            peer_addr,
            local_addr,
            original_destination.into(),
            source_process,
        )
    }

    /// Creates a flow whose target address may be resolved by an upstream proxy.
    ///
    /// An unknown destination uses a logical target from explicit ingress, a
    /// configured upstream route, or a redirect rule.
    #[must_use]
    pub fn from_destination_parts(
        stream: BoxedDuplexStream,
        peer_addr: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        original_destination: DestinationAddress,
        source_process: Option<SourceProcess>,
    ) -> Self {
        Self {
            flow_id: FlowId::generate(),
            stream,
            peer_addr,
            local_addr,
            original_destination,
            destination_host: None,
            source_process,
            ingress: FlowIngress::transparent(TransparentFlowSource::Unattributed),
            upstream: UpstreamConnection::Deferred,
            traffic_observer: None,
        }
    }

    /// Replaces the generated identity with one supplied by a platform ingress.
    #[must_use]
    pub const fn with_flow_id(mut self, flow_id: FlowId) -> Self {
        self.flow_id = flow_id;
        self
    }

    /// Returns the stable identity of this accepted network flow.
    #[must_use]
    pub const fn flow_id(&self) -> &FlowId {
        &self.flow_id
    }

    /// Attaches the normalized ingress description used by hooks and diagnostics.
    #[must_use]
    pub fn with_ingress(mut self, ingress: FlowIngress) -> Self {
        if matches!(self.upstream, UpstreamConnection::Deferred)
            && let FlowIngress::ExplicitProxy { target, .. } = &ingress
        {
            self.upstream = UpstreamConnection::Direct {
                target: target.clone(),
                excluded_listener: self.local_addr,
            };
        }
        self.ingress = ingress;
        self
    }

    /// Attaches a destination hostname recovered by a transparent adapter.
    #[must_use]
    pub fn with_destination_host(mut self, destination_host: Option<String>) -> Self {
        self.destination_host = destination_host;
        self
    }

    /// Attaches a metadata-only byte observer to this flow.
    #[must_use]
    pub fn with_traffic_observer(mut self, observer: Arc<dyn TrafficObserver>) -> Self {
        self.stream = Box::new(ObservedStream::new(
            self.stream,
            observer.clone(),
            TrafficDirection::ClientToUpstream,
        ));
        self.traffic_observer = Some(observer);
        self
    }

    pub(super) fn with_existing_traffic_observer(
        mut self,
        observer: Arc<dyn TrafficObserver>,
    ) -> Self {
        self.traffic_observer = Some(observer);
        self
    }

    /// Reuses an upstream TCP stream established by the ingress adapter.
    ///
    /// Explicit proxy ingress resolves and connects before acknowledging a
    /// `CONNECT` request, so the MITM pipeline must consume that exact stream
    /// rather than opening a second connection.
    #[must_use]
    pub fn with_prepared_upstream(self, upstream: TcpStream) -> Self {
        self.with_prepared_stream(Box::new(upstream))
    }

    /// Reuses a byte tunnel, including any bytes read during its handshake.
    #[must_use]
    pub fn with_prepared_stream(mut self, upstream: BoxedDuplexStream) -> Self {
        self.upstream = UpstreamConnection::Prepared(upstream);
        self
    }

    pub(super) fn with_upstream_connection(mut self, upstream: UpstreamConnection) -> Self {
        self.upstream = upstream;
        self
    }

    /// Replays already-read bytes before the remaining client stream.
    #[must_use]
    pub fn with_read_prefix(self, prefix: Box<[u8]>) -> Self {
        if prefix.is_empty() {
            return self;
        }

        Self {
            flow_id: self.flow_id,
            stream: PrefixedDuplexStream::new(prefix, self.stream).boxed(),
            peer_addr: self.peer_addr,
            local_addr: self.local_addr,
            original_destination: self.original_destination,
            destination_host: self.destination_host,
            source_process: self.source_process,
            ingress: self.ingress,
            upstream: self.upstream,
            traffic_observer: self.traffic_observer,
        }
    }
}
