//! One encrypted peer and owned TCP/IP stacks; no operating-system route changes.

#![expect(
    clippy::multiple_crate_versions,
    reason = "BoringTun and smoltcp depend on incompatible transitive bitflags versions."
)]

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::AbortHandle,
    time,
};
use tokio_smoltcp::{
    Net, NetConfig, TcpStream,
    smoltcp::{
        iface,
        wire::{HardwareAddress, IpCidr},
    },
};

mod device;
pub use device::PacketDevice;

/// A connected, message-preserving transport. Receiving must be cancel-safe.
pub trait Datagram: Send + Sync + 'static {
    /// Send exactly one encrypted datagram.
    fn send(&self, data: &[u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// Read one encrypted datagram into the supplied buffer.
    fn recv(&self, data: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
}

impl Datagram for UdpSocket {
    async fn send(&self, data: &[u8]) -> io::Result<usize> {
        self.send(data).await
    }
    async fn recv(&self, data: &mut [u8]) -> io::Result<usize> {
        self.recv(data).await
    }
}

/// Inputs are supplied by the authenticated owner of this peer.
pub struct Settings<'a> {
    pub private: StaticSecret,
    pub peer: PublicKey,
    pub preshared: Option<[u8; 32]>,
    pub addresses: &'a [IpAddr],
    pub allowed_ips: &'a [ipnet::IpNet],
    pub mtu: usize,
    pub keepalive: Option<u16>,
}

/// Authenticated tunnel traffic, excluding handshake packets.
#[derive(Clone, Default)]
pub struct Traffic {
    pub established: bool,
    pub sent: usize,
    pub received: usize,
}

/// The route and every target stream retain this owner; dropping it stops the driver.
pub struct Tunnel {
    pub peer: SocketAddr,
    traffic: watch::Receiver<Traffic>,
    stacks: Box<[(IpAddr, Net)]>,
    driver: AbortHandle,
}

impl Tunnel {
    #[must_use]
    pub fn is_running(&self) -> bool {
        !self.driver.is_finished()
    }

    /// Start a single peer on an already connected transport.
    /// # Errors
    /// Rejects invalid address sets, MTUs or a non-contributory peer key.
    /// # Panics
    /// Requires a running Tokio runtime.
    pub fn start<D: Datagram>(
        settings: Settings<'_>,
        peer: SocketAddr,
        socket: D,
    ) -> io::Result<Arc<Self>> {
        if settings.addresses.is_empty()
            || settings.allowed_ips.is_empty()
            || !(1280..=1420).contains(&settings.mtu)
            || !settings
                .private
                .diffie_hellman(&settings.peer)
                .was_contributory()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid WireGuard peer",
            ));
        }
        let (updates, traffic) = watch::channel(Traffic::default());
        let (outgoing, packets) = mpsc::channel(64);
        let (stacks, incoming): (Vec<_>, Vec<_>) = settings
            .addresses
            .iter()
            .map(|address| {
                let (sender, receiver) = mpsc::channel(64);
                let device = PacketDevice::new(receiver, outgoing.clone(), settings.mtu);
                let mut interface = iface::Config::new(HardwareAddress::Ip);
                let random = uuid::Uuid::new_v4();
                interface.random_seed =
                    u64::from_ne_bytes(random.as_bytes()[..8].try_into().expect("UUID prefix"));
                let prefix = if address.is_ipv4() { 32 } else { 128 };
                let config = NetConfig::new(
                    interface,
                    IpCidr::new((*address).into(), prefix),
                    vec![(*address).into()],
                );
                (
                    (*address, Net::new(device, config)),
                    StackInput {
                        address: *address,
                        sender,
                    },
                )
            })
            .unzip();
        drop(outgoing);
        let tunn = Tunn::new(
            settings.private,
            settings.peer,
            settings.preshared,
            settings.keepalive,
            1,
            None,
        );
        let driver = Driver {
            socket,
            tunn,
            packets,
            incoming: incoming.into_boxed_slice(),
            allowed_ips: settings.allowed_ips.into(),
            updates,
            peer,
        };
        let handle = tokio::spawn(driver.run());
        Ok(Arc::new(Self {
            peer,
            stacks: stacks.into_boxed_slice(),
            driver: handle.abort_handle(),
            traffic,
        }))
    }

    /// Current counters for this session only.
    #[must_use]
    pub fn traffic(&self) -> Traffic {
        self.traffic.borrow().clone()
    }

    /// Borrow the stack for a specific address family. The caller enforces outbound policy.
    /// # Errors
    /// Fails when the requested family was not configured.
    pub fn stack(&self, address: IpAddr) -> io::Result<&Net> {
        let net = self
            .stacks
            .iter()
            .find(|(ip, _)| ip.is_ipv4() == address.is_ipv4())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no WireGuard address for target family",
                )
            })?;
        Ok(&net.1)
    }

    /// Open a TCP connection after the caller has authorized its target.
    /// # Errors
    /// Returns socket and address family failures.
    pub async fn connect(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.stack(address.ip())?.tcp_connect(address).await
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Routes decrypted packets to the stack owning their destination address.
struct StackInput {
    address: IpAddr,
    sender: mpsc::Sender<io::Result<Vec<u8>>>,
}

struct Driver<D> {
    socket: D,
    updates: watch::Sender<Traffic>,
    tunn: Tunn,
    packets: mpsc::Receiver<Vec<u8>>,
    incoming: Box<[StackInput]>,
    allowed_ips: Box<[ipnet::IpNet]>,
    peer: SocketAddr,
}

impl<D: Datagram> Driver<D> {
    async fn run(mut self) {
        if self.pump().await.is_err() {
            // Wake stack readers with a generic error, without logging decrypted
            // traffic or handshake/key material supplied by the peer.
            self.incoming.iter().for_each(|input| {
                let _result = input.sender.try_send(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "WireGuard datagram transport failed",
                )));
            });
        }
    }

    #[expect(
        clippy::integer_division_remainder_used,
        reason = "Tokio's randomized select uses modulo internally for fair scheduling."
    )]
    async fn pump(&mut self) -> io::Result<()> {
        let mut receive = vec![0; 0x0001_0000].into_boxed_slice();
        let mut output = vec![0; 0x0001_0000].into_boxed_slice();
        let mut timers = time::interval(Duration::from_millis(250));
        timers.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                packet = self.packets.recv() => {
                    let Some(packet) = packet else { return Ok(()); };
                    let result = self.tunn.encapsulate(&packet, &mut output);
                    Self::dispatch(&self.socket, &self.incoming, &self.allowed_ips, result).await?;
                }
                received = self.socket.recv(&mut receive) => {
                    let length = received?;
                    if length == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
                    let mut result = self.tunn.decapsulate(Some(self.peer.ip()), &receive[..length], &mut output);
                    // Only a network result requests draining queued datagrams.
                    // Follow that variant directly instead of mirroring it in a flag.
                    while let TunnResult::WriteToNetwork(packet) = result {
                        self.socket.send(packet).await?;
                        result = self.tunn.decapsulate(None, &[], &mut output);
                    }
                    if matches!(result, TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..)) {
                        let (age, sent, received, _, _) = self.tunn.stats();
                        self.updates.send_replace(Traffic { established: age.is_some(), sent, received });
                    }
                    Self::dispatch(&self.socket, &self.incoming, &self.allowed_ips, result).await?;
                }
                _ = timers.tick() => {
                    let result = self.tunn.update_timers(&mut output);
                    Self::dispatch(&self.socket, &self.incoming, &self.allowed_ips, result).await?;
                }
            }
        }
    }

    async fn dispatch(
        socket: &D,
        incoming: &[StackInput],
        allowed_ips: &[ipnet::IpNet],
        result: TunnResult<'_>,
    ) -> io::Result<()> {
        let (packet, source) = match result {
            TunnResult::WriteToNetwork(packet) => {
                socket.send(packet).await?;
                return Ok(());
            }
            TunnResult::WriteToTunnelV4(packet, ip) => (packet, IpAddr::V4(ip)),
            TunnResult::WriteToTunnelV6(packet, ip) => (packet, IpAddr::V6(ip)),
            // Invalid unauthenticated datagrams are discarded; they must not kill
            // active streams. Retransmission and rekeying remain BoringTun-owned.
            TunnResult::Done | TunnResult::Err(_) => return Ok(()),
        };
        if !allowed_ips.iter().any(|network| network.contains(&source)) {
            return Ok(());
        }
        let Some(destination) = Tunn::dst_address(packet) else {
            return Ok(());
        };
        if let Some(input) = incoming.iter().find(|input| input.address == destination) {
            // UDP cannot exert end-to-end backpressure. Drop at the bounded queue
            // instead of stalling handshakes; the inner TCP connection retransmits.
            let _result = input.sender.try_send(Ok(packet.to_vec()));
        }
        Ok(())
    }
}
