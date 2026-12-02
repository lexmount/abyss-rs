//! Routing through the broker's real macOS Network Extension adapter socket.

use std::{
    io::{ErrorKind, Read as _, Write as _},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    thread,
    time::Instant,
};

use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    BrokerProcess, POLL_INTERVAL, REST_TIMEOUT, complete_http_request_len, framed,
    loopback_ephemeral_addr, reserve_api_loopback_addr, write_flow_frame,
};

/// A half-closed NE request whose response can be read independently of other flows.
pub struct SimulatedFlow {
    stream: UnixStream,
    id: Uuid,
}

impl SimulatedFlow {
    pub fn submit(socket_path: &Path, upstream_addr: SocketAddr, request: &[u8]) -> Self {
        assert!(
            upstream_addr.ip().is_loopback(),
            "NE simulation requires a loopback fixture"
        );
        let flow_id = Uuid::new_v4();
        let mut stream = UnixStream::connect(socket_path)
            .expect("framed flow should connect to the real broker");
        stream
            .set_read_timeout(Some(REST_TIMEOUT))
            .expect("framed flow read timeout should configure");
        let open = serde_json::to_vec(&json!({
            "flow_id": flow_id,
            "platform": "macos",
            "protocol": "tcp",
            "source_pid": null,
            "source_pid_version": null,
            "source_process": "/usr/local/bin/acme-agent",
            "source_application_id": "com.acme.agent",
            "destination_host": "gateway.example",
            "destination_ip": upstream_addr.ip(),
            "destination_port": upstream_addr.port(),
            "original_tls_sni": null
        }))
        .expect("FlowOpen should serialize");
        write_flow_frame(&mut stream, 1, 0, flow_id, &open);

        write_flow_frame(&mut stream, 2, 1, flow_id, request);
        let close = serde_json::to_vec(&json!({
            "flow_id": flow_id,
            "reason": "request_complete"
        }))
        .expect("FlowClose should serialize");
        write_flow_frame(&mut stream, 3, 1, flow_id, &close);

        Self {
            stream,
            id: flow_id,
        }
    }

    pub fn response(mut self) -> Vec<u8> {
        framed::read_response(&mut self.stream, self.id)
    }
}

fn start_broker() -> (BrokerProcess, PathBuf) {
    let api = reserve_api_loopback_addr();
    let socket =
        std::env::temp_dir().join(format!("ne-{}-{}.sock", std::process::id(), api.port()));
    let mut broker = BrokerProcess::spawn_framed_unix(api, &socket);
    broker.wait_for_running();
    (broker, socket)
}

/// A distinct origin for each route. Delay its reply until the test chooses to release it.
struct Origin {
    listener: TcpListener,
    marker: &'static str,
}

impl Origin {
    fn bind(marker: &'static str) -> Self {
        let listener = TcpListener::bind(loopback_ephemeral_addr()).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { listener, marker }
    }

    fn submit(&self, socket: &Path) -> SimulatedFlow {
        let marker = self.marker;
        let request = format!(
            "POST /{marker} HTTP/1.1\r\nHost: gateway.example\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{marker}",
            marker.len()
        );
        SimulatedFlow::submit(
            socket,
            self.listener.local_addr().unwrap(),
            request.as_bytes(),
        )
    }

    fn receive(&self) -> TcpStream {
        let start = Instant::now();
        let mut stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err)
                    if err.kind() == ErrorKind::WouldBlock && start.elapsed() < REST_TIMEOUT =>
                {
                    thread::sleep(POLL_INTERVAL);
                }
                Err(err) => panic!(
                    "origin {} did not receive its connection: {err}",
                    self.marker
                ),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(REST_TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(REST_TIMEOUT)).unwrap();

        let mut request = Vec::new();
        while complete_http_request_len(&request).is_none_or(|len| request.len() < len) {
            let mut chunk = [0_u8; 512];
            let count = stream.read(&mut chunk).unwrap();
            assert!(
                count > 0,
                "origin {} received an incomplete request",
                self.marker
            );
            request.extend_from_slice(&chunk[..count]);
        }
        let (line, body) = http_parts(&request);
        assert_eq!(
            line,
            format!("POST /{} HTTP/1.1", self.marker),
            "request path at destination"
        );
        assert_eq!(body, self.marker, "request body at destination");
        stream
    }

    fn reply(&self, mut stream: TcpStream, flow: SimulatedFlow) {
        let body = format!("reply from {}", self.marker);
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        drop(stream);
        assert_eq!(
            http_parts(&flow.response()),
            ("HTTP/1.1 200 OK", body.as_str()),
            "status and complete body delivered to the submitting client"
        );
    }
}

fn http_parts(bytes: &[u8]) -> (&str, &str) {
    let (head, body) = std::str::from_utf8(bytes)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap();
    (head.lines().next().unwrap(), body)
}

#[test]
fn overlapping_flows_route_to_their_own_origins_and_clients() {
    let (mut broker, socket) = start_broker();
    let first = Origin::bind("alpha");
    let second = Origin::bind("bravo");
    let first_flow = first.submit(&socket);
    let second_flow = second.submit(&socket);

    let first_request = first.receive();
    let second_request = second.receive();
    second.reply(second_request, second_flow);
    first.reply(first_request, first_flow);
    broker.shutdown();
    broker.wait_for_exit();
}

#[test]
fn refused_upstream_allows_a_subsequent_flow() {
    let (mut broker, socket) = start_broker();
    // Reserve this destination for the whole exchange without accepting connections.
    let refused = tokio::net::TcpSocket::new_v4().unwrap();
    refused.bind(loopback_ephemeral_addr()).unwrap();
    let response = SimulatedFlow::submit(
        &socket,
        refused.local_addr().unwrap(),
        b"GET /refused HTTP/1.1\r\nHost: gateway.example\r\nConnection: close\r\n\r\n",
    )
    .response();
    let (status, body) = http_parts(&response);
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
    let error: Value = serde_json::from_str(body).unwrap();
    assert_eq!(error["error"]["code"], "upstream_connection_failed");

    let healthy = Origin::bind("healthy");
    let flow = healthy.submit(&socket);
    healthy.reply(healthy.receive(), flow);
    broker.shutdown();
    broker.wait_for_exit();
}
