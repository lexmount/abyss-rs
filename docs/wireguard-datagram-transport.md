# WireGuard datagram transport and one Broker upstream

## Data path

```text
explicit / framed macOS / TUN / Windows ingress
    -> configured network.upstream
    -> destination
```

Each connection uses the upstream snapshot it received at accept time. All
ingresses use the existing [network configuration](../crates/abyss-broker/src/network_config.rs).
The Broker has no address selectors, domain lists or adapter session API.
While an upstream is configured, a plugin may edit the request destination
but cannot replace that connection's proxy. Without a configured upstream,
existing request-level proxy behavior is unchanged. A failed proxy connection
is returned to the caller without retrying through another proxy or directly.

A local adapter can act as the only upstream using an ordinary authenticated
SOCKS5 listener. Its owner uses the existing authenticated
[`GET` and `PUT /v1/network/config`](../specs/broker-rest-api/openapi.yaml)
and manages credential files, replacement and restoration. Configuration
updates are durable. Existing connections keep their original snapshot.

## Shared WireGuard driver

The [WireGuard crate](../crates/abyss-wireguard) owns the packet device,
BoringTun driver, timers, address filters and userspace IP stacks.
Its caller supplies a connected datagram transport and keeps the tunnel
alive while streams need it. The existing MITM upstream opens a connected
UDP socket and retains its route registry. An adapter can supply an already
negotiated channel. Both use the same driver. Discovery, user identity,
signaling and access policy remain with the adapter.

## DNS over TCP

An authenticated loopback SOCKS5 upstream can carry one length-prefixed
IN A or AAAA question to a numeric address on port 53 or 5353. No extra
sections are allowed. The parser validates the request before dialing, checks
the reply ID and question, and closes after one response. This leaves HTTP
and TLS handling intact and rejects arbitrary binary passthrough. Resolver
selection and conversion to UDP belong to the adapter.

## Validation

- [Broker tests](../crates/abyss-broker/src/proxy/request_control.rs) cover
  plugin edits with and without a configured upstream. The
  [DNS tests](../crates/abyss-mitm/src/transparent/dns_tcp.rs) cover upstream
  eligibility, malformed requests and response correlation.
- Run `cargo test --locked -p abyss-wireguard -p abyss-mitm -p abyss-broker`.
  The [fixed UDP exercise](../scripts/blackbox_abyss_broker_wireguard.py)
  covers IPv4, IPv6, TLS, transfer, restart and macOS framed ingress.
- The desktop adapter exercise tests the same authenticated SOCKS5 upstream
  with explicit CONNECT and macOS frames. It checks DNS, independent HTTP
  receipts, rejection without fallback, and restoration of both a previous
  HTTP proxy and direct mode.

## Integration order

Publish `abyss-wireguard` before `abyss-mitm` in the next endpoint release.
The desktop consumer needs the shared crate and a Broker containing DNS
framing and upstream precedence. See [desktop PR #139](https://github.com/lexmount/AbyssApp/pull/139)
and its [adapter design](https://github.com/lexmount/AbyssApp/blob/task/netbird-sso-wireguard/docs/netbird-p2p-socks.md)
(access required). The runtime has no dependency on the desktop application.
