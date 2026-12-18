# Scoped SOCKS5 sessions and a shared WireGuard transport

An application can already configure a default upstream for all Broker traffic.
A local adapter needs to handle a subset of connections while unrelated traffic
keeps its existing upstream. It may also negotiate a datagram channel that cannot
be replaced by a fresh UDP socket to the same address.

## Data path

```text
explicit / framed macOS / TUN ingress
    -> select by original destination
       -> match: pinned loopback SOCKS5 -> adapter -> negotiated datagrams
       -> miss:  existing default upstream, including fixed UDP WireGuard
```

The [WireGuard crate](../crates/abyss-wireguard) owns the packet device,
BoringTun driver, timers, address filters and userspace IP stacks.
Its caller supplies a connected datagram transport and keeps the tunnel
alive while streams need it. The existing MITM upstream opens a connected
UDP socket and retains its route registry. An adapter can supply an already
negotiated channel. Both use the same driver. Discovery, user identity,
signaling and access policy remain with the adapter.

## Control contract

The authenticated [Broker API](../specs/broker-rest-api/openapi.yaml)
accepts one ephemeral session at a time.

- `PUT /v1/network/session` installs or replaces a UUID, loopback port,
  64-hex-digit password, canonical IPv4 prefixes and DNS suffixes. A refresh
  renews the 150-second lease. The SOCKS5 username is `abyss`.
- `DELETE /v1/network/session` removes the session only for the matching UUID.
  A delayed disconnect cannot delete a newer owner's route.
- Each new flow snapshots the active selection. DNS matches use label
  boundaries. When a macOS frame supplies a name and a matching numeric IP,
  the IP can select the scoped route before host resolution. A selected
  next hop cannot be replaced by a request override. Connection failure
  propagates to the caller without a direct retry.
- Existing network configuration, its GET response and saved settings exclude
  the session and password. No persistent migration or system route is needed.

## DNS over TCP

Only a pinned numeric destination on port 53 or 5353 can accept a single
length-prefixed IN A or AAAA question without extra sections. The parser
validates the request before dialing, checks the reply ID and question,
and closes the stream after one reply. This preserves normal HTTP and TLS
handling and rejects arbitrary binary passthrough. Resolver selection and
any conversion to UDP belong to the adapter.

## Validation

- [Selection tests](../crates/abyss-broker/src/network_config/tests.rs) cover
  subnet and suffix matches, invalid selectors, replacement, removal and
  separation from persisted configuration.
- [DNS tests](../crates/abyss-mitm/src/transparent/dns_tcp.rs) cover invalid
  framing and response correlation. The [contract test](../sdks/python/tests/test_openapi_contract.py)
  checks the API surface.
- Run `cargo test --locked -p abyss-wireguard -p abyss-mitm -p abyss-broker`.
  On macOS the run passed 459 tests. The opt-in Keychain trust-store test
  remained disabled. The [fixed UDP exercise](../scripts/blackbox_abyss_broker_wireguard.py)
  passed with a Linux kernel peer, IPv4, IPv6, TLS, transfer, restart and
  macOS framed ingress.
- A separate local adapter exercise verified SOCKS authentication, scoped DNS,
  HTTP receipts, default routing on a miss and session removal. A command
  started by a local Codex CLI also received a matching DNS reply through
  CONNECT with matching tunnel counters and no default upstream attempts.
  This does not establish transparent capture of every process.

## Integration order

Publish `abyss-wireguard` before `abyss-mitm` in the next coordinated endpoint
release. The desktop consumer needs both the shared crate and a Broker
containing the session API. See [desktop PR #139](https://github.com/lexmount/AbyssApp/pull/139)
and its [adapter design](https://github.com/lexmount/AbyssApp/blob/task/netbird-sso-wireguard/docs/netbird-p2p-socks.md)
(access required). The runtime has no dependency on the desktop application.
