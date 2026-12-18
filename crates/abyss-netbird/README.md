# abyss-netbird

A userspace NetBird client for a host application. It handles Management
login and map updates, Signal, ICE, route and peer permissions, tunnel DNS
and an authenticated loopback SOCKS5 listener. It shares the
[WireGuard driver](../abyss-wireguard) with the fixed UDP implementation.
It creates no system interface and makes no host routing or DNS changes.

## Session contract

Start one process per connection using private stdin and stdout pipes.
The first argument is a canonical HTTPS Management origin with an explicit
port, for example `https://vpn.example:443`. The optional second argument
selects a one-shot peer HTTP echo at an IPv4 address and port.

- The host supplies a persistent 32-byte device secret on stdin and keeps
  the pipe open. Use byte `0x01` to request a new check. Close stdin to
  end the session. Never put credentials in arguments or logs.
- Read newline-delimited JSON events from stdout. Keep the entire stream
  private. A `browser` event carries the interactive authorization URL.
  The helper receives the PKCE callback on loopback port 53000.
- In persistent mode the helper verifies WireGuard and a response from
  the advertised primary resolver. The `upstream` event contains a
  session ID, port and password. Use the SOCKS5 username `abyss` with that
  password. Wait for `verified` and successful installation before reporting
  a connected session. Repeated checks may report the same listener.
- The caller owns [Broker configuration](../../docs/wireguard-datagram-transport.md)
  and credential storage. Restore the previous upstream on shutdown or
  failure only if the caller still owns the active configuration.

Only direct UDP candidates are supported. The client validates TCP targets
against exact peer addresses or unambiguous static IPv4 subnets. A changed
map drops the current streams. Unsupported destinations fail closed.
A failed lookup never falls back to the system resolver.

## Build and verify

```sh
cargo build --locked -p abyss-netbird
cargo test --locked -p abyss-netbird
ABYSS_TEST_ICE_ROLE=controlled make test-blackbox-netbird
ABYSS_TEST_ICE_ROLE=controlling make test-blackbox-netbird
```

The [isolated exercise](../../scripts/blackbox_netbird.py) uses Docker,
Python 3, ports 18471 and 53000, and a stock Linux peer. It checks the
handshake, HTTP receipts, refusal without fallback and upstream restoration.
Only the test build accepts a plaintext loopback Management origin.
To run the peer diagnostic alone, use `python3 scripts/blackbox_netbird.py`.

Both macOS ARM64 endpoint archives include the helper. The public CLI
installer leaves it out of the user's PATH. The host distributor handles
bundling, code signing and secure device storage.
