# abyss-netbird

A userspace NetBird client for a host application. It handles Management
login and map updates, Signal, ICE, route and peer permissions, tunnel DNS
and an authenticated loopback SOCKS5 listener. It embeds the official
Go SDK and selects P2P or Relay automatically.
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

The client validates TCP targets
against exact peer addresses or unambiguous static IPv4 subnets. A changed
map drops the current streams. Unsupported destinations fail closed.
A failed lookup never falls back to the system resolver.

## Build and verify

```sh
bash crates/abyss-netbird/build.sh build ./abyss-netbird
make test-netbird
make test-blackbox-netbird
./abyss-netbird --license
```

Use Go 1.26.10 on Apple Silicon. The build checks the pinned SDK tarball
and applies [the privacy and revocation hooks](sdk.patch) in a temporary
copy. Set NETBIRD_SDK_ARCHIVE to a local copy to skip downloading it.
See the [design](../../docs/netbird-go-sdk-relay.md).

The [isolated exercise](../../scripts/blackbox_netbird.py) uses Docker,
Python 3, ports 18471 and 53000 and a stock Linux routing peer. It checks
both direct and relay paths through a static gateway, tunnel DNS, signed-in
identity reuse, Broker receipts, rejection and revocation. Only the separate
lab build accepts a plaintext loopback Management origin.

Both macOS ARM64 endpoint archives include the helper. The public CLI
installer leaves it out of the user's PATH. The host distributor handles
bundling, code signing and secure device storage.
