# NetBird embedded transport and authorization

The macOS runtime needs an encrypted path to authorized destinations even
when UDP hole punching fails. One short-lived process per Host session runs
the official NetBird client/embed v0.85.2 in userspace. The SDK owns Signal,
ICE, WireGuard, peer routes and automatic Relay selection. The fixed WireGuard
upstream remains independent. There is no host interface or host resolver
configuration and no dependency on an installed client.

## Identity and policy

The existing private pipe contract and browser PKCE exchange remain intact.
Register with the official Management client, using the Host key, then start
embed with only that key. Require HTTPS Signal on every Management login,
including the SDK's own reconnects, before it can send Signal credentials.
Only the separate lab build accepts its designated HTTP loopback server.
Compare the registered address and public identity
with the SDK state. Only the Host retains a device secret. A diagnostic uses
Login and a peer-only echo. Never log provider messages or pipe contents.

A snapshot can miss a revocation. The pinned build applies a small patch
to the verified upstream tree before compilation. It restricts outgoing
metadata to a pseudonymous host, platform and versions. Disable static
inventory collection before it can query cloud metadata services or read
hardware identifiers. The macOS login path uses only platform and SDK
version information. A test intercepts HTTP during discovery and checks
that no inventory or probes are produced. The patch rejects posture
requests, and synchronously invalidates old connections before the engine
applies a changed map. Both legacy and component maps use the engine's
decoder. Treat a failed sync or disconnection as loss of authorization.
Keep the original map for access checks. Reject any overlap among
matching non-default IPv4 prefixes, even if a matching manual route
is absent from the engine. Strip DNS, manual, dynamic and
default routes from the SDK view to prevent background lookups. Turn off
flow and metric exports. Before sending a DNS transaction or making a
TCP connection, require the corresponding connected peer and unique
installed prefix. A route change can finish after the map handler returns.
Read the recorder's local peer snapshot on each dial. Refresh WireGuard
statistics locally for verification. Full SDK health probes make a remote
call under the policy synchronization lock and would stall revocation
under load. Test revocation with both live and unresolved connections.
Review these hooks and dependency replacements on each SDK upgrade.

Only the authenticated loopback TCP CONNECT listener can initiate a
request. Resolve exact peers locally. For approved DNS suffixes, query
the authorized static route's resolver through a numeric UDP socket,
validate the transaction and authorize the resulting IPv4 and TCP port.
No system resolver, direct retry, or secondary proxy participates. A live
DNS exchange and handshake precede publication and repeat on request
and every minute. The Host owns installation and restoration.

## Distribution and evidence

Review [Endpoint #158](https://github.com/lexmount/abyss-rs/pull/158)
with [AbyssApp #147](https://github.com/lexmount/AbyssApp/pull/147).
Release the helper with Endpoint 3.4.0. The workspace, its internal
dependencies and the Python and TypeScript SDK manifests share that version.
The version tag triggers the five native endpoint archives and the Rust
packages. Use the [release checks](cli-release.md) and the
[registry dry run](crates-io-release.md) before tagging the merged commit.
The desktop pin follows publication of the five verified archives and
the matching `abyss-mitm` crate. The standalone product CLI has its own pin.

The Go helper lives in [go/abyss-netbird](../go/abyss-netbird) outside
the Cargo workspace. Its build reads the workspace version from the root
manifest. The release workflow watches this directory for changes and
builds the binary into the same staging directory as the Rust executables.

Both macOS archives carry the same executable. Package that revision with
the [Host integration](https://github.com/lexmount/AbyssApp/blob/task/netbird-go-sdk-relay/docs/netbird-go-sdk-relay.md).
Run `make test-netbird` and the [isolated Broker exercise](../scripts/blackbox_netbird.py)
before delivery. Compare P2P and automatic relay with direct UDP blocked,
and report forced relay separately. Verify signed upgrade, identity,
DNS and service receipts with an authorized enterprise separately.
See the local review report at task-artifacts/netbird-go-sdk-relay/report.html.
