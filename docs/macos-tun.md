# Standalone macOS TUN ingress

Set the standalone broker's proxy mode to `macos_tun` to receive IPv4 and IPv6
TCP flows through a native utun. Start the broker with permission to open the
macOS kernel control socket (normally root). Use the normal broker configuration
and a private state directory. The existing Network Extension bridge is still
the macOS default.

```toml
schema_version = 1
[proxy]
mode = "macos_tun"
```

On each start, the kernel allocates an available interface. Read its actual
`device_name` from `GET /v1/proxy/status` on the authenticated loopback API.
The ingress reports `source=macos_tun` and a null TCP listen address. Configure
an interface address and routes for the intended client traffic after startup.
Routes must exclude the broker's own upstream connections. One option is a
separately reachable HTTP CONNECT next hop configured under `[proxy.upstream]`.
Select only destinations intended for TCP observation. Leave DNS and other UDP
traffic on the ordinary network. Remove the test routes when finished. Closing
the descriptor releases the interface. Read status again after a restart.

For example, on an isolated test host, use the interface name just returned by
the broker to create a single documentation-address peer. With a reachable
test upstream configured, TCP clients can connect to that peer. Check the route
before running a client.

```sh
sudo ifconfig "$device" inet 192.0.2.247 192.0.2.248 netmask 255.255.255.255 up
route -n get 192.0.2.248
```

The OS adapter owns the device descriptor. The existing tun-rs dependency
removes and restores the Darwin address-family header at the device boundary.
Both platforms share the packet loop, bounded flow admission, TCP reassembly,
half-close handling, policy routing within the broker and shutdown supervisor
described in [Linux TUN ingress](linux-tun.md). Linux continues to require its
administrator-provisioned persistent device. The Agent event contract stays the
same. Flows from the native macOS adapter carry the diagnostic label
`macos_tun`. The status schema and its Rust, Python and TypeScript consumers
accept the additional ingress identity.

## Validation

Build with `cargo build --locked -p abyss-broker`, then run
`sudo python3 scripts/blackbox_abyss_broker_macos_tun.py` on macOS with
Python 3.10+ and OpenSSL installed. The fixture routes a documentation IPv4
peer and a single documentation IPv6 host through the new interface. Its
loopback HTTP CONNECT next hop forwards to local HTTP and TLS test origins.
Interface closure releases the scoped routes.

Exercise config and status serialization, the shared packet stack, native
interface allocation, TCP round trips, shutdown and restart. Validate real
Codex CLI and Claude Code CLI runs on macOS with proxy variables cleared,
correlating their requests with Agent events received from this broker.
Keep the prompts and credentials out of published logs. The task's merge
criteria also require successful GitHub CI on the submitted commit.
