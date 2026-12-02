# Broker ingress lifecycle

Startup configuration version 2 stores the listeners in the ordered `proxy`
array. Each `[[proxy]]` table configures one distinct mode. For example:

```toml
schema_version = 2

[[proxy]]
mode = "macos_network_extension"

[[proxy]]
mode = "explicit"
listen_addr = "127.0.0.1:0"
```

To migrate a v1 file, set `schema_version = 2`, change the old `[proxy]` and
each `[[proxy.additional_ingresses]]` header to `[[proxy]]`, and move
`[proxy.upstream]` to the top-level `[upstream]` table. Specify a mode in each
entry. An omitted list uses the platform default. An explicitly empty list
fails validation. Distributions must update the startup file together with the
broker binary. Runtime policy files continue to use schema version 1.

Endpoint 3.0.0 is the first release with this startup format. Upgrade the broker
and its startup configuration together. The [release checks](cli-release.md)
verify the archived binaries on macOS, Windows and Linux.

Place the macOS Network Extension or Windows WFP listener first. Desktop
adapters read the first listener through the singular status fields. The CLI
finds its `explicit_http` listener by source. Its `--port` option updates only
that listener. All listeners share the upstream route and broker policies.

The CLI and broker read both TOML file formats through `abyss-broker-config`.
It owns schema versions, defaults and validation for diagnostics, CA paths,
listeners, upstream settings, and runtime policy. It uses the native MITM
and hook policy types. The broker binds listeners and applies policy updates. The CLI validates
the configuration before writing a new port or starting platform services. The
broker resolves the complete plan before binding. A single
worker owns the bound listeners, selects ready accepts fairly and shares one
connection limit and shutdown deadline across them. Connection preparation
runs in the existing per-connection tasks. Partial startup releases earlier
bindings. Fatal worker exit follows the existing supervision path for the
entire run.

The status API lists all bound endpoints in configuration order. The legacy
mode and endpoint fields describe the first listener so existing consumers
keep their single-listener interpretation. Source-specific clients can select
an entry by source. The default configuration selects the same listener as
before.

Verification covers configuration validation, both endpoints on a single
broker process, rollback on the second bind, and single-listener regressions.
The task also requires a live macOS Network Extension for desktop verification.
