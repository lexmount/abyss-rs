# Broker ingress lifecycle

An endpoint may receive traffic from an explicit client while its platform
adapter is active. The static configuration keeps the primary listener in
`[proxy]`. Each optional `[[proxy.additional_ingresses]]` table adds a distinct
supported ingress mode. Endpoint options apply to their own listener. The
upstream route and broker policies belong to the whole process.

Use `[proxy]` for the macOS Network Extension or Windows WFP listener. Desktop
adapters discover their native endpoint through the singular status fields.
The broker rejects either adapter in an additional slot before binding. The
CLI finds its `explicit_http` listener by source, including when it is an
additional ingress. Its `--port` option updates only that listener.

The broker resolves and validates the complete plan before binding. A single
worker owns the bound listeners, selects ready accepts fairly and shares one
connection limit and shutdown deadline across them. Connection preparation
runs in the existing per-connection tasks. Partial startup releases earlier
bindings. Fatal worker exit follows the existing supervision path for the
entire run.

The status API lists all bound endpoints in configuration order. The legacy
mode and endpoint fields describe the primary listener so existing consumers
keep their single-listener interpretation. Source-specific clients can select
an entry by source. The default configuration selects the same listener as
before.

Verification covers configuration validation, both endpoints on a single
broker process, rollback on the second bind, and single-listener regressions.
The task also requires a live macOS Network Extension for desktop verification.
