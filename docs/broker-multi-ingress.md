# Broker ingress lifecycle

An endpoint may receive traffic from an explicit client while its platform
adapter is active. The static configuration keeps the primary listener in
`[proxy]`. Each optional `[[proxy.additional_ingresses]]` table adds a distinct
supported ingress mode. Endpoint options apply to their own listener. The
upstream route and broker policies belong to the whole process.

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
