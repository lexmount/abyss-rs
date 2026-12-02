# HTTPS connectors for broker events

A connector subscribes to the existing broker event stream and posts the v1
agent_event envelope to one administrator-configured HTTPS URL. The payload
retains the broker's capture-policy decisions. Conversation text, tool content,
images and application metadata can still contain private information.

Each enabled connector owns a Rust SDK plugin session inside the broker process.
It performs the usual platform IPC handshake. Separate sessions isolate slow
destinations, keep events ordered per destination and inherit the bounded,
best-effort broker event stream. An unsuccessful HTTP status or a timeout ends
that delivery attempt. HTTP redirects are disabled. The connector sends its own
optional bearer credential only to its configured destination.

The operator-authenticated local GET and POST /v1/connectors endpoints list and mutate
the broker's single registry. Commands operate on stable IDs. Responses omit
bearer secrets. A replacement file commits a change before the worker set is
updated. New subscriptions and reconnects use the broker's actual IPC endpoint.

The callback kind is explicit in the stored configuration and HTTP envelope.
Only agent_event is supported in this revision. A future decision callback
requires a distinct SDK subscription, typed reply and deadline at the adapter
boundary. An event recipient's HTTP body cannot affect broker forwarding.

Validation covers persistence, HTTPS-only destinations, authentication, actual
broker event delivery, capture policy and disabling or removing subscriptions.

## Operation

Use `abyss connector add https://receiver.example/events`, followed by
`abyss connector enable <id>`. For bearer authentication, pass `--bearer-stdin`
and supply the secret on standard input. Use `list`, `disable` and `delete`
with the same broker. Page 4 in the TUI operates on that registry. A distributor
can configure `product.dashboard.connector_runtime_directory` to select the
desktop broker. `ABYSS_CONNECTOR_RUNTIME_DIR` explicitly selects a test runtime.

The operator token is rotated on startup in `<broker-token-file>.connectors/management.token`.
Configuring a receiver requires read access to this capability. A Unix installer
can provision the directory setgid and group-readable for a trusted operator
group. The durable registry lives in a broker-owned private directory alongside
the runtime policy. On Windows a protected DACL grants the owner, Administrators
and SYSTEM access. New records start disabled. The callback subscription is
explicit even when the administrator accepts its default.

The adapter serializes the protocol crate's own `BrokerMessage::AgentEvent`.
The event can include the verbatim request path and query, device and session
identifiers and policy-allowed content. Deployments must trust the selected
receiver with all of those fields. Known credential headers have already been
redacted by the normalizer.

The [management contract](../specs/broker-rest-api/openapi.yaml),
[HTTPS black-box](../scripts/blackbox_https_connectors.py) and
[terminal black-box](../scripts/blackbox_tui.py) cover both administration
and delivery. Desktop clients require a broker release containing this change.
