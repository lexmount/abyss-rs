# Abyss Delivery Plugin

`abyss-delivery-plugin` is the official out-of-process HTTP consumer for
`abyss-broker` Agent events. The broker never reads this plugin's destination,
credential, or failed-delivery spool.

With no configuration, the plugin connects through normal `abyss-sdk`
discovery and sends events without authentication to
`http://127.0.0.1:8080/v1/agent-usage/events`. Packaged products pass their
shared `product-config.json`; delivery settings live under `delivery_worker`:

```json
{
  "schema_version": 1,
  "product": {
    "kind": "host"
  },
  "delivery_worker": {
    "plugin_id": "lexmount.abyss.delivery",
    "delivery": {
      "endpoint": "https://abyss.example.com/v1/agent-usage/events",
      "spool_enabled": true,
      "spool_path": "delivery/failed-events.jsonl"
    },
    "authentication": {
      "mode": "managed_bearer"
    }
  }
}
```

In managed mode, the CLI or Host App performs SSO and hot-updates the worker
through the v1 Delivery Control API documented at
`specs/delivery-control/v1/README.md`. The worker keeps the synchronized token
only in memory; the owning product resends its authoritative stored credential
after a worker restart. Login, refresh, and logout do not restart the worker.
Static `authorization_header_file` and
`cookie_header_file` modes remain available for deployments that provision a
complete header file. Relative credential and spool paths are resolved from the
configuration file directory. Changing the endpoint or authentication mode
requires only a process restart, not a rebuild.

The SDK discovers the broker endpoint in this order:

1. `broker_endpoint` in the plugin configuration;
2. `ABYSS_BROKER_PLUGIN_ENDPOINT`;
3. the JSON file named by `ABYSS_BROKER_STARTUP_INFO`;
4. `$ABYSS_HOME/runtime/startup-info.json`.

Unix platforms use a Unix domain socket. Windows uses the Named Pipe endpoint
advertised in the same startup information contract.

Product launchers may additionally pass `--startup-info-file`. A launcher that
owns the broker process also passes `--broker-pid`; a system process manager can
instead point `ABYSS_BROKER_STARTUP_INFO` at the broker-owned startup record.
The worker writes its selected readiness path only after its loopback control
listener is bound and the broker accepts the plugin handshake. The record
contains both process IDs plus the control endpoint and local token-file path.
Startup replay runs after readiness is published. A slow or unavailable
destination can delay delivery while the connected worker remains ready.
It removes the record and token when the event stream closes. These private
lifecycle flags let a product distinguish a connected worker from a process
that was merely spawned; they do not add plugin management to the public CLI.

### Personal session privacy

With a personal `abyss deploy-local` store, start a user message with the
literal `%abyss%` to send only usage for that session from this message on.
For example, send `%abyss% Start here`. The prefix is case sensitive and must
precede any whitespace. Start a new session to record content again. Past
uploads and pending retries remain intact. The marker goes to the model.
Broker inspection, security records and independent subscribers, including
HTTPS connectors, keep their own policies.

The deployment owner can set `delivery_worker.delivery.allow_session_usage_only`
to `true` for a **single-user** destination using `authorization_header_file`
or `cookie_header_file`. Leave this setting off for shared or mandatory audit
destinations. It defaults to false and has no effect in managed or anonymous
mode. New personal stores enable it. Existing configurations need an explicit
opt-in and a worker restart. Regeneration respects a previous opt-out.

The worker needs a stable session ID and the current user text visible under
the existing capture policy. A missing or omitted command cannot take effect.
For host-wide unattributed Messages traffic the choice lasts only for
the current exchange. Without a response ID only the command itself can
be identified. Use a client with a stable session ID for session privacy.
The worker stores empty marker directories in `<spool_path>.usage-only/`,
including when retry spooling is disabled. Keep the state private, persistent
and dedicated to one owner. If a preference cannot be read or saved, the
worker returns an error before sending the affected event. See the
[design and limitations](../../docs/session-usage-only.md).

### Batch uploads

Set the following object under `delivery_worker.delivery` to group up to
three events or 1 MiB and flush a partial batch after 250 milliseconds.

```json
"batch": { "max_events": 3, "max_bytes": 1048576, "max_wait_ms": 250 }
```

All three settings are positive integers. Defaults are 1 event, 1 MiB and
250 ms. The byte limit includes JSON envelope bytes and separators. An event
larger than the limit travels alone. The first event starts the timer. A
broker close or graceful worker stop (SIGTERM or SIGINT on Unix, Ctrl+C or
Ctrl+Break on Windows) flushes the tail before exit. A forced kill can lose
the in-memory batch. Each failed batch is spooled and
replayed as one request with its original IDs when spooling is enabled.
