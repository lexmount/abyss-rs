# HTTPS connectors in the delivery plugin

The official `abyss-delivery-plugin` manages HTTPS destinations and delivers events. It works with the existing broker plugin protocol. There is no connector route, configuration, worker mode, or connector credential in the broker. Distributors that already start the official plugin can update it independently of the broker.

## Event delivery

Each enabled destination has its own SDK connection and asynchronous task inside the delivery plugin. The adapter uses the plugin's configured broker endpoint or normal SDK discovery and negotiates the existing agent event capability. After a successful enable handshake and registry write, it posts each typed `BrokerMessage::AgentEvent` to the destination. The envelope, fields and capture policy match a local subscriber's. Slow destinations have separate streams. Delivery is ordered per destination and best effort. A failed HTTP attempt is dropped. Redirects and proxies are disabled. A bearer, when configured, is sent only to its destination.

If the default backend and its configured spool cannot accept a live batch, the uploader reports the loss and continues with subsequent events. This preserves best-effort stream semantics without stopping connector management or healthy HTTPS destinations. Credential changes and shutdown retain their explicit flush/error handling.

An enabled destination reconnects when its stream closes. Disabling or deleting a destination cancels its task and waits for it to finish. Stopping the delivery plugin stops all HTTPS delivery. Restarting the plugin reloads enabled subscriptions from its private registry.

The configuration explicitly lists callback kinds. This revision supports only `agent_event`. The plugin requests no inspection capability. Future callback types belong in the adapter with the corresponding SDK capability, envelope and reply contract. Responses to an event POST never influence broker forwarding.

## Local administration

CLI, TUI and native Hosts discover the plugin through `delivery-worker-startup.json` for the selected runtime. The plugin serves GET and POST `/v1/connectors` on its own loopback control origin. List responses omit destination secrets. New records are disabled. The plugin allows ten seconds for registry admission and ten seconds for a new SDK handshake. Management clients allow thirty seconds per request.

The registry is `$ABYSS_HOME/connectors/registry.json` (or the connectors directory beside the control token when ABYSS_HOME is unset). The plugin atomically replaces the file inside a private directory. Its separate operator token rotates on every plugin start in `<delivery-control-token>.connectors/management.token`. Ordinary broker and delivery-status credentials cannot administer exports. A damaged registry or unsafe operator directory makes connector administration unavailable; the broker and ordinary delivery control still work. Repair the path and restart the plugin.

On Unix an installer can provision a setgid operator directory readable by a trusted group. On Windows the plugin protects the registry with a DACL and can grant read access to the separate management capability to one provisioned `ABYSS_CONNECTOR_OPERATOR_SID`.

## Use and verification

Use `abyss connector add https://receiver.example/events` followed by `abyss connector enable <id>`. Use `--bearer-stdin` to supply a secret. The CLI also supports list, disable and delete. The TUI Connectors page uses the same plugin. A product can select a desktop runtime with `product.dashboard.connector_runtime_directory`. For isolated testing set `ABYSS_CONNECTOR_RUNTIME_DIR`.

Treat the receiver as trusted with every field the local subscriber sees. An event can include paths, queries, host/session identifiers and capture-policy-allowed conversations, tool data and attachments. Choosing only the event callback does not anonymize it.

The [HTTPS black box](../scripts/blackbox_https_connectors.py) compares HTTPS frames with a concurrent SDK observer, exercises authentication, persistence and lifecycle, and checks that the broker returns 404 for connector management. Its optional `--codex` mode runs the installed Codex with an empty home and a local Responses API fixture. The [terminal black box](../scripts/blackbox_tui.py) exercises the CLI and TUI against the same delivery plugin.

The companion [desktop design](https://github.com/lexmount/AbyssApp/blob/task/broker-https-connectors/docs/broker-https-connectors.md) and [desktop PR](https://github.com/lexmount/AbyssApp/pull/117) cover Host integration.
