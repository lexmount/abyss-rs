# HTTPS connector plugin

The standalone `abyss-connector-plugin` executable connects to the existing broker plugin socket using the Rust SDK. The broker, plugin protocol, SDK and backend uploader have no connector-specific responsibilities. Stopping the connector stops external HTTPS callbacks. Stopping the backend uploader leaves connector delivery and administration available.

## Callback binding

Each enabled destination selects a set of callback kinds. Each kind binds a typed SDK handler to a destination and returns a running session. The registry supervises those sessions and has no dependency on their input or return types. A callback that needs a reply can bind a request handler and decode its own response into the SDK's expected type. Adding a kind requires a new binding, an explicit wire contract, and tests for its permission, timeout and response semantics.

This version registers only the SDK observation capability for `agent_event`. The request and response observations use the same typed `BrokerMessage::AgentEvent` envelope as a local subscriber. The HTTPS response body is ignored. Unknown callback kinds are rejected. The manager keeps its own SDK connection to detect broker shutdown and discards its observations. Only enabled destinations generate HTTPS requests.

An event can include conversation content allowed by the broker's capture policy. Operators should enable only trusted recipients. Each destination uses verified HTTPS with redirects and system proxies disabled. Optional bearer credentials go only to the configured destination. Delivery is ordered per destination and best effort. Failed requests do not block other destinations or the backend uploader.

## Operations

Start the plugin with `abyss-connector-plugin --broker-startup-info PATH`. The process publishes its ephemeral IPv4 loopback address, broker and plugin PIDs, and rotating operator credential and per-process TLS certificate in `connector-control/connection.json` beside that startup record. GET and POST on the plugin's pinned HTTPS loopback `/v1/connectors` list and change the registry. The broker and the backend uploader have no such route. The private registry defaults to `$ABYSS_HOME/connectors/registry.json` or the runtime directory when that variable is absent. A corrupt registry prevents this plugin from starting. The broker and backend uploader continue independently.

The CLI command `abyss connector add https://receiver.example/events` creates a disabled connector. Use `--bearer-stdin` for an optional credential and `abyss connector enable ID` to enable it. The CLI can also list, disable and delete entries. CLI, TUI and native hosts use the same private operator API. Unix hosts can grant read access through a provisioned setgid operator directory. Windows hosts can grant read access to one provisioned operator SID. Listed entries omit destination credentials.

The CLI can launch its sibling connector executable for a personal runtime. Packaged desktop hosts supervise the plugin separately. Set `ABYSS_CONNECTOR_RUNTIME_DIR` or `product.dashboard.connector_runtime_directory` to select the desktop runtime.

The [black-box test](../scripts/blackbox_https_connectors.py) exercises authentication, policy, isolation and event parity. Pass `--codex` to run the installed Codex against a local Responses fixture and HTTPS receiver with an empty Codex home. See the [desktop PR](https://github.com/lexmount/AbyssApp/pull/117) for native integration.
