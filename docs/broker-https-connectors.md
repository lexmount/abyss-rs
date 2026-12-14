# HTTPS connector plugin

The standalone `abyss-connector-plugin` executable connects to the existing broker plugin socket using the Rust SDK. The broker, plugin protocol, SDK and backend uploader have no connector-specific responsibilities. Stopping the connector stops external HTTPS callbacks. Stopping the backend uploader leaves connector delivery and administration available.

## Callback binding

Each enabled destination selects a set of callback kinds. Each kind binds a typed SDK handler to a destination and returns a running session. The registry supervises those sessions and has no dependency on their input or return types. A callback that needs a reply can bind a request handler and decode its own response into the SDK's expected type. Adding a kind requires a new binding, an explicit wire contract, and tests for its permission, timeout and response semantics.

This version registers only the SDK observation capability for `agent_event`. The request and response observations use the same typed `BrokerMessage::AgentEvent` envelope as a local subscriber. The HTTPS response body is ignored. Unknown callback kinds are rejected. The manager keeps its own SDK connection to detect broker shutdown and discards its observations. Only enabled destinations generate HTTPS requests.

An event can include conversation content allowed by the broker's capture policy. Operators should enable only trusted recipients. Each destination uses verified HTTPS with redirects and system proxies disabled. Optional bearer credentials go only to the configured destination. Delivery is ordered per destination and best effort. Failed requests do not block other destinations or the backend uploader.

## Operations

Start the plugin with `abyss-connector-plugin --broker-startup-info PATH`. The process publishes its ephemeral IPv4 loopback address, broker and plugin PIDs, and rotating operator credential and per-process TLS certificate in `connector-control/connection.json` beside that startup record. GET and POST on the plugin's pinned HTTPS loopback `/v1/connectors` list and change the registry. The broker and the backend uploader have no such route. The private registry defaults to `$ABYSS_HOME/connectors/registry.json` or the runtime directory when that variable is absent. A corrupt registry prevents this plugin from starting. The broker and backend uploader continue independently.

The CLI command `abyss connector add https://receiver.example/events` creates a disabled connector. The desktop, CLI and TUI accept just the destination URL. Use `abyss connector enable ID` to enable it after setup. Existing static-bearer records still deliver with their saved credentials. The CLI can also list, disable and delete entries. CLI, TUI and native hosts use the same private operator API. Unix hosts can grant read access through a provisioned setgid operator directory. Windows hosts can grant read access to one provisioned operator SID. Listed entries omit destination credentials.

The CLI can launch its sibling connector executable for a personal runtime. Packaged desktop hosts supervise the plugin separately. Set `ABYSS_CONNECTOR_RUNTIME_DIR` or `product.dashboard.connector_runtime_directory` to select the desktop runtime.

The [black-box test](../scripts/blackbox_https_connectors.py) exercises authentication, policy, isolation and event parity. Pass `--codex` to run the installed Codex against a local Responses fixture and HTTPS receiver with an empty Codex home. See the [desktop PR](https://github.com/lexmount/AbyssApp/pull/117) for native integration.

## URL-only authorization

The plugin handles the operator-authenticated POST endpoint `/v1/connectors/setup`. Clients send `{"op":"start","url":"https://receiver.example/events"}`. A ready result means the subscription has been saved disabled. A waiting result contains a short-lived attempt ID and an HTTPS authorization URL. The native host opens the system browser. Clients poll with `{"op":"status","id":"..."}` and can cancel with `{"op":"cancel","id":"..."}`. Declined, cancelled, or expired attempts never enable a subscription.

Discovery uses a credential-free HEAD on the destination and GET for metadata. The plugin supports the RFC 9728 Bearer challenge and path-specific or origin-wide protected resource metadata, RFC 8414 issuer metadata and OpenID Connect Discovery. The resource must identify the destination or its parent on the same HTTPS origin. Anonymous receivers do not require browser interaction. Protected receivers must advertise their authorization server. Events are never used as discovery probes.

Abyss is a public native client. The issuer can accept RFC 7591 dynamic registration with `token_endpoint_auth_method=none`. For an issuer that requires pre-registration, an administrator can place an object mapping the exact issuer URL to its public client ID in the plugin's private `connectors/oauth-clients.json`. Register the IPv4 loopback redirect `http://127.0.0.1:{port}/oauth/callback/{issuer-hash}`, allowing an ephemeral port as specified by RFC 8252. The hash is the unpadded base64url SHA-256 digest of the exact issuer identifier. Authorization uses the code flow with S256 PKCE, random state and a resource indicator. The plugin binds each callback to its issuer and checks the response issuer when advertised.

The plugin exchanges the code, persists access and refresh credentials in its private registry, and refreshes expired or rejected credentials during delivery. Rotated refresh tokens are persisted atomically. List and setup results never expose them. If the provider revokes a grant, remove and add the URL to authorize again. Run `python3 scripts/blackbox_https_connectors.py --oauth` with built binaries and Codex to exercise local authorization, restart, token refresh, and delivery to a protected receiver.
