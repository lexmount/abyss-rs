# Inspecting parsed Agent responses before delivery

A plugin can subscribe to the agent_response capability and decide on a normalized Agent response before the Harness receives its first output byte. The decision context identifies the exchange, its Harness and the corresponding request. Content follows the effective Agent capture policy. The plugin receives the parsed events without access to the request editor or its credentials.

The broker snapshots participating connections in registration order. It reuses the request decision queue, per-participant deadline, disconnect handling and local rejection envelope. An explicit block returns the plugin reason. Inspection is opt-in per connection. Without a response subscriber, the existing streaming paths continue to deliver data immediately.

For inspected exchanges the transport retains bounded original wire data. HTTP/1 preserves framing and compression. HTTP/2 retains DATA and trailers per stream. Responses WebSocket turns retain provider data messages through the terminal event and keep control frames moving. The provider frame’s top-level type identifies completion, including both `response.completed` and `response.done`. Nested event labels remain available as metadata. After parsing, the broker calls each participant and releases the retained response on unanimous allowance. Holding a complete response adds latency and requires a size limit. The broker fails closed on overflow and on an unavailable selected plugin.

Inspection selects model routes using the same path and request JSON recognition as the parser. An ordinary download from a recognized Harness continues to stream. When audit rules match a custom Harness, the callback and event publication use that same identity and content policy. An inspection-only match keeps its events private to response subscribers.

For HTTP/2, a final upstream response may arrive before the agent finishes its upload. The broker can inspect and release the complete response using the request head and bounded bytes already received from the client. Allowing an early response leaves the upload active so any remaining DATA and trailers can reach the origin. Inspection only decides delivery. The existing observation hook records the exchange once the upload finishes, using the final request capture. A rejected response also passes through observation with the request bytes available at termination. If an HTTP/2 stream resets mid-response, observation retains the bounded prefix and marks it incomplete. A WebSocket observer receives each complete frame independently of a pending decision, including the terminal frame if the client disconnects. A nonstandard path selects inspection only when its available request JSON identifies a model protocol, so a bidirectional RPC can deliver its first response while its upload is open. Consecutive inspected WebSocket creates wait for the preceding terminal event, so each callback is associated with its own request. Connection setup frames, ping, close and disconnect continue to be handled while requests are queued. An upstream heartbeat can complete while a response plugin is deciding. Later provider data and stream termination remain behind the held response. Each queued create retains its original plugin selection. Subsequent data for that turn reaches the provider in order, including while its response is pending. A client close or disconnect during a pending plugin decision cancels queued requests before they reach the origin. The queue is bounded by both bytes and message count.

Validation covers capability negotiation, correlation, ordering and allow/block callbacks, including chunked output and multi-frame WebSocket turns. Live trials compare the broker error with what the Harness displays.

## Trying the callback

Run `make test-blackbox-response-inspection` on a Unix host with Python 3.9+
and OpenSSL. The fixture launches an isolated broker, registers a Python SDK
callback, and exercises allowed and blocked gzip/chunked HTTP and multi-frame
WebSocket responses. HTTP/2 stream isolation and trailing headers are exercised
by `cargo test -p abyss-mitm inspected_streams_release_original_data`.

Python registration uses `BrokerPlugin(..., on_agent_response=callback)` and
`ResponseDecision.block(reason)`. TypeScript accepts `onAgentResponse` returning
an object with `action: "block"` and `reason`. Rust uses `on_agent_response`
with an async handler returning `ResponseDecision::Allow` or
`ResponseDecision::Block { reason }`. Each SDK also supports event observation
on the inspection connection. See the [wire contract](../specs/broker-plugin-protocol/v1/README.md)
and the [executable Python trial](../scripts/blackbox_response_inspection.py).
