# Inspecting parsed Agent responses before delivery

A plugin can subscribe to the agent_response capability and decide on a normalized Agent response before the Harness receives its first output byte. The decision context identifies the exchange, its Harness and the corresponding request. Content follows the effective Agent capture policy. The plugin receives the parsed events without access to the request editor or its credentials.

The broker snapshots participating connections in registration order. It reuses the request decision queue, per-participant deadline, disconnect handling and local rejection envelope. An explicit block returns the plugin reason. Inspection is opt-in per connection. Without a response subscriber, the existing streaming paths continue to deliver data immediately.

For inspected exchanges the transport retains bounded original wire data. HTTP/1 preserves framing and compression. HTTP/2 retains DATA and trailers per stream. Responses WebSocket turns retain provider data messages through the terminal event. The provider frame’s top-level type identifies completion, including both `response.completed` and `response.done`. Nested event labels remain available as metadata. After parsing, the broker calls each participant and releases the retained response on unanimous allowance. Holding a complete response adds latency and requires a size limit. The broker fails closed on overflow and on an unavailable selected plugin.

Inspection selects model routes using the same path and request JSON recognition as the parser. An ordinary download from a recognized Harness continues to stream. When audit rules match a custom Harness, the callback and event publication use that same identity and content policy. An inspection-only match keeps its events private to response subscribers.

For HTTP/2, a final upstream response may arrive before the agent finishes its upload. The broker can inspect and release the complete response using the request head and bounded bytes already received from the client. Allowing an early response leaves the upload active so any remaining DATA and trailers can reach the origin. Inspection only decides delivery. The existing observation hook records the exchange once the upload finishes, using the final request capture. A rejected response also passes through observation with the request bytes available at termination. If an HTTP/2 stream resets mid-response, observation retains the bounded prefix and marks it incomplete. A WebSocket observer receives each complete frame independently of a pending decision, including the terminal frame if the client disconnects. A nonstandard path selects inspection only when its available request JSON identifies a model protocol, so a bidirectional RPC can deliver its first response while its upload is open.

On a Responses WebSocket the broker forwards each client request as soon as request inspection permits it. The provider's optional `stream_id` identifies the [conversation on that connection](https://developers.openai.com/api/docs/guides/websocket-mode#run-conversations-in-parallel). Response callbacks can run concurrently. An allowed response on one stream can reach the client while another stream is still awaiting its decision. Within each stream, including the unnamed default, replies retain their wire order. Connection-level errors, including an invalid stream ID, pass through without completing any model call. An explicit block closes the connection with code 1008. Each completed request and response is recorded under its own request sequence even while a decision is pending.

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
