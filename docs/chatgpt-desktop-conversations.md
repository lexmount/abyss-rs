# ChatGPT desktop and web conversation turns

The desktop chat mode posts a messages envelope to the first-party conversation endpoint. The Codex mode uses the existing Responses protocol. The ChatGPT detector implements the same HarnessDetector interface as the other built-ins. HTTP exchanges, WebSocket upgrades and request inspection share the same registry and supply source, method, URI and headers. A first-party chat operation from the desktop app identifies a ChatGPT turn even when the helper carries Codex headers. The Codex detector skips first-party chat operations. If ChatGPT observation is off, an enabled custom harness can still match the desktop process. The protocol detector selects the wire dialect independently of client identity. A browser can use the conversation dialect without acquiring the desktop harness identity. The ChatGPT and Codex harnesses each accept their own enablement and content settings.

## Web Harness

Desktop keeps the `chatgpt` Harness ID. The `chatgpt-web` Harness recognizes a decoded first-party conversation POST on the explicit proxy when its target, HTTP host, Origin and same-origin fetch metadata agree. Browsers do not need to provide process metadata. Known desktop application identities take precedence even with browser-style headers.

Web audit is opt-in so upgrading an existing desktop capture policy preserves its scope. A pre-existing custom Harness named `chatgpt-web` keeps its source matchers and enablement. The built-in Web Harness has its own capture and content settings. Both Harnesses use the same `ChatGptConversation` protocol parser, event normalizer and publication path. A completed turn produces request and response Agent events with the same conversation and response IDs. The live activity view obtains the Harness name from those events. Storage and delivery follow the selected broker plugin. HTTPS passthrough exposes no decoded conversation to the hook.

## Conversation parsing

Implement the dialect in the OpenAI protocol family using ProtocolParser and the shared HTTP request/response composition. Each message stream slot has its own document. Consecutive v1 delta envelopes inherit the preceding channel, path and operation. Apply batched operations in sequence, keeping visible user and assistant text and excluding hidden copies, tools and reasoning. Use the provider conversation ID from the first response or the continuation request, the visible reply ID and the request parent to correlate turns. The existing normalizer, delivery protocol and session UI own all downstream behavior.

Replay two captured turns through a local broker and private standalone backend, then open the session in the dashboard. Synthetic fixtures cover interleaved streams, control inspection, truncation and Codex isolation. Ship a development macOS installer using the standard broker build.
