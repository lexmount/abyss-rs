# ChatGPT desktop conversation turns

The desktop chat mode posts a messages envelope to the first-party conversation endpoint. The Codex mode uses the existing Responses protocol. The ChatGPT detector implements the same HarnessDetector interface as the other built-ins. HTTP exchanges, WebSocket upgrades and request inspection share the same registry and supply source, method, URI and headers. A first-party chat operation from the desktop app identifies a ChatGPT turn even when the helper carries Codex headers. The Codex detector skips first-party chat operations. If ChatGPT observation is off, an enabled custom harness can still match the desktop process. The protocol detector selects the wire dialect independently of client identity. A browser can use the conversation dialect without acquiring the desktop harness identity. The ChatGPT and Codex harnesses each accept their own enablement and content settings.

## Web activity on the local broker

With the usage hook enabled, the local traffic snapshot (`GET /v1/traffic/snapshot`) lists `chatgpt-web` after a first-party browser conversation exchange completes through the explicit proxy. The label uses the decoded request head and the proxy target. No source process is required. It identifies the web operation and does not establish which browser executable made the request. It expires with other recent activity. The label contains no chat content and does not produce a plugin event.

## Desktop conversation parsing

Implement the dialect in the OpenAI protocol family using ProtocolParser and the shared HTTP request/response composition. Each message stream slot has its own document. Consecutive v1 delta envelopes inherit the preceding channel, path and operation. Apply batched operations in sequence, keeping visible user and assistant text and excluding hidden copies, tools and reasoning. Use the provider conversation ID from the first response or the continuation request, the visible reply ID and the request parent to correlate turns. The existing normalizer, delivery protocol and session UI own all downstream behavior.

Replay two captured turns through a local broker and private standalone backend, then open the session in the dashboard. Synthetic fixtures cover interleaved streams, control inspection, truncation and Codex isolation. Ship a development macOS installer using the standard broker build.
