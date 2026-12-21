# Observing Kiro CLI model calls

[Kiro CLI](https://kiro.dev/docs/cli/) shares its model service with other
clients. A hostname alone cannot tell us who sent a request. We want the
terminal's prompt and streamed answer under `kiro-cli`, with the same capture
controls as other built-in clients.

## Running a chat

Sign in with `kiro-cli login` outside the observation session. Start the local
broker and delivery service as in the [quick start](../README.md). For a
client with its own trust store, supply a PEM bundle with the usual trust
roots plus the broker's public root. The Node-based engine also accepts
the extra root through `NODE_EXTRA_CA_CERTS`. Scope these settings to the
child process.

```sh
abyss config harness enable kiro-cli
SSL_CERT_FILE=/path/to/combined.pem NODE_EXTRA_CA_CERTS=/path/to/abyss-root-ca.pem \
  abyss run -- kiro-cli chat --v3 --no-interactive --workspace-trust=untrusted 'Reply with just KIRO-CHECK-42'
```

With conversation capture enabled, look for `KIRO-CHECK-42` in the dashboard.
Use `abyss config harness disable kiro-cli` to turn off observation for this
client. [Content settings](configuration.md) still apply independently.

The packaged policy and the CLI fallback intercept only the following
additional service hosts. Existing explicit TLS rules are preserved on
upgrade. If an older policy needs Kiro support, add the applicable hosts
before any matching passthrough rule.

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-kiro-models"
enabled = true
action = "intercept"
destination_hosts = [
    "runtime.us-east-1.kiro.dev", "runtime.eu-central-1.kiro.dev",
    "q.us-east-1.amazonaws.com", "q.eu-central-1.amazonaws.com",
]
```

Sign-in, management and telemetry hosts stay outside this addition.
Interception applies to the selected hosts. Event attribution is narrower.

## Protocol and client boundaries

[GenerateAssistantResponse](../crates/abyss-agent-hook/src/protocol/aws/generate_assistant_response/mod.rs)
owns the AWS JSON request and binary response. It recognizes the operation
without inferring a client from a service name. It preserves user text and
uses the service conversation ID. The shared Responses parser continues to
handle the other wire format. Request inspection reports
`aws_generate_assistant_response` or `openai_responses` independently of the
`kiro-cli` harness ID.

The [Kiro CLI adapter](../crates/abyss-agent-hook/src/harness/registry/kiro_cli/adapter.rs)
runs after attribution, before content policy and event hashing. Both
request inspection and observation use the same rules for the client's
context, title prompts and root conversation. Prepared projections keep
the original wire text so a different harness cannot inherit those rules.

## Detection and parsing

Kiro CLI 3.13 can send two different wire formats. Both require a POST to
a listed service host and the exact SDK product token `app/AmazonQ-For-CLI`
in either user-agent header. The client origin is validated before selecting
a response plugin or publishing events.

* AWS JSON calls use the root path and an `X-Amz-Target` of
  `AmazonCodeWhispererStreamingService.GenerateAssistantResponse` or
  `KiroRuntimeService.GenerateAssistantResponse`. The current user message
  must declare `origin: KIRO_CLI`.
* A signed-in V3 session can use `/v1/responses` on the Kiro runtime hosts.
  Both `x-amzn-kiro-origin` and the top-level JSON origin must identify
  `KIRO_CLI`. The existing Responses parser handles input items and SSE.
  Only the detected Kiro client gets the CLI envelope and session handling.
  The profile header is redacted alongside other account identifiers.

This excludes IDE requests and older Q clients with a shared SDK tag.
A custom `kiro-cli` policy with explicit process matchers continues to use
those matchers in place of the built-in detector.

The AWS parser reuses a prepared request when available. It reads history in
order, then the current message. The adapter separates context from user input.
V3 may send the first message to a title model before the main call returns.
The adapter splits the dedicated title envelope into instructions and user
input and uses `rootConversationId` when present. This preserves the personal
delivery worker's [usage-only prefix](../crates/abyss-delivery-plugin/README.md#personal-session-privacy)
in either arrival order. AWS JSON falls back to `conversationId`. Responses
uses `metadata["kiro:root_conversation_id"]` or `metadata["kiro:conversation_id"]`.

The Smithy decoder validates lengths and both checksums for each
[Amazon Event Stream](https://smithy.io/2.0/aws/amazon-eventstream.html)
frame over the captured bytes. Keeping the binary framing outside the
JSON/SSE decoder avoids buffering a second copy of every document. Adjacent
assistant deltas join in order. Reasoning, tool calls and tool results keep
their own roles. A damaged frame terminates decoding and marks the valid
prefix partial. Credits and context percentages never become token counts.
An utterance ID or service request ID links both sides. A request digest
supplies the event identity when neither ID is available.

The common event normalizer handles retention, omissions and credential
redaction. The provider remains the destination host. No event schema
change, storage migration or SDK release is needed. Consumers pinning older
brokers need a new broker build.

## Validation

* [AWS parser tests](../crates/abyss-agent-hook/src/protocol/aws/generate_assistant_response/tests.rs)
  and [CLI adapter tests](../crates/abyss-agent-hook/src/harness/registry/kiro_cli/tests.rs) cover
  both engines, conflicting client evidence, context and title handling,
  content settings, tool fragments, truncated frames and invalid checksums.
* [Broker regression](../scripts/blackbox_kiro_cli.py) runs under
  `make test-blackbox-request-blocking`. A loopback provider, real proxy
  and plugin verify unmodified transport, inspection and content omission.
* Live verification uses a fresh local SQLite backend and a process-scoped
  proxy. Compare unique Kiro CLI, Codex and DSH prompts and replies to stored
  events. The review report records the outcomes separately from simulated
  service runs.
