# Observing Grok Build CLI

Abyss identifies [Grok CLI](https://docs.grok.com/build/overview) as
`grok-build` across supported inference providers. A Grok model or an xAI
endpoint alone cannot identify the client. This change covers terminal
inference calls only.

## Client attribution and sessions

Grok CLI 2.0.25 sends `X-Grok-Client-Identifier: grok-shell`. The detector
recognizes that value and reads the optional `X-Grok-Client-Version`.
The same request may have `User-Agent: Cursor-CLI/unknown`. The registry
resolves this overlap before filtering disabled or custom identities so
disabling Grok capture also suppresses the compatibility match.

The shared session parser uses `X-Grok-Session-Id` only with the Grok CLI
identifier. This groups resumed turns and tool follow-ups in one session
without consuming a stray header on another client's traffic. Existing
Responses, Chat Completions and Messages parsers extract conversations,
attachments and token usage. The common normalizer applies the configured
content policy before publication. Event and storage contracts are unchanged.

## Configuration and rollout

New CLI policies include the following rule. For existing policies, add the
required inference hosts to `runtime-policy.toml` as appropriate. Custom
gateways need coverage for their own host.

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-grok-build"
enabled = true
action = "intercept"
destination_hosts = ["cli-chat-proxy.grok.com", "api.x.ai"]
```

Route the CLI through the broker and configure trust for its CA.
Use `abyss config harness disable grok-build` to stop observation and
`abyss config harness enable grok-build` to resume. Existing custom
`grok-build` matchers retain precedence over built-in detection.
The harness inherits the [content settings](configuration.md) unless
overridden. Packaged hosts need an endpoint release containing this change.
No backend migration or companion PR is required.

## Verification

[Hook tests](../crates/abyss-agent-hook/tests/client_sessions/grok_build.rs)
cover attribution across protocols, session grouping, competing identities
and policy controls. [Configuration tests](../crates/abyss-broker-config/tests/file_defaults.rs)
check the packaged and seeded host lists.

Run a marked Grok CLI session through an isolated broker, delivery plugin and
backend. Send a test image, read a generated file with the Read tool, then
resume the session to combine both results. Compare the terminal answers,
stored history, tool IDs and image bytes. Send distinct markers from Codex
and DSH and verify their identities. See [PR validation evidence](https://github.com/lexmount/abyss-rs/pull/146#validation-evidence).
