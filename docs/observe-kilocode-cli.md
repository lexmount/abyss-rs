# Observing Kilo Code CLI

Abyss identifies the [Kilo Code CLI](https://kilo.ai/docs/cli) (`kilo`) as the
built-in harness `kilocode-cli`. The change covers the CLI's model calls through
its own gateway and through directly configured providers. Editor extensions,
desktop and cloud forms are out of scope.

## What the CLI sends

Kilo Code CLI is a fork of OpenCode. Version 7.10.0 names its product differently
per provider, as built by its
[request preparation](https://github.com/Kilo-Org/kilocode/blob/v7.10.0/packages/opencode/src/session/llm/request.ts):

| Provider | Client identity | Session header |
| --- | --- | --- |
| Kilo gateway | `X-KiloCode-EditorName: Kilo CLI <version>` | `X-KiloCode-TaskId` |
| Most direct providers, including GitHub Copilot | `Kilo-Code/<version>` | `X-Session-Id` |
| Anthropic | `kilo/<channel>/<version>/<client>` | `X-Session-Id` |
| OpenCode Zen and Go | `kilo/<channel>/<version>/<client>` | `X-OpenCode-Session` |
| GitLab | `kilo/<version>` | none |
| xAI and Azure sign-in | `kilocode/<version>` | `X-Session-Id` |
| OpenAI, Snowflake Cortex sign-in | `opencode/<version>` with `X-Title: Kilo Code` | `X-Session-Id` |

Entries without a header name are the leading `User-Agent` product. Signed-out
gateway requests pass a header allowlist that drops `X-Session-Id`, so the task
header is their only session identity. Both carry the `ses_...` ID shown by
`kilo session list`. It is stable across tool steps and `--session`
resumes. A subagent runs in its own session.

## Detection and sessions

`src/kilocode.rs` holds the marker shared by the detector and the session
resolvers. On the gateway, the client name decides alone: one-shot calls such as
`kilo agent create` carry it with only the SDK's `User-Agent`. One-shot calls
have no task header, even when Kilo makes them for a chat, as memory
consolidation does, so they keep the protocol's existing fallback: a digest of
the request on Chat Completions and Responses, and one shared
`anthropic-unattributed-<host>` session on Messages. Elsewhere the marker is a
leading product from the table. The `opencode/<version>` product needs the Kilo
title as well. A title, gateway host or session header alone identifies nobody.

The last table row also matches the OpenCode detector. The registry resolves the
overlap in favor of Kilo before policy filtering, so disabling `kilocode-cli`,
or replacing it with a legacy matcher, cannot relabel its chat calls as
`opencode`.
Before this change those calls were recorded as `opencode`. Requests from
OpenCode itself carry its own title and keep their identity.

The registry uses the same detector interface, policy checks and declaration
path as OpenCode. Both clients share the parser for a leading
`product/channel/version/client` and the OpenCode turn declaration. Kilo
accepts only `cli` and `acp` in the client segment, even without a separate
host header. OpenCode still accepts desktop clients. The Kilo
marker also gates the generic session header, so unrelated SDK requests cannot
claim a Kilo session. No Kilo-specific provider or protocol parser is needed.

## Matching a CLI record to events

Compare the ID shown by `kilo session list` with the session ID in
`kilo export` and the request. In the absence of a higher-priority protocol
identity, the first nonblank of these headers wins for Kilo, in order:

1. `X-KiloCode-TaskId` (the signed-out gateway retains this).
2. `X-Session-Id` (direct calls).
3. `X-OpenCode-Session-Id`, then `X-OpenCode-Session` (OpenCode services).

The [OpenAI HTTP resolver](../crates/abyss-agent-hook/src/protocol/openai/shared/metadata.rs)
checks `Session-Id`, `session_id`, `Thread-Id`, Codex session/thread metadata
and DSH/Hermes session headers before this list. On
[Messages](../crates/abyss-agent-hook/src/protocol/anthropic/messages/session.rs)
the Claude, DSH and Hermes headers come first. Remaining protocol sources
such as Messages body metadata and `X-Conversation-Id` still apply. With no
usable source, the fallback IDs above cannot establish a CLI session or resume.

Only a nonblank `X-OpenCode-Request` declares a `turn_id`. Compare it with
the user message ID in the export. Tool steps can repeat it and the next
prompt can change it without changing the session. Both event sides carry
the declaration. Otherwise the field is absent, including in all four captured
fixtures. Provider response IDs, tool call IDs and session IDs never supply it.
A reader can group tool steps by call ID and find the next user prompt in
history. Such grouping (including downstream turn reconstruction) is inferred.

The following aliases match the [sanitized replay inputs](../crates/abyss-agent-hook/tests/fixtures/kilocode/).
The CLI column shows how to compare the projected record, without claiming a
new export. The OpenCode rows are synthetic header tests.

| CLI session / user message | Request evidence | Published session / turn | Cross-check |
| --- | --- | --- | --- |
| `ses_gateway` | task ID `ses_gateway` on calls 1–4 | `ses_gateway` / absent | Calls 1–3 contain glob, read and reply `AMBER-4417`. Call 4 adds a new prompt and replies `notes.txt`. |
| `ses_chat` | session header `X-Session-Id: ses_chat` | `ses_chat` / absent | Two local Qwen calls share the read result. |
| `ses_messages` | `X-Session-Id: ses_messages` | `ses_messages` / absent | Messages replays a tool result on the second call. |
| `ses_responses` | `Session-Id` and `X-Session-Id` both equal `ses_responses` | `ses_responses` / absent | The protocol header wins. |
| `ses_zen` / `msg_1` | `X-OpenCode-Session: ses_zen`, `X-OpenCode-Request: msg_1` | `ses_zen` / `msg_1` | Initial request and tool follow-up. |
| `ses_zen` / `msg_2` | Same session, `X-OpenCode-Request: msg_2` | `ses_zen` / `msg_2` | Resumed prompt. |

## Content and privacy

The gateway streams thinking in the OpenRouter field `reasoning`, and the CLI
returns it in history under the same name. Without this mapping, the captured tool step loses its thinking on both sides.
The Chat Completions parser reads
`reasoning` when `reasoning_content` is absent or empty. This applies to every
client of such gateways. A message that mirrors both fields yields one entry. The
[plugin protocol](../specs/broker-plugin-protocol/v1/README.md) names both source
fields; event and storage schemas are unchanged.

Gateway chat requests carry a stable `X-KiloCode-MachineId`. The shared redactor
masks it in published events, like other device identifiers.

## Configuration and compatibility

New CLI policies enable the harness and decrypt the gateway host. Add this rule
to an existing `runtime-policy.toml`:

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-kilo-gateway"
enabled = true
action = "intercept"
destination_hosts = ["ai-gateway.kilo.ai"]
```

The rule applies to the host, so it also decrypts proxied gateway traffic from
other clients, such as the editor extensions. Disabling the harness stops its
events, not decryption; disable or remove the rule for that. Account, telemetry
and session-sync hosts are left alone. Other providers need the same host coverage
they need for any client. Run the CLI through the broker with its CA in
`NODE_EXTRA_CA_CERTS`:

```bash
NODE_EXTRA_CA_CERTS=/absolute/path/to/abyss-root-ca.pem \
  abyss run -- kilo run --model kilo/kilo-auto/free 'Hello'
```

Use `abyss config harness disable kilocode-cli` to stop observation and
`abyss config harness enable kilocode-cli` to resume it. A policy that already
defines `kilocode-cli` with `process_names` or `application_ids` still loads, and
its matchers replace the built-in detector. Packaged hosts need an endpoint
release containing this change. No backend migration or companion PR is required.

Limitations:

- Editor extensions run the same engine. The gateway receives their name in
  `X-KiloCode-EditorName`, and chat calls to OpenCode providers carry it in
  `X-OpenCode-Client`. These host markers and explicit non-CLI product suffixes
  such as `/vscode` exclude editor calls. Bare product tokens can still look
  identical to CLI traffic if the request omits the host markers.
- One-shot calls to direct providers, such as `kilo agent create` with an
  Anthropic key, lack the per-request headers of chat calls. The SDK then names
  only itself, even where the provider is configured with a product, and the
  calls are not recorded. Exceptions are providers or callers that set the final
  product. GitLab, and xAI and Azure sign-in, are recorded as `kilocode-cli`. So
  are `kilo roll-call`, prompt enhancement and memory consolidation on OpenCode
  providers, which also send a session; memory calls join the chat they serve,
  without a turn ID. Snowflake Cortex sign-in sends `opencode/<version>` without
  Kilo's title and appears as `opencode`.
- Kilo appends an `<environment_details>` text part after each prompt. Abyss
  keeps both parts in order. Backends that title a session by its last user text
  show that part instead of the prompt.
- The GitLab provider forwards no per-request headers, so its calls are
  attributed to `kilocode-cli` with the protocol's fallback session.
- A provider configuration that replaces the `User-Agent` prevents recognition.

## Verification

- [Marker tests](../crates/abyss-agent-hook/src/kilocode.rs) cover product
  shapes, the OpenCode overlap and editor exclusion.
- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/kilocode.rs)
  replay [captures](../crates/abyss-agent-hook/tests/fixtures/kilocode/) of CLI
  7.10.0: a resumed gateway session, and one tool turn each for Chat Completions,
  Messages and Responses. They check attribution, sessions, tool calls and
  results, thinking, the token counts Kilo reported, policy controls and legacy
  matchers.
- The [broker black box](../scripts/blackbox_agent_parsing.py) publishes Kilo and
  OpenCode calls to the same provider.
- The chat and one-shot identities of GitHub Copilot, Snowflake Cortex sign-in, xAI
  sign-in, Cloudflare Workers AI and OpenCode providers were captured from the CLI
  against a local sink with placeholder credentials. GitLab and Azure were read from source.
- The [original PR](https://github.com/lexmount/abyss-rs/pull/159) recorded
  free gateway and local Qwen runs, plus separate Codex and DSH controls.
  The saved gateway fixture has four calls. The earlier five-call live run
  describes a different workload. Neither establishes direct Kilo-to-DeepSeek
  behavior. The follow-up uses offline captures and loopback tests only.
  Live credentials and external inference were excluded, so two real DeepSeek
  turns, their delivery, persisted usage and dashboard remain unverified.
