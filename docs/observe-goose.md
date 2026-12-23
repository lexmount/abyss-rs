# Observing Goose CLI

Abyss identifies the [Goose](https://goose-docs.ai/docs/quickstart/) CLI
(`goose`) as the built-in harness `goose`. This change covers the CLI's
model calls through any configured provider. IDE extensions, the desktop
application and hosted forms are out of scope.

## What Goose sends

Goose 1.64.0 was captured against OpenAI Chat Completions, OpenAI Responses,
Anthropic Messages and Ollama (Chat Completions) endpoints. Its provider
clients send no product `User-Agent` and no version header. Every request,
including the title, model listing and tool follow-up calls, carries:

```text
Agent-Session-Id: 20261222_1
```

The value is the Goose session ID shown by `goose session list` and accepted
by `goose run --resume --session-id`. It stays the same when a session is
resumed. On the Responses API, `prompt_cache_key` repeats the same value.

## Detection and sessions

`Agent-Session-Id` is a generic header name. The detector therefore accepts
it only when the value has Goose's session shape: eight digits, an
underscore and a decimal counter (`YYYYMMDD_N`; older releases used
`YYYYMMDD_HHMMSS`, which has the same shape). Opaque tokens such as UUIDs are
left unattributed.

Goose is the last header-based match. When a stronger built-in detector
also matches, for example a DSH `User-Agent`, the registry discards the Goose
match before policy filtering, so the request keeps the other client's
identity. Disabling that client, or replacing it with a legacy custom
matcher, never relabels its traffic as `goose`; this is the same rule as the
Hermes and Grok Build overlaps. A matching custom harness with another name,
such as a `goose-desktop` process matcher, also takes precedence, including
when it is disabled. The registry checks the Goose header before the
[Continue CLI system prompt](observe-continue-cli.md), which any client can
copy. Disabling Goose suppresses that match even with a copied prompt.

The hook passes a borrowed session hint only for requests attributed to
`goose`. A different client with a Goose-shaped header keeps its own
session fallback, even if it supplied no product ID. The Chat Completions,
Responses and Messages resolvers use that hint after every product header and
request-metadata session, including the Kiro CLI Responses conversation ID.
On Messages it ranks above the recursive body scans for `session_id`,
`thread_id` and `conversation_id`, because those scans also read tool
arguments in the history. It still yields to Cursor Local's
`X-Agent-Id` and to the `X-Conversation-Id`, `Session-Id`, `Session_Id` and
`Thread-Id` headers. All calls of one Goose session, including resumed turns,
therefore land in one Abyss session. Goose does not use the Responses
WebSocket transport, so that path is unchanged.

Goose runs each subagent in its own session with its own `YYYYMMDD_N` ID, so
subagent model calls appear as separate Abyss sessions, as they do in
`goose session list`.

Goose reports no client version, so `agent.version` is empty.

Conversation entries, tool calls, tool results and token usage come from the
existing Chat Completions, Responses and Messages parsers. The common
normalizer applies the configured content policy. The event and storage
contracts are unchanged.

Goose session IDs are unique per installation, not globally: two machines
can both produce `20261222_1`. Abyss keeps the value verbatim so it matches
`goose session list`. The device context on each event still identifies the
installation.

## Configuration and compatibility

New CLI policies include `[hooks.harness_usage.config.harnesses.goose]` with
`enabled = true`. Use `abyss config harness disable goose` to stop
observation and `abyss config harness enable goose` to resume it. Content
overrides under the same key apply to both sides of each exchange.

Earlier policies could define `goose` as a custom harness with
`process_names` or `application_ids` matchers. Those policies still load and
their matchers keep precedence over the built-in detector, like the
`chatgpt-web`, `crush`, `grok-build` and `kiro-cli` legacy entries. A `goose`
entry with no matchers configures the built-in harness.

No new TLS decryption rule is needed. The default OpenAI and Anthropic hosts
are already intercepted. Other providers, gateways or local servers need the
same coverage they need for any client. Route Goose through the broker with
`HTTPS_PROXY`/`HTTP_PROXY` and trust the Abyss CA. A local provider reached
through a `NO_PROXY` address bypasses the broker. Packaged hosts need an
endpoint release containing this change. No backend migration or companion
PR is required.

Limitations:

- Goose declarative custom providers can rename the session header with
  `session_id_header_override`. Requests from such providers are not
  attributed to Goose.
- The desktop application shares Goose's provider clients and sends the same
  header. Abyss cannot distinguish it from the CLI from provider traffic, so
  its calls also appear as `goose`.

## Verification

[Hook tests](../crates/abyss-agent-hook/tests/client_sessions/goose.rs)
replay [fixtures](../crates/abyss-agent-hook/tests/fixtures/goose/) recorded
on the wire from Goose 1.64.0 and a local llama.cpp model. The fixtures
normalize the working directory and host and keep only identifying request
headers (`Agent-Session-Id`, `Content-Type`, `Anthropic-Version`). Transport
and authentication headers are omitted. The tests cover

- attribution and session grouping across a resumed two-turn Chat
  Completions session, a Messages turn and a two-turn Responses session with resume;
- tool call IDs, arguments and results;
- token totals equal to the `accumulated_usage` Goose stored for the same
  sessions;
- policy controls, legacy custom matchers, and non-Goose session values.

[The resumed Responses fixture](../crates/abyss-agent-hook/tests/fixtures/goose/responses-resume.json)
keeps both marker reads, their results, the replies and the provider's usage.
It omits the system prompt, tool definitions and timing diagnostics. The
original one-call fixture still covers a provider stream that Goose cannot
finish reading. Direct and proxied requests to llama.cpp b13598 both
failed on the missing model in `response.created`. The local test service
supplied the requested model and numbered the stream events before they
reached the broker. It preserved model output and usage. The broker never
rewrites the stream for Goose.

The module tests in `src/goose.rs` cover the session shape.

The live run sends a multi-turn Goose session with read-only marker tools through
the broker and delivery plugin built from this change into a standalone
backend. It compares the stored sessions with Goose's own session records.
It also runs real Codex and DSH sessions to confirm their attribution is
unchanged. [PR #154](https://github.com/lexmount/abyss-rs/pull/154) records the
commands, versions and observations. Check the Responses stream both directly
and through the broker. The local provider must supply the event sequence
number and response model expected by Goose. Compare exported messages,
tool calls, tool results and cumulative usage after a resume and verify
that a distinct subagent ID never enters the parent session.
