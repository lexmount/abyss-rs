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

The Goose detector runs after every product-specific detector. A request
that also carries another client's identity, such as a DSH `User-Agent`,
keeps that identity. The shared session resolver reads the same header with
the same shape check, after every product session header, so all calls of
one Goose session, including resumed turns, land in one Abyss session.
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
`chatgpt-web`, `crush` and `grok-build` legacy entries. A `goose` entry with no
matchers configures the built-in harness.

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
on the wire from Goose 1.64.0 and a local llama.cpp model. Bodies are
unchanged except for the normalized working directory and host. The fixtures
keep only the identifying request headers (`Agent-Session-Id`,
`Content-Type`, `Anthropic-Version`); transport and authentication headers were
dropped. The tests check:

- attribution and session grouping across a resumed two-turn Chat
  Completions session, a Messages turn and a Responses call;
- tool call IDs, arguments and results;
- token totals equal to the `accumulated_usage` Goose stored for the same
  sessions;
- policy controls, legacy custom matchers, and non-Goose session values.

The module tests in `src/goose.rs` cover the session shape.

The live run sends a multi-turn Goose session with `shell` tool calls through
the broker and delivery plugin built from this change into a standalone
backend. It compares the stored sessions with Goose's own session records.
It also runs real Codex and DSH sessions to confirm their attribution is
unchanged. The PR records the commands, versions and observations.
