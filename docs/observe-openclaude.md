# Observe OpenClaude CLI model calls

[OpenClaude](https://openclaude.gitlawb.com/) (`openclaude`) is an open-source
terminal coding agent derived from Claude Code. It talks to Anthropic or to the
OpenAI-compatible provider the user configures. The built-in `openclaude`
harness recognizes those model requests and keeps them apart from
`claude-code`. IDE extensions, desktop applications and cloud agents are out of
scope.

## What the CLI sends

OpenClaude 0.32.0 was run against local endpoints on Anthropic Messages, on Chat
Completions (generic OpenAI, Gemini and Mistral settings) and on Responses. The
entries marked "source" come from reading the published 0.32.0 bundle.

| Route | Identity | Session |
| --- | --- | --- |
| Anthropic Messages, direct | `User-Agent: claude-cli/99.0.0 (…)` | `X-Claude-Code-Session-Id`, and `metadata.user_id` in the body |
| OpenAI-compatible Chat Completions and Responses | `User-Agent: claude-cli/99.0.0 (…)` | None |
| Messages models on OpenCode Zen, such as Claude (source) | `User-Agent: claude-cli/99.0.0 (…)` | None |
| xAI (source) | `User-Agent: claude-cli/99.0.0 (…)` | `x-grok-conv-id` |
| OpenCode Go (source) | `User-Agent: openclaude/<release>` | `x-opencode-session` |
| Codex backend (source) | `originator: openclaude` and `claude-cli/99.0.0` | None |
| GitHub Copilot, Responses models (source) | `originator: openclaude`, with a Copilot Chat User-Agent | None |

Before this change, all requests with the `claude-cli/` product were recorded as
`claude-code`, version `99.0.0`.

`99.0.0` is not a release. The
[build script](https://github.com/Twigpine/openclaude/blob/v0.32.0/scripts/build.ts)
hard-codes it as an internal compatibility version so that the CLI passes
Anthropic's minimum-version checks. The same constant is in the v0.1.8, v0.10.0
and v0.32.0 tags and on `main`. Claude Code reports its own release, currently
2.x, in the same position.

## Detection

`OpenClaudeDetector` accepts any one of:

- `claude-cli/99.0.0` as the leading User-Agent product, with that exact version;
- `openclaude/<release>` as the leading User-Agent product;
- `originator: openclaude`.

A Claude Code request matches none of them and keeps its identity. When
OpenClaude is recognized, the registry drops the Claude Code match that the
inherited product and session header produce. This happens before policy is
applied, so disabling `openclaude` stops capture and does not relabel its calls
as `claude-code`. Hermes and Kilo Code use the same rule for the clients they
resemble.

The release is reported only when the CLI sends it. For `claude-cli/99.0.0`
requests the event has no agent version.

## Sessions

On direct Anthropic Messages calls the shared protocol parser already reads
`X-Claude-Code-Session-Id`. Its value is the session ID the CLI prints and
accepts in `--resume`, so tool steps, later turns and resumed processes share
one Abyss session. `x-opencode-session` is also read by the shared chain. Only
xAI's `x-grok-conv-id` is read by this harness, and only with the CLI's own
identity, so no other client gains a session from it.

On its other OpenAI-compatible routes OpenClaude strips every `x-claude-*`
header and puts no session ID in the body. Abyss then uses the protocol's
existing fallback, and does not guess a session from the prompt text:

- Chat Completions and Responses: each distinct request gets its own `flow-…`
  session, so one CLI session appears as several.
- Messages, as used for some OpenCode Zen models: requests share the
  `anthropic-unattributed-<host>` session, so separate CLI sessions on that host
  appear as one. The Messages parser also accepts a `session_id` found elsewhere
  in the body, including in tool arguments, before it uses this fallback.

The requests are still attributed, parsed and counted.

A user can supply the missing header, because OpenClaude forwards
`ANTHROPIC_CUSTOM_HEADERS` on these routes:

```sh
id=$(uuidgen)
ANTHROPIC_CUSTOM_HEADERS="session-id: $id" \
  abyss run -- openclaude --session-id "$id"
```

The OpenAI and Messages parsers read `session-id`, so all requests of that
process are grouped under the CLI's ID. Set the same header again with `--resume "$id"`.
There are two exceptions. The CLI drops custom headers on its LLMTR and Command
Code routes (source), and on Messages a `session_id` in the body takes precedence.

## Limits

- GitHub Copilot Chat Completions requests replace the User-Agent with a Copilot
  Chat product and send no `originator`. They are not recognized. The same holds
  when the CLI retries such a request on `/responses` (source).
- A local Ollama server on port 11434 is called through Ollama's native
  `/api/chat`. In a broker test with the CLI's request and a native Ollama reply,
  no event was recorded. The same server on another port or host uses Chat
  Completions.
- Gemini models on OpenCode Zen use a `/models/…` route that Abyss does not parse
  (source).
- A User-Agent set through `ANTHROPIC_CUSTOM_HEADERS` replaces the CLI's own. On
  direct Messages calls the inherited session header remains, and the request is
  then recorded as `claude-code`.
- The CLI declares no user turn or subagent, so `turn_id` and `subagent_id` stay
  empty.
- These headers are client declarations, not proof of identity.

## Configuration and compatibility

`openclaude` is a reserved ID, enabled by default in `runtime-policy.toml`. It is
listed by `abyss status` and the TUI, and controlled with
`abyss config harness enable|disable openclaude`. An older custom `openclaude`
entry with explicit matchers keeps its matcher-based behavior. Source
matchers are checked before the new detector: a custom name assigned to the
process applies its own policy, and a disabled source stays disabled. This
includes matchers that had no effect on `claude-cli/99.0.0` calls before, because
the enabled built-in `claude-code` match came first.

Until now OpenClaude calls followed the `claude-code` policy. After an upgrade
they follow `openclaude`, which is enabled by default. A deployment that disabled
`claude-code` or restricted its content must set the same policy for `openclaude`
if it should cover both clients. Events recorded before this change keep the
`claude-code` name. Event, plugin
and ingestion contracts are unchanged. Packaged consumers pick this up with the
next endpoint release.

```sh
NODE_EXTRA_CA_CERTS=/path/to/abyss-root-ca.pem \
  abyss run -- openclaude -p 'Read README.md and summarize it'
```

The provider hostname must be selected for TLS interception. The packaged policy
covers Anthropic, OpenAI and several other providers; add a rule for any other
host. A loopback base URL is usually excluded by `NO_PROXY`.

## Verification

- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/openclaude.rs)
  replay recorded two-turn sessions with `Read` tool calls against a local model
  ([fixture](../crates/abyss-agent-hook/tests/fixtures/openclaude/exchanges.jsonl)).
  They check attribution, session, conversation, tools and usage, then the
  identity rules, the separation from Claude Code, capture policy and custom
  matchers.
- The [broker black box](../scripts/blackbox_openclaude.py) sends the same
  recording through a real broker and plugin socket, with a Claude Code request
  as a control (`make test-blackbox-broker-upstream`).
- The pull request records live OpenClaude, Codex and DSH runs through the
  broker, delivery plugin and backend.
