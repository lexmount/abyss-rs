# Observe oh-my-pi CLI model calls

[oh-my-pi](https://github.com/can1357/oh-my-pi) (`omp`) is a terminal coding
agent built on Pi. The built-in `oh-my-pi` harness recognizes its model requests,
parses them with the selected provider's existing protocol, and groups them by
the CLI's own session. IDE integrations, desktop applications and cloud agents
are out of scope.

## What the CLI sends

omp 19.8.11 was run against a local recorder with twelve provider entries. Its
identity on the wire depends on the provider:

| Requests | `User-Agent` | omp's own marker |
| --- | --- | --- |
| Chat Completions, Responses, the Codex backend | `omp/19.8.11` | User-Agent |
| Messages with `auth: apiKey` | `omp/19.8.11` | User-Agent |
| Messages by default for custom endpoints, or with a Claude sign-in | `claude-cli/2.1.336 (external, cli)` | System prompt |
| GitHub Copilot | `copilot/1.0.82` | System prompt |

In the third shape omp presents Claude Code in full: its User-Agent, beta flags,
`x-claude-code-*` headers, and two leading system blocks. omp's own prompt is the
next block. Even with `auth: apiKey`, Messages requests carry
`X-Claude-Code-Session-Id`, and Codex backend requests carry `x-codex-*` headers.
Before this change, Abyss therefore reported these calls as `claude-code` or
`codex` and missed the others.

## Detection

`OhMyPiDetector` accepts either marker:

- `omp/<version>` as the leading User-Agent product, with a numeric version.
- A system prompt that opens with one of omp's built-in prompts. The two Claude
  Code blocks may come first. A Claude Code prompt that quotes or appends omp's
  text does not match. The list covers the agent prompt, which subagents share,
  the advisor, the `omp commit` agent, and calls a session makes on its own:
  titles and title cards, subagent, background-agent and plan names, conversation
  summaries, step captions, job captions and widgets, and project memory.

Pi sends neither marker, so its traffic is not attributed to `oh-my-pi`. The
version is unset when only the prompt matches, because the User-Agent then names
the presented client's version.

When omp matches, the registry drops the `claude-code` and `codex` matches that
its compatibility headers produce. This happens before policy filtering: for
every call recognized as omp, disabling `oh-my-pi` does not relabel it, and
disabling `claude-code` or `codex` does not hide it. Other header identities and
configured source matchers still come first.

Response inspection chooses its client before the exchange completes. Requests
that look like Claude Code now wait for their decoded body there, as Kiro CLI
requests already do. If the body cannot be decoded, they keep the `claude-code`
identity.

## Session, turn and purpose

The session is the first of these headers, without a `:side:` suffix:

| Header | Sent to |
| --- | --- |
| `session-id` | OpenAI and the Codex backend |
| `x-session-id` | Custom endpoints and most gateways |
| `x-claude-code-session-id` | Every Messages endpoint |
| `x-litellm-session-id`, `x-session-affinity`, `x-grok-conv-id` | LiteLLM, Sarvam, xAI |
| `x-opencode-session` | OpenCode gateways, through the shared protocol rule |

The order matters for side requests such as `/btw`. Their routing headers name
the conversation, while `X-Claude-Code-Session-Id` and `thread-id` append
`:side:` and a request ID. The value equals the ID in `omp -p --mode json` output
and in the session file name, and stays the same with `--session`. The omp
option `--provider-session-id` overrides it.

In the shape that presents Claude Code, `x-claude-code-prompt-id` becomes
`turn_id`. omp assigns one to each user prompt, and new ones to automatic
continuations and prompts from other agents. Codex turn metadata marks
compaction requests. omp's Codex `thread-id` is random, so it is not read as a
subagent.

## Limits

- omp stores each subagent as a session of its own and sends that session's ID
  without naming the parent. Abyss shows it as a separate session. The optional
  advisor also uses its own session ID.
- By default omp asks for a title in a side request, which joins the
  conversation. When it uses the title model instead, the request has an ID of
  its own and appears as a separate `oh-my-pi` session. `--no-title` avoids
  both.
- On Messages, and in some other requests, omp puts a `<system-reminder>` with
  the date and directory in front of the user's text. Abyss keeps the message as
  sent, so a session title derived from it can start with that block.
- When omp presents another client and its prompt is replaced
  (`--system-prompt`, `SYSTEM.md`) or the captured body is incomplete, nothing
  identifies omp. Messages requests are then reported as `claude-code`, and
  GitHub Copilot requests are not observed.
- The same applies to built-in calls whose prompt is too generic to match or that
  send no system prompt. Examples are web search, image description, general
  memory extraction, speech rewriting, agent creation, non-agentic commit
  messages, edit repair and prompted judgments. A new omp release can add others
  or reword a recognized prompt.
- Only the Codex backend marks compaction. On other providers a conversation
  summary is an ordinary call of its session.
- omp also presents first-party clients for Kiro, Antigravity, Cursor, Devin,
  GitLab Duo and Cline. Those routes were read in the source, not captured, so
  their attribution is unverified.
- `x-grok-conv-id` and OpenCode Go's `x-opencode-session` carry a cache key that
  omp can share between related sessions.
- Gemini `generateContent`, Bedrock Converse and Ollama's native API have no
  parser in Abyss, so omp calls through them are not observed.
- These markers are client declarations, not proof of identity.

## Configuration and compatibility

`oh-my-pi` is a reserved ID, enabled by default in `runtime-policy.toml`. It is
listed by `abyss status` and the TUI, and controlled with
`abyss config harness enable|disable oh-my-pi`. An older custom `oh-my-pi` entry
with explicit matchers replaces the built-in detection. The session headers above
apply to it as well. Event, plugin and ingestion contracts are unchanged. Packaged
consumers pick this up with the next endpoint release.

```sh
NODE_EXTRA_CA_CERTS=/path/to/abyss-root-ca.pem \
  abyss run -- omp -p --model <provider>/<model> 'Read README.md and summarize it'
```

The provider hostname must be selected for TLS interception. A loopback base URL
is usually excluded by `NO_PROXY`.

## Verification

- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/oh_my_pi.rs)
  replay recorded sessions
  ([fixture](../crates/abyss-agent-hook/tests/fixtures/oh_my_pi/exchanges.jsonl))
  for Chat Completions, Responses and both Messages shapes. Each session has two
  turns with a `read` call and was resumed in a new process. A separate
  [recording](../crates/abyss-agent-hook/tests/fixtures/oh_my_pi/compaction.jsonl)
  holds a `/compact` summary request with a fixed reply. The tests check
  attribution, session, tools, replies and usage, then precedence, capture policy
  and custom matchers.
- The [broker black box](../scripts/blackbox_oh_my_pi.py) sends the
  two-turn sessions through a real broker and plugin socket
  (`make test-blackbox-broker-upstream`).
- The pull request records live omp, Codex and DSH runs through the broker,
  delivery plugin and backend.
