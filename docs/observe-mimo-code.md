# Observe MiMo Code CLI model calls

[MiMo Code](https://github.com/XiaomiMiMo/MiMo-Code) (`mimo`) is Xiaomi's
terminal coding agent. It talks to the provider selected in its own
configuration. The built-in `mimo-code` harness recognizes those model requests
and groups them by the CLI's native session. IDE plugins, desktop applications
and cloud agents are out of scope.

## What the CLI sends

MiMo Code 0.1.18 was run against a local endpoint with five provider entries:
the bundled `openai-compatible`, `openai` and `anthropic` SDK packages under
custom names, and the built-in `openai` and `xiaomi` providers. Every session
request looked like this:

| Header | Value | Mapping |
| --- | --- | --- |
| `User-Agent` | `mimocode/0.1.18 ai-sdk/provider-utils/… runtime/bun/…` | Harness and version |
| `x-session-affinity` | `ses_…`, equal to the `sessionID` the CLI prints | Session ID |

- The built-in `openai` provider adds `originator: opencode`, `session_id` and a
  `prompt_cache_key`. MiMo Code derives from OpenCode, but its User-Agent still
  leads with `mimocode/`, so a session request is not attributed to `opencode`.
- The `xiaomi` provider adds `x-mimo-source: mimocode-cli`. Other providers do
  not, so the header is not used for identification.
- The request that generates a session title carries the User-Agent but no
  session header.

## Detection and session identity

`MimoCodeDetector` accepts `mimocode/<version>` only as the leading User-Agent
product. This reuses the parser shared with Crush and Kimi Code. The provider's
hostname and the model name do not matter, as long as the provider SDK forwards the
CLI's headers. MiMo models called by other
clients keep those clients' identities. The update and catalog requests use a
different, multi-segment product and are not model calls.

`x-session-affinity` is a cache-routing header that other clients also send.
The harness therefore reads it in its own `declare` function, through
`AgentDeclaration::session_id`, and only when the MiMo Code User-Agent is
present. The shared protocol session chain is unchanged, so no other harness
gains a session from this header. A declared session takes precedence over the
protocol fallbacks. The same rule covers Chat Completions, Responses and
Messages, including WebSocket upgrades.

Resuming with `--session` or `--continue` keeps the session ID. According to the
[v0.1.18 source](https://github.com/XiaomiMiMo/MiMo-Code/blob/v0.1.18/packages/cli/src/session/llm.ts),
subagents run inside the session that spawned them and send the same ID; a child
session sends its own ID plus `x-parent-session-id`, which does not replace the
active session.

## Limits

- Title generation, next-prompt prediction and MCP sampling send the User-Agent
  but no `x-session-affinity`. They are attributed to `mimo-code` and keep the
  protocol's existing fallback: a separate `flow-…` session for the OpenAI
  protocols, and the per-host unattributed bucket for Messages. Title requests
  through OpenCode Go are the exception, because that gateway's
  `x-opencode-session` carries the session ID. Passing `--title` avoids the title
  request.
- Two bundled provider packages do not forward the CLI's per-call headers. This
  comes from reading MiMo Code 0.1.18 and those packages, not from a capture:
  - Cloudflare AI Gateway requests, including session requests, carry no
    `mimocode/` User-Agent on the HTTP request and are not recognized.
  - GitLab agentic chat models send a `mimocode/` User-Agent from the provider
    configuration but no `x-session-affinity`. Their session requests are
    attributed to `mimo-code` with the protocol's fallback session. The
    `duo-workflow-*` models use another transport without this User-Agent.
- In 0.1.18 the goal judge, agent generation and `mimo llm-server` (which serves
  other clients) do not add the CLI's User-Agent or session header to their calls.
  They are not observed unless the selected provider sets a `mimocode/`
  User-Agent itself, as the xAI and GitHub Copilot sign-ins do; then they use the
  fallback session. Through the built-in `openai` provider, `mimo llm-server` sends
  an `opencode/` User-Agent and is attributed to `opencode`.
- No user-turn or subagent identifier is sent, so `turn_id` and `subagent_id`
  stay empty.
- The User-Agent does not distinguish terminal and headless use of the `mimo`
  binary. It is a client declaration, not proof of identity.

## Configuration and compatibility

`mimo-code` is a reserved ID, enabled by default in `runtime-policy.toml`. It is
listed by `abyss status` and the TUI, and controlled with
`abyss config harness enable|disable mimo-code`. An older custom `mimo-code`
entry with explicit matchers keeps its matcher-based behavior, and such a match
without the leading product does not claim the generic session header. The
registry checks existing source matchers before the new detector, so a custom
name already assigned to the process keeps its policy and session rules.
If only disabled source rules match, the new detector cannot turn capture back
on. The registry checks the MiMo product before Goose's generic
`Agent-Session-Id` header and Continue CLI's prompt heuristic. Neither can
bypass a disabled MiMo policy. Freebuff, Copilot CLI and OpenCode keep their
own session rules.

Event, plugin and ingestion contracts are unchanged. Packaged consumers pick
this up with the next endpoint release.

```sh
NODE_EXTRA_CA_CERTS=/path/to/abyss-root-ca.pem \
  abyss run -- mimo run --model <provider>/<model> 'Read README.md and summarize it'
```

The provider hostname must be selected for TLS interception. The packaged policy
does not decrypt Xiaomi's own endpoints. To observe them, add a rule such as:

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-xiaomi-mimo"
enabled = true
action = "intercept"
destination_hosts = [
    "api.xiaomimimo.com",
    "token-plan-cn.xiaomimimo.com",
    "token-plan-ams.xiaomimimo.com",
    "token-plan-sgp.xiaomimimo.com",
]
```

A loopback base URL is usually excluded by `NO_PROXY`.

## Verification

- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/mimo_code.rs)
  replay a recorded two-turn session
  ([fixture](../crates/abyss-agent-hook/tests/fixtures/mimo_code/exchanges.jsonl))
  with `read` tool calls against a local model. They check attribution, session,
  conversation, tools and usage, then the identity rules for each protocol,
  precedence, capture policy and custom matchers.
- The [broker black box](../scripts/blackbox_mimo_code.py) sends the same
  recording through a real broker and plugin socket
  (`make test-blackbox-broker-upstream`).
- [PR #162](https://github.com/lexmount/abyss-rs/pull/162) records live MiMo,
  Codex, DSH and Crush checks through the broker, delivery plugin and backend.
  Compare two processes per protocol against `mimo export` and the stored events.
  With local Qwen3 and llama-server, a model-side Responses adapter supplies
  missing creation metadata and sets the message type on assistant history.
  The adapter runs downstream of the broker and leaves client identity, session
  headers, tool results and token counts intact. This exercise excludes
  Xiaomi-hosted inference and TLS interception.
