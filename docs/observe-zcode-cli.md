# Observe ZCode CLI model calls

[ZCode](https://github.com/zai-org/ZCode) (`zcode`) is Z.ai's coding agent. The
built-in `zcode-cli` harness recognizes the model requests of its terminal client,
interactive or headless, and groups them by the CLI's own session. The desktop
application, the `zcode --web` interface, IDE plugins and cloud agents are out of
scope.

## What the CLI sends

ZCode CLI 0.18.4, built from the official v4.2.0 source (`82a618d`), was run
against a local endpoint with a custom provider of each type below. No account was
needed. Every model request carried these headers, whatever the protocol:

| Header | Value | Mapping |
| --- | --- | --- |
| `User-Agent` | `ZCode/0.18.4`, followed by SDK and runtime products that vary | Version |
| `X-Title` | `Z Code@cli` | Harness, together with the User-Agent |
| `x-session-id` | The `sessionId` the CLI prints, without its `sess_` prefix | Session ID |
| `x-query-id` | One UUID per turn | Turn ID, on the main session |
| `x-zcode-session-type` | `main`, `subagent`, `side_chat` or `other` | Limits the turn ID |
| `x-zcode-query-source` | `main_turn`, `session_title`, `compact`, … | Purpose |

| Provider type | Protocol |
| --- | --- |
| `openai-chat-completions` | Chat Completions |
| `openai-responses` | Responses |
| `anthropic-messages` | Messages, which also repeats the session in `metadata.user_id` |

## Detection

`ZcodeCliDetector` requires both `ZCode/<version>` as the leading User-Agent
product and the exact title `Z Code@cli`. The desktop and web hosts run the same
engine as an `app-server` and send the same User-Agent. According to the ZCode
source their title is `Z Code@electron`, so they are not recorded as the CLI. The
provider host and the model name do not matter. GLM models called by other clients
keep those clients' identities.

The new detector runs after configured source matchers, next to MiMo Code's, and
before Goose's generic session header and Continue CLI's prompt heuristic. A
disabled `zcode-cli` therefore stays silent: neither weaker rule can relabel its
calls.

## Session, turn and purpose

`x-session-id` and `x-query-id` are generic names. The harness reads them in its
own `declare` function and only when the CLI's identity is present, so no other
client gains a session or a turn from them. `--resume` and `--continue` keep the
session ID in a new process.

- The CLI starts a new query for each user prompt. It also starts one by itself
  when a background subagent or command finishes and it resumes the conversation
  with the result. Abyss follows the CLI and shows that as a turn.
- Session titles are requested in interactive use, inside the session and turn they
  name. They are marked `session_title`. `/compact` and automatic compaction are
  marked `compaction`.
- Other background calls of the main session, such as memory extraction and goal
  checks, appear in that session without a purpose. This comes from the source and
  was not captured.
- A subagent runs in a child session with its own `x-session-id` and appears as a
  separate Abyss session. No header names the parent session, so `subagent_id`
  stays empty, and the child's own query ID is not reported as a root turn.

## Routing the CLI through Abyss

The CLI ignores `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and `NODE_EXTRA_CA_CERTS`
for model calls. It reads its own variables, or `network.httpProxy` and
`network.caCertFile` in `~/.zcode/cli/config.json`:

```sh
cat /etc/ssl/certs/ca-certificates.crt /path/to/abyss-root-ca.pem > "$HOME/zcode-ca.pem"
abyss run -- sh -c 'ZCODE_HTTP_PROXY=$HTTPS_PROXY \
  ZCODE_AGENT_CA_CERT=$HOME/zcode-ca.pem \
  exec zcode --prompt "Read README.md and summarize it"'
```

The certificate file replaces the CLI's trust store. It must hold the public roots as
well as the Abyss CA; with the Abyss CA alone, every host that Abyss passes through
fails certificate validation.

Without these variables an explicit proxy sees no model traffic. Native traffic
diversion does not depend on the proxy variable, but the CLI must still trust the
Abyss CA.

The packaged policy decrypts `api.z.ai` and `open.bigmodel.cn`, among other model
hosts. That covers Z.ai and BigModel API keys on the general endpoint. It does not
cover the Coding Plan: the CLI sends requests for `api.z.ai/api/anthropic` and
`open.bigmodel.cn/api/anthropic` to a gateway on `zcode.z.ai` instead. ZCode's own
Start, off-peak and high-speed plans name that host directly (source). `zcode.z.ai`
also serves sign-in, billing and client configuration, so it stays in passthrough by
default. To observe these calls, accept that the whole host is decrypted and add:

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-zcode-plan"
enabled = true
action = "intercept"
destination_hosts = ["zcode.z.ai"]
```

Any other provider host needs its own rule.

## Limits

- The `google-generative-ai` and `google-interactions` provider types use APIs that
  Abyss does not parse.
- A `User-Agent` or `X-Title` set in a provider's own headers replaces the CLI's
  value, and the request is then not recognized.
- These headers are client declarations, not proof of identity.

## Configuration and compatibility

`zcode-cli` is a reserved ID, enabled by default in `runtime-policy.toml`. It is
listed by `abyss status` and the TUI, and controlled with
`abyss config harness enable|disable zcode-cli`. An older custom `zcode-cli` entry
with explicit matchers keeps its matcher-based behavior. A custom name already
assigned to the process keeps its policy and session rules, and a disabled source
stays disabled. Event, plugin and ingestion contracts are unchanged. Packaged
consumers pick this up with the next endpoint release.

## Verification

- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/zcode_cli.rs) replay
  recorded two-turn sessions with `Read` tool calls on each protocol
  ([fixture](../crates/abyss-agent-hook/tests/fixtures/zcode_cli/exchanges.jsonl)).
  They check attribution, session, turns, conversation, tools and usage, then the
  identity rules, precedence, capture policy and custom matchers.
- The [broker black box](../scripts/blackbox_zcode_cli.py) sends the same recording
  through a real broker and plugin socket (`make test-blackbox-broker-upstream`).
- The pull request records live ZCode, Codex and DSH runs through the broker,
  delivery plugin and backend. ZCode and DSH use a local model, Codex its signed-in
  account. Z.ai-hosted inference was not exercised because no account was available.
