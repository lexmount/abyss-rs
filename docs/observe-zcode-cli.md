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

Abyss derives session and turn IDs solely from the network request. It never
opens ZCode files or the CLI database. The following comparison explains how
the CLI sets the headers and is separate from event collection.

Use the full `sess_…` from JSON for `--resume`. The JSON `turnId` is a
local `turn_…` key. It joins the CLI's usage tables but never supplies
the wire query ID. In the CLI 0.18.4 session database, start at
`turn_usage` with that session and turn, join `user_message_id` to
`message.id`, and read `data.anchor.sourceCommandId` on the real user
message. This is the `query_…` value to compare with `x-query-id` and
the Abyss `turn_id` on both events. The CLI's
[attribution code](https://github.com/zai-org/ZCode/blob/82a618d43999f50b22115cfba5d602ec2c6b9e8b/apps/zcode-cli/packages/adapters/src/model/runner-attribution.ts#L120-L144)
removes `sess_` and then `subagent_agent_` from session IDs when present,
and `query_` from query IDs, before writing the headers. Abyss keeps the
trimmed header values unchanged.
The request for a tool and the follow-up carrying its result belong to the
same query. A resumed prompt has a new query in the original session.

The [normalizer](../crates/abyss-agent-hook/src/event/normalizer/mod.rs)
uses the declared session ahead of protocol metadata. An absent or blank
`x-session-id` leaves the protocol's session intact. For example, Messages
can recover the session from JSON in the request's `metadata.user_id`.
For built-in ZCode, only request headers, explicit top-level identifiers
and that metadata can supply a Messages session. Tool inputs in the
conversation history can contain unrelated IDs and are never searched.
When the request has no usable ID, all three protocols use `flow-` followed
by the first 16 hex digits of the existing request hash. This prevents
unrelated requests to the same Messages host from sharing a session solely
because of the host. Identical requests can still share a fallback ID.
The shared HTTP session hint distinguishes ZCode's request metadata from
Pi's header-only rule. Both clients use the same flow ID helper.
The CLI makes no WebSocket model calls. If its product appears on a
Responses upgrade, only protocol session headers on the upgrade request
can identify the connection. Without them, the connection keeps its
existing flow ID. Neither frame fields nor response metadata supply a
session. The upgrade declares no ZCode query or purpose for later frames.
Other harnesses keep their existing Messages fallback. The turn is independent:
only `main` with a nonblank `x-query-id` supplies one, even if the session
header is absent. A missing session type, missing query or child query leaves
the turn unset. Neither response IDs nor tool call IDs fill that gap.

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

The packaged policy also covers `api.deepseek.com`. To reproduce the
two-turn check, configure a personal provider, enable conversation text,
tool calls and token usage, and put distinct random words in `note.txt`
and `room.txt` in an isolated directory. With the proxy and CA variables
above set for both processes, run:

```sh
zcode --prompt 'Use Read to read note.txt and reply with the code word' --json
zcode --resume "$SESSION_ID" --prompt 'Use Read to read room.txt and reply with the meeting room name' --json
```

Use the first result's `sessionId` as `SESSION_ID`. Compare each tool
call ID with the result in the next request. For DeepSeek Messages,
`model_usage.input_tokens` includes cache reads. Compare it to the
sum of Abyss uncached input and cache reads, then check cache reads,
output and total independently. The CLI reported zero reasoning tokens
in this run, while Abyss extracted a reasoning subset from the Messages
stream. It is already included in output. Use a dedicated test workspace
and keep credentials out of the evidence.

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

Each localized README links its Tier 2 entry here. The pinned
[ZCode application icon](https://github.com/zai-org/ZCode/blob/82a618d43999f50b22115cfba5d602ec2c6b9e8b/public/logo/icons/64x64.png)
has a white glyph on its own dark background, so both themes use the same
image. The Z.ai provider logo represents a different product.

## Verification

- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/zcode_cli.rs) replay
  recorded two-turn sessions with `Read` tool calls on each protocol
  ([fixture](../crates/abyss-agent-hook/tests/fixtures/zcode_cli/exchanges.jsonl)).
  They check attribution, session, turns, conversation, tools and usage, then the
  identity rules, precedence, capture policy and custom matchers.
- The [broker black box](../scripts/blackbox_zcode_cli.py) sends the same recording
  through a real broker and plugin socket (`make test-blackbox-broker-upstream`).
  It shares the [stream decoders and tool result checks](../scripts/recorded_stream.py)
  with Qwen Code and checks ZCode session and query headers separately.
- [PR #171](https://github.com/lexmount/abyss-rs/pull/171) separates live
  provider results from the earlier local Qwen runs and fixture replay.
  A DSH request to DeepSeek validates DSH attribution only. Z.ai-hosted
  inference remains untested.
