# Observe Qwen Code CLI model calls

[Qwen Code](https://github.com/QwenLM/qwen-code) (`qwen`) is Alibaba's terminal
coding agent. It talks to the provider the user configures. The built-in
`qwen-code` harness recognizes its model requests, keeps them apart from
`claude-code`, and reads the CLI's session where the request carries it. IDE
plugins, the desktop application and cloud agents are out of scope.

## What the CLI sends

Qwen Code 0.31.0 was run against local endpoints on every route except those
marked "source", which come from reading the published 0.31.0 bundle.

| Route | Identity | Session |
| --- | --- | --- |
| Chat Completions, DashScope client | `User-Agent: QwenCode/<release> (…)` | `metadata.sessionId`, for Qwen models or with `enableRequestMetadata` |
| Chat Completions, OpenAI's own API (source) | `User-Agent: QwenCode/<release> (…)` | `prompt_cache_key: qwen-code:<session>`, plus `:<agent>` in a subagent |
| Chat Completions, Qwen subscription at `api.qwen.ai` (source) | `User-Agent: QwenCode/<release> (…)` | None |
| Chat Completions, any other endpoint | `User-Agent: QwenCode/<release> (…)` | None |
| Responses | `User-Agent: QwenCode/<release> (…)` | `prompt_cache_key: qwen-code:<session>` |
| Messages, `anthropic.com` (source) | `User-Agent: QwenCode/<release> (…)` | None |
| Messages, any other endpoint | `User-Agent: claude-cli/<release> (external, cli)` | None |

The DashScope client serves Alibaba's Model Studio, coding plan and token plan
endpoints. The Qwen subscription sign-in uses the generic client. The session
value is the ID the CLI prints and accepts in `--resume`. For three
Alibaba-internal `routify*.alibaba-inc.com` hosts the CLI also sends it in a
`session_id` header (source), which the protocol parsers already read.

## Detection

`crate::qwen_code::version` accepts one of:

- `QwenCode/<release>` as the leading User-Agent product;
- `claude-cli/0.<minor>.<patch>` as the leading product, with a minor above 2 and
  no `x-claude-code-*` header.

The second form is how the CLI presents itself to Anthropic-compatible gateways,
including Alibaba's. It puts its own release in the version position. Claude
Code published only 0.2.x before 1.0, according to the npm registry, so a higher
0.x version cannot be a Claude Code release. Such requests were recorded as
`claude-code`, version `0.31.0`, before this change.

When Qwen Code is recognized, the registry drops the Claude Code match that the
borrowed product produces. This happens before policy is applied, so disabling
`qwen-code` stops capture and does not relabel its calls as `claude-code`. Hermes
and Kilo Code use the same rule for the clients they resemble. Requests from
Claude Code itself match neither form and keep their identity.

The system prompt is not used. It can be replaced by the user, and subagents,
compaction and memory extraction send different ones.

## Sessions

`crate::qwen_code::session_id` reads the body field that belongs to the wire
format, and only together with the CLI's identity. Both fields are generic:
other clients put unrelated values in them. The result is passed to the protocol
parser as its session hint, the mechanism already used for Droid and Goose. A
session header on the request still takes precedence. Memory extraction and
other background calls carry the same session and join the same Abyss session.

Where the CLI sends no session, the protocol's existing fallback applies. Abyss
does not guess a session from the prompt text:

- Chat Completions: each distinct request gets its own `flow-…` session, so one
  CLI session appears as several.
- Messages: requests share the `anthropic-unattributed-<host>` session, so
  separate CLI sessions on that host appear as one. The parser also accepts a
  `session_id` found elsewhere in the body, including in tool arguments, before
  it uses this fallback.

The requests are still attributed, parsed and counted. A user can add the
missing header, because Qwen Code expands `${session_id}` in custom headers. The
header belongs on each provider model that should be grouped, in
`~/.qwen/settings.json`:

```json
{
  "outboundCorrelation": { "allowDynamicHeaderValues": true },
  "modelProviders": {
    "anthropic": [
      {
        "id": "<model>",
        "envKey": "<key variable>",
        "baseUrl": "https://gateway.example",
        "generationConfig": {
          "customHeaders": { "session-id": "${session_id}" }
        }
      }
    ]
  }
}
```

A model configured only through environment variables or `--model` has no
provider entry and reads `model.generationConfig.customHeaders` instead. The CLI
does not merge the two levels, and `--bare` ignores both.

The OpenAI and Messages parsers read `session-id`, so the calls to a model with
this header are grouped under the CLI's ID, across `--resume` as well. The CLI
also sends the header to the provider. On Messages a `session_id` in the body
takes precedence. The built-in Qwen subscription models take no custom headers
(source), so their calls keep the `flow-…` fallback.

## TLS interception

The packaged `decrypt-qwen-api` rule covered the DashScope and
`maas.aliyuncs.com` endpoints. The CLI also ships provider entries for
`api.qwen.ai`, `cn-hongkong.dashscope.aliyuncs.com`, and the `maas.` and
`token-plan.maas.` hosts of `qianwenaiapi.com` and `qwencloudapi.com`. The rule
now includes these six model API hosts by exact name. Sign-in and chat hosts such
as `chat.qwen.ai` stay in passthrough. An existing policy file is not changed;
add the hosts there if they are needed. Any other provider host needs its own
rule.

## Limits

- The Gemini and Vertex AI routes send the same User-Agent but use the native
  `generateContent` API, which Abyss does not parse (source).
- A User-Agent set through `customHeaders` replaces the CLI's own, and the
  request is then not recognized.
- If the CLI reaches 1.0 while it still borrows Claude Code's product, the
  version no longer separates the two and Messages gateway calls return to
  `claude-code` until the rule is revised.
- The CLI's `metadata.promptId` and the agent suffix of `prompt_cache_key` are
  not mapped, so `turn_id` and `subagent_id` stay empty.
- When a reply stops at the output token limit or the connection drops partway,
  the CLI continues it with a user message of its own. No structured field marks
  that message as automatic, so a backend that counts user messages reports an
  extra turn for each one.
- IDE and desktop hosts run the same CLI process and send the same User-Agent, so
  their requests are also recorded as `qwen-code`.
- These fields are client declarations, not proof of identity.

## Configuration and compatibility

`qwen-code` is a reserved ID, enabled by default in `runtime-policy.toml`. It is
listed by `abyss status` and the TUI, and controlled with
`abyss config harness enable|disable qwen-code`. An older custom `qwen-code` entry
with explicit matchers keeps its matcher-based behavior and does not read the
body sessions unless the CLI's identity is present. Source matchers are checked
before the new detector: a custom name assigned to the process applies its own
policy, and a disabled source stays disabled.

Until now Messages gateway calls followed the `claude-code` policy. After an
upgrade they follow `qwen-code`, which is enabled by default. A deployment that
disabled `claude-code` or restricted its content must set the same policy for
`qwen-code` if it should cover both clients. Events recorded before this change
keep the `claude-code` name. Event, plugin and ingestion contracts are unchanged.
Packaged consumers pick this up with the next endpoint release.

```sh
NODE_EXTRA_CA_CERTS=/path/to/abyss-root-ca.pem \
  abyss run -- qwen 'Read README.md and summarize it'
```

A loopback base URL is usually excluded by `NO_PROXY`.

## Verification

- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/qwen_code.rs)
  replay recorded two-turn sessions with `read_file` tool calls against a local
  model on each wire format
  ([fixture](../crates/abyss-agent-hook/tests/fixtures/qwen_code/exchanges.jsonl)).
  They check attribution, session, conversation, tools and usage, then the
  identity rules, the separation from Claude Code, capture policy and custom
  matchers.
- The [broker black box](../scripts/blackbox_qwen_code.py) sends the same
  recording through a real broker and plugin socket, with a Claude Code request
  as a control (`make test-blackbox-broker-upstream`).
- The pull request records live Qwen Code, Codex and DSH runs through the broker,
  delivery plugin and backend. They use a local model. Alibaba-hosted inference
  was not exercised because no account was available.
