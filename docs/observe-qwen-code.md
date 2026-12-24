# Observe Qwen Code CLI model calls

[Qwen Code](https://github.com/QwenLM/qwen-code) (`qwen`) is Alibaba's terminal
coding agent. It talks to the provider the user configures. The built-in
`qwen-code` harness recognizes its model requests, keeps them apart from
`claude-code`, and reads the CLI's session where the request carries it. IDE
plugins, the desktop application and cloud agents are out of scope.

## What the CLI sends

The route table describes Qwen Code 0.31.0. Local model recordings cover all
three wire formats. Rows marked "source" come from the published npm bundle.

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

The leading product `QwenCode/<release>` identifies the native client. On
third-party Messages gateways 0.31.0 instead constructs
`claude-cli/<its own release> (external, cli)`. A version alone is weak
evidence. Require the Messages route, that exact suffix and a 0.x release
with minor above 2 and a numeric patch. The recorded release is 0.31.0.
Claude Code's historical 0.2.x and 1.x or later products do not qualify.
Claude Code's signing identifier and `x-claude-code-*` headers take precedence
over the compatibility fingerprint. An emulator with the same fingerprint
remains indistinguishable at an explicit proxy.

When Qwen Code is recognized, the registry drops the Claude Code match that the
borrowed product produces. This happens before policy is applied, so disabling
`qwen-code` stops capture and does not relabel its calls as `claude-code`. Hermes
and Kilo Code use the same rule for the clients they resemble. Requests from
Claude Code itself match neither form and keep their identity.

The gateway check runs before Pi's prompt-based compatibility detection.
A copied Pi prompt cannot override the more specific Qwen product or bypass
a disabled Qwen policy. Pi keeps its own headers-only correlation rules.
Qwen's OpenAI body markers remain fallback hints like Droid's.

The system prompt is not used to identify Qwen Code. It can be replaced by the user, and subagents,
compaction and memory extraction send different ones.

## Sessions

`crate::qwen_code::session_id` reads the body field that belongs to the wire
format, and only together with the CLI's identity. Both fields are generic:
other clients put unrelated values in them. The result is passed to the protocol
parser as its session hint, the mechanism already used for Droid and Goose. For
Chat Completions and Responses the existing `session-id`, `session_id` and
`thread-id` headers win in that order. Chat Completions checks nonblank
`metadata.sessionId` before a `qwen-code:` cache key. Responses accepts only the
cache key of these two fields. A colon-delimited agent suffix does not change
the session. A missing or blank session component cannot identify a session.
Background calls carrying the same ID join the same Abyss session.

Where the CLI sends no session, the protocol's existing fallback applies. Abyss
does not guess a session from the prompt text:

- Chat Completions and Responses use `flow-…` derived from the method, host,
  path and body. Different calls in one CLI session can split and identical
  requests can repeat the same ID.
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

For DeepSeek Chat Completions configured with `OPENAI_BASE_URL` and
`--model`, the tested settings were:

```json
{
  "outboundCorrelation": { "allowDynamicHeaderValues": true },
  "model": {
    "generationConfig": {
      "customHeaders": { "session-id": "${session_id}" }
    }
  }
}
```

The OpenAI and Messages parsers read `session-id`, so the calls to a model with
this header are grouped under the CLI's ID, across `--resume` as well. The CLI
also sends the header to the provider. On Messages a `session_id` in the body
takes precedence. The built-in Qwen subscription models take no custom headers
(source), so their calls keep the `flow-…` fallback.

## Turns

In 0.31.0, `createNonInteractivePromptId` builds one ID from the session
and the next history counter. DashScope's `buildMetadata` sends it as
`metadata.promptId`. The [recording](../crates/abyss-agent-hook/tests/fixtures/qwen_code/exchanges.jsonl)
has the same `<session>########0` before and after the first tool call and
`<session>########2` for both requests after resume. The number is not a
contiguous user-turn index. Copy the whole value onto both events only for
Qwen Code Chat Completions when the suffix is decimal and the prefix matches
both `metadata.sessionId` and the resolved session. Use the existing registry
declaration path. A conflicting session header prevents cross-session turns.
Request inspection checks the same Chat metadata and OpenAI session header
precedence as observation. A lookalike in Responses `client_metadata` or
Gemini labels cannot supply a Qwen turn.

A prompt ID identifies the CLI's work for a prompt. It cannot prove that a
human submitted it. Ignore auxiliary forms (such as cron or notification
IDs), foreign prefixes and missing fields. No turn is inferred from a cache
key, tool ID, message text or request count. Typical DeepSeek requests,
Responses and Messages have no such declaration. A session header groups
calls but adds no turn ID. The viewer can still reconstruct turns from user
entries and tool links within a session. Qwen Code 0.31.0 also made a
memory extraction request after each live answer. Its synthetic user entry
can appear as another turn. Compare the two file reads and their replies
with the CLI transcript rather than treating the viewer count as a count
of human inputs.

## TLS interception

The packaged `decrypt-qwen-api` rule covered the DashScope and
`maas.aliyuncs.com` endpoints. The CLI also ships provider entries for
`api.qwen.ai`, `cn-hongkong.dashscope.aliyuncs.com`, and the `maas.` and
`token-plan.maas.` hosts of `qianwenaiapi.com` and `qwencloudapi.com`. The rule
now includes these six model API hosts by exact name. Sign-in and chat hosts such
as `chat.qwen.ai` stay in passthrough. An existing policy file is not changed;
add the hosts there if they are needed. Any other provider host needs its own
rule.

In the published 0.31.0 provider catalog the Hong Kong host serves Model
Studio, both `maas` hosts serve regional Qwen Cloud APIs, their `token-plan`
hosts serve separate plan endpoints, and `api.qwen.ai` serves subscriptions.
None matches the older names. DeepSeek uses the existing `api.deepseek.com`
rule and needs none of these additions. TLS selection precedes HTTP identity
and applies to **every client and path** on the selected hosts, including
`/api/v1/mcp/web_search` on `api.qwen.ai`. Disabling the harness only stops
its events. Remove unwanted hosts or add an earlier passthrough rule to
exclude their traffic from decryption.

## Limits

- The Gemini and Vertex AI routes send the same User-Agent but use the native
  `generateContent` API, which Abyss does not parse (source).
- A User-Agent set through `customHeaders` replaces the CLI's own, and the
  request is then not recognized.
- If the CLI reaches 1.0 while it still borrows Claude Code's product, the
  version no longer separates the two and Messages gateway calls return to
  `claude-code` until the rule is revised.
- An agent suffix on a cache key is not a declared subagent relationship.
  `subagent_id` stays empty.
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
- [PR #169](https://github.com/lexmount/abyss-rs/pull/169) separates live
  DeepSeek results from local replay. Compare two independent runs with and
  without the custom session header above. Use a new UUID for each, then
  resume that UUID in a second process. Restrict tools to `read_file`, use
  distinct markers in the two files and compare every step with the events.
  Hosted Alibaba inference and subscription authentication remain unverified.

```sh
qwen 'Use read_file on note.txt and reply with the code word' --session-id "$id" -o stream-json
qwen 'Use read_file on room.txt and reply with the room' --resume "$id" -o stream-json
```

### DeepSeek Chat Completions

With Qwen Code 0.31.0 and `deepseek-flash` at `api.deepseek.com`, both
runs read the correct files in separate processes. The default run split
across six distinct `flow-…` sessions. With the dynamic header, all six
requests used `799a2e85-0b65-4ce0-9750-ff31cfbc76ed`, including the two
memory calls. Neither run had a declared turn ID. The screenshots show
the two answers (viewer turns 1 and 3). Prompt text, reasoning and local
paths are masked.

| Input | Dashboard result |
| --- | --- |
| Read `note.txt` | [WREN-2D8F7A](assets/qwen-code-note.png) |
| Resume and read `room.txt` | [IRIS-89D5B0](assets/qwen-code-room.png) |
