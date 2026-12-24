# Observe Pi CLI model calls

[Pi](https://pi.dev) (`pi`) is a terminal coding agent that talks to the provider
selected in its own configuration. The built-in `pi` harness recognizes its model
requests, parses them with the provider's existing protocol, and groups them by
Pi's own session when Pi sends a session header. IDE integrations, desktop applications
and cloud agents are out of scope.
[oh-my-pi](https://github.com/can1357/oh-my-pi) (`omp`) is a separate product and
does not match this harness.

## What the CLI sends

Pi 1.11.0 was run against a local recorder with nineteen provider entries, with
placeholder credentials. Its identity depends on the provider:

| Requests | `User-Agent` | Pi's own marker |
| --- | --- | --- |
| Messages with a Claude sign-in | `claude-cli/2.1.322` | System prompt |
| GitHub Copilot | `GitHubCopilotChat/0.35.0` | System prompt |
| Every other captured provider | `pi/1.11.0 (linux; node/v24.23.0; x64)` | User-Agent |

With a Claude sign-in, the first system block is Claude Code's and Pi's own
prompt is the second. Before this change Abyss reported these calls as
`claude-code` and missed the others. According to the source, Amazon Bedrock
requests open with the AWS SDK's product and only append `pi/1.11.0`.

On `api.anthropic.com`, Pi uses Anthropic message threads. A request that
continues a thread carries only the new messages and
`thread: {"type": "continue", …}`, without the system prompt and tools. With a
Claude sign-in, neither the User-Agent nor a prompt then names Pi. Claude Code
differs in two ways: its continuations keep a billing block in `system`, and its
requests name their session in `x-claude-code-session-id`. The header was
confirmed with a recorded Claude Code 2.1.355 request.

The session ID equals the one in `pi --mode json` output and in the session file
name. Where it is sent depends on the provider's cache routing:

| Provider | Session field |
| --- | --- |
| OpenAI, xAI and other Responses endpoints, the Codex backend, Copilot Responses | `session-id` |
| Responses with `sessionAffinityFormat: openai-nosession` | `x-client-request-id` |
| OpenRouter | `x-session-id` |
| OpenCode Zen and Go | `x-opencode-session` |
| Chat Completions with session affinity | `session_id` |
| Messages with session affinity | `x-session-affinity` |
| Mistral, Azure OpenAI | No session header. Abyss ignores the body's `prompt_cache_key`. |
| Anthropic, DeepSeek and most other Chat Completions or Messages providers | none |

Azure's field was read in the source; the others were captured.

## Detection

`PiDetector` accepts any of these markers:

- `pi/<version>` as the leading User-Agent product, with a numeric version, or
  the `pi (<platform>)` form that earlier releases sent to the Codex backend.
- `claude-cli/<version>` or `GitHubCopilotChat/<version>` as that product, with a
  system prompt that opens with one of Pi's built-in prompts: the agent,
  conversation summaries, or bug report summaries. Claude Code's block may come
  first. A prompt that quotes or appends Pi's text does not match, and neither
  does Pi's prompt under any other product.
- `claude-cli/<version>` with a thread continuation that has no `system` field and
  no `x-claude-code-*` header.

The version is unset unless the User-Agent is Pi's, because it otherwise names
the presented client.

When Pi matches, the registry drops the `claude-code` match before policy
filtering. Disabling `pi` therefore does not relabel its calls as `claude-code`,
and disabling `claude-code` does not hide them. Other built-in header identities
and configured source matchers come first.

Continue CLI and Pi read the same leading system content through
`system_prompt::texts`. Continue still tests the first text only. Pi can skip the
exact Claude Code preamble before testing the next text. Neither scans user
messages or tool output for its prompt.

Response inspection chooses its client before the exchange completes. A
Claude Code header match on POST now takes the same body-aware path as Kiro
CLI. This can require a prefix snapshot and decompression before selecting
the response plugin. If no JSON is available on a known model route, the
Claude Code header match remains. Forwarded bytes are unchanged.

## Session

Compare the UUID in the first JSON session record with the session file's
header and name. Resume that ID with `--session` in a fresh process. Only a
matching value on the wire establishes that Abyss received the native UUID.

Once the registry selects Pi, only request headers can name its session.
This also applies when Pi presents another client.

- Chat Completions and Responses check the protocol's request headers,
  including `session-id`, `session_id`, `thread-id` and the OpenCode aliases
  `x-opencode-session-id` and `x-opencode-session`. Responses over WebSocket
  reads the upgrade request headers.
- Messages checks client headers including the OpenCode aliases first,
  then `session-id`, `session_id`, `thread-id` and `x-conversation-id`.
- If none match and Pi sends its own User-Agent, Abyss checks
  `x-session-id`, `x-session-affinity` and `x-client-request-id` in order.

Empty values are skipped. Body fields such as `prompt_cache_key`,
`metadata.user_id`, tool arguments, WebSocket frame IDs and response IDs
never supply Pi's session. With no header, HTTP uses `flow-` plus the first
16 hex digits of the existing request hash (method, host, path and body).
Identical requests can coincide. WebSocket uses `flow-<connection flow ID>`.
Messages keeps the previous response link independently of grouping.

Neither fallback establishes a Pi session. Pi supplies no native turn
declaration, so `turn_id` stays absent. To verify the two turns, match each new
user input to its `read` call, the result with the matching call ID in the
next request, and the final assistant reply. This accounts for four model
exchanges, even when a viewer reconstructs two turns. Do not count repeated
history or use entry, response or tool IDs as turn IDs.

## Limits

- DeepSeek and Anthropic API-key calls normally lack a session header. To
  opt into forwarding it, set the provider option in `~/.pi/agent/models.json`:

  ```json
  {"providers": {
    "anthropic": {"compat": {"sendSessionAffinityHeaders": true}},
    "deepseek": {"compat": {"sendSessionAffinityHeaders": true}}
  }}
  ```

  The setting has no effect on Messages with a Claude sign-in or through GitHub
  Copilot.
- Compaction summaries never carry the conversation's session ID, so they appear
  outside it. Pi gives each one a fresh routing ID. The Codex backend over
  WebSocket and OpenCode receive that ID in headers. Azure sends only a
  cache key and therefore uses the HTTP flow fallback.
- When Pi presents another client and its prompt is replaced
  (`--system-prompt`, `SYSTEM.md`) or the captured body is incomplete, nothing
  identifies Pi. Claude sign-in requests are then reported as `claude-code`, and
  Copilot requests are not observed. The same applies to extensions that change
  the User-Agent on other providers. Only a Claude sign-in's thread continuations
  are still recognized as `pi` when the prompt is replaced.
- Other applications built on Pi's libraries send the same User-Agent to
  providers and are reported as `pi`.
- Pi declares no subagent, so `subagent_id` stays empty.
- Abyss has no parser for Gemini `generateContent`, Vertex, Bedrock Converse,
  Pi's own gateway protocol or Google's Interactions protocol. Pi calls through
  the first four are not observed. Interactions calls, which Google AI Ultra
  uses, have an `input` field like Responses. The existing payload fallback records them in part: the user's
  text appears without a role, in a separate `flow-…` session per request.
- These markers are client declarations, not proof of identity.

## Configuration and compatibility

`pi` is a reserved ID, enabled by default in `runtime-policy.toml`. It is listed
by `abyss status` and the TUI, and controlled with
`abyss config harness enable|disable pi`. An older custom `pi` entry with explicit
matchers replaces the built-in detection. Event, plugin and ingestion contracts
are unchanged. Packaged consumers pick this up with the next endpoint release.

```sh
NODE_EXTRA_CA_CERTS=/path/to/abyss-root-ca.pem \
  abyss run -- pi -p --model <provider>/<model> 'Read README.md and summarize it'
```

The provider hostname must be selected for TLS interception. A loopback base URL
is usually excluded by `NO_PROXY`.

## Live DeepSeek check

Pi 1.11.0 used the built-in `deepseek/deepseek-flash` model at
`https://api.deepseek.com/chat/completions`. Each row covers two processes
with a single Pi session file. The dashboard links show the two replies.

| Provider configuration | Pi UUID | Abyss sessions | First reply | Resumed reply |
| --- | --- | --- | --- | --- |
| Default | `72fe70a8-f79a-4beb-b9bb-e682e4a257ae` | Four request hashes | [LANTERN-515FBF](assets/pi-default-1.png) | [MAPLE-76B5ED](assets/pi-default-2.png) |
| `sendSessionAffinityHeaders: true` | `43fab636-c06d-4aca-9935-0f7c9c48320a` | One Pi UUID | [LANTERN-FDA440](assets/pi-affinity-1.png) | [MAPLE-1E114D](assets/pi-affinity-2.png) |

All four opt-in requests sent the same UUID in `session_id`,
`x-client-request-id` and `x-session-affinity`. None of those headers was
present by default. The standalone dashboard shows zero turns for each
isolated default reply because the new input in that exchange is a tool
result. With affinity enabled, it reconstructs two user turns from the
four requests. Pi emits a `turn_start` per model step without an ID. All
16 stored event sides have a null declared turn ID.

## Verification

- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/pi.rs) replay
  recorded sessions
  ([fixture](../crates/abyss-agent-hook/tests/fixtures/pi/exchanges.jsonl)) for
  Chat Completions, Responses, Messages, and Messages in the shape of a Claude
  sign-in. Each session has two turns with a `read` call and was resumed in a new
  process. The tests check attribution, session, tools, replies and usage, then
  each session field, precedence, capture policy and custom matchers. A separate
  [recording](../crates/abyss-agent-hook/tests/fixtures/pi/threads.jsonl) with
  fixed replies covers message threads.
- The [broker black box](../scripts/blackbox_pi.py) sends the same sessions
  through a real broker and plugin socket (`make test-blackbox-broker-upstream`).
- [PR #170](https://github.com/lexmount/abyss-rs/pull/170) records live Pi,
  Codex and DSH runs through the broker, delivery plugin and backend. For
  DeepSeek compare the default and opt-in settings above, using one new
  UUID per setting and a second invocation with `--session <UUID>`. Check
  the selected session headers, event pairs and tokens against Pi's JSON
  and saved messages. Keep credentials out of all evidence.
