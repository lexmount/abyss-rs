# Command Code CLI observation

[Command Code](https://commandcode.ai/docs/quickstart) (`cmd`) is a terminal
coding agent. With [BYOK providers](https://commandcode.ai/docs/byok) the CLI
sends model requests directly from the machine to an OpenAI-compatible,
OpenAI Responses, or Anthropic Messages endpoint. The built-in
`command-code-cli` harness recognizes those requests. This covers only the CLI.
The IDE extensions, desktop application, and cloud sessions are out of scope.

## What the CLI sends

Captures of Command Code 1.100.1 against a local OpenAI-compatible provider
show:

- The User-Agent starts with the CLI's own product, followed by AI SDK and
  runtime tokens:
  `command-code/1.100.1 ai-sdk/openai-compatible/2.0.96 ai-sdk/provider-utils/4.0.69 runtime/node.js/24`.
- No client, session, or turn header is sent.
- Every request carries the full system prompt. One block of that prompt
  declares the session scratchpad directory, which is named after the CLI's
  local session UUID:

  ```text
  <scratchpad>
  Session scratchpad directory (also exported to shell commands as $COMMANDCODE_SCRATCHPAD):
  /tmp/commandcode-0/<project>/<session-uuid>/scratchpad
  </scratchpad>
  ```

  The same UUID names the CLI transcript
  (`~/.commandcode/projects/<project>/<session-uuid>.jsonl`). Tool follow-ups
  and later turns in the same session repeat the same directory.
- Tool calls and results use each wire protocol's standard shapes. The
  existing Chat Completions, Responses, and Messages parsers project them into
  conversation entries, along with token usage.

## Detection and session attribution

`CommandCodeDetector` matches only when the leading User-Agent product is
`command-code/<version>` and the version starts with a digit. It uses the
shared `http_metadata::leading_product_version` helper. A `command-code`
token later in the User-Agent, a missing version, or a different product
such as `command-code-desktop` does not match. Detector order is unchanged,
so existing harnesses keep their results.

`HarnessRegistry::conversation_session` reads a session that an Agent
declares inside its request conversation. For `command-code-cli` it returns
the UUID parent of the declared scratchpad directory. The value must be a
canonical 36-character UUID. It is read only from system and developer
entries: the Responses parser maps `instructions` and `developer` messages,
which the AI SDK uses for OpenAI reasoning models, to developer entries.
`normalize_exchange` applies sessions in this order:

1. A session the client declares in its headers (`AgentDeclaration.session_id`).
2. A session declared in the request conversation.
3. The protocol's own correlation or the `flow-` fallback.

The normalizer reads the conversation session before the content policy omits
system text, and before either event ID is derived. A policy that disables
conversation text capture therefore still groups the session correctly, and
no prompt text or local path is exported.

Session reading runs on the parsed protocol conversation, so the same rule
applies to all three BYOK wire protocols without changing the parsers. This
differs from the Kimi Code session, which reads an OpenAI `prompt_cache_key`.
Only Chat Completions was captured live. The Responses (system, developer and
`instructions` forms) and Messages shapes are covered by hook tests built from
the captured scratchpad block.

## Policy and compatibility

- The default runtime policy lists `command-code-cli` as enabled. The CLI's
  `abyss config harness enable|disable command-code-cli`, `abyss status`, and
  the TUI settings include it.
- Earlier policies could define `command-code-cli` as a custom harness with
  process matchers. Like `cline-cli`, `continue-cli`, `kimi-code`, and
  `kiro-cli`, those matchers still replace the built-in detector. Traffic
  selected by a custom matcher has no detected version. It does not read the
  scratchpad session, because the matcher does not establish the CLI's prompt
  contract.
- The event schema, storage, and backend APIs are unchanged.

## Limits

- A client that overrides its User-Agent loses automatic identification.
- If a future release drops or reformats the scratchpad block, events fall
  back to protocol correlation. They keep the harness identity but may split
  one CLI session into several stored sessions.
- Command Code also asks the model for a short session title. That request
  carries a separate fixed system prompt with no scratchpad block or other
  session marker. It is identified as `command-code-cli`, but it is stored as
  its own `flow-` session rather than inside the CLI session.
- Command Code's own hosted models use its account API, which this change does
  not cover. Provider hosts must be selected for TLS interception as usual.
  Local plain-HTTP providers need no interception rule.

## Validation

See [Validation results](#validation-results) below. Automated coverage:

- `crates/abyss-agent-hook/src/harness/registry/command_code.rs`: scratchpad
  parsing and malformed paths.
- `crates/abyss-agent-hook/tests/client_sessions/command_code.rs`: all three
  wire protocols, including Responses developer and `instructions` prompts,
  with conversation capture disabled, User-Agent boundaries,
  policy disablement, and legacy custom matchers.
- `scripts/blackbox_agent_parsing.py`: a real broker and plugin socket replay
  the CLI's recorded tool call and tool-result follow-up from
  `scripts/fixtures/command-code-cli/`. The requests are the CLI's own. The
  system prompt was cut to its scratchpad block, the tool list to `read_file`,
  and the local project path renamed. The streamed replies and token usage are
  the model's real output.

### Validation results

The live run used Command Code 1.100.1 in its interactive TUI without an
account (`--local-only` BYOK; headless `-p` mode requires a Command Code
login). The provider was a local llama.cpp server running Qwen3-0.6B
(Chat Completions), reached through the explicit proxy of a broker and
delivery plugin built from this branch. Events were delivered to a local
standalone backend (`abyss-backend` 2.0.2, SQLite).

Turn 1 asked the CLI to read a project file. The model called `read_file`, the
CLI ran it, and the follow-up request carried the tool result and the answer.
Turn 2 resumed the same session with `cmd --continue`. The backend readback
found:

- One stored session whose `session_id` is the CLI transcript UUID
  `584f529b-42ad-4e9f-8cc0-3b92c98a3ff1`, with six events (three exchanges)
  matching the CLI's three model steps.
- Every event attributed to `command-code-cli` 1.100.1.
- The CLI's tool call ID on the stored `tool_call` and `tool_result` entries,
  the file content in the tool result, and both user prompts and answers.
- Token usage equal to the CLI's per-step usage. Abyss stores the uncached
  prompt as `input_tokens` and the cached prefix as `cache_read_tokens`; their
  sum equals the CLI's `inputTokens`.
- The session-title request recorded as a separate `command-code-cli` session.

Real `codex` 0.179.0 (Responses) and `dsh` 0.2.0-rc.2 (Messages) runs through
the same broker were still recorded as `codex` and `deepseek-harness`.
