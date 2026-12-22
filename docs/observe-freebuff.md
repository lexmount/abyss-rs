# Observing Freebuff CLI

Abyss identifies the [Freebuff](https://freebuff.com) terminal CLI as
`freebuff` when it calls a provider that the user configures (BYOK). Abyss
does not cover IDE plugins, the desktop or web apps, or cloud runs. Freebuff and
Codebuff come from the same team, so the detector accepts only Freebuff's own
marker.

## What Freebuff sends

Freebuff 0.2.39 has three model paths:

| Path | Destination | Covered |
| --- | --- | --- |
| BYOK `openai-compatible` or `openrouter` connection (`/byok add`) | `<base-url>/chat/completions`, or `https://openrouter.ai/api/v1/chat/completions` | Yes |
| ChatGPT sign-in connection | `https://chatgpt.com/backend-api/codex/responses` | No |
| Hosted Freebuff models (default after `freebuff login`) | Freebuff's own service at `www.codebuff.com` | No |

A selected BYOK connection runs without a Freebuff account. Each model call is
an OpenAI Chat Completions request (`stream: true`,
`stream_options.include_usage: true`) with:

```text
User-Agent: ai-sdk/openai-compatible/<sdk-version>/freebuff-byok ai-sdk/provider-utils/<version> runtime/browser
```

`<sdk-version>` is the AI SDK provider version (`0.0.0-test` in 0.2.39), not the
CLI version. The CLI version is not on the wire, so events have no Harness
version. The ChatGPT and hosted paths need an account sign-in and could not be
recorded for this change. They remain unattributed until they can be recorded.

## Client attribution

`src/freebuff.rs` owns the marker. The first User-Agent product must be
`ai-sdk/openai-compatible/<one segment>/freebuff-byok`. Other suffixes
(`freebuff-chatgpt`, `codebuff`, or no suffix), other AI SDK providers, and a
marker that is not the first product are rejected. No other built-in detector
matches this User-Agent, so the registry needs no precedence rule. The
provider host, model and path do not identify the client. Freebuff's tool
schemas and system prompt are not used.

An earlier policy may define `freebuff` as a custom Harness with source
matchers. As with `crush` and `grok-build`, the configuration still accepts
those matchers, and they replace built-in detection for that ID.

## Sessions

BYOK requests have no session header or body field. Each request resends the
chat from its start:

1. the system prompt, which Freebuff renders once when the chat starts
   (current date, OS, recently read files) and keeps in the saved chat;
2. the opening user prompt;
3. reminders, assistant tool calls, tool results and later prompts.

Recordings of Freebuff 0.2.39 showed that the leading system and user entries
stay the same for tool follow-ups, later prompts and `freebuff --continue` in a
new process. Freebuff saves the opening prompt with `keepDuringTruncation`. A
new chat in the same project on the same day has the same system prompt but a
different opening prompt.

At the end of a turn, Freebuff may send a context-compaction request. Its last
user entry asks the model to "Stop working on the task. Write a structured
summary of this whole conversation". The request keeps the same leading
entries, so it lands in the chat's session as an ordinary exchange. Freebuff
declares nothing that marks it as compaction, so its events carry no
`compaction` purpose. In the recordings, the summary reply was not written
back into the saved history.

Because the compaction request ends with a new user entry and declares no
purpose, the backend's turn reconstruction treats it as a turn of its own.
In the live check below, three user prompts were reconstructed as four turns
with 5, 1, 2 and 1 exchanges: the opening prompt, the compaction request, the
later prompt, and the prompt after `--continue`. All of them stay in one
session.

The OpenAI HTTP assembler looks for a session in this order: response, header,
then Freebuff. For Freebuff BYOK requests, the session is
`freebuff-<first 32 hex digits of SHA-256>`. The digest covers the JSON array
of `(role, text)` pairs up to and including the first user entry. When that
entry is missing (for example, a body that cannot be decoded), the existing
per-request `flow-…` fallback stays. Session derivation follows the User-Agent
marker, not the Harness attribution. A request that a custom `freebuff`
matcher attributes still gets the chat session when it carries the marker.

Limitations:

- Two chats in the same project, started on the same day with the same
  recently read files and the same opening prompt, share a session.
- If a later Freebuff version rewrites the leading entries, for example by
  replacing the opening prompt with a compaction summary, the chat continues
  in a new session.

Freebuff replaces provider tool-call IDs with its own IDs in the history it
sends back. It also fills tool defaults into those calls' arguments, such as
`maxResults` for `code_search`. Tool results pair with calls by Freebuff's IDs
within each request. The response event keeps the provider's original call ID
and the model's own arguments.

## Configuration and rollout

New CLI policies include `[hooks.harness_usage.config.harnesses.freebuff]`
with `enabled = true`. No TLS rule is added: BYOK traffic goes to whichever
provider the user configures. To observe an HTTPS provider, add an `intercept`
rule for its host, such as `openrouter.ai`. Plain HTTP loopback providers need
no rule. Point Freebuff at the broker with `HTTPS_PROXY`/`HTTP_PROXY`, and make
sure `NO_PROXY` does not exclude the provider host.

Use `abyss config harness disable freebuff` and
`abyss config harness enable freebuff` to stop and resume observation. Content
settings follow the [Harness content policy](configuration.md). Packaged hosts
need an endpoint release containing this change. No backend migration or
companion PR is needed: events use the existing contract.

## Affected components

| Component | Change |
| --- | --- |
| `abyss-agent-hook` | `freebuff` ID, detector, marker and session module, OpenAI HTTP session fallback, legacy custom-matcher compatibility |
| `abyss-broker-config` | Default policy entry |
| `abyss-cli` | Harness selection, status list and TUI settings row |

## Verification

- Unit tests in `src/freebuff.rs` cover marker boundaries and session digests.
- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/freebuff.rs)
  replay [recorded Freebuff traffic](../crates/abyss-agent-hook/tests/fixtures/freebuff).
  The recording is one chat: the opening request, a tool follow-up, the
  compaction request, a later prompt, and a turn after `freebuff --continue`.
  Long prompt text and tool schemas are shortened, and llama.cpp `timings`
  diagnostics are dropped. Message structure, tool IDs, SSE chunks and usage are
  as captured. The tests check identity, one session across all five requests,
  separate chats, tool calls and results, token usage, look-alike clients, and
  the disable, legacy-matcher and content policies.
- The [broker black box](../scripts/blackbox_agent_parsing.py) sends recorded
  Freebuff requests through real broker and plugin sockets. It checks that two
  requests of one chat share a session, another opening prompt gets another,
  and tool calls pair with their results.
- Live check: run Freebuff 0.2.39 with a BYOK connection to a local
  OpenAI-compatible model through the broker, delivery plugin and backend.
  Use a multi-turn chat with tool calls, resume it with `--continue`, then
  compare the stored session with the CLI. In the recorded run, three prompts
  produced 18 events from nine model calls: eight replies that Freebuff saved,
  plus the compaction request. All 30 pass/fail checks passed. They cover the
  session and its ID, attribution, replies, tool calls and results, and
  prompts against Freebuff's saved chat. They also cover token counts against
  the model server and the `codex`/`dsh` regression. One more item records the
  backend's turn reconstruction (four turns, 5/1/2/1 exchanges) and is an
  observation, not a pass/fail check. Real `codex` and `dsh` runs check that
  their attribution does not change. Commands and results are in the PR.
