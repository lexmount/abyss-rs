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

The [Freebuff detector](../crates/abyss-agent-hook/src/harness/registry/freebuff.rs)
checks the marker. The first User-Agent product must be
`ai-sdk/openai-compatible/<one segment>/freebuff-byok`. Other suffixes
(`freebuff-chatgpt`, `codebuff`, or no suffix), other AI SDK providers, and a
marker that is not the first product are rejected. No other built-in detector
matches this User-Agent, so the registry needs no precedence rule. The
provider host, model and path do not identify the client. Freebuff's tool
schemas and system prompt are not used.

An earlier policy may define `freebuff` as a custom Harness with source
matchers. As with `crush`, `grok-build` and `kiro-cli`, the configuration still accepts
those matchers, and they replace built-in detection for that ID.

## Sessions

Freebuff 0.2.39 BYOK traffic declares no session or turn ID. The shared
[OpenAI HTTP parser](../crates/abyss-agent-hook/src/protocol/openai/shared/http.rs)
uses an explicit response session or a recognized session header when present.
Otherwise the request and response share `flow-` followed by the first 16 hex
digits of the existing request hash (method, host, path and body).

A tool follow-up, compaction request, later prompt or `freebuff --continue`
can therefore appear in a separate session as the request body changes.
Identical requests can reuse a flow ID. Abyss does not infer a Freebuff chat
or turn ID from the prompt history.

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
| `abyss-agent-hook` | `freebuff` ID, BYOK detector, legacy custom-matcher compatibility |
| `abyss-broker-config` | Default policy entry |
| `abyss-cli` | Harness selection, status list and TUI settings row |

## Verification

- Detector unit tests cover User-Agent product and version boundaries.
- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/freebuff.rs)
  replay [recorded Freebuff traffic](../crates/abyss-agent-hook/tests/fixtures/freebuff).
  The recording is one chat: the opening request, a tool follow-up, the
  compaction request, a later prompt, and a turn after `freebuff --continue`.
  Long prompt text and tool schemas are shortened, and llama.cpp `timings`
  diagnostics are dropped. Message structure, tool IDs, SSE chunks and usage are
  as captured. The tests check attribution, shared flow IDs within each
  exchange, distinct IDs across the five different requests, parity with
  OpenCode, tool calls and results, token usage, look-alike clients, and the
  disable, legacy-matcher and content policies.
- The [broker black box](../scripts/blackbox_agent_parsing.py) sends recorded
  Freebuff requests through real broker and plugin sockets. It checks the flow
  fallback for changed requests, explicit session header precedence, and tool
  call and result pairing.
- For live verification, route Freebuff 0.2.39 through the broker to a BYOK
  model. Ask it to read the first line of a two-line `notes.txt` file with
  `read_files`, then run `wc -l notes.txt`. Restart with `freebuff --continue`
  and ask which file it inspected. Compare the delivered events in the SQLite
  backend with the saved chat and the provider's usage for every exchange.
  Check real Codex and DSH traffic separately for attribution regressions.
  See [PR #153](https://github.com/lexmount/abyss-rs/pull/153) for the
  verification results on the submitted revision.
