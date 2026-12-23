# Observe Mistral Vibe model calls

[Mistral Vibe](https://github.com/mistralai/mistral-vibe) (`vibe`) calls the
Mistral API by default and any configured compatible provider. The built-in
`mistral-vibe` harness identifies its model calls on either kind and
groups them by Vibe's own session ID. The behavior below was read from the
published 3.2.8 package.

## What the CLI sends

The provider's `backend` selects one of two adapters.

| | Mistral API (`backend = "mistral"`) | Compatible provider (`generic`) |
| --- | --- | --- |
| User-Agent of agent calls | `mistral-client-python/Mistral-Vibe/<version>` | `Mistral-Vibe/<version>` |
| User-Agent of helper calls | The Mistral SDK's own | The HTTP library's own |
| Session | `metadata.session_id` in the request body | `x-vibe-session-id` |
| Parent | `metadata.parent_session_id`, for a fork | `x-vibe-parent-session-id`, for a fork or subagent |
| Protocol of agent and helper calls | Chat Completions | Chat Completions, Responses or Messages, by `api_style` |

Helper calls include session titles, prompt suggestions and side questions.
Those made for an open session carry its ID. Request metadata on the Mistral
API also has `call_source: "vibe_code"` and Vibe's version. `x-affinity` names the
root of a session family, so that forks and subagents share one provider cache.

## Client identification and session boundaries

The [detectors](../crates/abyss-agent-hook/src/harness/registry/mistral_vibe.rs)
accept any of three declarations:

1. The leading User-Agent product, in either form. It supplies the version.
2. An `x-vibe-session-id` header. No version is reported for helper calls
   identified this way.
3. Request metadata with `call_source: "vibe_code"`. Any client could copy
   body content, so this ranks after every header, process and custom matcher.
   Copied metadata does not relabel a client whose own harness is disabled.

The plain Mistral SDK, `x-affinity`, model names and hosts do not identify Vibe.
Editor integrations that run the same Vibe runtime (`vibe-acp`) send the same
declarations, so they are also reported as `mistral-vibe`.

[Session resolution](../crates/abyss-agent-hook/src/mistral_vibe.rs) uses the
request's own session ID, from the header or the metadata. Generic session
headers already handled by the shared parsers keep their priority. A classifier
call that carries only `x-affinity` joins the family's root session, even when a
fork made it.

A fork is a separate session in Vibe and in Abyss. So is a subagent on a
compatible provider. There Vibe does not declare which of the two a request
comes from, so Abyss does not label either as a subagent; the captured request
headers keep the parent ID. On the Mistral API a subagent sends its host
session's metadata, so its calls appear in that session.

Vibe's own session totals leave out some helper calls. Abyss counts each
call it records, so its total can be higher.

Some calls are recorded differently or not at all:

- The `web_search` tool asks a Mistral model through the Conversations API
  (`/v1/conversations`), which Abyss does not parse. That call and its tokens are
  not recorded. Its result still appears as a tool result in the next request.
- The model availability probe and worktree naming run outside a session. On
  the Mistral API they appear in `flow-…` sessions derived from the request
  content, apart from the user's session; identical requests share one. On a
  compatible provider worktree naming declares nothing and is not recognized.
- Narration sends text to `/v1/audio/speech`. It is speech synthesis, not a
  model conversation, and is not recorded.
- On compatible providers, Vibe's experimental target runtime sends neither its
  product nor its session header with agent calls or with helper calls such as
  titles. Those are not recognized. Its approval classifier still sends the
  product and `x-affinity`, so it is recorded under the root session.

## Mistral reasoning content

Mistral returns reasoning as `thinking` chunks in a `content` array and
expects them back in later requests. A stream can switch between that array
and a plain string. The Chat Completions parser now reports these chunks as
reasoning entries and keeps text that arrives in the array form. Providers
that use `reasoning_content` are unaffected. Token usage needs no change.

## Configuration and compatibility

- `mistral-vibe` is reserved and enabled by default. It appears in
  `abyss status` and the TUI settings. Turn it off with
  `abyss config harness disable mistral-vibe`.
- The packaged policy decrypts `api.mistral.ai`, `api.eu.mistral.ai` and
  `api.us.mistral.ai`. Sign-in uses `console.mistral.ai` and
  `auth.mistral.ai`, which stay in passthrough. Existing policy files are
  preserved on upgrade and need this rule:

  ```toml
  [[mitm.tls_decryption.rules]]
  id = "decrypt-mistral-api"
  enabled = true
  action = "intercept"
  destination_hosts = ["api.mistral.ai", "api.eu.mistral.ai", "api.us.mistral.ai"]
  ```

- An older custom `mistral-vibe` entry with matchers keeps its matcher-based
  behavior.
- Event, plugin and ingestion contracts are unchanged. Packaged consumers need
  an endpoint release containing this change.

Run the CLI through the proxy with a trusted broker CA. A provider on a
loopback address is usually excluded by `NO_PROXY`; use a host name that is not.

```sh
SSL_CERT_FILE=/path/to/ca-bundle.pem abyss run -- vibe -p 'Reply with only VIBE-CHECK-42'
```

## Verification

- [Unit tests](../crates/abyss-agent-hook/src/mistral_vibe.rs) cover product
  boundaries and session precedence. The
  [parser tests](../crates/abyss-agent-hook/src/protocol/openai/chat_completions/tests.rs)
  cover Mistral reasoning.
- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/mistral_vibe.rs)
  replay [recorded CLI exchanges](../crates/abyss-agent-hook/tests/fixtures/mistral_vibe/exchanges.jsonl)
  and check identity, sessions, conversation entries, tool calls, usage, capture
  policy and custom matchers.
- The [broker black box](../scripts/blackbox_agent_parsing.py) checks both
  adapters through real broker and plugin sockets. Run it with
  `make test-blackbox-request-blocking`.
- The pull request records live runs compared with the CLI's own session
  records, and the `codex` and `dsh` controls.
