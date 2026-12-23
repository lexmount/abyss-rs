# Observe Droid CLI model calls

Abyss identifies the [Droid CLI](https://docs.factory.ai/cli/getting-started/quickstart)
(`droid`) from Factory as the built-in `droid` harness. The change covers
model calls the CLI sends to a bring-your-own-key (BYOK) provider. The Droid
IDE plugins, desktop app and cloud agents are out of scope. Calls to models
hosted by Factory go through Factory's own service and are also out of scope.
They were not observed because no Factory account was available.

## Client attribution

Droid 1.38.1 sends `User-Agent: factory-cli/<version>` on every model request.
This holds for each BYOK provider type: `generic-chat-completion-api` and
`openai` (Chat Completions or Responses), and `anthropic` (Messages). The
provider SDK adds only `x-stainless-*` headers. The detector accepts only the
first User-Agent product. Droid, Crush and Kimi Code use the same parser in
`http_metadata`. A gateway that appends `factory-cli/...` after
its own product is not attributed to Droid. The version is the text after the
slash. The provider, model, host and prompt text never identify the client.

The detector runs with the other header-based detectors. No other built-in
detector matches this product, so detection order does not matter.

## Sessions

Droid's session marker depends on the provider protocol:

| Protocol | Marker sent by Droid 1.38.1 | Abyss `session_id` |
| --- | --- | --- |
| Chat Completions | `x-session-id` (64 hex chars, also sent as `x-session-affinity`) | `x-session-id` |
| Responses | `prompt_cache_key` = the local session UUID under `~/.factory/sessions` | `prompt_cache_key` |
| Anthropic Messages | none | Existing fallback: `anthropic-unattributed-<host>` |

`x-session-id` stays the same for tool follow-ups and when a session is resumed
with `droid exec -s <id>`. The HTTP hook checks the resolved harness and wire
protocol before passing a Droid session hint to the shared parser. Only Chat Completions accepts the
generic `x-session-id` for Droid. Only Responses reads its top-level
`prompt_cache_key` from the captured JSON. A gateway can supply both fields,
so accepting either across all protocols could join unrelated conversations.
Existing explicit session headers retain priority. Kimi Code and Kiro keep
their own session rules. No cache key is copied into generic request metadata.

Droid's Anthropic requests carry no session information. Abyss keeps the
protocol's existing host bucket and does not invent a session. Users who
need per-session grouping should use a Chat Completions or Responses provider.

Droid replaces provider tool-call IDs in the history it sends back
(`call_<hex>_<n>`). Tool results pair with the calls in that same request
history. The IDs do not match the identifiers in the earlier streamed
response.

## Checking a resumed session and its turns

Use the UUID from the first `droid exec -o json` result with `exec -s`.
On Chat Completions, compare the four requests of a two-turn Read probe
with the stored events. All four requests should have one `x-session-id`,
and the eight events should use that value and share one `session_pk`.
The local UUID resumes the CLI. The wire header groups the observed calls.

Droid 1.38.1 did not declare a root turn ID in this probe. The hook leaves
`declared.turn_id` empty. Check the backend's
`/v1/agent-usage/sessions/{session_pk}/turns` separately. In this session,
each new user request opened a turn with its exchange ID, and the tool
follow-up stayed in that turn. The resulting two IDs describe reconstructed
turns. Neither the session header nor the Read call ID identifies a turn.

## Capture policy and configuration

New CLI policies include `[hooks.harness_usage.config.harnesses.droid]` with
`enabled = true`. The global capture switch and content policy apply as for
other agents. Use `abyss config harness disable droid` to turn capture off for
Droid. An older custom `droid` harness with explicit matchers keeps its
matcher-based behavior.

No TLS rule is added. The default rules already decrypt the official provider
hosts. A custom BYOK endpoint needs its own decryption rule unless it uses
plain HTTP. A local endpoint must be reached through the proxy, so check that
`NO_PROXY` does not exclude its host.

## Affected components

| Component | Change |
| --- | --- |
| `abyss-agent-hook` | `droid` ID and detector, Droid markers (`src/droid.rs`), session lookup for Chat Completions and Responses |
| `abyss-broker-config` | Default policy entry |
| `abyss-cli` | Harness selection, status list and TUI settings row |

The event, plugin protocol, delivery and storage contracts are unchanged.
Packaged endpoints get this behavior when they adopt a release containing
this change.

## Validation

- [Marker tests](../crates/abyss-agent-hook/src/droid.rs) check User-Agent
  product boundaries and that only Droid's `prompt_cache_key` counts as a session.
- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/droid.rs) replay
  [recorded Droid traffic](../crates/abyss-agent-hook/tests/fixtures/droid). The
  recording is a resumed two-turn Chat Completions session with `Read` tool
  calls, plus first requests on Responses and Messages. Long prompt text is
  shortened. The tests check identity, sessions, tool calls and results,
  token usage, look-alike clients, and capture policy.
- The [broker black box](../scripts/blackbox_agent_parsing.py) publishes Droid,
  Crush and DSH calls through real broker and plugin sockets. It also checks
  that Droid's Responses `prompt_cache_key` becomes the session while the
  same key from Codex does not.
- Live runs with Droid 1.38.1 exercised a local model and the DeepSeek
  Chat Completions API through the built broker and delivery plugin. The
  two Read results, replies and token counts matched the CLI records.
  Real Codex, DSH and Crush runs retained their attribution. The
  [PR](https://github.com/lexmount/abyss-rs/pull/150) records the versions,
  commands and observations.
