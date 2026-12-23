# Kimi Code sessions on Anthropic Messages

This change completes the `kimi-code` harness introduced in
[Observing Kimi Code CLI](observe-kimi-code.md) for models that use Anthropic
Messages, and backs the harness with recorded CLI sessions.

## Problem

Kimi Code CLI declares one session ID per conversation and keeps it when the
session is resumed. Where it travels depends on the wire protocol:

| Protocol | Request | Session ID field |
| --- | --- | --- |
| `openai` | `/chat/completions` | `prompt_cache_key` |
| `openai_responses` | `/responses` | `prompt_cache_key` |
| `anthropic` | `/messages` | `metadata.user_id` |

The provider `type` in `config.toml` sets the default protocol, and a model's
own `protocol` overrides it. A provider of type `kimi` defaults to Chat
Completions but can also use the other two. The service can choose the protocol
for managed Kimi models, so first-party models can use Messages as well.

The value is `session_<uuid>` in every case, and every request carries the
`kimi-code-cli/<version>` User-Agent product. The table was recorded from
Kimi Code CLI 2.10.2.

Abyss read only `prompt_cache_key`. The Messages parser did look at
`metadata.user_id`, but only for the JSON document that Claude Code puts there.
A Kimi session on Messages therefore had the right harness and the wrong
session: all of them were stored together as
`anthropic-unattributed-<provider host>`.

## Design

Each protocol parser selects its own field and passes its string value to
`kimi_code::session_id`. The validator requires the leading CLI product and
a `session_` prefix followed by a UUID. Messages never uses a prompt cache
key for this decision. Chat Completions and Responses never use an account
identifier from metadata. This also covers gateways that send both fields or
omit the expected one. The protocol parser retains its ordinary fallback
when validation fails.

The Messages parser checks the Kimi key after trying Claude Code's JSON
metadata. The ordering protects two existing behaviors.

- Client-specific session headers come first, so existing harnesses keep their
  results.
- The generic `session_id` lookup comes later. It searches the whole payload,
  including tool arguments in the history. Running it first would let a tool
  call with a `session_id` argument move the rest of a Kimi conversation to
  another session.

Harness identification, message content, token accounting, the event schema
and the default policy do not change. Events stored before the upgrade keep
their old session ID.

## Limits

- An `[identity]` section in the CLI's configuration can replace the
  User-Agent product. Such a client no longer declares itself as Kimi Code and
  is not recognized.
- The recorded sessions use the default protocol of the `kimi`, `openai`,
  `openai_responses` and `anthropic` provider types. Live runs additionally
  cover both protocol overrides on the `kimi` provider.
- `bedrock`, `google-genai` and `vertexai` provider entries were not recorded.
- The subscription endpoint `api.kimi.com` needs its own TLS rule, as described
  in the [setup guide](observe-kimi-code.md).

## Validation

[Recorded sessions](../crates/abyss-agent-hook/tests/fixtures/kimi/captured)
come from the real CLI driving a real local model. Each one reads a file, ends,
and is resumed by a second process that reads another file. A fixture holds the
wire exchanges next to the CLI's own record of the same session. The
[replay test](../crates/abyss-agent-hook/tests/kimi/captured.rs) compares
sessions, replies, tool calls, tool results and tokens with that record. The
[broker test](../crates/abyss-broker/tests/scenarios/compatible_providers.rs)
relays recorded exchanges through a real broker process on all three protocols.

```sh
cargo test --locked -p abyss-agent-hook kimi
cargo test --locked -p abyss-broker --test broker_cli_blackbox kimi
```

[PR #160](https://github.com/lexmount/abyss-rs/pull/160) records the live runs
through the broker, delivery plugin and SQLite backend. Two new conversations
read different files on one Messages endpoint. Resuming the first one to read
a third file grew its event count from four to eight. All four events of the
other conversation retained their IDs. The same cross-process check now
covers both Messages and Responses overrides on the `kimi` provider with a
local model. The earlier override checks inspected only request fields.
Codex and DSH provide separate controls on the same model.
