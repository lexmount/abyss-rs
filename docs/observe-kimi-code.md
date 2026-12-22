# Observing Kimi Code CLI

Kimi Code and DeepSeek Harness (DSH) can call the same model at the same
Moonshot endpoint. The caller determines the harness policy applied to both
sides of each exchange. Using the model name or the provider for that choice
could apply one client's content settings to another client's conversation.

## Client identification and session boundaries

The [registry](../crates/abyss-agent-hook/src/harness/registry/mod.rs) recognizes
the leading `kimi-code-cli/<version>` User-Agent product observed with
[Kimi Code CLI](https://github.com/MoonshotAI/kimi-code) 2.10.2. It emits
`kimi-code` and the client version. This is a client declaration, not proof
of identity. SDK names, device headers, URLs, cache keys and model names
cannot select this harness. A custom `kimi-code` entry with explicit source
matchers still uses those matchers.

The shared protocol parsers retain message order, including any additional
reminders sent by the client. For OpenAI-compatible HTTP requests, Kimi Code
uses its native session ID as the top-level `prompt_cache_key`. On Anthropic
Messages it sends the same ID in
[`metadata.user_id`](kimi-code-messages-sessions.md). Only the CLI product
with a `session_<uuid>` value qualifies. Client-specific session headers
retain priority. Other keys leave the existing fallback intact. DSH continues
to use its own session rules.

The normalizer applies the configured capture and content switches. The
shared header redactor masks the device name and device ID sent by the CLI
as well as credentials. No change to forwarding, TLS defaults, event schema,
storage, or delivery configuration is needed. A packaged consumer needs a
broker build containing this detector.

## Run a comparison

Configure the CLI for a Moonshot model using its own credentials. Check the
[existing TLS and content policy](configuration.md) before launching either
client. The Moonshot API hosts already have a packaged rule. A subscription
host such as `api.kimi.com` or `api.kimi.ai` or a custom gateway needs its
own authorized rule if absent. Setup does not add those hosts automatically.

```sh
abyss config harness enable kimi-code
NODE_USE_ENV_PROXY=1 NODE_EXTRA_CA_CERTS=/path/to/abyss-root-ca.pem \
  abyss run -- kimi -p 'Reply with only KIMI-CHECK-42'
```

With context capture enabled, search for the marker and compare both
messages. Repeat with [DSH](kimi.md) and a different marker. The model and
provider may match while the agents read `kimi-code` and `deepseek-harness`.
Use `abyss config harness disable kimi-code` to disable just this harness.

## Verification

The [hook tests](../crates/abyss-agent-hook/tests/kimi.rs) cover attribution,
session isolation and content controls. They also replay recorded CLI sessions.
The [broker test](../crates/abyss-broker/tests/scenarios/compatible_providers.rs)
relays the same compressed provider stream for both clients and checks the
plugin events. Run them with:

```sh
cargo test --locked -p abyss-agent-hook kimi
cargo test --locked -p abyss-broker --test broker_cli_blackbox kimi
```

The PR records the live CLI, DSH and Codex results from a local broker,
delivery plugin, SQLite backend and dashboard.
