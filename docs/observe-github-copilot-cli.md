# Observing GitHub Copilot CLI

Abyss identifies [GitHub Copilot CLI](https://docs.github.com/en/copilot/how-tos/set-up/install-copilot-cli)
(`copilot`) as the built-in harness `copilot-cli`. This change covers the
terminal client only. Copilot in IDE extensions, desktop applications and
the cloud coding agent are out of scope.

## Client attribution and sessions

Copilot CLI 1.0.129 runs its inference through a native agent runtime. Every
model request starts its User-Agent with `copilot-agent-runtime/<version>`.
This applies to GitHub's Copilot API and to custom (BYOK) providers, and to
all three wire APIs the CLI speaks: Chat Completions, Responses and
Anthropic Messages. The detector accepts only this leading product. The
shared leading-product parser also used by Crush and Kimi Code reads a
nonempty version token with no further `/`. The registry retains Kiro's
payload-based detection and Cline's separate client-type and task headers.
Continue CLI's system-prompt fallback runs only after the header and
custom matchers.
The CLI status and TUI list Copilot alongside Cline, Continue, Kimi Code and Kiro,
with a single toggle per harness. The three READMEs
list Copilot CLI in Tier 2. A model name, the Copilot
API host and generic headers do not identify the client, because other
clients and gateways can send them.

The CLI sends its session UUID as `X-Client-Session-Id`. That is the ID shown
by `copilot --resume` and accepted by `--session-id`. It stays the same
across tool follow-ups and resumed processes. The shared session resolver
uses this header only when the request also carries the Copilot runtime
product. Other clients may use the same generic header name for a different
scope.

`X-Initiator` (`user` or `agent`) and `X-Interaction-Type` describe who
started a request. They are not turn identifiers, so no turn is declared.
On the Responses API, `prompt_cache_key` is a cache hash, not the session.

Existing Chat Completions, Responses and Messages parsers extract
conversation entries, tool calls and results, and token usage. The common
normalizer applies the configured content policy before publication. The
event and storage contracts are unchanged.

## Configuration and compatibility

New CLI policies enable `copilot-cli`. They also intercept the Copilot API
inference hosts and leave GitHub sign-in (`github.com`) alone:

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-github-copilot"
enabled = true
action = "intercept"
destination_hosts = [
    "api.githubcopilot.com",
    "api.individual.githubcopilot.com",
    "api.business.githubcopilot.com",
    "api.enterprise.githubcopilot.com",
]
```

Existing policies with a MITM section need this rule added by hand. The
CLI seeds the defaults when the entire section is absent. BYOK providers and GitHub
Enterprise data-residency hosts need rules for their own hosts. Plain-HTTP
local providers (for example Ollama or llama.cpp) need only the proxy.

Route the CLI through the broker with `HTTPS_PROXY`/`HTTP_PROXY`. For
HTTPS hosts, configure trust for the broker CA as well. The runtime
verifies certificates with the platform trust store, which on Linux also
honours `SSL_CERT_FILE`.

These hosts serve every Copilot client, not only the CLI. Copilot in IDEs
or desktop apps that reaches them through the broker is decrypted too, but
the shared host alone cannot produce a `copilot-cli` event.
Clients that do not trust the broker CA can fail TLS with `UnknownCA`.
Disabling harness capture leaves the TLS decision unchanged. Disable
the `decrypt-github-copilot` rule to pass these hosts through unchanged.

Earlier policies could define `copilot-cli` as a custom harness with process
or application matchers. As with `crush` and `grok-build`, those explicit
matchers still replace the built-in detector. Without matchers the entry is
the built-in policy (`enabled`, `content`). Use `abyss config harness disable
copilot-cli` and `abyss config harness enable copilot-cli` to toggle
observation. No other built-in detector matches the Copilot runtime
User-Agent, and no Copilot request carries another built-in harness's
marker. Recognition of existing harnesses is therefore unchanged.

Packaged hosts need an endpoint release that contains this change. No
backend migration or companion PR is required.

## Verification

- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/copilot_cli.rs)
  replay real Copilot CLI 1.0.129 captures of all three wire APIs
  ([fixtures](../crates/abyss-agent-hook/tests/fixtures/copilot-cli/), with
  the system prompt and tool descriptions elided). They check attribution,
  the session, tool call IDs and results, token usage, look-alike clients,
  the policy and legacy custom matchers.
- The [detector unit test](../crates/abyss-agent-hook/src/harness/registry/copilot_cli.rs)
  covers the User-Agent grammar.
- [Configuration tests](../crates/abyss-broker-config/tests/file_defaults.rs)
  check the packaged and seeded host lists, login passthrough, explicit
  policy preservation and the disabled rule. The [TUI test](../scripts/blackbox_tui.py)
  checks the settings page for Copilot, Continue, Kimi Code and Kiro.
- Live validation: run a multi-turn Copilot CLI session with tool calls
  through an isolated broker, delivery plugin and backend, using a BYOK
  OpenAI-compatible local model. Resume it with `--resume <session-id>`.
  Then compare the stored session, conversation entries, tool calls and
  token usage with the CLI's own session log. Real `codex` and `dsh` runs
  confirm that their attribution is unchanged. See the [PR validation evidence](https://github.com/lexmount/abyss-rs/pull/152).
- Provider validation: run the same two-turn file-read test with
  `deepseek-flash` on both Chat Completions and Responses. The isolated
  relay adds credentials only on the HTTPS hop to DeepSeek and preserves
  request bodies and response streams. Compare the CLI session ID, tool
  results and token usage with the provider responses, the stored events
  and the dashboard. Check the two inferred turns using the backend's
  session turns endpoint.
- Live capture of GitHub's own Copilot API was not possible, because it
  requires a Copilot-entitled GitHub account. Header and host behaviour for
  that path come from the CLI's documented environment and its bundled
  runtime.
