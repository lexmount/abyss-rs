# Observe Crush model calls

Crush uses the same model endpoints and SDKs as other agents. Without a
dedicated detector its calls can disappear from the usage stream. The
built-in `crush` harness identifies calls by the leading `Charm-Crush/<version>`
product in the model User-Agent. The provider, model, gateway headers and
prompt contents cannot establish client identity. A proxy that replaces the
product token can prevent recognition.

## Request path

Crush [sets the product and sends an opaque session hash](https://github.com/charmbracelet/crush/blob/v1.1.0/internal/agent/agent.go)
on model requests. The harness registry supplies the agent name and version.
OpenAI Chat Completions, Responses and Anthropic Messages keep their existing
parsers. They can correlate calls by `x-session-id` when the Crush product
is present. The hash is already a session identifier. It does not identify
a user turn. Without it, the existing protocol fallbacks apply.

The broker publishes both sides through the existing event and delivery
contracts. No additional hosts, storage changes or downstream releases are
required. Existing installations receive this behavior when they upgrade
the endpoint. Packaged consumers must adopt a release containing this change.

## Capture controls

As with other CLI agents, observation defaults to enabled under the global
capture switch. The inherited content policy controls what reaches each
event. Use `abyss config harness disable crush` or
`abyss config harness enable crush` for a per-agent override. An older custom
`crush` entry with explicit matchers keeps its matcher-based behavior.

With a configured provider and a running broker, start a test in a clean
directory with `abyss run -- crush run 'Reply with the word amber.'`.
Use a unique prompt to locate the request and response in your own store.
Configure trust for the broker CA in the test process if needed.

## Verification

- [Detector tests](../crates/abyss-agent-hook/src/harness/registry/crush.rs)
  check product boundaries and versions.
- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/crush.rs)
  check session attribution, competing clients and retention.
- [Broker black box](../scripts/blackbox_agent_parsing.py) checks published
  events against a local provider. Run `make test-blackbox-request-blocking`.
- Verify live calls using Crush and DSH on the same provider, then check
  Codex separately. Match the marked inputs and visible replies to the
  persisted events. The PR records the tested revision and results.

## Harness and model matrix

A separate [Crush workflow](../.github/workflows/crush-model-matrix.yml)
selects the shared matrix's Responses, Chat Completions and Messages routes.
Each cell runs a pinned, local-only Crush CLI in its own home and data
directory. Only the built-in view tool is available. Both model roles point
at the selected provider and model. The prompt asks for a random code from
a file and a separate audit marker. A PreToolUse hook denies every tool input except a read of this cell's
regular `probe.txt` file. It waits for
the title attempt or its retry to finish before the read. Otherwise a fast
main reply can cancel a still-streaming title during CLI shutdown. Crush Chat
cells use HTTP/1.1 to avoid client stream resets between the final SSE
marker and transport EOF. All cells require complete backend conversations.

Crush's session counters describe the most recent step. To include title
generation, retries and every tool step, read the completed usage from
each response in the isolated CLI's [native HTTP log](https://github.com/charmbracelet/crush/blob/v1.1.0/internal/log/http.go).
Read the tool results and session UUID from the same run's database and
apply [Crush's session ID encoding](https://github.com/charmbracelet/crush/blob/v1.1.0/internal/session/session.go).
Compare these observations and the printed reply with the backend's events.
Reject missing or incomplete evidence. Keep the database, configuration
and raw logs outside uploaded artifacts.

When response evidence is missing, compare the number of native requests
with the number of responses that contain usage. The check reports transport
errors and title limits or failures as counts only. A title retry can explain
an extra request, but each attempt still needs a complete response. Keep raw
provider errors and bodies in the isolated job directory.
