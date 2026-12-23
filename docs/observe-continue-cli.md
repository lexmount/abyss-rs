# Observe Continue CLI model calls

[Continue CLI](https://docs.continue.dev/cli/quickstart) (`cn`) talks to the
model provider configured in its `config.yaml`. The built-in `continue-cli` harness recognizes model
requests from the CLI.

## What the CLI sends

A capture of `cn` 1.5.47 against a local OpenAI-compatible provider shows:

- The User-Agent is the provider SDK's (`ls/JS 5.23.2`, `x-stainless-*`). The
  product token comes from a bundled class name that changes between releases,
  so it cannot identify the client.
- No client header, session header or `client_metadata` is sent.
- Every model request in the capture starts with a system message whose
  first sentence is `You are an agent in the Continue CLI.` The `cn` 1.5.47
  source builds this base prompt for its normal, plan and headless modes.
- Each request carries the full conversation: system prompt, every user turn,
  assistant tool calls and tool results. `--resume` reloads that history.

## Detection

`HarnessRegistry::recognize_with_payload` receives the decoded JSON request body
when the caller has one. `ContinueCliDetector` matches when the leading
system text starts with the fixed sentence. The leading system text is the
first `system` or `developer` message (Chat Completions), the `system` field
(Anthropic Messages) or `instructions` (Responses), so other provider types
configured in `cn` are covered by the same rule. The sentence must open the
first system text; a quoted or later copy does not match.

Body content is the weakest identity because any client can copy it. The
registry evaluates it after every built-in header and process detector
(Codex, Claude Code, DSH, OpenCode, Crush and the rest) and after custom
harness matchers, so a client that copies the prompt and a custom harness
that already selects `cn` keep their identities. The shared registry also uses request bodies to identify
Kiro CLI on its supported routes. WebSocket upgrades have no body and never match.

Body access is available on all three paths that recognize a harness:

| Path | Body source |
| --- | --- |
| Streaming hook (`on_http_exchange`) | `exchange.request.body().json()` |
| Request inspection (`AgentRequestParser`) | The decoded HTTP payload; WebSocket frames are excluded |
| Response inspection (`AgentResponseParser::inspection_scope`) | For headerless Continue requests and Kiro routes, the decoded POST body or its bounded prefix snapshot |

## Session identity

Continue uses the same session handling as other harnesses on the same
provider protocol. In the captured Chat Completions traffic, `cn` sends no
session header. The shared parser assigns its usual `flow-…` ID to each
distinct request, and both sides of that exchange carry the same ID. Tool
steps and `--resume` can therefore appear in separate Abyss sessions.
Continue declares no turn ID.

## Detection limits

- A model call must carry Continue's leading system prompt for this detector
  to recognize it.
- The real capture covers headless Chat Completions against an
  OpenAI-compatible provider. Messages and Responses request shapes are
  covered by unit tests on the same prompt rule.
- Response inspection of an early HTTP/2 response sees only the bounded
  upload prefix. If that prefix is not complete JSON, the request is not
  recognized for response inspection; the completed exchange is still
  observed and attributed.
- With a response-inspection plugin active, every POST that headers do not
  identify has its upload read, and decompressed when encoded, to look for
  the prompt. This cost is bounded by the decoder limit.

## Configuration and compatibility

- `continue-cli` is a reserved built-in ID, enabled by default in
  `runtime-policy.toml`, listed by `abyss status`, the TUI settings and
  `abyss config harness enable|disable continue-cli`.
- The global capture switch and per-harness content policy apply as for other
  agents.
- An older custom `continue-cli` entry with explicit matchers keeps its
  matcher-based behavior, as with `crush` and `chatgpt-web`.
- Event, plugin protocol and ingestion contracts are unchanged. No backend,
  services or UI change is needed; packaged consumers pick this up with the
  next endpoint release.

Run the CLI through the explicit proxy, for example
`abyss run -- cn --config ./config.yaml`. The provider must be reachable
through the proxy (a loopback base URL is usually excluded by `NO_PROXY`), and
HTTPS providers need the broker CA trusted through `NODE_EXTRA_CA_CERTS`.

## Verification

- [Detector unit tests](../crates/abyss-agent-hook/src/harness/registry/continue_cli.rs)
  cover each protocol shape and rejected look-alikes.
- [Hook tests](../crates/abyss-agent-hook/tests/client_sessions/continue_cli.rs)
  replay a real two-turn `cn` capture
  ([fixture](../crates/abyss-agent-hook/tests/fixtures/continue_cli/exchanges.jsonl))
  with `Read` and `Bash` tool calls. They check harness attribution, shared session handling,
  tool calls, tool results, user turns and provider token usage, plus header
  precedence, capture policy and custom matchers.
- The [broker black box](../scripts/blackbox_agent_parsing.py) checks
  Continue attribution and session header handling through real broker and plugin
  sockets, with and without request inspection
  (`make test-blackbox-request-blocking`).
- The [response-inspection black box](../scripts/blackbox_response_inspection.py)
  checks that a gzip-encoded Continue upload without a client header is
  recognized from its body for response inspection
  (`make test-blackbox-response-inspection`).
- To verify a live Chat Completions run without session headers, compare each
  captured exchange with the local `cn` history. Sum usage across the exchanges
  for both the initial turn and the resumed turn.
