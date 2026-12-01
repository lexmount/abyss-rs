# Agent model-request plaintext capture

## Problem

Abyss Agent Hook parsing depends on knowing how third-party Agent clients format
their model requests. The existing local end-to-end skill runs Codex and Claude
Code through the broker, but it does not expose the plaintext a client sends when
it is not configured for Abyss: the provider payload, tool definitions, streaming
envelope, and WebSocket frames that the parser must understand.

Debugging those formats by reading provider documentation is insufficient. The
actual desktop and CLI clients add client metadata, use WebSockets or
server-sent events, and change shapes between releases. Developers need a local,
repeatable way to inspect the bytes a specific client sends without deploying the
product or weakening the endpoint runtime.

## Intended behavior

Provide developer tooling that:

1. Starts an isolated `mitmproxy` instance on loopback with a dedicated CA.
2. Records only allowlisted Agent provider hosts, and by default only requests
   that look like model requests.
3. Redacts credentials before writing anything to disk.
4. Stores readable JSONL records with request/response bodies and WebSocket
   frames.
5. Restores any macOS system proxy it changed.
6. Ships with a skill that tells an Agent how to start capture, run a client,
   read records, and clean up.

The tool is for local debugging. It is not part of the broker, the delivery
plugin, or any production path. Captures never leave the machine.

## Scope and repository ownership

Only `abyss-rs` changes. The tooling lives next to the other developer scripts
and the repository skill directory:

| Path | Responsibility |
| --- | --- |
| `scripts/agent_capture/model.py` | Allowlist, model-request classification, credential redaction, body encoding |
| `scripts/agent_capture/store.py` | Append-only JSONL storage |
| `scripts/agent_capture/addon.py` | mitmproxy request/response/error/WebSocket hooks |
| `scripts/agent_capture/runtime.py` | mitmdump lifecycle, CA location, state, child environment |
| `scripts/agent_capture/system_proxy.py` | macOS system proxy snapshot/enable/restore |
| `scripts/agent_capture/ca.py` | Login-keychain CA trust install/remove |
| `scripts/agent_capture/cli.py` | `start`, `stop`, `status`, `show`, `env`, `exec`, `ca`, `launch` |
| `.agents/skills/agent-capture/` | Agent-facing instructions and Codex metadata |

No Rust crate, protocol, or production behavior changes. The repository language
rule applies: all committed content is English.

## Runtime design

`start` picks a free loopback port, creates a runtime directory, and launches:

```text
mitmdump --listen-host 127.0.0.1 --listen-port <port>
         --set confdir=<runtime>/mitmproxy -q -s scripts/agent_capture/addon.py
```

Configuration reaches the addon through environment variables
(`AGENT_CAPTURE_DIR`, `AGENT_CAPTURE_HOSTS`, `AGENT_CAPTURE_CAPTURE_ALL`,
`AGENT_CAPTURE_MAX_BODY`), so the addon has no mitmproxy option plumbing and the
CLI remains responsible for validation. The process starts in a new session and
its output goes to `<runtime>/mitmdump.log`.

State is written atomically to `<runtime>/state.json` before the CLI reports
success. It records the PID, port, allowlist, limits, start time, command, and any
system-proxy snapshot. `stop` terminates only a process whose command line is
recognized as `mitmdump`, restores the recorded proxy, and removes the state. If
process termination or proxy restoration fails, the state is retained so a retry
does not lose the restore information. `status` reads the same file and reports
record count without mutating state.

The runtime directory defaults to the platform temporary directory
(`abyss-agent-capture`); captures are never written inside the checkout.

## Filtering and classification

A flow is stored only when its host matches the allowlist. A leading dot in an
entry matches the domain and its subdomains; a bare entry matches exactly. The
default list covers Anthropic, OpenAI, Google Gemini, DeepSeek, Moonshot, GLM,
MiniMax, xAI, OpenRouter, Groq, Mistral, Together, and GitHub Copilot endpoints.

Within an allowlisted host, the default mode stores:

- Any request whose path matches a provider model shape (`/v1/messages`,
  `/v1/chat/completions`, `/v1/responses`, `/backend-api/codex/`,
  `/backend-api/conversation`, Gemini `:generateContent`,
  `/streamGenerateContent`, `batchexecute`, and Claude web completion paths).
- A structured POST to a known model host when the path is not recognized.
- A provider WebSocket upgrade on a model path, for clients such as Codex that
  send the prompt and stream events as frames.

In the default mode, telemetry and analytics paths are excluded before model
classification, so a shared provider host cannot leak unrelated traffic into the
capture. `--capture-all` deliberately bypasses the model and telemetry filters
for the allowlisted hosts. GETs and non-model paths are dropped unless
`--capture-all` is set. Unknown provider hosts
can be added with `--host`; a default host can be removed with
`--exclude-host .googleapis.com`. Exclusions remove matching allowlist entries,
so exclude the broad domain to remove a broad entry. `--no-default-hosts`
requires at least one explicit `--host`, and an intentionally empty allowlist
makes mitmproxy tunnel everything instead of falling back to interception.

The classification is deliberately heuristic. A structured POST to a known model
host is treated as a model request, and multiplexed endpoints such as
`batchexecute` are included, so `--capture-all` and the defaults can record some
non-model provider traffic. Operators should treat captures as potentially
containing more than model requests and narrow the allowlist when needed.

## Redaction and storage

Every record is written as one JSON object with a schema identifier
(`abyss.agent-capture.v1`), flow ID, timestamp, connection metadata, redacted
headers, request body, response status/headers/body, duration, and error when
present.

- Sensitive headers are replaced with `<redacted>`: `authorization`,
  `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `api-key`,
  `x-goog-api-key`, `anthropic-api-key`, `openai-api-key`, `x-auth-token`.
  URL-valued `Location` and `Referer` headers keep their non-secret components
  and have credential-shaped query parameters redacted.
- Credential-shaped JSON members, form fields, SSE `data:` payloads, NDJSON
  lines, query parameters, and unparsed text key/value pairs are replaced
  recursively. Names are compared after lowercasing and stripping punctuation,
  so `access_token`, `access-token`, and `accessToken` all match. Token
  accounting fields such as `max_tokens` are preserved because they describe the
  model request.
- Redaction runs before truncation. Truncating first would leave a readable
  secret in an unparseable prefix.
- Text content types are stored as UTF-8; other payloads are base64. Every body
  records the original byte count, SHA-256, and a truncation flag.
- WebSocket frames are stored separately with a redacted path and direction.
  Text frames use the same JSON, SSE, NDJSON, form, and key/value redaction
  pipeline as HTTP bodies. One connection stores at most 4000 frames by default
  and emits a `websocket_truncated` marker at the cap.
- The runtime directory is created mode `0700`; state, log, and JSONL records are
  `0600`; the public CA bundle is `0644`.

Prompt and completion content is intentionally preserved: it is the subject of
the debugging task. Operators must review captures before sharing them.

## System proxy and CA

Desktop clients that use the system network stack require two independent
changes:

1. The macOS network service must point at the capture proxy.
2. The capture CA must be trusted for TLS validation.

`start --system-proxy` snapshots the web, secure, and automatic proxy settings for
the service that carries the default route, then activates the capture proxy.
`stop` restores the snapshot exactly. The tool refuses to replace an enabled
authenticated proxy because the original credentials cannot be read back and
would be lost on restore.

`ca --install` adds only the capture CA as a trusted root in the user's login
keychain, with an explicit SSL trust policy. `ca --uninstall` removes it.
Chromium-based desktop apps read System-keychain trust; the validation run
therefore required the operator to add the same CA to the System keychain with
`sudo security add-trusted-cert -d -r trustRoot -p ssl ...`. System-keychain
changes remain an explicit operator step rather than an automatic tool action.

The runtime also builds a `ca-bundle.pem` containing the system roots and the
capture CA. `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, and `REQUESTS_CA_BUNDLE` point at
that bundle so tunneled public hosts still verify, while
`NODE_EXTRA_CA_CERTS` and `CODEX_CA_CERTIFICATE` receive the capture CA to
augment the client's existing store.

Certificate pinning, mTLS, private trust stores, and QUIC/HTTP3 are outside the
tool's control. They are documented as limitations rather than treated as tool
bugs.

## Validation

Unit tests cover allowlist matching, model classification (including
WebSocket upgrades and telemetry exclusion), credential redaction, truncation
ordering, body encoding, JSONL storage, proxy snapshot/restore command sequences,
and runtime path/environment helpers.

Black-box tests launch a real `mitmdump`, a local TLS upstream, and `curl`
through the proxy. They assert that a model request is stored with a redacted
authorization header and redacted body credential, that the response body is
captured, that telemetry and unallowlisted hosts are not stored, and that
`--capture-all` records a GET.

Validation results on the submitted revision:

- 51 unit tests, 2 addon-hook tests, and 5 black-box tests pass with a real
  `mitmdump`, a local TLS upstream, and `curl`. The suites cover model capture,
  header/body/query/SSE/NDJSON/URL-header redaction, WebSocket frames and the
  frame cap, empty-allowlist tunneling, PID-reuse isolation, response capture,
  telemetry exclusion, unallowlisted-host tunneling, and `--capture-all`.
- Real Codex CLI `0.172.0` traffic produced a WebSocket handshake and client and
  server frames for `GET /backend-api/codex/responses`; the prompt, model, tool
  definitions, and streamed events were recorded with credentials redacted.
- Real Claude Desktop `6.28899.6` produced a `POST
  /api/organizations/<id>/chat_conversations/<id>/completion` exchange with
  `text/event-stream` response events, including the model, 34 tool
  definitions, and 217 content deltas, after the capture CA was trusted in the
  system keychain.
- Gemini Desktop `1.150.3.1601` does not trust the system CA for its model
  transport. In the first test, sign-in failed while `*.googleapis.com` was
  intercepted. In the second test the capture CA was trusted in the System
  keychain with an SSL policy: sign-in succeeded and a message could be sent,
  but the model stream immediately failed with iRPC `UNAVAILABLE` (code 14),
  zero model records were written, and the app signed out; user-status and
  conversation RPCs failed at the same time. Tunneling those hosts restores
  normal use. Login, user status, and model generation all use the same
  `GRPC2ClientProviderImpl` client for `robinfrontend-pa.googleapis.com`, which
  verifies TLS with built-in certificates. This is a client constraint,
  recorded rather than treated as a tool failure. The task owner was informed of
  the limitation and accepted merging with it.
- The skill was executed through real Codex `0.172.0` and DSH `0.2.0-rc.2`:
  both harnesses loaded the skill and ran `start`, `status`, and `stop`, and the
  capture process and state were cleaned up. The nested sandbox required
  `--dangerously-bypass-approvals-and-sandbox` for Codex and
  `DSH_PERMISSION_MODE=danger-full-access` for DSH; those are harness
  environment constraints, not tool behavior.

## Compatibility

- Python 3.9 or newer for the CLI and tests; the addon runs under mitmproxy's
  interpreter.
- mitmproxy 12.x option and hook names; the addon imports the stable
  `mitmproxy.http` API.
- macOS-specific commands are isolated in `system_proxy.py` and `ca.py`; other
  platforms use explicit proxy environment variables.

## Alternatives considered

- **Extend the broker with a raw capture mode.** Rejected: it couples developer
  debugging to production parsing and still requires a client to trust the
  broker CA.
- **Use mitmproxy's built-in flow file only.** Rejected: `.mitm` files are not
  readable by an Agent, need mitmproxy to inspect, and store credentials.
- **Proxy only via environment variables.** Rejected as the sole path because
  desktop clients ignore them. The system-proxy mode is opt-in and reversible.
