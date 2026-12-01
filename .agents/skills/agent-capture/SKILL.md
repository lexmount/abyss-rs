---
name: agent-capture
description: Capture AI Agent model-request HTTPS plaintext locally with mitmproxy. Use when debugging how Claude Desktop, Codex, DSH, or another Agent client formats model requests, or when validating Abyss parsing against real provider payloads. Gemini Desktop model gRPC cannot be intercepted with a system-trusted CA; see the limitation below.
---

# Agent request capture

Inspect the plaintext of model requests that an Agent client sends to its
provider. The tool starts an isolated mitmproxy instance, records only
allowlisted Agent hosts, redacts credentials, and writes JSONL records under a
temporary runtime directory. It is developer tooling for understanding Agent
request formats; it is not part of the endpoint runtime and it sends no data
anywhere.

## Scope and safety

- Use this only on a machine and accounts you are authorized to debug.
- Only allowlisted Agent provider hosts are recorded. The system proxy may see
  all macOS traffic, but non-allowlisted requests pass through without being
  written.
- `Authorization`, `Cookie`, `Set-Cookie`, API-key headers, URL-valued
  `Location`/`Referer` query parameters, and credential-shaped JSON, form, query,
  SSE, NDJSON, and WebSocket text fields are redacted before a record reaches
  disk. Prompt and completion content is preserved because that is the subject
  under test.
- Records are created mode `0600`. Keep the runtime directory under `/tmp` and
  never commit captures or attach them to a public issue.
- Review captured content for private material before sharing an excerpt.

## Requirements

- `mitmdump` on `PATH` (`brew install mitmproxy` or `pipx install mitmproxy`).
- macOS for `--system-proxy` and `--install-ca`. On other platforms run the
  client with explicit proxy environment variables.
- The repository Python (3.9 or newer). The addon itself runs inside mitmproxy.

Run every command from the `abyss-rs` repository root.

## Quick start: CLI Agent

Codex, DSH, Claude Code, and other CLI clients that honor proxy environment
variables are the simplest case.

```bash
python3 scripts/agent_capture/cli.py start --root /tmp/abyss-agent-capture
eval "$(python3 scripts/agent_capture/cli.py env --root /tmp/abyss-agent-capture)"

# Run the client in this shell. Codex reads CODEX_CA_CERTIFICATE; Node clients
# read NODE_EXTRA_CA_CERTS; most Rust and Python clients read SSL_CERT_FILE.
codex exec "Reply with exactly OK"

python3 scripts/agent_capture/cli.py show --root /tmp/abyss-agent-capture --last 10
python3 scripts/agent_capture/cli.py stop --root /tmp/abyss-agent-capture
```

`start` picks a free loopback port, writes the CA under the runtime directory,
and prints the environment. Use `exec` to avoid `eval`:

```bash
python3 scripts/agent_capture/cli.py exec --root /tmp/abyss-agent-capture -- codex exec "Reply OK"
```

Codex sends the model request as WebSocket frames after a `GET
/backend-api/codex/responses` upgrade. The addon records the handshake and each
frame, so the prompt and streamed events appear as separate records.

## Desktop clients

Desktop applications usually ignore `HTTPS_PROXY`. Two approaches exist.

### Chromium-based apps that accept switches

Some Electron builds honor a proxy switch passed on the command line:

```bash
python3 scripts/agent_capture/cli.py start --root /tmp/abyss-agent-capture
python3 scripts/agent_capture/cli.py launch --root /tmp/abyss-agent-capture --app chatgpt \
  --debug-port 9334
```

Then attach to the app's Chromium DevTools endpoint to drive the UI, or interact
with it directly. The certificate must be trusted by the app; use
`--ignore-certificate-errors` only for a disposable test profile, never for
normal use. Some signed desktop builds refuse debugging or network-override
switches; Claude Desktop does as of 6.28899.6 and must use the system proxy path.

### Native apps and system-network-stack apps

Apps that use the macOS system proxy and trust store:

```bash
python3 scripts/agent_capture/cli.py start --root /tmp/abyss-agent-capture \
  --system-proxy
# Trust the CA for native clients. --install-ca uses the login keychain:
python3 scripts/agent_capture/cli.py ca --root /tmp/abyss-agent-capture --install
open -a "Claude"
# Drive one prompt in the app, then:
python3 scripts/agent_capture/cli.py show --root /tmp/abyss-agent-capture --last 5
python3 scripts/agent_capture/cli.py stop --root /tmp/abyss-agent-capture
python3 scripts/agent_capture/cli.py ca --root /tmp/abyss-agent-capture --uninstall
```

Chromium-based desktop apps (Claude Desktop, ChatGPT) read system-keychain trust.
If `--install-ca` does not satisfy them, ask the operator to add the CA with an
explicit SSL policy to the System keychain (requires administrator approval):

```bash
sudo security add-trusted-cert -d -r trustRoot -p ssl \
  -k /Library/Keychains/System.keychain \
  /path/to/runtime/mitmproxy/mitmproxy-ca-cert.pem
```

`stop` restores the previous web, secure, and auto proxy settings. CA trust is
removed separately because it may be reused across captures. The command refuses
to replace an authenticated proxy because its credentials cannot be restored.

**Gemini Desktop limitation.** Gemini's login, user-status, and model generation
all use the same `GRPC2ClientProviderImpl` gRPC client for
`robinfrontend-pa.googleapis.com`, which verifies TLS with built-in certificates
rather than the system trust store. Intercepting `*.googleapis.com` therefore
breaks sign-in and the model stream even when the capture CA is system-trusted;
tunneling those hosts restores normal use but yields no plaintext. Do not present
Gemini as a capture target. If Gemini happens to be running while using the
default allowlist, add `--exclude-host .googleapis.com` so its traffic is
tunneled while other Agent hosts are still captured.

Known limits: apps that pin certificates, use mTLS or private trust stores, or
send model traffic over QUIC/HTTP3 cannot be decrypted through an HTTP proxy.
Treat an empty capture as a finding about the client, not automatically as a tool
failure.

## Reading records

```bash
python3 scripts/agent_capture/cli.py show --root /tmp/abyss-agent-capture          # summary
python3 scripts/agent_capture/cli.py show --root /tmp/abyss-agent-capture --full   # all bodies
python3 scripts/agent_capture/cli.py show --root /tmp/abyss-agent-capture --json   # machine-readable
python3 scripts/agent_capture/cli.py show --root /tmp/abyss-agent-capture --id ID  # one exchange
```

Each exchange records the scheme, host, port, method, path, HTTP version, user
agent, redacted headers, request body, response status, redacted response
headers, and response body. Bodies are UTF-8 text for textual content types and
base64 for binary payloads. `bytes`, `sha256`, and `truncated` describe the
original body even when the stored copy is capped by `--max-body`.

WebSocket frames have `kind: websocket_message`, `from_client`, and a body. The
addon stores at most 4000 frames per connection by default and writes one
`websocket_truncated` marker when the cap is reached; set
`AGENT_CAPTURE_MAX_WS_FRAMES` in the mitmdump environment to change it.

## Selecting traffic

- Default hosts include Anthropic, OpenAI, Google Gemini, DeepSeek, Moonshot,
  GLM, MiniMax, xAI, OpenRouter, Groq, Mistral, Together, and Copilot endpoints.
- Add a host with `--host api.example.com` (repeatable or comma-separated).
- Pass `--no-default-hosts` to capture only explicitly listed hosts; it requires
  at least one `--host`.
- Remove a default host with `--exclude-host .googleapis.com` (repeatable).
  Exclusions remove matching allowlist entries; to remove a broad entry, exclude
  the broad domain itself.
- `--capture-all` records every allowlisted flow, including GETs and telemetry.
  The default records only model-request shapes and always excludes telemetry
  and analytics paths.

## Troubleshooting

- **No records:** confirm the client actually used the proxy (`status` shows the
  port), the host is allowlisted, the request path is a model shape, and the CA
  is trusted. Use `--capture-all` briefly to see what reached the proxy.
- **TLS or certificate errors:** pass the runtime CA to the client
  (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `CODEX_CA_CERTIFICATE`) or install it
  for system-network-stack apps with `ca --install`.
- **Proxy errors on localhost:** keep `127.0.0.1` and `localhost` in `NO_PROXY`.
- **Port in use:** pass `--port`. **State left behind:** `status`, then `stop`;
  `stop` also restores a recorded system proxy after a crash.
- **HTTP/3 traffic missing:** disable QUIC in the client or use a client that
  falls back to HTTP/2.

## Cleanup

```bash
python3 scripts/agent_capture/cli.py stop --root /tmp/abyss-agent-capture
python3 scripts/agent_capture/cli.py ca --root /tmp/abyss-agent-capture --uninstall
rm -rf /tmp/abyss-agent-capture
```

Always remove CA trust and the capture directory when finished.
