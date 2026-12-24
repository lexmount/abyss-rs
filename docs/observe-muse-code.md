# Observe Muse Code model calls

[Muse Code](https://dev.meta.ai/docs/muse-code) is Meta's terminal coding agent
(`muse`). It calls the Meta Model API, or an endpoint set in its own settings,
over the OpenAI Responses protocol. The built-in `muse-code` harness recognizes
those requests and keeps every agent of one conversation in one Abyss session.

## What the CLI sends

Captures of Muse Code 1.4.14 (`muse exec`, `muse exec --session-id` and the
interactive terminal UI) show these identity headers on `POST /v1/responses`:

| Header | Value |
| --- | --- |
| `User-Agent` | `muse-build/1.4.14 (non-interactive; linux-x86_64; build …)`, or `interactive` in the terminal UI |
| `x-tbh-session-id` | The thread that makes the call; a side call may name another ID |
| `x-tbh-thread-id` | The same thread; absent on side calls |
| `x-tbh-root-session-id` | The session the user sees and can resume; absent on side calls |
| `x-tbh-parent-thread-id` | The spawning thread; present only on child agents |
| `x-tbh-agent-role` | `main`, `subagent:<role>`, `reminder:<name>`, or a side call's name |
| `x-tbh-invocation-kind` | Present only on side calls, such as `side_call:summarizer` |

Every request resends the conversation. Tools travel inside one Responses
`namespace` tool, and replayed calls carry names such as `muse.bash`.

Child agents are common. Besides subagents that the model spawns, a turn can
run background reminder agents, each with its own thread ID.

## Attribution

[`MuseCodeDetector`](../crates/abyss-agent-hook/src/harness/registry/muse_code.rs)
matches the leading `muse-build/<version>` product and reports the version. The
model, URL and `x-tbh-*` headers do not select the harness. Like every header
identity, this is a client declaration and not proof of the caller.

Detection runs in the registry's fallback step, after other clients and custom
matchers and before the Goose session header and the Continue prompt. Disabling
`muse-code` therefore drops its events and never relabels them.

The same module reads the session tree:

| Event field | Source |
| --- | --- |
| `session_id` | Root session, or the request's own session when no root is named |
| `subagent_id` | Thread ID, when the request names a parent |
| `parent_subagent_id` | Parent thread, unless that is the root session itself |
| `purpose` | `compaction` for `side_call:summarizer` |

Using the root matters: grouping by `x-tbh-session-id` alone would show each
reminder and subagent as an unrelated session. The mapping matches how Codex
threads are already recorded, so storage and queries need no change.

Muse Code sends no field that names the user's turn for a whole agent tree. The
trace ID in `traceparent` differs between a main thread and its children, so no
`turn_id` is set.

Content parsing, token accounting, capture switches and credential redaction
are those shared by all Responses clients.

## Configuration

The `muse-code` capture switch is on by default. Both the packaged policy and
CLI defaults pass through `api.meta.ai` and `auth.meta.com`. Existing policy
files retain their rules and ordering. A dedicated Responses endpoint under
your control can be selected through Muse's `base_url` setting. Select that
endpoint separately for interception if it uses TLS.

### Optional hosted API interception

TLS policy chooses a host before HTTP paths are available. Automatically
intercepting `api.meta.ai` would allow a configured client that trusts the
broker CA to report hosted model calls immediately. It would also expose
configuration, model lists, downloads and potentially post-login key exchange
to the broker and any request inspection plugins. A key exchange on this host
is inferred and has not been verified. Non-model calls do not generate usage
events. Disabling capture does **not** stop TLS interception.

To avoid expanding the default trust boundary, hosted model calls remain
invisible until the operator opts in. Only in an environment authorized for
**all** proxied traffic on this host, add the following rule before any
overlapping rule in the active policy. Keep `auth.meta.com` on passthrough.
Remove or disable the rule to stop interception on new connections, checking
for any other matching rules.

```toml
[[mitm.tls_decryption.rules]]
id = "decrypt-meta-api"
enabled = true
action = "intercept"
destination_hosts = ["api.meta.ai"]
```

A Google Cloud, Azure or self-hosted endpoint needs its own rule. An existing
custom `muse-code` harness with explicit matchers keeps its behavior: those
matchers replace built-in detection. A custom harness under another name that
already selects the `muse` process also keeps its traffic and capture switch.

```sh
SSL_CERT_FILE=/path/to/bundle-with-abyss-root-ca.pem abyss run -- muse exec "…"
abyss config harness disable muse-code
```

## Limits

- A context compaction request names a random session and no root. Abyss marks
  it as `compaction`, but it appears as a separate session because nothing in
  the request links it to the conversation.
- In the terminal UI, a `side_call:prompt_hint` request asks the model to pick a
  feature tip while the user is idle. It resends the conversation with a `user`
  message that the user never typed. It names the main session, so that message
  and the call's tokens appear there without a distinguishing `purpose`.
- The CLI contains other side calls, such as `away_recap`, that were not
  captured. Their attribution is unverified.
- No account was available, so no completed response from Meta's own API was
  observed. If it returns a tool's `namespace` apart from its name, response
  events show the bare tool name and later requests the prefixed one.
- The product name and main session headers were also observed in a local
  1.5.5 headless request. A release that renames them needs a new capture.

## Verification

- Unit tests in `muse_code.rs` cover the User-Agent, the session tree and side
  calls.
- [Capture replay tests](../crates/abyss-agent-hook/tests/client_sessions/muse_code.rs)
  replay a real two-turn session with tool calls and a real reminder agent, and
  cover capture policy, custom matchers and weaker identities.
- The 1.4.14 fixture used a local Qwen3 served by llama-server, which did not accept
  `namespace` tools. An adapter between the broker and that server offered them as
  functions named `muse.<tool>` and added response fields that llama-server omits.
  The prefixed tool names in recorded responses come from it. The request that
  Abyss observes is what the CLI sent.
- [Broker replay and TLS tests](../scripts/blackbox_muse_code.py) compare the
  six exchanges to plugin events and check that disabling Muse leaves the next
  DSH exchange intact. A local CONNECT upstream routes both host
  names to a test origin. The client checks the certificate on each connection
  with the packaged policy, an existing policy and an explicit API opt-in.
  No login, key exchange, or external service is involved.
- `scripts/blackbox_agent_parsing.py` checks synthetic main, child and compaction
  calls with and without request inspection.

[PR #165](https://github.com/lexmount/abyss-rs/pull/165) tracks the tested
revisions, separate live and replay results, and the TLS scope decision.
