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

`muse-code` is enabled by default. The packaged TLS policy now decrypts
`api.meta.ai`, the model API host. The rule applies to the whole host, so it
also decrypts proxied calls such as `/muse-code/config`, `/muse-code/models` and
launcher downloads. Strings in the CLI suggest that it also obtains the API key
for a saved login there; that exchange was not captured. Only model calls become
events. The browser sign-in host `auth.meta.com` stays passthrough. Disabling
the harness stops its events but not decryption; disable the rule for that.

This differs from the [Cline](cline-cli.md) default on a similar tradeoff.
`api.cline.bot` is known to serve login and token refresh, so it stays
passthrough and Cline's hosted traffic is not observed by default. Muse Code's
browser sign-in has its own host, and only the inferred key exchange shares
`api.meta.ai`. Interception is the default here so that the hosted provider can
be observed, at the cost of decrypting that possible exchange. The packaged rules
for `*.openai.com` and `*.anthropic.com` also cover hosts that handle sign-in.

A key exchange is not a model call: it is relayed unchanged and produces no
event. Request inspection plugins, where installed, do see decrypted requests on
this host. A deployment that does not accept this can set the rule's `action` to
`passthrough` and give Muse Code a dedicated model endpoint through its
`base_url` setting.

Existing policy files are not rewritten; add the rule to them:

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
- The product name and headers were observed in 1.4.14. A release that renames
  them needs a new capture.

## Verification

- Unit tests in `muse_code.rs` cover the User-Agent, the session tree and side
  calls.
- [Capture replay tests](../crates/abyss-agent-hook/tests/client_sessions/muse_code.rs)
  replay a real two-turn session with tool calls and a real reminder agent, and
  cover capture policy, custom matchers and weaker identities.
- The live model was a local Qwen3 served by llama-server, which does not accept
  `namespace` tools. An adapter between the broker and that server offered them as
  functions named `muse.<tool>` and added response fields that llama-server omits.
  The prefixed tool names in recorded responses come from it. The request that
  Abyss observes is what the CLI sent.
- `scripts/blackbox_agent_parsing.py` sends the same identity through a real
  broker and plugin connection.

The pull request records the live CLI, Codex and DSH results.
