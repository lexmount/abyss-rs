# CodeBuddy CLI

Abyss recognizes the standalone [CodeBuddy](https://www.codebuddy.ai/cli) command-line client
(`codebuddy`, npm `@tencent-ai/codebuddy-code`) as the built-in Harness `codebuddy-cli`. The
Harness covers the CLI only. CodeBuddy IDE plugins, desktop applications and cloud agents report
other client types and are not attributed to it. Tencent WorkBuddy embeds the same agent core and
keeps its own `workbuddy` identity.

## Identity

The CLI sends its model requests through the provider protocol of the selected model. Custom models
configured in `~/.codebuddy/models.json` use OpenAI Chat Completions with streaming and
`stream_options.include_usage`, which the existing parser handles; the validation below uses this
path. Requests to the CodeBuddy-hosted models require a CodeBuddy account and were not observed;
if that path sends a different User-Agent or client type, the CLI is not recognized there until a
capture extends the detector. The detector reads only request headers and does not depend on the
provider host:

| Header | CodeBuddy CLI 2.191.3 | WorkBuddy embedding the same core |
| --- | --- | --- |
| `User-Agent` | `CLI/2.191.3 CodeBuddy/2.191.3` | `CLI/2.191.3 WorkBuddy/2.191.3` |
| `X-IDE-Type` | `CLI` | `workbuddy_app` (set by the host) |

A request is `codebuddy-cli` when `X-IDE-Type` is exactly `CLI` and the User-Agent contains the
case-sensitive product token `CodeBuddy/` followed by a version that starts with a digit. The event
version is that token's version. Both values come from the client's product configuration and its
embedding variables (`CODEBUDDY_BRAND_NAME`, `CLIENT_INFO_IDE_TYPE`), so a host that embeds the agent
core changes both. Shared conversation headers such as `X-Conversation-ID`, `x-codebuddy-request`
and `X-Agent-*` appear in WorkBuddy traffic too and never identify the CLI on their own.

WorkBuddy is detected from its process and application identity. When both detectors match, the
registry keeps WorkBuddy before policy filtering. The registry's explicit-identity table holds this
rule together with the existing ones, Hermes over Codex and Claude Code fingerprints and Grok Build
over Cursor, and applies them in one pass; no identity in the table is overridden by another, so the
order of entries does not matter. Disabling `workbuddy` hides its
traffic instead of relabelling it as `codebuddy-cli`, and the standalone CLI running as `node` or
`codebuddy` is never WorkBuddy. Like other built-ins, `codebuddy-cli` accepts `enabled` and
`content` settings. Policies written before the identity became built-in could define a custom
`codebuddy-cli` harness; as for `crush` and `grok-build`, such explicit matchers are still accepted
and replace the built-in detector. WorkBuddy process identity also takes precedence over a
legacy CodeBuddy matcher that would otherwise include the embedded CLI.

Recognition uses the same payload-aware registry as Kiro CLI. CodeBuddy needs no payload for
identification. The shared HTTP normalization step resolves lineage after parsing and before
emitting either event, so both sides receive the same root session and immediate parent.

## Sessions, subagents and turns

The CLI names its conversations in headers. The registry entry turns them into the Agent
declaration; protocol parsers stay limited to provider content.

| Event field | Source |
| --- | --- |
| `session_id` | `X-Conversation-ID` through the shared protocol resolver; for a subagent call, the session resolved from `X-Parent-Conversation-ID` |
| `subagent_id` | `X-Conversation-ID` of a call that names a parent conversation |
| `parent_subagent_id` | the parent subagent's conversation, for a subagent launched by a subagent |
| `turn_id` | `X-Root-Request-ID`, else `X-Conversation-Request-ID` |
| `purpose` | `compaction` for `X-Agent-Type: compaction`; `session_title` for `X-Agent-Purpose: conversation_topic` |

A subagent started with the Agent tool runs in its own conversation: its `X-Conversation-ID` and
`X-Conversation-Request-ID` are new, while `X-Parent-Conversation-ID` names the launching
conversation and `X-Root-Request-ID` keeps the user turn. Without resolution the subagent's calls
would form a separate session.

Subagents can nest up to five levels in CLI 2.191.3. In the default configuration the built-in
Explore and general-purpose subagents do not receive the Agent tool; a custom agent that lists it
can launch further subagents, as the nested capture below shows. The launching conversation is then
a subagent, and no header names the root session, so the request alone cannot say whether its
launcher is the session or a parent subagent.

The registry entry therefore declares only what the request says: `AgentDeclaration` gains
`launched_subagent`, a `LaunchedSubagent` holding the subagent's conversation and its launcher, so a
launcher cannot exist without its subagent. `SubagentLineage`, owned by the response parser next to
the Claude Web upload context, turns it into the documented `subagent_id`, `session_id` and
`parent_subagent_id`. It records each
subagent conversation's session; a launcher that is a known subagent becomes `parent_subagent_id`
and lends its session, and any other launcher is the session. The resolved `session_id` is applied
by `normalize_exchange` in place of the protocol's conversation identity. A parent subagent makes
its own model calls before it launches a child, so its record exists in time. The record holds at
most 4096 subagents and is process-local: after a broker restart, a child of a subagent first seen
before the restart keeps the launching conversation as its session, without a parent subagent.
Only CodeBuddy declares a launcher; Codex and Claude Code subagents carry their session header and
parent explicitly, and WorkBuddy's declarations are unchanged. Request inspection contexts carry
only what the request declares, so they show the subagent and turn but no parent subagent.

Each model call's
`X-Conversation-Message-ID` and `X-Request-ID` identify the call, not a turn or session.

`X-Agent-Type` is `compaction` only for model-generated context summaries. A short conversation
compacted with `/compact` is summarized locally without a model call. `conversation_topic` is the
CLI's terminal-title generator. Other auxiliary purposes, such as `summary` or `webfetch`, carry no
event purpose.

## Changes

- `abyss-agent-hook`: `BuiltInHarness::CodeBuddyCli`, the `codebuddy` registry entry, the
  explicit-identity precedence table, `AgentDeclaration::launched_subagent`, the parser's
  `SubagentLineage` that resolves it, and the resolved `session_id` applied by
  `normalize_exchange`.
- `abyss-cli` and `abyss-broker-config`: the default policy entry, `abyss harness` selection,
  status and terminal settings.
- `specs/broker-plugin-protocol`: the CodeBuddy declarations. The wire format is unchanged.

## Interception scope

The detector reads request headers, so it needs decrypted traffic. Custom models reached over plain
HTTP, or over HTTPS to a host the TLS policy intercepts (such as the packaged provider rules), are
observed. The default policy does not intercept the CodeBuddy-hosted endpoints such as
`www.codebuddy.ai`: their model calls were not captured, because they require an account, and
intercepting Tencent hosts by default could also affect the WorkBuddy daemon (see
[WorkBuddy daemon TLS routing](workbuddy-proxy-connectivity.md)). Users of the hosted models need a
TLS intercept rule for the host the CLI uses.

## Validation

- Unit tests cover the product token, client type, WorkBuddy's embedded headers, lookalikes, policy,
  WorkBuddy precedence, and each declaration.
- `crates/abyss-agent-hook/tests/codebuddy_cli.rs` replays four trimmed real captures of CLI
  2.191.3 (a main call that starts an Explore subagent, the subagent's Read call and answer, and the
  main answer) through the public hook and checks harness, session, subagent, turn, tool linkage
  and token usage. A second capture replays a custom `delegator` subagent, limited to the Agent tool,
  that launches an Explore subagent, and checks the root session and parent subagent.
- The broker black box `codebuddy_cli` sends the CLI's headers through the real explicit broker and
  plugin socket, including a subagent call and WorkBuddy's embedded variant.
- A live run of the real CLI through the broker and delivery plugin built from this change, with real
  `codex` and `dsh` controls, is recorded in the HTML test report delivered with [PR #151](https://github.com/lexmount/abyss-rs/pull/151).
