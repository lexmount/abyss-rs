# Cline CLI session attribution

This document describes how the broker recognizes the Cline terminal client
(`cline`) as the built-in Harness `cline-cli` and attributes its model traffic
to Cline's own tasks. Cline's IDE extensions, desktop application and cloud
agents are out of scope.

## Problem

Cline CLI 3.0.77 drives a tool loop through a model provider. Before this
change the broker parsed the provider protocol but could not tell that Cline
made the request: events carried no Harness, and every Chat Completions
exchange fell back to a per-connection `flow-*` session. A task with several
inferences (tool call, tool result, follow-up) or a task resumed by a new
process therefore appeared as unrelated sessions.

## Client contract

Cline's SDK builds the identity headers for its own providers (`cline` and
`cline-pass`) in one place, the pinned
[provider request-header contract](https://github.com/cline/cline/blob/04dc845136b7f7fdaed5b094bd50f876ae677545/sdk/packages/llms/src/providers/request-headers.ts):

| Header | CLI 3.0.77 value | Use |
| --- | --- | --- |
| `X-CLIENT-TYPE` | `cline-cli` (`cline-<surface>` in general) | Harness identity |
| `X-CLIENT-VERSION` | `3.0.77` | Harness version |
| `X-Task-ID` | Cline task ID, e.g. `1797845524281_zaldp` | Session ID |
| `User-Agent` | `Cline/3.0.77 ai-sdk-openai-compatible/...` | Not used |

The SDK, its `Cline/<version>` User-Agent and `X-Task-ID` are shared by every
Cline surface. Only `X-CLIENT-TYPE` names the terminal client, so it is the
sole identity signal. Requests go to `https://api.cline.bot/api/v1/chat/completions`
as streaming OpenAI Chat Completions.

## Design

```text
Cline CLI --HTTP(S)--> broker MITM --> HarnessRegistry::recognize_request
                                           ClineCliDetector: X-CLIENT-TYPE == "cline-cli"
                                       --> Chat Completions parser (model, entries, tools, usage)
                                           HarnessRegistry::declare -> X-Task-ID
                                       --> AgentEvent { agent.name = "cline-cli", session_id = task }
```

- **Identity.** `ClineCliDetector` requires the exact value `cline-cli` and
  reports `X-CLIENT-VERSION` as the version. It is evaluated after the
  existing built-in detectors, so a request that also carries another client's
  explicit identity keeps its previous result. Existing detectors never match
  on `X-CLIENT-TYPE`, so their results are unchanged.
- **Session.** The registry reads `X-Task-ID` as a session declaration only
  when Cline CLI wins recognition and the CLI surface header is present.
  The normalizer applies it before generating event IDs for both sides.
  Reading a task header in the shared protocol parser could redirect a
  higher-priority client's session, including a Cursor conversation or a
  Kiro payload-based session. Their protocol metadata stays authoritative.
  A missing or blank task ID keeps the protocol fallback. Cline does not
  declare user turns, so no turn ID is inferred.
- **Protocol content.** The existing Chat Completions parser owns the model,
  conversation entries, tool calls and results, and token usage. No storage,
  plugin protocol or dashboard change is needed.
- **Usage.** The Cline gateway reports prompt-cache writes as a top-level
  `usage.cache_creation_input_tokens` beside `prompt_tokens`, and
  `prompt_tokens` includes both cache reads and writes. In Cline's upstream
  [recorded stream](https://github.com/cline/cline/blob/04dc845136b7f7fdaed5b094bd50f876ae677545/apps/cli/src/tests/fixtures/safe-command-no-permission.json),
  10,194 prompt tokens are 3 uncached + 7,318 read + 2,873 written. The
  OpenAI-family usage mapper now treats that field as cache writes when it
  appears with `prompt_tokens`, preserving the total and matching the counters
  Cline itself reports. Nested native Messages usage, which has no
  `prompt_tokens`, is unaffected.
- **Policy.** `cline-cli` is reserved, enabled by default and controllable with
  `abyss config harness disable|enable cline-cli`.
  The production API host also serves login, registration and token refresh
  under `/api/v1/auth/`. TLS policy runs before HTTP paths are available.
  Both packaged and omitted policies therefore leave `api.cline.bot` in
  passthrough. A dedicated model endpoint can be selected independently
  (see [configuration](configuration.md)). As for Kiro and Crush,
  a pre-existing custom `cline-cli` process matcher replaces automatic detection.
  This preserves policy loading on upgrades. The task header still requires
  the CLI surface declaration.

## Limits

- Cline sends the CLI declaration only on the `cline` and `cline-pass`
  providers. With bring-your-own providers it sends no client identity, and
  with `openai-codex` it sends `originator: cline`, which the IDE extension
  sends too. Such traffic is still parsed by its provider protocol but is not
  attributed to `cline-cli`. A custom Harness matcher can attribute it where the
  platform supplies source process metadata.
- The explicit proxy does not provide process names, so the header contract is
  the only identity source on Linux.

## Usage

Use an isolated Cline profile with the native `cline` provider and a local
model-only endpoint. Set `CLINE_API_BASE_URL` to its origin. The endpoint
must serve Chat Completions at `/api/v1/chat/completions`. Use a test key
valid only for that endpoint. Send the client through the explicit proxy
and allow observation only for that model traffic. For example, in that
profile run `abyss run -- cline "Read example.txt"`, then resume with
`abyss run -- cline --id <task-id>`. The requests continue the same Abyss
session. The hosted API remains opaque with the default TLS policy.

## Validation

- Unit and hook-boundary tests: `cargo test -p abyss-agent-hook` covers the
  detector, disabled policy, IDE/SDK client types, blank task IDs, precedence
  of other clients and the gateway usage mapping.
- Policy tests: `cargo test -p abyss-cli` covers selection of `cline-cli` and
  passthrough for `api.cline.bot` in both the packaged and omitted defaults.
- Broker black box: `make test-blackbox-broker-upstream` builds the broker and
  runs `scripts/blackbox_cline_cli.py`, replaying captured Cline traffic through
  a real broker and plugin socket and checking Harness, task session, tool call
  and result pairing, and streamed usage. The
  [fixture](../scripts/fixtures/cline-cli/session.json) keeps the native headers,
  prompt, streamed tool arguments, tool result and usage from a Cline 3.0.77
  session against a local Qwen3-1.7B model; unrelated instructions and tool
  definitions were removed and opaque IDs renamed. Its third exchange replays
  the `api.cline.bot` Chat Completions stream from Cline's upstream recording
  above (`gateway.sse`, Apache-2.0) behind a minimal request, and asserts the
  uncached, cache-read and cache-write split of the gateway usage.
- Live acceptance runs the real Cline CLI 3.0.77 through the broker, delivery
  plugin and standalone backend built from this branch, including a resumed
  task, and runs real `codex` and `dsh` to confirm their attribution. Results
  are recorded in [PR #149](https://github.com/lexmount/abyss-rs/pull/149).
