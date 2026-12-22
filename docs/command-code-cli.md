# Command Code CLI observation

Command Code CLI 1.100.1 can send requests directly to a configured model
provider. Requests observed on all three direct-provider routes used the leading
User-Agent product `command-code/1.100.1`, followed by AI SDK and Node product
tokens. The hook registers the leading product as `command-code-cli`. Existing
detectors keep their precedence. Earlier source matchers configured under this
name still take precedence over the new detector. Users can enable or disable
the identity through the usual harness policy and CLI. [Provider configuration](https://commandcode.ai/docs/byok)

## Data flow

The endpoint selects the provider protocol independently of the harness. On
Chat Completions the CLI sends its system prompt as a system message. Responses
carries it in the input array, while Messages carries top-level system blocks.
The existing parsers already project each into a system entry, along with
the conversation history, tool calls and results, and provider token usage.

Two direct-provider sessions in the same project carried distinct local session
UUIDs in the directory declared by the system prompt's scratchpad block.
The tool follow-up repeated the same directory as the original request. The
directory's UUID also names the CLI transcript. The normalizer extracts that
UUID for both event sides before applying the content policy. It uses the
existing protocol correlation when the declaration is missing or malformed.
This requires no filesystem access, local path export, storage migration or
change to the event schema. A client that overrides its User-Agent can lose
automatic identification.

## Validation

The hook tests exercise the three observed request shapes, capture policy,
malformed identifiers, and client-selection boundaries. The explicit-broker
black-box test replays a reduced CLI tool follow-up recorded on a local test
provider. A real `read_file` result and its call ID are preserved in the
fixture. Local directories and unrelated prompt text were removed.
The signed-in default service uses a separate generation API. Its successful
capture, a multi-turn backend readback and real Codex and DSH controls are
required before the complete integration can enter review.
