# Finding supported harnesses and model vendors

The old matrix grouped ChatGPT with Codex and Claude Desktop with Claude Code.
It also predates browser chat capture and several built-in clients. Someone
starting from a terminal or a browser needs the name of the client they run
and a direct path to its setup instructions.

The [English](../README.md#supported-harnesses-and-models),
[Chinese](../README.zh-CN.md#%E6%94%AF%E6%8C%81%E7%9A%84-harness-%E4%B8%8E%E6%A8%A1%E5%9E%8B) and
[Japanese](../README.ja.md#%E5%AF%BE%E5%BF%9C%E3%81%99%E3%82%8B-harness-%E3%81%A8%E3%83%A2%E3%83%87%E3%83%AB) READMEs list each
harness once in alphabetical order within its tier. The link title lists the supported
interfaces in the reader's language. ChatGPT links to a single guide that
covers both desktop and web. Claude Code and Claude Desktop have separate
names and setup guides.

Each link wraps a keyboard-style label so its icon and text stay together
when the line wraps. The name remains visible if the icon fails to load.

The vendor group replaces the model table. All seven rows previously had
the same support status. Each label pairs the vendor with the familiar
model family when their names differ. The GLM, Kimi, Qwen and MiniMax links
keep their Abyss setup guides. OpenAI, Anthropic and DeepSeek link to their
model or API documentation. All groups share the same pinned package for
light and dark icons.

The [built-in identities](../crates/abyss-agent-hook/src/harness/id.rs)
and [detectors](../crates/abyss-agent-hook/src/harness/registry) determine
coverage. OpenCode and DeepSeek Harness use the provider request identity
across interfaces. Desktop DeepSeek Harness coverage depends on the DSH
backend sending its native marker. Cursor covers the Local CLI. ChatGPT Web
requires an explicit proxy and [separate opt-in](chatgpt-desktop-conversations.md#web-harness).
The lists describe observation only. Capture defaults, model routing,
storage, published interfaces and other repositories are unchanged.

Check all harness names, their supported interfaces and all seven
vendors in each translation. Compare the link destinations with the
existing Crush, OpenCode, DSH, Hermes and model guides. Open the GitHub previews
at desktop and phone widths, check both themes, and follow the links.
The [pull request and checks](https://github.com/lexmount/abyss-rs/pulls?q=is%3Apr+head%3Atask%2Fshow-supported-agents-in-readme)
record the tested revision and rendered previews.
