# Finding a supported agent by client

The old matrix grouped ChatGPT with Codex and Claude Desktop with Claude Code.
It also predates browser chat capture and several built-in clients. Someone
starting from a terminal or a browser needs the name of the client they run
and a direct path to its setup instructions.

The [English](../README.md#supported-harnesses-and-models),
[Chinese](../README.zh-CN.md#%E6%94%AF%E6%8C%81%E7%9A%84-agent-%E4%B8%8E%E6%A8%A1%E5%9E%8B) and
[Japanese](../README.ja.md#%E5%AF%BE%E5%BF%9C%E3%81%99%E3%82%8B%E3%82%A8%E3%83%BC%E3%82%B8%E3%82%A7%E3%83%B3%E3%83%88%E3%81%A8%E3%83%A2%E3%83%87%E3%83%AB) lists group links by
desktop, CLI and web. A client can appear in several groups. Each link wraps
a single keyboard-style label so its icon and text stay together when the
line wraps. A visible name also keeps the link usable if the icon is
unavailable. The images use the same pinned icon package as the model table.

The [built-in identities](../crates/abyss-agent-hook/src/harness/id.rs)
and [detectors](../crates/abyss-agent-hook/src/harness/registry) determine
coverage. OpenCode and DeepSeek Harness use the provider request identity
across interfaces. Desktop DeepSeek Harness coverage depends on the DSH
backend sending its native marker. Cursor covers the Local CLI. ChatGPT Web
requires an explicit proxy and [separate opt-in](chatgpt-desktop-conversations.md#web-harness).
The lists describe observation only. Capture defaults, model routing,
storage, published interfaces and other repositories are unchanged.

Compare each group and destination across the translations, including the
existing OpenCode, DSH and Hermes links. Verify that the model tables are
unchanged. Open all three GitHub previews at desktop and phone widths, check
both themes, and follow the links. The [pull request and checks](https://github.com/lexmount/abyss-rs/pulls?q=is%3Apr+head%3Atask%2Fshow-supported-agents-in-readme)
record the tested revision and rendered previews.
