**English** | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

# Abyss: Non-invasive observability platform for AI Agent

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/abyss-overview-dark.svg" />
    <img src="docs/assets/abyss-overview-light.svg" width="720" alt="Abyss observes AI agent traffic and publishes events for sessions, tools, and token usage." />
  </picture>
</p>

## Overview

Abyss is an open-source observability platform for AI agents. It observes
agent-to-provider network traffic through a local proxy, helping developers and
teams understand conversations, tool activity, token usage, and network failures
without modifying agent source code or adding instrumentation to agent applications.

Built in Rust, Abyss provides:

- Explicit HTTP/HTTPS proxying and transparent TCP proxying through Linux TUN,
  macOS Network Extension, and Windows WFP adapters.
- Policy-controlled TLS interception and content capture for supported agent protocols.
- Normalized events for model API protocols, including OpenAI's Responses API and
  Chat Completions API, and Anthropic's Messages API.
- Plugins and Rust, TypeScript, and Python SDKs for custom integrations and event delivery.

## Install

Install the prebuilt CLI on Linux x86_64 (with systemd) or macOS ARM64:

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://github.com/lexmount/abyss-rs/releases/latest/download/install.sh | sh
```

## Quick Start

With Node.js 22+ and npm 10+ installed, start the local environment and run an
installed agent through Abyss:

```bash
abyss deploy-local start
abyss run -- codex
```

Open the Abyss dashboard to explore sessions, model activity, and token usage:

```bash
abyss dashboard
```

```bash
abyss tui
```

<p align="center">
  <a href="docs/tui.md"><img src="docs/assets/abyss-tui-home.png" width="850" alt="Abyss TUI Home showing recent agents including Codex, transfer rates and traffic history from a local sample workload." /></a>
</p>

Select DeepSeek V4 Pro for Codex using the `team` credential in [your provider catalog](docs/optimize-model-route.md#cli-workflow).

```bash
abyss model-route import-file ./providers.json
abyss model-route select codex deepseek team deepseek-v4-pro
```

Leave out the model to keep switching models in the agent itself, for example with Claude Code's `/model`:

```bash
abyss model-route select claude-code anthropic team
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/codex-model-route-dark.svg" />
    <img src="docs/assets/codex-model-route-light.svg" width="100%" alt="Agents connect through the local Abyss broker to model providers. The highlighted example routes Codex to DeepSeek V4 Pro. Proxy modes include explicit proxy, macOS Network Extension, Windows WFP and TUN." />
  </picture>
</p>

See the [Abyss CLI guide](https://abyss.lexmount.com/docs/product/open-source-software/abyss-cli)
for configuration, capture controls, and lifecycle commands.

## Supported Harnesses and Models

<p>
  <strong>Harness · Tier 1</strong><br>
  <a href="https://antigravity.google/" title="Desktop, CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/antigravity-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/antigravity-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Antigravity</kbd></a>
  <a href="docs/chatgpt-desktop-conversations.md" title="Desktop, Web"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/openai.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/openai.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;ChatGPT</kbd></a>
  <a href="https://github.com/anthropics/claude-code" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/claudecode-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/claudecode-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Claude&nbsp;Code</kbd></a>
  <a href="docs/claude-desktop-code-sessions.md" title="Desktop"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/claude-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/claude-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Claude&nbsp;Desktop</kbd></a>
  <a href="https://github.com/openai/codex" title="Desktop, CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/codex-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/codex-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Codex</kbd></a>
  <a href="docs/configuration.md" title="Desktop, CLI, Web"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/deepseek-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/deepseek-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;DeepSeek&nbsp;Harness</kbd></a>
  <a href="docs/hermes.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/hermesagent.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/hermesagent.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Hermes</kbd></a>
  <a href="https://www.workbuddy.cn/" title="Desktop"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/workbuddy-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/workbuddy-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;WorkBuddy</kbd></a>
</p>

<p>
  <strong>Harness · Tier 2</strong><br>
  <a href="docs/cline-cli.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/cline.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/cline.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Cline</kbd></a>
  <a href="docs/observe-continue-cli.md" title="CLI"><kbd><img src="https://raw.githubusercontent.com/continuedev/continue/5522c6f44ca0ac3528b37244818fbfa39b5af470/extensions/vscode/media/icon.png" width="16" height="16" valign="middle" alt="">&nbsp;Continue&nbsp;CLI</kbd></a>
  <a href="docs/observe-crush.md" title="CLI"><kbd><img src="https://raw.githubusercontent.com/charmbracelet/crush/7ff8bf3f17bade3bdb4616e0d3205beb27b8f6da/internal/ui/notification/crush-icon-solo.png" width="16" height="16" valign="middle" alt="">&nbsp;Crush</kbd></a>
  <a href="docs/cursor.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/cursor.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/cursor.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Cursor&nbsp;Local</kbd></a>
  <a href="docs/observe-droid.md" title="CLI"><kbd><img src="https://factory.ai/apple-touch-icon.png" width="16" height="16" valign="middle" alt="">&nbsp;Droid</kbd></a>
  <a href="docs/observe-freebuff.md" title="CLI"><kbd><img src="https://freebuff.com/favicon.ico" width="16" height="16" valign="middle" alt="">&nbsp;Freebuff&nbsp;CLI</kbd></a>
  <a href="docs/observe-github-copilot-cli.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/githubcopilot.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/githubcopilot.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;GitHub&nbsp;Copilot&nbsp;CLI</kbd></a>
  <a href="docs/observe-goose.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/goose.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/goose.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Goose</kbd></a>
  <a href="docs/observe-grok-build.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/grok.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/grok.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Grok&nbsp;Build&nbsp;CLI</kbd></a>
  <a href="docs/observe-kilocode-cli.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/kilocode.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/kilocode.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Kilo&nbsp;Code&nbsp;CLI</kbd></a>
  <a href="docs/observe-kimi-code.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/kimi-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/kimi-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Kimi&nbsp;Code</kbd></a>
  <a href="docs/observe-kiro-cli.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/kiro-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/kiro-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Kiro&nbsp;CLI</kbd></a>
  <a href="docs/observe-mimo-code.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/xiaomimimo.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/xiaomimimo.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;MiMo&nbsp;Code</kbd></a>
  <a href="docs/observe-muse-code.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/metaai.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/metaai.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Muse&nbsp;Code</kbd></a>
  <a href="docs/opencode.md" title="Desktop, CLI, Web"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/opencode.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/opencode.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;OpenCode</kbd></a>
  <a href="docs/observe-pi.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/pi.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/pi.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Pi</kbd></a>
  <a href="docs/observe-qwen-code.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/qwen-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/qwen-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Qwen&nbsp;Code</kbd></a>
  <a href="docs/observe-zcode-cli.md" title="CLI"><kbd><img src="https://raw.githubusercontent.com/zai-org/ZCode/82a618d43999f50b22115cfba5d602ec2c6b9e8b/public/logo/icons/64x64.png" width="16" height="16" valign="middle" alt="">&nbsp;ZCode&nbsp;CLI</kbd></a>
</p>

<p>
  <strong>Vendors</strong><br>
  <a href="https://developers.openai.com/api/docs/models"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/openai.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/openai.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;OpenAI&nbsp;(GPT&nbsp;/&nbsp;o-series)</kbd></a>
  <a href="https://platform.claude.com/docs/en/models/overview"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/claude-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/claude-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Anthropic&nbsp;(Claude)</kbd></a>
  <a href="https://api-docs.deepseek.com/"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/deepseek-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/deepseek-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;DeepSeek</kbd></a>
  <a href="docs/glm.md"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/zhipu-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/zhipu-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Zhipu&nbsp;AI&nbsp;(GLM)</kbd></a>
  <a href="docs/kimi.md"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/kimi-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/kimi-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Moonshot&nbsp;AI&nbsp;(Kimi)</kbd></a>
  <a href="docs/qwen.md"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/qwen-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/qwen-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Alibaba&nbsp;Cloud&nbsp;(Qwen)</kbd></a>
  <a href="docs/minimax.md"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/minimax-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/minimax-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;MiniMax</kbd></a>
</p>

## Broker

`abyss-broker` is Abyss's standalone endpoint runtime. It
accepts explicit proxy connections or flows from external platform adapters,
applies TLS and capture policies, parses supported agent traffic, and publishes
normalized events. Its local REST API exposes runtime configuration, status,
and diagnostics for CLI and application integrations.

See the [broker setup guide](https://abyss.lexmount.com/docs/development/basics/start-abyss-broker)
to install, configure, and start it independently.

## NetBird

The [NetBird client](go/abyss-netbird) can serve as the Broker's single
authenticated SOCKS5 upstream. It handles Management, Signal, ICE, name
resolution and access checks. The embedded SDK selects a direct or relayed
WireGuard path. The [fixed WireGuard driver](crates/abyss-wireguard) stays separate.

## Plugin

Broker plugins are separate processes that subscribe to normalized `AgentEvent`
messages over a local Unix socket or Windows Named Pipe. Use them to build
custom exporters, audit integrations, and automation. The official
`abyss-delivery-plugin` uploads events to a configured HTTP endpoint and can
persist failed uploads for later replay.

The broker provides a live event stream; plugins own remote authentication,
persistence, and retries. See the [plugin mechanism](https://abyss.lexmount.com/docs/development/basics/abyss-broker-mechanism#plugins)
for the integration model and protocol details.

## Data query CLI

`abyss-query` reads sessions, events, trajectories, search results and usage from
SaaS or self-hosted HTTP backends on Windows, Linux and macOS. It provides named
profiles, optional bearer or terminal login, bounded pagination and versioned
JSON/JSONL output for Agents. See the [query CLI guide](crates/abyss-query-cli/README.md)
and [Rust data client](crates/abyss-data-client/README.md).

## SDK

The SDKs provide clients for the broker REST API and plugin event stream, making
it easier to manage local policies, inspect diagnostics, and consume typed events.
Choose the reference for your integration language:

- [Rust SDK](https://abyss.lexmount.com/docs/reference/sdk/rust)
- [TypeScript / Node.js SDK](https://abyss.lexmount.com/docs/reference/sdk/typescript)
- [Python SDK](https://abyss.lexmount.com/docs/reference/sdk/python)

## Architecture

<p align="center">
  <img src="docs/assets/abyss-architecture.svg" alt="Abyss endpoint runtime architecture: AI agents reach providers through abyss-broker, which parses traffic and publishes events to plugins." />
</p>

## License

Licensed under the [MIT License](LICENSE).
