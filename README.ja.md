[English](README.md) | [简体中文](README.zh-CN.md) | **日本語**

# アビス：AI エージェントの動きを、コード変更なしで可視化

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/abyss-overview-dark.svg" />
    <img src="docs/assets/abyss-overview-light.svg" width="720" alt="アビス は AI エージェントの通信を観測し、セッション、ツール呼び出し、トークン使用量をイベントとして出力します。" />
  </picture>
</p>

## 概要

アビス は、AI エージェントの動作を把握するためのオープンソースの可観測性プラットフォームです。エージェントとモデルプロバイダー間の通信をローカルプロキシで観測し、会話の内容、ツールの呼び出し、トークン使用量、通信エラーを確認できます。エージェントのソースコードを変更したり、計測用のコードを追加したりする必要はありません。

Rust で実装されており、次の機能を備えています。

- HTTP/HTTPS の明示的プロキシに対応。macOS Network Extension や Windows WFP のアダプターを介した透過型プロキシも利用できます。
- ポリシーに基づいて TLS の復号とコンテンツの取得を制御し、対応するエージェントの通信を解析します。
- OpenAI Responses API、Chat Completions API、Anthropic Messages API などの通信を、共通のイベント形式に変換します。
- プラグインと Rust・TypeScript・Python SDK を使って、既存システムとの連携や独自のイベント処理を実装できます。

## インストール

Linux x86_64（systemd 環境）と macOS ARM64 では、ビルド済みの CLI をインストールできます。

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://github.com/lexmount/abyss-rs/releases/latest/download/install.sh | sh
```

## クイックスタート

Node.js 22 以上、npm 10 以上、および利用するエージェントをあらかじめインストールしてください。次のコマンドでローカル環境を起動し、アビス 経由でエージェントを実行します。

```bash
abyss deploy-local start
abyss run -- codex
```

ダッシュボードを開くと、セッション、モデルの呼び出し、トークン使用量を確認できます。

```bash
abyss dashboard
```

設定方法、取得する内容の切り替え、サービスの起動・停止については、[アビス CLI ガイド](https://abyss.lexmount.com/docs/product/open-source-software/abyss-cli)をご覧ください。

## 対応する harness とモデル

<p>
  <strong>Harness · Tier 1</strong><br>
  <a href="https://antigravity.google/" title="デスクトップ、CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/antigravity-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/antigravity-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Antigravity</kbd></a>
  <a href="docs/chatgpt-desktop-conversations.md" title="デスクトップ、Web"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/openai.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/openai.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;ChatGPT</kbd></a>
  <a href="https://github.com/anthropics/claude-code" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/claudecode-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/claudecode-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Claude&nbsp;Code</kbd></a>
  <a href="docs/claude-desktop-code-sessions.md" title="デスクトップ"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/claude-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/claude-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Claude&nbsp;Desktop</kbd></a>
  <a href="https://github.com/openai/codex" title="デスクトップ、CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/codex-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/codex-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Codex</kbd></a>
  <a href="docs/configuration.md" title="デスクトップ、CLI、Web"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/deepseek-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/deepseek-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;DeepSeek&nbsp;Harness</kbd></a>
  <a href="docs/hermes.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/hermesagent.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/hermesagent.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Hermes</kbd></a>
  <a href="https://www.workbuddy.cn/" title="デスクトップ"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/workbuddy-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/workbuddy-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;WorkBuddy</kbd></a>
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
  <a href="docs/opencode.md" title="デスクトップ、CLI、Web"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/opencode.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/opencode.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;OpenCode</kbd></a>
  <a href="docs/observe-pi.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/pi.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/pi.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Pi</kbd></a>
  <a href="docs/observe-qwen-code.md" title="CLI"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/qwen-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/qwen-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Qwen&nbsp;Code</kbd></a>
  <a href="docs/observe-zcode-cli.md" title="CLI"><kbd><img src="https://raw.githubusercontent.com/zai-org/ZCode/82a618d43999f50b22115cfba5d602ec2c6b9e8b/public/logo/icons/64x64.png" width="16" height="16" valign="middle" alt="">&nbsp;ZCode&nbsp;CLI</kbd></a>
</p>

<p>
  <strong>モデルプロバイダー</strong><br>
  <a href="https://developers.openai.com/api/docs/models"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/openai.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/openai.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;OpenAI&nbsp;(GPT&nbsp;/&nbsp;o&nbsp;シリーズ)</kbd></a>
  <a href="https://platform.claude.com/docs/en/models/overview"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/claude-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/claude-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Anthropic&nbsp;(Claude)</kbd></a>
  <a href="https://api-docs.deepseek.com/"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/deepseek-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/deepseek-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;DeepSeek</kbd></a>
  <a href="docs/glm.md"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/zhipu-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/zhipu-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Zhipu&nbsp;AI&nbsp;(GLM)</kbd></a>
  <a href="docs/kimi.md"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/kimi-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/kimi-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Moonshot&nbsp;AI&nbsp;(Kimi)</kbd></a>
  <a href="docs/qwen.md"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/qwen-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/qwen-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;Alibaba&nbsp;Cloud&nbsp;(Qwen)</kbd></a>
  <a href="docs/minimax.md"><kbd><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/dark/minimax-color.png"><img src="https://cdn.jsdelivr.net/npm/@lobehub/icons-static-png@2.5.0/light/minimax-color.png" width="16" height="16" valign="middle" alt=""></picture>&nbsp;MiniMax</kbd></a>
</p>

## Broker

`abyss-broker` は、デバイス上で通信を処理する独立したランタイムです。明示的プロキシへの接続や、外部のプラットフォームアダプターから渡された通信を受け入れ、TLS とコンテンツ取得のポリシーを適用します。対応するエージェントの通信を解析し、共通形式のイベントとして出力します。CLI やアプリケーションからは、ローカル REST API を通じて設定の変更、状態の確認、診断情報の取得ができます。

Broker を単独でインストール・設定・起動する手順は、[Broker セットアップガイド](https://abyss.lexmount.com/docs/development/basics/start-abyss-broker)を参照してください。

## プラグイン

Broker のプラグインは独立したプロセスとして動作し、ローカルの Unix ソケットまたは Windows 名前付きパイプを通じて、共通形式の `AgentEvent` を受信します。データのエクスポート、監査システムとの連携、自動化などに利用できます。公式の `abyss-delivery-plugin` は、指定した HTTP エンドポイントへイベントを送信します。送信に失敗したイベントはローカルに保存し、後から再送できます。

Broker はリアルタイムのイベントストリームを提供し、送信先への認証、永続化、再試行はプラグインが担います。連携方法とプロトコルの詳細は、[プラグインの仕組み](https://abyss.lexmount.com/docs/development/basics/abyss-broker-mechanism#plugins)をご覧ください。

## 取得したデータの検索・参照

`abyss-query` を使うと、取得済みのアクティビティを検索し、セッションやイベント、実行履歴、使用量を確認できます。Windows・Linux・macOS に対応し、SaaS またはセルフホストの HTTP バックエンドに接続できます。名前付きプロファイルで接続先を切り替えられるほか、必要に応じて Bearer トークン認証やターミナルからのログインを利用できます。ページ数や取得件数の上限を指定でき、バージョン付きの JSON/JSONL 出力にも対応しているため、エージェントからの利用にも適しています。

詳しくは、[クエリ CLI ガイド](crates/abyss-query-cli/README.md)と [Rust データクライアント](crates/abyss-data-client/README.md)を参照してください。

## SDK

各言語の SDK には、Broker REST API とプラグインのイベントストリームを扱うクライアントが用意されています。ローカルポリシーの管理、診断情報の取得、型定義に沿ったイベント処理に利用できます。

- [Rust SDK](https://abyss.lexmount.com/docs/reference/sdk/rust)
- [TypeScript / Node.js SDK](https://abyss.lexmount.com/docs/reference/sdk/typescript)
- [Python SDK](https://abyss.lexmount.com/docs/reference/sdk/python)

## アーキテクチャ

<p align="center">
  <img src="docs/assets/abyss-architecture.svg" alt="Abyss のローカルランタイム構成：AI エージェントは abyss-broker を経由してモデルプロバイダーに接続し、broker が通信を解析してイベントをプラグインに配信します。" />
</p>
