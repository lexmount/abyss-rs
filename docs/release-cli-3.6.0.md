# Abyss CLI 3.6.0

The [changes since 3.5.0](https://github.com/lexmount/abyss-rs/compare/v3.5.0...8697bda41441319d2f78c70b1fb5a5b23f0966ba)
add detection for Muse Code, Pi, Qwen Code and ZCode CLI. A minor release
ships these additions with the [local deployment defaults](../crates/abyss-cli/src/deploy_local/config.rs)
for Backend 3.0.0 and Dashboard 0.5.0. Together those services show Agent
runtime, including observed tool execution, with filters and a comparison chart.

## Version boundary

Advance the workspace, internal dependency requirements and lockfile together.
Align the Python and TypeScript SDK manifests with the broker's minor version.
Keep third-party dependencies and the plugin protocol unchanged.

The standard CLI resolves the service versions during local deployment.
Installing the CLI alone leaves existing services running at their current
versions. The no-local CLI omits deployment commands. Windows receives a
runtime archive only.

## Rollout and verification

Run the workspace, SDK, installer and local deployment tests. Validate the
[crate set](crates-io-release.md) with the prospective tag and check both
CLI variants. After review and CI, tag the verified merge commit as
`v3.6.0`. The tag starts the [binary release](cli-release.md) and crates.io
workflows. Python and TypeScript package publication is separate.

Check the published tag, archive digests and embedded source revisions.
Stage an installation in an isolated directory and verify the reported version,
deployment command and service versions. If publication is interrupted,
retry failed jobs on the same tag without moving it. The previous [3.5.0
release](https://github.com/lexmount/abyss-rs/releases/tag/v3.5.0) remains
available for clients that need the earlier binaries.

## Validation results

The [local validation report in PR #174](https://github.com/lexmount/abyss-rs/pull/174)
records the workspace tests, packaging rehearsal and isolated deployment.
Eight sample events produced 26 seconds of Agent runtime, including 8 seconds
of tool execution and excluding one hour of idle time. Filtering by macOS
left 20 seconds for Codex. See the [cross-platform checks](https://github.com/lexmount/abyss-rs/pull/174/checks)
for the native builds and archive tests.
