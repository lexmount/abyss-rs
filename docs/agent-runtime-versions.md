# Local deployment with Agent runtime metrics

Update the two artifacts installed by `abyss deploy-local`. The former pair
(backend v2.0.2 and dashboard 0.4.1) does not include the runtime summary,
the platform filter or the comparison chart.

The CLI downloads the [SQLite+FTS backend v3.0.0](https://github.com/lexmount/abyss-backend/releases/tag/v3.0.0),
verifies SHA256SUMS, and installs [dashboard 0.5.0](https://www.npmjs.com/package/@lexmount.com/abyss-dashboard/v/0.5.0). Use the same dashboard
version for the local cache, manifest check and progress messages. When the
saved versions differ, the existing startup path prepares both artifacts
before stopping the old processes and reusing the data directory. The CI
backend image is independently pinned by digest. No CLI release, transport
or event format changes are part of this update.

Run the CLI unit tests, local deployment contracts, CLI and lifecycle black
boxes. Check that a deployment created with the previous pins upgrades,
preserves a recorded session, exposes the filtered summary and chart, then
reuses its cached artifacts. Check the release binaries, npm package and
container digest before merging the CLI update.

## Verification and integration

The [validation record](https://github.com/lexmount/abyss-rs/pull/172) covers the package checks and the
upgrade trial. The local report is in
`task-artifacts/agent-runtime-versions/report.html` in the review workspace.
Eight events recorded on v2.0.2 produced 20 seconds for Codex and 6 seconds
for Claude Code after upgrading a copy of the database. The Codex total
includes an eight-second tool call and excludes an idle hour. Upgrade the
backend before the dashboard to provide the session structure API.

- [abyss-backend design](https://github.com/lexmount/abyss-backend/blob/2c3d3384bbcd9f2cb854322662d0e5e5a94562dd/docs/agent-runtime-versions.md) · [PR #40](https://github.com/lexmount/abyss-backend/pull/40)
- [abyss-dashboard design](https://github.com/lexmount/abyss-dashboard/blob/7931509b0a13a6dbc37d0e0f180520948a9902af/docs/agent-runtime-versions.md) · [PR #44](https://github.com/lexmount/abyss-dashboard/pull/44)
