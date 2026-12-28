# Local deployment with Agent runtime metrics

Update the two artifacts installed by `abyss deploy-local`. The former pair
(backend v2.0.2 and dashboard 0.4.1) does not include the runtime summary,
the platform filter or the comparison chart.

The CLI downloads the SQLite+FTS backend v3.0.0, verifies SHA256SUMS, and
installs the exact dashboard npm package 0.5.0. Use the same dashboard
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

## Related designs

- [abyss-backend](https://github.com/lexmount/abyss-backend/blob/task/agent-runtime-versions/docs/agent-runtime-versions.md)
- [abyss-dashboard](https://github.com/lexmount/abyss-dashboard/blob/task/agent-runtime-versions/docs/agent-runtime-versions.md)
