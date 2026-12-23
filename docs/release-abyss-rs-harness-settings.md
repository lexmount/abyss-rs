# Endpoint 3.5.0 and built-in CLI harnesses

Endpoint 3.4.0 includes Crush, Grok Build, Kiro CLI and Kimi Code. The
[changes through b682cf1](https://github.com/lexmount/abyss-rs/compare/v3.4.0...b682cf150fb99e67ea3993657ba299068ec5f1e7)
add Cline, Continue, Freebuff, GitHub Copilot, Goose, Factory Droid, Kilo Code
and MiMo Code. A host that downloads release binaries needs a new endpoint
version before it can offer all twelve choices.

## Release contract

Use a minor version for the added detectors. Advance the Rust workspace,
its internal dependency requirements, the lockfile and both SDK manifests
together. This keeps the SDK major and minor versions aligned with the broker.
The crate dry run flagged the locked `pin-project-lite` 0.2.17 as yanked.
Update only that external lockfile entry to 0.2.19 so consumers building
with `--locked` receive an available patch release.
The macOS NetBird helper reads the same workspace version at build time.
The endpoint tag triggers the binary and crates.io workflows. SDK publication
has a separate lifecycle.

The [built-in identifiers](../crates/abyss-agent-hook/src/harness/id.rs)
are the keys in `hooks.harness_usage.config.harnesses` and the names reported
on events. A host can change the `enabled` flag on one entry while retaining
other entries, content overrides and any existing custom matchers. Provider
selection and TLS policy still determine which requests reach the hook.
This release changes no detector code, policy defaults or wire format.
It requires no configuration migration.

## Verification and rollout

The [default policy test](../crates/abyss-broker-config/tests/file_defaults.rs)
checks each stable ID against its enum and the shipped policy. Run the workspace
and SDK suites, the real broker configuration and explicit proxy tests, and the
[crate dry run](crates-io-release.md). Build and smoke-test both macOS
[CLI variants](cli-release.md). Exercise the packaged broker with an older
policy, change one harness at a time and verify the saved settings after restart.

Review the [binary builds](https://github.com/lexmount/abyss-rs/actions/workflows/cli-release.yml)
and [crate validation](https://github.com/lexmount/abyss-rs/actions/workflows/crates-io.yml)
for the proposed commit. After approval and successful checks, merge and
rehearse the release on the merged revision before tagging it as `v3.5.0`.
Verify the published archives against the tag revision, checksums and payload
manifests, and confirm that `abyss-mitm` 3.5.0 is available from crates.io.
Only then should downstream hosts pin those artifacts and test their settings
and installers. A local rehearsal archive cannot stand in for a published pin.
