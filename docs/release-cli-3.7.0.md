# Abyss endpoint 3.7.0

After [3.6.0](https://github.com/lexmount/abyss-rs/releases/tag/v3.6.0),
[#173](https://github.com/lexmount/abyss-rs/pull/173) addressed large Codex
follow-ups and [#175](https://github.com/lexmount/abyss-rs/pull/175) added
[provider-specific request budgets](provider-request-limits.md) and a negotiated
request stream. This minor release ships those capabilities together.

## Compatibility and order

Set the workspace packages, internal version requirements, lockfile and SDK
manifests to 3.7.0. Keep the third-party dependency graph and protocol version
unchanged. Publish the endpoint binaries and Rust crates from the same
commit. Install the broker first, then the routing worker and inspectors.
Old inspectors retain their negotiated frame limits. A policy can still
block a request. The provider decides whether a model accepts the input.

Python and TypeScript package publication uses separate workflows. Consumers
pinning binary archives should verify the published revision and digests
before upgrading libraries to the matching registry versions.

## Verification

Check the workspace, SDKs and [crate publication plan](crates-io-release.md)
against the proposed tag. Test [release assembly](cli-release.md) on all three
platforms. Check that each archive at
[the versioned release](https://github.com/lexmount/abyss-rs/releases/tag/v3.7.0)
has the expected revision, version and payload checksums. Verify registry
availability and stage an installation in isolation. Use the original tag
workflow for retries. Never replace the published tag.
