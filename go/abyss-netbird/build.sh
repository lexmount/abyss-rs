#!/usr/bin/env bash
# Build in an isolated copy so the official module's checksums and replacements
# apply to the SDK and to this helper. Never edit the user's Go cache.
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
archive="$work/sdk.tar.gz"
if [[ -n "${NETBIRD_SDK_ARCHIVE:-}" ]]; then
  cp -- "$NETBIRD_SDK_ARCHIVE" "$archive"
else
  curl -fsSL --retry 3 https://codeload.github.com/netbirdio/netbird/tar.gz/refs/tags/v0.85.2 -o "$archive"
fi
echo "fb661f07545b665e54d50e1f970b3bafa2162f67c0e820f928117b9a28028ff6  $archive" | shasum -a 256 -c -
tar -xzf "$archive" -C "$work"
sdk="$work/netbird-0.85.2"
(cd "$sdk" && git apply "$src/sdk.patch")
mkdir "$sdk/abyss"
cp "$sdk/LICENSE" "$src"/*.go "$sdk/abyss/"
export GOWORK=off
version="$(awk -F'"' '/^version = / { print $2; exit }' "$src/../../Cargo.toml")"
case "${1:?supply build, test or lab}" in
  test)
    gofmt -l "$src"/*.go | awk '{print; bad=1} END {exit bad}'
    go -C "$sdk" vet -mod=readonly ./abyss
    go -C "$sdk" test -mod=readonly -race ./abyss
    ;;
  build|lab)
    out="$(cd "$(dirname "${2:?output path required}")" && pwd)/$(basename "$2")"
    flags="-s -w -X github.com/netbirdio/netbird/version.version=0.85.2 -X main.endpointVersion=$version"
    if [[ "$1" == lab ]]; then
      cp "$src/lab/loopback.go" "$sdk/abyss/"
    fi
    go -C "$sdk" build -mod=readonly -trimpath -buildvcs=false -ldflags="$flags" -o "$out" ./abyss
    ;;
  *) exit 2 ;;
esac
