#!/usr/bin/env bash
# Install the official Linux x86_64 CLI in this matrix job only.
set -euo pipefail
client_dir="${1:?Usage: install_crush.sh EMPTY_CLIENT_DIRECTORY}"
archive=crush_1.1.0_Linux_x86_64
digest=240c0f0635f2817432b57e9decdbb3b55e14fd0716ae51c25b7165993a4233b9
mkdir -m 700 "$client_dir"
curl --fail --silent --show-error --location --retry 3 \
  "https://github.com/charmbracelet/crush/releases/download/v1.1.0/$archive.tar.gz" \
  -o "$client_dir/$archive.tar.gz"
echo "$digest  $client_dir/$archive.tar.gz" | sha256sum --check
tar -xzf "$client_dir/$archive.tar.gz" -C "$client_dir" --strip-components=1 "$archive/crush"
if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "$client_dir" >> "$GITHUB_PATH"
fi
