#!/usr/bin/env bash
# Installs talosctl, of the version of Talos in go.mod, on a GitHub runner.
set -euo pipefail

version=$(go -C "$(dirname "$0")/.." list -m -f '{{.Version}}' github.com/siderolabs/talos/pkg/machinery)
dir="${RUNNER_TEMP:?}/talosctl"
mkdir -p "$dir"
base="https://github.com/siderolabs/talos/releases/download/${version:?}"
curl -fsSL "$base/talosctl-linux-amd64" -o "$dir/talosctl-linux-amd64"
curl -fsSL "$base/sha256sum.txt" -o "$dir/sha256sum.txt"
(cd "$dir" && grep ' \*\?talosctl-linux-amd64$' sha256sum.txt | sha256sum --check -)
install -m 0755 "$dir/talosctl-linux-amd64" "$dir/talosctl"
echo "$dir" >> "${GITHUB_PATH:?}"
