#!/usr/bin/env bash
set -euo pipefail

# Signs macOS binaries (`oskit` and/or `oskit-qemu-*`) with Apple Virtualization.framework
# and Hypervisor.framework entitlements required on darwin-arm64 / darwin-amd64.

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "sign_macos_vz.sh: not running on Darwin, skipping codesign." >&2
  exit 0
fi

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <binary> [<binary> ...]" >&2
  exit 1
fi

ENT_PLIST="$(mktemp "${TMPDIR:-/tmp}/oskit-vz-entitlements.XXXXXX.plist")"
trap 'rm -f "$ENT_PLIST"' EXIT

cat >"$ENT_PLIST" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.virtualization</key>
    <true/>
    <key>com.apple.security.hypervisor</key>
    <true/>
    <key>com.apple.security.cs.allow-jit</key>
    <true/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <true/>
</dict>
</plist>
PLIST

for bin in "$@"; do
  if [[ -f "$bin" ]]; then
    codesign --force --sign - --entitlements "$ENT_PLIST" "$bin"
    echo "Signed $bin with Virtualization + Hypervisor entitlements."
  fi
done
