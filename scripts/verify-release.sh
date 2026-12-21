#!/usr/bin/env bash
# Verifies SHA-256 checksum, macOS notarization/codesign, or Android ARM64 ABI purity
# for official ZWBrowser (指纹浏览器) release packages.
#
# Usage:
#   ./scripts/verify-release.sh <path-to-installer> [expected-sha256]

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <file-path> [expected-sha256]"
  exit 1
fi

FILE_PATH="$1"
EXPECTED_HASH="${2:-}"

if [[ ! -f "$FILE_PATH" ]]; then
  echo "Error: File not found: $FILE_PATH" >&2
  exit 1
fi

if command -v shasum >/dev/null 2>&1; then
  ACTUAL_HASH="$(shasum -a 256 "$FILE_PATH" | awk '{print tolower($1)}')"
elif command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_HASH="$(sha256sum "$FILE_PATH" | awk '{print tolower($1)}')"
else
  echo "Error: Neither shasum nor sha256sum is installed." >&2
  exit 1
fi

echo "============================================================"
echo " ZWBrowser Official Release Integrity Verifier"
echo "============================================================"
echo "File    : $(basename "$FILE_PATH")"
echo "SHA-256 : $ACTUAL_HASH"

if [[ -n "$EXPECTED_HASH" ]]; then
  CLEAN_EXPECTED="$(echo "$EXPECTED_HASH" | tr '[:upper:]' '[:lower:]' | xargs)"
  if [[ "$ACTUAL_HASH" == "$CLEAN_EXPECTED" ]]; then
    echo "Hash    : PASSED (Matches official SHA-256)"
  else
    echo "Hash    : FAILED! Expected $CLEAN_EXPECTED" >&2
    exit 2
  fi
fi

# Android APK architecture verification (official ZWBrowser APKs ship clean arm64-v8a only)
if [[ "$FILE_PATH" == *.apk ]] && command -v unzip >/dev/null 2>&1; then
  ABIS="$(unzip -Z1 "$FILE_PATH" 'lib/*' 2>/dev/null | cut -d/ -f2 | sort -u | tr '\n' ' ' | xargs)"
  echo "APK ABI : ${ABIS:-none}"
  if [[ "$ABIS" == "arm64-v8a" ]]; then
    echo "ABI     : PASSED (Pure arm64-v8a official build)"
  else
    echo "ABI     : WARNING - Unexpected ABI directories found ($ABIS)" >&2
  fi
fi

# macOS DMG / APP signature verification
if [[ "$(uname -s)" == "Darwin" ]] && [[ "$FILE_PATH" == *.dmg || "$FILE_PATH" == *.pkg ]]; then
  echo "Checking macOS Gatekeeper / Notarization..."
  spctl -a -t open --context context:primary-signature -v "$FILE_PATH"
fi

echo "============================================================"
