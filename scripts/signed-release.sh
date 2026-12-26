#!/usr/bin/env bash
# Signing job: bundle the handed-over build with the pinned Tauri CLI, list the
# signed release files, and upload them into the reserved draft. Runs in the
# workspace that release-handover.py rebuilt. No private code runs here.
#
#   signed-release.sh bundle <path to tauri.js> [further "tauri bundle" arguments]
#   signed-release.sh files <version>
#   signed-release.sh upload <owner/repo> <release id> <version>
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
fail() { echo "::error::$1" >&2; exit 1; }
release=src-tauri/target/release
mac_release=src-tauri/target/aarch64-apple-darwin/release

bundle() {
  local cli=$1; shift
  case "$RUNNER_OS" in
    Linux)
      # The AppImage is complete; it only carries the updater signature.
      node "$cli" signer sign "$(find "$release/bundle/appimage" -name '*.AppImage' -type f)" ;;
    Windows) node "$cli" bundle --ci --bundles nsis "$@" ;;
    # tauri-action sets this variable too: the DMG window layout needs Finder,
    # which Tauri skips when CI=true.
    macOS) TAURI_BUNDLER_DMG_IGNORE_CI=true node "$cli" bundle --ci --target aarch64-apple-darwin --bundles app,dmg "$@" ;;
    *) fail "unsupported runner" ;;
  esac
}

# One line per release file: asset name, tab, path. Every file must exist.
files() {
  local version=$1
  case "$RUNNER_OS-$RUNNER_ARCH" in
    Linux-X64) signed "echo_${version}_amd64.AppImage" "$release/bundle/appimage/echo_${version}_amd64.AppImage" ;;
    Windows-X64) signed "echo_${version}_x64-setup.exe" "$release/bundle/nsis/echo_${version}_x64-setup.exe" ;;
    Windows-ARM64) signed "echo_${version}_arm64-setup.exe" "$release/bundle/nsis/echo_${version}_arm64-setup.exe" ;;
    macOS-ARM64)
      signed echo_aarch64.app.tar.gz "$mac_release/bundle/macos/echo.app.tar.gz"
      file "echo_${version}_aarch64.dmg" "$mac_release/bundle/dmg/echo_${version}_aarch64.dmg"
      ;;
    *) fail "unsupported runner" ;;
  esac
}
file() {
  { [ -f "$2" ] && [ -s "$2" ] && [ ! -L "$2" ]; } || fail "signed release file missing: $1"
  printf '%s\t%s\n' "$1" "$2"
}
signed() { file "$1" "$2"; file "$1.sig" "$2.sig"; }

upload() {
  local repo=$1 release_id=$2 version=$3 list assets name path ids
  [[ "$release_id" =~ ^[1-9][0-9]*$ ]] || fail "invalid release id"
  # Complete list first: a missing file stops the job before the first upload.
  list=$(files "$version")
  assets=$(gh api "repos/$repo/releases/$release_id/assets?per_page=100" --jq '.[] | "\(.name)\t\(.id)"')
  while IFS=$'\t' read -r name path; do
    # Only a rerun of this job finds its own earlier upload here.
    ids=$(awk -F '\t' -v name="$name" '$1 == name { print $2 }' <<<"$assets")
    [[ "$ids" =~ ^[0-9]*$ ]] || fail "duplicate asset $name in the reserved draft"
    [ -z "$ids" ] || gh api -X DELETE "repos/$repo/releases/assets/$ids" > /dev/null
    python "$here/upload-release-asset.py" "$repo" "$release_id" "$name" "$path" > /dev/null
    echo "uploaded $name"
  done <<<"$list"
}

command=${1:-}
case "$command:$#" in
  bundle:[2-9] | files:2 | upload:4) shift; "$command" "$@" ;;
  *) echo "usage: signed-release.sh bundle|files|upload ..." >&2; exit 64 ;;
esac
