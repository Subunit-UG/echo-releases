#!/usr/bin/env bash
# Replays the way of a release from the build job to the signed files on this
# runner, with synthetic programs and throwaway keys: check, pack, seal, open,
# unpack, bundle, list. No credentials, no private code, nothing is uploaded.
# Needs the locked CLI in scripts/signing/node_modules.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
work=$(mktemp -d "$RUNNER_TEMP/signing-rehearsal.XXXXXX")
cd "$work"
version=0.6.96
platform=$(printf '%s' "$RUNNER_OS" | tr '[:upper:]' '[:lower:]')
cli=$repo/scripts/signing/node_modules/@tauri-apps/cli/tauri.js

# A copy of the scripts, because the throwaway public key must not touch the checkout.
mkdir -p scripts/signing
cp "$repo"/scripts/{release-handover.py,release-handover.mjs,signed-release.sh,run-confidential.sh} scripts/
find "$repo/scripts/signing" -maxdepth 1 -type f -exec cp {} scripts/signing/ \;
node -e '
  const { generateKeyPairSync } = require("node:crypto"), { writeFileSync } = require("node:fs");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const pem = publicKey.export({ type: "spki", format: "pem" });
  writeFileSync("scripts/signing/handover-public-key.b64", Buffer.from(pem).toString("base64") + "\n");
  writeFileSync("handover.pem", privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });'
# The leading slash proves that Git Bash hands the password over unchanged.
MSYS2_ARG_CONV_EXCL='--password=' node "$cli" signer generate --ci --password=/rehearsal -w updater.key > /dev/null

python "$repo/tests/fixtures/signing-handover/make_source.py" source "$version"
case "$platform" in
  macos) echo 'int main(void) { return 0; }' | cc -arch arm64 -x c - -o source/src-tauri/target/aarch64-apple-darwin/release/echo ;;
  windows) cp "$(cygpath "$SYSTEMROOT")/System32/where.exe" source/src-tauri/target/release/echo.exe ;;
esac

echo "== build job"
python scripts/release-handover.py check --source source --tag "v$version"
python scripts/release-handover.py pack --source source --platform "$platform" --tag "v$version" --output unsigned.zip
digest=$(node scripts/release-handover.mjs seal unsigned.zip unsigned.sealed)
rm -r source unsigned.zip

echo "== sign job"
export MSYS2_ENV_CONV_EXCL="TAURI_SIGNING_;RELEASE_HANDOVER_"
HANDOVER_SHA256=$digest RELEASE_HANDOVER_PRIVATE_KEY=$(cat handover.pem) \
  node scripts/release-handover.mjs open unsigned.sealed unsigned.zip
mkdir workspace
python scripts/release-handover.py unpack --input unsigned.zip --platform "$platform" --tag "v$version" --destination workspace
cd workspace
TAURI_SIGNING_PRIVATE_KEY=$(cat ../updater.key)
export TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PASSWORD=/rehearsal
if [ "$platform" = macos ]; then export APPLE_SIGNING_IDENTITY=-; fi # ad-hoc signature
bash ../scripts/signed-release.sh bundle "$cli"
bash ../scripts/signed-release.sh files "$version"

if [ "$platform" = macos ]; then
  app=src-tauri/target/aarch64-apple-darwin/release/bundle/macos/echo.app
  codesign --verify --deep --strict "$app"
  entitlements=$(codesign --display --entitlements - --xml "$app" 2>/dev/null)
  [[ "$entitlements" == *com.apple.security.device.audio-input* ]] || { echo "::error::entitlement missing"; exit 1; }
  python "$repo/scripts/verify-macos-app-icon.py" src-tauri/tauri.conf.json "$app"
  [ "$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")" = "$version" ]
  [ "$(plutil -extract CFBundleURLTypes.0.CFBundleURLSchemes.0 raw "$app/Contents/Info.plist")" = subunit-echo ]
fi
echo "PASS signing rehearsal on $RUNNER_OS-$RUNNER_ARCH"
