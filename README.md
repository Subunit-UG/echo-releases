# Echo — Releases

Offizielle Download- und Auto-Update-Distribution für **Echo** (Subunit).

Dieses Repository enthält kompilierte Installer und das Updater-Manifest
(`latest.json`). Der Quellcode ist proprietär und nicht Teil dieses Repositories.

**Downloads:** [Releases](../../releases/latest) — macOS (Apple Silicon), Windows x64, Windows ARM64, Linux x86_64.

**Auto-Update-Feed:** `https://github.com/Subunit-UG/echo-releases/releases/latest/download/latest.json`

Das Repository liegt seit dem 30.10.2026 in der Organisation `Subunit-UG` (vorher Benutzerkonto
`subunit-ai`). Bereits installierte Apps fragen noch die alte Adresse
`https://github.com/subunit-ai/echo-releases/releases/latest/download/latest.json` ab; GitHub leitet
sie auf dieses Repository weiter.

Echo-Releases enthalten ausschließlich die Diktat-Engine (`local-whisper` bzw.
`local-whisper-gpu`). Meeting-Aufzeichnung, Diarisierung und Voiceprints gehören
zum eigenständigen SCAI-Meet-Plugin und sind kein Echo-Releasebestandteil mehr.

Automatische Poller bauen ausschließlich suffixlose Stable-Tags wie `v0.5.166`;
dieser Kanal veröffentlicht weiterhin atomar als normalen GitHub-`Latest` und
speist Echos Standard-Updater.

Manuelle Builds, Poller und externe Dispatches teilen ein workflowweites
Release-Schloss. Überschneiden sich zwei Trigger, wartet der spätere Lauf bis zum
vollständigen Publish und wird anschließend zum No-op; Assets und Publish-Job
können dadurch nie parallel auf denselben Draft zugreifen.

Ein signierter Testkandidat kann ausschließlich manuell mit `release_mode=draft_rc`
und einem exakt passenden Tag wie `v0.5.166-rc.1` gebaut werden. Er bleibt als
nicht öffentlich gelisteter GitHub-Draft mit gesetztem Prerelease-Merkmal bestehen
und wird niemals `Latest`. Dadurch kann er von einem Maintainer geprüft und manuell
installiert werden, ohne reguläre Echo-Installationen zu aktualisieren.

Vor jedem Publish beziehungsweise RC-Abschluss verifiziert der Workflow die vier
Updater-Artefakte und ihre vier `.sig`-Dateien kryptografisch gegen den Public Key
der exakt gebauten Echo-Quelle. IDs und SHA-256-Werte aller acht Dateien werden bis
zur finalen Publish-Entscheidung gebunden. Ab Version 1.0 einschließlich Release
Candidates kommt die native Plattform-Trust-Prüfung für macOS und Windows hinzu.
Die öffentlichen Signer-Identitäten, Prüfungen und noch fehlenden externen
Voraussetzungen stehen in [`docs/PLATFORM-TRUST.md`](docs/PLATFORM-TRUST.md).

© Subunit. Alle Rechte vorbehalten.

### Held Stable acceptance build (same-byte promotion)

A manual `build.yml` run with `release_mode=draft_stable` takes an **exact private
source commit SHA** and an explicit suffixless `release_tag`, for example
`v0.6.11`. Do not create that tag in the private source repository beforehand.
All app versions must already match the label. The existing four-platform build,
updater signatures and version-dependent native trust gates still apply. The
result remains `draft=true`, `prerelease=false`; GitHub Latest stays unchanged.
For 0.x, this means verified updater signatures, **not** a claim of Apple
notarization or Windows Authenticode.

The fresh draft receives an `ECHO_HELD_STABLE_V1` marker before any build. Its
assets cannot be rebuilt through another build run; both the poller and normal
stable mode refuse to publish it. A failed held build stays held for review.
The marker is followed by `ECHO_RESERVED_BY_RUN=<run id>`. If that run finished
without uploading anything (for example, it was cancelled before the signing
environment was approved), a new `draft_stable` run for the same label takes
over the empty draft and records itself as owner. Sign jobs upload only into a
draft that their own run owns.
The private tag poller does not discover tags created in this public repository.

After all build and sign jobs succeed, record the numeric draft ID, exact source SHA and
independently read back the SHA-256 of `held-stable-receipt.json`. This receipt
pins the build run/attempt, workflow revision, complete asset IDs/sizes/hashes,
source and updater public key. Native device acceptance must use those exact
held binaries. Promotion then runs `promote-stable.yml` twice with those pins and
the same version label, once per `stage`:

1. `stage: prerelease` starts only from the held draft. It independently checks
   the completed canonical four-platform build, all asset bytes, IDs, manifest
   and four cryptographic signatures, and repeats the native trust gates (macOS
   always, Windows for v1+). It publishes the same files as a prerelease that is
   not Latest (`draft=false`, `prerelease=true`, `make_latest=false`), so no
   update reaches users, and then runs `store-attestation.yml`.
2. `stage: stable` (**only after explicit release approval**) starts only from
   exactly that prerelease. Its publish job waits for an approval in the
   protected `release-signing` environment. It repeats every check above. Besides the sealed
   receipt inventory, which must be unchanged by ID, size and hash, the release
   must contain exactly the attestation assets: `attest-macos-<v>.json`,
   `attest-windows-<v>.json`, each with `.sig`, and `echo_<v>_aarch64.dmg.sig`.
   Any other added or missing file is refused. It downloads these assets,
   checks every signature with minisign against the updater key whose hash the
   receipt records (the DMG signature over the receipt-verified DMG bytes), and
   requires each attestation to name exactly the receipt sizes and hashes of
   the native assets it covers. It then sets
   `prerelease=false` and `make_latest=true` and reads Latest back.

Neither stage rebuilds, replaces or uploads release assets. Create the matching
private source tag only after the stable readback succeeds; the poller will then
see the existing release and do nothing.

### Store attestations

The Store-Importer uses signed attestations for macOS and Windows downloads.
After the prerelease stage, `store-attestation.yml` verifies every native asset
and attaches an `attest-<platform>-<version>.json` and its `.sig` for each
platform that passes. It also attaches a verified Tauri updater `.sig` for each
DMG covered by the macOS attestation. A failed platform verification fails the
workflow.

For an existing release, open **Actions → Store attestation → Run workflow**
and enter its tag (for example `v0.6.115`). Enable `ersetzen` only to replace
attestation assets and DMG signatures for the platforms that pass. Signing uses
the protected signing environment. When rotating the updater key, keep the public
key in `scripts/store-attestation-tauri.conf.json` in sync with `tauri.conf.json`.

### Restore an earlier Latest

`restore-latest.yml` marks an earlier published stable release as GitHub
Latest again. Open **Actions → Restore earlier Latest → Run workflow** and enter
`release_tag` (the earlier suffixless `vX.Y.Z`) and `current_latest` (the tag
that is Latest right now). The run needs an approval in the protected
`release-signing` environment and shares the release lock with `build.yml` and
`promote-stable.yml`.

Before it writes anything, the workflow checks that both inputs are suffixless
`vX.Y.Z` labels and differ, that `current_latest` is still Latest, that the
target is a published release that is neither a draft nor a prerelease, that it
is older than `current_latest` (each version part compared as a number), and that
it carries exactly one `latest.json` naming its own version. Any failed check
stops the run without changes. It then sets only `make_latest` on the target and
reads Latest back. Nothing is built, deleted, uploaded or otherwise edited. The
update feed (`releases/latest/download/latest.json`) then serves the target's
manifest; the next Stable publication becomes Latest again as usual.

### Building and signing are separate jobs

The `build` job of `build.yml` compiles the private source without signing keys,
OIDC or write access. The `sign` job starts on fresh runners after all four
platforms are built and the `release-signing` environment is approved. It never
sees the source and bundles only a fixed list of handed-over files. Setup, key
rotation and limits: [`docs/SIGNING.md`](docs/SIGNING.md).

### Source commits must be on `main`

`build.yml` builds only source commits that are part of the source repository's
`main` (`scripts/require-source-on-main.sh`). This applies to exact SHAs, tags
and the poller. A commit from any other line fails before the build starts.

### Pull request approval

Changes to `main` need the checks "Volle Testsuite" and "Automatische Freigabe"
plus one approving review. `auto-freigabe.yml` runs from `main` on
`workflow_run` (after each pull request workflow) and on gate comments. It
creates the check "Automatische Freigabe" on the pull request head and approves
only when every check at that exact head is green. Changes under `.github/` or
`scripts/` also need a comment line `Gate-Urteil: GO <head SHA>`. Only an
approval ends that check with `success`; every other outcome ends it with
`failure`. No workflow in this repository uses `pull_request_target`.
