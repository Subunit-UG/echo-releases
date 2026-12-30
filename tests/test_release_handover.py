"""Private code is compiled without signing authority; signing never sees private code."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
BUILD = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
CONTRACT = (ROOT / ".github/workflows/release-contract.yml").read_text(encoding="utf-8")
SIGNING = ROOT / "scripts/signing"
HANDOVER = ROOT / "scripts/release-handover.py"
SEALER = ROOT / "scripts/release-handover.mjs"
SIGNED_RELEASE = ROOT / "scripts/signed-release.sh"
TAG, VERSION = "v0.6.96", "0.6.96"

SPEC = importlib.util.spec_from_file_location("make_source", ROOT / "tests/fixtures/signing-handover/make_source.py")
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)

# Everything the job that runs private code may read.
BUILD_SECRETS = {"SOURCE_HANDOVER_PRIVATE_KEY", "ECHO_SENTRY_DSN", "VITE_SENTRY_DSN"}


def job(workflow: str, name: str) -> str:
    match = re.search(rf"(?ms)^  {name}:\n.*?(?=^  (?:#|[a-z_-]+:\n)|\Z)", workflow)
    if match is None:
        raise AssertionError(f"job missing: {name}")
    return "\n".join(line for line in match.group(0).splitlines() if not line.lstrip().startswith("#")) + "\n"


def steps(block: str) -> list[str]:
    return re.findall(r"(?ms)^      - .*?(?=^      - |\Z)", block)


# Environments that only open read access to the source. Every other environment belongs to the sign job.
READ_ENVIRONMENTS = {"prepare": ["source-read"], "build": ["source-use-echo-app"], "verify_updater_trust": ["source-use-echo-app"]}


def environments(block: str) -> list[str]:
    """Every environment of a job; an unknown spelling is returned as it is and therefore never matches."""
    plain = "    environment:\n      name: "
    return [block[m.end():].split("\n", 1)[0] if m.group(0) == plain else m.group(0) for m in re.finditer(plain + r"|(?m:^\s+environment:.*$)", block)]


def authority_errors(workflow: str) -> list[str]:
    errors = []
    build, sign = job(workflow, "build"), job(workflow, "sign")
    for block in re.findall(r"(?ms)^  [a-z_]+:\n.*?(?=^  [a-z_]+:\n|\Z)", workflow.split("\njobs:\n", 1)[1]):
        name = block.split(":", 1)[0].strip()
        if "confidential-tauri" in block and name != "build":
            errors.append(f"{name}: compiles the private source")
        signing = re.search(r"secrets\.(?:APPLE_|TAURI_SIGNING_|AZURE_|RELEASE_HANDOVER_)", block)
        if name != "sign" and (signing or environments(block) != READ_ENVIRONMENTS.get(name, []) or "id-token" in block):
            errors.append(f"{name}: holds signing authority")

    if set(re.findall(r"secrets\.([A-Za-z0-9_]+)", build)) != BUILD_SECRETS:
        errors.append("build: unexpected secrets")
    if "github.token" in build or "secrets[" in build or "toJSON(secrets" in build:
        errors.append("build: reads a token or the whole secret set")
    if re.findall(r"(?m)^    permissions:\n((?:^      .*\n)+)", build) != ["      contents: read\n"]:
        errors.append("build: more than read access to this repository")
    if re.search(r"(?m)^\s+(?:releaseId|tagName|releaseName|uploadPlainBinary):", build):
        errors.append("build: can address a release")

    if "SOURCE_REPO" in sign or "DEPLOY_KEY" in sign or "_release-tauri" in sign:
        errors.append("sign: checks out private or build-only code")
    if re.findall(r"uses: actions/checkout@", sign) != ["uses: actions/checkout@"]:
        errors.append("sign: expected only the checkout of this repository")
    if re.search(r"(?m)^\s+(?:cache|cache-dependency-path):|actions/cache|package-manager-cache: true", sign) \
            or sign.count("package-manager-cache: false") != sign.count("uses: actions/setup-node@"):
        errors.append("sign: restores a cache that the build job can write")
    installs = re.findall(r"npm (?:ci|install|i)\b.*", sign)
    if installs != ["npm ci --ignore-scripts --no-audit --no-fund"]:
        errors.append("sign: only the locked Tauri CLI may be installed, without scripts")
    if not re.search(r"\n    needs: \[prepare, reserve, build\]\n    if: needs\.prepare\.outputs\.should_build == 'true'\n", sign):
        errors.append("sign: does not wait for the complete build")

    opened = [step for step in steps(sign) if "secrets.RELEASE_HANDOVER_PRIVATE_KEY" in step]
    if len(opened) != 1 or "HANDOVER_SHA256: ${{ needs.build.outputs[" not in opened[0]:
        errors.append("sign: the handover is not bound to the digest of the build job")
    unpacked = [step for step in steps(sign) if "release-handover.py unpack" in step]
    if len(unpacked) != 1 or "secrets." in unpacked[0]:
        errors.append("sign: the archive is unpacked next to a secret")
    order = ["release-handover.mjs open", "release-handover.py unpack", "secrets.APPLE_CERTIFICATE }}",
             "signed-release.sh bundle", "xcrun stapler staple", "signed-release.sh upload"]
    places = [sign.find(marker) for marker in order]
    if -1 in places or places != sorted(places):
        errors.append("sign: steps are missing or out of order")
    for name in ("verify_updater_trust", "verify_macos_platform_trust", "verify_windows_platform_trust",
                 "platform_trust", "publish"):
        if not re.search(r"\n    needs: \[prepare, reserve, sign[,\]]", job(workflow, name)):
            errors.append(f"{name}: does not wait for the signed files")
    return errors


class AuthorityBoundary(unittest.TestCase):
    def test_build_and_signing_are_separate(self) -> None:
        self.assertEqual(authority_errors(BUILD), [])

    def test_each_weakened_boundary_is_detected(self) -> None:
        def replaced(old: str, new: str) -> str:
            self.assertIn(old, BUILD)
            return BUILD.replace(old, new, 1)

        build_head = "    permissions:\n      contents: read\n    outputs:"
        compile_env = "          VITE_SENTRY_DSN: ${{ secrets.VITE_SENTRY_DSN }}\n        with:\n"
        sign_npm = "npm ci --ignore-scripts --no-audit --no-fund"
        mutations = {
            "protected environment in the build job": replaced(build_head, "    environment: release-signing\n" + build_head),
            "app key in the build job": replaced(compile_env, compile_env.replace(
                "        with:\n", "          KEY: ${{ secrets.CI_READ_APP_PRIVATE_KEY }}\n        with:\n")),
            "issuing environment in the build job": replaced("      name: source-use-echo-app\n", "      name: source-read\n"),
            "write access in the build job": replaced(build_head, build_head.replace("read", "write")),
            "OIDC in the build job": replaced(build_head, build_head.replace("read\n", "read\n      id-token: write\n")),
            "default permissions in the build job": replaced(build_head, "    outputs:"),
            "updater key in the build job": replaced(compile_env, compile_env.replace(
                "        with:\n", "          KEY: ${{ secrets.TAURI_SIGNING_PRIVATE_KEY }}\n        with:\n")),
            "token in the build job": replaced(compile_env, compile_env.replace(
                "        with:\n", "          GITHUB_TOKEN: ${{ github.token }}\n        with:\n")),
            "upload from the build job": replaced(compile_env, compile_env + "          releaseId: 1\n"),
            "private source in the sign job": replaced(
                "      - name: Select the build job's Xcode\n",
                '      - run: git clone "https://github.com/$SOURCE_REPO.git" .\n      - name: Select the build job\'s Xcode\n'),
            "install scripts in the sign job": replaced(sign_npm, sign_npm.replace(" --ignore-scripts", "")),
            "cache in the sign job": replaced("package-manager-cache: false", "cache: npm"),
            "digest from the artifact itself": replaced("HANDOVER_SHA256: ${{ needs.build.outputs[", "HANDOVER_SHA256: ${{ steps.x.outputs["),
            "secret next to the archive": replaced(
                "      - name: Rebuild the bundle workspace\n        shell: bash\n",
                "      - name: Rebuild the bundle workspace\n        shell: bash\n        env:\n"
                "          KEY: ${{ secrets.TAURI_SIGNING_PRIVATE_KEY }}\n"),
            "signing without the complete build": replaced("needs: [prepare, reserve, build]", "needs: [prepare, reserve]"),
            "publishing without the sign job": replaced(
                "needs: [prepare, reserve, sign, verify_updater_trust, platform_trust]",
                "needs: [prepare, reserve, build, verify_updater_trust, platform_trust]"),
        }
        for label, mutated in mutations.items():
            with self.subTest(label=label):
                self.assertNotEqual(authority_errors(mutated), [])

    def test_every_build_row_has_its_own_digest_and_artifact(self) -> None:
        build, sign = job(BUILD, "build"), job(BUILD, "sign")
        rows = {"Linux-X64", "Windows-X64", "Windows-ARM64", "macOS-ARM64"}
        outputs = re.findall(r"(?m)^      (\S+): \$\{\{ steps\.handover\.outputs\.(\S+) \}\}$", build)
        self.assertEqual({(row, row) for row in rows}, set(outputs))
        self.assertIn('echo "$RUNNER_OS-$RUNNER_ARCH=$digest" >> "$GITHUB_OUTPUT"', build)
        self.assertIn("needs.build.outputs[format('{0}-{1}', runner.os, runner.arch)]", sign)
        self.assertEqual(BUILD.count("name: handover-${{ runner.os }}-${{ runner.arch }}\n"), 2)
        hosts = re.findall(r"(?m)^          - platform: (\S+)$", build)
        self.assertEqual(re.search(r"(?m)^        platform: \[(.*)\]$", sign).group(1).split(", "), hosts)

    def test_only_the_encrypted_file_is_uploaded(self) -> None:
        uploads = [step for step in steps(BUILD) if "actions/upload-artifact@" in step]
        self.assertEqual(len(uploads), 1)
        self.assertIn("path: ${{ runner.temp }}/handover/unsigned.sealed\n", uploads[0])
        self.assertIn("if-no-files-found: error\n", uploads[0])

    def test_key_is_checked_before_a_draft_is_reserved(self) -> None:
        prepare = job(BUILD, "prepare")
        self.assertIn("run: node scripts/release-handover.mjs check-key\n", prepare)

    def test_changes_trigger_the_contract(self) -> None:
        for path in ("scripts/release-handover.py", "scripts/release-handover.mjs", "scripts/signed-release.sh",
                     "scripts/signing/**", "tests/test_release_handover.py", "tests/fixtures/signing-handover/**"):
            self.assertEqual(CONTRACT.count(f'"{path}"'), 2, path)

    def test_rehearsal_runs_on_every_release_runner_without_credentials(self) -> None:
        rehearsal = job(CONTRACT, "signing-rehearsal")
        self.assertIn("platform: [ubuntu-24.04, macos-15, windows-latest, windows-11-arm]", rehearsal)
        self.assertIn("bash tests/fixtures/signing-handover/rehearse.sh", rehearsal)
        self.assertNotRegex(rehearsal, r"secrets\.|environment:|: write|SOURCE_REPO")


class SourceCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        fixture.make_source(self.source, VERSION)
        self.tauri = self.source / "src-tauri"

    def run_handover(self, command: str, *args: object, tag: str = TAG) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(HANDOVER), command, "--tag", tag, *map(str, args)],
                              capture_output=True, text=True, check=False)

    def change(self, path: str, action) -> None:
        file = self.tauri / path
        value = json.loads(file.read_text(encoding="utf-8")) if file.exists() else {}
        action(value)
        file.write_text(json.dumps(value), encoding="utf-8")

    def pack(self, platform: str, name: str = "unsigned.zip") -> Path:
        output = self.root / name
        result = self.run_handover("pack", "--source", self.source, "--platform", platform, "--output", output)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return output

    def unpack(self, archive: Path, platform: str, name: str = "workspace") -> tuple[subprocess.CompletedProcess[str], Path]:
        workspace = self.root / name
        workspace.mkdir()
        return self.run_handover("unpack", "--input", archive, "--platform", platform, "--destination", workspace), workspace


class BundleSettings(SourceCase):
    def check(self) -> subprocess.CompletedProcess[str]:
        return self.run_handover("check", "--source", self.source)

    def test_matching_source_is_accepted(self) -> None:
        result = self.check()
        self.assertEqual((result.returncode, result.stdout), (0, "PASS release handover check\n"), result.stderr)

    def test_platform_file_is_merged_before_the_comparison(self) -> None:
        self.change("tauri.windows.conf.json", lambda c: c.update(bundle={"windows": {"nsis": {"installMode": "both"}}}))
        self.assertIn("bundle.windows.nsis", self.check().stdout)
        self.change("tauri.windows.conf.json", lambda c: c.update(bundle={"windows": {"nsis": None}}, app={"windows": []}))
        self.assertEqual(self.check().returncode, 0)

    def test_every_setting_the_sign_job_would_drop_is_named_without_its_value(self) -> None:
        secret = "PRIVATE-VALUE-7f3a"
        cases = {
            "productName": lambda c: c.update(productName=secret),
            "identifier": lambda c: c.update(identifier=secret),
            "mainBinaryName": lambda c: c.update(mainBinaryName=secret),
            "build.beforeBundleCommand": lambda c: c["build"].update(beforeBundleCommand=secret),
            "bundle.resources": lambda c: c["bundle"].update(resources=[secret]),
            "bundle.externalBin": lambda c: c["bundle"].update(externalBin=[secret]),
            "bundle.createUpdaterArtifacts": lambda c: c["bundle"].update(createUpdaterArtifacts="v1Compatible"),
            "bundle.<key>": lambda c: c["bundle"].update({f"{secret} \n::error": True}),
            "bundle.macOS.minimumSystemVersion": lambda c: c["bundle"]["macOS"].update(minimumSystemVersion=secret),
            "bundle.macOS.frameworks": lambda c: c["bundle"]["macOS"].update(frameworks=[secret]),
            "bundle.macOS.entitlements": lambda c: c["bundle"]["macOS"].pop("entitlements"),
            "bundle.windows.nsis": lambda c: c["bundle"].update(windows={"nsis": {"installerHooks": secret}}),
            "plugins.updater.pubkey": lambda c: c["plugins"]["updater"].update(pubkey=secret),
            "plugins.deep-link.desktop": lambda c: c["plugins"]["deep-link"]["desktop"].update(schemes=[secret]),
        }
        original = (self.tauri / "tauri.conf.json").read_text(encoding="utf-8")
        for name, action in cases.items():
            with self.subTest(setting=name):
                (self.tauri / "tauri.conf.json").write_text(original, encoding="utf-8")
                self.change("tauri.conf.json", action)
                result = self.check()
                self.assertEqual(result.returncode, 1)
                self.assertIn(name, result.stdout)
                self.assertNotIn(secret, result.stdout + result.stderr)
                self.assertEqual(result.stdout.count("\n"), 1)

    def test_entitlements_binaries_cli_version_and_formats_are_compared(self) -> None:
        lock = json.loads((self.source / "package-lock.json").read_text(encoding="utf-8"))
        lock["packages"]["node_modules/@tauri-apps/cli"]["version"] = "2.0.0"
        cases = {
            "entitlements": ("src-tauri/entitlements.plist", plistlib.dumps({"com.apple.security.get-task-allow": True})),
            "binary targets": ("src-tauri/Cargo.toml", b'[package]\nname = "echo"\n[[bin]]\nname = "helper"\n'),
            "homepage": ("src-tauri/Cargo.toml", b'[package]\nname = "echo"\nhomepage = "https://example.com"\n'),
            "cli version": ("package-lock.json", json.dumps(lock).encode()),
            "only JSON": ("src-tauri/tauri.conf.json5", b"{}"),
            "tauri.conf.json is missing": ("src-tauri/tauri.conf.json", b"{"),
        }
        for message, (path, content) in cases.items():
            with self.subTest(message=message):
                file = self.source / path
                before = file.read_bytes() if file.exists() else None
                file.write_bytes(content)
                result = self.check()
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stdout)
                file.unlink() if before is None else file.write_bytes(before)
        self.assertEqual(self.check().returncode, 0)

    def test_info_plist_may_add_texts_but_not_change_identity_or_launch(self) -> None:
        for additions, accepted in (
            ({"NSMicrophoneUsageDescription": "x", "CFBundleShortVersionString": VERSION}, True),
            ({"CFBundleIdentifier": "com.example.other"}, False),
            ({"CFBundleExecutable": "other"}, False),
            ({"CFBundleVersion": "9.9.9"}, False),
            ({"LSEnvironment": {"DYLD_INSERT_LIBRARIES": "x"}}, False),
            ({"CFBundleExecutable-macos": "other"}, False),
        ):
            with self.subTest(additions=additions):
                (self.tauri / "Info.plist").write_bytes(plistlib.dumps(additions))
                self.assertEqual(self.check().returncode == 0, accepted)

    def test_malformed_tag_is_refused(self) -> None:
        for tag in ("0.6.96", "v0.6", "v0.6.96/../x", "v0.6.96\nx", ""):
            with self.subTest(tag=tag):
                self.assertEqual(self.run_handover("check", "--source", self.source, tag=tag).returncode, 1)


class PackAndUnpack(SourceCase):
    RELEASES = {
        "linux": ("src-tauri/target/release/bundle/appimage/echo_0.6.96_amd64.AppImage", b"linux program"),
        "windows": ("src-tauri/target/release/echo.exe", b"windows program"),
        "macos": ("src-tauri/target/aarch64-apple-darwin/release/echo", b"macos program"),
    }

    def test_round_trip_rebuilds_only_the_known_workspace(self) -> None:
        for platform, (program, content) in self.RELEASES.items():
            with self.subTest(platform=platform):
                result, workspace = self.unpack(self.pack(platform, f"{platform}.zip"), platform, platform)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((workspace / program).read_bytes(), content)
                self.assertTrue((workspace / program).stat().st_mode & 0o100)
                files = {str(p.relative_to(workspace)) for p in workspace.rglob("*") if p.is_file()}
                project = {f"src-tauri/{name}" for name in ("tauri.conf.json", "Cargo.toml", "src/main.rs")}
                mac = {f"src-tauri/{name}" for name in
                       ("Info.plist", "entitlements.plist", "icons/icon.icns", "icons/Assets.car")}
                expected = {"linux": set(), "windows": project, "macos": project | mac}[platform]
                self.assertEqual(files, expected | {program})

    def test_bundler_settings_come_from_this_repository(self) -> None:
        _, workspace = self.unpack(self.pack("macos"), "macos")
        config = json.loads((workspace / "src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
        template = json.loads((SIGNING / "tauri.conf.json").read_text(encoding="utf-8"))
        self.assertEqual(config, {**template, "version": VERSION})
        self.assertNotIn("build", config)  # commands of the source never run
        self.assertEqual((workspace / "src-tauri/Cargo.toml").read_bytes(), (SIGNING / "Cargo.toml").read_bytes())
        self.assertEqual((workspace / "src-tauri/entitlements.plist").read_bytes(),
                         (SIGNING / "entitlements.plist").read_bytes())

    def test_pack_refuses_incomplete_builds_and_changed_settings(self) -> None:
        program = self.tauri / "target/release/echo.exe"
        for label, action in (
            ("missing", program.unlink),
            ("empty", lambda: program.write_bytes(b"")),
            ("link", lambda: (program.unlink(), program.symlink_to(self.tauri / "Cargo.toml"))),
        ):
            with self.subTest(label=label):
                action()
                result = self.run_handover("pack", "--source", self.source, "--platform", "windows",
                                           "--output", self.root / f"{label}.zip")
                self.assertEqual(result.returncode, 1)
                self.assertFalse((self.root / f"{label}.zip").exists())
        self.change("tauri.conf.json", lambda c: c["bundle"].update(resources=["x"]))
        result = self.run_handover("pack", "--source", self.source, "--platform", "macos", "--output", self.root / "m.zip")
        self.assertIn("bundle.resources", result.stdout)

    def test_unpack_refuses_every_other_archive(self) -> None:
        good = self.pack("macos")
        with zipfile.ZipFile(good) as archive:
            content = {info.filename: archive.read(info) for info in archive.infolist()}

        def write(name: str, members: list[tuple[str, bytes, int]]) -> Path:
            path = self.root / name
            with zipfile.ZipFile(path, "w") as archive:
                for member, data, mode in members:
                    info = zipfile.ZipInfo(member)
                    info.external_attr = mode << 16
                    archive.writestr(info, data)
            return path

        plain = [(name, data, stat.S_IFREG | 0o644) for name, data in content.items()]
        without = [member for member in plain if member[0] != "echo"]
        bad_plist = plistlib.dumps({"LSEnvironment": {"X": "1"}})
        cases = {
            "additional file": plain + [("tauri.conf.json", b"{}", stat.S_IFREG)],
            "path outside": without + [("../echo", b"x", stat.S_IFREG)],
            "absolute path": without + [("/tmp/echo", b"x", stat.S_IFREG)],
            "missing file": without,
            "empty file": without + [("echo", b"", stat.S_IFREG)],
            "symbolic link": without + [("echo", b"/etc/passwd", stat.S_IFLNK | 0o777)],
            "launch settings": [m for m in plain if m[0] != "Info.plist"] + [("Info.plist", bad_plist, stat.S_IFREG)],
            "no property list": [m for m in plain if m[0] != "Info.plist"] + [("Info.plist", b"x", stat.S_IFREG)],
        }
        for number, (label, members) in enumerate(cases.items()):
            with self.subTest(label=label):
                result, _ = self.unpack(write(f"{number}.zip", members), "macos", f"ws{number}")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertTrue(result.stdout.startswith("::error::Release handover: "), result.stdout)
        self.assertFalse((self.root / "echo").exists())
        broken = self.root / "broken.zip"
        broken.write_bytes(good.read_bytes()[:-40])
        self.assertEqual(self.unpack(broken, "macos", "broken")[0].returncode, 1)
        self.assertEqual(self.unpack(good, "windows", "other")[0].returncode, 1)

    def test_unpack_refuses_an_existing_workspace(self) -> None:
        archive = self.pack("windows")
        (self.root / "used/src-tauri").mkdir(parents=True)
        result = self.run_handover("unpack", "--input", archive, "--platform", "windows",
                                   "--destination", self.root / "used")
        self.assertIn("already exists", result.stdout)


class Sealing(unittest.TestCase):
    @staticmethod
    def key_pair(bits: int = 3072) -> tuple[str, str]:
        program = (
            "const {publicKey: p, privateKey: k} = require('crypto').generateKeyPairSync('rsa', {modulusLength: +process.argv[1]});"
            "console.log(JSON.stringify([p.export({type: 'spki', format: 'pem'}), k.export({type: 'pkcs8', format: 'pem'})]))"
        )
        return tuple(json.loads(subprocess.run(["node", "-e", program, str(bits)], check=True, capture_output=True).stdout))

    @classmethod
    def setUpClass(cls) -> None:
        cls.public, cls.private = cls.key_pair()
        cls.other_public, cls.other_private = cls.key_pair()

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "signing").mkdir()
        shutil.copy(SEALER, self.root)
        self.install(self.public)
        self.plain = self.root / "unsigned.zip"
        self.plain.write_bytes(b"PLAIN-MARKER" * 1000)
        self.sealed = self.root / "unsigned.sealed"

    def install(self, pem: str) -> None:
        (self.root / "signing/handover-public-key.b64").write_text(base64.b64encode(pem.encode()).decode() + "\n")

    def run_sealer(self, *args: object, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["node", str(self.root / SEALER.name), *map(str, args)], check=False, capture_output=True,
                              text=True, env={"PATH": os.environ["PATH"], **env})

    def seal(self) -> str:
        result = self.run_sealer("seal", self.plain, self.sealed)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout.strip()

    def open(self, digest: str, key: str | None = None) -> subprocess.CompletedProcess[str]:
        return self.run_sealer("open", self.sealed, self.root / "opened.zip", HANDOVER_SHA256=digest,
                               RELEASE_HANDOVER_PRIVATE_KEY=self.private if key is None else key)

    def test_round_trip_reports_the_digest_and_hides_the_content(self) -> None:
        digest = self.seal()
        sealed = self.sealed.read_bytes()
        self.assertEqual(digest, hashlib.sha256(sealed).hexdigest())
        self.assertNotIn(b"PLAIN-MARKER", sealed)
        result = self.open(digest)
        self.assertEqual((result.returncode, result.stdout), (0, "PASS release handover opened\n"), result.stderr)
        self.assertEqual((self.root / "opened.zip").read_bytes(), self.plain.read_bytes())

    def test_another_file_key_or_content_is_never_opened(self) -> None:
        digest = self.seal()
        original = self.sealed.read_bytes()
        changed = original[:-1] + bytes([original[-1] ^ 1])
        for label, content, reported, key in (
            ("replaced file", changed, digest, self.private),
            ("no digest", original, "", self.private),
            ("changed content with matching digest", changed, None, self.private),
            ("cut file with matching digest", original[:100], None, self.private),
            ("other key", original, digest, self.other_private),
            ("no key", original, digest, ""),
            ("public key", original, digest, self.public),
        ):
            with self.subTest(label=label):
                self.sealed.write_bytes(content)
                result = self.open(hashlib.sha256(content).hexdigest() if reported is None else reported, key)
                self.assertEqual(result.returncode, 1)
                self.assertRegex(result.stdout, r"\A::error::Release handover: [A-Za-z0-9_, -]+\n\Z")
                self.assertEqual(result.stderr, "")
                self.assertFalse((self.root / "opened.zip").exists())

    def test_another_build_sealed_to_the_same_public_key_is_refused(self) -> None:
        digest = self.seal()
        self.sealed.unlink()
        self.plain.write_bytes(b"other build")
        self.assertNotEqual(self.seal(), digest)
        result = self.open(digest)
        self.assertEqual(result.returncode, 1)
        self.assertIn("not the one the build job reported", result.stdout)
        self.assertFalse((self.root / "opened.zip").exists())

    def test_public_key_must_be_present_strong_and_public(self) -> None:
        self.assertEqual(self.run_sealer("check-key").returncode, 0)
        weak, _ = self.key_pair(2048)
        for label, pem in (("weak", weak), ("private", self.private), ("empty", ""), ("text", "no key")):
            with self.subTest(label=label):
                self.install(pem)
                self.assertEqual(self.run_sealer("check-key").returncode, 1)
                self.assertEqual(self.run_sealer("seal", self.plain, self.sealed).returncode, 1)
                self.assertFalse(self.sealed.exists())
        (self.root / "signing/handover-public-key.b64").unlink()
        self.assertEqual(self.run_sealer("check-key").returncode, 1)

    def test_a_committed_key_of_this_repository_is_valid(self) -> None:
        # Without the key every release stops in prepare, so CI must not let this pass.
        if not (SIGNING / "handover-public-key.b64").exists() and "GITHUB_ACTIONS" not in os.environ:
            self.skipTest("no key committed yet; see docs/SIGNING.md")
        result = subprocess.run(["node", str(SEALER), "check-key"], check=False, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout)


class SignedRelease(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "scripts").mkdir()
        shutil.copy(SIGNED_RELEASE, self.root / "scripts")
        (self.root / "scripts/upload-release-asset.py").write_text(
            "import os, sys\nopen(os.environ['CALLS'], 'a').write('upload ' + ' '.join(sys.argv[1:4]) + '\\n')\n")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.stub("python", f'exec "{sys.executable}" "$@"')
        self.stub("node", 'printf "node %s\\n" "$*" >> "$CALLS"; echo "ignore-ci=${TAURI_BUNDLER_DMG_IGNORE_CI:-}" >> "$CALLS"')
        self.stub("gh", 'printf "gh %s\\n" "$*" >> "$CALLS"; case "$*" in *DELETE*) ;; *) printf "%s" "$ASSETS" ;; esac')
        self.calls = self.root / "calls"

    def stub(self, name: str, body: str) -> None:
        (self.bin / name).write_text(f"#!/bin/bash\n{body}\n")
        (self.bin / name).chmod(0o755)

    def run_script(self, *args: str, system: str = "macOS-ARM64", assets: str = "") -> subprocess.CompletedProcess[str]:
        self.calls.write_text("")
        name, arch = system.split("-")
        return subprocess.run(["bash", "scripts/signed-release.sh", *args], cwd=self.root, check=False,
                              capture_output=True, text=True,
                              env={"PATH": f"{self.bin}:{os.environ['PATH']}", "RUNNER_OS": name, "RUNNER_ARCH": arch,
                                   "CALLS": str(self.calls), "ASSETS": assets})

    def files_of(self, system: str) -> list[tuple[str, Path]]:
        release = self.root / "src-tauri/target/release/bundle"
        mac = self.root / "src-tauri/target/aarch64-apple-darwin/release/bundle"
        installer = {"Windows-X64": "echo_0.6.96_x64-setup.exe", "Windows-ARM64": "echo_0.6.96_arm64-setup.exe"}
        if system == "macOS-ARM64":
            return [("echo_aarch64.app.tar.gz", mac / "macos/echo.app.tar.gz"),
                    ("echo_aarch64.app.tar.gz.sig", mac / "macos/echo.app.tar.gz.sig"),
                    ("echo_0.6.96_aarch64.dmg", mac / "dmg/echo_0.6.96_aarch64.dmg")]
        name, folder = (installer[system], "nsis") if system in installer else ("echo_0.6.96_amd64.AppImage", "appimage")
        return [(name, release / folder / name), (name + ".sig", release / folder / (name + ".sig"))]

    def write(self, system: str) -> list[str]:
        for name, path in self.files_of(system):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
        return [name for name, _ in self.files_of(system)]

    def test_uploads_exactly_the_release_files_of_each_platform(self) -> None:
        for system in ("Linux-X64", "Windows-X64", "Windows-ARM64", "macOS-ARM64"):
            with self.subTest(system=system):
                names = self.write(system)
                result = self.run_script("upload", "o/r", "7", VERSION, system=system)
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = self.calls.read_text().splitlines()
                self.assertEqual([c for c in calls if c.startswith("upload")], [f"upload o/r 7 {name}" for name in names])
                self.assertFalse([c for c in calls if "DELETE" in c])

    def test_one_missing_file_stops_the_job_before_the_first_upload(self) -> None:
        for name, path in self.files_of("macOS-ARM64"):
            with self.subTest(missing=name):
                self.write("macOS-ARM64")
                path.unlink()
                result = self.run_script("upload", "o/r", "7", VERSION)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.calls.read_text(), "")

    def test_a_rerun_replaces_only_its_own_files(self) -> None:
        self.write("macOS-ARM64")
        result = self.run_script("upload", "o/r", "7", VERSION,
                                 assets="echo_0.6.96_aarch64.dmg\t41\necho_0.6.96_x64-setup.exe\t42\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        deleted = [c for c in self.calls.read_text().splitlines() if "DELETE" in c]
        self.assertEqual(deleted, ["gh api -X DELETE repos/o/r/releases/assets/41"])

    def test_duplicate_assets_and_wrong_release_ids_are_refused(self) -> None:
        self.write("macOS-ARM64")
        duplicate = self.run_script("upload", "o/r", "7", VERSION,
                                    assets="echo_aarch64.app.tar.gz\t41\necho_aarch64.app.tar.gz\t42\n")
        self.assertNotEqual(duplicate.returncode, 0)
        self.assertNotRegex(self.calls.read_text(), "DELETE|upload")
        for release_id in ("v0.6.96", "0", ""):
            self.assertNotEqual(self.run_script("upload", "o/r", release_id, VERSION).returncode, 0)
            self.assertEqual(self.calls.read_text(), "")

    def test_bundle_calls_the_pinned_cli_for_each_platform(self) -> None:
        self.write("Linux-X64")
        extra = ("--config", "src-tauri/tauri.windows-signing.json")
        for system, args, expected in (
            ("Linux-X64", (), "signer sign src-tauri/target/release/bundle/appimage/echo_0.6.96_amd64.AppImage\nignore-ci="),
            ("Windows-ARM64", extra, "bundle --ci --bundles nsis --config src-tauri/tauri.windows-signing.json\nignore-ci="),
            ("macOS-ARM64", (), "bundle --ci --target aarch64-apple-darwin --bundles app,dmg\nignore-ci=true"),
        ):
            with self.subTest(system=system):
                result = self.run_script("bundle", "cli/tauri.js", *args, system=system)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls.read_text(), f"node cli/tauri.js {expected}\n")


class SigningTemplate(unittest.TestCase):
    def test_cli_is_exactly_pinned_and_has_no_other_dependency(self) -> None:
        package = json.loads((SIGNING / "package.json").read_text(encoding="utf-8"))
        lock = json.loads((SIGNING / "package-lock.json").read_text(encoding="utf-8"))
        self.assertEqual(set(package["dependencies"]), {"@tauri-apps/cli"})
        self.assertRegex(package["dependencies"]["@tauri-apps/cli"], r"\A\d+\.\d+\.\d+\Z")
        for name, entry in lock["packages"].items():
            if name:
                self.assertTrue(name.startswith("node_modules/@tauri-apps/cli"), name)
                self.assertTrue(entry["resolved"].startswith("https://registry.npmjs.org/@tauri-apps/"), name)
                self.assertTrue(entry["integrity"].startswith("sha512-"), name)
                self.assertNotIn("hasInstallScript", entry)

    def test_updater_key_matches_the_store_attestation_key(self) -> None:
        keys = {json.loads(path.read_text(encoding="utf-8"))["plugins"]["updater"]["pubkey"]
                for path in (SIGNING / "tauri.conf.json", ROOT / "scripts/store-attestation-tauri.conf.json")}
        self.assertEqual(len(keys), 1)

    def test_no_private_key_is_committed(self) -> None:
        for path in filter(Path.is_file, SIGNING.iterdir()):
            text = path.read_text(encoding="utf-8")
            if path.suffix == ".b64":
                text = base64.b64decode(text).decode("utf-8")
            self.assertNotIn("PRIVATE KEY", text, path.name)


if __name__ == "__main__":
    unittest.main()
