import argparse
import base64
from functools import partial
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from textwrap import dedent
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
WORKFLOWS = ROOT / ".github" / "workflows"
sys.path.insert(0, str(SCRIPTS))
import store_attestation as attest

spec = importlib.util.spec_from_file_location("attestation_release", SCRIPTS / "store-attestation-release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

VERSION = "0.6.115"
TAG = f"v{VERSION}"
SIGN_STEP = "Sign attestations and DMGs with the updater key"
MINISIGN = shutil.which("minisign")


class StoreAttestationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.dmg = self.directory / "echo.dmg"
        self.dmg.write_bytes(b"disk image")
        (self.directory / "echo.app.tar.gz").write_bytes(b"app archive")
        (self.directory / "echo-x64-setup.exe").write_bytes(b"NSIS installer")
        (self.directory / "echo-arm64.msi").write_bytes(b"MSI installer")
        (self.directory / "echo-x64-setup.exe.sig").write_bytes(b"excluded updater signature")

    def test_build_and_verify_local_only_for_both_platforms(self):
        for platform, expected in {
            "macos": {"echo.dmg", "echo.app.tar.gz"},
            "windows": {"echo-x64-setup.exe", "echo-arm64.msi"},
        }.items():
            path = self.directory / attest.document_name(platform, VERSION)
            script = (sys.executable, str(SCRIPTS / "store_attestation.py"))
            options = ("--platform", platform, "--version", VERSION, "--directory",
                       str(self.directory), "--json", str(path))
            denied = subprocess.run([*script, "build", *options], capture_output=True)
            self.assertNotEqual(denied.returncode, 0)
            self.assertFalse(path.exists())
            subprocess.run([*script, "build", *options, "--verified-platform-trust"], check=True)
            document = json.loads(path.read_bytes())
            self.assertEqual({asset["name"] for asset in document["assets"]}, expected)
            self.assertIs(document[attest.FLAGS[platform]], True)
            for asset in document["assets"]:
                payload = (self.directory / asset["name"]).read_bytes()
                self.assertEqual((asset["size"], asset["sha256"]),
                                 (len(payload), hashlib.sha256(payload).hexdigest()))
            document["assets"].reverse()
            path.write_text(json.dumps({key: document[key] for key in reversed(document)}))
            subprocess.run([*script, "verify", *options], check=True)

    def test_rejects_malformed_or_incomplete_contract(self):
        mutations = {
            "wrong size": lambda doc: doc["assets"][0].update(size=1),
            "wrong hash": lambda doc: doc["assets"][0].update(sha256="0" * 64),
            "uppercase hash": lambda doc: doc["assets"][0].update(sha256="A" * 64),
            "missing notarized": lambda doc: doc.pop("notarized"),
            "false notarized": lambda doc: doc.update(notarized=False),
            "integer notarized": lambda doc: doc.update(notarized=1),
            "duplicate name": lambda doc: doc["assets"].append(doc["assets"][0]),
            "omitted native asset": lambda doc: doc["assets"].pop(),
            "foreign platform asset": lambda doc: doc["assets"][0].update(name="other.msi"),
            "non-UTC time": lambda doc: doc.update(timestamp="2026-12-06T12:00:00+01:00"),
            "invalid calendar date": lambda doc: doc.update(timestamp="2026-02-31T12:00:00Z"),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                document = attest.build("macos", VERSION, self.directory)
                mutate(document)
                attest.validate(document, "macos", VERSION, self.directory)
        document = attest.build("macos", VERSION, self.directory)
        self.dmg.unlink()
        with self.assertRaisesRegex(ValueError, "differ"):
            attest.validate(document, "macos", VERSION, self.directory)

    def test_rejects_oversize_and_duplicate_json_fields(self):
        for payload in (b" " * (attest.MAX_DOCUMENT + 1), b'{"assets":[],"assets":[]}'):
            with self.assertRaises(ValueError):
                attest.decode_document(payload)


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.args = argparse.Namespace(tag=TAG, directory=self.directory / "work", platform="windows",
                                       repo="owner/repo", release_id="101", replace=False)
        self.asset = "setup-x64-setup.exe"
        self.payload = b"installer"
        self.assets = {"latest.json": {"name": "latest.json", "state": "uploaded", "id": 91, "size": 20}}
        self.downloads = {}
        self.operations = []
        self.uploads = {}
        self.add_native(self.asset, 42, self.payload)

    def add_native(self, name, asset_id, payload):
        self.assets[name] = {"name": name, "state": "uploaded", "id": asset_id, "size": len(payload),
                             "digest": "sha256:" + hashlib.sha256(payload).hexdigest()}
        self.downloads[name] = payload

    def fake_gh(self, repo, route, *options, **kwargs):
        self.assertEqual(repo, self.args.repo)
        if route == f"releases/tags/{TAG}":
            return json.dumps({"id": 101, "tag_name": TAG, "draft": False}).encode()
        if route == "releases/101/assets?per_page=100":
            self.assertEqual(options, ("--paginate", "--slurp"))
            return json.dumps([[asset] for asset in self.assets.values()]).encode()
        name = next(name for name, asset in self.assets.items() if route == f"releases/assets/{asset['id']}")
        if options == ("--method", "DELETE"):
            self.operations.append(("delete", name))
            del self.assets[name]
            return b""
        self.assertEqual(options, ("-H", "Accept: application/octet-stream"))
        kwargs["stdout"].write(self.downloads[name])

    def fake_upload(self, command, **kwargs):
        _, uploader, repo, target, name, path = command
        self.assertEqual((Path(uploader).name, repo, target), ("upload-release-asset.py", "owner/repo", "101"))
        self.operations.append(("upload", name))
        asset_id = 300 + len(self.operations)
        self.uploads[name] = Path(path).read_bytes()
        self.assets[name] = {"name": name, "id": asset_id, "size": len(self.uploads[name]), "state": "uploaded"}
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps({"id": asset_id}).encode())

    def emit(self):
        output = self.directory / "output"
        with patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
            release.emit(self.args)
        return output.read_text().strip().removeprefix("proof=")

    def macos_proof(self):
        self.add_native("Echo-arm64.dmg", 43, b"disk image for arm64")
        self.add_native("Echo-x64.DMG", 44, b"disk image for x64")
        self.add_native("Echo.app.tar.gz", 45, b"application archive")
        self.args.platform = "macos"
        with patch.object(release, "gh", side_effect=self.fake_gh):
            release.fetch(self.args)
        payload = self.emit()
        self.args.directory = self.directory / "store-attestation"
        return {"MACOS_PROOF": payload, "PATH": os.environ["PATH"]}

    def test_snapshot_is_bound_to_verified_bytes_and_release_ids(self):
        with patch.object(release, "gh", side_effect=self.fake_gh):
            release.fetch(self.args)
            self.assertEqual(list((self.args.directory / "native").iterdir()),
                             [self.args.directory / "native" / self.asset])
            encoded = self.emit()
            with patch.dict(os.environ, {"WINDOWS_PROOF": encoded}, clear=True):
                _, _, docs, dmgs = release.prepared_release(self.args)
                self.assertEqual(set(docs), {attest.document_name("windows", VERSION)})
                self.assertEqual(dmgs, [])
                self.assets[self.asset]["id"] = 43
                with self.assertRaisesRegex(ValueError, "inventory changed"):
                    release.prepared_release(self.args)
            native = self.args.directory / "native" / self.asset
            native.write_bytes(b"x" * len(self.payload))
            with self.assertRaisesRegex(ValueError, "changed during"):
                self.emit()

    def test_publish_requires_explicit_replacement_and_preserves_other_platform(self):
        with patch.object(release, "gh", side_effect=self.fake_gh):
            release.fetch(self.args)
        encoded = self.emit()
        doc = attest.document_name("windows", VERSION)
        signature = f"{doc}.sig"
        other = attest.document_name("macos", VERSION)
        old = {name: {"name": name, "id": asset_id, "size": 1, "state": "uploaded"}
               for asset_id, name in enumerate((doc, signature, other), 200)}
        self.assets.update(old)
        self.add_native("Echo-arm64.dmg", 210, b"disk image")
        dmg_signature = "Echo-arm64.dmg.sig"
        self.assets[dmg_signature] = {"name": dmg_signature, "id": 211, "size": 10, "state": "uploaded"}

        with patch.dict(os.environ, {"WINDOWS_PROOF": encoded}, clear=True), \
                patch.object(release, "gh", side_effect=self.fake_gh), \
                patch.object(release.subprocess, "run", side_effect=self.fake_upload), \
                patch.object(release, "verify_signatures") as verify:
            with self.assertRaisesRegex(ValueError, "enable ersetzen"):
                release.publish(self.args)
            verify.assert_not_called()
            self.assertEqual(self.operations, [])
            self.args.replace = True
            stage = self.directory / "stage"
            self.args.directory = stage
            release.stage(self.args)
            self.assertEqual(list((stage / "dmgs").iterdir()), [])
            (stage / signature).write_bytes(b"signature placeholder")
            verify.side_effect = ValueError("invalid signature")
            with self.assertRaisesRegex(ValueError, "invalid signature"):
                release.publish(self.args)
            self.assertEqual(self.operations, [])
            verify.side_effect = None
            release.publish(self.args)
        self.assertEqual(self.operations, [("delete", doc), ("delete", signature),
                                           ("upload", signature), ("upload", doc)])
        self.assertEqual(self.assets[other], old[other])
        self.assertEqual(self.assets[dmg_signature]["id"], 211)

    def test_stage_rejects_changed_dmg_downloads_before_signing(self):
        env = self.macos_proof()
        name = "Echo-x64.DMG"
        for label, payload in (("size", b"short"), ("digest", b"x" * len(self.downloads[name]))):
            with self.subTest(label=label), patch.dict(os.environ, env, clear=True), \
                    patch.object(release, "gh", side_effect=self.fake_gh), \
                    patch.object(release.subprocess, "run", side_effect=self.fake_upload):
                self.args.directory = self.directory / label
                self.downloads[name] = payload
                with self.assertRaisesRegex(ValueError, f"download {label} mismatch: {name}"):
                    release.stage(self.args)
                self.assertEqual(list(self.args.directory.glob("attest-*.json")), [])
                self.assertEqual(list(self.args.directory.rglob("*.sig")), [])
                with self.assertRaises(FileNotFoundError):
                    release.publish(self.args)
                self.assertEqual(self.operations, [])

    def test_dmg_proof_must_cover_and_match_current_inventory(self):
        env = self.macos_proof()
        name = "Echo-arm64.dmg"
        for field in ("missing record", "size", "sha256", "id", "digest", "missing digest"):
            with self.subTest(field=field):
                proof = json.loads(base64.b64decode(env["MACOS_PROOF"]))
                records = proof["document"]["assets"]
                record = next(record for record in records if record["name"] == name)
                inventory_override = {}
                if field == "missing record":
                    records.remove(record)
                elif field == "id":
                    proof["native"][name][field] += 1
                elif field == "digest":
                    proof["native"][name][field] = "sha256:" + "0" * 64
                elif field == "missing digest":
                    proof["native"][name]["digest"] = None
                    inventory_override["digest"] = None
                elif field == "size":
                    record[field] += 1
                else:
                    record[field] = "0" * 64
                encoded = base64.b64encode(json.dumps(proof).encode()).decode()
                with patch.dict(self.assets[name], inventory_override), \
                        patch.dict(os.environ, {"MACOS_PROOF": encoded}, clear=True), \
                        patch.object(release, "gh", side_effect=self.fake_gh), \
                        patch.object(release.subprocess, "run", side_effect=self.fake_upload):
                    for command in (release.stage, release.publish):
                        with self.assertRaisesRegex(ValueError, "inventory|digest mismatch"):
                            command(self.args)
                    self.assertFalse(self.args.directory.exists())
                    self.assertEqual(self.operations, [])

    def updater_key(self, name):
        public = self.directory / f"{name}.pub"
        private = self.directory / f"{name}.key"
        config = self.directory / f"{name}.json"
        subprocess.run([MINISIGN, "-G", "-W", "-p", str(public), "-s", str(private)],
                       capture_output=True, check=True)
        config.write_text(json.dumps({"plugins": {"updater": {
            "pubkey": base64.b64encode(public.read_bytes()).decode(),
        }}}))
        return config, private

    def sign_staged(self, private):
        signer = self.directory / "attestation-signer/node_modules/.bin/tauri"
        signer.parent.mkdir(parents=True, exist_ok=True)
        signer.write_text(dedent('''\
            #!/usr/bin/env bash
            set -euo pipefail
            [[ $# -eq 3 && $1 == signer && $2 == sign ]]
            minisign -S -s "$TAURI_SIGNING_PRIVATE_KEY" -m "$3" -x "$3.minisig" \\
              -t "$(printf 'timestamp:1720000000\\tfile:%s' "${3##*/}")"
            base64 < "$3.minisig" | tr -d '\\n' > "$3.sig"
            echo 'signer output'
            echo 'signer diagnostic' >&2
            '''))
        signer.chmod(0o700)
        workflow = (WORKFLOWS / "store-attestation.yml").read_text()
        step = workflow.split(f"      - name: {SIGN_STEP}\n", 1)[1].split("\n      - ", 1)[0]
        script = dedent(step.split("        run: |\n", 1)[1])
        with patch.dict(os.environ, {"RUNNER_TEMP": str(self.directory), "TAURI_SIGNING_PRIVATE_KEY": str(private)}):
            result = subprocess.run(["bash", "-eo", "pipefail", "-c", script], capture_output=True, check=True)
        self.assertEqual((result.stdout, result.stderr), (b"", b""))

    @unittest.skipUnless(MINISIGN, "minisign executable required")
    def test_verified_dmgs_are_signed_and_uploaded(self):
        env = self.macos_proof()
        config, private = self.updater_key("updater")
        dmg_signatures = ["Echo-arm64.dmg.sig", "Echo-x64.DMG.sig"]
        doc = attest.document_name("macos", VERSION)
        run = subprocess.run

        def verify_or_upload(command, **kwargs):
            if command[0] == "minisign":
                result = run(command, **kwargs)
                self.operations.append(("verify", Path(command[command.index("-m") + 1]).name))
                return result
            return self.fake_upload(command, **kwargs)

        with patch.dict(os.environ, env, clear=True), patch.object(release, "gh", side_effect=self.fake_gh):
            release.stage(self.args)
            self.sign_staged(private)
            dmg_directory = self.args.directory / "dmgs"
            self.assertEqual({path.name for path in dmg_directory.glob("*.sig")}, set(dmg_signatures))
            with patch.object(release, "verify_signatures", partial(release.verify_signatures, config=config)), \
                    patch.object(release.subprocess, "run", side_effect=verify_or_upload):
                for existing in (None, "ECHO-ARM64.DMG.SIG"):
                    with self.subTest(existing=existing), patch.dict(self.assets):
                        self.operations.clear()
                        self.uploads.clear()
                        expected = [("verify", doc), ("verify", "Echo-arm64.dmg"), ("verify", "Echo-x64.DMG")]
                        if existing:
                            self.assets[existing] = {"name": existing, "id": 210, "size": 1, "state": "uploaded"}
                            for command in (release.stage, release.publish):
                                with self.assertRaisesRegex(ValueError, "DMG signatures; enable ersetzen"):
                                    command(self.args)
                            self.assertEqual(self.operations, [])
                            self.args.replace = True
                            expected.append(("delete", existing))

                        release.publish(self.args)
                        expected.extend(("upload", name) for name in (*dmg_signatures, f"{doc}.sig", doc))
                        self.assertEqual(self.operations, expected)
                        self.assertNotIn(existing, self.assets)
                        for name in dmg_signatures:
                            self.assertEqual(self.uploads[name], (dmg_directory / name).read_bytes())

    @unittest.skipUnless(MINISIGN, "minisign executable required")
    def test_dmg_signed_with_another_key_blocks_every_upload(self):
        env = self.macos_proof()
        config, private = self.updater_key("updater")
        _, other_private = self.updater_key("other")
        with patch.dict(os.environ, env, clear=True), patch.object(release, "gh", side_effect=self.fake_gh):
            release.stage(self.args)
            self.sign_staged(private)
            dmg = self.args.directory / "dmgs" / "Echo-x64.DMG"
            raw_signature = dmg.with_suffix(".minisig")
            subprocess.run([MINISIGN, "-S", "-s", str(other_private), "-m", str(dmg), "-x", str(raw_signature),
                            "-t", f"timestamp:1720000000\tfile:{dmg.name}"], capture_output=True, check=True)
            dmg.with_name(f"{dmg.name}.sig").write_bytes(base64.b64encode(raw_signature.read_bytes()))
            real_run = subprocess.run

            def verify_or_upload(command, **kwargs):
                if command[0] == "minisign":
                    return real_run(command, capture_output=True, **kwargs)
                return self.fake_upload(command, **kwargs)

            with patch.object(release, "verify_signatures", partial(release.verify_signatures, config=config)), \
                    patch.object(release.subprocess, "run", side_effect=verify_or_upload):
                with self.assertRaises(subprocess.CalledProcessError) as rejected:
                    release.publish(self.args)
            self.assertIn(str(dmg), rejected.exception.cmd)
            self.assertEqual(self.operations, [])

    @unittest.skipUnless(shutil.which("minisign"), "minisign executable required")
    def test_dmg_changed_after_staging_blocks_every_upload(self):
        env = self.macos_proof()
        config, private = self.updater_key("updater")
        with patch.dict(os.environ, env, clear=True), patch.object(release, "gh", side_effect=self.fake_gh):
            release.stage(self.args)
            dmg = self.args.directory / "dmgs" / "Echo-x64.DMG"
            dmg.write_bytes(dmg.read_bytes() + b"\0")
            # A valid signature over the changed bytes must not make them publishable.
            self.sign_staged(private)
            real_run = subprocess.run

            def verify_or_upload(command, **kwargs):
                if command[0] == "minisign":
                    return real_run(command, capture_output=True, **kwargs)
                return self.fake_upload(command, **kwargs)

            with patch.object(release, "verify_signatures", partial(release.verify_signatures, config=config)), \
                    patch.object(release.subprocess, "run", side_effect=verify_or_upload):
                with self.assertRaisesRegex(ValueError, "staged DMG changed"):
                    release.publish(self.args)
            self.assertEqual(self.operations, [])

    @unittest.skipUnless(shutil.which("minisign"), "minisign executable required")
    def test_signature_rejected_on_changed_document_or_trusted_filename(self):
        public = self.directory / "fixture.pub"
        private = self.directory / "fixture.key"
        config = self.directory / "tauri.conf.json"
        path = self.directory / attest.document_name("windows", VERSION)
        path.write_bytes(b"attestation bytes")
        raw_signature = self.directory / "signature.minisig"
        signature = path.with_suffix(".json.sig")
        subprocess.run(["minisign", "-G", "-W", "-p", str(public), "-s", str(private)],
                       capture_output=True, check=True)
        config.write_text(json.dumps({"plugins": {"updater": {
            "pubkey": base64.b64encode(public.read_bytes()).decode(),
        }}}))
        subprocess.run(["minisign", "-S", "-s", str(private), "-m", str(path), "-x", str(raw_signature),
                        "-t", f"timestamp:1720000000\tfile:{path.name}"], capture_output=True, check=True)
        signature.write_bytes(base64.b64encode(raw_signature.read_bytes()))
        release.verify_signatures(self.directory, {path.name: path.read_bytes()}, config)
        path.write_bytes(b"changed")
        with self.assertRaises(subprocess.CalledProcessError):
            release.verify_signatures(self.directory, {path.name: path.read_bytes()}, config)
        altered = path.with_name("attest-windows-0.6.116.json")
        altered.write_bytes(path.read_bytes())
        altered.with_suffix(".json.sig").write_bytes(signature.read_bytes())
        with self.assertRaisesRegex(ValueError, "signed filename mismatch"):
            release.verify_signatures(self.directory, {altered.name: altered.read_bytes()}, config)


class AttestationWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = (WORKFLOWS / "store-attestation.yml").read_text()
        self.header, jobs = self.workflow.split("\njobs:\n")
        chunks = re.split(r"^  ([a-z_]+):\n", jobs, flags=re.MULTILINE)
        self.jobs = dict(zip(chunks[1::2], chunks[2::2]))

    def test_triggers_permissions_secrets_and_pins(self):
        self.assertRegex(self.header, r"(?m)^  workflow_dispatch:$")
        self.assertRegex(self.header, r"(?m)^  workflow_call:$")
        self.assertEqual(self.header.count("      tag:\n"), 2)
        self.assertEqual(self.header.count("        default: false\n"), 2)
        self.assertIn("\npermissions:\n  contents: read\n", self.header)
        self.assertEqual(set(self.jobs), {"macos", "windows", "sign_and_upload"})
        for platform in ("macos", "windows"):
            self.assertNotIn("permissions:", self.jobs[platform])
            self.assertNotIn("secrets.", self.jobs[platform])
        signer = self.jobs["sign_and_upload"]
        self.assertIn("permissions:\n      contents: write\n", signer)
        self.assertIn("environment: release-signing", signer)
        self.assertEqual(self.workflow.count("contents: write"), 1)
        self.assertEqual(re.findall(r"secrets\.([A-Z_]+)", signer),
                         ["TAURI_SIGNING_PRIVATE_KEY", "TAURI_SIGNING_PRIVATE_KEY_PASSWORD"])
        self.assertEqual(self.workflow.count("secrets."), 2)
        steps = signer.split("\n      - ")
        sign = next(step for step in steps if step.startswith(f"name: {SIGN_STEP}\n"))
        self.assertEqual(sign.count("secrets."), 2)
        self.assertIn('"$signer" signer sign "$file" >/dev/null 2>&1', sign)
        self.assertLess(signer.index(" stage "), signer.index(SIGN_STEP))
        self.assertLess(signer.index(SIGN_STEP), signer.index(" publish "))
        existing = {match for path in WORKFLOWS.glob("*.yml") if path.name != "store-attestation.yml"
                    for match in re.findall(r"uses:\s*(\S+)", path.read_text())}
        for action in re.findall(r"uses:\s*(\S+)", self.workflow):
            self.assertRegex(action, r"^[^@]+@[0-9a-f]{40}$")
            self.assertIn(action, existing)

    def test_native_checks_precede_evidence_and_stable_follows_publish(self):
        for platform, verifier, runner in (
            ("macos", "verify-platform-macos.sh", "macos-15"),
            ("windows", "verify-platform-windows.ps1", "windows-latest"),
        ):
            job = self.jobs[platform]
            self.assertIn(f"runs-on: {runner}", job)
            self.assertLess(job.index(" fetch "), job.index(verifier))
            self.assertLess(job.index(verifier), job.index(" emit "))
        # A valid signature alone is not enough: the publisher must be the expected one.
        windows = self.jobs["windows"]
        self.assertIn("WINDOWS_PUBLISHER: ${{ vars.WINDOWS_PUBLISHER }}", windows)
        self.assertIn("-ExpectedPublisher $env:WINDOWS_PUBLISHER", windows)
        self.assertIn("IsNullOrWhiteSpace($env:WINDOWS_PUBLISHER)", windows)
        self.assertNotIn("Get-AuthenticodeSignature", windows)
        signer = self.jobs["sign_and_upload"]
        self.assertIn("needs: [macos, windows]", signer)
        self.assertIn("!cancelled()", signer)
        for platform in ("macos", "windows"):
            self.assertEqual(signer.count(
                f"needs.{platform}.result == 'success' && needs.{platform}.outputs.proof || ''"
            ), 2)
        stable = (WORKFLOWS / "promote-stable.yml").read_text()
        attest = stable.split("  attest:\n", 1)[1]
        self.assertTrue(attest.startswith("    needs: publish\n"))
        self.assertIn("    if: ${{ !cancelled() && needs.publish.result == 'success' }}\n"
                      "    uses: ./.github/workflows/store-attestation.yml", attest)
        self.assertIn("release_id: ${{ inputs.release_id }}", attest)


if __name__ == "__main__":
    unittest.main()
