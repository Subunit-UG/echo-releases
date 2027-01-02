"""Static safety contract for Echo's public release workflow."""
from __future__ import annotations

import base64
import contextlib
import io
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
CONTRACT_WORKFLOW = (ROOT / ".github/workflows/release-contract.yml").read_text(encoding="utf-8")
PR_CHECK_WORKFLOW = (ROOT / ".github/workflows/pr-check.yml").read_text(encoding="utf-8")
CLOUD_PROBE_WORKFLOW = (ROOT / ".github/workflows/signing-cloud-probe.yml").read_text(encoding="utf-8")
RESTORE_WORKFLOW = (ROOT / ".github/workflows/restore-latest.yml").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
PLATFORM_TRUST_DOC = (ROOT / "docs/PLATFORM-TRUST.md").read_text(encoding="utf-8")
SIGNING_DOC = (ROOT / "docs/SIGNING.md").read_text(encoding="utf-8")
POLICY = ROOT / "scripts" / "release_policy.sh"
ON_MAIN = ROOT / "scripts" / "require-source-on-main.sh"
MACOS_VERIFIER = ROOT / "scripts" / "verify-platform-macos.sh"
MACOS_ARCHIVE_VALIDATOR = ROOT / "scripts" / "validate-macos-app-archive.py"
WINDOWS_VERIFIER = ROOT / "scripts" / "verify-platform-windows.ps1"
POWERSHELL_SCRIPTS = sorted(path for path in ROOT.rglob("*.ps1") if ".git" not in path.parts)
RELEASE_ASSETS = ROOT / "scripts" / "release-assets.sh"
UPDATER_VERIFIER = ROOT / "scripts" / "verify-updater-signatures.py"
ASSET_UPLOADER = ROOT / "scripts" / "upload-release-asset.py"


def azure_signing_scope_errors(workflow: str) -> list[str]:
    """Azure access belongs to opt-in steps; OIDC permissions are job-scoped."""
    errors: list[str] = []
    backend_condition = (
        "runner.os == 'Windows' && (vars.WINDOWS_SIGNING_BACKEND == 'artifact-signing' "
        "|| vars.WINDOWS_SIGNING_BACKEND == 'azure-key-vault')"
    )
    azure_reference = re.compile("azure", re.IGNORECASE)
    token_write = re.compile(r"id-token:\s*write", re.IGNORECASE)
    header, jobs = workflow.split("\njobs:\n", 1)
    if azure_reference.search(header) or token_write.search(header):
        errors.append("Azure/OIDC access is forbidden at workflow level")
    for job in re.finditer(r"(?ms)^  ([A-Za-z0-9_-]+):\n.*?(?=^  [A-Za-z0-9_-]+:\n|\Z)", jobs):
        name, block = job.group(1), job.group(0)
        steps = list(re.finditer(r"(?ms)^      - .*?(?=^      - |\Z)", block))
        for step in steps:
            text = step.group(0)
            # The backend enum itself grants no Azure access.
            if azure_reference.search(text.replace("azure-key-vault", "")):
                condition = re.search(r"^        if: (.+)$", text, re.MULTILINE)
                if condition is None or condition.group(1) != backend_condition:
                    errors.append(f"{name}: Azure step requires the explicit Windows backend condition")
            if token_write.search(text):
                errors.append(f"{name}: id-token permission must be at job level")
        outside_steps = re.sub(r"(?ms)^      - .*?(?=^      - |\Z)", "", block)
        if name == "sign":
            # GitHub has no step-level permissions. This matrix job signs Windows
            # during Tauri bundling; other matrix rows never run Azure actions.
            if not any("uses: azure/login@" in step.group(0) for step in steps):
                errors.append("sign: OIDC requires a Windows signing login step")
            permissions = re.search(r"(?m)^    permissions:\n(?:^      [^\n]*\n)*", outside_steps)
            if permissions is not None:
                restricted = re.sub(r"(?m)^      id-token: write[^\n]*\n", "", permissions.group(0))
                outside_steps = outside_steps.replace(permissions.group(0), restricted, 1)
        if azure_reference.search(outside_steps) or token_write.search(outside_steps):
            errors.append(f"{name}: Azure/OIDC access outside the signing scope")
    return errors


def workflow_run_block(after: str, workflow: str = WORKFLOW) -> str:
    marker_index = workflow.index(after)
    run_marker = "\n        run: |\n"
    run_index = workflow.index(run_marker, marker_index) + len(run_marker)
    lines: list[str] = []
    for line in workflow[run_index:].splitlines():
        if line and not line.startswith("          "):
            break
        lines.append(line[10:] if line else "")
    return "\n".join(lines) + "\n"


def workflow_job_block(job: str) -> str:
    match = re.search(
        rf"(?ms)^  {re.escape(job)}:\n.*?(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        WORKFLOW,
    )
    if match is None:
        raise AssertionError(f"workflow job not found: {job}")
    return match.group(0)


class ReleaseWorkflowContract(unittest.TestCase):
    def assert_v1_trust_chain(self, workflow: str) -> None:
        self.assertIn(
            "requires_platform_trust: ${{ steps.policy.outputs.requires_platform_trust }}",
            workflow,
        )
        self.assertIn(
            "needs: [prepare, reserve, sign, verify_updater_trust, verify_macos_platform_trust, "
            "verify_windows_platform_trust]",
            workflow,
        )
        self.assertIn(
            "if: always() && needs.prepare.outputs.should_build == 'true' && "
            "needs.sign.result == 'success'",
            workflow,
        )
        self.assertEqual(
            workflow.count(
                "if: needs.prepare.outputs.should_build == 'true' && "
                "needs.prepare.outputs.requires_platform_trust == 'true'"
            ),
            1,
        )
        self.assertEqual(
            workflow.count(
                "if: needs.prepare.outputs.should_build == 'true' && "
                "needs.prepare.outputs.requires_macos_trust == 'true'"
            ),
            1,
        )
        self.assertIn(
            "\n          REQUIRED: ${{ needs.prepare.outputs.requires_platform_trust }}\n",
            workflow,
        )
        self.assertIn('[ "$MAC_RESULT" = success ]', workflow)
        self.assertIn('[ "$WINDOWS_RESULT" = success ]', workflow)
        self.assertIn('[ "$UPDATER_RESULT" = success ]', workflow)
        self.assertIn("needs: [prepare, reserve, sign, verify_updater_trust, platform_trust]", workflow)
        self.assertIn(
            "if: always() && needs.prepare.outputs.should_build == 'true' && "
            "needs.verify_updater_trust.result == 'success' && needs.platform_trust.result == 'success'",
            workflow,
        )
        for expected_recheck in (
            'verify_hash "$trust_dir/$mac" "$VERIFIED_MAC_APP_SHA256" "$mac native trust"',
            'verify_hash "$trust_dir/$dmg" "$VERIFIED_MAC_DMG_SHA256" "$dmg"',
            'verify_hash "$trust_dir/$win64" "$VERIFIED_WINDOWS_X64_SHA256" "$win64 native trust"',
            'verify_hash "$trust_dir/$winarm" "$VERIFIED_WINDOWS_ARM64_SHA256" "$winarm native trust"',
        ):
            self.assertIn(expected_recheck, workflow)
        self.assertIn("was replaced after hash verification", workflow)
        self.assertIn("verify-updater-signatures.py", workflow)
        self.assertIn("public_key_sha256", workflow)
        self.assertIn('expected_sig_hash=$(jq -r --arg key "$key"', workflow)
        self.assertIn('verify_hash "$trust_dir/$name.sig" "$expected_sig_hash" "$name.sig"', workflow)
        self.assertIn('python3 scripts/upload-release-asset.py \\', workflow)
        self.assertNotIn("gh release upload", workflow)

    def test_matrix_uploads_only_to_reserved_release_id(self) -> None:
        self.assertIn("reserve:\n    needs: prepare", WORKFLOW)
        # The build action gets no upload address; only the sign job uploads, by numeric id.
        self.assertNotRegex(WORKFLOW, r"(?m)^\s+(?:releaseId|tagName|releaseName):")
        self.assertIn("RELEASE_ID: ${{ needs.reserve.outputs.release_id }}\n"
                      '        run: bash _release-ci/scripts/signed-release.sh upload "$REPO" "$RELEASE_ID" "${TAG#v}"\n',
                      workflow_job_block("sign"))
        self.assertRegex(WORKFLOW, r"\n  build:\n    needs: \[prepare, reserve, access_linux, access_windows, access_windows_arm, access_macos\]\n")
        self.assertRegex(WORKFLOW, r"\n  sign:\n    needs: \[prepare, reserve, build\]\n")
        self.assertIn("source_commit: ${{ steps.source.outputs.commit }}", WORKFLOW)
        self.assertIn('[ "$(git rev-parse HEAD)" = "$SOURCE_COMMIT" ]', WORKFLOW)
        self.assertIn('[ "$(git -C _source rev-parse HEAD)" = "$SOURCE_COMMIT" ]', WORKFLOW)

    def test_apple_signing_secrets_only_reach_the_main_bound_release_environment(self) -> None:
        jobs = re.split(r"\n  (?=[a-z_]+:\n)", WORKFLOW.split("\njobs:\n", 1)[1])
        apple = ("APPLE_CERTIFICATE", "APPLE_API_PRIVATE_KEY", "APPLE_PASSWORD")
        users = [job.split(":", 1)[0].strip() for job in jobs if any(f"secrets.{name}" in job for name in apple)]
        self.assertEqual(users, ["sign"])
        sign = next(job for job in jobs if job.lstrip().startswith("sign:"))
        self.assertRegex(sign, r"\n    environment: release-signing\n")
        self.assertIn("`release-signing`", SIGNING_DOC)

    def test_windows_app_must_link_its_cpp_runtime_statically(self) -> None:
        build = workflow_job_block("build")
        name = "      - name: Windows app brings its C++ runtime\n"
        self.assertEqual(build.count(name), 1)
        step = build.split(name, 1)[1].split("\n      - ", 1)[0]
        self.assertIn("if: runner.os == 'Windows'\n", step)  # x64 and ARM64
        self.assertNotIn("continue-on-error", step)
        self.assertLess(build.index(name), build.index("- name: Seal the unsigned files for the signing job"))
        pattern = re.search(r"-match '(\^\([^']+)' \}\)", step)
        self.assertIsNotNone(pattern)
        for dll in ("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "concrt140.dll", "vcomp140.dll"):
            self.assertRegex(dll, pattern[1])
        for dll in ("kernel32.dll", "ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "msvcp_win.dll"):
            with self.subTest(dll=dll):
                self.assertNotRegex(dll, pattern[1])
        self.assertIn("$foreign.Count -ne 0) { throw", step)
        self.assertIn("-notcontains 'kernel32.dll') { throw", step)

    def test_public_build_never_caches_private_compiler_outputs(self) -> None:
        for name, workflow in (("build.yml", WORKFLOW), ("pr-check.yml", PR_CHECK_WORKFLOW)):
            with self.subTest(workflow=name):
                self.assertNotIn("swatinem/rust-cache", workflow)
                self.assertNotRegex(workflow, r"(?im)^\s*uses:\s*[^\n]*(?:rust-cache|cache[^\n]*rust)")
        self.assertEqual(CONTRACT_WORKFLOW.count('".github/workflows/pr-check.yml"'), 2)

    def test_pr_check_binds_its_run_to_the_expected_commit(self) -> None:
        header = PR_CHECK_WORKFLOW.split("\njobs:\n", 1)[0]
        self.assertIn(
            "run-name: ${{ inputs.source_sha != '' && format('PR Check (Quell-Repo) {0}', inputs.source_sha)"
            " || 'PR Check (Quell-Repo)' }}",
            header,
        )
        self.assertRegex(header, r"\n      source_sha:\n(?:        #[^\n]*\n)*        description: [^\n]+\n        required: false\n")
        # Both checkout steps validate the SHA before git and compare it after the clone.
        self.assertEqual(PR_CHECK_WORKFLOW.count("SRC_SHA: ${{ inputs.source_sha }}"), 2)
        # The whole value is matched (bash regex), not line by line like grep.
        self.assertEqual(PR_CHECK_WORKFLOW.count('! [[ "$SRC_SHA" =~ ^[0-9a-f]{40}$ ]]'), 2)
        self.assertNotIn("printf '%s' \"$SRC_SHA\" | grep", PR_CHECK_WORKFLOW)
        self.assertEqual(PR_CHECK_WORKFLOW.count('[ "$(git -C src rev-parse HEAD)" != "$SRC_SHA" ]'), 2)
        self.assertNotIn("${{ inputs.source_sha }}\n          run", PR_CHECK_WORKFLOW)
        for line in PR_CHECK_WORKFLOW.splitlines():
            if "run:" in line or line.strip().startswith(("git ", "echo ", "if ")):
                self.assertNotIn("${{ inputs.source_sha }}", line, "SHA only via env, never inline")

    def test_same_tag_reservation_is_serialized_and_duplicate_safe(self) -> None:
        self.assertIn("group: echo-release-${{ needs.prepare.outputs.tag }}", WORKFLOW)
        self.assertIn("if [ \"$count\" -gt 1 ]; then", WORKFLOW)
        self.assertIn("release reservation lost its invariant", WORKFLOW)
        self.assertIn("refusing ambiguous assets", RELEASE_ASSETS.read_text(encoding="utf-8"))

    def test_all_triggers_share_one_full_workflow_lock(self) -> None:
        workflow_header = WORKFLOW.split("\njobs:\n", 1)[0]
        self.assertRegex(
            workflow_header,
            r"\nconcurrency:\n\s+group: echo-release-build\n\s+cancel-in-progress: false\n",
        )

    def test_release_discovery_retries_eventual_consistency_without_losing_fail_closed(self) -> None:
        self.assertIn("release discovery settle $visibility_attempt/4", WORKFLOW)
        self.assertIn("for visibility_attempt in $(seq 1 10)", WORKFLOW)
        self.assertIn('direct=$(gh api "repos/$REPO/releases/$id")', WORKFLOW)
        self.assertIn('-f tag_name="$TAG" -f name="Echo $TAG"', WORKFLOW)
        self.assertIn("reservation_ok=0", WORKFLOW)
        self.assertIn("after bounded retry", WORKFLOW)

    def test_only_the_publish_job_writes_the_updater_manifest(self) -> None:
        self.assertNotIn("latest.json", workflow_job_block("build") + workflow_job_block("sign"))
        self.assertNotIn("latest.json", (ROOT / "scripts" / "signed-release.sh").read_text(encoding="utf-8"))
        # A draft without an earlier manifest has to stay publishable.
        publish = workflow_run_block(
            "      - name: Assemble + validate latest.json; publish Stable or retain Draft RC\n"
        )
        self.assertIn('[ "$latest_count" -le 1 ]', publish)
        self.assertIn('if [ "$latest_count" -eq 1 ]; then', publish)

    def test_publish_uses_exact_id_and_separates_stable_from_draft_rc(self) -> None:
        self.assertIn('release_assets_load "$repo" "$id" "$tag" "$prerelease"', WORKFLOW)
        self.assertNotIn('select(.tag_name==\\"$tag\\")][0]', WORKFLOW)
        self.assertIn("-F draft=false -F prerelease=false -f make_latest=true", WORKFLOW)
        self.assertIn('if [ "$mode" = "draft_rc" ]; then', WORKFLOW)
        self.assertIn("retained as private draft", WORKFLOW)
        self.assertIn("RC release $id escaped its draft/prerelease boundary", WORKFLOW)
        reserve = workflow_job_block("reserve")
        self.assertIn("PRERELEASE: ${{ needs.prepare.outputs.prerelease }}", reserve)
        self.assertEqual(reserve.count('-F draft=true -F prerelease="$PRERELEASE"'), 3)

    def test_final_manifest_id_must_match_numeric_upload_response(self) -> None:
        publish_script = workflow_run_block(
            "      - name: Assemble + validate latest.json; publish Stable or retain Draft RC\n"
        )
        self.assertIn("upload_response=$(python3 scripts/upload-release-asset.py", publish_script)
        self.assertIn("uploaded_latest_id=$(jq -er", publish_script)
        self.assertIn('verify_uploaded_manifest_id "$final" "$uploaded_latest_id"', publish_script)
        match = re.search(
            r"(?ms)^verify_uploaded_manifest_id\(\) \{\n.*?^\}\n",
            publish_script,
        )
        self.assertIsNotNone(match)
        function = match.group(0)
        valid = subprocess.run(
            ["bash", "-c", function + "\nverify_uploaded_manifest_id \"$FINAL\" 91"],
            env={**os.environ, "FINAL": json.dumps({"assets": [{"name": "latest.json", "id": 91}]})},
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(valid.returncode, 0, valid.stderr)

        invalid_releases = (
            ({"assets": [{"name": "latest.json", "id": 92}]}, "replaced"),
            ({"assets": []}, "found 0"),
            ({"assets": [{"name": "latest.json", "id": 91}, {"name": "latest.json", "id": 92}]}, "found 2"),
        )
        for release, expected_error in invalid_releases:
            with self.subTest(release=release):
                result = subprocess.run(
                    ["bash", "-c", function + "\nverify_uploaded_manifest_id \"$FINAL\" 91"],
                    env={**os.environ, "FINAL": json.dumps(release)},
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected_error, result.stdout)

    def test_schedule_ignores_suffix_tags_and_docs_match(self) -> None:
        self.assertIn("grep -E '^v[0-9]+\\.[0-9]+\\.[0-9]+$'", WORKFLOW)
        self.assertIn("Automatische Poller bauen ausschließlich suffixlose Stable-Tags", README)
        self.assertIn("niemals `Latest`", README)

    def test_only_one_component_can_create_a_release(self) -> None:
        creates = re.findall(r'repos/\$REPO/releases"', WORKFLOW)
        self.assertEqual(len(creates), 1, "only reserve may POST a release")

    def test_release_gate_changes_always_trigger_contract_ci(self) -> None:
        for path in (
            "scripts/release_policy.sh",
            "scripts/require-source-on-main.sh",
            "scripts/release-assets.sh",
            "scripts/verify-updater-signatures.py",
            "scripts/upload-release-asset.py",
            "scripts/validate-macos-app-archive.py",
            "scripts/verify-platform-macos.sh",
            "scripts/verify-platform-windows.ps1",
            "scripts/sign-windows.ps1",
            ".github/workflows/signing-cloud-probe.yml",
            ".github/workflows/restore-latest.yml",
            "tests/test_release_workflow.py",
            "docs/PLATFORM-TRUST.md",
        ):
            self.assertEqual(CONTRACT_WORKFLOW.count(f'"{path}"'), 2, path)

    def test_v1_platform_trust_chain_is_fail_closed(self) -> None:
        self.assert_v1_trust_chain(WORKFLOW)

    def test_platform_gate_runtime_rejects_skips_failures_and_invalid_hashes(self) -> None:
        script = workflow_run_block("      - id: gate\n")
        valid_hash = "a" * 64
        evidence = {
            "public_key_sha256": valid_hash,
            "mac": {
                "name": "echo_aarch64.app.tar.gz", "id": 1, "sha256": valid_hash,
                "sig_name": "echo_aarch64.app.tar.gz.sig", "sig_id": 2,
                "sig_sha256": valid_hash, "signed_filename": "echo.app.tar.gz",
            },
            "linux": {
                "name": "echo_1.0.0-rc.1_amd64.AppImage", "id": 3, "sha256": valid_hash,
                "sig_name": "echo_1.0.0-rc.1_amd64.AppImage.sig", "sig_id": 4,
                "sig_sha256": valid_hash, "signed_filename": "echo_1.0.0-rc.1_amd64.AppImage",
            },
            "windows_x64": {
                "name": "echo_1.0.0-rc.1_x64-setup.exe", "id": 5, "sha256": valid_hash,
                "sig_name": "echo_1.0.0-rc.1_x64-setup.exe.sig", "sig_id": 6,
                "sig_sha256": valid_hash, "signed_filename": "echo_1.0.0-rc.1_x64-setup.exe",
            },
            "windows_arm64": {
                "name": "echo_1.0.0-rc.1_arm64-setup.exe", "id": 7, "sha256": valid_hash,
                "sig_name": "echo_1.0.0-rc.1_arm64-setup.exe.sig", "sig_id": 8,
                "sig_sha256": valid_hash, "signed_filename": "echo_1.0.0-rc.1_arm64-setup.exe",
            },
        }
        base_env = {
            **os.environ,
            "TAG": "v1.0.0-rc.1",
            "REQUIRED": "true",
            "MAC_REQUIRED": "true",
            "UPDATER_RESULT": "success",
            "UPDATER_EVIDENCE": json.dumps(evidence, separators=(",", ":")),
            "MAC_RESULT": "success",
            "WINDOWS_RESULT": "success",
            "MAC_APP_HASH": valid_hash,
            "MAC_DMG_HASH": valid_hash,
            "WINDOWS_X64_HASH": valid_hash,
            "WINDOWS_ARM64_HASH": valid_hash,
        }
        negative_overrides = (
            {"MAC_RESULT": "skipped"},
            {"MAC_RESULT": "failure"},
            {"WINDOWS_RESULT": "cancelled"},
            {"UPDATER_RESULT": "skipped"},
            {"UPDATER_EVIDENCE": "{}"},
            {"WINDOWS_ARM64_HASH": ""},
            {"MAC_DMG_HASH": "A" * 64},
            {"REQUIRED": "unexpected"},
            {"MAC_REQUIRED": "false"},
            {"MAC_REQUIRED": ""},
        )
        with tempfile.TemporaryDirectory() as temporary:
            output = pathlib.Path(temporary) / "github-output"
            for overrides in negative_overrides:
                with self.subTest(overrides=overrides):
                    env = {**base_env, **overrides, "GITHUB_OUTPUT": str(output)}
                    result = subprocess.run(
                        ["bash", "-c", script],
                        env=env,
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(result.returncode, 0, result.stdout)

            successful = subprocess.run(
                ["bash", "-c", script],
                env={**base_env, "GITHUB_OUTPUT": str(output)},
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(successful.returncode, 0, successful.stderr)
            emitted = output.read_text(encoding="utf-8")
            for output_name in (
                "app_archive_sha256",
                "dmg_sha256",
                "windows_x64_sha256",
                "windows_arm64_sha256",
            ):
                self.assertIn(f"{output_name}={valid_hash}\n", emitted)

            zero_x_env = {
                **base_env,
                "REQUIRED": "false",
                "TAG": "v0.5.166",
                "WINDOWS_RESULT": "skipped",
                "WINDOWS_X64_HASH": "",
                "WINDOWS_ARM64_HASH": "",
                "UPDATER_EVIDENCE": json.dumps(evidence, separators=(",", ":")).replace(
                    "1.0.0-rc.1", "0.5.166"
                ),
                "GITHUB_OUTPUT": str(output),
            }
            zero_x = subprocess.run(
                ["bash", "-c", script], env=zero_x_env, check=False, capture_output=True, text=True,
            )
            self.assertEqual(zero_x.returncode, 0, zero_x.stderr)
            self.assertIn("0.x release", zero_x.stdout)
            # 0.x without a successful Developer ID / notarization check must not publish.
            for overrides in (
                {"MAC_RESULT": "skipped"},
                {"MAC_RESULT": "failure"},
                {"MAC_APP_HASH": ""},
                {"MAC_DMG_HASH": ""},
                {"MAC_APP_HASH": "b" * 64},
            ):
                with self.subTest(zero_x=overrides):
                    rejected = subprocess.run(
                        ["bash", "-c", script], env={**zero_x_env, **overrides},
                        check=False, capture_output=True, text=True,
                    )
                    self.assertNotEqual(rejected.returncode, 0)

    def test_contract_rejects_each_publish_bypass_mutation(self) -> None:
        mutations = {
            "publish drops aggregate gate": WORKFLOW.replace(
                "needs: [prepare, reserve, sign, verify_updater_trust, platform_trust]",
                "needs: [prepare, reserve, sign]",
                1,
            ),
            "publish ignores gate result": WORKFLOW.replace(
                "needs.platform_trust.result == 'success'",
                "true",
                1,
            ),
            "publish drops direct updater dependency": WORKFLOW.replace(
                "needs: [prepare, reserve, sign, verify_updater_trust, platform_trust]",
                "needs: [prepare, reserve, sign, platform_trust]",
                1,
            ),
            "aggregate gate cannot inspect skipped verifiers": WORKFLOW.replace(
                "if: always() && needs.prepare.outputs.should_build == 'true'",
                "if: needs.prepare.outputs.should_build == 'true'",
                1,
            ),
            "aggregate gate ignores policy output": WORKFLOW.replace(
                "          REQUIRED: ${{ needs.prepare.outputs.requires_platform_trust }}",
                '          REQUIRED: "false"',
                1,
            ),
            "aggregate gate accepts skipped updater verifier": WORKFLOW.replace(
                '[ "$UPDATER_RESULT" = success ]',
                '[ -n "$UPDATER_RESULT" ]',
                1,
            ),
            "aggregate gate ignores Windows failure": WORKFLOW.replace(
                '[ "$WINDOWS_RESULT" = success ]',
                '[ -n "$WINDOWS_RESULT" ]',
                1,
            ),
            "publish drops Windows ARM hash": WORKFLOW.replace(
                '"$VERIFIED_WINDOWS_ARM64_SHA256" "$winarm native trust"',
                '"$VERIFIED_WINDOWS_X64_SHA256" "$winarm native trust"',
                1,
            ),
            "publish drops asset replacement check": WORKFLOW.replace(
                "was replaced after hash verification",
                "was inspected",
            ),
            "publish skips signature hash recheck": WORKFLOW.replace(
                'verify_hash "$trust_dir/$name.sig" "$expected_sig_hash" "$name.sig"',
                'echo "$expected_sig_hash" >/dev/null',
                1,
            ),
        }
        for label, mutated in mutations.items():
            with self.subTest(label=label):
                self.assertNotEqual(mutated, WORKFLOW)
                with self.assertRaises(AssertionError):
                    self.assert_v1_trust_chain(mutated)

    def test_platform_jobs_use_canonical_draft_and_exact_asset_names(self) -> None:
        for job in ("verify_updater_trust:", "verify_macos_platform_trust:", "verify_windows_platform_trust:"):
            self.assertIn(job, WORKFLOW)
        self.assertEqual(WORKFLOW.count("source scripts/release-assets.sh"), 4)
        for exact_name in (
            'app_archive="echo_aarch64.app.tar.gz"',
            'dmg="echo_${version}_aarch64.dmg"',
            'win64="echo_${version}_x64-setup.exe"',
            'winarm="echo_${version}_arm64-setup.exe"',
        ):
            self.assertIn(exact_name, WORKFLOW)
        self.assertIn("repos/$RELEASE_ASSETS_REPO/releases/assets/$RELEASE_ASSET_LAST_ID", RELEASE_ASSETS.read_text(encoding="utf-8"))
        self.assertNotIn("grep -E '^echo_.+_x64-setup", WORKFLOW)

    def test_draft_verifiers_have_job_scoped_access_without_mutation_credentials(self) -> None:
        for job in (
            "verify_updater_trust",
            "verify_macos_platform_trust",
            "verify_windows_platform_trust",
        ):
            with self.subTest(job=job):
                block = workflow_job_block(job)
                permission = re.search(
                    r"(?m)^    permissions:\n((?:      [a-z-]+: (?:read|write|none)\n)+)",
                    block,
                )
                self.assertIsNotNone(permission)
                self.assertEqual(permission.group(1), "      contents: write\n")

                secret_names = set(re.findall(r"secrets\.([A-Z0-9_]+)", block))
                self.assertLessEqual(
                    secret_names,
                    {"GITHUB_TOKEN", "SOURCE_HANDOVER_PRIVATE_KEY"},
                    f"{job} gained a PAT or unrelated secret",
                )
                self.assertIn("GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}", block)
                for forbidden_write in (
                    "gh api -X POST",
                    "gh api -X PATCH",
                    "gh api -X PUT",
                    "gh api -X DELETE",
                    "gh release create",
                    "gh release edit",
                    "gh release delete",
                    "gh release upload",
                    "upload-release-asset.py",
                    "tauri-action",
                    "git push",
                ):
                    self.assertNotIn(forbidden_write, block)

    def test_updater_gate_binds_four_artifacts_and_four_signatures_for_all_versions(self) -> None:
        self.assertIn("verify_updater_trust:\n    needs: [prepare, reserve, sign, access_verify]", WORKFLOW)
        self.assertIn("if: needs.prepare.outputs.should_build == 'true'", WORKFLOW)
        self.assertNotIn("requires_platform_trust == 'true'\n    runs-on: ubuntu-24.04", WORKFLOW)
        self.assertIn('names=("$mac" "$linux" "$win64" "$winarm")', WORKFLOW)
        self.assertIn('release_asset_download "$name.sig"', WORKFLOW)
        for field in ("id", "sha256", "sig_id", "sig_sha256", "signed_filename"):
            self.assertIn(field, WORKFLOW)
        self.assertIn('signed_names=("echo.app.tar.gz" "$linux" "$win64" "$winarm")', WORKFLOW)
        self.assertIn("0.x release: updater and macOS platform trust gates passed", WORKFLOW)

    def test_v1_missing_signer_identities_fail_closed_and_are_documented(self) -> None:
        for variable, scope in (
            ("APPLE_TEAM_ID", "macOS releases"),
            ("APPLE_SIGNING_AUTHORITY", "macOS releases"),
            ("WINDOWS_PUBLISHER", "v1+"),
        ):
            self.assertIn(f"vars.{variable}", WORKFLOW)
            self.assertIn(f"repository variable {variable} is required for {scope}", WORKFLOW)
            self.assertIn(f"`{variable}`", PLATFORM_TRUST_DOC)

    def test_windows_signing_token_is_acquired_right_after_azure_login(self) -> None:
        login = WORKFLOW.index("      - name: Azure OIDC login for Windows signing\n")
        prepare = WORKFLOW.index("      - name: Prepare Windows cloud signing\n")
        tauri = WORKFLOW.index("      - name: Bundle and sign\n")
        self.assertLess(login, prepare)
        block = WORKFLOW[prepare:tauri]
        self.assertIn("'artifact-signing' { 'https://codesigning.azure.net/.default' }", block)
        self.assertIn("'azure-key-vault' { 'https://vault.azure.net/.default' }", block)
        self.assertIn("& az account get-access-token --scope $scope --output none", block)
        self.assertIn("throw 'signing service access token unavailable'", block)

    def _fake_release_api(self, root: pathlib.Path) -> dict[str, str]:
        """Fake `gh api` over a JSON state file; `--jq` is applied with the real jq."""
        stubs = root / "bin"
        stubs.mkdir()
        (stubs / "gh").write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, re, subprocess, sys\n"
            "args = sys.argv[1:]\n"
            "open(os.environ['CALLS'], 'a').write(' '.join(args) + '\\n')\n"
            "state = json.load(open(os.environ['STATE']))\n"
            "assert args[0] == 'api'\n"
            "method, fields, jq, path, i = 'GET', {}, None, None, 1\n"
            "while i < len(args):\n"
            "    a = args[i]\n"
            "    if a == '-X': method = args[i + 1]; i += 1\n"
            "    elif a in ('-f', '-F'):\n"
            "        k, v = args[i + 1].split('=', 1)\n"
            "        fields[k] = {'true': True, 'false': False}.get(v, v) if a == '-F' else v; i += 1\n"
            "    elif a == '--jq': jq = args[i + 1]; i += 1\n"
            "    elif a in ('--paginate', '--slurp'): pass\n"
            "    else: path = a\n"
            "    i += 1\n"
            "releases = state['releases']\n"
            "m = re.fullmatch(r'repos/o/r/releases/([0-9]+)', path or '')\n"
            "r = re.fullmatch(r'repos/o/r/actions/runs/([0-9]+)', path or '')\n"
            "if path == 'repos/o/r/releases?per_page=100': out = [releases]\n"
            "elif path == 'repos/o/r/releases' and method == 'POST':\n"
            "    out = {'id': state['next_id'], 'assets': [], 'html_url': 'u', **fields}\n"
            "    releases.append(out)\n"
            "elif m:\n"
            "    out = next(x for x in releases if x['id'] == int(m.group(1)))\n"
            "    if method == 'PATCH': out.update(fields)\n"
            "elif r and r.group(1) in state['runs']: out = {'status': state['runs'][r.group(1)]}\n"
            "else: sys.exit(1)\n"
            "json.dump(state, open(os.environ['STATE'], 'w'))\n"
            "text = json.dumps(out)\n"
            "if jq is not None:\n"
            "    text = subprocess.run(['jq', '-r', jq], input=text, capture_output=True, text=True, check=True).stdout\n"
            "sys.stdout.write(text)\n"
        )
        (stubs / "sleep").write_text("#!/bin/sh\nexit 0\n")
        for stub in ("gh", "sleep"):
            (stubs / stub).chmod(0o755)
        return {
            **os.environ,
            "PATH": f"{stubs}:{os.environ['PATH']}",
            "CALLS": str(root / "calls"),
            "STATE": str(root / "state.json"),
            "GITHUB_OUTPUT": str(root / "output"),
            "REPO": "o/r",
            "TAG": "v0.6.200",
            "PRERELEASE": "false",
            "GH_TOKEN": "t",
        }

    def test_reserve_reclaims_only_an_empty_held_draft_of_a_finished_run(self) -> None:
        script = workflow_run_block("      - id: reserve\n")

        def held(body: str, assets: int = 0) -> dict:
            return {"id": 7, "tag_name": "v0.6.200", "name": "Echo v0.6.200", "draft": True, "prerelease": False,
                    "body": body, "assets": [{"name": f"a{n}"} for n in range(assets)], "html_url": "u"}

        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            env = self._fake_release_api(root)

            def run(releases: list, runs: dict, mode: str = "draft_stable", run_id: str = "200"):
                (root / "state.json").write_text(json.dumps({"releases": releases, "runs": runs, "next_id": 900}))
                (root / "calls").write_text("")
                (root / "output").write_text("")
                proc = subprocess.run(["bash", "-c", script], cwd=root, check=False, capture_output=True, text=True,
                                      env={**env, "MODE": mode, "GITHUB_RUN_ID": run_id})
                state = json.loads((root / "state.json").read_text())
                return proc, state, (root / "output").read_text(), (root / "calls").read_text()

            # A fresh held draft names the run that reserved it.
            proc, state, output, _ = run([], {})
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(state["releases"][0]["body"], "ECHO_HELD_STABLE_V1\nECHO_RESERVED_BY_RUN=200")
            self.assertIn("release_id=900", output)

            # An empty held draft of a finished run is taken over and renamed to this run.
            proc, state, output, calls = run([held("ECHO_HELD_STABLE_V1\nECHO_RESERVED_BY_RUN=100")], {"100": "completed"})
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("reclaim empty held draft 7", proc.stdout)
            self.assertEqual(state["releases"][0]["body"], "ECHO_HELD_STABLE_V1\nECHO_RESERVED_BY_RUN=200")
            self.assertEqual(state["releases"][0]["tag_name"], "v0.6.200")
            self.assertIn("release_id=7", output)
            self.assertLess(calls.index("actions/runs/100"), calls.index("-X PATCH"))

            owned = "ECHO_HELD_STABLE_V1\nECHO_RESERVED_BY_RUN=100"
            for releases, runs, mode, run_id in (
                ([held(owned)], {"100": "in_progress"}, "draft_stable", "200"),
                ([held(owned)], {"100": "waiting"}, "draft_stable", "200"),
                ([held(owned)], {"100": "queued"}, "draft_stable", "200"),
                ([held(owned)], {}, "draft_stable", "200"),
                ([held(owned, assets=1)], {"100": "completed"}, "draft_stable", "200"),
                ([held("ECHO_HELD_STABLE_V1")], {"100": "completed"}, "draft_stable", "200"),
                ([held(owned)], {"100": "completed"}, "draft_stable", "100"),
                ([held(owned + "\nECHO_RESERVED_BY_RUN=101")], {"100": "completed", "101": "completed"}, "draft_stable", "200"),
                ([held(owned)], {"100": "completed"}, "stable", "200"),
                ([held(owned)], {"100": "completed"}, "draft_rc", "200"),
                ([held(owned), held(owned)], {"100": "completed"}, "draft_stable", "200"),
                ([{**held(owned), "draft": False}], {"100": "completed"}, "draft_stable", "200"),
            ):
                with self.subTest(body=releases[0]["body"], runs=runs, mode=mode, run_id=run_id, n=len(releases)):
                    proc, state, output, calls = run(releases, runs, mode, run_id)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertNotIn("-X PATCH", calls)
                    self.assertNotIn("-X POST", calls)
                    self.assertNotIn("release_id=", output)

    def test_sign_job_refuses_to_upload_into_a_draft_another_run_owns(self) -> None:
        script = workflow_run_block("      - name: Confirm this run still owns the reserved draft\n")
        # The check is the last step before the upload.
        confirm = WORKFLOW.index("      - name: Confirm this run still owns the reserved draft\n")
        following = WORKFLOW.index("\n      - name: ", confirm + 1) + 1
        self.assertTrue(WORKFLOW.startswith(
            "      - name: Upload the signed files into the reserved draft\n", following))
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            env = self._fake_release_api(root)
            for body, run_id, allowed in (
                ("ECHO_HELD_STABLE_V1\nECHO_RESERVED_BY_RUN=200", "200", True),
                ("ECHO_HELD_STABLE_V1\r\nECHO_RESERVED_BY_RUN=200", "200", True),
                ("", "200", True),
                ("ECHO_HELD_STABLE_V1", "200", True),
                ("ECHO_HELD_STABLE_V1\nECHO_RESERVED_BY_RUN=300", "200", False),
                ("ECHO_HELD_STABLE_V1\nECHO_RESERVED_BY_RUN=200\nECHO_RESERVED_BY_RUN=300", "200", False),
                ("ECHO_HELD_STABLE_V1\nECHO_RESERVED_BY_RUN=x", "200", False),
            ):
                with self.subTest(body=body, run_id=run_id):
                    release = {"id": 7, "tag_name": "v0.6.200", "draft": True, "prerelease": False,
                               "body": body, "assets": []}
                    (root / "state.json").write_text(json.dumps({"releases": [release], "runs": {}, "next_id": 900}))
                    (root / "calls").write_text("")
                    proc = subprocess.run(["bash", "-c", script], cwd=root, check=False, capture_output=True, text=True,
                                          env={**env, "RELEASE_ID": "7", "GITHUB_RUN_ID": run_id})
                    self.assertEqual(proc.returncode == 0, allowed, proc.stderr)
            (root / "state.json").write_text(json.dumps({"releases": [], "runs": {}, "next_id": 900}))
            missing = subprocess.run(["bash", "-c", script], cwd=root, check=False, capture_output=True, text=True,
                                     env={**env, "RELEASE_ID": "7", "GITHUB_RUN_ID": "200"})
            self.assertNotEqual(missing.returncode, 0)

    def test_dmg_is_notarized_and_stapled_before_anything_is_uploaded(self) -> None:
        script = workflow_run_block("      - name: Notarize and staple the macOS DMG\n")
        self.assertNotIn("--password", script)
        self.assertNotRegex(script, r"\bgh\b|upload")
        sign = workflow_job_block("sign")
        self.assertLess(sign.index("- name: Notarize and staple the macOS DMG\n"),
                        sign.index("- name: Upload the signed files into the reserved draft\n"))
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            bundle = root / "src-tauri/target/aarch64-apple-darwin/release/bundle/dmg"
            bundle.mkdir(parents=True)
            (bundle / "echo_0.6.96_aarch64.dmg").write_bytes(b"dmg")
            stubs = root / "bin"
            stubs.mkdir()
            (stubs / "xcrun").write_text(
                "#!/bin/bash\necho \"xcrun $1 $2\" >> \"$CALLS\"\n"
                "if [ \"$1\" = notarytool ]; then echo \"{\\\"status\\\": \\\"$NOTARY_STATUS\\\"}\"; fi\n"
                "if [ \"$1\" = stapler ] && [ -n \"${STAPLE_FAIL:-}\" ]; then exit 65; fi\n"
            )
            (stubs / "xcrun").chmod(0o755)
            key = root / "key.p8"
            key.write_text("k")
            base = {
                **os.environ,
                "PATH": f"{stubs}:{os.environ['PATH']}",
                "RUNNER_TEMP": temporary,
                "CALLS": str(root / "calls"),
                "APPLE_NOTARIZE_METHOD": "api-key",
                "APPLE_API_KEY_PATH": str(key),
                "APPLE_API_KEY": "K",
                "APPLE_API_ISSUER": "I",
                "TAG": "v0.6.96",
                "NOTARY_STATUS": "Accepted",
            }

            def run(**overrides):
                (root / "calls").write_text("")
                return subprocess.run(
                    ["bash", "-c", script], cwd=root, env={**base, **overrides},
                    check=False, capture_output=True, text=True,
                )

            ok = run()
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual((root / "calls").read_text().split("\n")[:3],
                             ["xcrun notarytool submit", "xcrun stapler staple", "xcrun stapler validate"])
            for overrides in (
                {"NOTARY_STATUS": "Invalid"},
                {"NOTARY_STATUS": ""},
                {"STAPLE_FAIL": "1"},
                {"APPLE_NOTARIZE_METHOD": "apple-id"},
                {"APPLE_API_KEY_PATH": str(root / "missing.p8")},
                {"TAG": "v0.6.97"},
            ):
                with self.subTest(overrides=overrides):
                    self.assertNotEqual(run(**overrides).returncode, 0)

    def test_macos_verifier_requires_notarized_developer_id_source_and_apple_anchor(self) -> None:
        verifier = MACOS_VERIFIER.read_text(encoding="utf-8")
        self.assertIn("grep -Fqx 'source=Notarized Developer ID'", verifier)
        self.assertIn('anchor apple generic and certificate leaf[subject.OU] = \\"$expected_team_id\\"', verifier)
        self.assertIn('verify_apple_anchor "$app" "$label"', verifier)
        self.assertIn('verify_gatekeeper_source "$label" --type execute "$app"', verifier)
        self.assertIn('verify_apple_anchor "$dmg" "DMG"', verifier)
        self.assertIn('verify_gatekeeper_source "DMG" --type open --context context:primary-signature "$dmg"', verifier)
        self.assertNotIn("spctl --assess --type execute --verbose=4 \"$app\"\n", verifier)

    def test_every_macos_release_requires_native_trust(self) -> None:
        self.assertIn(
            "requires_macos_trust: ${{ steps.policy.outputs.requires_macos_trust }}", WORKFLOW
        )
        self.assertIn(
            "verify_macos_platform_trust:\n    needs: [prepare, reserve, sign]\n"
            "    if: needs.prepare.outputs.should_build == 'true' && "
            "needs.prepare.outputs.requires_macos_trust == 'true'",
            WORKFLOW,
        )
        self.assertIn("MAC_TRUST_REQUIRED: ${{ needs.prepare.outputs.requires_macos_trust }}", WORKFLOW)
        promote = (ROOT / ".github" / "workflows" / "promote-stable.yml").read_text(encoding="utf-8")
        self.assertIn("if: needs.proof.outputs.requires_macos_trust == 'true'", promote)

    def test_promote_native_gate_runtime_is_fail_closed(self) -> None:
        promote = (ROOT / ".github" / "workflows" / "promote-stable.yml").read_text(encoding="utf-8")
        start = promote.index("      - name: Require native macOS gate always")
        run_index = promote.index("\n        run: |\n", start) + len("\n        run: |\n")
        lines = []
        for line in promote[run_index:].splitlines():
            if line and not line.startswith("          "):
                break
            lines.append(line[10:] if line else "")
        script = "\n".join(lines) + "\n"
        good = "a" * 64
        base = {**os.environ, "MAC_REQUIRED": "true", "REQUIRED": "false", "MAC_RESULT": "success",
                "WINDOWS_RESULT": "skipped", "MAC_APP": good, "MAC_DMG": good, "WIN64": "", "WINARM": ""}
        run = lambda env: subprocess.run(["bash", "-c", script], env=env, check=False, capture_output=True, text=True)
        self.assertEqual(run(base).returncode, 0, run(base).stderr)
        v1 = {**base, "REQUIRED": "true", "WINDOWS_RESULT": "success", "WIN64": good, "WINARM": good}
        self.assertEqual(run(v1).returncode, 0, run(v1).stderr)
        for env in (
            {**base, "MAC_REQUIRED": "false"}, {**base, "MAC_REQUIRED": ""},
            {**base, "MAC_RESULT": "skipped"}, {**base, "MAC_RESULT": "failure"},
            {**base, "MAC_REQUIRED": "false", "MAC_RESULT": "skipped"},
            {**base, "MAC_APP": ""}, {**base, "MAC_DMG": "A" * 64},
            {**base, "REQUIRED": "unexpected"}, {**base, "WINDOWS_RESULT": "success"},
            {**v1, "WINDOWS_RESULT": "skipped"}, {**v1, "WINARM": ""},
        ):
            with self.subTest(env={k: env[k] for k in ("MAC_REQUIRED", "REQUIRED", "MAC_RESULT", "WINDOWS_RESULT")}):
                self.assertNotEqual(run(env).returncode, 0)
        for tag in ("v0.6.96", "v1.0.0"):
            result = subprocess.run(
                ["bash", str(POLICY), "workflow_dispatch", tag, tag, "stable"],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("requires_macos_trust=true\n", result.stdout)

    def test_azure_access_is_limited_to_opt_in_signing_scope(self) -> None:
        self.assertEqual(azure_signing_scope_errors(WORKFLOW), [])

    def test_azure_scope_rejects_missing_conditions_and_oidc_permission_leaks(self) -> None:
        sign = workflow_job_block("sign")
        cloud_condition = (
            "        if: runner.os == 'Windows' && (vars.WINDOWS_SIGNING_BACKEND == 'artifact-signing' "
            "|| vars.WINDOWS_SIGNING_BACKEND == 'azure-key-vault')\n"
        )
        for step in re.finditer(r"(?ms)^      - .*?(?=^      - |\Z)", sign):
            text = step.group(0)
            if "azure" not in text.replace("azure-key-vault", "").lower():
                continue
            self.assertIn(cloud_condition, text)
            with self.subTest(step=text.splitlines()[0]):
                mutant = WORKFLOW.replace(text, text.replace(cloud_condition, "", 1), 1)
                self.assertTrue(azure_signing_scope_errors(mutant))
        mutants = {
            "workflow permission": WORKFLOW.replace("permissions:\n", "permissions:\n  id-token: write\n", 1),
            "other job permission": WORKFLOW.replace("  prepare:\n", "  prepare:\n    permissions:\n      id-token: write\n", 1),
            "build job permission": WORKFLOW.replace(
                "    permissions:\n      contents: read\n    outputs:", "    permissions:\n      contents: read\n      id-token: write\n    outputs:", 1),
            "workflow Azure variable": WORKFLOW.replace("\njobs:\n", "\nenv:\n  AZURE_CLIENT_ID: synthetic\n\njobs:\n", 1),
        }
        for label, mutant in mutants.items():
            with self.subTest(mutation=label):
                self.assertNotEqual(mutant, WORKFLOW)
                self.assertTrue(azure_signing_scope_errors(mutant))


RESTORE_STEP = "      - name: Verify the earlier release and mark it as Latest\n"


class RestoreLatestContract(unittest.TestCase):
    """Manual return of Latest to an earlier stable release: gated, serialized and fail-closed."""

    def test_workflow_is_manual_gated_serialized_and_least_privilege(self) -> None:
        header, jobs = RESTORE_WORKFLOW.split("\njobs:\n", 1)
        self.assertRegex(header, r"(?m)^on:\n  workflow_dispatch:\n    inputs:\n")
        for trigger in ("push:", "pull_request", "schedule:", "repository_dispatch:", "workflow_call:", "workflow_run:"):
            self.assertNotIn(trigger, RESTORE_WORKFLOW)
        self.assertIn("\npermissions:\n  contents: read\n", header)
        self.assertNotIn(": write", header)
        self.assertRegex(header, r"\nconcurrency:\n  group: echo-release-build\n  cancel-in-progress: false\n")
        self.assertEqual(re.findall(r"(?m)^  ([A-Za-z0-9_-]+):\n", jobs), ["restore"])
        self.assertIn("    runs-on: ubuntu-24.04\n", jobs)
        self.assertEqual(re.findall(r"(?m)^    environment: (.+)$", jobs), ["release-signing"])
        self.assertIn("    permissions:\n      contents: write\n    steps:\n", jobs)
        self.assertEqual(RESTORE_WORKFLOW.count(": write"), 1)
        self.assertEqual(re.findall(r"secrets\.([A-Za-z0-9_]+)", RESTORE_WORKFLOW), ["GITHUB_TOKEN"])
        self.assertNotIn("uses:", RESTORE_WORKFLOW)

    def test_inputs_reach_the_script_only_through_env(self) -> None:
        script = workflow_run_block(RESTORE_STEP, RESTORE_WORKFLOW)
        self.assertEqual(RESTORE_WORKFLOW.count("run:"), 1)
        self.assertTrue(script.startswith("set -euo pipefail\n"))
        self.assertNotIn("${{", script)
        self.assertEqual(
            re.findall(r"\$\{\{ inputs\.[^}]*\}\}", RESTORE_WORKFLOW),
            ["${{ inputs.release_tag }}", "${{ inputs.current_latest }}"],
        )
        self.assertIn("\n          TARGET: ${{ inputs.release_tag }}\n", RESTORE_WORKFLOW)
        self.assertIn("\n          CURRENT: ${{ inputs.current_latest }}\n", RESTORE_WORKFLOW)

    def test_only_write_is_make_latest_after_every_check(self) -> None:
        script = workflow_run_block(RESTORE_STEP, RESTORE_WORKFLOW)
        lowered = RESTORE_WORKFLOW.lower()
        for forbidden in ("--admin", "delete", "gh release", "upload", "-x post", "-x put", "git tag", "git push"):
            self.assertNotIn(forbidden, lowered)
        self.assertEqual(script.count("-X "), 1)
        self.assertEqual(re.findall(r"(?m)^.*-X PATCH.*$", script),
                         ['gh api -X PATCH "repos/$REPO/releases/$target_id" -f make_latest=true >/dev/null'])
        order = [
            '[[ "$TARGET" =~ $stable ]]',
            '[[ "$CURRENT" =~ $stable ]]',
            '[ "$TARGET" != "$CURRENT" ]',
            '[ "$latest" = "$CURRENT" ]',
            "'.draft == false'",
            "'.prerelease == false'",
            "'.tag_name == $tag'",
            'version_lt "${TARGET#v}" "${CURRENT#v}"',
            '[ "$manifests" = 1 ]',
            '[ "$manifest_version" = "${TARGET#v}" ]',
            "-X PATCH",
            '[ "$after" = "$TARGET" ] || fail',
            'echo "restored Latest to $TARGET (was $CURRENT)"',
        ]
        positions = [script.index(marker) for marker in order]
        self.assertEqual(positions, sorted(positions))

    @staticmethod
    def _release(release_id: int, tag: str, *, draft: bool = False, prerelease: bool = False,
                 manifests: int = 1) -> dict:
        assets = [{"id": 500 + release_id * 10 + n, "name": "latest.json"} for n in range(manifests)]
        assets.append({"id": 900 + release_id, "name": f"echo_{tag[1:]}_x64-setup.exe"})
        return {"id": release_id, "tag_name": tag, "draft": draft, "prerelease": prerelease, "assets": assets}

    def _fake_github(self, root: pathlib.Path) -> dict[str, str]:
        """Fake `gh api` for release reads, asset downloads and release PATCH; `--jq` uses the real jq."""
        stubs = root / "bin"
        stubs.mkdir()
        (stubs / "gh").write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, re, subprocess, sys\n"
            "args = sys.argv[1:]\n"
            "if not args or args[0] != 'api': sys.exit('unexpected gh command')\n"
            "method, fields, headers, jq, path, i = 'GET', {}, [], None, None, 1\n"
            "while i < len(args):\n"
            "    a = args[i]\n"
            "    if a == '-X': method = args[i + 1]; i += 1\n"
            "    elif a in ('-f', '-F'): k, v = args[i + 1].split('=', 1); fields[k] = v; i += 1\n"
            "    elif a == '-H': headers.append(args[i + 1]); i += 1\n"
            "    elif a == '--jq': jq = args[i + 1]; i += 1\n"
            "    elif a.startswith('-') or path is not None: sys.exit('unexpected argument ' + a)\n"
            "    else: path = a\n"
            "    i += 1\n"
            "with open(os.environ['CALLS'], 'a') as log:\n"
            "    log.write(json.dumps({'method': method, 'path': path, 'fields': fields, 'headers': headers}) + '\\n')\n"
            "state = json.load(open(os.environ['STATE']))\n"
            "releases = state['releases']\n"
            "by_id = re.fullmatch(r'repos/o/r/releases/([0-9]+)', path or '')\n"
            "by_tag = re.fullmatch(r'repos/o/r/releases/tags/(.+)', path or '')\n"
            "asset = re.fullmatch(r'repos/o/r/releases/assets/([0-9]+)', path or '')\n"
            "def release(match):\n"
            "    found = [r for r in releases if match(r)]\n"
            "    if not found: sys.exit('HTTP 404: Not Found')\n"
            "    return found[0]\n"
            "if method == 'GET' and path == 'repos/o/r/releases/latest':\n"
            "    if 'pending_latest' in state:\n"
            "        if state['lag'] > 0: state['lag'] -= 1\n"
            "        else: state['latest'] = state.pop('pending_latest')\n"
            "    json.dump(state, open(os.environ['STATE'], 'w'))\n"
            "    out = json.dumps(release(lambda r: r['tag_name'] == state['latest']))\n"
            "elif method == 'GET' and by_tag:\n"
            "    tag = by_tag.group(1)\n"
            "    wanted = state['tag_lookup'].get(tag)\n"
            "    out = json.dumps(release(lambda r: r['id'] == wanted if wanted else r['tag_name'] == tag))\n"
            "elif method == 'GET' and asset:\n"
            "    if asset.group(1) not in state['asset_bodies']: sys.exit('HTTP 404: Not Found')\n"
            "    if 'Accept: application/octet-stream' in headers: out = state['asset_bodies'][asset.group(1)]\n"
            "    else: out = json.dumps({'id': int(asset.group(1)), 'name': 'latest.json', 'state': 'uploaded'})\n"
            "elif method == 'PATCH' and by_id:\n"
            "    target = release(lambda r: r['id'] == int(by_id.group(1)))\n"
            "    if fields.get('make_latest') == 'true' and not state['latest_sticks']:\n"
            "        state['pending_latest'] = target['tag_name']\n"
            "    json.dump(state, open(os.environ['STATE'], 'w'))\n"
            "    out = json.dumps(target)\n"
            "else: sys.exit(f'unexpected call {method} {path}')\n"
            "if jq is not None:\n"
            "    out = subprocess.run(['jq', '-r', jq], input=out, capture_output=True, text=True, check=True).stdout\n"
            "sys.stdout.write(out)\n"
        )
        (stubs / "sleep").write_text("#!/bin/sh\nexit 0\n")
        for stub in ("gh", "sleep"):
            (stubs / stub).chmod(0o755)
        return {
            **os.environ,
            "PATH": f"{stubs}:{os.environ['PATH']}",
            "CALLS": str(root / "calls"),
            "STATE": str(root / "state.json"),
            "REPO": "o/r",
            "GH_TOKEN": "t",
        }

    def _run_restore(self, root: pathlib.Path, env: dict[str, str], target: str, current: str,
                     releases: list[dict], latest: str | None, *, bodies: dict | None = None,
                     latest_sticks: bool = False, lag: int = 0, tag_lookup: dict | None = None):
        asset_bodies = {
            str(asset["id"]): json.dumps({"version": release["tag_name"][1:], "platforms": {}})
            for release in releases for asset in release["assets"] if asset["name"] == "latest.json"
        }
        for asset_id, body in (bodies or {}).items():
            if body is None:
                asset_bodies.pop(asset_id, None)
            else:
                asset_bodies[asset_id] = body
        state = {"releases": releases, "latest": latest, "asset_bodies": asset_bodies,
                 "latest_sticks": latest_sticks, "lag": lag, "tag_lookup": tag_lookup or {}}
        (root / "state.json").write_text(json.dumps(state))
        (root / "calls").write_text("")
        proc = subprocess.run(
            ["bash", "-c", workflow_run_block(RESTORE_STEP, RESTORE_WORKFLOW)],
            cwd=root, env={**env, "TARGET": target, "CURRENT": current},
            check=False, capture_output=True, text=True,
        )
        calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
        return proc, json.loads((root / "state.json").read_text()), calls

    def test_restores_only_the_verified_earlier_release(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            env = self._fake_github(root)
            for target, current, lag in (
                ("v0.6.99", "v0.6.100", 0),
                ("v0.9.5", "v1.0.0", 0),
                ("v1.2.3", "v1.10.0", 0),
                ("v1.9.9", "v2.0.0", 0),
                ("v0.6.98", "v0.6.100", 2),
            ):
                with self.subTest(target=target, current=current, lag=lag):
                    releases = [self._release(7, target), self._release(8, current),
                                self._release(9, "v9.0.0-rc.1", draft=True, prerelease=True)]
                    proc, state, calls = self._run_restore(root, env, target, current, releases, current, lag=lag)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertIn(f"restored Latest to {target} (was {current})\n", proc.stdout)
                    self.assertEqual(state["latest"], target)
                    writes = [call for call in calls if call["method"] != "GET"]
                    self.assertEqual(writes, [{"method": "PATCH", "path": "repos/o/r/releases/7",
                                               "fields": {"make_latest": "true"}, "headers": []}])
                    downloads = [call for call in calls if "/releases/assets/" in call["path"]]
                    self.assertEqual(downloads, [{"method": "GET", "path": "repos/o/r/releases/assets/570",
                                                  "fields": {}, "headers": ["Accept: application/octet-stream"]}])
                    patch = calls.index(writes[0])
                    self.assertEqual(calls[-1]["path"], "repos/o/r/releases/latest")
                    self.assertEqual(len(calls) - patch - 1, lag + 1)

    def test_refuses_every_unverified_restore_without_any_write(self) -> None:
        older, current, newer = "v0.6.99", "v0.6.100", "v0.6.101"
        valid = [self._release(7, older), self._release(8, current), self._release(9, newer)]
        cases = {
            "target with rc suffix": dict(target="v0.6.99-rc.1", error="release_tag must be a suffixless vX.Y.Z"),
            "target without v": dict(target="0.6.99", error="release_tag must be a suffixless vX.Y.Z"),
            "target with two parts": dict(target="v0.6", error="release_tag must be a suffixless vX.Y.Z"),
            "target with a second line": dict(target="v0.6.99\nv0.6.98", error="release_tag must be a suffixless vX.Y.Z"),
            "target empty": dict(target="", error="release_tag must be a suffixless vX.Y.Z"),
            "current with rc suffix": dict(current="v0.6.100-rc.1", error="current_latest must be a suffixless vX.Y.Z"),
            "current with build suffix": dict(current="v0.6.100+1", error="current_latest must be a suffixless vX.Y.Z"),
            "current empty": dict(current="", error="current_latest must be a suffixless vX.Y.Z"),
            "target equals current": dict(target=current, error="release_tag equals current_latest"),
            "current is no longer Latest": dict(latest=newer, error=f"Latest is {newer}, not {current}"),
            "no Latest at all": dict(latest=None, error="cannot read the current Latest release"),
            "target missing": dict(target="v0.6.98", error="release v0.6.98 not found"),
            "target is a draft": dict(releases=[self._release(7, older, draft=True)] + valid[1:],
                                      error=f"release {older} is a draft"),
            "target is a prerelease": dict(releases=[self._release(7, older, prerelease=True)] + valid[1:],
                                           error=f"release {older} is a prerelease"),
            "lookup returns another release": dict(releases=valid + [self._release(6, "v0.6.97")],
                                                   tag_lookup={older: 6},
                                                   error=f"lookup for {older} returned another release"),
            "target is newer": dict(target=newer, error=f"{newer} is not older than {current}"),
            "target newer only as a number": dict(target="v0.6.100", current="v0.6.99", latest="v0.6.99",
                                                  releases=[self._release(7, "v0.6.100"), self._release(8, "v0.6.99")],
                                                  error="v0.6.100 is not older than v0.6.99"),
            "target newer by major": dict(target="v10.0.0", current="v9.0.0", latest="v9.0.0",
                                          releases=[self._release(7, "v10.0.0"), self._release(8, "v9.0.0")],
                                          error="v10.0.0 is not older than v9.0.0"),
            "same version with leading zero": dict(target="v0.6.0100", releases=[self._release(7, "v0.6.0100")] + valid[1:],
                                                   error=f"v0.6.0100 is not older than {current}"),
            "latest.json missing": dict(releases=[self._release(7, older, manifests=0)] + valid[1:],
                                        error=f"release {older} has 0 latest.json assets, expected exactly one"),
            "latest.json twice": dict(releases=[self._release(7, older, manifests=2)] + valid[1:],
                                      error=f"release {older} has 2 latest.json assets, expected exactly one"),
            "latest.json with invalid asset id": dict(
                releases=[{**self._release(7, older), "assets": [{"id": "x1", "name": "latest.json"}]}] + valid[1:],
                error=f"latest.json of {older} has an invalid asset id"),
            "latest.json names another version": dict(bodies={"570": json.dumps({"version": "0.6.100"})},
                                                      error=f"latest.json of {older} does not name version 0.6.99"),
            "latest.json version is no string": dict(bodies={"570": '{"version": 0.6}'},
                                                     error=f"cannot read the version from latest.json of {older}"),
            "latest.json without version": dict(bodies={"570": "{}"},
                                                error=f"cannot read the version from latest.json of {older}"),
            "latest.json download fails": dict(bodies={"570": None},
                                               error=f"cannot read the version from latest.json of {older}"),
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            env = self._fake_github(root)
            for label, case in cases.items():
                with self.subTest(label):
                    latest = case.get("latest", current)
                    proc, state, calls = self._run_restore(
                        root, env, case.get("target", older), case.get("current", current),
                        case.get("releases", valid), latest,
                        bodies=case.get("bodies"), tag_lookup=case.get("tag_lookup"),
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("::error::" + case["error"] + "\n", proc.stdout)
                    self.assertEqual([call for call in calls if call["method"] != "GET"], [])
                    self.assertEqual(state["latest"], latest)
                    self.assertNotIn("restored Latest", proc.stdout)

    def test_fails_when_latest_does_not_switch_after_the_update(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            env = self._fake_github(root)
            releases = [self._release(7, "v0.6.99"), self._release(8, "v0.6.100")]
            proc, state, calls = self._run_restore(root, env, "v0.6.99", "v0.6.100", releases, "v0.6.100",
                                                   latest_sticks=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("::error::Latest is v0.6.100 after the update, expected v0.6.99\n", proc.stdout)
            self.assertNotIn("restored Latest", proc.stdout)
            writes = [index for index, call in enumerate(calls) if call["method"] != "GET"]
            self.assertEqual(len(writes), 1)
            readbacks = calls[writes[0] + 1:]
            self.assertEqual([call["path"] for call in readbacks], ["repos/o/r/releases/latest"] * 5)
            self.assertEqual(state["latest"], "v0.6.100")


class ReleasePolicyContract(unittest.TestCase):
    def run_policy(self, event: str, ref: str, tag: str, mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(POLICY), event, ref, tag, mode],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )

    def test_manual_stable_and_draft_rc_are_accepted(self) -> None:
        stable = self.run_policy("workflow_dispatch", "v0.5.166", "v0.5.166", "stable")
        self.assertEqual(stable.returncode, 0, stable.stderr)
        self.assertEqual(
            stable.stdout,
            "release_mode=stable\n"
            "prerelease=false\n"
            "requires_platform_trust=false\n"
            "requires_macos_trust=true\n",
        )

        rc = self.run_policy("workflow_dispatch", "v0.5.166-rc.1", "v0.5.166-rc.1", "draft_rc")
        self.assertEqual(rc.returncode, 0, rc.stderr)
        self.assertEqual(
            rc.stdout,
            "release_mode=draft_rc\n"
            "prerelease=true\n"
            "requires_platform_trust=false\n"
            "requires_macos_trust=true\n",
        )

    def test_major_one_and_later_require_platform_trust_for_stable_and_rc(self) -> None:
        cases = (
            ("workflow_dispatch", "v1.0.0", "stable"),
            ("schedule", "v2.3.4", "stable"),
            ("workflow_dispatch", "v1.0.0-rc.1", "draft_rc"),
            ("workflow_dispatch", "v12.0.1-rc.99", "draft_rc"),
        )
        for event, ref, mode in cases:
            with self.subTest(ref=ref, mode=mode):
                result = self.run_policy(event, ref, ref, mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("requires_platform_trust=true\n", result.stdout)

    def test_zero_major_never_requires_platform_trust(self) -> None:
        for ref, mode in (
            ("v0.999.999", "stable"),
            ("v0.999.999-rc.7", "draft_rc"),
        ):
            with self.subTest(ref=ref, mode=mode):
                result = self.run_policy("workflow_dispatch", ref, ref, mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("requires_platform_trust=false\n", result.stdout)

    def test_automation_cannot_select_draft_rc(self) -> None:
        for event in ("schedule", "repository_dispatch", "push", ""):
            with self.subTest(event=event):
                result = self.run_policy(event, "v0.5.166-rc.1", "v0.5.166-rc.1", "draft_rc")
                self.assertNotEqual(result.returncode, 0)

    def test_stable_rejects_suffixes_and_malformed_values(self) -> None:
        cases = (
            ("v0.5.166-rc.1", "v0.5.166-rc.1"),
            ("v0.5.166", "v0.5.166-rc.1"),
            ("v0.5.166", "v0.5.167"),
            ("v1.0.0", "v0.9.999"),
            ("v0.5.166;touch-pwned", "v0.5.166"),
            ("v01.0.0", "v01.0.0"),
            ("v1.00.0", "v1.00.0"),
            ("v1.0.00", "v1.0.00"),
            ("", "v0.5.166"),
            ("v0.5", "v0.5"),
        )
        for ref, tag in cases:
            with self.subTest(ref=ref, tag=tag):
                result = self.run_policy("workflow_dispatch", ref, tag, "stable")
                self.assertNotEqual(result.returncode, 0)

    def test_draft_rc_rejects_wrong_shape_or_mismatched_tag(self) -> None:
        cases = (
            ("v0.5.166", "v0.5.166"),
            ("v0.5.166-alpha.1", "v0.5.166-alpha.1"),
            ("v0.5.166-rc.0", "v0.5.166-rc.0"),
            ("v0.5.166-RC.1", "v0.5.166-RC.1"),
            ("v0.5.166-rc.1", "v0.5.166-rc.2"),
            ("v0.5.166-rc.1\nforged", "v0.5.166-rc.1\nforged"),
        )
        for ref, tag in cases:
            with self.subTest(ref=ref, tag=tag):
                result = self.run_policy("workflow_dispatch", ref, tag, "draft_rc")
                self.assertNotEqual(result.returncode, 0)


def source_step(workflow: str) -> str:
    match = re.search(r"(?ms)^      - id: source\n.*?(?=^      - |^  [A-Za-z0-9_-]+:\n)", workflow)
    if match is None:
        raise AssertionError("source step missing")
    return match.group(0)


class SourceOnMainContract(unittest.TestCase):
    """A release may only be built from a commit that is part of the source main line."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        repo = pathlib.Path(cls.tmp.name) / "source"
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

        def git(*args: str) -> str:
            return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                                  text=True, env=env).stdout.strip()

        repo.mkdir()
        git("init", "-q", "-b", "main")
        git("commit", "-q", "--allow-empty", "-m", "base")
        cls.base = git("rev-parse", "HEAD")
        git("commit", "-q", "--allow-empty", "-m", "release on main")
        cls.on_main = git("rev-parse", "HEAD")
        git("switch", "-q", "-c", "side", cls.base)
        git("commit", "-q", "--allow-empty", "-m", "release on a side line")
        cls.side = git("rev-parse", "HEAD")
        git("switch", "-q", "main")
        git("update-ref", "refs/remotes/source/main", cls.on_main)
        cls.repo = repo

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def check(self, commit: str, ref: str = "refs/remotes/source/main") -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", str(ON_MAIN), str(self.repo), commit, ref],
                              cwd=ROOT, check=False, capture_output=True, text=True)

    def test_head_and_ancestors_of_main_are_accepted(self) -> None:
        for commit in (self.on_main, self.base):
            with self.subTest(commit=commit):
                result = self.check(commit)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_side_line_unknown_and_malformed_commits_are_refused(self) -> None:
        for commit, message in (
            (self.side, "is not part of main"),
            ("f" * 40, "is unknown on main"),
            (self.on_main[:12], "exact 40-character SHA"),
            ("", "exact 40-character SHA"),
        ):
            with self.subTest(commit=commit):
                result = self.check(commit)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)

    def test_missing_main_line_fails_closed(self) -> None:
        result = self.check(self.on_main, "refs/remotes/source/absent")
        self.assertEqual(result.returncode, 1)
        self.assertIn("main line is not available", result.stderr)

    def test_build_checks_every_source_path_before_pinning(self) -> None:
        step = source_step(WORKFLOW)
        self.assertIn('"+refs/heads/main:refs/remotes/source/main"', step)
        self.assertIn("--filter=tree:0", step)
        check = 'bash scripts/require-source-on-main.sh "$source_git" "$commit" refs/remotes/source/main'
        self.assertEqual(step.count(check), 1)
        # The check runs after both the SHA and the tag path, and before the commit is published.
        self.assertLess(step.index("\n          fi\n"), step.index(check))
        self.assertLess(step.index(check), step.index('echo "commit=$commit" >> "$GITHUB_OUTPUT"'))
        self.assertEqual(step.count('>> "$GITHUB_OUTPUT"'), 1)
        self.assertNotIn("exit 0", step)
        # Read access ends after the last Git command and before anything else runs.
        self.assertLess(step.index("source_access_open\n"), step.index("git ls-remote"))
        self.assertLess(step.index("refs/remotes/source/main\" 2>/dev/null"), step.index("source_access_close\n"))
        self.assertLess(step.index("source_access_close\n"), step.index(check))


class VersionLookup(unittest.TestCase):
    def look_up(self, git: str) -> tuple[int, str, str]:
        """Run the real scheduled branch of the pick step with a fake git and a gh that knows v0.6.9 as published."""
        step = WORKFLOW.split("      - id: pick\n", 1)[1].split("        run: |\n", 1)[1].split("\n      - id: policy\n", 1)[0]
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root / "scripts").mkdir()
            shutil.copy2(ROOT / "scripts/source-access.sh", root / "scripts")
            (root / "bin").mkdir()
            for name, body in (("git", git), ("gh", 'case "$3 $*" in "v0.6.9 "*isDraft*) echo false;; *) exit 1;; esac')):
                (root / "bin" / name).write_text("#!/bin/sh\n" + body + "\n")
                (root / "bin" / name).chmod(0o755)
            (root / "out").touch()
            result = subprocess.run(["bash", "-c", textwrap.dedent(step)], cwd=root, check=False, capture_output=True, text=True, env={
                "PATH": f"{root / 'bin'}:{os.environ['PATH']}", "EV": "schedule", "SOURCE_REPO": "example/source", "THIS_REPO": "example/releases",
                "SOURCE_READ_TOKEN": "ghs_" + "a" * 36, "GITHUB_OUTPUT": str(root / "out")})
            return result.returncode, result.stdout, (root / "out").read_text()

    def test_failed_or_empty_lookup_is_an_error(self) -> None:
        for name, git in (("failed", "exit 128"), ("empty", "exit 0"), ("candidates only", "echo 'x refs/tags/v1.0.0-rc.3'")):
            with self.subTest(name=name):
                code, out, written = self.look_up(git)
                self.assertEqual((code, written), (1, ""), out)
                self.assertIn("::error title=Version lookup failed::", out)

    def test_published_version_is_left_alone_and_a_new_one_is_built(self) -> None:
        self.assertEqual(self.look_up("echo 'x refs/tags/v0.6.9'")[::2], (0, "should_build=false\n"))
        code, _, written = self.look_up("printf 'x refs/tags/v0.6.9\\nx refs/tags/v0.6.10\\nx refs/tags/v1.0.0-rc.3\\n'")
        self.assertEqual((code, written), (0, "ref=v0.6.10\ntag=v0.6.10\nmode=stable\nshould_build=true\n"))


class PlatformVerifierContract(unittest.TestCase):
    def test_shell_entrypoints_have_valid_bash_syntax(self) -> None:
        for script in (POLICY, ON_MAIN, RELEASE_ASSETS, MACOS_VERIFIER):
            with self.subTest(script=script.name):
                result = subprocess.run(
                    ["bash", "-n", str(script)],
                    cwd=ROOT,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_powershell_entrypoints_parse_without_errors(self) -> None:
        pwsh = shutil.which("pwsh")
        if pwsh is None:
            if os.environ.get("CI"):
                self.fail("pwsh is required in CI to parse the PowerShell scripts")
            self.skipTest("pwsh is not installed")
        command = (
            "$tokens = $null; $errors = $null; "
            "[System.Management.Automation.Language.Parser]::ParseFile($env:PS_SCRIPT, [ref]$tokens, [ref]$errors)"
            " | Out-Null; foreach ($e in $errors) { [Console]::Error.WriteLine($e.Message) }; exit $errors.Count"
        )
        for script in POWERSHELL_SCRIPTS:
            with self.subTest(script=script.name):
                result = subprocess.run(
                    [pwsh, "-NoProfile", "-NonInteractive", "-Command", command],
                    cwd=ROOT,
                    env={**os.environ, "PS_SCRIPT": str(script)},
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_powershell_strings_use_only_scope_qualified_variables(self) -> None:
        # "$name:" parses as a drive or scope reference; any other prefix is a parser error.
        allowed = {"env", "script", "global", "local", "private", "using", "variable", "function"}
        self.assertTrue(POWERSHELL_SCRIPTS)
        for script in POWERSHELL_SCRIPTS:
            for number, line in enumerate(script.read_text(encoding="utf-8").splitlines(), 1):
                for match in re.finditer(r"\$([A-Za-z_][A-Za-z0-9_]*):(?!:)", line):
                    with self.subTest(script=script.name, line=number):
                        self.assertIn(match.group(1).lower(), allowed, line.strip())

    def test_macos_verifier_checks_both_shipped_containers_fail_closed(self) -> None:
        script = MACOS_VERIFIER.read_text(encoding="utf-8")
        for required in (
            "codesign --verify --deep --strict",
            "Authority=$expected_authority",
            "Identifier=$expected_bundle_id",
            "TeamIdentifier=$expected_team_id",
            'verify_signer_metadata "$dmg" "DMG"',
            "xcrun stapler validate",
            'spctl --assess "$@" --verbose=4',
            "--type execute",
            "--type open --context context:primary-signature",
            "hdiutil attach",
            "validate-macos-app-archive.py",
            "CFBundleShortVersionString",
            "CFBundleVersion",
            "expected_version",
            "evidence retained:",
        ):
            self.assertIn(required, script)
        self.assertNotIn("rm -", script)
        self.assertNotRegex(
            script,
            r"(?:codesign|spctl|xcrun stapler)[^\n]*\|\|\s*(?:true|:)",
        )

    def test_windows_verifier_checks_native_trust_and_timestamp_fail_closed(self) -> None:
        script = WINDOWS_VERIFIER.read_text(encoding="utf-8")
        for required in (
            "Get-AuthenticodeSignature",
            "SignatureStatus]::Valid",
            "TimeStamperCertificate",
            "ExpectedPublisher",
            "ExpectedVersion",
            "ProductVersion",
            "FileVersion",
            "verify", "/pa", "/all",
        ):
            self.assertIn(required, script)
        for credential_marker in ("PASSWORD", "TOKEN", "AZURE_CLIENT_SECRET", "APPLE_"):
            self.assertNotIn(credential_marker, script.upper())

    def test_verifiers_reject_missing_arguments_without_credentials(self) -> None:
        result = subprocess.run(
            ["bash", str(MACOS_VERIFIER)],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)


@unittest.skipUnless(shutil.which("minisign"), "minisign is required for behavioral tests")
class UpdaterSignatureVerifierContract(unittest.TestCase):
    names = (
        "echo.app.tar.gz",
        "echo_1.0.0-rc.1_amd64.AppImage",
        "echo_1.0.0-rc.1_x64-setup.exe",
        "echo_1.0.0-rc.1_arm64-setup.exe",
    )

    @staticmethod
    def generate_key(root: pathlib.Path, stem: str) -> tuple[pathlib.Path, pathlib.Path]:
        public = root / f"{stem}.pub"
        secret = root / f"{stem}.key"
        result = subprocess.run(
            ["minisign", "-G", "-W", "-p", str(public), "-s", str(secret)],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise AssertionError(result.stderr or result.stdout)
        return public, secret

    def prepare_fixture(self, root: pathlib.Path) -> tuple[pathlib.Path, list[tuple[str, pathlib.Path, pathlib.Path]]]:
        public, secret = self.generate_key(root, "trusted")
        config = root / "tauri.conf.json"
        config.write_text(
            json.dumps(
                {
                    "plugins": {
                        "updater": {
                            "pubkey": base64.b64encode(public.read_bytes()).decode("ascii")
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        pairs = []
        for index, signed_name in enumerate(self.names):
            artifact = root / f"artifact-{index}"
            raw_signature = root / f"signature-{index}.minisig"
            encoded_signature = root / f"signature-{index}.sig"
            artifact.write_bytes(f"synthetic artifact {index}\n".encode())
            result = subprocess.run(
                [
                    "minisign", "-S", "-s", str(secret), "-m", str(artifact),
                    "-x", str(raw_signature), "-t", f"timestamp:1700000000\tfile:{signed_name}",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
            encoded_signature.write_bytes(base64.b64encode(raw_signature.read_bytes()))
            pairs.append((signed_name, artifact, encoded_signature))
        return config, pairs

    def run_verifier(
        self,
        root: pathlib.Path,
        config: pathlib.Path,
        pairs: list[tuple[str, pathlib.Path, pathlib.Path]],
        run_name: str,
    ) -> subprocess.CompletedProcess[str]:
        command = [
            "python3", str(UPDATER_VERIFIER), "--config", str(config),
            "--evidence-dir", str(root / f"evidence-{run_name}"),
            "--output-json", str(root / f"result-{run_name}.json"),
        ]
        for signed_name, artifact, signature in pairs:
            command.extend(("--pair", signed_name, str(artifact), str(signature)))
        return subprocess.run(command, cwd=ROOT, check=False, capture_output=True, text=True)

    def test_valid_four_platform_fixture_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            config, pairs = self.prepare_fixture(root)
            result = self.run_verifier(root, config, pairs, "valid")
            self.assertEqual(result.returncode, 0, result.stderr)
            evidence = json.loads((root / "result-valid.json").read_text(encoding="utf-8"))
            self.assertEqual(len(evidence["pairs"]), 4)
            self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", pair["artifact_sha256"]) for pair in evidence["pairs"]))

    def test_artifact_signature_key_and_version_filename_mutations_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            config, pairs = self.prepare_fixture(root)

            mutated_artifact = pairs[0][1]
            original_artifact = mutated_artifact.read_bytes()
            mutated_artifact.write_bytes(original_artifact + b"mutation")
            result = self.run_verifier(root, config, pairs, "artifact")
            self.assertNotEqual(result.returncode, 0)
            mutated_artifact.write_bytes(original_artifact)

            signature = pairs[1][2]
            original_signature = signature.read_bytes()
            raw = bytearray(base64.b64decode(original_signature, validate=True))
            raw[60] ^= 1
            signature.write_bytes(base64.b64encode(raw))
            result = self.run_verifier(root, config, pairs, "signature")
            self.assertNotEqual(result.returncode, 0)
            signature.write_bytes(original_signature)

            wrong_public, _ = self.generate_key(root, "wrong")
            wrong_config = root / "wrong-tauri.conf.json"
            wrong_config.write_text(
                json.dumps({"plugins": {"updater": {"pubkey": base64.b64encode(wrong_public.read_bytes()).decode("ascii")}}}),
                encoding="utf-8",
            )
            result = self.run_verifier(root, wrong_config, pairs, "key")
            self.assertNotEqual(result.returncode, 0)

            wrong_names = list(pairs)
            wrong_names[1] = ("echo_1.0.0_amd64.AppImage", pairs[1][1], pairs[1][2])
            result = self.run_verifier(root, config, wrong_names, "filename")
            self.assertNotEqual(result.returncode, 0)

    def test_requires_exactly_four_pairs_and_source_compiles(self) -> None:
        compile(UPDATER_VERIFIER.read_text(encoding="utf-8"), str(UPDATER_VERIFIER), "exec")
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            config, pairs = self.prepare_fixture(root)
            result = self.run_verifier(root, config, pairs[:3], "three")
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("signatures verified", result.stdout)


class NumericReleaseAssetUploaderContract(unittest.TestCase):
    @staticmethod
    def load_module():
        spec = importlib.util.spec_from_file_location("release_asset_uploader", ASSET_UPLOADER)
        if spec is None or spec.loader is None:
            raise AssertionError("cannot load numeric release asset uploader")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_upload_targets_numeric_release_id_and_never_places_token_in_url(self) -> None:
        module = self.load_module()
        with tempfile.TemporaryDirectory() as temporary:
            payload = pathlib.Path(temporary) / "latest.json"
            payload.write_text('{"version":"1.0.0"}\n', encoding="utf-8")
            captured = {}

            class Response(io.BytesIO):
                def __enter__(self):
                    return self

                def __exit__(self, *_args):
                    self.close()

            def fake_urlopen(request, timeout):
                captured["request"] = request
                captured["timeout"] = timeout
                return Response(b'{"id":99,"name":"latest.json"}')

            output = io.StringIO()
            with (
                mock.patch.object(module, "urlopen", fake_urlopen),
                mock.patch.dict(os.environ, {"GH_TOKEN": "synthetic-token"}),
                mock.patch.object(
                    sys,
                    "argv",
                    ["upload", "Subunit-UG/echo-releases", "42", "latest.json", str(payload)],
                ),
                contextlib.redirect_stdout(output),
            ):
                self.assertEqual(module.main(), 0)

            request = captured["request"]
            self.assertEqual(
                request.full_url,
                "https://uploads.github.com/repos/Subunit-UG/echo-releases/releases/42/assets?name=latest.json",
            )
            self.assertNotIn("synthetic-token", request.full_url)
            self.assertEqual(request.data, payload.read_bytes())
            self.assertEqual(captured["timeout"], 60)
            self.assertEqual(json.loads(output.getvalue()), {"id": 99, "name": "latest.json"})

    def test_invalid_or_tag_like_release_id_is_rejected_before_network(self) -> None:
        module = self.load_module()
        with tempfile.TemporaryDirectory() as temporary:
            payload = pathlib.Path(temporary) / "latest.json"
            payload.write_text("{}", encoding="utf-8")
            for release_id in ("v1.0.0", "0", "-1", "1/other"):
                with (
                    self.subTest(release_id=release_id),
                    mock.patch.dict(os.environ, {"GH_TOKEN": "synthetic-token"}),
                    mock.patch.object(
                        sys,
                        "argv",
                        ["upload", "Subunit-UG/echo-releases", release_id, "latest.json", str(payload)],
                    ),
                    contextlib.redirect_stderr(io.StringIO()),
                    self.assertRaises(SystemExit),
                ):
                    module.main()


class ReleaseAssetResolverContract(unittest.TestCase):
    def run_download(self, root: pathlib.Path, assets: list[dict[str, object]]) -> subprocess.CompletedProcess[str]:
        fake_bin = root / "bin"
        fake_bin.mkdir()
        fake_gh = fake_bin / "gh"
        fake_gh.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$*\" > \"$GH_CALL_LOG\"\n"
            "printf 'synthetic asset bytes'\n",
            encoding="utf-8",
        )
        fake_gh.chmod(0o755)
        script = f'''source "{RELEASE_ASSETS}"
RELEASE_ASSETS_REPO=Subunit-UG/echo-releases
RELEASE_ASSETS_JSON="$ASSETS_JSON"
release_asset_download expected.bin "$DESTINATION" || exit 1
printf 'asset_id=%s\\n' "$RELEASE_ASSET_LAST_ID"
'''
        return subprocess.run(
            ["bash", "-c", script],
            env={
                **os.environ,
                "PATH": f"{fake_bin}:{os.environ['PATH']}",
                "ASSETS_JSON": json.dumps({"assets": assets}),
                "DESTINATION": str(root / "downloaded.bin"),
                "GH_CALL_LOG": str(root / "gh-call"),
            },
            check=False,
            capture_output=True,
            text=True,
        )

    def test_exact_asset_name_uses_its_numeric_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            result = self.run_download(root, [{"name": "expected.bin", "id": 123}])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("asset_id=123", result.stdout)
            self.assertEqual((root / "downloaded.bin").read_bytes(), b"synthetic asset bytes")
            self.assertIn("releases/assets/123", (root / "gh-call").read_text(encoding="utf-8"))

    def test_duplicate_missing_or_invalid_asset_id_fails_before_download(self) -> None:
        cases = (
            [],
            [{"name": "expected.bin", "id": 1}, {"name": "expected.bin", "id": 2}],
            [{"name": "expected.bin", "id": "v1.0.0"}],
            [{"name": "expected.bin", "id": 0}],
        )
        for index, assets in enumerate(cases):
            with self.subTest(assets=assets), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                result = self.run_download(root, assets)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root / "gh-call").exists(), index)
                self.assertFalse((root / "downloaded.bin").exists(), index)


class MacOSArchiveValidatorContract(unittest.TestCase):
    @staticmethod
    def add_member(
        archive: tarfile.TarFile,
        name: str,
        *,
        kind: bytes = tarfile.REGTYPE,
        data: bytes = b"",
        linkname: str = "",
    ) -> None:
        member = tarfile.TarInfo(name)
        member.type = kind
        member.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
        member.linkname = linkname
        member.size = len(data) if kind == tarfile.REGTYPE else 0
        archive.addfile(member, io.BytesIO(data) if data else None)

    def run_validator(
        self,
        archive_path: pathlib.Path,
        destination: pathlib.Path,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["python3", str(MACOS_ARCHIVE_VALIDATOR), str(archive_path), str(destination)],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )

    def test_validator_preserves_internal_framework_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            archive_path = root / "Echo.app.tar.gz"
            destination = root / "evidence"
            with tarfile.open(archive_path, "w:gz") as archive:
                self.add_member(
                    archive,
                    "Echo.app/Contents/Frameworks/Foo.framework/Versions/A/Foo",
                    data=b"signed-framework-placeholder",
                )
                self.add_member(
                    archive,
                    "Echo.app/Contents/Frameworks/Foo.framework/Versions/Current",
                    kind=tarfile.SYMTYPE,
                    linkname="A",
                )
                self.add_member(
                    archive,
                    "Echo.app/Contents/Frameworks/Foo.framework/Foo",
                    kind=tarfile.SYMTYPE,
                    linkname="Versions/Current/Foo",
                )
                self.add_member(
                    archive,
                    "Echo.app/Contents/Resources/original",
                    data=b"shared-resource-placeholder",
                )
                self.add_member(
                    archive,
                    "Echo.app/Contents/Resources/copy",
                    kind=tarfile.LNKTYPE,
                    linkname="Echo.app/Contents/Resources/original",
                )

            result = self.run_validator(archive_path, destination)

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("archive validated and safely extracted:", result.stdout)
            current = destination / "Echo.app/Contents/Frameworks/Foo.framework/Versions/Current"
            framework = destination / "Echo.app/Contents/Frameworks/Foo.framework/Foo"
            self.assertTrue(current.is_symlink())
            self.assertTrue(framework.is_symlink())
            self.assertEqual(os.readlink(current), "A")
            self.assertEqual(os.readlink(framework), "Versions/Current/Foo")
            self.assertEqual(framework.read_bytes(), b"signed-framework-placeholder")
            original = destination / "Echo.app/Contents/Resources/original"
            copy = destination / "Echo.app/Contents/Resources/copy"
            self.assertEqual(copy.read_bytes(), b"shared-resource-placeholder")
            self.assertEqual(original.stat().st_ino, copy.stat().st_ino)

    def test_validator_rejects_unsafe_archives_before_extracting_any_member(self) -> None:
        cases = {
            "parent traversal": [
                ("safe", tarfile.REGTYPE, b"first", ""),
                ("../escape", tarfile.REGTYPE, b"bad", ""),
            ],
            "absolute path": [("/escape", tarfile.REGTYPE, b"bad", "")],
            "escaping symlink": [
                ("Echo.app/link", tarfile.SYMTYPE, b"", "../../outside"),
            ],
            "escaping hard link": [
                ("Echo.app/hard", tarfile.LNKTYPE, b"", "../outside"),
            ],
            "duplicate member": [
                ("Echo.app/file", tarfile.REGTYPE, b"first", ""),
                ("Echo.app/file", tarfile.REGTYPE, b"second", ""),
            ],
            "macOS name collision": [
                ("Echo.app/File", tarfile.REGTYPE, b"first", ""),
                ("Echo.app/file", tarfile.REGTYPE, b"second", ""),
            ],
            "macOS prefix collision": [
                ("Echo.app/One/file", tarfile.REGTYPE, b"first", ""),
                ("echo.app/Two/file", tarfile.REGTYPE, b"second", ""),
            ],
            "member below regular file": [
                ("Echo.app/Contents", tarfile.REGTYPE, b"file", ""),
                ("Echo.app/Contents/payload", tarfile.REGTYPE, b"bad", ""),
            ],
            "member below link": [
                ("Echo.app/Contents", tarfile.DIRTYPE, b"", ""),
                ("Echo.app/pivot", tarfile.SYMTYPE, b"", "Contents"),
                ("Echo.app/pivot/payload", tarfile.REGTYPE, b"bad", ""),
            ],
            "forward hard link": [
                (
                    "Echo.app/copy",
                    tarfile.LNKTYPE,
                    b"",
                    "Echo.app/original",
                ),
                ("Echo.app/original", tarfile.REGTYPE, b"later", ""),
            ],
            "link cycle": [
                ("Echo.app/a", tarfile.SYMTYPE, b"", "b"),
                ("Echo.app/b", tarfile.SYMTYPE, b"", "a"),
            ],
            "special device": [("Echo.app/device", tarfile.FIFOTYPE, b"", "")],
        }
        for label, members in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                archive_path = root / "malicious.tar.gz"
                destination = root / "evidence"
                with tarfile.open(archive_path, "w:gz") as archive:
                    for name, kind, data, linkname in members:
                        self.add_member(
                            archive,
                            name,
                            kind=kind,
                            data=data,
                            linkname=linkname,
                        )

                result = self.run_validator(archive_path, destination)

                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("error: archive rejected:", result.stderr)
                self.assertNotIn("safely extracted", result.stdout)
                self.assertTrue(destination.is_dir())
                self.assertEqual(list(destination.iterdir()), [])

    def test_validator_source_compiles(self) -> None:
        compile(
            MACOS_ARCHIVE_VALIDATOR.read_text(encoding="utf-8"),
            str(MACOS_ARCHIVE_VALIDATOR),
            "exec",
        )


SOURCE_REPO = "Subunit-UG/echo-app"
SOURCE_WORKFLOWS = ("build.yml", "pr-check.yml", "promote-stable.yml")


def owner_move_errors(texts: dict[str, str]) -> list[str]:
    """Org move 2026-10-30: one canonical private source, no retired owner in executable lines."""
    errors: list[str] = []
    for name, text in texts.items():
        code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
        if any("subunit-ai" in line.lower() for line in code):
            errors.append(f"{name}: retired owner subunit-ai outside comments")
        if name not in SOURCE_WORKFLOWS:
            continue
        settings = [line.strip() for line in code if line.strip().startswith("SOURCE_REPO:")]
        if settings != [f"SOURCE_REPO: {SOURCE_REPO}"]:
            errors.append(f"{name}: SOURCE_REPO must be set exactly once to {SOURCE_REPO}")
        urls = re.findall(r"(?:git@github\.com:|https://github\.com/)[^\s\"']+\.git\b", text)
        if not urls or any(url != "https://github.com/$SOURCE_REPO.git" for url in urls):
            errors.append(f"{name}: private source must be addressed only via $SOURCE_REPO")
    return errors


class OrgMoveWorkflowContract(unittest.TestCase):
    def setUp(self) -> None:
        github = ROOT / ".github"
        self.texts = {
            path.name: path.read_text(encoding="utf-8")
            for path in sorted(github.rglob("*"))
            if path.is_file() and path.suffix in {".yml", ".yaml", ".cjs", ".js", ".sh", ".py"}
        }

    def test_workflows_use_one_canonical_source_and_no_retired_owner(self) -> None:
        self.assertTrue(set(SOURCE_WORKFLOWS) <= set(self.texts))
        self.assertEqual(owner_move_errors(self.texts), [])

    def test_each_owner_regression_is_detected(self) -> None:
        build = self.texts["build.yml"]
        mutations = {
            "old source owner": ("build.yml", build.replace(f"SOURCE_REPO: {SOURCE_REPO}", "SOURCE_REPO: subunit-ai/echo-tauri")),
            "hardcoded source URL": ("build.yml", build.replace(
                '"https://github.com/$SOURCE_REPO.git" .', '"https://github.com/Subunit-UG/echo-app.git" .', 1)),
            "SSH source URL": ("build.yml", build.replace(
                '"https://github.com/$SOURCE_REPO.git" .', '"git@github.com:$SOURCE_REPO.git" .', 1)),
            "second SOURCE_REPO": ("promote-stable.yml", self.texts["promote-stable.yml"].replace(
                "concurrency:", "  SOURCE_REPO: Subunit-UG/echo-tauri\nconcurrency:", 1)),
            "retired owner in a step": ("auto-freigabe.yml", self.texts["auto-freigabe.yml"] + "\n      - run: gh api repos/subunit-ai/echo-releases\n"),
        }
        for label, (name, mutated) in mutations.items():
            with self.subTest(label=label):
                self.assertNotEqual(mutated, self.texts[name])
                self.assertNotEqual(owner_move_errors({**self.texts, name: mutated}), [])


# GitHub retired the macos-14 runner image on 2026-11-02 (build host moved to macos-15).
RETIRED_MACOS_RUNNERS = ("macos-13", "macos-14")


def macos_runner_errors(texts: dict[str, str]) -> list[str]:
    """One macOS runner label everywhere; every platform condition must hit a build host.

    A half-done runner switch fails silently: a stale `matrix.platform == '<old>'`
    skips signing, notarization and the deployment target without any red step.
    """
    hosts = re.findall(r"^          - platform: (\S+)$", texts["build.yml"], re.M)
    mac = [host for host in hosts if host.startswith("macos-")]
    if len(hosts) != 4 or len(mac) != 1:
        return [f"build.yml: expected four matrix hosts with exactly one macOS host, got {hosts}"]
    errors: list[str] = []
    if mac[0] in RETIRED_MACOS_RUNNERS:
        errors.append(f"build.yml: macOS host {mac[0]} is a retired runner image")
    for name, text in texts.items():
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        for label in sorted(set(re.findall(r"\bmacos-(?:latest|\d+)\b", code)) - {mac[0]}):
            errors.append(f"{name}: macOS runner {label} differs from build host {mac[0]}")
        for label in sorted(set(re.findall(r"matrix\.platform == '([^']+)'", code)) - set(hosts)):
            errors.append(f"{name}: condition on {label} matches no build matrix host")
    return errors


class MacOSRunnerContract(unittest.TestCase):
    def setUp(self) -> None:
        github = ROOT / ".github"
        self.texts = {
            path.name: path.read_text(encoding="utf-8")
            for path in sorted(github.rglob("*"))
            if path.is_file() and path.suffix in {".yml", ".yaml", ".cjs", ".js", ".sh", ".py"}
        }

    def test_one_current_macos_runner_and_no_stale_platform_condition(self) -> None:
        self.assertEqual(macos_runner_errors(self.texts), [])
        build = self.texts["build.yml"]
        self.assertGreaterEqual(build.count("matrix.platform == 'macos-15'"), 6)
        self.assertIn("runs-on: macos-15", self.texts["promote-stable.yml"])
        self.assertIn("xcode_app=/Applications/Xcode_26.3.app", build)
        self.assertIn('sudo xcode-select -s "$xcode_app/Contents/Developer"', build)
        self.assertIn('echo "MACOSX_DEPLOYMENT_TARGET=11.0" >> "$GITHUB_ENV"', build)

    def test_each_partial_runner_switch_is_detected(self) -> None:
        build = self.texts["build.yml"]
        mutations = {
            "stale signing condition": ("build.yml", build.replace(
                "matrix.platform == 'macos-15'", "matrix.platform == 'macos-14'", 1)),
            "retired build host everywhere in build.yml": ("build.yml", build.replace("macos-15", "macos-14")),
            "promotion verifier on another runner": ("promote-stable.yml", self.texts["promote-stable.yml"].replace(
                "runs-on: macos-15", "runs-on: macos-14")),
            "hosted proof on another runner": ("release-contract.yml", self.texts["release-contract.yml"].replace(
                "macos-15", "macos-latest")),
        }
        for label, (name, mutated) in mutations.items():
            with self.subTest(label=label):
                self.assertNotEqual(mutated, self.texts[name])
                self.assertNotEqual(macos_runner_errors({**self.texts, name: mutated}), [])



MACOS_ICON_VERIFIER = ROOT / "scripts" / "verify-macos-app-icon.py"


def load_icon_verifier():
    spec = importlib.util.spec_from_file_location("verify_macos_app_icon", MACOS_ICON_VERIFIER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class MacOSAppIconContract(unittest.TestCase):
    """A declared system icon (Assets.car) must reach the built app, never silently fall back."""

    def setUp(self) -> None:
        self.verifier = load_icon_verifier()
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.conf = self.tmp / "tauri.conf.json"
        self.app = self.tmp / "Echo.app"
        resources = self.app / "Contents" / "Resources"
        resources.mkdir(parents=True)
        (resources / "Assets.car").write_bytes(b"car")
        (resources / "icon.icns").write_bytes(b"icns")
        self.write_info({"CFBundleIconName": "echo", "CFBundleIconFile": "icon.icns"})
        self.write_conf(["icons/32x32.png", "icons/icon.icns", "icons/Assets.car", "icons/icon.ico"])
        self.assetutil = self.fake_assetutil([{"AssetType": "Icon Image", "Name": "echo"}])

    def write_conf(self, icons: list[str]) -> None:
        self.conf.write_text(json.dumps({"bundle": {"icon": icons}}), encoding="utf-8")

    def write_info(self, info: dict) -> None:
        import plistlib
        with (self.app / "Contents" / "Info.plist").open("wb") as handle:
            plistlib.dump(info, handle)

    def fake_assetutil(self, entries: list[dict], code: int = 0) -> str:
        path = self.tmp / f"assetutil-{len(list(self.tmp.glob('assetutil-*')))}"
        payload = json.dumps([{"AssetStorageVersion": "fixture"}, *entries])
        path.write_text(f"#!/bin/sh\ncat <<'JSON'\n{payload}\nJSON\nexit {code}\n", encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    def test_build_step_runs_on_every_macos_build_after_bundling(self) -> None:
        step = re.search(
            r"(?ms)^      - name: Verify macOS app icon \(Assets\.car and CFBundleIconName\)\n.*?(?=^      - |\Z)",
            WORKFLOW,
        )
        self.assertIsNotNone(step)
        text = step.group(0)
        self.assertIn("        if: matrix.platform == 'macos-15'\n", text)
        self.assertNotIn("vars.", text)
        self.assertIn("python3 _release-ci/scripts/verify-macos-app-icon.py src-tauri/tauri.conf.json \"$app\"", text)
        self.assertLess(WORKFLOW.index("      - name: Bundle and sign\n"), step.start())
        self.assertIn('"scripts/verify-macos-app-icon.py"', CONTRACT_WORKFLOW)
        probe = re.search(
            r"(?ms)^      - name: Pinned Xcode verifies a macOS 26 system icon \(same pin as build\.yml\)\n.*?(?=^      - |\Z)",
            CONTRACT_WORKFLOW,
        )
        self.assertIsNotNone(probe)
        self.assertIn("if: matrix.platform == 'macos-15'", probe.group(0))
        self.assertIn('DEVELOPER_DIR="$pin/Contents/Developer" python3 scripts/verify-macos-app-icon.py', probe.group(0))

    def test_public_fixture_is_a_real_macos_26_system_icon(self) -> None:
        fixture = ROOT / "tests" / "fixtures" / "app-icon"
        car = fixture / "Fixture.app" / "Contents" / "Resources" / "Assets.car"
        self.assertGreater(car.stat().st_size, 0)
        if shutil.which("assetutil"):
            self.assertIn("'fixture'", self.verifier.verify(fixture / "tauri.conf.json", fixture / "Fixture.app"))

    def test_complete_system_icon_is_accepted(self) -> None:
        message = self.verifier.verify(self.conf, self.app, self.assetutil)
        self.assertIn("'echo'", message)

    def test_source_without_system_icon_keeps_building(self) -> None:
        self.write_conf(["icons/32x32.png", "icons/icon.icns"])
        (self.app / "Contents" / "Resources" / "Assets.car").unlink()
        self.assertIn("legacy icon only", self.verifier.verify(self.conf, self.app, self.assetutil))

    def test_each_silent_fallback_fails_closed(self) -> None:
        resources = lambda: self.app / "Contents" / "Resources"  # noqa: E731 - setUp below makes a fresh app
        cases = {
            "car missing": lambda: (resources() / "Assets.car").unlink(),
            "icon name missing": lambda: self.write_info({"CFBundleIconFile": "icon.icns"}),
            "fallback missing": lambda: (resources() / "icon.icns").unlink(),
            "name not in car": lambda: setattr(self, "assetutil", self.fake_assetutil([{"AssetType": "Icon Image", "Name": "other"}])),
            "assetutil fails": lambda: setattr(self, "assetutil", self.fake_assetutil([], code=1)),
            "assetutil absent": lambda: setattr(self, "assetutil", str(self.tmp / "missing-assetutil")),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label):
                self.setUp()
                mutate()
                with self.assertRaises(self.verifier.IconError):
                    self.verifier.verify(self.conf, self.app, self.assetutil)

    def test_declared_icon_source_is_also_checked(self) -> None:
        self.write_conf(["icons/icon.icns", "icons/Echo.icon"])
        (self.app / "Contents" / "Resources" / "Assets.car").unlink()
        with self.assertRaises(self.verifier.IconError):
            self.verifier.verify(self.conf, self.app, self.assetutil)


WINDOWS_PROBE_DIR = ROOT / "tests" / "fixtures" / "windows-native-probe"
WINDOWS_TOOLCHAIN_CONDITION = re.compile(r"^        if: matrix\.platform == 'windows-(?:latest|11-arm)'\n", re.M)


def job_block(workflow: str, job: str) -> str:
    match = re.search(rf"(?ms)^  {re.escape(job)}:\n.*?(?=^  [A-Za-z0-9_-]+:\n|\Z)", workflow)
    if match is None:
        raise AssertionError(f"workflow job not found: {job}")
    return match.group(0)


def windows_toolchain_steps(workflow: str, job: str) -> list[str]:
    """Windows toolchain setup steps of a job, without comment and blank lines."""
    steps = re.findall(r"(?ms)^      - .*?(?=^      - |\Z)", job_block(workflow, job))
    return [
        "\n".join(line for line in step.splitlines() if line.strip() and not line.lstrip().startswith("#"))
        for step in steps
        if WINDOWS_TOOLCHAIN_CONDITION.search(step)
    ]


def windows_toolchain_errors(build: str, contract: str) -> list[str]:
    """The public probe must replay exactly the Windows toolchain of the release build."""
    errors: list[str] = []
    release = windows_toolchain_steps(build, "build")
    probe = windows_toolchain_steps(contract, "windows-native-toolchain")
    if len(release) < 6:
        errors.append(f"build.yml: expected the six Windows toolchain steps, found {len(release)}")
    if release != probe:
        errors.append("release-contract.yml: Windows toolchain steps differ from build.yml")
    llvm = re.findall(
        r'releases/download/llvmorg-([0-9.]+)/LLVM-([0-9.]+)-(win64|woa64)\.exe"[^\n]*\n'
        r'\s*\$sha = \(Get-FileHash -Algorithm SHA256 \$llvm\)\.Hash\.ToLower\(\)\n'
        r'\s*if \(\$sha -ne "([0-9a-f]{64})"\) \{ throw',
        build,
    )
    if sorted(arch for *_, arch, _ in llvm) != ["win64", "woa64"]:
        errors.append(f"build.yml: expected one hash-pinned LLVM installer per Windows job, got {llvm}")
    versions = {version for tag, version, _, _ in llvm} | {tag for tag, *_ in llvm}
    if len(versions) != 1:
        errors.append(f"build.yml: Windows jobs pin different LLVM versions {sorted(versions)}")
    for version in versions:
        expected = "'^clang version " + version.replace(".", r"\.") + r"(\s|$)'"
        if build.count(expected) != 2:
            errors.append(f"build.yml: both Windows jobs must assert that LLVM {version} is active")
    if "choco install llvm" in build:
        errors.append("build.yml: Chocolatey LLVM is unpinned and keeps the image's version")
    return errors


class WindowsToolchainContract(unittest.TestCase):
    def test_probe_replays_the_release_toolchain(self) -> None:
        self.assertEqual(windows_toolchain_errors(WORKFLOW, CONTRACT_WORKFLOW), [])

    def test_each_toolchain_drift_is_detected(self) -> None:
        mutations = {
            "release LLVM bumped without the probe": (WORKFLOW.replace("22.1.8", "22.1.9"), CONTRACT_WORKFLOW),
            "probe LLVM differs": (WORKFLOW, CONTRACT_WORKFLOW.replace("LLVM-22.1.8-woa64.exe", "LLVM-22.1.7-woa64.exe", 1)),
            "one job on another LLVM": (WORKFLOW.replace("llvmorg-22.1.8/LLVM-22.1.8-woa64", "llvmorg-20.1.8/LLVM-20.1.8-woa64"), CONTRACT_WORKFLOW),
            "installer hash dropped": (re.sub(r'if \(\$sha -ne "[0-9a-f]{64}"\) \{ throw "LLVM', 'if ($false) { throw "LLVM', WORKFLOW, count=1), CONTRACT_WORKFLOW),
            "active version not asserted": (WORKFLOW.replace(r"'^clang version 22\.1\.8(\s|$)'", "'clang'", 1), CONTRACT_WORKFLOW),
            "image LLVM via Chocolatey": (WORKFLOW.replace("choco install cmake ninja", "choco install llvm cmake ninja", 1), CONTRACT_WORKFLOW),
            "probe skips a toolchain step": (WORKFLOW, CONTRACT_WORKFLOW.replace("if: matrix.platform == 'windows-11-arm'\n        uses: ilammy", "if: false\n        uses: ilammy", 1)),
        }
        for label, (build, contract) in mutations.items():
            with self.subTest(label):
                self.assertNotEqual(windows_toolchain_errors(build, contract), [], label)

    def test_release_checks_the_stl_with_the_public_probe_before_the_private_build(self) -> None:
        step = re.search(
            r"(?ms)^      - name: Windows compilers accept the runner's MSVC STL \(public probe file\)\n.*?(?=^      - |^      # |\Z)",
            WORKFLOW,
        )
        self.assertIsNotNone(step)
        text = step.group(0)
        self.assertIn("        if: runner.os == 'Windows'\n", text)
        self.assertIn("working-directory: _release-ci/tests/fixtures/windows-native-probe", text)
        self.assertIn("foreach ($compiler in 'clang-cl', 'cl')", text)
        self.assertNotIn("secrets.", text)
        self.assertLess(WORKFLOW.index("path: _release-ci\n"), step.start())
        self.assertLess(step.start(), WORKFLOW.index("uses: ./_release-ci/.github/actions/confidential-tauri"))
        self.assertTrue((WINDOWS_PROBE_DIR / "stl_smoke.cpp").is_file())

    def test_probe_job_is_public_and_triggered_by_its_inputs(self) -> None:
        job = job_block(CONTRACT_WORKFLOW, "windows-native-toolchain")
        self.assertNotRegex(job, r"secrets\.|environment:|id-token|contents: write")
        self.assertIn("persist-credentials: false", job)
        self.assertIn("working-directory: tests/fixtures/windows-native-probe", job)
        self.assertIn("'build', '--release', '--locked'", job)
        self.assertEqual(CONTRACT_WORKFLOW.count('"tests/fixtures/windows-native-probe/**"'), 2)
        manifest = (WINDOWS_PROBE_DIR / "Cargo.toml").read_text(encoding="utf-8")
        lock = (WINDOWS_PROBE_DIR / "Cargo.lock").read_text(encoding="utf-8")
        for crate, version in (("whisper-rs", "0.16.0"), ("whisper-rs-sys", "0.15.0"), ("opusic-sys", "0.7.3")):
            self.assertIn(f'{crate} = "={version}"', manifest)
            self.assertIn(f'name = "{crate}"\nversion = "{version}"', lock)
        self.assertIn('gpu = ["whisper-rs/vulkan"]', manifest)


def cloud_probe_errors(workflow: str) -> list[str]:
    """The cloud probe may sign only through the main-bound release environment."""
    errors: list[str] = []
    header, jobs = workflow.split("\njobs:\n", 1)
    # Only workflow_dispatch, optionally with indented inputs, before the next block.
    if not re.search(r"(?m)^on:\n  workflow_dispatch:\n(?:    [^\n]*\n)*\n", header):
        errors.append("probe must be manual only")
    if re.search(r"(?i)azure|id-token|secrets\.", header):
        errors.append("Azure/OIDC access is forbidden at workflow level")
    if re.search(r"\npermissions:\n  contents: read\n*\Z", header) is None:
        errors.append("workflow permissions must be read-only")
    names = re.findall(r"(?m)^  ([A-Za-z0-9_-]+):\n", jobs)
    if names != ["cloud-signing"]:
        errors.append(f"unexpected jobs: {names}")
    job = job_block(workflow, "cloud-signing")
    for required in (
        "    if: github.ref == 'refs/heads/main'\n",
        "    environment: release-signing\n",
        "    permissions:\n      contents: read\n      id-token: write",
        "      WINDOWS_SIGNING_BACKEND: artifact-signing\n",
        "      - name: Azure logout\n        if: always()\n",
    ):
        if required not in job:
            errors.append(f"missing: {required.strip()}")
    if re.search(r"contents: write|github\.event\.|upload-artifact|gh release", job):
        errors.append("probe must not write, upload or read event text")
    return errors


class WindowsShippedSignatureContract(unittest.TestCase):
    """The post-build check proves what ships, never Tauri's unsigned intermediate."""

    def step(self) -> str:
        start = WORKFLOW.index("      - name: Verify enabled Windows signing before release gates\n")
        end = WORKFLOW.index("\n      - ", start + 1)
        return WORKFLOW[start:end]

    def test_check_uses_signing_facts_and_shipped_installers(self) -> None:
        step = self.step()
        self.assertNotIn("Get-ChildItem $root -Filter '*.exe'", step)
        self.assertIn("'No signing facts: nothing was signed'", step)
        self.assertIn("exit=0 status=Valid subjectMatches=True timestamped=True$'", step)
        self.assertIn("'Application executable was never signed'", step)
        self.assertIn("Get-ChildItem 'src-tauri/target/release/bundle/nsis' -Filter '*-setup.exe'", step)
        self.assertIn("$signature.SignerCertificate.Subject -cne $env:WINDOWS_PUBLISHER", step)
        script = (ROOT / "scripts" / "sign-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("SIGNFACT name=$name exit=$Exit status=$($found.Status) subjectMatches=$subjectMatches timestamped=", script)
        self.assertLess(script.index('Write-SigningFact "$exitCode"'), script.index("throw 'Windows signing command failed'"))
        # Transient service or timestamp failures are retried, but a file that
        # never signed still fails, and retries never weaken the final check.
        self.assertIn("$maxAttempts = 4", script)
        self.assertIn("if ($exitCode -ne 0) { throw 'Windows signing command failed' }", script)
        self.assertLess(script.index("throw 'Windows signing command failed'"), script.index("Get-AuthenticodeSignature -LiteralPath $ArtifactPath\nif ("))
        self.assertIn("Where-Object { $_ -notmatch '^SIGNFAIL ' }", step)
        self.assertNotRegex(script, r"\$error\b")
        # Public facts never carry free text from tool output.
        self.assertIn('"SIGNFAIL name=$name attempt=$Attempt exit=$Exit stage=$stage reason=$reason hresult=$hresult sizeMb=$sizeMb"', script)
        self.assertNotIn("error=$", script)
        for code in ("'timestamp'", "'sign'", "'auth'", "'throttled'", "'service'", "'size'", "'unknown'"):
            self.assertIn(code, script)


class CloudSigningProbeContract(unittest.TestCase):
    def test_probe_is_manual_main_bound_and_read_only(self) -> None:
        self.assertEqual(cloud_probe_errors(CLOUD_PROBE_WORKFLOW), [])

    def test_probe_uses_release_pins_and_release_signing_script(self) -> None:
        for pin in (
            re.search(r"uses: azure/login@[0-9a-f]{40}", WORKFLOW).group(0),
            "microsoft.artifactsigning.client.1.0.146.nupkg",
            "7761e5d8f31e54b764da21d33cd8b0a2940e1b05526c7dfcb5e94b0431426f70",
            "dotnet-runtime-8.0.32-win-x64.zip",
            "f0349e793d8081c682c01d736db695c9c1ec268c6173648913543db219e44cbf2e952c7ef94fc37946b0f2bb95ca1898d972a43591b8e44d5a1659f4911904c0",
            "'AzurePowerShellCredential', 'AzureDeveloperCliCredential', 'InteractiveBrowserCredential'",
        ):
            self.assertIn(pin, WORKFLOW)
            self.assertIn(pin, CLOUD_PROBE_WORKFLOW)
        self.assertIn('& "$env:GITHUB_WORKSPACE/scripts/sign-windows.ps1" $dummy', CLOUD_PROBE_WORKFLOW)
        # A pre-signed input would let the publisher check see a foreign signer.
        self.assertLess(CLOUD_PROBE_WORKFLOW.index("CopyTo($bytes, $pe + 8)"), CLOUD_PROBE_WORKFLOW.index("sign-windows.ps1\" $dummy"))
        self.assertLess(CLOUD_PROBE_WORKFLOW.index("Status -ne 'NotSigned'"), CLOUD_PROBE_WORKFLOW.index("sign-windows.ps1\" $dummy"))
        self.assertIn("Status -ne 'NotSigned'", CLOUD_PROBE_WORKFLOW)

    def test_probe_contract_rejects_each_scope_mutation(self) -> None:
        mutants = {
            "push trigger": CLOUD_PROBE_WORKFLOW.replace("  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n", 1),
            "workflow OIDC": CLOUD_PROBE_WORKFLOW.replace("permissions:\n  contents: read\n", "permissions:\n  contents: read\n  id-token: write\n", 1),
            "any ref": CLOUD_PROBE_WORKFLOW.replace("    if: github.ref == 'refs/heads/main'\n", "", 1),
            "no environment": CLOUD_PROBE_WORKFLOW.replace("    environment: release-signing\n", "", 1),
            "write access": CLOUD_PROBE_WORKFLOW.replace("      contents: read\n      id-token", "      contents: write\n      id-token", 1),
            "second job": CLOUD_PROBE_WORKFLOW + "\n  extra:\n    runs-on: ubuntu-latest\n",
            "no logout": CLOUD_PROBE_WORKFLOW.replace("        if: always()\n        run: az logout", "        run: az logout", 1),
        }
        for label, mutant in mutants.items():
            with self.subTest(mutation=label):
                self.assertNotEqual(mutant, CLOUD_PROBE_WORKFLOW)
                self.assertTrue(cloud_probe_errors(mutant))


# Every release platform builds the on-device engine on its accelerator.
# "vulkan": the row enables `local-whisper-gpu`.
# "metal": the row targets aarch64-apple-darwin with `local-whisper`; the
# source enables the Metal backend for that target whenever the engine is on.
LOCAL_ENGINE_ACCELERATED = {
    "ubuntu-24.04": "vulkan",
    "windows-latest": "vulkan",
    "macos-15": "metal",
}

# A CPU-only row needs a reason, a retire condition and a review date. The
# contract fails once the review date has passed.
LOCAL_ENGINE_CPU_EXCEPTIONS = {
    "windows-11-arm": {
        "reason": "measured on Snapdragon X: Vulkan is slower than the CPU and changes the text, OpenCL changes the text",
        "retire_when": "a GPU backend is faster than the CPU on a Windows ARM device with identical text",
        "review_by": "2027-01-15",
    },
}


def release_matrix_rows(workflow: str) -> list[tuple[str, str]]:
    return re.findall(r'(?m)^          - platform: (\S+)\n            args: "([^"]*)"$', workflow)


def cargo_args(args: str) -> tuple[str | None, set[str]]:
    tokens: list[str] = []
    for token in args.split():
        tokens.extend(token.split("=", 1) if token.startswith("--") and "=" in token else [token])
    target, features = None, set()
    for flag, value in zip(tokens, tokens[1:]):
        if flag == "--target":
            target = value
        elif flag in ("--features", "-F"):
            features.update(part for part in value.split(",") if part)
    return target, features


def local_engine_acceleration_errors(
    workflow: str,
    accelerated: dict[str, str] | None = None,
    exceptions: dict[str, dict[str, str]] | None = None,
    today: "datetime.date | None" = None,
) -> list[str]:
    import datetime

    accelerated = LOCAL_ENGINE_ACCELERATED if accelerated is None else accelerated
    exceptions = LOCAL_ENGINE_CPU_EXCEPTIONS if exceptions is None else exceptions
    today = datetime.date.today() if today is None else today
    # The engine is compiled in the build job; the sign job only lists the same runners.
    workflow = job_block(workflow, "build")
    rows = release_matrix_rows(workflow)
    errors: list[str] = []
    if not rows:
        return ["release matrix rows not found"]
    # Every platform entry must be readable; an unparsed row would pass silently.
    declared = re.findall(r"(?m)^\s*-?\s*platform:\s*(\S+)", workflow)
    if len(declared) != len(rows):
        errors.append(f"release matrix has {len(declared)} platform entries, {len(rows)} in the checked format")
    seen: set[str] = set()
    for platform, args in rows:
        if platform in seen:
            errors.append(f"{platform}: duplicate matrix row")
        seen.add(platform)
        target, features = cargo_args(args)
        if "local-whisper" not in features and "local-whisper-gpu" not in features:
            errors.append(f"{platform}: release build without the on-device engine")
            continue
        backend = accelerated.get(platform)
        if backend == "vulkan":
            if "local-whisper-gpu" not in features:
                errors.append(f"{platform}: expected the Vulkan engine (local-whisper-gpu)")
        elif backend == "metal":
            if target != "aarch64-apple-darwin" or "local-whisper" not in features:
                errors.append(f"{platform}: expected aarch64-apple-darwin with local-whisper (Metal)")
            if "local-whisper-gpu" in features:
                errors.append(f"{platform}: Vulkan feature on the Metal platform")
        elif backend is not None:
            errors.append(f"{platform}: unknown backend {backend!r}")
        elif platform in exceptions:
            entry = exceptions[platform]
            if "local-whisper-gpu" in features:
                errors.append(f"{platform}: accelerated now, move it out of the CPU exceptions")
            for key in ("reason", "retire_when", "review_by"):
                if not str(entry.get(key, "")).strip():
                    errors.append(f"{platform}: CPU exception without {key}")
            review_by = str(entry.get("review_by", "")).strip()
            if review_by:
                try:
                    due = datetime.date.fromisoformat(review_by)
                except ValueError:
                    errors.append(f"{platform}: review_by is not an ISO date")
                else:
                    if due < today:
                        errors.append(f"{platform}: CPU exception expired on {review_by}")
        else:
            errors.append(f"{platform}: no accelerator decision for the on-device engine")
    for platform in sorted((set(accelerated) | set(exceptions)) - seen):
        errors.append(f"{platform}: listed but not in the release matrix")
    for platform in sorted(set(accelerated) & set(exceptions)):
        errors.append(f"{platform}: both accelerated and CPU exception")
    return errors


class LocalEngineAccelerationContract(unittest.TestCase):
    def test_every_release_platform_uses_its_accelerator(self) -> None:
        self.assertEqual(local_engine_acceleration_errors(WORKFLOW), [])
        platforms = {platform for platform, _ in release_matrix_rows(WORKFLOW)}
        self.assertEqual(platforms, set(LOCAL_ENGINE_ACCELERATED) | set(LOCAL_ENGINE_CPU_EXCEPTIONS))

    def test_contract_rejects_each_acceleration_mutation(self) -> None:
        import datetime

        linux = '          - platform: ubuntu-24.04\n            args: "--features local-whisper-gpu"\n'
        mac = '          - platform: macos-15\n            args: "--target aarch64-apple-darwin --features local-whisper"\n'
        self.assertIn(linux, WORKFLOW)
        self.assertIn(mac, WORKFLOW)
        mutants = {
            "linux on cpu": (WORKFLOW.replace(linux, linux.replace("local-whisper-gpu", "local-whisper"), 1), {}),
            "linux without engine": (WORKFLOW.replace(linux, linux.replace("--features local-whisper-gpu", "--locked"), 1), {}),
            "mac on intel": (WORKFLOW.replace(mac, mac.replace("aarch64-apple-darwin", "x86_64-apple-darwin"), 1), {}),
            "mac without target": (WORKFLOW.replace(mac, mac.replace("--target aarch64-apple-darwin ", ""), 1), {}),
            "mac with vulkan": (WORKFLOW.replace(mac, mac.replace("local-whisper\"", "local-whisper-gpu\""), 1), {}),
            "new platform without decision": (
                WORKFLOW.replace(linux, linux + '          - platform: ubuntu-24.04-arm\n            args: "--features local-whisper"\n', 1),
                {},
            ),
            "row in another format": (
                WORKFLOW.replace(linux, linux + "          - platform: ubuntu-22.04\n            args: '--features local-whisper'\n", 1),
                {},
            ),
            "exception expired": (WORKFLOW, {"today": datetime.date(2027, 1, 16)}),
            "exception without reason": (
                WORKFLOW,
                {"exceptions": {"windows-11-arm": {"retire_when": "x", "review_by": "2099-01-01"}}},
            ),
            "exception dropped": (WORKFLOW, {"exceptions": {}}),
        }
        for label, (mutant, overrides) in mutants.items():
            with self.subTest(mutation=label):
                if not overrides:
                    self.assertNotEqual(mutant, WORKFLOW)
                self.assertTrue(local_engine_acceleration_errors(mutant, **overrides))

    def test_cargo_args_reads_both_flag_spellings(self) -> None:
        self.assertEqual(cargo_args("--features local-whisper-gpu"), (None, {"local-whisper-gpu"}))
        self.assertEqual(cargo_args("--features=local-whisper-gpu"), (None, {"local-whisper-gpu"}))
        self.assertEqual(
            cargo_args("--target=aarch64-apple-darwin -F local-whisper,other"),
            ("aarch64-apple-darwin", {"local-whisper", "other"}),
        )



WINDOWS_ARM_ENV = (
    '"CMAKE_SYSTEM_NAME=Windows" | Out-File -FilePath $env:GITHUB_ENV -Append',
    '"CMAKE_SYSTEM_PROCESSOR=ARM64" | Out-File -FilePath $env:GITHUB_ENV -Append',
    '"GGML_NATIVE=OFF" | Out-File -FilePath $env:GITHUB_ENV -Append',
    '"GGML_CPU_ARM_ARCH=armv8.2-a+dotprod+fp16" | Out-File -FilePath $env:GITHUB_ENV -Append',
)


def windows_arm_kernel_errors(workflow: str) -> list[str]:
    errors: list[str] = []
    step = workflow.split("- name: ARM64 LLVM + CMake + Ninja (Windows ARM", 1)
    if len(step) != 2:
        return ["Windows ARM toolchain step missing"]
    body = step[1].split("\n      - ", 1)[0]
    for line in WINDOWS_ARM_ENV:
        if line not in body:
            errors.append(f"Windows ARM env missing: {line.split('|')[0].strip()}")
    scan = workflow.split("- name: Windows ARM app has ARM kernels and no SVE", 1)
    if len(scan) != 2:
        return errors + ["Windows ARM instruction scan missing"]
    scan_body = scan[1].split("\n      - ", 1)[0]
    for needed in (
        "if: runner.os == 'Windows' && runner.arch == 'ARM64'",
        'throw "disassembly not recognised"',
        "throw \"Windows ARM app lacks ggml's ARM kernels\"",
        'throw "Windows ARM app contains SVE/SME instructions"',
    ):
        if needed not in scan_body:
            errors.append(f"Windows ARM scan lacks: {needed}")
    if workflow.index("- name: Windows ARM app has ARM kernels and no SVE") < workflow.index("confidential-tauri"):
        errors.append("scan must run after the app build")
    return errors


def scan_pattern(workflow: str, variable: str) -> re.Pattern[str]:
    line = next(l for l in workflow.splitlines() if l.strip().startswith(f"${variable} = @("))
    return re.compile(re.search(r"'([^']+)'", line).group(1))


class WindowsArmKernelContract(unittest.TestCase):
    def test_release_build_configures_and_checks_arm_kernels(self) -> None:
        self.assertEqual(windows_arm_kernel_errors(WORKFLOW), [])

    def test_contract_rejects_each_mutation(self) -> None:
        mutants = {
            "host processor": WORKFLOW.replace(WINDOWS_ARM_ENV[1], "", 1),
            "no system name": WORKFLOW.replace(WINDOWS_ARM_ENV[0], "", 1),
            "native detection": WORKFLOW.replace(WINDOWS_ARM_ENV[2], "", 1),
            "no arch": WORKFLOW.replace(WINDOWS_ARM_ENV[3], "", 1),
            "no scan": WORKFLOW.replace("- name: Windows ARM app has ARM kernels and no SVE", "- name: skipped", 1),
            "kernels tolerated": WORKFLOW.replace("throw \"Windows ARM app lacks ggml's ARM kernels\"", "'ok'", 1),
            "SVE tolerated": WORKFLOW.replace('throw "Windows ARM app contains SVE/SME instructions"', "'ok'", 1),
            "no control": WORKFLOW.replace('throw "disassembly not recognised"', "'ok'", 1),
        }
        for label, mutant in mutants.items():
            with self.subTest(mutation=label):
                self.assertNotEqual(mutant, WORKFLOW)
                self.assertTrue(windows_arm_kernel_errors(mutant))

    def test_scan_patterns_match_real_objdump_lines(self) -> None:
        insn = re.compile(r"^\s*[0-9a-f]+:\s")
        cases = {
            "sdot": ["140001000: 4e829485     \tsdot\tv5.4s, v4.16b, v2.16b", "10005f12c: 4e829485    \tsdot.4s\tv5, v4, v2"],
            "fp16": ["140001004: 4e420c20     \tfmla\tv0.8h, v1.8h, v2.8h", "10005f130: 4e420c20    \tfmla.8h\tv0, v1, v2"],
            "f32": ["140001008: 4e22cc20     \tfmla\tv0.4s, v1.4s, v2.4s", "   1400: 4e22cc20 \tfmla.4s\tv0, v1, v2"],
            "sve": ["14000100c: 04bf5028     \trdvl\tx8, #1", "14000100c: 2518e3e0     \tptrue\tp0.b"],
        }
        for key, lines in cases.items():
            pattern = scan_pattern(WORKFLOW, key)
            for line in lines:
                with self.subTest(pattern=key, line=line):
                    self.assertTrue(insn.search(line))
                    self.assertTrue(pattern.search(line))
            for other, other_lines in cases.items():
                if other == key:
                    continue
                for line in other_lines:
                    with self.subTest(pattern=key, negative=line):
                        self.assertIsNone(pattern.search(line))
        self.assertIsNone(insn.search("0000000140001000 <ggml_vec_dot_f16>:"))


if __name__ == "__main__":
    unittest.main()
