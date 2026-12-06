"""Contract for the whisper backend probe workflow: public sources only."""
from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = (ROOT / ".github/workflows/whisper-adreno-probe.yml").read_text(encoding="utf-8")


def probe_errors(workflow: str) -> list[str]:
    errors: list[str] = []
    header = workflow.split("\njobs:\n", 1)[0]
    if not re.search(r"(?m)^on:\n  workflow_dispatch:\n\n", header):
        errors.append("probe must be manual only (workflow_dispatch without inputs)")
    if not re.search(r"(?m)^permissions:\n  contents: read\n\n", header):
        errors.append("probe token must be read-only")
    if re.search(r"(?m)^\s+permissions:", workflow.split("\njobs:\n", 1)[-1]):
        errors.append("job-level permissions are not allowed")
    for pattern, label in (
        (r"secrets\.", "secrets"),
        (r"github\.event\.", "event payload"),
        (r"inputs\.", "inputs"),
        (r"contents: write|id-token|gh release|GITHUB_TOKEN", "write access"),
        (r"SOURCE_REPO|echo-app|DEPLOY_KEY", "private source"),
        (r"\b(choco|winget|scoop|pip|npm) install\b", "unpinned package manager installs"),
    ):
        if re.search(pattern, workflow):
            errors.append(f"probe must not use {label}")
    for use in re.findall(r"uses: (\S+)", workflow):
        if not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", use):
            errors.append(f"action not pinned to a commit: {use}")
    downloads = re.findall(r"Invoke-WebRequest -Uri \"([^\"]+)\" -OutFile (\$\w+)", workflow)
    if len(downloads) != workflow.count("Invoke-WebRequest"):
        errors.append("unreadable download")
    for url, variable in downloads:
        if not url.startswith("https://"):
            errors.append(f"download without https: {url}")
        check = re.escape(f"(Get-FileHash -Algorithm SHA256 {variable}).Hash.ToLower()")
        after = workflow[workflow.index(url):]
        if not re.search(check + r'\n\s+if \(\$sha -ne "[0-9a-f]{64}"\) \{ throw', after[:600]):
            errors.append(f"download without pinned hash check: {url}")
    for commit in re.findall(r"commit = '([^']*)'", workflow):
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            errors.append(f"git source not pinned to a commit: {commit}")
    if "persist-credentials: false" not in workflow:
        errors.append("checkout must not persist credentials")
    if "binary contains SVE/SME instructions" not in workflow:
        errors.append("SVE/SME scan missing")
    if "'-DGGML_OPENMP=OFF'" not in workflow:
        errors.append("OpenMP must be off like in the app build")
    if "binary imports DLLs a device may lack" not in workflow:
        errors.append("DLL import check missing")
    if "armv8.2 dotprod/fp16 code missing" not in workflow:
        errors.append("dotprod/fp16 presence check missing")
    if "'-DCMAKE_SYSTEM_NAME=Windows', '-DCMAKE_SYSTEM_PROCESSOR=ARM64'" not in workflow:
        errors.append("emulated CMake must be told the ARM64 target processor")
    if "ggml did not configure its ARM CPU backend" not in workflow:
        errors.append("ARM backend configure check missing")
    return errors


class WhisperProbeWorkflowContract(unittest.TestCase):
    def test_probe_uses_public_pinned_sources_only(self) -> None:
        self.assertEqual(probe_errors(PROBE), [])

    def test_probe_contract_rejects_each_mutation(self) -> None:
        mutants = {
            "push trigger": PROBE.replace("on:\n  workflow_dispatch:\n", "on:\n  push:\n  workflow_dispatch:\n", 1),
            "write token": PROBE.replace("permissions:\n  contents: read\n", "permissions:\n  contents: write\n", 1),
            "secret": PROBE.replace("BACKEND: ${{ matrix.backend }}", "BACKEND: ${{ secrets.X }}", 1),
            "unpinned action": PROBE.replace("ilammy/msvc-dev-cmd@0b201ec74fa43914dc39ae48a89fd1d8cb592756", "ilammy/msvc-dev-cmd@v1", 1),
            "unchecked download": PROBE.replace(
                '$sha = (Get-FileHash -Algorithm SHA256 $crate).Hash.ToLower()\n', "", 1
            ),
            "branch instead of commit": PROBE.replace("6fe718c31a45fe25151362a72ef041c3a1047cbd", "main", 1),
            "credentials kept": PROBE.replace("persist-credentials: false", "persist-credentials: true", 1),
            "no SVE scan": PROBE.replace("binary contains SVE/SME instructions", "skipped", 1),
            "OpenMP on": PROBE.replace("'-DGGML_OPENMP=OFF'", "'-DGGML_OPENMP=ON'", 1),
            "no DLL check": PROBE.replace("binary imports DLLs a device may lack", "skipped", 1),
            "no feature check": PROBE.replace("armv8.2 dotprod/fp16 code missing", "skipped", 1),
            "host processor": PROBE.replace("'-DCMAKE_SYSTEM_PROCESSOR=ARM64', ", "", 1),
            "processor without system name": PROBE.replace("'-DCMAKE_SYSTEM_NAME=Windows', ", "", 1),
            "no ARM configure check": PROBE.replace("ggml did not configure its ARM CPU backend", "skipped", 1),
            "private source": PROBE.replace("tools/whisper-probe -B build", "tools/whisper-probe -B build # echo-app", 1),
            "package manager": PROBE.replace("Expand-Archive -Path $ninjaZip", "choco install ninja -y\n          Expand-Archive -Path $ninjaZip", 1),
        }
        for label, mutant in mutants.items():
            with self.subTest(mutation=label):
                self.assertNotEqual(mutant, PROBE)
                self.assertTrue(probe_errors(mutant))


if __name__ == "__main__":
    unittest.main()
