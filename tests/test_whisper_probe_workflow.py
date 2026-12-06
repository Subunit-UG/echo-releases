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
    allowed = re.findall(r"^\s*\$dispatched = '([^']*)'$", workflow, re.MULTILINE)
    if allowed != ["msvcprt:vector_algorithms.obj"]:
        errors.append("SVE exception must stay limited to the dispatched STL object")
    if "if ($blocked.Count -ne 0) { throw \"binary contains SVE/SME instructions\" }" not in workflow:
        errors.append("SVE hits outside the exception must fail")
    if "disassembly not recognised" not in workflow:
        errors.append("scans need a control that they recognise instructions")
    if re.search(r"'\^\\s\+\[0-9a-f\]\+:", workflow):
        errors.append("instruction lines may start without indentation")
    if "'-DCMAKE_SYSTEM_NAME=Windows', '-DCMAKE_SYSTEM_PROCESSOR=ARM64'" not in workflow:
        errors.append("emulated CMake must be told the ARM64 target processor")
    if "ggml did not configure its ARM CPU backend" not in workflow:
        errors.append("ARM backend configure check missing")
    if "whisper_probe_decode_threads" in workflow:
        step = workflow.split("- name: Probe-only patch, decoder thread count", 1)
        if len(step) != 2:
            errors.append("decoder patch outside its own step")
        else:
            body = step[1].split("\n      - ", 1)[0]
            if "if: matrix.patch == 'decode-threads'" not in body:
                errors.append("decoder patch must be limited to its matrix entry")
            if "if ($n -ne 2) { throw" not in body or "if ($after -ne 2) { throw" not in body:
                errors.append("decoder patch must check its call count")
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
            "no scan control": PROBE.replace("disassembly not recognised", "skipped"),
            "wider SVE exception": PROBE.replace("$dispatched = 'msvcprt:vector_algorithms.obj'", "$dispatched = 'msvcprt:*'", 1),
            "SVE hits tolerated": PROBE.replace("if ($blocked.Count -ne 0) { throw", "if ($blocked.Count -gt 99) { throw", 1),
            "indentation required": PROBE.replace("'^\\s*[0-9a-f]+:\\s'", "'^\\s+[0-9a-f]+:\\s'", 1),
            "host processor": PROBE.replace("'-DCMAKE_SYSTEM_PROCESSOR=ARM64', ", "", 1),
            "processor without system name": PROBE.replace("'-DCMAKE_SYSTEM_NAME=Windows', ", "", 1),
            "no ARM configure check": PROBE.replace("ggml did not configure its ARM CPU backend", "skipped", 1),
            "private source": PROBE.replace("tools/whisper-probe -B build", "tools/whisper-probe -B build # echo-app", 1),
            "package manager": PROBE.replace("Expand-Archive -Path $ninjaZip", "choco install ninja -y\n          Expand-Archive -Path $ninjaZip", 1),
            "decoder patch everywhere": PROBE.replace("        if: matrix.patch == 'decode-threads'\n", "", 1),
            "decoder patch count unchecked": PROBE.replace("if ($n -ne 2) { throw", "if ($n -lt 0) { throw", 1),
            "decoder patch result unchecked": PROBE.replace("if ($after -ne 2) { throw", "if ($after -lt 0) { throw", 1),
        }
        for label, mutant in mutants.items():
            with self.subTest(mutation=label):
                self.assertNotEqual(mutant, PROBE)
                self.assertTrue(probe_errors(mutant))



# llvm-objdump prints instruction lines with the address first, with or
# without indentation, in generic or Apple operand syntax.
SAMPLES = {
    "sdot": ["140001000: 4e829485     \tsdot\tv5.4s, v4.16b, v2.16b", "  1400: 4e829485 \tsdot\tv5.4s, v4.16b, v2.16b", "10005f12c: 4e829485    \tsdot.4s\tv5, v4, v2"],
    "fp16": ["140001004: 4e420c20     \tfmla\tv0.8h, v1.8h, v2.8h", "10005f130: 4e420c20    \tfmla.8h\tv0, v1, v2"],
    "f32": ["140001008: 4e22cc20     \tfmla\tv0.4s, v1.4s, v2.4s", "10005f134: 4e22cc20    \tfmla.4s\tv0, v1, v2"],
    "sve": ["14000100c: 04bf5028     \trdvl\tx8, #1", "   14000100c: 2518e3e0 \tptrue\tp0.b"],
    "plain": ["140001010: d10083ff     \tsub\tsp, sp, #0x20"],
    "noise": ["0000000140001000 <ggml_vec_dot_f16>:", "  Imports: KERNEL32.dll", "dot product: 0, FP16 vector multiply-add: 0"],
}


def pattern(fragment: str) -> re.Pattern[str]:
    match = re.search(r"'(\^\\s\*\[0-9a-f\]\+:\\s[^']*)'", fragment)
    assert match, fragment
    return re.compile(match.group(1))


class WhisperProbeScanPatterns(unittest.TestCase):
    """The scan patterns must hit real instruction lines and nothing else."""

    def scan_patterns(self) -> dict[str, re.Pattern[str]]:
        lines = {key: next(l for l in PROBE.splitlines() if marker in l) for key, marker in (
            ("insn", "$insn = @($asm | Select-String"),
            ("f32", "$f32 = @("),
            ("sdot", "$sdot = @("),
            ("fp16", "$fp16 = @("),
        )}
        found = {key: pattern(line) for key, line in lines.items()}
        sve_line = next(l for l in PROBE.splitlines() if "rdvl|addvl" in l)
        found["sve"] = re.compile(re.search(r"'([^']*rdvl[^']*)'", sve_line).group(1))
        return found

    def test_patterns_hit_both_objdump_syntaxes_and_no_other_lines(self) -> None:
        patterns = self.scan_patterns()
        for key in ("sdot", "fp16", "f32"):
            for line in SAMPLES[key]:
                with self.subTest(pattern=key, line=line):
                    self.assertTrue(patterns[key].search(line))
            for other in ("plain", "noise", "sve") + tuple(k for k in ("sdot", "fp16", "f32") if k != key):
                for line in SAMPLES[other]:
                    with self.subTest(pattern=key, negative=line):
                        self.assertIsNone(patterns[key].search(line))
        for line in SAMPLES["sve"]:
            self.assertTrue(patterns["sve"].search(line))
        for line in SAMPLES["plain"] + SAMPLES["noise"] + SAMPLES["sdot"] + SAMPLES["fp16"]:
            self.assertIsNone(patterns["sve"].search(line))
        for line in SAMPLES["plain"] + SAMPLES["sdot"] + SAMPLES["fp16"] + SAMPLES["f32"] + SAMPLES["sve"]:
            self.assertTrue(patterns["insn"].search(line))
        for line in SAMPLES["noise"]:
            self.assertIsNone(patterns["insn"].search(line))

if __name__ == "__main__":
    unittest.main()
