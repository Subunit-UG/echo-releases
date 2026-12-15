"""A job behind a deliberately tolerant ancestor must be tolerant too.

GitHub skips a job when any job in its whole `needs` chain was skipped or failed, unless
the job's own `if:` uses a status function (`always()`, `!cancelled()`, `failure()`).
An ancestor that uses such a function is built to run after skipped jobs; a descendant
with a plain `needs:` inherits those skips and silently never runs.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
STATUS = re.compile(r"always\(\)|!\s*cancelled\(\)|failure\(\)")
JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
NEEDS = re.compile(r"^    needs:\s*(.+?)\s*$")
IF = re.compile(r"^    if:\s*(.*?)\s*$")


def jobs(text: str) -> dict[str, dict[str, object]]:
    """Top-level jobs with their `needs` and `if` (inline forms, as used in this repository)."""
    found: dict[str, dict[str, object]] = {}
    inside = False
    current = None
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.startswith("jobs:"):
            inside = True
            continue
        if not inside:
            continue
        if line and not line.startswith(" ") and not line.startswith("#"):
            break
        match = JOB.match(line)
        if match:
            current = match.group(1)
            found[current] = {"needs": [], "if": None}
            continue
        if current is None:
            continue
        if re.match(r"^    needs:\s*$", line):
            raise ValueError(f"{current}: multi-line needs is not supported by this check")
        match = NEEDS.match(line)
        if match:
            value = match.group(1)
            if value.startswith("["):
                names = [n.strip() for n in value.strip("[]").split(",") if n.strip()]
            else:
                names = [value]
            found[current]["needs"] = names
            continue
        match = IF.match(line)
        if match:
            condition = match.group(1)
            if condition in (">-", ">", "|", "|-", ""):
                block = []
                for follow in lines[index + 1:]:
                    if not follow.startswith("      "):
                        break
                    block.append(follow.strip())
                condition = " ".join(block)
            found[current]["if"] = condition
    return found


def blind_jobs(text: str) -> list[tuple[str, list[str]]]:
    graph = jobs(text)
    result = []
    for name, job in graph.items():
        seen: set[str] = set()
        stack = list(job["needs"])
        while stack:
            parent = stack.pop()
            if parent in seen or parent not in graph:
                continue
            seen.add(parent)
            stack.extend(graph[parent]["needs"])
        tolerant = sorted(p for p in seen if STATUS.search(graph[p]["if"] or ""))
        if tolerant and not STATUS.search(job["if"] or ""):
            result.append((name, tolerant))
    return result


class WorkflowJobConditions(unittest.TestCase):
    def test_parser_sees_the_jobs_it_checks(self):
        promote = jobs((WORKFLOWS / "promote-stable.yml").read_text())
        self.assertIn("attest", promote)
        self.assertEqual(promote["attest"]["needs"], ["publish"])
        self.assertTrue(promote["verify_windows_platform_trust"]["if"])

    def test_detects_a_job_behind_a_tolerant_ancestor(self):
        sample = (
            "jobs:\n"
            "  check:\n    if: inputs.optional\n    runs-on: x\n"
            "  publish:\n    needs: check\n    if: always()\n    runs-on: x\n"
            "  after:\n    needs: publish\n    runs-on: x\n"
        )
        self.assertEqual(blind_jobs(sample), [("after", ["publish"])])
        fixed = sample.replace("    needs: publish\n    runs-on", "    needs: publish\n    if: ${{ !cancelled() }}\n    runs-on")
        self.assertEqual(blind_jobs(fixed), [])

    def test_unknown_needs_form_fails_instead_of_passing(self):
        with self.assertRaises(ValueError):
            jobs("jobs:\n  after:\n    needs:\n      - publish\n    runs-on: x\n")

    def test_no_workflow_job_is_silently_skipped_behind_a_tolerant_ancestor(self):
        findings = {
            path.name: blind_jobs(path.read_text())
            for path in sorted(WORKFLOWS.glob("*.yml"))
        }
        self.assertEqual({name: found for name, found in findings.items() if found}, {})


if __name__ == "__main__":
    unittest.main()
