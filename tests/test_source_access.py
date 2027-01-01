"""Contract for the read access to the private source: app token, sealed handover, revocation, daily probe.

Network and GitHub are replaced by stand-ins on PATH. Checked: the token never shows up in output, files, command lines or the
environment of later commands; it is revoked before private code runs; the app key never reaches a job with private code.
"""
from __future__ import annotations

import base64
import http.server
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOWS = {path.name: path.read_text(encoding="utf-8") for path in sorted((ROOT / ".github/workflows").glob("*.yml"))}
TOKEN = "ghs_" + "A1b2" * 9
RUN = {"GITHUB_RUN_ID": "4711", "GITHUB_RUN_ATTEMPT": "1"}
APP, HANDOVER = "secrets.CI_READ_APP_PRIVATE_KEY", "secrets.SOURCE_HANDOVER_PRIVATE_KEY"
# Generates one key pair for this test run and seals TOKEN for another repository, run or attempt on request.
SEAL = """
import { generateKeyPairSync } from "node:crypto";
import { seal } from "%s";
const pair = generateKeyPairSync("rsa", { modulusLength: 3072, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
const run = { GITHUB_RUN_ID: "4711", GITHUB_RUN_ATTEMPT: "1" };
const make = (repository, env) => seal(process.env.TOKEN, repository, { ...run, ...env }, pair.publicKey);
console.log(JSON.stringify({ key: pair.privateKey, good: make("echo-app"), foreign: make("infra-auth"), run: make("echo-app", { GITHUB_RUN_ID: "4712" }), attempt: make("echo-app", { GITHUB_RUN_ATTEMPT: "2" }) }));
""" % (ROOT / "scripts/source-token.mjs").as_uri()


def sealed_values() -> dict:
    import json
    result = subprocess.run(["node", "--input-type=module", "-e", SEAL], env={**os.environ, "TOKEN": TOKEN}, capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


class Shell(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sealed = sealed_values()

    def run_shell(self, script: str, env: dict | None = None, revoke: str = "204", scope: str = "", status: str = "200") -> dict:
        root = pathlib.Path(tempfile.mkdtemp(prefix="source-access-test-"))
        try:
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fakes = {
                "git": 'printf "git %s\\n" "$*" >> "$LOG/calls"; env | grep -E "^(GIT_|SOURCE_)" | sort > "$LOG/git-env"; exit "${GIT_STATUS:-0}"',
                "ssh": 'echo ssh >> "$LOG/calls"',
                "curl": 'printf "curl %s\\n" "$*" >> "$LOG/calls"; cat > "$LOG/stdin"\n'
                        'case "$*" in *"-w "*"-X DELETE"*) printf %s "$REVOKE" ;; *"-X DELETE"*) ;; */installation/repositories*) printf %s "$SCOPE" ;; */repos/*) printf %s "$STATUS" ;; esac',
            }
            for name, body in fakes.items():
                (bin_dir / name).write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
                (bin_dir / name).chmod(0o755)
            full = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "HOME": str(root), "LOG": str(root), "REVOKE": revoke, "SCOPE": scope, "STATUS": status, **RUN, **(env or {})}
            result = subprocess.run(["bash", "-c", f"set -euo pipefail\n{script}"], cwd=ROOT, env=full, capture_output=True, text=True, check=False)
            read = lambda name: (root / name).read_text(encoding="utf-8") if (root / name).exists() else ""
            seen = {"status": result.returncode, "out": result.stdout + result.stderr, "calls": read("calls"), "git": read("git-env"), "stdin": read("stdin")}
            self.assertNotIn(TOKEN, seen["out"] + seen["calls"])
            self.assertNotIn(base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode(), seen["out"] + seen["calls"])
            self.assertNotIn("PRIVATE KEY", seen["out"] + seen["calls"] + seen["git"])
            return seen
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def checkout(self, value: str = "good", after: str = "", **options) -> dict:
        env = {"SOURCE_SEALED_TOKEN": self.sealed.get(value, value), "SOURCE_HANDOVER_KEY": self.sealed["key"], **options.pop("env", {})}
        return self.run_shell("source scripts/source-access.sh\nsource_access_open\ngit clone x\nsource_access_close\n"
                              'echo DONE\nenv | grep -E "^(GIT_CONFIG|SOURCE_(SEALED|READ|HANDOVER))" || true\n' + after, env, **options)

    def test_sealed_token_reaches_git_only_and_is_revoked_before_anything_else(self) -> None:
        seen = self.checkout()
        self.assertEqual((seen["status"], seen["out"]), (0, "DONE\n"))
        self.assertIn("GIT_CONFIG_VALUE_1=AUTHORIZATION: basic " + base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode() + "\n", seen["git"])
        for line in ("GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_VALUE_0=", "GIT_CONFIG_KEY_2=credential.helper", "GIT_CONFIG_VALUE_2=", "GIT_CONFIG_VALUE_3=false", "GIT_TERMINAL_PROMPT=0"):
            self.assertIn(line, seen["git"].splitlines())
        self.assertNotRegex(seen["git"], r"(?m)^SOURCE_(SEALED|READ|HANDOVER)")
        self.assertEqual(seen["stdin"], f'header = "Authorization: Bearer {TOKEN}"\n')
        self.assertRegex(seen["calls"], r"\Agit clone x\ncurl .*-X DELETE .*https://api\.github\.com/installation/token\n\Z")

    def test_unconfirmed_revocation_stops_the_job(self) -> None:
        for revoke in ("401", "500", ""):
            with self.subTest(revoke=revoke):
                seen = self.checkout(revoke=revoke)
                self.assertEqual(seen["status"], 69)
                self.assertNotIn("DONE", seen["out"])

    def test_failed_git_command_still_revokes(self) -> None:
        seen = self.checkout(env={"GIT_STATUS": "21"})
        self.assertEqual(seen["status"], 21)
        self.assertEqual(seen["calls"].count("-X DELETE"), 1)

    def test_tokens_for_anything_else_are_refused_before_any_call(self) -> None:
        for value in ("foreign", "run", "attempt", TOKEN, "v1.a.b.c.d"):
            with self.subTest(value=value[:8]):
                seen = self.checkout(value)
                self.assertEqual((seen["status"], seen["calls"]), (65, ""))
        for env in ({}, {"SOURCE_READ_TOKEN": "gho_" + "A" * 36}, {"SOURCE_READ_TOKEN": TOKEN + '\nheader = "X: y"'}):
            with self.subTest(env=list(env)):
                seen = self.run_shell("source scripts/source-access.sh\nsource_access_open\ngit clone x\n", env)
                self.assertEqual((seen["status"], seen["calls"]), (65, ""))

    def test_issuing_job_keeps_its_token_for_the_next_step(self) -> None:
        seen = self.run_shell("source scripts/source-access.sh\nsource_access_open\ngit ls-remote x\nsource_access_close\necho DONE\n", {"SOURCE_READ_TOKEN": TOKEN})
        self.assertEqual((seen["status"], seen["out"], seen["calls"]), (0, "DONE\n", "git ls-remote x\n"))

    def authorization_headers(self, script: str, left_by_checkout: bool) -> list[str]:
        """Real Git against a local server: which Authorization headers does one request carry?"""
        seen: list[list[str]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen.append(self.headers.get_all("Authorization") or [])
                self.send_error(404)

            def log_message(self, *args: object) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        try:
            with tempfile.TemporaryDirectory(prefix="source-access-git-") as name:
                root = pathlib.Path(name)
                self.assertIn("http.https://github.com/.extraheader", script)
                (root / "source-access.sh").write_text(script.replace("https://github.com/", url), encoding="utf-8")
                env = {"PATH": os.environ["PATH"], "HOME": name, "GIT_CONFIG_NOSYSTEM": "1", "no_proxy": "127.0.0.1"}
                subprocess.run(["git", "init", "-q", "repo"], cwd=root, env=env, check=True)
                if left_by_checkout:
                    subprocess.run(["git", "config", "--local", f"http.{url}.extraheader", "AUTHORIZATION: basic left"], cwd=root / "repo", env=env, check=True)
                subprocess.run(["bash", "-c", f"source ../source-access.sh\nsource_access_open\ngit ls-remote {url}x.git\nsource_access_close"],
                               cwd=root / "repo", env={**env, "SOURCE_READ_TOKEN": TOKEN}, capture_output=True, check=True)
        finally:
            server.shutdown()
            server.server_close()
        self.assertTrue(seen, "Git sent no request")
        return seen[0]

    def test_a_header_left_by_checkout_is_replaced_not_joined(self) -> None:
        script = (ROOT / "scripts/source-access.sh").read_text(encoding="utf-8")
        own = "basic " + base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
        for left in (True, False):
            with self.subTest(left_by_checkout=left):
                self.assertEqual(self.authorization_headers(script, left), [own])
        # Counter-check: without the empty first value Git sends both headers.
        joined = script.replace("GIT_CONFIG_VALUE_0=''", "GIT_CONFIG_VALUE_0='X-Unused: 1'")
        self.assertNotEqual(joined, script)
        self.assertEqual(self.authorization_headers(joined, True), ["basic left", own])

    def test_probe_needs_a_readable_source_and_an_exact_scope(self) -> None:
        good = '{"total_count":1,"repositories":[{"name":"echo-app"}]}'
        probe = "bash scripts/probe-source-access.sh echo-app"
        seen = self.run_shell(probe, {"SOURCE_READ_TOKEN": TOKEN}, scope=good)
        self.assertEqual((seen["status"], seen["out"]), (0, "PASS source-access echo-app\n"))
        self.assertIn("-X DELETE", seen["calls"].splitlines()[-1])
        for options in ({"scope": good, "status": "404"}, {"scope": good.replace(":1,", ":2,")}, {"scope": good.replace("echo-app", "infra-auth")}, {"scope": ""}):
            with self.subTest(options=options):
                seen = self.run_shell(probe, {"SOURCE_READ_TOKEN": TOKEN}, **options)
                self.assertEqual(seen["status"], 1)
                self.assertNotIn("PASS", seen["out"])
        self.assertEqual(self.run_shell(probe)["status"], 65)
        for args in ("infra-auth", "echo-app extra", ""):
            self.assertEqual(self.run_shell(f"bash scripts/probe-source-access.sh {args}", {"SOURCE_READ_TOKEN": TOKEN})["status"], 64)

    def test_stored_public_key_seals_for_this_source_only(self) -> None:
        self.assertEqual([path.name for path in (ROOT / "config/source-handover").iterdir()], ["echo-app.pem"])
        seen = self.run_shell("node scripts/source-token.mjs seal echo-app echo-app", {"SOURCE_READ_TOKEN": TOKEN})
        self.assertRegex(seen["out"], r"\Av1(?:\.[A-Za-z0-9_-]+){4}\Z")
        self.assertEqual(self.run_shell("node scripts/source-token.mjs seal echo-app other", {"SOURCE_READ_TOKEN": TOKEN})["status"], 65)


def jobs(text: str) -> dict[str, str]:
    body = text.split("\njobs:\n", 1)[1]
    heads = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):[ \t]*$", body))
    return {m.group(1): body[m.start():(heads[i + 1].start() if i + 1 < len(heads) else len(body))] for i, m in enumerate(heads)}


CALL = "    uses: ./.github/workflows/source-access.yml\n    secrets:\n      CI_READ_APP_PRIVATE_KEY: ${{ secrets.CI_READ_APP_PRIVATE_KEY }}\n"
ISSUE = ("        uses: actions/create-github-app-token@fee1f7d63c2ff003460e3d139729b119787bc349 # v2.2.2, immutable\n        with:\n"
         "          app-id: ${{ vars.CI_READ_APP_ID }}\n          private-key: ${{ secrets.CI_READ_APP_PRIVATE_KEY }}\n"
         "          owner: Subunit-UG\n          repositories: echo-app\n          permission-contents: read\n")
READ = "    environment:\n      name: source-read\n      deployment: false\n"
USE = "    environment:\n      name: source-use-echo-app\n      deployment: false\n"
USERS = {("build.yml", "build"), ("build.yml", "verify_updater_trust"), ("pr-check.yml", "linux"), ("pr-check.yml", "windows"),
         ("promote-stable.yml", "proof"), ("promote-stable.yml", "publish")}
HOLDERS = {("build.yml", "prepare"), ("deploy-key-probe.yml", "probe"), ("source-access.yml", "issue")}


def access_errors(texts: dict[str, str]) -> list[str]:
    errors, holders, users = [], set(), set()
    for file, text in texts.items():
        parts = jobs(text) if "\njobs:\n" in text else {}
        if "DEPLOY_KEY" in text:
            errors.append(f"{file}: still names a deploy key")
        for name, job in parts.items():
            where = f"{file}: {name}"
            if CALL in job:
                if re.search(r"(?m)^    (?:steps|runs-on|environment|env|with):", job) or job.count("secrets.") != 1:
                    errors.append(f"{where}: an access job only calls source-access.yml")
                continue
            if "source_access_open" in job or APP in job:
                for step in re.split(r"(?m)^      - ", job):
                    if "actions/checkout@" in step and not re.search(r"(?m)^          persist-credentials: false$", step):
                        errors.append(f"{where}: checkout keeps its credentials in a job that reads the source")
            if APP in job or "source-read" in job or "create-github-app-token" in job:
                holders.add((file, name))
                if job.count(ISSUE) != 1 or job.count(APP) != 1 or job.count("create-github-app-token") != 1 or READ not in job:
                    errors.append(f"{where}: token must be read-only, for the source only, in source-read")
                if re.search(r"run-confidential|_source\b|git (?:clone|checkout)|npm |cargo |pip |apt-get|setup-", job) or HANDOVER in job:
                    errors.append(f"{where}: private code or packages next to the app key")
            if HANDOVER in job or "source-use" in job:
                users.add((file, name))
                match = re.search(r"          SOURCE_SEALED_TOKEN: \$\{\{ needs(?:\.(access_\w+)|\[matrix\.access\])\.outputs\.sealed \}\}\n          SOURCE_HANDOVER_KEY: \$\{\{ secrets\.SOURCE_HANDOVER_PRIVATE_KEY \}\}\n", job)
                if not match or job.count(HANDOVER) != 1 or job.count(".outputs.sealed") != 1 or USE not in job:
                    errors.append(f"{where}: sealed token only in the checkout step and in source-use-echo-app")
                    continue
                if "SOURCE_READ_TOKEN" in job:
                    errors.append(f"{where}: an unsealed token next to private code")
                wanted = [match.group(1)] if match.group(1) else re.findall(r"(?m)^            access: (\w+)$", job)
                needs = re.search(r"(?m)^    needs: \[?([^\]\n]+)", job).group(1).split(", ")
                if len(set(wanted)) != len(wanted) or not set(wanted) <= set(needs) or any(CALL not in parts.get(item, "") for item in wanted):
                    errors.append(f"{where}: every checkout needs an access job of its own")
                step = next(part for part in re.split(r"(?m)^      - ", job) if HANDOVER in part)
                if [step.count("source_access_open\n"), step.count("source_access_close\n")] != [1, 1]:
                    errors.append(f"{where}: read access must be opened and closed once")
                elif re.search(r"\bgit (?:-C \S+ )?(?:fetch|clone|ls-remote)", step.split("source_access_close\n")[1] + step.split("source_access_open\n")[0]) \
                        or "run-confidential" in step.split("source_access_close\n")[0]:
                    errors.append(f"{where}: read access must end before private code is used")
        if (APP in text or HANDOVER in text) and re.search(r"(?m)^  (?:pull_request|pull_request_target|push|issue_comment|workflow_run):", text):
            errors.append(f"{file}: automatic or fork trigger")
    if holders != HOLDERS:
        errors.append(f"app key holders: {sorted(holders ^ HOLDERS)}")
    if users != USERS:
        errors.append(f"checkout jobs: {sorted(users ^ USERS)}")
    return errors


class AccessContract(unittest.TestCase):
    def test_app_key_never_meets_private_code(self) -> None:
        self.assertEqual(access_errors(WORKFLOWS), [])

    def test_each_weakened_boundary_is_detected(self) -> None:
        cases = {
            "shared token on two platforms": ("build.yml", "            access: access_windows_arm\n", "            access: access_windows\n"),
            "write access": ("source-access.yml", "permission-contents: read", "permission-contents: write"),
            "whole organisation": ("source-access.yml", "          repositories: echo-app\n", ""),
            "issuing outside its environment": ("source-access.yml", READ, ""),
            "app key next to private code": ("pr-check.yml", "          SOURCE_SEALED_TOKEN: ", "          X: ${{ secrets.CI_READ_APP_PRIVATE_KEY }}\n          SOURCE_SEALED_TOKEN: "),
            "packages next to the app key": ("build.yml", "      - id: pick\n", "      - run: npm ci\n      - id: pick\n"),
            "checkout outside its environment": ("promote-stable.yml", USE, ""),
            "read access left open": ("build.yml", "          source_access_close\n          [ \"$(git rev-parse HEAD)\"", "          [ \"$(git rev-parse HEAD)\""),
            "unsealed token next to private code": ("pr-check.yml", "          SOURCE_SEALED_TOKEN: ", "          SOURCE_READ_TOKEN: x\n          SOURCE_SEALED_TOKEN: "),
            "fork trigger": ("pr-check.yml", "\non:\n", "\non:\n  pull_request:\n"),
            "checkout keeps its credentials": ("promote-stable.yml", "        with:\n          persist-credentials: false\n      - name: Install Minisign\n", "      - name: Install Minisign\n"),
            "deploy key returns": ("pr-check.yml", "          SOURCE_SEALED_TOKEN: ", "          DEPLOY_KEY: x\n          SOURCE_SEALED_TOKEN: "),
        }
        for label, (file, before, after) in cases.items():
            with self.subTest(label=label):
                self.assertIn(before, WORKFLOWS[file])
                self.assertNotEqual(access_errors({**WORKFLOWS, file: WORKFLOWS[file].replace(before, after, 1)}), [])

    def test_probe_runs_daily_and_on_demand_and_changes_trigger_the_contract(self) -> None:
        probe = WORKFLOWS["deploy-key-probe.yml"]
        self.assertRegex(probe, r'(?m)^  schedule:\n    - cron: "[0-9]+ [0-9]+ \* \* \*"$')
        self.assertRegex(probe, r"(?m)^  workflow_dispatch:$")
        self.assertRegex(probe, r"(?m)^permissions:\n  contents: read$")
        self.assertIn("run: bash scripts/probe-source-access.sh echo-app\n", probe)
        for path in ("scripts/probe-source-access.sh", "scripts/source-access.sh", "scripts/source-token.mjs", "config/source-handover/**",
                     ".github/workflows/source-access.yml", ".github/workflows/deploy-key-probe.yml", "tests/test_source_access.py"):
            with self.subTest(path=path):
                self.assertEqual(WORKFLOWS["release-contract.yml"].count(f'- "{path}"'), 2)


if __name__ == "__main__":
    unittest.main()
