"""Tests für verify_public_neutral.py (byte-gleich in scai-releases und echo-releases).

Jeder Fall baut ein Wegwerf-Repo mit Basis- und Head-Commit und ruft das Skript wie die CI auf.
Interne Wendungen in den Testdaten werden aus Teilen zusammengesetzt ("T" "J ..."), damit diese
Datei die Prüfung im eigenen PR nicht auslöst.
"""
import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HIER = Path(__file__).resolve().parent
SKRIPT = next(p for p in (HIER / "verify_public_neutral.py", HIER.parent / "scripts" / "verify_public_neutral.py") if p.exists())

ZITAT = "T" "J 2026-10-24"
ZITAT_KURZ = "(T" "J 04.11.2026)"
REGELWERK = "Ca" "non Release-Gate"
WISSEN = "~/sub" "unit/u1" "-brain/workspace/" "starts/x.md"
GERAET = "tom" "sync" "@MacBook" "-Pro-von-Tom.fritz" ".box"
MAC_PFAD = "/Use" "rs/tom" "sync/subunit/x/scripts/a.py"
LINUX_PFAD = "/ho" "me/jemand/projekt/a.py"
NEUTRAL = "Kanonische Pfade, Canonical URL, TJ als Kürzel, workspace/foo und handoff-frei."


class Repo:
    def __init__(self):
        self.pfad = Path(tempfile.mkdtemp(prefix="neutral-"))
        self.git("init", "-q", "-b", "main")
        self.schreiben("README.md", "Start\nzu löschen: " + ZITAT + "\n")
        self.base = self.commit("init")

    def git(self, *args, env=None):
        e = {**os.environ, "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.org",
             "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.org",
             "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(self.pfad), **(env or {})}
        return subprocess.run(["git", "-C", str(self.pfad), *args], check=True, capture_output=True,
                              text=True, env=e).stdout.strip()

    def schreiben(self, name, inhalt):
        (self.pfad / name).parent.mkdir(parents=True, exist_ok=True)
        (self.pfad / name).write_bytes(inhalt if isinstance(inhalt, bytes) else inhalt.encode("utf-8"))
        self.git("add", "-A")

    def commit(self, nachricht, env=None):
        self.git("commit", "-q", "--allow-empty", "-m", nachricht, env=env)
        return self.git("rev-parse", "HEAD")

    def pruefen(self, head, titel="ci: neutral", text="Neutrale Beschreibung."):
        e = {**os.environ, "PR_TITLE": titel, "PR_BODY": text}
        return subprocess.run(["python3", str(SKRIPT), "--base", self.base, "--head", head],
                              cwd=self.pfad, capture_output=True, text=True, env=e)

    def weg(self):
        shutil.rmtree(self.pfad, ignore_errors=True)


class NeutralTest(unittest.TestCase):
    def setUp(self):
        self.r = Repo()

    def tearDown(self):
        self.r.weg()

    def assertFund(self, p, wort):
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn(wort, p.stdout)

    def test_sauberer_pr_ist_gruen(self):
        self.r.schreiben("a.txt", NEUTRAL + "\n")
        p = self.r.pruefen(self.r.commit("feat: neutral"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_zitat_im_titel(self):
        self.assertFund(self.r.pruefen(self.r.commit("x"), titel="fix: " + ZITAT), "PR_TITLE")

    def test_kurzes_zitat_im_text(self):
        self.assertFund(self.r.pruefen(self.r.commit("x"), text="Warum\n" + ZITAT_KURZ), "PR_BODY Zeile 2")

    def test_wissenssystem_im_text(self):
        self.assertFund(self.r.pruefen(self.r.commit("x"), text="Lesen: " + WISSEN), "internes Wissenssystem")

    def test_regelwerk_in_commit_nachricht(self):
        self.assertFund(self.r.pruefen(self.r.commit("ci: laut " + REGELWERK)), "Nachricht")

    def test_geraet_in_co_author(self):
        head = self.r.commit("ci: x\n\nCo-authored-by: Tom <" + GERAET + ">")
        self.assertFund(self.r.pruefen(head), "Gerätename")

    def test_geraet_als_autor(self):
        head = self.r.commit("ci: x", env={"GIT_AUTHOR_EMAIL": GERAET})
        self.assertFund(self.r.pruefen(head), "Adresse")

    def test_neue_zeile_mit_zeilennummer(self):
        self.r.schreiben(".github/workflows/a.yml", "name: a\n# " + ZITAT + "\n")
        p = self.r.pruefen(self.r.commit("ci: a"))
        self.assertFund(p, ".github/workflows/a.yml:2")
        self.assertIn("::error file=.github/workflows/a.yml,line=2::", p.stdout)

    def test_neue_zeile_die_wie_dateikopf_aussieht(self):
        self.r.schreiben("b.txt", "++ b/tarnung " + ZITAT + "\n")
        self.assertFund(self.r.pruefen(self.r.commit("x")), "b.txt:1")

    def test_dateiname_mit_umlaut(self):
        self.r.schreiben("prüfung.md", "# " + WISSEN + "\n")
        self.assertFund(self.r.pruefen(self.r.commit("x")), "prüfung.md:1")

    def test_benutzername_allein_als_adresse(self):
        nutzer = {"GIT_AUTHOR_EMAIL": "tom" "sync@localhost", "GIT_COMMITTER_EMAIL": "tom" "sync@localhost"}
        self.assertFund(self.r.pruefen(self.r.commit("x", env=nutzer)), "Adresse")

    def test_benutzername_allein_im_text(self):
        self.assertFund(self.r.pruefen(self.r.commit("x"), text="Konto tom" "sync angelegt"), "PR_BODY Zeile 1")

    def test_mac_pfad_in_neuer_zeile(self):
        self.r.schreiben("c.txt", "pfad: " + MAC_PFAD + "\n")
        self.assertFund(self.r.pruefen(self.r.commit("x")), "c.txt:1")

    def test_fremder_mac_pfad_in_neuer_zeile(self):
        self.r.schreiben("e.txt", "pfad: /Use" "rs/jemand/projekt/a.py\n")
        self.assertFund(self.r.pruefen(self.r.commit("x")), "e.txt:1")

    def test_linux_pfad_in_neuer_zeile(self):
        for i, zeile in enumerate((LINUX_PFAD, "x: '" + LINUX_PFAD + "'", "file://" + LINUX_PFAD, "host:" + LINUX_PFAD)):
            with self.subTest(zeile=zeile):
                self.r.schreiben(f"l{i}.txt", zeile + "\n")
                self.assertFund(self.r.pruefen(self.r.commit("x")), f"l{i}.txt:1")

    def test_runner_pfad_und_projektordner_sind_erlaubt(self):
        self.r.schreiben("d.yml", "cache: /Users/runner/work/_temp\nb: /home/runner/work\nHOME=/home/runner\n"
                                  "c: src/home/index.ts\nd: https://example.org/home/start\n")
        p = self.r.pruefen(self.r.commit("ci: d"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_zeilentrenner_verstecken_nichts(self):
        for i, trenner in enumerate(("\x1c", "\x85", "\u2028", "\x0b", "\r")):
            with self.subTest(trenner=repr(trenner)):
                name = f"t{i}.txt"
                self.r.schreiben(name, "a" + trenner + ZITAT + "\n")
                self.assertFund(self.r.pruefen(self.r.commit("x")), name + ":1")

    def test_trenner_in_commit_nachricht_verstecken_nichts(self):
        for trenner in ("\x1c", "\x1e", "\x1f", "\x85", "\u2028", "\r"):
            with self.subTest(trenner=repr(trenner)):
                head = self.r.commit("ci: x\n\na" + trenner + ZITAT)
                self.r.git("reset", "-q", "--hard", self.r.base)
                self.assertFund(self.r.pruefen(head), f"Commit {head[:12]} Nachricht")

    def test_binaerdatei_wird_geprueft(self):
        self.r.schreiben("cache.pyc", b"\x00\x01\xe3" + MAC_PFAD.encode() + b"\x00" + GERAET.encode() + b"\x00")
        self.assertFund(self.r.pruefen(self.r.commit("x")), "cache.pyc:1")

    def test_geloeschte_zeile_zaehlt_nicht(self):
        self.r.schreiben("README.md", "Start\n")
        p = self.r.pruefen(self.r.commit("chore: bereinigt"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_eigene_dateien_melden_sich_nicht(self):
        for f in ("verify_public_neutral.py", "test_verify_public_neutral.py"):
            shutil.copy(HIER / f if (HIER / f).exists() else SKRIPT.parent / f, self.r.pfad / f)
        self.r.git("add", "-A")
        p = self.r.pruefen(self.r.commit("ci: Prüfung"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_unerwartete_hunkzeile_bricht_ab(self):
        spec = importlib.util.spec_from_file_location("vpn_unter_test", SKRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        diff = "diff --git a/x b/x\n+++ b/x\n@@ -0,0 +1,2 @@\n+erste\nohne Plus\n+zweite\n"
        mod.git = lambda *args: diff if "diff" in args else ""
        with self.assertRaises(subprocess.CalledProcessError):
            mod.pruefen("a", "b")

    def test_git_fehler_ist_fail_closed(self):
        p = self.r.pruefen("0" * 40)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
