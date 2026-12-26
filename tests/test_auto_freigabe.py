"""Automatische Freigabe (auto-freigabe.yml) und NO-GO-Rücknahme (auto-freigabe-nachlauf.yml).

Prüft die Workflow-Dateien als Text und führt die Schritt-Skripte mit einem Stellvertreter
für "gh api" aus (temporäres HOME, keine Netzaufrufe). Gleiche Prüfung in scai-releases.
"""
from pathlib import Path
import json
import os
import re
import subprocess
import tempfile
import unittest

WORKFLOWS = Path(__file__).resolve().parents[1] / '.github/workflows'
FREIGABE = 'auto-freigabe.yml'
NACHLAUF = 'auto-freigabe-nachlauf.yml'
REPO = 'owner/repo'
SHA = '1f' * 20
ALT = '2e' * 20

# Stellvertreter für "gh api": Antworten aus $FAKE_GH_DIR/antworten.json
# ({"METHODE pfad": [{"body": ...} oder {"fehler": true}, ...]}; die letzte Antwort gilt weiter),
# jeder Aufruf landet in $FAKE_GH_DIR/aufrufe.jsonl. Unbekannte Aufrufe scheitern.
FAKE_GH = r'''#!/usr/bin/env bash
set -euo pipefail
[ "${1:-}" = api ] || { echo "fake gh: nur api" >&2; exit 2; }
shift
methode=GET; pfad=""; filter=""; felder=()
while [ $# -gt 0 ]; do
  case "$1" in
    -X) methode=$2; shift 2 ;;
    -q) filter=$2; shift 2 ;;
    -f|-F) felder+=("$2"); shift 2 ;;
    --paginate) shift ;;
    -*) echo "fake gh: unbekannte Option $1" >&2; exit 2 ;;
    *) [ -z "$pfad" ] || { echo "fake gh: zweiter Pfad $1" >&2; exit 2; }; pfad=$1; shift ;;
  esac
done
schluessel="$methode $pfad"
jq -cn --arg aufruf "$schluessel" '{aufruf: $aufruf, felder: $ARGS.positional}' --args ${felder[@]+"${felder[@]}"} >> "$FAKE_GH_DIR/aufrufe.jsonl"
nr=$(( $(jq -r --arg aufruf "$schluessel" 'select(.aufruf == $aufruf) | 1' "$FAKE_GH_DIR/aufrufe.jsonl" | wc -l) ))
antwort=$(jq -c --arg aufruf "$schluessel" --argjson nr "$nr" '.[$aufruf] // empty | if $nr <= length then .[$nr - 1] else .[-1] end' "$FAKE_GH_DIR/antworten.json")
[ -n "$antwort" ] || { echo "fake gh: keine Antwort für $schluessel" >&2; exit 3; }
if [ "$(jq -r '.fehler // false' <<<"$antwort")" = true ]; then echo "fake gh: HTTP 502 für $schluessel" >&2; exit 1; fi
if [ -n "$filter" ]; then jq -c '.body' <<<"$antwort" | jq -r "$filter"; else jq -c '.body' <<<"$antwort"; fi
'''


def text(name):
    return (WORKFLOWS / name).read_text(encoding='utf-8')


def unquote(s):
    return s.strip().strip('"\'')


def code_zeilen(t):
    return [z for z in t.splitlines() if not z.lstrip().startswith('#')]


def ausloeser(t):
    """Schlüssel unter on: (Block-, Listen- oder Einzelform)."""
    inline = re.search(r'^on:\s*\[([^\]]*)\]', t, re.M)
    if inline:
        return [unquote(x) for x in inline.group(1).split(',')]
    single = re.search(r'^on:\s*([\w-]+)\s*$', t, re.M)
    if single:
        return [single.group(1)]
    block = re.search(r'^on:\s*\n((?:(?:  .*|\s*)\n)+)', t, re.M)
    return re.findall(r'^  ([\w-]+):', block.group(1), re.M) if block else []


def pr_workflows():
    out = []
    for f in sorted(WORKFLOWS.glob('*.y*ml')):
        t = f.read_text(encoding='utf-8')
        name = re.search(r'^name:\s*(.+)$', t, re.M)
        assert name, f'{f.name}: kein name:'
        if 'pull_request' in ausloeser(t):
            out.append((f.name, unquote(name.group(1))))
    return out


def workflow_run_liste(t):
    m = re.search(r'^ {4}workflows:\s*\[(.*)\]\s*$', t, re.M)
    assert m, f'{FREIGABE}: workflow_run.workflows fehlt'
    return [unquote(n) for n in m.group(1).split(',')]


def jobs(t):
    teil = t.split('\njobs:\n', 1)[1]
    namen = re.findall(r'^  ([\w-]+):\n', teil, re.M)
    bloecke = re.split(r'^  [\w-]+:\n', teil, flags=re.M)[1:]
    return dict(zip(namen, bloecke))


def job_rechte(block):
    m = re.search(r'^    permissions:\n((?: {6}.+\n)+)', block, re.M)
    if not m:
        return None
    return {k: v.split('#')[0].strip() for k, v in re.findall(r'^ {6}([\w-]+):\s*(.+)$', m.group(1), re.M)}


def run_bloecke(t):
    return re.findall(r'^        run: \|\n((?:(?: {10}.*)?\n)+)', t, re.M)


def schritt(t, marker):
    """Skript des ersten run:-Blocks nach marker (Schritt-id oder Schrittname)."""
    rest = t[t.index(marker):]
    rest = rest.split('        run: |\n', 1)[1]
    zeilen = []
    for z in rest.splitlines():
        if z and not z.startswith('          '):
            break
        zeilen.append(z[10:])
    return '\n'.join(zeilen) + '\n'


def ok(body):
    return {'body': body}


FEHLER = {'fehler': True}


def pr(state='open', draft=False, head=SHA, head_repo=REPO, base='main', base_repo=REPO, changed=1, ref='feature'):
    return {'state': state, 'draft': draft, 'changed_files': changed,
            'head': {'sha': head, 'ref': ref, 'repo': {'full_name': head_repo} if head_repo else None},
            'base': {'ref': base, 'repo': {'full_name': base_repo}}}


def kommentar(body, rolle='MEMBER'):
    return {'author_association': rolle, 'body': body}


def ausfuehren(skript, antworten, **env):
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bin_ = tmp / 'bin'
        bin_.mkdir()
        (bin_ / 'gh').write_text(FAKE_GH)
        (bin_ / 'sleep').write_text('#!/bin/sh\nexit 0\n')
        for f in bin_.iterdir():
            f.chmod(0o755)
        (tmp / 'antworten.json').write_text(json.dumps(antworten))
        (tmp / 'aufrufe.jsonl').write_text('')
        (tmp / 'output').write_text('')
        umgebung = {'PATH': f'{bin_}{os.pathsep}{os.environ["PATH"]}', 'HOME': str(tmp), 'FAKE_GH_DIR': str(tmp),
                    'GITHUB_OUTPUT': str(tmp / 'output'), 'REPO': REPO, **env}
        r = subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', skript], cwd=tmp,
                           env=umgebung, capture_output=True, text=True,
                           timeout=300)  # großzügig: auf ausgelasteten Rechnern dauert schon ein Prozessstart lange
        aufrufe = [json.loads(z) for z in (tmp / 'aufrufe.jsonl').read_text().splitlines()]
        ausgaben = dict(z.split('=', 1) for z in (tmp / 'output').read_text().splitlines() if '=' in z)
    return r, aufrufe, ausgaben


def aufrufe_von(aufrufe, schluessel):
    return [a for a in aufrufe if a['aufruf'] == schluessel]


# (a) und (b): Auslöser
class Ausloeser(unittest.TestCase):
    def test_kein_workflow_nutzt_pull_request_target(self):
        treffer = [f.name for f in sorted(WORKFLOWS.glob('*.y*ml'))
                   if any('pull_request_target' in z for z in code_zeilen(f.read_text(encoding='utf-8')))]
        self.assertEqual(treffer, [])

    def test_freigabe_laeuft_nur_auf_workflow_run_und_gate_kommentar(self):
        t = text(FREIGABE)
        self.assertEqual(ausloeser(t), ['workflow_run', 'issue_comment'])
        self.assertRegex(t, r'\n  workflow_run:\n    workflows: \[.*\]\n    types: \[completed\]\n')
        self.assertIn('\n  issue_comment:\n    types: [created, edited]\n', t)
        bedingung = jobs(t)['pr-ermitteln']
        for teil in ("github.event.workflow_run.event == 'pull_request'",
                     'github.event.workflow_run.head_repository.full_name == github.repository',
                     'github.event.issue.pull_request', "contains(github.event.comment.body, 'Gate-Urteil:')",
                     """contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)"""):
            self.assertIn(teil, bedingung)

    def test_findet_pr_workflows(self):
        self.assertIn('Freigabe-Tests', [n for _, n in pr_workflows()])

    def test_jeder_pr_workflow_loest_freigabe_aus(self):
        liste = workflow_run_liste(text(FREIGABE))
        fehlend = [(f, n) for f, n in pr_workflows() if n not in liste]
        self.assertEqual(fehlend, [], f'in {FREIGABE} unter workflow_run.workflows ergänzen')


# (c): Pflicht-Check, kein PR-Code, nur Job-Rechte
class PflichtCheckUndRechte(unittest.TestCase):
    def setUp(self):
        self.t = text(FREIGABE)
        self.jobs = jobs(self.t)

    def test_check_run_am_exakten_head_angelegt(self):
        skript = schritt(self.t, 'id: check')
        for teil in ('-X POST "repos/$REPO/check-runs"', '-f name="Automatische Freigabe"', '-f head_sha="$SHA"',
                     '-f status=in_progress'):
            self.assertIn(teil, skript)
        self.assertIn('SHA: ${{ needs.pr-ermitteln.outputs.sha }}', self.jobs['freigeben'])
        r, aufrufe, aus = ausfuehren(skript, {f'POST repos/{REPO}/check-runs': [ok({'id': 555})]},
                                     PR='7', SHA=SHA, GITHUB_RUN_ID='99', LAUF_URL='https://example.invalid/run')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(aus, {'id': '555'})
        felder = aufrufe_von(aufrufe, f'POST repos/{REPO}/check-runs')[0]['felder']
        for feld in ('name=Automatische Freigabe', f'head_sha={SHA}', 'status=in_progress'):
            self.assertIn(feld, felder)
        r, _, aus = ausfuehren(skript, {f'POST repos/{REPO}/check-runs': [FEHLER]}, PR='7', SHA=SHA,
                               GITHUB_RUN_ID='99', LAUF_URL='x')
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(aus, {})

    def test_verwaiste_eintraege_werden_als_nicht_freigegeben_abgeschlossen(self):
        skript = schritt(self.t, 'id: verwaist')
        job = self.jobs['freigeben']
        self.assertLess(job.index('id: check\n'), job.index('id: verwaist\n'))
        self.assertLess(job.index('id: verwaist\n'), job.index('id: warten\n'))
        liste = (f'GET repos/{REPO}/commits/{SHA}/check-runs?check_name=Automatische%20Freigabe'
                 '&status=in_progress&filter=all&per_page=100')

        def lauf(eintraege, **antworten):
            rows = [{'id': nr, 'app': {'slug': app}} for nr, app in eintraege]
            return ausfuehren(skript, {liste: [ok({'check_runs': rows})], **antworten}, CHECK_ID='555', SHA=SHA)

        # nur ältere Einträge derselben App; der eigene und ein neuerer bleiben offen
        r, aufrufe, _ = lauf([(555, 'github-actions'), (554, 'github-actions'), (77, 'github-actions'), (78, 'andere-app'),
                              (556, 'github-actions')],
                             **{f'PATCH repos/{REPO}/check-runs/{nr}': [ok({})] for nr in (554, 77)})
        self.assertEqual(r.returncode, 0, r.stderr)
        geaendert = [a for a in aufrufe if a['aufruf'].startswith('PATCH')]
        self.assertEqual([a['aufruf'] for a in geaendert], [f'PATCH repos/{REPO}/check-runs/{nr}' for nr in (554, 77)])
        for a in geaendert:
            self.assertIn('status=completed', a['felder'])
            self.assertIn('conclusion=failure', a['felder'])
        # nichts verwaist: kein Schreibzugriff
        r, aufrufe, _ = lauf([(555, 'github-actions')])
        self.assertEqual((r.returncode, len(aufrufe)), (0, 1), r.stderr)
        # API-Fehler beim Lesen oder Abschließen: Schritt rot, keine Freigabe
        r, _, _ = ausfuehren(skript, {liste: [FEHLER]}, CHECK_ID='555', SHA=SHA)
        self.assertNotEqual(r.returncode, 0)
        r, _, _ = lauf([(77, 'github-actions')], **{f'PATCH repos/{REPO}/check-runs/77': [FEHLER]})
        self.assertNotEqual(r.returncode, 0)

    def test_check_run_wird_auf_jedem_weg_abgeschlossen(self):
        job = self.jobs['freigeben']
        schritte = re.findall(r'^      - name: ', job, re.M)
        letzter = job[job.rindex('      - name: '):]
        self.assertGreaterEqual(len(schritte), 5)
        self.assertIn("        id: abschluss\n        if: always() && steps.check.outputs.id != ''\n", letzter)
        skript = schritt(self.t, 'id: abschluss')
        self.assertIn('-X PATCH "repos/$REPO/check-runs/$CHECK_ID" -f status=completed -f conclusion="$fazit"', skript)
        faelle = [
            (dict(JOB_STATUS='success', ERGEBNIS='success', WARTEN='success', GATE='success'), 'success'),
            (dict(JOB_STATUS='success', ERGEBNIS='ueberholt', WARTEN='success', GATE='success'), 'failure'),
            (dict(JOB_STATUS='cancelled', ERGEBNIS='', WARTEN='cancelled', GATE='skipped'), 'failure'),
            (dict(JOB_STATUS='failure', ERGEBNIS='', WARTEN='failure', GATE='skipped'), 'failure'),
            (dict(JOB_STATUS='failure', ERGEBNIS='', WARTEN='success', GATE='failure'), 'failure'),
            (dict(JOB_STATUS='failure', ERGEBNIS='', WARTEN='success', GATE='success'), 'failure'),
            (dict(JOB_STATUS='success', ERGEBNIS='', WARTEN='success', GATE='success'), 'failure'),
            (dict(JOB_STATUS='failure', ERGEBNIS='success', WARTEN='success', GATE='success'), 'failure'),
        ]
        for env, fazit in faelle:
            with self.subTest(env=env):
                r, aufrufe, _ = ausfuehren(skript, {f'PATCH repos/{REPO}/check-runs/555': [ok({})]},
                                           CHECK_ID='555', SHA=SHA, **env)
                self.assertEqual(r.returncode, 0, r.stderr)
                felder = aufrufe_von(aufrufe, f'PATCH repos/{REPO}/check-runs/555')[0]['felder']
                self.assertIn('status=completed', felder)
                self.assertIn(f'conclusion={fazit}', felder)
        r, _, _ = ausfuehren(skript, {f'PATCH repos/{REPO}/check-runs/555': [FEHLER]}, CHECK_ID='555', SHA=SHA,
                             JOB_STATUS='success', ERGEBNIS='success', WARTEN='success', GATE='success')
        self.assertNotEqual(r.returncode, 0)

    def test_pflicht_check_nie_neutral_oder_skipped_und_success_nur_nach_der_freigabe(self):
        # neutral und skipped zählen im Branch-Schutz als bestanden: der Check endet nur success oder failure
        code = code_zeilen(self.t)
        self.assertEqual([z.strip() for z in code if re.search(r'conclusion\s*[=:]', z)],
                         ['gh api -X PATCH "repos/$REPO/check-runs/$alt" -f status=completed -f conclusion=failure \\',
                          'gh api -X PATCH "repos/$REPO/check-runs/$CHECK_ID" -f status=completed -f conclusion="$fazit" \\'])
        self.assertEqual(sorted({w for z in code for w in re.findall(r'\bfazit=(\w+)', z)}), ['failure', 'success'])
        for marker in ('id: check', 'id: verwaist', 'id: abschluss'):
            for wort in ('neutral', 'skipped', 'timed_out', 'action_required', 'stale'):
                self.assertNotIn(wort, '\n'.join(code_zeilen(schritt(self.t, marker))), f'{marker}: {wort}')
        # success: einmal, im Abschluss-Schritt, nur für das Ergebnis des Freigabe-Schritts nach der Freigabe
        abschluss = schritt(self.t, 'id: abschluss')
        self.assertEqual(sum(z.count('fazit=success') for z in code), 1)
        self.assertIn('if [ "$JOB_STATUS" = "success" ] && [ "$ERGEBNIS" = "success" ]; then\n'
                      '  fazit=success;', abschluss)
        self.assertIn('          ERGEBNIS: ${{ steps.freigeben.outputs.ergebnis }}\n', self.jobs['freigeben'])
        freigeben = schritt(self.t, 'id: freigeben')
        self.assertEqual(sum(z.count('ergebnis=success') for z in code), 1)
        self.assertLess(freigeben.index('-X POST "repos/$REPO/pulls/$PR/reviews"'), freigeben.index('echo "ergebnis=success"'))
        job = self.jobs['freigeben']
        self.assertLess(job.index('id: freigeben'), job.index('id: abschluss'))
        # jede Kombination aus Job-Status und Ergebnis: success genau bei erteilter Freigabe
        for status in ('success', 'failure', 'cancelled'):
            for ergebnis in ('success', 'ueberholt', 'neutral', 'skipped', ''):
                with self.subTest(status=status, ergebnis=ergebnis):
                    r, aufrufe, _ = ausfuehren(abschluss, {f'PATCH repos/{REPO}/check-runs/555': [ok({})]}, CHECK_ID='555',
                                               SHA=SHA, JOB_STATUS=status, ERGEBNIS=ergebnis, WARTEN='success', GATE='success')
                    self.assertEqual(r.returncode, 0, r.stderr)
                    felder = aufrufe_von(aufrufe, f'PATCH repos/{REPO}/check-runs/555')[0]['felder']
                    erwartet = 'success' if (status, ergebnis) == ('success', 'success') else 'failure'
                    self.assertEqual([f for f in felder if f.startswith('conclusion=')], [f'conclusion={erwartet}'])

    def test_checkt_keinen_code_aus_und_fuehrt_keinen_aus(self):
        for name in (FREIGABE, NACHLAUF):
            code = '\n'.join(code_zeilen(text(name)))
            with self.subTest(datei=name):
                self.assertNotRegex(code, r'\buses:')
                self.assertNotIn('checkout', code)
                self.assertNotRegex(code, r'\bgit\s+(clone|fetch|checkout|pull|switch|worktree)\b')
                # Ereigniswerte nur über env:, nie als Ausdruck im Skript
                for block in run_bloecke(text(name)):
                    self.assertNotIn('${{', block)

    def test_nur_job_rechte_mit_minimalem_umfang(self):
        for name, erwartet in ((FREIGABE, {'pr-ermitteln': {'contents': 'read', 'pull-requests': 'read'},
                                           'freigeben': {'checks': 'write', 'pull-requests': 'write', 'statuses': 'read'}}),
                               (NACHLAUF, {'nogo-zuruecknehmen': {'actions': 'write', 'pull-requests': 'write'}})):
            t = text(name)
            with self.subTest(datei=name):
                self.assertRegex(t, r'(?m)^permissions: \{\}$')
                self.assertNotRegex(t, r'(read|write)-all')
                self.assertEqual({j: job_rechte(b) for j, b in jobs(t).items()}, erwartet)

    def test_eine_gruppe_je_pr_ab_aufgeloester_nummer(self):
        self.assertNotRegex(self.t, r'(?m)^concurrency:')
        self.assertIn('    needs: pr-ermitteln\n', self.jobs['freigeben'])
        self.assertIn("    if: needs.pr-ermitteln.outputs.pr != ''\n", self.jobs['freigeben'])
        self.assertIn('    concurrency:\n      group: auto-freigabe-${{ needs.pr-ermitteln.outputs.pr }}\n'
                      '      cancel-in-progress: true\n', self.jobs['freigeben'])

    def test_warten_ignoriert_eigenen_check_und_verlangt_volle_testsuite(self):
        skript = schritt(self.t, 'id: warten')
        self.assertIn('select(.name != "Automatische Freigabe")', skript)
        self.assertIn('$2=="Volle Testsuite"{f=1}', skript)
        self.assertIn('c[i]=="cancelled" && id[i]<max[key[i]]', skript)
        self.assertIn('repos/$REPO/commits/$SHA/check-runs', skript)
        self.assertIn('repos/$REPO/commits/$SHA/status', skript)


class PrErmitteln(unittest.TestCase):
    def setUp(self):
        self.skript = schritt(text(FREIGABE), 'id: pr')

    def lauf(self, antworten, **env):
        basis = dict(EREIGNIS='workflow_run', RUN_SHA=SHA, RUN_PRS='7', KOMMENTAR_PR='')
        return ausfuehren(self.skript, antworten, **{**basis, **env})

    def test_workflow_run_mit_pr_liste(self):
        r, _, aus = self.lauf({f'GET repos/{REPO}/pulls/7': [ok(pr())]})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(aus, {'pr': '7', 'sha': SHA})

    def test_workflow_run_ohne_pr_liste_fragt_den_commit_ab(self):
        r, aufrufe, aus = self.lauf({f'GET repos/{REPO}/commits/{SHA}/pulls?per_page=100': [ok([{'number': 7}])],
                                     f'GET repos/{REPO}/pulls/7': [ok(pr())]}, RUN_PRS='')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(aus, {'pr': '7', 'sha': SHA})
        self.assertTrue(aufrufe_von(aufrufe, f'GET repos/{REPO}/commits/{SHA}/pulls?per_page=100'))

    def test_verworfene_prs_ergeben_keine_bewertung(self):
        for label, daten in {'älterer Head': pr(head=ALT), 'Entwurf': pr(draft=True), 'geschlossen': pr(state='closed'),
                             'Fork': pr(head_repo='fork/repo'), 'gelöschter Fork': pr(head_repo=None),
                             'andere Basis': pr(base='release'), 'fremde Basis': pr(base_repo='fork/repo')}.items():
            with self.subTest(label=label):
                r, _, aus = self.lauf({f'GET repos/{REPO}/pulls/7': [ok(daten)]})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(aus, {})

    def test_mehrere_prs_am_head_sperren(self):
        r, _, aus = self.lauf({f'GET repos/{REPO}/pulls/7': [ok(pr())], f'GET repos/{REPO}/pulls/8': [ok(pr())]},
                              RUN_PRS='7 8')
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(aus, {})

    def test_api_fehler_bricht_ab(self):
        for label, (antworten, prs) in {
            'PR': ({f'GET repos/{REPO}/pulls/7': [FEHLER]}, '7'),
            'Commit': ({f'GET repos/{REPO}/commits/{SHA}/pulls?per_page=100': [FEHLER]}, ''),
        }.items():
            with self.subTest(label=label):
                r, _, aus = self.lauf(antworten, RUN_PRS=prs)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(aus, {})

    def test_ungueltige_ereigniswerte_brechen_ab(self):
        for env in (dict(RUN_SHA='main'), dict(RUN_PRS='7;id')):
            with self.subTest(env=env):
                r, aufrufe, aus = self.lauf({f'GET repos/{REPO}/pulls/7': [ok(pr())]}, **env)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual((aufrufe, aus), ([], {}))

    def test_kommentar_bewertet_den_aktuellen_head(self):
        r, _, aus = self.lauf({f'GET repos/{REPO}/pulls/7': [ok(pr(head=ALT))]},
                              EREIGNIS='issue_comment', RUN_SHA='', RUN_PRS='', KOMMENTAR_PR='7')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(aus, {'pr': '7', 'sha': ALT})
        r, _, aus = self.lauf({f'GET repos/{REPO}/pulls/7': [ok(pr(state='closed'))]},
                              EREIGNIS='issue_comment', RUN_SHA='', RUN_PRS='', KOMMENTAR_PR='7')
        self.assertEqual((r.returncode, aus), (0, {}))


# (d): Gate-Urteil, NO-GO und Head-Nachprüfung
class GateUrteil(unittest.TestCase):
    def setUp(self):
        self.skript = schritt(text(FREIGABE), 'id: gate')

    def lauf(self, dateien, kommentare, changed=1):
        return ausfuehren(self.skript, {
            f'GET repos/{REPO}/pulls/7': [ok(pr(changed=changed))],
            f'GET repos/{REPO}/pulls/7/files?per_page=100': [dateien if dateien == FEHLER else ok(dateien)],
            f'GET repos/{REPO}/issues/7/comments?per_page=100': [ok(kommentare)],
        }, PR='7', SHA=SHA)

    def test_ohne_geschuetzte_pfade_kein_urteil_noetig(self):
        r, _, _ = self.lauf([{'filename': 'docs/a.md'}], [])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_geschuetzte_pfade_brauchen_go_am_exakten_head(self):
        go = f'Gate-Urteil: GO {SHA}'
        faelle = {
            'kein Urteil': ([], 1),
            'GO von MEMBER': ([kommentar(go)], 0),
            'GO von OWNER': ([kommentar(go, 'OWNER')], 0),
            'GO von COLLABORATOR': ([kommentar('Befund\r\n' + go + '\r\n', 'COLLABORATOR')], 0),
            'GO von Fremden': ([kommentar(go, 'NONE')], 1),
            'GO an anderem Head': ([kommentar(f'Gate-Urteil: GO {ALT}')], 1),
            'GO an längerem SHA': ([kommentar(f'Gate-Urteil: GO {SHA}0')], 1),
            'NO-GO nach GO': ([kommentar(go), kommentar(f'Gate-Urteil: NO-GO {SHA}')], 1),
            'GO nach NO-GO': ([kommentar(f'Gate-Urteil: NO-GO {SHA}'), kommentar(go)], 0),
        }
        for label, (kommentare, erwartet) in faelle.items():
            for datei in ({'filename': '.github/workflows/x.yml'}, {'filename': 'scripts/x.sh'},
                          {'filename': 'docs/x.sh', 'previous_filename': 'scripts/x.sh'}):
                with self.subTest(label=label, datei=datei):
                    r, _, _ = self.lauf([datei], kommentare)
                    self.assertEqual(r.returncode, erwartet, r.stdout + r.stderr)

    def test_mehr_als_3000_dateien_gelten_als_geschuetzt(self):
        r, aufrufe, _ = self.lauf([{'filename': 'docs/a.md'}], [], changed=3001)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(aufrufe_von(aufrufe, f'GET repos/{REPO}/pulls/7/files?per_page=100'), [])

    def test_api_fehler_bei_der_dateiliste_bricht_ab(self):
        r, _, _ = self.lauf(FEHLER, [])
        self.assertNotEqual(r.returncode, 0)


class Freigeben(unittest.TestCase):
    REVIEWS = f'POST repos/{REPO}/pulls/7/reviews'
    KOMMENTARE = f'GET repos/{REPO}/issues/7/comments?per_page=100'
    RUECKNAHME = f'PUT repos/{REPO}/pulls/7/reviews/321/dismissals'

    def setUp(self):
        self.skript = schritt(text(FREIGABE), 'id: freigeben')

    def lauf(self, daten=None, kommentare=([],)):
        antworten = {f'GET repos/{REPO}/pulls/7': [daten if daten == FEHLER else ok(daten or pr())],
                     self.KOMMENTARE: [k if k == FEHLER else ok(k) for k in kommentare],
                     self.REVIEWS: [ok({'id': 321})], self.RUECKNAHME: [ok({})]}
        return ausfuehren(self.skript, antworten, PR='7', SHA=SHA)

    def test_reihenfolge_nachpruefen_freigeben_nachkontrolle(self):
        s = self.skript
        head = s.index('if [ "$head" != "$SHA" ]')
        nogo = s.index('"Gate-Urteil: NO-GO "*) echo')
        post = s.index('-X POST "repos/$REPO/pulls/$PR/reviews"')
        ruecknahme = s.index('/dismissals')
        self.assertLess(head, nogo)
        self.assertLess(nogo, post)
        self.assertLess(post, ruecknahme)
        self.assertLess(ruecknahme, s.index('echo "ergebnis=success"'))

    def test_gruen_ohne_urteil_wird_freigegeben(self):
        r, aufrufe, aus = self.lauf()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(aus, {'ergebnis': 'success'})
        felder = aufrufe_von(aufrufe, self.REVIEWS)[0]['felder']
        self.assertIn(f'commit_id={SHA}', felder)
        self.assertIn('event=APPROVE', felder)

    def test_neuerer_head_wird_nicht_freigegeben(self):
        r, aufrufe, aus = self.lauf(pr(head=ALT))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(aus, {'ergebnis': 'ueberholt'})
        self.assertEqual(aufrufe_von(aufrufe, self.REVIEWS), [])

    def test_geschlossen_oder_entwurf_sperrt(self):
        for daten in (pr(state='closed'), pr(draft=True)):
            with self.subTest(daten=daten):
                r, aufrufe, aus = self.lauf(daten)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(aus, {})
                self.assertEqual(aufrufe_von(aufrufe, self.REVIEWS), [])

    def test_letztes_urteil_no_go_sperrt(self):
        faelle = {
            'NO-GO am Head': ([kommentar(f'Gate-Urteil: NO-GO {SHA}')], False),
            'GO dann NO-GO': ([kommentar(f'Gate-Urteil: GO {SHA}'), kommentar(f'Gate-Urteil: NO-GO {SHA}')], False),
            'NO-GO dann GO': ([kommentar(f'Gate-Urteil: NO-GO {SHA}'), kommentar(f'Gate-Urteil: GO {SHA}')], True),
            'NO-GO an anderem Head': ([kommentar(f'Gate-Urteil: NO-GO {ALT}')], True),
            'NO-GO von Fremden': ([kommentar(f'Gate-Urteil: NO-GO {SHA}', 'CONTRIBUTOR')], True),
        }
        for label, (kommentare, frei) in faelle.items():
            with self.subTest(label=label):
                r, aufrufe, aus = self.lauf(kommentare=(kommentare,))
                self.assertEqual(r.returncode == 0, frei, r.stdout + r.stderr)
                self.assertEqual(bool(aufrufe_von(aufrufe, self.REVIEWS)), frei)
                self.assertEqual(aus, {'ergebnis': 'success'} if frei else {})

    def test_no_go_waehrend_der_freigabe_zieht_sie_zurueck(self):
        r, aufrufe, aus = self.lauf(kommentare=([], [kommentar(f'Gate-Urteil: NO-GO {SHA}')]))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(aus, {})
        self.assertEqual(len(aufrufe_von(aufrufe, self.RUECKNAHME)), 1)

    def test_api_fehler_gibt_nie_frei(self):
        for label, kwargs in {'PR': dict(daten=FEHLER), 'Kommentare': dict(kommentare=(FEHLER,))}.items():
            with self.subTest(label=label):
                r, aufrufe, aus = self.lauf(**kwargs)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(aus, {})
                self.assertEqual(aufrufe_von(aufrufe, self.REVIEWS), [])


class NoGoRuecknahme(unittest.TestCase):
    RUNS = f'GET repos/{REPO}/actions/workflows/auto-freigabe.yml/runs?status={{}}&per_page=100'

    def setUp(self):
        t = text(NACHLAUF)
        self.assertEqual(ausloeser(t), ['issue_comment'])
        self.assertNotIn('/rerun', t)
        self.skript = schritt(t, '- name: Bot-Freigabe zurückziehen')

    def lauf(self, kommentare, laufend):
        antworten = {
            f'GET repos/{REPO}/pulls/7': [ok(pr())],
            f'GET repos/{REPO}/issues/7/comments?per_page=100': [ok(kommentare)],
            f'GET repos/{REPO}/pulls/7/reviews?per_page=100': [ok([
                {'id': 11, 'user': {'login': 'github-actions[bot]'}, 'state': 'APPROVED'},
                {'id': 12, 'user': {'login': 'person'}, 'state': 'APPROVED'}])],
            f'PUT repos/{REPO}/pulls/7/reviews/11/dismissals': [ok({})],
        }
        for status in ('requested', 'queued', 'pending', 'waiting', 'in_progress'):
            antworten[self.RUNS.format(status)] = [ok({'workflow_runs': []})]
        antworten[self.RUNS.format('in_progress')] = laufend
        for lauf_id in (900, 901, 902):
            antworten[f'POST repos/{REPO}/actions/runs/{lauf_id}/cancel'] = [ok({})]
        return ausfuehren(self.skript, antworten, PR='7')

    def test_no_go_zieht_bot_freigabe_zurueck_und_bricht_nur_laeufe_dieses_prs_ab(self):
        laufend = [ok({'workflow_runs': [{'id': 900, 'display_title': 'Automatische Freigabe: PR #7'},
                                         {'id': 901, 'display_title': 'Automatische Freigabe: PR #70'},
                                         {'id': 902, 'display_title': 'Automatische Freigabe: feature'}]}),
                   ok({'workflow_runs': []})]
        r, aufrufe, _ = self.lauf([kommentar(f'Gate-Urteil: GO {SHA}'), kommentar(f'Gate-Urteil: NO-GO {SHA}')], laufend)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(aufrufe_von(aufrufe, f'PUT repos/{REPO}/pulls/7/reviews/11/dismissals')), 2)
        self.assertEqual(aufrufe_von(aufrufe, f'PUT repos/{REPO}/pulls/7/reviews/12/dismissals'), [])
        abgebrochen = sorted(a['aufruf'] for a in aufrufe if a['aufruf'].endswith('/cancel'))
        self.assertEqual(abgebrochen, [f'POST repos/{REPO}/actions/runs/900/cancel',
                                       f'POST repos/{REPO}/actions/runs/902/cancel'])

    def test_letztes_urteil_go_laesst_freigabe_stehen(self):
        r, aufrufe, _ = self.lauf([kommentar(f'Gate-Urteil: NO-GO {SHA}'), kommentar(f'Gate-Urteil: GO {SHA}')],
                                  [ok({'workflow_runs': []})])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse([a for a in aufrufe if a['aufruf'].startswith('PUT ')])

    def test_nicht_endende_oder_unlesbare_laeufe_machen_den_job_rot(self):
        haengt = [ok({'workflow_runs': [{'id': 900, 'display_title': 'Automatische Freigabe: PR #7'}]})]
        for label, laufend in {'hängt': haengt, 'API-Fehler': [FEHLER]}.items():
            with self.subTest(label=label):
                r, aufrufe, _ = self.lauf([kommentar(f'Gate-Urteil: NO-GO {SHA}')], laufend)
                self.assertNotEqual(r.returncode, 0)
                self.assertTrue(aufrufe_von(aufrufe, f'PUT repos/{REPO}/pulls/7/reviews/11/dismissals'))


if __name__ == '__main__':
    unittest.main()
