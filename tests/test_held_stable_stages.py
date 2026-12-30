"""Two promotion stages: prerelease from the held draft, stable from the attested prerelease."""
from pathlib import Path
import argparse
import base64
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('held', ROOT / 'scripts/held-stable.py')
held = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(held)
sys.path.insert(0, str(ROOT / 'scripts'))
import store_attestation  # noqa: E402

FIXTURE = json.loads((ROOT / 'tests/fixtures/held-stable/releases.json').read_text())
REPO = 'Subunit-UG/echo-releases'
OLDER_LATEST = {'id': 488724531, 'tag_name': 'v0.6.138', 'draft': False, 'prerelease': False}


def snapshot(kind, **flags):
    """Release and receipt from the fixture; flags set the release state under test."""
    release = copy.deepcopy(FIXTURE[kind]['release'])
    release.update(flags)
    return release, copy.deepcopy(FIXTURE[kind]['receipt'])


def held_draft():
    return snapshot('draft')


def attested_prerelease():
    return snapshot('attested', draft=False, prerelease=True)


def validate(release, receipt, stage):
    return held.validate_receipt(receipt, release, receipt['source_commit'], receipt['tag'], receipt['release_id'],
                                 held.STAGES[stage], held.stage_assets(stage, receipt['tag']))


def add_asset(release, name, asset_id=999999999):
    release['assets'].append({'name': name, 'id': asset_id, 'size': 4, 'state': 'uploaded'})


def drop_asset(release, name):
    release['assets'] = [asset for asset in release['assets'] if asset['name'] != name]


class StageBoundaries(unittest.TestCase):
    def test_prerelease_stage_accepts_the_held_draft(self):
        release, receipt = held_draft()
        self.assertEqual((release['draft'], release['prerelease']), (True, False))
        assets = validate(release, receipt, 'prerelease')
        self.assertEqual(set(assets), set(receipt['assets']) | {held.RECEIPT})

    def test_stable_stage_accepts_the_attested_prerelease(self):
        release, receipt = attested_prerelease()
        assets = validate(release, receipt, 'stable')
        self.assertEqual(set(assets) - set(receipt['assets']) - {held.RECEIPT}, held.attestation_names(receipt['tag']))

    def test_stable_stage_refuses_a_draft(self):
        for release, receipt in (held_draft(), snapshot('attested', draft=True, prerelease=False)):
            with self.subTest(tag=receipt['tag']), self.assertRaisesRegex(ValueError, 'escaped prerelease boundary'):
                validate(release, receipt, 'stable')

    def test_prerelease_stage_refuses_a_prerelease_or_published_release(self):
        for release, receipt in (attested_prerelease(), snapshot('draft', draft=False, prerelease=True),
                                 snapshot('attested')):
            with self.subTest(state=(release['draft'], release['prerelease'])), \
                    self.assertRaisesRegex(ValueError, 'escaped draft boundary'):
                validate(release, receipt, 'prerelease')

    def test_marker_is_required_in_both_stages(self):
        for stage, (release, receipt) in (('prerelease', held_draft()), ('stable', attested_prerelease())):
            with self.subTest(stage=stage), self.assertRaisesRegex(ValueError, 'held marker'):
                validate(dict(release, body=release['body'].replace(held.MARKER, 'ECHO_HELD')), receipt, stage)

    def test_unknown_stage_or_state_is_refused(self):
        release, receipt = held_draft()
        for stage in ('latest', 'draft', '', None):
            with self.subTest(stage=stage), self.assertRaisesRegex(ValueError, 'unknown promotion stage'):
                held.stage_assets(stage, receipt['tag'])
        with self.assertRaisesRegex(ValueError, 'unknown release state'):
            held.boundary(release, release['id'], release['tag_name'], 'latest')


class StageInventory(unittest.TestCase):
    def test_extra_assets_match_the_store_attestation_outputs(self):
        tag = 'v0.6.140'
        documents = [store_attestation.document_name(platform, tag[1:]) for platform in ('macos', 'windows')]
        dmgs = [name for name in held.names(tag) + [f'echo_{tag[1:]}_aarch64.dmg']
                if store_attestation.native_name(name, 'macos') and name.lower().endswith('.dmg')]
        expected = {*documents, *(name + '.sig' for name in documents), *(name + '.sig' for name in dmgs)}
        self.assertEqual(held.attestation_names(tag), expected)
        self.assertEqual(held.stage_assets('prerelease', tag), frozenset())
        self.assertEqual(held.stage_assets('stable', tag), expected)

    def test_foreign_extra_asset_is_refused(self):
        for name in ('notes.txt', 'attest-linux-0.6.140.json', 'echo_0.6.140_x64-setup.exe.sig.bak'):
            release, receipt = attested_prerelease()
            add_asset(release, name)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'asset inventory changed'):
                validate(release, receipt, 'stable')

    def test_attestation_assets_are_refused_on_the_draft(self):
        for name in sorted(held.attestation_names('v0.6.139')):
            release, receipt = held_draft()
            add_asset(release, name)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'asset inventory changed'):
                validate(release, receipt, 'prerelease')

    def test_draft_state_never_takes_extra_assets(self):
        release, receipt = held_draft()
        extra = held.attestation_names(receipt['tag'])
        for index, name in enumerate(sorted(extra)):
            add_asset(release, name, 900000000 + index)
        with self.assertRaisesRegex(ValueError, 'draft has no attestation assets'):
            held.validate_receipt(receipt, release, receipt['source_commit'], receipt['tag'], receipt['release_id'],
                                  'draft', extra)

    def test_missing_attestation_asset_is_refused(self):
        for name in sorted(held.attestation_names('v0.6.140')):
            release, receipt = attested_prerelease()
            drop_asset(release, name)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'asset inventory changed'):
                validate(release, receipt, 'stable')

    def test_replaced_receipt_asset_is_refused(self):
        for key, value in (('id', 1), ('size', 5)):
            for name in ('echo_0.6.140_x64-setup.exe', 'echo_0.6.140_aarch64.dmg', 'latest.json'):
                release, receipt = attested_prerelease()
                next(asset for asset in release['assets'] if asset['name'] == name)[key] = value
                with self.subTest(name=name, key=key), self.assertRaisesRegex(ValueError, 'asset ID or size changed'):
                    validate(release, receipt, 'stable')

    def test_missing_receipt_asset_is_refused(self):
        release, receipt = attested_prerelease()
        drop_asset(release, 'echo_aarch64.app.tar.gz.sig')
        with self.assertRaisesRegex(ValueError, 'asset inventory changed'):
            validate(release, receipt, 'stable')

    def test_attestation_name_inside_the_receipt_is_refused(self):
        release, receipt = attested_prerelease()
        signature = 'echo_0.6.140_aarch64.dmg.sig'
        asset = next(asset for asset in release['assets'] if asset['name'] == signature)
        receipt['assets'][signature] = {'id': asset['id'], 'size': asset['size'], 'sha256': 'b' * 64}
        with self.assertRaisesRegex(ValueError, 'overlaps the receipt'):
            validate(release, receipt, 'stable')


class FakeReleases:
    """In-memory stand-in for the gh API routes used by publish: one release and the Latest route."""

    def __init__(self, release, latest=OLDER_LATEST):
        self.release = copy.deepcopy(release)
        self.latest = copy.deepcopy(latest)
        self.calls = []
        self.keep_prerelease = False
        self.prerelease_becomes_latest = False
        self.ignore_make_latest = False
        self.response_without_marker = False
        self.replace_after_patch = None

    def api(self, repo, route, *extra, timeout=120):
        self.calls.append((route, extra))
        if route == 'releases/latest':
            if self.latest is None:
                raise subprocess.CalledProcessError(1, 'gh', stderr=b'gh: Not Found (HTTP 404)')
            return copy.deepcopy(self.release if self.latest == 'own' else self.latest)
        assert route == f"releases/{self.release['id']}", route
        if extra[:2] == ('-X', 'PATCH'):
            fields = dict(item.split('=', 1) for item in extra[3::2])
            self.release['draft'] = fields['draft'] == 'true'
            if not self.keep_prerelease:
                self.release['prerelease'] = fields['prerelease'] == 'true'
            if fields['make_latest'] == 'true' and not self.ignore_make_latest:
                self.latest = 'own'
            if fields['make_latest'] == 'false' and self.prerelease_becomes_latest:
                self.latest = 'own'
            for asset in self.release['assets']:
                if asset['name'] == self.replace_after_patch:
                    asset['id'] += 1
            if self.response_without_marker:
                return dict(copy.deepcopy(self.release), body='')
        return copy.deepcopy(self.release)

    def patches(self):
        return [dict(item.split('=', 1) for item in extra[3::2]) for _, extra in self.calls if extra[:2] == ('-X', 'PATCH')]


class StagePublish(unittest.TestCase):
    def publish(self, stage, release, receipt, fake=None):
        fake = fake or FakeReleases(release)
        argv = ['held-stable.py', 'publish', '--repo', REPO, '--release-id', str(release['id']),
                '--source-commit', receipt['source_commit'], '--tag', receipt['tag'], '--directory', 'unused',
                '--receipt-sha256', 'b' * 64, '--stage', stage]
        native = {'NATIVE_MAC_APP': receipt['assets']['echo_aarch64.app.tar.gz']['sha256'],
                  'NATIVE_MAC_DMG': receipt['assets'][f"echo_{receipt['tag'][1:]}_aarch64.dmg"]['sha256']}
        with patch.object(held.sys, 'argv', argv), patch.object(held, 'api', side_effect=fake.api), \
                patch.object(held, 'verify', return_value=(receipt, held.inventory(release))), \
                patch.object(held.time, 'sleep'), patch.dict('os.environ', native), \
                contextlib.redirect_stdout(io.StringIO()):
            try:
                return fake, held.main()
            except ValueError as error:
                return fake, error

    def test_prerelease_stage_publishes_a_prerelease_that_is_not_latest(self):
        release, receipt = held_draft()
        fake, result = self.publish('prerelease', release, receipt)
        self.assertEqual(result, 0)
        self.assertEqual(fake.patches(), [{'tag_name': 'v0.6.139', 'draft': 'false', 'prerelease': 'true',
                                           'make_latest': 'false'}])
        self.assertEqual((fake.release['draft'], fake.release['prerelease'], fake.latest), (False, True, OLDER_LATEST))

    def test_stable_stage_marks_the_attested_prerelease_latest(self):
        release, receipt = attested_prerelease()
        fake, result = self.publish('stable', release, receipt)
        self.assertEqual(result, 0)
        self.assertEqual(fake.patches(), [{'tag_name': 'v0.6.140', 'draft': 'false', 'prerelease': 'false',
                                           'make_latest': 'true'}])
        self.assertEqual((fake.release['prerelease'], fake.latest), (False, 'own'))
        self.assertEqual([route for route, _ in fake.calls].count('releases/latest'), 2)

    def test_prerelease_that_became_latest_is_reported(self):
        release, receipt = held_draft()
        fake = FakeReleases(release); fake.prerelease_becomes_latest = True
        _, result = self.publish('prerelease', release, receipt, fake)
        self.assertRegex(str(result), 'prerelease became Latest')

    def test_prerelease_readback_must_show_a_prerelease(self):
        release, receipt = held_draft()
        fake = FakeReleases(release); fake.keep_prerelease = True
        _, result = self.publish('prerelease', release, receipt, fake)
        self.assertRegex(str(result), 'prerelease readback failed')

    def test_stable_readback_must_leave_the_prerelease_state(self):
        release, receipt = attested_prerelease()
        fake = FakeReleases(release); fake.keep_prerelease = True
        _, result = self.publish('stable', release, receipt, fake)
        self.assertRegex(str(result), 'publication readback failed')
        self.assertEqual(len(fake.patches()), 1)

    def test_stable_without_latest_never_reports_success(self):
        release, receipt = attested_prerelease()
        fake = FakeReleases(release); fake.ignore_make_latest = True
        _, result = self.publish('stable', release, receipt, fake)
        self.assertRegex(str(result), 'did not converge')
        self.assertEqual(len(fake.patches()), 1)

    def test_patch_response_must_keep_the_held_marker(self):
        for stage, (release, receipt) in (('prerelease', held_draft()), ('stable', attested_prerelease())):
            fake = FakeReleases(release); fake.response_without_marker = True
            with self.subTest(stage=stage):
                _, result = self.publish(stage, release, receipt, fake)
                self.assertRegex(str(result), 'held marker')

    def test_attestation_asset_replaced_after_the_patch_is_reported(self):
        for name in sorted(held.attestation_names('v0.6.140')):
            release, receipt = attested_prerelease()
            fake = FakeReleases(release); fake.replace_after_patch = name
            with self.subTest(name=name):
                _, result = self.publish('stable', release, receipt, fake)
                self.assertRegex(str(result), 'publication asset readback changed')

    def test_asset_change_during_publication_is_reported(self):
        for stage, (release, receipt) in (('prerelease', held_draft()), ('stable', attested_prerelease())):
            fake = FakeReleases(release)
            drop_asset(fake.release, 'latest.json')
            with self.subTest(stage=stage):
                _, result = self.publish(stage, release, receipt, fake)
                self.assertRegex(str(result), 'asset readback changed')

    def test_publish_requires_a_stage(self):
        release, receipt = held_draft()
        argv = ['held-stable.py', 'publish', '--repo', REPO, '--release-id', str(release['id']),
                '--source-commit', receipt['source_commit'], '--tag', receipt['tag'], '--directory', 'unused']
        for action in ('publish', 'verify'):
            with self.subTest(action=action), patch.object(held.sys, 'argv', [argv[0], action, *argv[2:]]), \
                    patch.object(held, 'verify') as verify, patch.object(held, 'api') as api:
                with self.assertRaisesRegex(ValueError, 'promotion stage required'):
                    held.main()
                verify.assert_not_called(); api.assert_not_called()


MINISIGN = shutil.which('minisign')
UPDATER = held.load_script('verify-updater-signatures.py')


class Signer:
    """A throwaway minisign key pair; signatures are encoded like the Tauri signer writes them."""

    def __init__(self, directory):
        self.directory = directory
        self.public, self.private = directory / 'key.pub', directory / 'key.sec'
        subprocess.run(['minisign', '-G', '-W', '-p', str(self.public), '-s', str(self.private)],
                       capture_output=True, check=True)
        self.config = directory / 'tauri.conf.json'
        self.config.write_text(json.dumps({'plugins': {'updater': {
            'pubkey': base64.b64encode(self.public.read_bytes()).decode()}}}))
        self.key_sha256 = hashlib.sha256(self.public.read_bytes()).hexdigest()

    def sign(self, name, data):
        path, raw = self.directory / 'payload', self.directory / 'payload.minisig'
        path.write_bytes(data)
        subprocess.run(['minisign', '-S', '-s', str(self.private), '-m', str(path), '-x', str(raw),
                        '-t', f'timestamp:1720000000\tfile:{name}'], capture_output=True, check=True)
        return base64.b64encode(raw.read_bytes())


def attestation_document(platform, receipt, version):
    covered = sorted(name for name in receipt['assets'] if store_attestation.native_name(name, platform))
    return {'product': 'echo', 'version': version, 'platform': platform, 'timestamp': '2026-12-19T11:22:51Z',
            'assets': [{'name': name, 'size': receipt['assets'][name]['size'],
                        'sha256': receipt['assets'][name]['sha256']} for name in covered],
            store_attestation.FLAGS[platform]: True}


@unittest.skipUnless(MINISIGN, 'minisign executable required')
class StageVerify(unittest.TestCase):
    """verify() end to end with synthetic bytes in the fixture's asset layout and real minisign signatures."""

    def run_verify(self, stage, *, draft, prerelease, extra=True, change=None, tamper=None, other_key=False,
                   swap_after_download=None):
        tag, source, version = 'v0.6.140', 'a' * 40, '0.6.140'
        names = held.names(tag)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); keys = root / 'keys'; keys.mkdir()
            signer = Signer(keys)
            files = {name: b'artifact ' + name.encode() for name in names}
            files.update({name + '.sig': b'signature ' + name.encode() for name in names})
            dmg = f'echo_{version}_aarch64.dmg'
            files[dmg] = b'disk image bytes'
            platforms = {}
            for name, keys_ in zip(names, [('darwin-aarch64', 'darwin-aarch64-app'), ('linux-x86_64', 'linux-x86_64-appimage'),
                                           ('windows-x86_64', 'windows-x86_64-nsis'), ('windows-aarch64', 'windows-aarch64-nsis')]):
                for key in keys_:
                    platforms[key] = {'url': f'https://github.com/{REPO}/releases/download/{tag}/{name}',
                                      'signature': files[name + '.sig'].decode()}
            files['latest.json'] = json.dumps({'version': version, 'platforms': platforms}).encode()
            ids = {name: index + 1 for index, name in enumerate(sorted(files))}
            receipt = dict(schema=1, repo=REPO, release_id=20, tag=tag, source_commit=source, run_id=55, run_attempt=1,
                           workflow_commit='c' * 40, requires_platform_trust=False, public_key_sha256=signer.key_sha256,
                           assets={name: dict(id=ids[name], size=len(data), sha256=hashlib.sha256(data).hexdigest())
                                   for name, data in files.items()})
            files[held.RECEIPT] = (json.dumps(receipt, sort_keys=True, indent=2) + '\n').encode(); ids[held.RECEIPT] = 100
            if extra:
                attestations = {}
                for platform in ('macos', 'windows'):
                    document = attestation_document(platform, receipt, version)
                    if tamper and tamper[0] == 'document':
                        tamper[1](platform, document)
                    attestations[store_attestation.document_name(platform, version)] = \
                        store_attestation.encode_document(document)
                other = None
                if other_key:
                    (keys / 'other').mkdir(); other = Signer(keys / 'other')
                for name, payload in attestations.items():
                    files[name] = payload
                    files[name + '.sig'] = (other or signer).sign(name, payload)
                files[dmg + '.sig'] = signer.sign(dmg, files[dmg])
                for index, name in enumerate(sorted(held.attestation_names(tag))):
                    ids[name] = 200 + index
                if tamper and tamper[0] == 'served':
                    tamper[1](files)
            served = dict(files)
            if change:
                served[change] = b'replaced'
            release = dict(id=20, tag_name=tag, draft=draft, prerelease=prerelease, body=held.MARKER,
                           assets=[dict(name=name, state='uploaded', id=ids[name], size=len(files[name])) for name in files])
            run = dict(id=55, run_attempt=1, path='.github/workflows/build.yml', event='workflow_dispatch',
                       status='completed', conclusion='success', head_sha='c' * 40)
            jobs = [dict(name=f'build ({host}, --features local)', conclusion='success')
                    for host in ('ubuntu-24.04', 'windows-latest', 'windows-11-arm', 'macos-15')]
            jobs += [dict(name=name, conclusion='success') for name in
                     ('verify_updater_trust', 'verify_macos_platform_trust', 'platform_trust', 'publish')]
            downloads, reads = [], []
            by_id = {ids[name]: data for name, data in served.items()}

            def api(repo, route, *extra_args, **kwargs):
                reads.append(route)
                current = copy.deepcopy(release)
                if swap_after_download and len(reads) > 1:
                    for asset in current['assets']:
                        if asset['name'] == swap_after_download:
                            asset['id'] = 999
                return copy.deepcopy({'releases/20': current, 'actions/runs/55': run}[route])

            def download(repo, asset, path):
                downloads.append(asset['id'])
                path.write_bytes(by_id[asset['id']])

            real_run = subprocess.run

            def run_command(command, **kwargs):
                if command[0] == 'minisign':
                    return real_run(command, **kwargs)
                return types.SimpleNamespace(stdout=json.dumps([{'jobs': jobs}]).encode())

            def load_script(filename):
                if filename == 'store_attestation.py':
                    return store_attestation
                return types.SimpleNamespace(verify=lambda namespace: {'public_key_sha256': signer.key_sha256},
                                             decode_public_key=UPDATER.decode_public_key,
                                             decode_signature=UPDATER.decode_signature)

            args = argparse.Namespace(repo=REPO, release_id=20, source_commit=source, tag=tag, directory=root / 'proof',
                                      receipt_sha256=hashlib.sha256(files[held.RECEIPT]).hexdigest(),
                                      config=signer.config, stage=stage)
            with patch.object(held, 'canonical'), patch.object(held, 'api', side_effect=api), \
                    patch.object(held, 'download', side_effect=download), \
                    patch.object(held.subprocess, 'run', side_effect=run_command), \
                    patch.object(held, 'load_script', side_effect=load_script), \
                    contextlib.redirect_stdout(io.StringIO()):
                try:
                    return held.verify(args), downloads
                except ValueError as error:
                    return error, downloads

    def test_both_stages_verify_end_to_end(self):
        result, _ = self.run_verify('prerelease', draft=True, prerelease=False, extra=False)
        self.assertNotIsInstance(result, ValueError, result)
        result, downloads = self.run_verify('stable', draft=False, prerelease=True)
        self.assertNotIsInstance(result, ValueError, result)
        self.assertTrue(held.attestation_names('v0.6.140') <= set(result[1]))
        self.assertTrue({200, 201, 202, 203, 204} <= set(downloads))

    def test_wrong_start_state_refuses_before_any_download(self):
        for stage, draft, prerelease, extra in (('stable', True, False, False), ('prerelease', False, True, False),
                                                ('stable', False, False, True)):
            with self.subTest(stage=stage, draft=draft, prerelease=prerelease):
                result, downloads = self.run_verify(stage, draft=draft, prerelease=prerelease, extra=extra)
                self.assertRegex(str(result), 'boundary')
                self.assertEqual(downloads, [])

    def test_replaced_receipt_bytes_are_refused(self):
        for name in ('echo_0.6.140_x64-setup.exe', 'latest.json'):
            with self.subTest(name=name):
                result, _ = self.run_verify('stable', draft=False, prerelease=True, change=name)
                self.assertRegex(str(result), 'asset bytes changed')

    def test_stable_stage_requires_every_attestation_asset(self):
        result, downloads = self.run_verify('stable', draft=False, prerelease=True, extra=False)
        self.assertRegex(str(result), 'asset inventory changed')
        self.assertEqual(downloads, [100])

    def test_replaced_attestation_document_is_refused(self):
        for name in ('attest-macos-0.6.140.json', 'attest-windows-0.6.140.json'):
            with self.subTest(name=name):
                result, _ = self.run_verify('stable', draft=False, prerelease=True, change=name)
                self.assertRegex(str(result), f'signature rejected: {name}.sig')

    def test_wrong_signatures_are_refused(self):
        def foreign_dmg_signature(files):
            files['echo_0.6.140_aarch64.dmg.sig'] = files['attest-macos-0.6.140.json.sig']
        result, _ = self.run_verify('stable', draft=False, prerelease=True, tamper=('served', foreign_dmg_signature))
        self.assertRegex(str(result), 'signed filename mismatch|signature rejected')
        result, _ = self.run_verify('stable', draft=False, prerelease=True, other_key=True)
        self.assertRegex(str(result), 'signature rejected: attest-')
        result, _ = self.run_verify('stable', draft=False, prerelease=True, change='echo_0.6.140_aarch64.dmg.sig')
        self.assertRegex(str(result), 'invalid Tauri signature|signature rejected')

    def test_attestation_with_foreign_hash_or_name_is_refused(self):
        def foreign_hash(platform, document):
            document['assets'][0]['sha256'] = 'e' * 64

        def foreign_name(platform, document):
            document['assets'].append({'name': f'echo_extra_{platform}.dmg' if platform == 'macos'
                                       else 'echo_extra-setup.exe', 'size': 4, 'sha256': 'e' * 64})

        def missing_entry(platform, document):
            document['assets'].pop()
        for tamper in (foreign_hash, foreign_name, missing_entry):
            with self.subTest(tamper=tamper.__name__):
                result, _ = self.run_verify('stable', draft=False, prerelease=True, tamper=('document', tamper))
                self.assertRegex(str(result), 'attestation does not name exactly the receipt hashes')

    def test_attestation_format_is_validated(self):
        def other_product(platform, document):
            document['product'] = 'other'

        def not_verified(platform, document):
            document[store_attestation.FLAGS[platform]] = False
        for tamper in (other_product, not_verified):
            with self.subTest(tamper=tamper.__name__):
                result, _ = self.run_verify('stable', draft=False, prerelease=True, tamper=('document', tamper))
                self.assertRegex(str(result), 'attestation identity mismatch|must be true')

    def test_key_must_be_the_receipt_key(self):
        with patch.object(UPDATER, 'decode_public_key', return_value=b'untrusted comment: minisign public key\nX\n'):
            result, _ = self.run_verify('stable', draft=False, prerelease=True)
        self.assertRegex(str(result), 'attestation key differs from the receipt key')

    def test_attestation_asset_replaced_during_verification_is_refused(self):
        result, _ = self.run_verify('stable', draft=False, prerelease=True,
                                    swap_after_download='attest-windows-0.6.140.json.sig')
        self.assertRegex(str(result), 'asset replaced during verification')


@unittest.skipUnless(MINISIGN, 'minisign executable required')
class PublishedAttestations(unittest.TestCase):
    """The attestation checks accept the attestations published with v0.6.140 under the repository key."""

    DIRECTORY = ROOT / 'tests/fixtures/held-stable/v0.6.140'

    def test_published_attestations_pass_signature_and_receipt_binding(self):
        receipt = FIXTURE['attested']['receipt']
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            public_key = directory / 'updater.pub'
            public_key.write_bytes(UPDATER.decode_public_key(ROOT / 'scripts/store-attestation-tauri.conf.json'))
            self.assertEqual(hashlib.sha256(public_key.read_bytes()).hexdigest(), receipt['public_key_sha256'])
            for platform in ('macos', 'windows'):
                name = store_attestation.document_name(platform, '0.6.140')
                for suffix in ('', '.sig'):
                    (directory / (name + suffix)).write_bytes((self.DIRECTORY / (name + suffix)).read_bytes())
                held.check_signature(UPDATER, public_key, directory / name, directory / (name + '.sig'))
                held.check_attestation(store_attestation, (directory / name).read_bytes(), platform, '0.6.140', receipt)
                with self.subTest(platform=platform), self.assertRaisesRegex(ValueError, 'does not name exactly'):
                    changed = dict(receipt, assets=dict(receipt['assets']))
                    covered = next(n for n in changed['assets'] if store_attestation.native_name(n, platform))
                    changed['assets'][covered] = dict(changed['assets'][covered], sha256='0' * 64)
                    held.check_attestation(store_attestation, (directory / name).read_bytes(), platform, '0.6.140',
                                           changed)


class StageWorkflow(unittest.TestCase):
    TEXT = (ROOT / '.github/workflows/promote-stable.yml').read_text()

    def test_stage_is_a_required_choice_passed_only_through_env(self):
        header = self.TEXT.split('\npermissions:', 1)[0]
        self.assertIn('      stage:\n', header)
        self.assertIn('        required: true\n        type: choice\n        options:\n          - prerelease\n'
                      '          - stable\n', header)
        self.assertEqual(self.TEXT.count('STAGE: ${{ inputs.stage }}'), 3)
        self.assertEqual(self.TEXT.count('--stage "$STAGE"'), 2)
        for line in self.TEXT.splitlines():
            if 'run:' in line or 'held-stable.py' in line:
                self.assertNotIn('${{ inputs.stage }}', line)

    def test_only_the_prerelease_stage_attests(self):
        attest = self.TEXT.split('\n  attest:\n', 1)[1]
        condition = [line for line in attest.splitlines() if line.startswith('    if: ')]
        self.assertEqual(condition, ["    if: ${{ !cancelled() && needs.publish.result == 'success' "
                                     "&& inputs.stage == 'prerelease' }}"])

    def test_attestation_does_not_depend_on_skipped_trust_jobs(self):
        # Without a status function the implicit success() covers every ancestor, and the Windows trust
        # job is skipped for 0.x releases, which would skip attestation as well.
        attest = self.TEXT.split('\n  attest:\n', 1)[1]
        self.assertIn('    needs: publish\n', attest)
        self.assertIn('!cancelled()', attest)
        self.assertIn("needs.publish.result == 'success'", attest)

    def test_stable_stage_waits_for_the_release_environment(self):
        job, access = self.TEXT.split('\n  stable_approval:\n', 1)[1].split('\n  publish:\n', 1)[0].split('\n  access_publish:\n', 1)
        self.assertIn("    if: inputs.stage == 'stable'\n", job)
        self.assertIn('    environment: release-signing\n', job)
        self.assertIn('    permissions: {}\n', job)
        self.assertNotRegex(job, r'secrets\.|GH_TOKEN|uses:')
        publish = self.TEXT.split('\n  publish:\n', 1)[1].split('\n  attest:\n', 1)[0]
        self.assertIn(', stable_approval, access_publish]', publish)
        self.assertIn(', stable_approval]', access)
        self.assertIn("(inputs.stage == 'prerelease' || needs.stable_approval.result == 'success')", access)
        self.assertIn("(inputs.stage == 'prerelease' || needs.stable_approval.result == 'success')", publish)

    def test_native_trust_reads_the_release_in_its_stage_state(self):
        self.assertEqual(self.TEXT.count('release_assets_load "$REPO" "$RELEASE_ID" "$TAG" "$PRERELEASE" "$DRAFT"'), 2)
        self.assertEqual(self.TEXT.count('PRERELEASE: ${{ needs.proof.outputs.release_prerelease }}'), 2)
        self.assertEqual(self.TEXT.count('DRAFT: ${{ needs.proof.outputs.release_draft }}'), 2)
        self.assertNotIn('PRERELEASE: "false"', self.TEXT)

    def test_stage_policy_step_rejects_unknown_stages(self):
        start = self.TEXT.index('      - id: policy\n')
        block = self.TEXT[self.TEXT.index('        run: |\n', start) + len('        run: |\n'):]
        lines = []
        for line in block.splitlines():
            if line and not line.startswith('          '):
                break
            lines.append(line[10:])
        script = '\n'.join(lines) + '\n'
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'output'
            for stage, expected in (('prerelease', 'release_draft=true\nrelease_prerelease=false\n'),
                                    ('stable', 'release_draft=false\nrelease_prerelease=true\n'), ('latest', None),
                                    ('', None)):
                output.write_text('')
                result = subprocess.run(['bash', '-c', script], cwd=ROOT, capture_output=True, text=True,
                                        env={**os.environ, 'STAGE': stage, 'SOURCE_COMMIT': 'a' * 40,
                                             'TAG': 'v0.6.140', 'GITHUB_OUTPUT': str(output)})
                with self.subTest(stage=stage):
                    if expected is None:
                        self.assertNotEqual(result.returncode, 0)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertTrue(output.read_text().startswith(expected))

    def test_release_asset_loader_checks_the_draft_flag(self):
        def load(release, *flags):
            with tempfile.TemporaryDirectory() as temporary:
                fake = Path(temporary) / 'gh'
                fake.write_text('#!/usr/bin/env bash\n'
                                'if [ "$2" = "--paginate" ]; then printf \'%s\' "$LIST"; else printf \'%s\' "$RELEASE"; fi\n')
                fake.chmod(0o755)
                script = f'source "{ROOT / "scripts/release-assets.sh"}"\nrelease_assets_load o/r 20 v0.6.140 {" ".join(flags)}\n'
                return subprocess.run(['bash', '-c', script], capture_output=True, text=True, env={
                    **os.environ, 'PATH': f"{temporary}:{os.environ['PATH']}", 'RELEASE': json.dumps(release),
                    'LIST': json.dumps([[release]])}).returncode
        prerelease = {'id': 20, 'tag_name': 'v0.6.140', 'draft': False, 'prerelease': True}
        draft = dict(prerelease, draft=True, prerelease=False)
        self.assertEqual(load(draft, 'false'), 0)
        self.assertEqual(load(prerelease, 'true', 'false'), 0)
        self.assertNotEqual(load(prerelease, 'true'), 0)
        self.assertNotEqual(load(draft, 'false', 'false'), 0)
        self.assertNotEqual(load(prerelease, 'true', 'maybe'), 0)


if __name__ == '__main__':
    unittest.main()
