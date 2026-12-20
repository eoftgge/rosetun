"""Stage profiles: L3 delivery next to an L2 that must stay byte for byte as it was."""

from __future__ import annotations

from typing import Any
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile
import unittest
from unittest.mock import patch

from tools.vm.matrix import l2_import as delivery, l2_media as media, l3_requests, linux_l2 as l2
from tools.vm.matrix.jobs import JobError
from tools.vm.matrix.tests import test_jobs, test_l2_media, test_linux_l2
from tools.vm.matrix.tests.test_jobs import GUEST
from tools.vm.matrix.tests.test_l2_media import helper
from tools.vm.matrix.tests.test_linux_l2 import CHECKOUT, SOURCE
from tools.vm.matrix.tests.test_matrix import summarize, synthetic_inputs
from tools.vm.matrix.tests.test_qga import BOOT, read
from tools.vm.matrix.tests.posix_only import controller_only

L3 = l2.PROFILES['l3']
PROXY = l2.PROFILES['proxy']
L5 = l2.PROFILES['l5']
ELF = b'\x7fELF\x02\x01' + b'\0' * 10 + b'\x02\0\x3e\0'
SING_BOX = ELF + b'inert sing-box fixture; never execute'
SING_BOX_SHA = hashlib.sha256(SING_BOX).hexdigest()
L3_BLOCK = dict(sing_box_sha256=SING_BOX_SHA, **l2.L3_DEFAULTS)
# An inert stand-in for a Debian package: the magic of an ar archive and nothing a tool could install.
DEB = b'!<arch>\ninert package fixture; never install '


def lines_of(path: Any, array: Any) -> Any:
    text = (CHECKOUT / path).read_text(encoding='utf-8')
    return re.search(array + r'=\(([^)]*)\)', text).group(1).split()


def checkout_bytes(name: Any) -> Any:
    return (CHECKOUT / name).read_bytes().replace(b'\r\n', b'\n')


def package_l3(root: Any, vm_uuid: Any, stand: Any = 'synthetic-l3', profile: Any = L3, **env_overrides: Any) -> None:
    """A complete L3 (or Proxy, or L5) package: real scripts, units and requests, inert binaries and packages."""
    for name in profile.sources:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(checkout_bytes('tools/vm/linux/' + name).rstrip(b'\n') + b'\n')
    (root / 'artifacts').mkdir()
    artifacts = {}
    for name in profile.binaries:
        data = SING_BOX if name == 'sing-box' else ELF + name.encode() + b' inert fixture'
        (root / 'artifacts' / name).write_bytes(data)
        artifacts[name] = dict(sha256=hashlib.sha256(data).hexdigest())
    for name in profile.packages:
        data = DEB + name.encode()
        (root / 'artifacts' / name).write_bytes(data)
        artifacts[name] = dict(sha256=hashlib.sha256(data).hexdigest())
    for name, source in profile.packaged:
        (root / 'artifacts' / name).write_bytes(checkout_bytes(source))
    l3_requests.write_all(root / 'artifacts', profile=profile.name)
    provenance = dict(schema=1, stage=profile.stage, target='x86_64-unknown-linux-gnu', **SOURCE,
                      artifacts={n: artifacts[n] for n in profile.attested})
    (root / 'artifacts/provenance.json').write_text(json.dumps(provenance), encoding='ascii')
    env = dict(RUN_ID=GUEST, STAND_ID=stand, EXPECTED_BOOT_ID=BOOT, USER_A='l2a', USER_B='l2b',
               BIOS_GUID=vm_uuid, SCENARIO_TIMEOUT_SECONDS='30', UNIT_TIMEOUT_SECONDS='180',
               JOB_TIMEOUT_SECONDS='900', HOST_ADDRESS='192.0.2.1', NODE_PORT='8388',
               PROBE_ADDRESS='203.0.113.2', DNS_PROBE_ADDRESS='203.0.113.53')
    env.update(env_overrides)
    (root / 'job.env').write_bytes(''.join(f'{k}={v}\n' for k, v in env.items()).encode())
    manifest_l3(root, profile)


def manifest_l3(root: Any, profile: Any = L3) -> None:
    (root / 'manifest.sha256').write_bytes(''.join(
        hashlib.sha256((root / n).read_bytes()).hexdigest() + '  ' + n + '\n' for n in profile.payload).encode())


def register_evidence(run: Any, stage: Any) -> None:
    """What lifecycle.start reserves for the stage's job evidence (the fixture's run already started)."""
    from tools.vm.matrix.resources import _atomic_manifest
    record = run._read()
    for index, name in enumerate(l2.evidence_files(stage)):
        relative = 'linux-' + stage + '/' + name
        record['resources'].append(dict(id='linux-' + stage + '-' + str(index), kind='file', path=relative))
        path = run.directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(exist_ok=False)
    _atomic_manifest(run.directory, record)


def register_whole_journal(run: Any) -> None:
    """What the controller reserves before the machines start for a diagnostic run (this fixture's run has started)."""
    from tools.vm.matrix.resources import _atomic_manifest
    record = run._read()
    relative = 'linux-l3/' + l2.JOURNAL_FULL
    record['resources'].append(dict(id='linux-l3-journal-full', kind='file', path=relative))
    (run.directory / relative).touch(exist_ok=False)
    _atomic_manifest(run.directory, record)


class ProfileTableTests(unittest.TestCase):
    def test_l3_is_exactly_what_start_sh_requires_and_l2_is_unchanged(self) -> None:
        required = lines_of('tools/vm/linux/guest/start.sh', 'L3_START_REQUIRED')
        self.assertEqual(sorted(required), sorted(n for n in L3.payload))
        self.assertEqual(sorted(lines_of('tools/vm/linux/guest/start.sh', 'L2_START_REQUIRED')),
                         sorted(l2.PROFILES['l2'].payload))
        self.assertEqual(l2.PAYLOAD, l2.PROFILES['l2'].payload)
        self.assertEqual(l2.FILES, l2.PROFILES['l2'].files)

    def test_guest_importer_table_equals_the_controller_table(self) -> None:
        for name, profile in l2.PROFILES.items():
            entry = helper.PROFILES[name]
            self.assertEqual(media.content(name), tuple(entry['content']))
            self.assertEqual(profile.binaries, tuple(entry['binaries']))
            self.assertEqual(list(profile.env), entry['env'])
            self.assertEqual(5, len(profile.sources))
        self.assertEqual(media.CONTENT, media.content('l2'))

    def test_proxy_is_exactly_what_start_sh_requires(self) -> None:
        self.assertEqual(sorted(lines_of('tools/vm/linux/guest/start.sh', 'PROXY_START_REQUIRED')),
                         sorted(PROXY.payload))
        self.assertEqual(('rosetun-helper-privileged', 'rosetun', 'desktop_proxy', 'sing-box'), PROXY.binaries)
        self.assertEqual(('rosetun-helper.service', 'rosetun-engine.rules', 'rosetun-lockdown.service'),
                         tuple(a for a, _ in PROXY.packaged))
        self.assertEqual(l3_requests.PROXY_NAMES, PROXY.requests)
        self.assertEqual(('proxy', 'proxy', L3.env), (PROXY.name, PROXY.stage, PROXY.env))
        self.assertEqual(('l3', 'proxy'), l2.SERVICE_PROFILES[:2])
        self.assertEqual(l2.evidence_files('l3'), l2.evidence_files('proxy'))

    def test_the_proxy_build_records_the_three_attested_binaries(self) -> None:
        script = (CHECKOUT / 'tools/vm/linux/build-artifacts.sh').read_text(encoding='utf-8')
        self.assertIn('provenance rosetun-helper-privileged rosetun desktop_proxy >', script)
        self.assertEqual(('rosetun-helper-privileged', 'rosetun', 'desktop_proxy'), PROXY.attested)

    def test_l5_is_exactly_what_start_sh_requires(self) -> None:
        self.assertEqual(sorted(lines_of('tools/vm/linux/guest/start.sh', 'L5_START_REQUIRED')), sorted(L5.payload))
        self.assertEqual((), L5.binaries)
        self.assertEqual(('rosetun-old.deb', 'rosetun-new.deb'), L5.packages)
        self.assertEqual((), L5.packaged)
        self.assertEqual(('request-kill-switch.json', 'request-lan.json', 'request-dns-lock.json'), L5.requests)
        self.assertEqual(('l5', 'l5', L3.env), (L5.name, L5.stage, L5.env))
        self.assertEqual(('l3', 'proxy', 'l5', 'l4'), l2.SERVICE_PROFILES)
        self.assertEqual(l2.evidence_files('l3'), l2.evidence_files('l5'))
        self.assertEqual(tuple(helper.PROFILES['l5']['packages']), L5.packages)
        self.assertIn('l5', helper.SERVICE)
        self.assertEqual((l2.ELF_LIMIT, l2.PACKAGE_LIMIT, l2.DEB_MAGIC),
                         (helper.ELF_LIMIT, helper.PACKAGE_LIMIT, helper.DEB_MAGIC))
        self.assertFalse(set(L5.packages) & helper.EXECUTABLE)

    def test_the_l5_build_records_the_two_attested_packages(self) -> None:
        script = (CHECKOUT / 'tools/vm/linux/build-artifacts.sh').read_text(encoding='utf-8')
        self.assertIn('provenance rosetun-old.deb rosetun-new.deb >', script)
        self.assertEqual(L5.packages, L5.attested)

    def test_the_other_profiles_have_no_packages_and_keep_their_limits(self) -> None:
        for name in ('l2', 'l3', 'proxy'):
            profile = l2.PROFILES[name]
            self.assertEqual((), profile.packages)
            self.assertNotIn('packages', helper.PROFILES[name])
            for artifact in profile.payload:
                self.assertEqual(512 * 1024 * 1024 if artifact in profile.elf else 256 * 1024,
                                 profile.limit(artifact))

    def test_l3_delivers_the_documented_artifacts(self) -> None:
        self.assertEqual(('rosetun-helper-privileged', 'rosetun', 'sing-box'), L3.binaries)
        self.assertEqual(('rosetun-helper.service', 'rosetun-engine.rules'), tuple(a for a, _ in L3.packaged))
        self.assertEqual(l3_requests.NAMES, L3.requests)
        self.assertEqual('l3', L3.stage)
        self.assertEqual(13, len(L3.env))
        with self.assertRaises(JobError):
            l2.profile_of('l6')


class L2BytesTests(unittest.TestCase):
    """The old literals, written out so any drift in L2 is a visible edit."""

    SOURCES = ('guest/launch.sh', 'guest/start.sh', 'guest/lib.sh', 'guest/run-l2.sh', 'scenarios.tsv')
    ARTIFACTS = ('artifacts/l2_transport_fixture', 'artifacts/rosetun_helper_privileged_tests',
                 'artifacts/rosetun_ipc_tests', 'artifacts/provenance.json')
    ENV = ('RUN_ID', 'STAND_ID', 'EXPECTED_BOOT_ID', 'USER_A', 'USER_B', 'BIOS_GUID',
           'SCENARIO_TIMEOUT_SECONDS', 'UNIT_TIMEOUT_SECONDS', 'JOB_TIMEOUT_SECONDS')

    def test_package_media_and_resource_lists_are_the_old_ones(self) -> None:
        payload = self.SOURCES + ('job.env',) + self.ARTIFACTS
        self.assertEqual(payload, l2.PAYLOAD)
        self.assertEqual(payload + ('manifest.sha256',), l2.FILES)
        content = tuple(n for n in payload if n != 'job.env')
        self.assertEqual(content, media.CONTENT)
        self.assertEqual(('l2-media.iso', 'l2-media.jsonl', 'l2-media.json', 'l2-import.jsonl',
                          'l2-receipt.json') + tuple('l2-snapshot/' + n for n in content + ('content.sha256',)) +
                         tuple('l2-package/' + n for n in l2.FILES), media.RESOURCES)
        self.assertEqual(self.ENV, l2.PROFILES['l2'].env)

    def test_validated_l2_package_has_the_old_keys_and_no_profile(self) -> None:
        with tempfile.TemporaryDirectory() as temp, patch.object(l2, 'source_identity', return_value=SOURCE):
            root = Path(temp)
            test_linux_l2.package(root, BOOT)
            package = l2.validate_package(root, checkout=CHECKOUT)
            self.assertEqual({'env', 'hashes', 'sizes', 'source', 'catalog', 'catalog_digest',
                              'provenance', 'origin'}, set(package))
            self.assertEqual(set(self.ENV), set(package['env']))
            self.assertEqual(l2.FILES, tuple(package['hashes']))

    @controller_only
    def test_l2_import_job_env_request_and_receipt_are_the_old_bytes(self) -> None:
        fixture = test_l2_media.ImportTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        vm = fixture.vm
        fixture.obj.stage()
        expected = ''.join(f'{k}={v}\n' for k, v in zip(self.ENV, (
            GUEST, vm.run._identity[1], BOOT, 'l2a', 'l2b', vm.vm_uuid, '30', '180', '900'))).encode()
        self.assertEqual(expected, (vm.run.directory / 'l2-package/job.env').read_bytes())
        self.assertEqual(set(fixture.obj.identity), set(
            'host_run_id guest_run_id stand_id vm_uuid boot_id import_id media_sha256 media_size '
            'content_sha256 manifest_sha256'.split()))
        self.assertEqual({'identity', 'env', 'hashes', 'sizes'}, set(fixture.obj.request))
        manifest = ''.join(hashlib.sha256(
            (vm.run.directory / 'l2-package' / n).read_bytes()).hexdigest() + '  ' + n + '\n'
            for n in l2.PAYLOAD).encode()
        self.assertEqual(manifest, (vm.run.directory / 'l2-package/manifest.sha256').read_bytes())
        encoded = base64.b64encode(json.dumps(fixture.obj.request).encode()).decode()
        identity, hashes, sizes, env, final = helper.request(encoded)
        self.assertEqual((expected, manifest), (env, final))
        self.assertNotIn('profile', identity)
        self.assertEqual(dict(identity, schema='rosetun.l2-import.v1', state='ready'),
                         json.loads(fixture.fixture.files['ready.json']))

    @controller_only
    def test_an_l2_request_may_not_name_a_profile(self) -> None:
        fixture = test_l2_media.ImportTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        for profile in ('l2', 'l4', ['l3'], None):
            request = copy.deepcopy(fixture.obj.request)
            request['identity']['profile'] = profile
            with self.assertRaises((ValueError, TypeError), msg=repr(profile)):
                helper.request(base64.b64encode(json.dumps(request).encode()).decode())

    @controller_only
    def test_l2_job_keeps_its_evidence_directory_and_identity(self) -> None:
        fixture = test_linux_l2.ExecutionTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.assertEqual('linux-l2', fixture.job.identity['job_id'])
        self.assertEqual('l2', fixture.job.profile.name)
        self.assertEqual('linux-l2', fixture.job.plan['suite'])
        self.assertTrue((fixture.vm.run.directory / 'linux-l2/plan.json').is_file())


class L3PackageTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        package_l3(self.root, BOOT)
        patcher = patch.object(l2, 'source_identity', return_value=SOURCE)
        patcher.start()
        self.addCleanup(patcher.stop)

    def validate(self, **kwargs: Any) -> Any:
        kwargs.setdefault('sing_box_sha256', SING_BOX_SHA)
        return l2.validate_package(self.root, checkout=CHECKOUT, profile='l3', **kwargs)

    def rewrite_provenance(self, **changes: Any) -> None:
        path = self.root / 'artifacts/provenance.json'
        data = json.loads(path.read_bytes())
        data.update(changes)
        path.write_text(json.dumps(data), encoding='ascii')
        manifest_l3(self.root)

    def test_complete_package_is_accepted_with_the_l3_catalog_and_env(self) -> None:
        package = self.validate()
        self.assertEqual('l3', package['profile'])
        self.assertEqual((65, 41), (len(package['catalog']), sum(r['required'] for r in package['catalog'])))
        self.assertEqual({'not-run': 22}, {k: sum(r['evidence'] == k for r in package['catalog'])
                                           for k in ('not-run',)})
        self.assertEqual(['two-hop'] * 20 + ['protocols'] * 2,
                         [r['group'] for r in package['catalog'] if r['evidence'] == 'not-run'])
        self.assertFalse(any(r['required'] for r in package['catalog'] if r['evidence'] == 'not-run'))
        self.assertEqual(list(L3.env), list(package['env']))
        self.assertEqual(set(L3.files), set(package['hashes']))
        self.assertEqual(SING_BOX_SHA, package['hashes']['artifacts/sing-box'])

    def test_immutable_package_has_no_job_env_or_manifest(self) -> None:
        (self.root / 'job.env').unlink()
        (self.root / 'manifest.sha256').unlink()
        package = self.validate(immutable=True)
        self.assertEqual({}, package['env'])
        self.assertEqual(set(media.content('l3')), set(package['hashes']))

    def test_an_extra_file_or_directory_is_refused(self) -> None:
        for make in (lambda r: (r / 'artifacts/extra').write_bytes(b'x'),
                     lambda r: (r / 'guest/run-l2.sh').write_bytes(b'x'),
                     lambda r: (r / 'empty').mkdir()):
            with self.subTest(make=make):
                make(self.root)
                with self.assertRaisesRegex(ValueError, 'composition'):
                    self.validate()
                extra = [p for p in (self.root / 'artifacts/extra', self.root / 'guest/run-l2.sh',
                                     self.root / 'empty') if p.exists()]
                for p in extra:
                    p.rmdir() if p.is_dir() else p.unlink()

    def test_every_missing_file_is_refused(self) -> None:
        for name in L3.files:
            with self.subTest(name=name):
                saved = (self.root / name).read_bytes()
                (self.root / name).unlink()
                with self.assertRaises(ValueError):
                    self.validate()
                (self.root / name).write_bytes(saved)
        self.validate()

    def test_l2_provenance_stage_in_an_l3_package_is_refused(self) -> None:
        self.rewrite_provenance(stage='l2')
        with self.assertRaisesRegex(ValueError, 'provenance'):
            self.validate()
        data = json.loads((self.root / 'artifacts/provenance.json').read_bytes())
        del data['stage']
        (self.root / 'artifacts/provenance.json').write_text(json.dumps(data), encoding='ascii')
        manifest_l3(self.root)
        with self.assertRaisesRegex(ValueError, 'provenance'):
            self.validate()

    def test_l3_stage_in_an_l2_package_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            test_linux_l2.package(root, BOOT)
            path = root / 'artifacts/provenance.json'
            data = json.loads(path.read_bytes())
            data['stage'] = 'l3'
            path.write_text(json.dumps(data), encoding='ascii')
            test_linux_l2.manifest(root)
            with self.assertRaisesRegex(ValueError, 'provenance'):
                l2.validate_package(root, checkout=CHECKOUT)

    def test_the_package_of_one_profile_is_not_the_package_of_the_other(self) -> None:
        with self.assertRaisesRegex(ValueError, 'composition'):
            l2.validate_package(self.root, checkout=CHECKOUT, profile='l2')
        with tempfile.TemporaryDirectory() as temp:
            test_linux_l2.package(Path(temp), BOOT)
            with self.assertRaisesRegex(ValueError, 'composition'):
                l2.validate_package(temp, checkout=CHECKOUT, profile='l3', sing_box_sha256=SING_BOX_SHA)

    def test_sing_box_hash_must_match_the_configuration(self) -> None:
        for pinned in ('0' * 64, SING_BOX_SHA.upper(), None, '', 7):
            with self.subTest(pinned=pinned), self.assertRaisesRegex(ValueError, 'sing-box'):
                self.validate(sing_box_sha256=pinned)
        (self.root / 'artifacts/sing-box').write_bytes(SING_BOX + b'changed')
        manifest_l3(self.root)
        with self.assertRaisesRegex(ValueError, 'sing-box'):
            self.validate()

    def test_each_binary_must_be_an_x86_64_elf(self) -> None:
        for name in L3.binaries:
            with self.subTest(name=name):
                path = self.root / 'artifacts' / name
                saved = path.read_bytes()
                path.write_bytes(b'MZ' + saved[2:])
                data = json.loads((self.root / 'artifacts/provenance.json').read_bytes())
                if name in data['artifacts']:
                    data['artifacts'][name]['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
                    (self.root / 'artifacts/provenance.json').write_text(json.dumps(data), encoding='ascii')
                manifest_l3(self.root)
                sha = hashlib.sha256(path.read_bytes()).hexdigest() if name == 'sing-box' else SING_BOX_SHA
                with self.assertRaisesRegex(ValueError, 'elf'):
                    self.validate(sing_box_sha256=sha)
                path.write_bytes(saved)
                package_l3_provenance = json.loads((self.root / 'artifacts/provenance.json').read_bytes())
                if name in package_l3_provenance['artifacts']:
                    package_l3_provenance['artifacts'][name]['sha256'] = hashlib.sha256(saved).hexdigest()
                    (self.root / 'artifacts/provenance.json').write_text(
                        json.dumps(package_l3_provenance), encoding='ascii')
                manifest_l3(self.root)

    def test_attested_binaries_must_match_provenance(self) -> None:
        path = self.root / 'artifacts/rosetun'
        path.write_bytes(path.read_bytes() + b'changed')
        manifest_l3(self.root)
        with self.assertRaisesRegex(ValueError, 'provenance'):
            self.validate()

    def test_unit_rules_scripts_and_catalog_must_be_the_checkout_bytes(self) -> None:
        for name in ('artifacts/rosetun-helper.service', 'artifacts/rosetun-engine.rules',
                     'guest/run-l3.sh', 'scenarios-l3.tsv'):
            with self.subTest(name=name):
                path = self.root / name
                saved = path.read_bytes()
                path.write_bytes(saved + b'# changed\n')
                manifest_l3(self.root)
                with self.assertRaisesRegex(ValueError, 'checkout'):
                    self.validate()
                path.write_bytes(saved)
                manifest_l3(self.root)
        self.validate()

    def test_checkout_without_the_packaging_files_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            shutil.copytree(CHECKOUT / 'tools/vm/linux', Path(temp) / 'tools/vm/linux',
                            ignore=shutil.ignore_patterns('logs', '__pycache__'))
            with self.assertRaises((ValueError, OSError)):
                l2.validate_package(self.root, checkout=Path(temp), profile='l3', sing_box_sha256=SING_BOX_SHA)

    def test_job_env_addresses_must_be_documentation_addresses(self) -> None:
        for key, value in (('HOST_ADDRESS', '10.0.0.1'), ('HOST_ADDRESS', '172.30.48.1'),
                           ('PROBE_ADDRESS', '1.1.1.1'), ('DNS_PROBE_ADDRESS', '8.8.8.8'),
                           ('PROBE_ADDRESS', '203.0.113.256'), ('HOST_ADDRESS', '192.0.2'),
                           ('PROBE_ADDRESS', '203.000.113.2'), ('NODE_PORT', '0'),
                           ('NODE_PORT', '65536'), ('NODE_PORT', '80a'), ('NODE_PORT', '')):
            with self.subTest(key=key, value=value):
                package_l3_env = {key: value}
                with tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    package_l3(root, BOOT, **package_l3_env)
                    with self.assertRaises(ValueError):
                        l2.validate_package(root, checkout=CHECKOUT, profile='l3', sing_box_sha256=SING_BOX_SHA)

    def test_env_fields_belong_to_the_profile(self) -> None:
        with self.assertRaisesRegex(ValueError, 'fields'):
            l2.validate_env((self.root / 'job.env').read_bytes(), 'l2')
        legacy = b''.join(line + b'\n' for line in (self.root / 'job.env').read_bytes().splitlines()[:9])
        with self.assertRaisesRegex(ValueError, 'fields'):
            l2.validate_env(legacy, 'l3')
        self.assertEqual(9, len(l2.validate_env(legacy, 'l2')))
        self.assertEqual(13, len(l2.validate_env((self.root / 'job.env').read_bytes(), 'l3')))

    def test_the_lab_marker_address_is_optional_and_only_the_markers_of_the_lab(self) -> None:
        raw = (self.root / 'job.env').read_bytes()
        self.assertEqual(14, len(l2.validate_env(raw + b'LAB_MARKER_ADDRESS=203.0.113.2:9100\n', 'l3')))
        for value in ('203.0.113.2:9101', '203.0.113.2', '10.0.0.1:9100', '1.1.1.1:9100', '203.0.113.256:9100',
                      '203.000.113.2:9100', ':9100', '203.0.113.2:09100', 'doh.lab.test:9100'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                l2.validate_env(raw + b'LAB_MARKER_ADDRESS=' + value.encode() + b'\n', 'l3')
        with self.assertRaisesRegex(ValueError, 'fields'):
            l2.validate_env(raw + b'LAB_MARKER_ADDRESS=203.0.113.2:9100\n', 'l2')
        with self.assertRaisesRegex(ValueError, 'invalid'):
            l2.validate_env(raw + b'LAB_MARKER_ADDRESS=203.0.113.2:9100\nLAB_MARKER_ADDRESS=203.0.113.2:9100\n', 'l3')

    def test_the_lab_control_is_optional_and_only_the_one_after_the_marker_address(self) -> None:
        raw = (self.root / 'job.env').read_bytes()
        marked = raw + b'LAB_MARKER_ADDRESS=203.0.113.2:9100\n'
        self.assertEqual(15, len(l2.validate_env(marked + b'LAB_CONTROL=stop-helper\n', 'l3')))
        for value in ('other', 'stop-helper ', '', 'STOP-HELPER'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                l2.validate_env(marked + b'LAB_CONTROL=' + value.encode() + b'\n', 'l3')
        with self.assertRaisesRegex(ValueError, 'lab-control'):
            l2.validate_env(raw + b'LAB_CONTROL=stop-helper\n', 'l3')
        with self.assertRaisesRegex(ValueError, 'fields'):
            l2.validate_env(marked + b'LAB_CONTROL=stop-helper\n', 'l2')
        with self.assertRaisesRegex(ValueError, 'invalid'):
            l2.validate_env(marked + b'LAB_CONTROL=stop-helper\nLAB_CONTROL=stop-helper\n', 'l3')

    def test_requests_must_be_the_generator_output_for_one_node(self) -> None:
        path = self.root / 'artifacts/request-lan.json'
        saved = path.read_bytes()
        path.write_bytes(saved.replace(b'"allow_lan": true', b'"allow_lan": false'))
        manifest_l3(self.root)
        with self.assertRaisesRegex(ValueError, 'request'):
            self.validate()
        path.write_bytes(b'[]\n')
        manifest_l3(self.root)
        with self.assertRaisesRegex(ValueError, 'request'):
            self.validate()
        path.write_bytes(saved)
        manifest_l3(self.root)
        self.validate()

    def test_diagnostic_requests_are_accepted_only_all_together(self) -> None:
        diagnostic = l3_requests.render_all('192.0.2.1', 8388, diagnostic=True)
        for name, data in diagnostic.items():
            (self.root / 'artifacts' / name).write_bytes(data)
        manifest_l3(self.root)
        self.validate()
        # One ordinary connect request among diagnostic ones is a package nobody generated.
        ordinary = l3_requests.render_all('192.0.2.1', 8388)
        (self.root / 'artifacts/request-lan.json').write_bytes(ordinary['request-lan.json'])
        manifest_l3(self.root)
        with self.assertRaisesRegex(ValueError, 'request'):
            self.validate()

    def test_requests_must_name_the_node_of_job_env(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            package_l3(root, BOOT)
            for name, data in l3_requests.render_all('198.51.100.7', 9000).items():
                (root / 'artifacts' / name).write_bytes(data)
            manifest_l3(root)
            with self.assertRaisesRegex(ValueError, 'node'):
                l2.validate_package(root, checkout=CHECKOUT, profile='l3', sing_box_sha256=SING_BOX_SHA)
            # One file for another node is refused even when the others agree.
            package_l3(root.with_name(root.name + '-b'), BOOT)
        other = l3_requests.render_all('198.51.100.7', 9000)
        (self.root / 'artifacts/request-lan.json').write_bytes(other['request-lan.json'])
        manifest_l3(self.root)
        with self.assertRaisesRegex(ValueError, 'node'):
            self.validate()

    def strip_to_input(self) -> Any:
        """The owner's input tree: no job.env, no manifest and no generated requests."""
        (self.root / 'job.env').unlink()
        (self.root / 'manifest.sha256').unlink()
        full = self.validate(immutable=True)
        generated = {}
        for name in L3.requests:
            generated[name] = (self.root / 'artifacts' / name).read_bytes()
            (self.root / 'artifacts' / name).unlink()
        return full, generated

    def test_the_input_tree_has_no_requests_and_they_are_not_hashed_with_it(self) -> None:
        self.strip_to_input()
        with self.assertRaisesRegex(ValueError, 'composition'):
            self.validate(immutable=True)
        package = self.validate(immutable=True, without_requests=True)
        self.assertFalse(any(n.startswith('artifacts/request-') for n in package['hashes']))

    def test_requests_from_the_run_directory_give_the_package_of_the_full_tree(self) -> None:
        full, generated = self.strip_to_input()
        with tempfile.TemporaryDirectory() as temp:
            for name, data in generated.items():
                (Path(temp) / name).write_bytes(data)
            package = self.validate(immutable=True, requests_directory=temp)
        self.assertEqual(full, package)
        self.assertEqual(tuple(full['hashes']), tuple(package['hashes']))

    def test_a_request_file_in_the_content_directory_is_refused(self) -> None:
        _, generated = self.strip_to_input()
        with tempfile.TemporaryDirectory() as temp:
            for name, data in generated.items():
                (Path(temp) / name).write_bytes(data)
            for name in ('request-lan.json', 'request-dns-lock.json'):
                with self.subTest(name=name):
                    (self.root / 'artifacts' / name).write_bytes(generated[name])
                    with self.assertRaisesRegex(ValueError, 'l3-requests-in-content'):
                        self.validate(immutable=True, without_requests=True)
                    with self.assertRaisesRegex(ValueError, 'l3-requests-in-content'):
                        self.validate(immutable=True, requests_directory=temp)
                    (self.root / 'artifacts' / name).unlink()
        # Even a different file under a request name is a content error, not a generator one.
        (self.root / 'artifacts/request-lan.json').write_bytes(b'{}\n')
        with self.assertRaisesRegex(ValueError, 'l3-requests-in-content'):
            self.validate(immutable=True, without_requests=True)

    def test_requests_of_the_run_are_compared_with_the_generator(self) -> None:
        _, generated = self.strip_to_input()
        with tempfile.TemporaryDirectory() as temp:
            for name, data in generated.items():
                (Path(temp) / name).write_bytes(data)
            (Path(temp) / 'request-lan.json').write_bytes(b'{}\n')
            with self.assertRaisesRegex(ValueError, 'request'):
                self.validate(immutable=True, requests_directory=temp)
            (Path(temp) / 'request-lan.json').unlink()
            with self.assertRaisesRegex(ValueError, 'request'):
                self.validate(immutable=True, requests_directory=temp)

    def test_without_requests_does_not_excuse_a_missing_script(self) -> None:
        self.strip_to_input()
        (self.root / 'guest/lib.sh').unlink()
        with self.assertRaisesRegex(ValueError, 'composition'):
            self.validate(immutable=True, without_requests=True)

    def test_text_artifacts_have_the_l2_size_limit(self) -> None:
        (self.root / 'artifacts/rosetun-engine.rules').write_bytes(b'x' * (256 * 1024 + 1))
        manifest_l3(self.root)
        with self.assertRaises(ValueError):
            self.validate()


class L3MediaTests(unittest.TestCase):
    diagnostic = False

    def setUp(self) -> None:
        self.fixture = test_l2_media.MediaTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.root = self.fixture.root
        for child in list(self.root.iterdir()):
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        package_l3(self.root, BOOT)
        for name in ('job.env', 'manifest.sha256', *('artifacts/' + n for n in L3.requests)):
            (self.root / name).unlink()
        self.run = self.fixture.run
        media.write_requests(self.run, '192.0.2.1', 8388, **({'diagnostic': True} if self.diagnostic else {}))

    def tree(self) -> Any:
        return {p.relative_to(self.root).as_posix(): (p.read_bytes() if p.is_file() else None)
                for p in self.root.rglob('*')}

    def build(self, **kwargs: Any) -> Any:
        options = dict(profile='l3', sing_box_sha256=SING_BOX_SHA)
        options.update(kwargs)
        return media.attach_media(self.run, directory=self.root, checkout=CHECKOUT,
                                  xorriso=self.fixture.plan['config']['executable'],
                                  executor=self.fixture.executor, **options)

    def test_snapshot_label_resources_and_record_carry_the_profile(self) -> None:
        record = self.build()
        snapshot = self.run.directory / 'l2-snapshot'
        found = {p.relative_to(snapshot).as_posix() for p in snapshot.rglob('*') if p.is_file()}
        self.assertEqual(set(media.content('l3')) | {'content.sha256'}, found)
        rendered = l3_requests.render_all('192.0.2.1', 8388)
        for name, data in rendered.items():
            self.assertEqual(data, (self.run.directory / 'l3-requests' / name).read_bytes())
            self.assertEqual(data, (snapshot / 'artifacts' / name).read_bytes())
            self.assertEqual(data, (self.run.directory / 'l2-package/artifacts' / name).read_bytes())
        self.assertEqual('l3', record['package']['profile'])
        argv = self.fixture.commands[1][0]
        self.assertEqual(['-as', 'mkisofs', '-iso-level', '3', '-R', '-V', 'ROSETUN_L3'], argv[2:9])
        registered = [r['path'] for r in self.run._read()['resources'] if r['id'].startswith('l2-media-')]
        self.assertEqual(list(media.resources('l3')), registered)
        plan = json.loads((self.run.directory / 'launch-plan.json').read_bytes())
        self.assertEqual('l3', plan['l2_media']['package']['profile'])
        media.verify_media(record)

    def test_diagnostic_requests_are_written_by_the_run_and_delivered_as_they_are(self) -> None:
        self.diagnostic = True
        self.setUp()
        record = self.build()
        rendered = l3_requests.render_all('192.0.2.1', 8388, diagnostic=True)
        self.assertNotEqual(l3_requests.render_all('192.0.2.1', 8388), rendered)
        for name, data in rendered.items():
            self.assertEqual(data, (self.run.directory / 'l3-requests' / name).read_bytes())
            self.assertEqual(data, (self.run.directory / 'l2-package/artifacts' / name).read_bytes())
        media.verify_media(record)

    def test_the_configured_sing_box_hash_is_required(self) -> None:
        for pinned in (None, '1' * 64):
            with self.subTest(pinned=pinned):
                with self.assertRaisesRegex(ValueError, 'sing-box'):
                    self.build(sing_box_sha256=pinned)
                self.assertEqual([], self.fixture.commands[2:])
                self.setUp()

    def test_a_package_of_the_other_profile_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.build(profile='l2', sing_box_sha256=None)

    def test_start_accepts_the_l3_resources_and_refuses_a_foreign_profile(self) -> None:
        from tools.vm.matrix import lifecycle
        class Reached(Exception):
            pass
        def reached(*args: Any, **kwargs: Any) -> Any:
            raise Reached()
        self.build()
        with patch.object(lifecycle, '_host'), self.assertRaises(Reached):
            lifecycle.start(self.run, executor=reached)

    def test_start_refuses_a_record_whose_profile_disagrees_with_the_resources(self) -> None:
        from tools.vm.matrix import lifecycle
        self.build()
        path = self.run.directory / 'launch-plan.json'
        plan = json.loads(path.read_bytes())
        del plan['l2_media']['package']['profile']
        path.write_text(json.dumps(plan, sort_keys=True))
        with patch.object(lifecycle, '_host'), self.assertRaises(lifecycle.LifecycleError):
            lifecycle.start(self.run, executor=lambda *a, **k: self.fail('no image tool before validation'))

    def test_the_owner_content_is_not_changed_and_the_requests_are_run_resources(self) -> None:
        before = self.tree()
        self.build()
        self.assertEqual(before, self.tree())
        paths = [r['path'] for r in self.run._read()['resources']]
        for name in media.request_resources('l3'):
            self.assertIn(name, paths)
        self.assertEqual(media.request_resources('l3'), media.resources('l3')[:6])
        self.assertEqual((), media.request_resources('l2'))

    def test_a_request_file_in_the_content_directory_is_refused(self) -> None:
        (self.root / 'artifacts/request-dns-lock.json').write_bytes(
            l3_requests.render_all()['request-dns-lock.json'])
        with self.assertRaisesRegex(ValueError, 'l3-requests-in-content'):
            self.build()
        self.assertEqual([], self.fixture.commands[2:])

    def test_a_request_of_the_run_that_differs_from_the_generator_is_refused(self) -> None:
        (self.run.directory / 'l3-requests/request-dns-lock.json').write_bytes(b'{}\n')
        with self.assertRaisesRegex(ValueError, 'request'):
            self.build()

    def test_attaching_without_the_requests_is_refused(self) -> None:
        (self.run.directory / 'l3-requests/request-lan.json').unlink()
        with self.assertRaisesRegex(ValueError, 'l3-requests-missing'):
            self.build()
        self.assertEqual([], self.fixture.commands)


class JournalTextTests(unittest.TestCase):
    def test_everything_but_newlines_and_printable_ascii_becomes_a_question_mark(self) -> None:
        raw = bytes(range(256))
        cleaned = l2.clean_journal(raw)
        self.assertEqual(256, len(cleaned))
        for byte, kept in zip(raw, cleaned):
            self.assertEqual(byte if byte == 10 or 0x20 <= byte <= 0x7e else ord('?'), kept)

    def test_a_journal_that_fits_is_the_journal(self) -> None:
        self.assertEqual(b'a\nb\n', l2.bound_journal(b'a\nb\n'))
        self.assertEqual(b'x' * 10, l2.bound_journal(b'x' * 10, 10))

    def test_a_journal_that_does_not_fit_keeps_whole_lines_of_each_end_and_counts_the_bytes_between(self) -> None:
        lines = [b'line %03d\n' % n for n in range(500)]
        raw = b''.join(lines)
        kept = l2.bound_journal(raw, 1000)
        self.assertLessEqual(len(kept), 1000)
        before, _, rest = kept.partition(b'[')
        mark, _, after = rest.partition(b']\n')
        self.assertEqual(b'%d bytes left out' % (len(raw) - len(before) - len(after)), mark)
        self.assertTrue(raw.startswith(before) and raw.endswith(after))
        self.assertTrue(before.endswith(b'\n') and after.startswith(b'line '))

    def test_a_journal_without_a_single_newline_is_cut_without_looping_or_raising(self) -> None:
        kept = l2.bound_journal(b'x' * 5000, 1000)
        self.assertLessEqual(len(kept), 1000)
        self.assertIn(b'bytes left out]', kept)


@controller_only
class L3ImportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = test_jobs.JobsTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.vm, self.agent = self.fixture.vm, self.fixture.agent
        del self.vm._smoke_job
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        package_l3(self.root, self.vm.vm_uuid, self.vm.run._identity[1])
        (self.root / 'job.env').unlink()
        (self.root / 'manifest.sha256').unlink()
        with patch.object(l2, 'source_identity', return_value=SOURCE):
            package = l2.validate_package(self.root, checkout=CHECKOUT, immutable=True, profile='l3',
                                          sing_box_sha256=SING_BOX_SHA)
        names = media.content('l3')
        listing = media.manifest(package['hashes'], names)
        (self.root / 'content.sha256').write_bytes(listing)
        self.vm._l2_media = dict(package=package, sha256='c' * 64, size=2048,
                                 content_sha256=hashlib.sha256(listing).hexdigest())
        from tools.vm.matrix.resources import _atomic_manifest
        record = self.vm.run._read()
        for index, name in enumerate(media.resources('l3')):
            record['resources'].append(dict(id='import-test-' + str(index), kind='file', path=name))
            path = self.vm.run.directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        _atomic_manifest(self.vm.run.directory, record)
        for name in names:
            (self.vm.run.directory / 'l2-package' / name).write_bytes((self.root / name).read_bytes())
        register_evidence(self.vm.run, 'l3')
        self.obj = delivery.L2Import(self.vm, guest_run_id=GUEST, import_id='d' * 32, user_a='l2a',
                                     user_b='l2b', enabled=True, l3=L3_BLOCK)
        self.fixture.files['ready.json'] = json.dumps(dict(
            self.obj.identity, schema='rosetun.l2-import.v1', state='ready')).encode()

    def test_job_env_carries_the_four_l3_fields_in_the_order_of_load_job(self) -> None:
        env = (self.vm.run.directory / 'l2-package/job.env').read_text().splitlines()
        self.assertEqual(list(L3.env), [line.split('=')[0] for line in env])
        self.assertEqual(['HOST_ADDRESS=192.0.2.1', 'NODE_PORT=8388', 'PROBE_ADDRESS=203.0.113.2',
                          'DNS_PROBE_ADDRESS=203.0.113.53'], env[9:])
        self.assertEqual('l3', self.obj.identity['profile'])
        self.assertEqual(set(media.content('l3')), set(self.obj.request['hashes']))

    def test_a_lab_marker_in_job_env_comes_last_and_the_helper_in_the_image_agrees(self) -> None:
        def request_with(value: Any) -> Any:
            request = copy.deepcopy(self.obj.request)
            request['env']['LAB_MARKER_ADDRESS'] = value
            raw = ''.join(k + '=' + v + chr(10) for k, v in request['env'].items()).encode('ascii')
            hashes = dict(request['hashes'], **{'job.env': hashlib.sha256(raw).hexdigest()})
            request['identity']['manifest_sha256'] = hashlib.sha256(media.manifest(hashes, L3.payload)).hexdigest()
            return request, raw
        def encode(value: Any) -> Any:
            return base64.b64encode(json.dumps(value).encode()).decode()
        request, raw = request_with('203.0.113.2:9100')
        self.assertEqual(14, len(raw.splitlines()))
        self.assertEqual(b'LAB_MARKER_ADDRESS=203.0.113.2:9100', raw.splitlines()[-1])
        l2.validate_env(raw, 'l3')
        identity, hashes, sizes, env, final = helper.request(encode(request))
        self.assertEqual(raw, env)
        for value in ('203.0.113.2:9101', '10.0.0.1:9100', '203.0.113.2', 'x', '203.0.113.2:9100 '):
            with self.subTest(value=value), self.assertRaises(ValueError):
                helper.request(encode(request_with(value)[0]))
        self.assertNotIn('LAB_MARKER_ADDRESS', self.obj.request['env'])

    def test_a_lab_control_in_job_env_comes_after_the_marker_and_the_helper_in_the_image_agrees(self) -> None:
        def request_with(marker: Any, control: Any) -> Any:
            request = copy.deepcopy(self.obj.request)
            for key, value in (('LAB_MARKER_ADDRESS', marker), ('LAB_CONTROL', control)):
                if value is not None:
                    request['env'][key] = value
            raw = ''.join(k + '=' + v + chr(10) for k, v in request['env'].items()).encode('ascii')
            hashes = dict(request['hashes'], **{'job.env': hashlib.sha256(raw).hexdigest()})
            request['identity']['manifest_sha256'] = hashlib.sha256(media.manifest(hashes, L3.payload)).hexdigest()
            return request, raw

        def encode(value: Any) -> Any:
            return base64.b64encode(json.dumps(value).encode()).decode()
        request, raw = request_with('203.0.113.2:9100', 'stop-helper')
        self.assertEqual([b'LAB_MARKER_ADDRESS=203.0.113.2:9100', b'LAB_CONTROL=stop-helper'], raw.splitlines()[-2:])
        l2.validate_env(raw, 'l3')
        self.assertEqual(raw, helper.request(encode(request))[3])
        for marker, control in (('203.0.113.2:9100', 'other'), (None, 'stop-helper'), ('203.0.113.2:9100', 'stop-helper ')):
            with self.subTest(marker=marker, control=control), self.assertRaises(ValueError):
                helper.request(encode(request_with(marker, control)[0]))
        reordered = copy.deepcopy(request)
        reordered['env'] = {k: reordered['env'][k] for k in (*list(reordered['env'])[:-2], 'LAB_CONTROL', 'LAB_MARKER_ADDRESS')}
        raw = ''.join(k + '=' + v + chr(10) for k, v in reordered['env'].items()).encode('ascii')
        hashes = dict(reordered['hashes'], **{'job.env': hashlib.sha256(raw).hexdigest()})
        reordered['identity']['manifest_sha256'] = hashlib.sha256(media.manifest(hashes, L3.payload)).hexdigest()
        with self.assertRaises(ValueError):
            helper.request(encode(reordered))
        self.assertNotIn('LAB_CONTROL', self.obj.request['env'])

    def test_the_importer_writes_the_lab_control_after_the_marker_and_only_with_it(self) -> None:
        package = self.vm.run.directory / 'l2-package'
        plain = (package / 'job.env').read_bytes()
        for ids, block in (('c', dict(L3_BLOCK, lab_marker_address='203.0.113.2:9100', lab_control='stop-helper')),
                           ('d', dict(L3_BLOCK, lab_marker_address='203.0.113.2:9100'))):
            del self.vm._l2_import
            for name in ('job.env', 'manifest.sha256'):
                (package / name).write_bytes(b'')
            delivery.L2Import(self.vm, guest_run_id=GUEST, import_id=ids * 32, user_a='l2a', user_b='l2b',
                              enabled=True, l3=block)
            written = (package / 'job.env').read_bytes()
            self.assertEqual(plain + b'LAB_MARKER_ADDRESS=203.0.113.2:9100\n'
                             + (b'LAB_CONTROL=stop-helper\n' if 'lab_control' in block else b''), written)
        del self.vm._l2_import
        for name in ('job.env', 'manifest.sha256'):
            (package / name).write_bytes(b'')
        with self.assertRaises(ValueError):
            delivery.L2Import(self.vm, guest_run_id=GUEST, import_id='e' * 32, user_a='l2a', user_b='l2b',
                              enabled=True, l3=dict(L3_BLOCK, lab_control='stop-helper'))

    def test_the_importer_writes_the_lab_marker_last_only_when_it_is_given(self) -> None:
        package = self.vm.run.directory / 'l2-package'
        plain = (package / 'job.env').read_bytes()
        del self.vm._l2_import
        for name in ('job.env', 'manifest.sha256'):
            (package / name).write_bytes(b'')
        delivery.L2Import(self.vm, guest_run_id=GUEST, import_id='c' * 32, user_a='l2a', user_b='l2b',
                          enabled=True, l3=dict(L3_BLOCK, lab_marker_address='203.0.113.2:9100'))
        marked = (package / 'job.env').read_bytes()
        self.assertEqual(plain + b'LAB_MARKER_ADDRESS=203.0.113.2:9100\n', marked)
        del self.vm._l2_import
        for name in ('job.env', 'manifest.sha256'):
            (package / name).write_bytes(b'')
        with self.assertRaises(ValueError):
            delivery.L2Import(self.vm, guest_run_id=GUEST, import_id='b' * 32, user_a='l2a', user_b='l2b',
                              enabled=True, l3=dict(L3_BLOCK, lab_marker_address='10.0.0.1:9100'))

    def test_the_l3_block_and_the_media_profile_must_agree(self) -> None:
        del self.vm._l2_import
        with self.assertRaisesRegex(ValueError, 'profile'):
            delivery.L2Import(self.vm, guest_run_id=GUEST, import_id='e' * 32, user_a='l2a',
                              user_b='l2b', enabled=True)
        self.vm._l2_media['package'] = {k: v for k, v in self.vm._l2_media['package'].items() if k != 'profile'}
        with self.assertRaisesRegex(ValueError, 'profile'):
            delivery.L2Import(self.vm, guest_run_id=GUEST, import_id='e' * 32, user_a='l2a',
                              user_b='l2b', enabled=True, l3=L3_BLOCK)

    def test_a_job_env_value_outside_documentation_never_reaches_the_guest(self) -> None:
        del self.vm._l2_import
        for key, value in (('host_address', '10.0.0.1'), ('probe_address', '8.8.8.8'),
                           ('dns_probe_address', '1.1.1.1'), ('node_port', 70000)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                delivery.L2Import(self.vm, guest_run_id=GUEST, import_id='f' * 32, user_a='l2a',
                                  user_b='l2b', enabled=True, l3=dict(L3_BLOCK, **{key: value}))

    def test_import_job_and_the_expected_7a_result(self) -> None:
        self.assertEqual('ready', self.obj.stage()['state'])
        encoded = base64.b64encode(json.dumps(self.obj.request).encode()).decode()
        identity, hashes, sizes, env, final = helper.request(encoded)
        self.assertEqual(self.obj.identity, identity)
        self.assertEqual((self.vm.run.directory / 'l2-package/job.env').read_bytes(), env)
        self.assertEqual((self.vm.run.directory / 'l2-package/manifest.sha256').read_bytes(), final)
        with patch.object(l2, 'source_identity', return_value=SOURCE):
            job = self.obj.linux_l2_job(checkout=CHECKOUT, enabled=True)
        self.assertEqual('l3', job.profile.name)
        self.assertEqual('linux-l3', job.identity['job_id'])
        self.assertEqual('linux-l3', job.plan['suite'])
        self.assertEqual(65, len(job.plan['catalog']))
        job.submit()
        plan, report, status = synthetic_inputs('linux-l3')
        report['run_id'] = GUEST
        report['guest'] = dict(boot_id=BOOT, boot_id_at_end=BOOT)
        status.update(run_id=GUEST, boot_id=BOOT)
        passed = ('preflight.identity', 'preflight.accounts', 'preflight.no-foreign-service', 'preflight.tools')
        for row in report['scenarios']:
            # `run-l3.sh` records a scenario without a check as SKIP before anything else runs.
            row['result'] = ('SKIP' if row['evidence'] == 'not-run' else 'PASS' if row['id'] in passed
                             else 'FAIL' if row['id'] == 'preflight.baseline' else 'ERROR')
        summarize(report)
        self.fixture.files.update({'report.json': json.dumps(report).encode(),
                                   'status.json': json.dumps(status).encode()})
        result = job.collect()
        counts = result['assessment']['execution']['counts']
        self.assertEqual((4, 1, 38, 22), (counts['PASS'], counts['FAIL'], counts['ERROR'], counts['SKIP']))
        self.assertFalse(result['accepted'])
        self.assertFalse(result['assessment']['acceptance']['accepted'])
        self.assertEqual('FAIL', result['assessment']['execution']['status'])
        # The report is complete; the one validation problem is the guest's own ERROR summary.
        self.assertEqual(['guest reports an infrastructure error or aborted run'],
                         result['assessment']['validation']['problems'])
        self.assertEqual(json.dumps(report).encode(),
                         (self.vm.run.directory / 'linux-l3/1/report.json').read_bytes())
        # The L2 reservation the fixture made at start stays untouched.
        self.assertEqual(0, (self.vm.run.directory / 'linux-l2/1/report.json').stat().st_size)
        paths = [a['path'] for n, a in self.agent.client.commands if n == 'guest-exec']
        self.assertEqual([delivery.HELPER, l2.LAUNCHER], paths)

    def test_the_helper_journal_is_kept_when_there_is_one_and_never_changes_the_assessment(self) -> None:
        self.obj.stage()
        with patch.object(l2, 'source_identity', return_value=SOURCE):
            job = self.obj.linux_l2_job(checkout=CHECKOUT, enabled=True)
        job.submit()
        plan, report, status = synthetic_inputs('linux-l3')
        report['run_id'] = GUEST
        report['guest'] = dict(boot_id=BOOT, boot_id_at_end=BOOT)
        status.update(run_id=GUEST, boot_id=BOOT)
        self.fixture.files.update({'report.json': json.dumps(report).encode(),
                                   'status.json': json.dumps(status).encode()})
        saved = self.vm.run.directory / 'linux-l3/1/helper-journal.txt'
        # A guest answers in blocks; the fixture's own peer sends a file whole.
        offset, opened = [0], self.agent.client.responses['guest-file-open']

        def opening() -> Any:
            offset[0] = 0
            return opened()

        def reading() -> Any:
            data = self.fixture.current
            count = min(self.agent.client.commands[-1][1]['count'], l2.BLOCK)
            block = data[offset[0]:offset[0] + count]
            offset[0] += len(block)
            return read(block, eof=offset[0] == len(data))

        self.agent.client.responses.update({'guest-file-open': opening, 'guest-file-read': reading})

        def collect() -> Any:
            job.polls = job.calls = self.agent.calls = 0
            return job.collect()

        without = collect()
        self.assertEqual(b'', saved.read_bytes())
        # A file the guest wrote is saved as it is, in more than one block.
        text = b'42.000000 host rosetun-helper[1]: connected\n' * 2000
        self.fixture.files['helper-journal.txt'] = text
        with_journal = collect()
        self.assertEqual(text, saved.read_bytes())
        self.assertEqual(without['assessment'], with_journal['assessment'])
        self.assertEqual(without['verification'], with_journal['verification'])
        self.assertEqual(without['accepted'], with_journal['accepted'])
        # One more byte than the limit: the first bytes stay and nothing else changes.
        self.fixture.files['helper-journal.txt'] = b'x' * (l2.JOURNAL_LIMIT + 1)
        oversized = collect()
        self.assertEqual(b'x' * (l2.JOURNAL_LIMIT + 1), saved.read_bytes())
        self.assertEqual(without['assessment'], oversized['assessment'])
        rows = [json.loads(line) for line in (self.vm.run.directory / 'job-evidence.jsonl').read_text().splitlines()]
        journal = [row for row in rows if row['operation'] == 'l2-file' and row.get('file') == 'journal']
        self.assertTrue(journal[0]['absent'])
        self.assertEqual((True, len(text)), (journal[1]['complete'], journal[1]['size']))
        self.assertFalse(journal[2]['complete'])
        self.assertTrue(journal[3]['over_limit'])
        self.assertEqual(4, len(journal))

    def collected_job(self) -> Any:
        """A submitted and collected L3 job, with the place of the whole journal reserved beside the others."""
        self.obj.stage()
        with patch.object(l2, 'source_identity', return_value=SOURCE):
            job = self.obj.linux_l2_job(checkout=CHECKOUT, enabled=True)
        job.submit()
        plan, report, status = synthetic_inputs('linux-l3')
        report['run_id'] = GUEST
        report['guest'] = dict(boot_id=BOOT, boot_id_at_end=BOOT)
        status.update(run_id=GUEST, boot_id=BOOT)
        self.fixture.files.update({'report.json': json.dumps(report).encode(),
                                   'status.json': json.dumps(status).encode()})
        job.collect()
        register_whole_journal(self.vm.run)
        job.calls = self.agent.calls = 0
        return job

    def answer(self, text: Any, **changes: Any) -> None:
        status = {'exited': True, 'exitcode': 0, 'out-data': base64.b64encode(text).decode()}
        self.agent.client.responses['guest-exec-status'] = status | changes

    @property
    def whole(self) -> Any:
        return self.vm.run.directory / 'linux-l3' / l2.JOURNAL_FULL

    def test_the_whole_journal_is_one_fixed_command_run_once_cleaned_and_kept_beside_the_others(self) -> None:
        job = self.collected_job()
        raw = b'42.000000 host rosetun-helper[1]: connected\n\x1b[31mred\x00\xff\n' * 3
        self.answer(raw)
        before = list(self.agent.client.commands)
        result = job.full_journal()
        executed = [args for name, args in self.agent.client.commands[len(before):] if name == 'guest-exec']
        self.assertEqual([dict(path='/usr/bin/journalctl', arg=['-b', '-u', 'rosetun-helper.service', '-o',
                                                                 'short-monotonic', '--no-pager'],
                               **{'capture-output': True})], executed)
        cleaned = l2.clean_journal(raw)
        self.assertEqual(cleaned, self.whole.read_bytes())
        self.assertIn(b'?[31mred??\n', cleaned)
        self.assertEqual(dict(size=len(cleaned), source_size=len(raw), complete=True), result)
        self.assertEqual(b'', (self.vm.run.directory / 'linux-l3/1/helper-journal.txt').read_bytes())
        rows = [json.loads(line) for line in (self.vm.run.directory / 'job-evidence.jsonl').read_text().splitlines()]
        row = [r for r in rows if r['operation'] == 'l2-file' and r.get('file') == 'journal-full'][-1]
        self.assertEqual((True, len(cleaned), hashlib.sha256(cleaned).hexdigest()),
                         (row['complete'], row['size'], row['sha256']))

    def test_a_journal_over_the_limit_keeps_its_first_and_last_lines_and_says_how_much_went(self) -> None:
        job = self.collected_job()
        lines = [b'%d.000000 host helper: line %d\n' % (n, n) for n in range(60000)]
        raw = b''.join(lines)
        self.assertGreater(len(raw), l2.JOURNAL_FULL_LIMIT)
        self.answer(raw)
        result = job.full_journal()
        kept = self.whole.read_bytes()
        self.assertLessEqual(len(kept), l2.JOURNAL_FULL_LIMIT)
        self.assertFalse(result['complete'])
        before, _, rest = kept.partition(b'[')
        mark, _, after = rest.partition(b']\n')
        self.assertEqual(b'%d bytes left out' % (len(raw) - len(before) - len(after)), mark)
        self.assertTrue(raw.startswith(before) and raw.endswith(after))
        self.assertTrue(before.endswith(b'\n') and after.endswith(lines[-1]))

    def test_a_command_that_fails_or_an_answer_that_is_wrong_keeps_nothing_and_raises(self) -> None:
        done = {'exited': True, 'exitcode': 0, 'out-data': 'eAo='}
        wrong = {'exit': dict(done, exitcode=1), 'no-exit-code': {'exited': True, 'out-data': 'eAo='},
                 'not-base64': dict(done, **{'out-data': '!!!'}), 'not-text': dict(done, **{'out-data': 5}),
                 'too-big': dict(done, **{'out-data': 'A' * (4 * l2.JOURNAL_FULL_OUTPUT // 3 + 8)}),
                 'no-state': {'exitcode': 0}}
        job = self.collected_job()
        for name, status in wrong.items():
            with self.subTest(name):
                job.calls = self.agent.calls = 0
                self.agent.client.responses['guest-exec-status'] = status
                with self.assertRaises(JobError):
                    job.full_journal()
                self.assertEqual(b'', self.whole.read_bytes())

    def test_a_pid_that_is_not_one_poisons_the_session_and_a_command_that_never_ends_times_out(self) -> None:
        job = self.collected_job()
        self.agent.client.responses['guest-exec'] = {'pid': 'one'}
        with self.assertRaisesRegex(JobError, 'invalid-journal-pid'):
            job.full_journal()
        self.assertFalse(self.vm.qga.valid)
        self.assertEqual(b'', self.whole.read_bytes())

    def test_the_reply_that_carries_the_output_may_take_longer_than_an_ordinary_call(self) -> None:
        job = self.collected_job()
        self.answer(b'x\n')
        with patch.object(self.vm.qga, '_rpc', wraps=self.vm.qga._rpc) as calls:
            job.full_journal()
        seconds = {call.args[0]: call.args[1] for call in calls.call_args_list}
        self.assertEqual((l2.JOURNAL_FULL_REPLY_SECONDS, 5), (seconds['guest-exec-status'], seconds['guest-exec']))

    def test_a_command_that_never_exits_is_asked_about_a_bounded_number_of_times(self) -> None:
        job = self.collected_job()
        self.agent.client.responses['guest-exec-status'] = {'exited': False}
        with patch.object(l2.time, 'sleep') as sleeping, patch.object(l2, 'JOURNAL_FULL_POLLS', 3):
            with self.assertRaisesRegex(JobError, 'journal-timeout'):
                job.full_journal()
        self.assertEqual(3, sleeping.call_count)
        self.assertEqual(3, sum(name == 'guest-exec-status' for name, _ in self.agent.client.commands[-6:]))

    def test_the_whole_journal_may_be_asked_for_after_the_deadline_of_the_job_and_nothing_else_may(self) -> None:
        job = self.collected_job()
        job.deadline = l2.time.monotonic() - 100
        with self.assertRaisesRegex(JobError, 'job-deadline'):
            job._begin()
        self.answer(b'late\n')
        self.assertTrue(job.full_journal()['complete'])
        self.assertEqual(0, job.grace)
        with self.assertRaisesRegex(JobError, 'job-deadline'):
            job._begin()

    def test_the_whole_journal_never_changes_what_was_collected(self) -> None:
        job = self.collected_job()
        assessment, verification = job.assessment, job.verification
        self.agent.client.responses['guest-exec-status'] = dict(exited=True, exitcode=2)
        with self.assertRaises(JobError):
            job.full_journal()
        self.assertEqual((assessment, verification), (job.assessment, job.verification))

    def test_only_the_l3_stage_reserves_a_place_for_the_journal(self) -> None:
        self.assertEqual(l2.EVIDENCE_FILES, l2.evidence_files('l2'))
        self.assertEqual(l2.EVIDENCE_FILES + tuple(f'{i}/helper-journal.txt' for i in range(1, l2.POLLS + 1)),
                         l2.evidence_files('l3'))
        self.assertEqual(256 * 1024, l2.JOURNAL_LIMIT)

    def test_the_importer_installs_l3_content_and_names_the_profile_in_the_receipt(self) -> None:
        class Adapter:
            def find(inner: Any) -> Any: return Path('/unused'), 2048
            def verify(inner: Any, *args: Any) -> None: pass
            def mount(inner: Any, device: Any, target: Any) -> None: shutil.copytree(self.root, target, dirs_exist_ok=True)
            def unmount(inner: Any, target: Any) -> None: pass
        def publish(source: Any, target: Any) -> None:
            source.rename(target)
        import os
        with tempfile.TemporaryDirectory() as temp, patch.object(helper, 'ROOT', Path(temp)), \
                patch.object(helper, 'sync_dir'), patch.object(helper, 'trusted'), patch.object(os, 'fsync'), \
                patch.object(helper, 'publish', side_effect=publish), \
                patch.object(os, 'chown', create=True), patch.object(os, 'fchown', create=True), \
                patch.object(os, 'fchmod', create=True), \
                patch.object(os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True), \
                patch.object(os, 'O_NONBLOCK', getattr(os, 'O_NONBLOCK', 0), create=True):
            i, hashes, sizes, env, final = helper.request(
                base64.b64encode(json.dumps(self.obj.request).encode()).decode())
            helper.import_media(i, hashes, sizes, env, final, Adapter())
            installed = Path(temp) / GUEST
            found = {p.relative_to(installed).as_posix() for p in installed.rglob('*') if p.is_file()}
            self.assertEqual(set(L3.files), found)
            self.assertEqual(env, (installed / 'job.env').read_bytes())
            receipt = json.loads((Path(temp) / ('.import-' + 'd' * 32) / 'ready.json').read_bytes())
            self.assertEqual('l3', receipt['profile'])
            self.assertEqual(dict(self.obj.identity, schema='rosetun.l2-import.v1', state='ready'), receipt)

    def test_the_importer_refuses_an_l2_tree_for_an_l3_request_and_the_reverse(self) -> None:
        import os
        class Adapter:
            def find(inner: Any) -> Any: return Path('/unused'), 2048
            def verify(inner: Any, *args: Any) -> None: pass
            def mount(inner: Any, device: Any, target: Any) -> None:
                shutil.copytree(self.root, target, dirs_exist_ok=True)
                (target / 'guest/run-l2.sh').write_bytes(b'extra')
            def unmount(inner: Any, target: Any) -> None: pass
        with tempfile.TemporaryDirectory() as temp, patch.object(helper, 'ROOT', Path(temp)), \
                patch.object(helper, 'sync_dir'), patch.object(helper, 'trusted'), patch.object(os, 'fsync'), \
                patch.object(os, 'chown', create=True), patch.object(os, 'fchown', create=True), \
                patch.object(os, 'fchmod', create=True), \
                patch.object(os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True), \
                patch.object(os, 'O_NONBLOCK', getattr(os, 'O_NONBLOCK', 0), create=True):
            i, hashes, sizes, env, final = helper.request(
                base64.b64encode(json.dumps(self.obj.request).encode()).decode())
            with self.assertRaises(ValueError):
                helper.import_media(i, hashes, sizes, env, final, Adapter())
        with self.assertRaises(ValueError):
            helper.composition(self.root, helper.PROFILES['l2']['content'])

    def test_the_helper_checks_its_own_copy_of_the_rules(self) -> None:
        request = copy.deepcopy(self.obj.request)
        def encode(value: Any) -> Any:
            return base64.b64encode(json.dumps(value).encode()).decode()
        helper.request(encode(request))
        bad = copy.deepcopy(request)
        bad['env']['HOST_ADDRESS'] = '10.0.0.1'
        with self.assertRaises(ValueError):
            helper.request(encode(bad))
        bad = copy.deepcopy(request)
        bad['env']['NODE_PORT'] = '0'
        with self.assertRaises(ValueError):
            helper.request(encode(bad))
        bad = copy.deepcopy(request)
        del bad['env']['DNS_PROBE_ADDRESS']
        with self.assertRaises(ValueError):
            helper.request(encode(bad))
        bad = copy.deepcopy(request)
        bad['identity']['profile'] = 'l2'
        with self.assertRaises(ValueError):
            helper.request(encode(bad))
        bad = copy.deepcopy(request)
        bad['hashes'].pop('artifacts/sing-box')
        bad['sizes'].pop('artifacts/sing-box')
        with self.assertRaises(ValueError):
            helper.request(encode(bad))
        bad = copy.deepcopy(request)
        bad['sizes']['artifacts/rosetun-engine.rules'] = 512 * 1024
        with self.assertRaises(ValueError):
            helper.request(encode(bad))


@controller_only
class ProxyDeliveryTests(unittest.TestCase):
    """The Proxy profile: its package, its job.env with the lab's keys, and the importer in the image."""

    def setUp(self) -> None:
        self.fixture = test_jobs.JobsTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.vm = self.fixture.vm
        del self.vm._smoke_job
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        package_l3(self.root, self.vm.vm_uuid, self.vm.run._identity[1], profile=PROXY)
        with patch.object(l2, 'source_identity', return_value=SOURCE):
            self.full = l2.validate_package(self.root, checkout=CHECKOUT, profile='proxy',
                                            sing_box_sha256=SING_BOX_SHA)
        (self.root / 'job.env').unlink()
        (self.root / 'manifest.sha256').unlink()
        with patch.object(l2, 'source_identity', return_value=SOURCE):
            package = l2.validate_package(self.root, checkout=CHECKOUT, immutable=True, profile='proxy',
                                          sing_box_sha256=SING_BOX_SHA)
        names = media.content('proxy')
        listing = media.manifest(package['hashes'], names)
        (self.root / 'content.sha256').write_bytes(listing)
        self.vm._l2_media = dict(package=package, sha256='c' * 64, size=2048,
                                 content_sha256=hashlib.sha256(listing).hexdigest())
        from tools.vm.matrix.resources import _atomic_manifest
        record = self.vm.run._read()
        for index, name in enumerate(media.resources('proxy')):
            record['resources'].append(dict(id='import-test-' + str(index), kind='file', path=name))
            path = self.vm.run.directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        _atomic_manifest(self.vm.run.directory, record)
        for name in names:
            (self.vm.run.directory / 'l2-package' / name).write_bytes((self.root / name).read_bytes())

    def importer(self, ids: Any = 'd', **block: Any) -> Any:
        return delivery.L2Import(self.vm, guest_run_id=GUEST, import_id=ids * 32, user_a='l2a', user_b='l2b',
                                 enabled=True, l3=dict(L3_BLOCK, **block))

    def test_the_package_carries_the_proxy_catalog_profile_and_engine(self) -> None:
        self.assertEqual('proxy', self.full['profile'])
        self.assertEqual(47, len(self.full['catalog']))
        self.assertEqual(20, sum(row['group'] == 'two-hop' for row in self.full['catalog']))
        self.assertEqual(set(PROXY.files), set(self.full['hashes']))
        self.assertEqual(list(L3.env), list(self.full['env']))
        self.assertEqual(SING_BOX_SHA, self.full['hashes']['artifacts/sing-box'])

    def test_an_l3_package_is_not_a_proxy_package_and_the_reverse(self) -> None:
        with patch.object(l2, 'source_identity', return_value=SOURCE), self.assertRaises(ValueError):
            l2.validate_package(self.root, checkout=CHECKOUT, immutable=True, profile='l3',
                                sing_box_sha256=SING_BOX_SHA)

    def test_requests_of_the_proxy_job_must_be_the_generator_output(self) -> None:
        path = self.root / 'artifacts/request-proxy-share.json'
        path.write_bytes(l3_requests.render_proxy()['request-proxy.json'])
        with patch.object(l2, 'source_identity', return_value=SOURCE), self.assertRaises(ValueError):
            l2.validate_package(self.root, checkout=CHECKOUT, immutable=True, profile='proxy',
                                sing_box_sha256=SING_BOX_SHA)

    def test_job_env_takes_the_lab_marker_and_the_control_last_and_the_helper_in_the_image_agrees(self) -> None:
        plain = self.importer('a')
        package = self.vm.run.directory / 'l2-package'
        self.assertEqual('proxy', plain.identity['profile'])
        self.assertNotIn('LAB_MARKER_ADDRESS', plain.request['env'])
        plain_raw = (package / 'job.env').read_bytes()
        for ids, extra in (('b', dict(lab_marker_address='203.0.113.2:9100')),
                           ('c', dict(lab_marker_address='203.0.113.2:9100', lab_control='stop-helper'))):
            del self.vm._l2_import
            for name in ('job.env', 'manifest.sha256'):
                (package / name).write_bytes(b'')
            obj = self.importer(ids, **extra)
            raw = (package / 'job.env').read_bytes()
            self.assertEqual(b'LAB_MARKER_ADDRESS=203.0.113.2:9100', raw.splitlines()[13])
            l2.validate_env(raw, 'proxy')
            identity, hashes, sizes, env, final = helper.request(
                base64.b64encode(json.dumps(obj.request).encode()).decode())
            self.assertEqual((raw, 'proxy'), (env, identity['profile']))
        del self.vm._l2_import
        for name in ('job.env', 'manifest.sha256'):
            (package / name).write_bytes(b'')
        with self.assertRaises(ValueError):
            self.importer('e', lab_control='stop-helper')
        for value in ('10.0.0.1:9100', '203.0.113.2:9101'):
            with self.assertRaises(ValueError):
                l2.validate_env(plain_raw + b'LAB_MARKER_ADDRESS=' + value.encode() + b'\n', 'proxy')
        l2.validate_env(plain_raw + b'LAB_MARKER_ADDRESS=203.0.113.2:9100\n', 'proxy')

    def test_the_block_of_the_real_service_must_accompany_a_proxy_media(self) -> None:
        with self.assertRaisesRegex(ValueError, 'profile'):
            delivery.L2Import(self.vm, guest_run_id=GUEST, import_id='e' * 32, user_a='l2a',
                              user_b='l2b', enabled=True)

    def test_the_importer_installs_the_proxy_content_with_an_executable_desktop_module(self) -> None:
        obj = self.importer()
        self.fixture.files['ready.json'] = json.dumps(dict(
            obj.identity, schema='rosetun.l2-import.v1', state='ready')).encode()

        class Adapter:
            def find(inner: Any) -> Any: return Path('/unused'), 2048
            def verify(inner: Any, *args: Any) -> None: pass
            def mount(inner: Any, device: Any, target: Any) -> None: shutil.copytree(self.root, target, dirs_exist_ok=True)
            def unmount(inner: Any, target: Any) -> None: pass

        def publish(source: Any, target: Any) -> None:
            source.rename(target)
        import os
        with tempfile.TemporaryDirectory() as temp, patch.object(helper, 'ROOT', Path(temp)), \
                patch.object(helper, 'sync_dir'), patch.object(helper, 'trusted'), patch.object(os, 'fsync'), \
                patch.object(helper, 'publish', side_effect=publish), \
                patch.object(os, 'chown', create=True), patch.object(os, 'fchown', create=True), \
                patch.object(os, 'fchmod', create=True), \
                patch.object(os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True), \
                patch.object(os, 'O_NONBLOCK', getattr(os, 'O_NONBLOCK', 0), create=True):
            i, hashes, sizes, env, final = helper.request(base64.b64encode(json.dumps(obj.request).encode()).decode())
            helper.import_media(i, hashes, sizes, env, final, Adapter())
            installed = Path(temp) / GUEST
            found = {p.relative_to(installed).as_posix() for p in installed.rglob('*') if p.is_file()}
            self.assertEqual(set(PROXY.files), found)
        self.assertIn('desktop_proxy', helper.EXECUTABLE)


@controller_only
class L5DeliveryTests(unittest.TestCase):
    """The L5 profile: two packages instead of programs, no engine hash, the lab's keys and the importer in the image."""

    def setUp(self) -> None:
        self.fixture = test_jobs.JobsTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.vm = self.fixture.vm
        del self.vm._smoke_job
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        package_l3(self.root, self.vm.vm_uuid, self.vm.run._identity[1], profile=L5)
        with patch.object(l2, 'source_identity', return_value=SOURCE):
            self.full = l2.validate_package(self.root, checkout=CHECKOUT, profile='l5')
        (self.root / 'job.env').unlink()
        (self.root / 'manifest.sha256').unlink()
        self.package = self.immutable()
        names = media.content('l5')
        # The media holds the listing beside the content; the owner's tree does not.
        self.listing = media.manifest(self.package['hashes'], names)
        self.vm._l2_media = dict(package=self.package, sha256='c' * 64, size=2048,
                                 content_sha256=hashlib.sha256(self.listing).hexdigest())
        from tools.vm.matrix.resources import _atomic_manifest
        record = self.vm.run._read()
        for index, name in enumerate(media.resources('l5')):
            record['resources'].append(dict(id='import-test-' + str(index), kind='file', path=name))
            path = self.vm.run.directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        _atomic_manifest(self.vm.run.directory, record)
        for name in names:
            (self.vm.run.directory / 'l2-package' / name).write_bytes((self.root / name).read_bytes())

    def immutable(self, **options: Any) -> Any:
        with patch.object(l2, 'source_identity', return_value=SOURCE):
            return l2.validate_package(self.root, checkout=CHECKOUT, immutable=True, profile='l5', **options)

    def attest(self, name: Any, data: Any) -> None:
        (self.root / 'artifacts' / name).write_bytes(data)
        path = self.root / 'artifacts/provenance.json'
        provenance = json.loads(path.read_bytes())
        provenance['artifacts'][name] = dict(sha256=hashlib.sha256(data).hexdigest())
        path.write_text(json.dumps(provenance), encoding='ascii')

    def importer(self, ids: Any = 'd', **block: Any) -> Any:
        # The L5 block names no engine hash: the packages bring their engines.
        return delivery.L2Import(self.vm, guest_run_id=GUEST, import_id=ids * 32, user_a='l2a', user_b='l2b',
                                 enabled=True, l3=dict(l2.L3_DEFAULTS, **block))

    def test_the_package_carries_the_l5_catalog_profile_and_both_packages(self) -> None:
        self.assertEqual('l5', self.full['profile'])
        self.assertEqual(17, len(self.full['catalog']))
        self.assertEqual(set(L5.files), set(self.full['hashes']))
        self.assertEqual(list(L3.env), list(self.full['env']))
        self.assertNotIn('artifacts/sing-box', self.full['hashes'])
        for name in L5.packages:
            self.assertEqual(hashlib.sha256(DEB + name.encode()).hexdigest(),
                             self.full['hashes']['artifacts/' + name])

    def test_an_engine_hash_is_refused_for_the_packages_bring_their_own(self) -> None:
        with self.assertRaisesRegex(ValueError, 'l3-sing-box-sha256-unused'):
            self.immutable(sing_box_sha256=SING_BOX_SHA)

    def test_a_package_without_the_magic_of_an_ar_archive_is_refused(self) -> None:
        for data in (ELF + b'not a package', b'!<arch> no newline', bytes(64)):
            self.attest('rosetun-new.deb', data)
            with self.assertRaisesRegex(ValueError, 'l2-artifact-not-a-debian-package'):
                self.immutable()

    def test_each_package_must_match_its_provenance(self) -> None:
        (self.root / 'artifacts/rosetun-old.deb').write_bytes(DEB + b'another build')
        with self.assertRaisesRegex(ValueError, 'l2-provenance-artifact-hash'):
            self.immutable()

    def test_a_package_has_a_bound_of_its_own(self) -> None:
        size = (self.root / 'artifacts/rosetun-old.deb').stat().st_size
        self.assertEqual(128 * 1024 * 1024, L5.limit('artifacts/rosetun-old.deb'))
        with patch.object(l2, 'PACKAGE_LIMIT', size - 1), self.assertRaisesRegex(ValueError, 'l2-package-file-size'):
            self.immutable()
        with patch.object(l2, 'PACKAGE_LIMIT', size):
            self.assertEqual(self.package, self.immutable())

    def test_the_package_of_another_profile_is_not_an_l5_package_and_the_reverse(self) -> None:
        with patch.object(l2, 'source_identity', return_value=SOURCE), self.assertRaises(ValueError):
            l2.validate_package(self.root, checkout=CHECKOUT, immutable=True, profile='l3',
                                sing_box_sha256=SING_BOX_SHA)
        with tempfile.TemporaryDirectory() as temp:
            package_l3(Path(temp), self.vm.vm_uuid)
            with patch.object(l2, 'source_identity', return_value=SOURCE), self.assertRaises(ValueError):
                l2.validate_package(Path(temp), checkout=CHECKOUT, profile='l5')

    def test_requests_of_the_l5_job_are_the_l3_files_of_the_same_names(self) -> None:
        (self.root / 'artifacts/request-lan.json').write_bytes(l3_requests.render_all()['request-lan-private.json'])
        with self.assertRaises(ValueError):
            self.immutable()

    def test_job_env_takes_the_lab_marker_and_the_control_last_and_the_helper_in_the_image_agrees(self) -> None:
        plain = self.importer('a')
        package = self.vm.run.directory / 'l2-package'
        self.assertEqual('l5', plain.identity['profile'])
        self.assertNotIn('LAB_MARKER_ADDRESS', plain.request['env'])
        plain_raw = (package / 'job.env').read_bytes()
        for ids, extra in (('b', dict(lab_marker_address='203.0.113.2:9100')),
                           ('c', dict(lab_marker_address='203.0.113.2:9100', lab_control='stop-helper'))):
            del self.vm._l2_import
            for name in ('job.env', 'manifest.sha256'):
                (package / name).write_bytes(b'')
            obj = self.importer(ids, **extra)
            raw = (package / 'job.env').read_bytes()
            self.assertEqual(b'LAB_MARKER_ADDRESS=203.0.113.2:9100', raw.splitlines()[13])
            l2.validate_env(raw, 'l5')
            identity, hashes, sizes, env, final = helper.request(
                base64.b64encode(json.dumps(obj.request).encode()).decode())
            self.assertEqual((raw, 'l5'), (env, identity['profile']))
        for value in ('10.0.0.1:9100', '203.0.113.2:9101'):
            with self.assertRaises(ValueError):
                l2.validate_env(plain_raw + b'LAB_MARKER_ADDRESS=' + value.encode() + b'\n', 'l5')

    def test_the_helper_in_the_image_bounds_a_package_by_its_own_limit(self) -> None:
        request = copy.deepcopy(self.importer().request)
        request['sizes']['artifacts/rosetun-new.deb'] = helper.PACKAGE_LIMIT + 1
        with self.assertRaises(ValueError):
            helper.request(base64.b64encode(json.dumps(request).encode()).decode())

    def test_the_block_of_the_real_service_must_accompany_an_l5_media(self) -> None:
        with self.assertRaisesRegex(ValueError, 'profile'):
            delivery.L2Import(self.vm, guest_run_id=GUEST, import_id='e' * 32, user_a='l2a',
                              user_b='l2b', enabled=True)

    def install(self, request: Any, root: Any, listing: Any = None) -> Any:
        """Run the importer of the image on `request` with the content tree `root`; the installed directory."""
        listing = self.listing if listing is None else listing

        class Adapter:
            def find(inner: Any) -> Any: return Path('/unused'), 2048
            def verify(inner: Any, *args: Any) -> None: pass

            def mount(inner: Any, device: Any, target: Any) -> None:
                shutil.copytree(root, target, dirs_exist_ok=True)
                (Path(target) / 'content.sha256').write_bytes(listing)

            def unmount(inner: Any, target: Any) -> None: pass

        def publish(source: Any, target: Any) -> None:
            source.rename(target)
        import os
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        with patch.object(helper, 'ROOT', Path(temp.name)), \
                patch.object(helper, 'sync_dir'), patch.object(helper, 'trusted'), patch.object(os, 'fsync'), \
                patch.object(helper, 'publish', side_effect=publish), \
                patch.object(os, 'chown', create=True), patch.object(os, 'fchown', create=True), \
                patch.object(os, 'fchmod', create=True), \
                patch.object(os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True), \
                patch.object(os, 'O_NONBLOCK', getattr(os, 'O_NONBLOCK', 0), create=True):
            i, hashes, sizes, env, final = helper.request(base64.b64encode(json.dumps(request).encode()).decode())
            helper.import_media(i, hashes, sizes, env, final, Adapter())
        return Path(temp.name) / GUEST

    def test_the_importer_installs_the_l5_content_and_the_packages_are_not_executable(self) -> None:
        installed = self.install(self.importer().request, self.root)
        found = {p.relative_to(installed).as_posix() for p in installed.rglob('*') if p.is_file()}
        self.assertEqual(set(L5.files), found)
        for name in L5.packages:
            self.assertEqual(DEB + name.encode(), (installed / 'artifacts' / name).read_bytes())
            self.assertNotIn(name, helper.EXECUTABLE)

    def test_the_importer_refuses_a_package_without_the_magic_even_when_its_hash_is_the_requested_one(self) -> None:
        base = self.importer().request
        env = (self.vm.run.directory / 'l2-package/job.env').read_bytes()
        names = tuple(helper.PROFILES['l5']['content'])

        def attempt(data: Any) -> Any:
            """The request and the media for an old package with these bytes, consistent in every hash."""
            request = copy.deepcopy(base)
            (Path(temp) / 'artifacts/rosetun-old.deb').write_bytes(data)
            request['hashes']['artifacts/rosetun-old.deb'] = hashlib.sha256(data).hexdigest()
            request['sizes']['artifacts/rosetun-old.deb'] = len(data)
            listing = helper.make_manifest(request['hashes'], names)
            request['identity']['content_sha256'] = hashlib.sha256(listing).hexdigest()
            final = helper.make_manifest(dict(request['hashes'], **{'job.env': hashlib.sha256(env).hexdigest()}),
                                         names[:5] + ('job.env',) + names[5:])
            request['identity']['manifest_sha256'] = hashlib.sha256(final).hexdigest()
            return self.install(request, Path(temp), listing)
        with tempfile.TemporaryDirectory() as temp:
            shutil.copytree(self.root, temp, dirs_exist_ok=True)
            with self.assertRaises(ValueError):
                attempt(ELF + b'not a package')
            # The same bytes behind the magic are installed: only the magic was refused.
            self.assertTrue((attempt(b'!<arch>\n' + ELF) / 'artifacts/rosetun-old.deb').is_file())


if __name__ == '__main__':
    unittest.main()
