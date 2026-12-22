"""Unit tests for the thin QEMU stand launcher (`tools/vm/stand.py`)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib
from typing import Any
import unittest
from unittest.mock import patch

from tools.vm import prepare_stand, stand
from tools.vm.matrix import artifacts, execution, linux_l2, release_gate, windows_list_lab, windows_smoke

HEX_A = 'a' * 64
HEX_B = 'b' * 64
HEX_C = 'c' * 64
HEX_D = 'd' * 64
HEX_E = 'e' * 64
HEX_F = 'f' * 64
SOURCE = {'source_sha': 'a' * 40, 'source_dirty': False, 'source_dirty_digest': HEX_A}


def _write_file(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class StandLauncherTests(unittest.TestCase):
    def _build_stand_toml(self, root: Path) -> tuple[Path, dict[str, str]]:
        win_bin = root / 'win-bin'
        hashes = {
            'rosetun': _write_file(win_bin / 'rosetun.exe', b'rosetun-bin'),
            'helper': _write_file(win_bin / 'rosetun-helper.exe', b'helper-bin'),
            'desktop_proxy': _write_file(win_bin / 'desktop_proxy.exe', b'desktop-proxy-bin'),
            'sing_box': _write_file(root / 'sing-box.exe', b'sing-box-bin'),
            'xray': _write_file(root / 'xray.exe', b'xray-bin'),
            'old_setup': _write_file(root / 'rosetun-old-setup.exe', b'old-installer'),
            'new_setup': _write_file(root / 'rosetun-new-setup.exe', b'new-installer'),
        }
        stand_toml = root / 'stand.toml'
        stand_toml.write_text(
            '\n'.join([
                f'state_root = "{(root / "stand-runs").as_posix()}"',
                f'win_bin = "{win_bin.as_posix()}"',
                f'sing_box_win = "{(root / "sing-box.exe").as_posix()}"',
                f'xray_win = "{(root / "xray.exe").as_posix()}"',
                f'upgrade_old_setup = "{(root / "rosetun-old-setup.exe").as_posix()}"',
                f'upgrade_new_setup = "{(root / "rosetun-new-setup.exe").as_posix()}"',
                f'windows_image_descriptor = "{(root / "win-image" / "image.json").as_posix()}"',
                f'ovmf_bios = "{(root / "ovmf" / "OVMF_CODE.fd").as_posix()}"',
                f'linux_l3_content = "{(root / "l3-content").as_posix()}"',
                f'linux_l4_content = "{(root / "l4-content").as_posix()}"',
                f'linux_l5_content = "{(root / "l5-content").as_posix()}"',
                f'linux_proxy_content = "{(root / "proxy-content").as_posix()}"',
                f'linux_source = "{(root / "rosetun-src").as_posix()}"',
                '',
                '[lab]',
                f'ca_certificate = "{(root / "pki" / "rosetun-lab-ca.crt").as_posix()}"',
                f'https_cert_sha256 = "{HEX_A}"',
                f'doh_cert_sha256 = "{HEX_B}"',
                f'sing_box_sha256 = "{HEX_C}"',
                f'ca_sha256 = "{HEX_D}"',
                f'xray_sha256 = "{HEX_E}"',
                f'proto_cert_sha256 = "{HEX_F}"',
                f'twohop_cert_sha256 = "{HEX_A}"',
                f'twohop_untrusted_cert_sha256 = "{HEX_B}"',
                '',
                '[images.linux]',
                'identifier = "test-v6d"',
                'stand_id = "qga-linux-5b"',
                'path = "/srv/images/test-v6d.qcow2"',
                'size_bytes = 1',
                f'sha256 = "{HEX_A}"',
                '',
                '[images.lab_v5m]',
                'identifier = "lab-v5m"',
                'path = "/srv/images/lab-v5m.qcow2"',
                'size_bytes = 1',
                f'sha256 = "{HEX_B}"',
                '',
                '[images.lab_v5n]',
                'identifier = "lab-v5n"',
                'path = "/srv/images/lab-v5n.qcow2"',
                'size_bytes = 1',
                f'sha256 = "{HEX_C}"',
                '',
                '[images.lab_v5o]',
                'identifier = "lab-v5o"',
                'path = "/srv/images/lab-v5o.qcow2"',
                'size_bytes = 1',
                f'sha256 = "{HEX_D}"',
                '',
                '[macos]',
                f'osx_kvm_dir = "{(root / "osx-kvm").as_posix()}"',
                'ssh_user = "testuser"',
                'ssh_port = 2222',
                'control_ip = "203.0.113.10"',
                'doh_ip = "203.0.113.53"',
            ]) + '\n',
            encoding='utf-8',
        )
        return stand_toml, hashes

    def test_all_linux_suites_render_valid_execution_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stand_toml, _ = self._build_stand_toml(Path(tmp))
            for suite in ('linux-l3', 'linux-l4', 'linux-l5', 'linux-proxy'):
                with self.subTest(suite=suite):
                    loaded = stand.load_execution(stand_toml, suite)
                    validated = execution.validate(loaded)
                    self.assertEqual(validated['suite'], suite)
                    if suite == 'linux-l4':
                        self.assertEqual(validated['timeouts']['job'], 600)
                        self.assertEqual(validated['deadlines']['execution'], 2460)
                    else:
                        self.assertEqual(validated['timeouts']['job'], 900)
                        self.assertEqual(validated['deadlines']['execution'], 1080)
                    self.assertEqual('sing_box_sha256' in validated['l3'], suite != 'linux-l5')

    def test_all_windows_suites_render_valid_execution_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stand_toml, hashes = self._build_stand_toml(Path(tmp))
            windows_suites = (
                'windows-list',
                'windows-proxy',
                'windows-failure',
                'windows-lockdown',
                'windows-lan',
                'windows-upgrade',
                'windows-protocols',
                'windows-twohop',
            )
            with patch.object(windows_list_lab, 'SING_BOX_SHA256', hashes['sing_box']):
                for suite in windows_suites:
                    with self.subTest(suite=suite):
                        loaded = stand.load_execution(stand_toml, suite)
                        validated = windows_smoke.validate(loaded)
                        self.assertEqual(validated['suite'], suite)
                        if suite == 'windows-upgrade':
                            self.assertEqual(validated['upgrade']['old_setup_sha256'], hashes['old_setup'])
                            self.assertEqual(validated['upgrade']['new_setup_sha256'], hashes['new_setup'])
                        elif suite == 'windows-protocols':
                            self.assertEqual(validated['protocols']['xray_sha256'], hashes['xray'])
                            self.assertEqual(validated['lab']['proto_cert_sha256'], HEX_F)
                        elif suite == 'windows-twohop':
                            self.assertEqual(validated['twohop']['xray_sha256'], hashes['xray'])
                            self.assertEqual(validated['lab']['twohop_cert_sha256'], HEX_A)
                            self.assertEqual(validated['lab']['twohop_untrusted_cert_sha256'], HEX_B)
                        elif suite == 'windows-lan':
                            self.assertEqual(validated['lan']['long_session_seconds'], 600)

    def test_lockdown_case_controls_power_cut_repeats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stand_toml, hashes = self._build_stand_toml(Path(tmp))
            with patch.object(windows_list_lab, 'SING_BOX_SHA256', hashes['sing_box']):
                core = windows_smoke.validate(stand.load_execution(stand_toml, 'windows-lockdown', case='core'))
                full = windows_smoke.validate(stand.load_execution(stand_toml, 'windows-lockdown', case='full'))
                self.assertEqual(core['lockdown']['power_cut_repeats'], 0)
                self.assertEqual(full['lockdown']['power_cut_repeats'], 3)

    def test_qualification_steps_match_release_gate_required_sets(self) -> None:
        steps = stand.qualification_steps(platform='all', windows_runs=3)
        planned = {
            (f'{suite}-{case}' if case else suite): count
            for suite, case, count in steps
        }
        self.assertEqual(release_gate.REQUIRED_SETS, planned)

    def test_qualification_dry_run_validates_all_twenty_sets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stand_toml, _ = self._build_stand_toml(root)
            stand_cfg = tomllib.loads(stand_toml.read_text(encoding='utf-8'))
            calls: list[list[str]] = []

            def fake_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, '', '')

            code = stand.run_qualification(stand_cfg, root, dry_run=True, runner=fake_runner)
            self.assertEqual(0, code)
            self.assertEqual(len(release_gate.REQUIRED_SETS), len(calls))
            self.assertTrue(all('--dry-run' in cmd for cmd in calls))

    def test_qualification_runs_archives_builds_evidence_and_runs_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stand_toml, _ = self._build_stand_toml(root)
            stand_cfg = tomllib.loads(stand_toml.read_text(encoding='utf-8'))
            out_dir = root / 'evidence-out'
            qual_state = root / 'qual-state'
            calls: list[list[str]] = []
            run_counter = 0

            def fake_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                nonlocal run_counter
                calls.append(list(cmd))
                if 'run' in cmd:
                    run_counter += 1
                    token = f'run-{run_counter:03d}'
                    (qual_state / 'runs' / f'{token}-lab').mkdir(parents=True, exist_ok=True)
                    (qual_state / 'runs' / f'{token}-test').mkdir(parents=True, exist_ok=True)
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({'run_id': token}), '')
                if any('sonoma_stand.py' in arg for arg in cmd):
                    run_counter += 1
                    token = f'run-{run_counter:03d}'
                    (qual_state / 'runs' / token).mkdir(parents=True, exist_ok=True)
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({'run_id': token}), '')
                return subprocess.CompletedProcess(cmd, 0, '', '')

            with patch.object(stand, 'evidence_problems', return_value=[]):
                code = stand.run_qualification(
                    stand_cfg,
                    root,
                    platform='all',
                    windows_runs=3,
                    out_dir=out_dir,
                    state_dir=qual_state,
                    stand_path=stand_toml,
                    expected_commit='a' * 40,
                    runner=fake_runner,
                )
            self.assertEqual(0, code)
            run_calls = [c for c in calls if 'run' in c]
            macos_calls = [c for c in calls if any('sonoma_stand.py' in arg for arg in c)]
            recover_calls = [c for c in calls if 'recover' in c]
            evidence_calls = [c for c in calls if 'evidence' in c]
            gate_calls = [c for c in calls if 'gate' in c]
            self.assertEqual(4 + 16 * 3, len(run_calls))
            self.assertEqual(2, len(macos_calls))
            self.assertEqual((4 + 16 * 3) * 2 + 2, len(recover_calls))
            self.assertEqual(1, len(evidence_calls))
            self.assertIn('--include-archive', evidence_calls[0])
            self.assertEqual(1, len(gate_calls))
            self.assertIn('--allow-unsigned', gate_calls[0])
            self.assertIn('a' * 40, gate_calls[0])

    def test_qualification_stops_immediately_on_first_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stand_toml, _ = self._build_stand_toml(root)
            stand_cfg = tomllib.loads(stand_toml.read_text(encoding='utf-8'))
            calls: list[list[str]] = []

            def fake_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 1, '{"exit_code": 1}', '')

            with patch.object(stand, 'evidence_problems', return_value=[]):
                code = stand.run_qualification(stand_cfg, root, out_dir=root / 'out', runner=fake_runner)
            self.assertEqual(1, code)
            self.assertEqual(1, len(calls))
            with patch.object(stand, 'evidence_problems', return_value=['stale']):
                code = stand.run_qualification(stand_cfg, root, out_dir=root / 'out', runner=fake_runner)
            self.assertEqual(2, code)
            self.assertEqual(1, len(calls))

    def test_evidence_problems_name_every_stale_or_unpinned_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stand_toml, hashes = self._build_stand_toml(root)
            cfg = tomllib.loads(stand_toml.read_text(encoding='utf-8'))
            with patch.object(linux_l2, 'source_identity', return_value=SOURCE):
                found = stand.evidence_problems(cfg, root)
                self.assertEqual(
                    [f'{suite} artifacts were not built from this commit' for suite in
                     ('linux-l3', 'linux-l4', 'linux-l5')]
                    + [f'rosetun-old.deb is not the published package of {artifacts.PREVIOUS_VERSION}',
                       'linux-proxy artifacts were not built from this commit']
                    + [f'{name} was not built from this commit' for name in
                       ('rosetun.exe', 'rosetun-helper.exe', 'desktop_proxy.exe', 'rosetun-new-setup.exe')]
                    + [f'upgrade_old_setup is not the published package of {artifacts.PREVIOUS_VERSION}',
                       'macOS suites count only with --build, which tests the binaries of this commit'], found)
                for name in ('l3', 'l4', 'l5', 'proxy'):
                    _write_file(root / f'{name}-content/artifacts/provenance.json', json.dumps(SOURCE).encode())
                old_deb = _write_file(root / 'l5-content/artifacts/rosetun-old.deb', b'published')
                for name in ('win-bin/rosetun.exe', 'win-bin/rosetun-helper.exe', 'win-bin/desktop_proxy.exe',
                             'rosetun-new-setup.exe'):
                    artifacts.write_record(root / name, SOURCE)
                with (patch.object(artifacts, 'PREVIOUS_DEB_SHA256', old_deb),
                      patch.object(artifacts, 'PREVIOUS_SETUP_SHA256', hashes['old_setup'])):
                    self.assertEqual([], stand.evidence_problems(cfg, root, build=True))
                    # A file replaced after its record was written is no longer vouched for.
                    (root / 'win-bin/rosetun.exe').write_bytes(b'replaced')
                    self.assertEqual(['rosetun.exe was not built from this commit'],
                                     stand.evidence_problems(cfg, root, build=True))

    def test_l5_build_stages_only_what_the_package_build_made(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            content = root / 'l5-content'
            _write_file(content / 'artifacts/rosetun-new.deb', b'stale')
            for name in linux_l2.profile_of('l5').sources:
                _write_file(root / 'tools/vm/linux' / name, b'#!/bin/sh\r\n')
            cfg: dict[str, Any] = {'linux_l5_content': str(content)}
            with self.assertRaises(SystemExit):
                stand._sync_linux_stage('linux-l5', cfg, root, root / 'release')
            with self.assertRaises(SystemExit):
                stand.build_and_stage('linux-l5', cfg, root)
            self.assertFalse((content / 'artifacts/provenance.json').exists())
            cfg['upgrade_old_deb'] = '/packages/old.deb'

            def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                self.assertEqual(['--deb', '/packages/old.deb'], cmd[2:4])
                for name in ('rosetun-old.deb', 'rosetun-new.deb', 'provenance.json'):
                    _write_file(Path(cmd[4]) / name, b'built ' + name.encode())
                return subprocess.CompletedProcess(cmd, 0, '', '')

            with (patch.object(linux_l2, 'source_identity', return_value=SOURCE),
                  patch.object(stand.subprocess, 'run', side_effect=fake_run)):
                stand.build_and_stage('linux-l5', cfg, root)
            self.assertEqual(b'built rosetun-new.deb', (content / 'artifacts/rosetun-new.deb').read_bytes())
            self.assertEqual(b'#!/bin/sh\n', (content / 'guest/run-l5.sh').read_bytes())
            self.assertEqual(str(root), cfg['linux_source'])

    def test_a_checkout_that_changes_during_a_build_stages_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_file(root / 'Cargo.toml', b'[workspace.package]\nversion = "9.9.9"\n')
            _write_file(root / 'target/installer/rosetun-9.9.9-setup.exe', b'setup')
            destination = root / 'stand/new-setup.exe'
            with (patch.object(stand.shutil, 'which', return_value='pwsh.exe'),
                  patch.object(stand.subprocess, 'run')):
                with patch.object(linux_l2, 'source_identity', side_effect=[SOURCE, dict(SOURCE, source_dirty=True)]):
                    with self.assertRaises(SystemExit):
                        stand.build_windows_setup(root, destination)
                self.assertFalse(destination.exists())
                with patch.object(linux_l2, 'source_identity', return_value=SOURCE):
                    stand.build_windows_setup(root, destination)
            self.assertEqual(SOURCE, artifacts.recorded_source(destination, stand.sha256_file(destination)))

    def test_qualification_dry_run_reports_all_missing_stand_keys_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stand_toml, _ = self._build_stand_toml(root)
            stand_cfg = tomllib.loads(stand_toml.read_text(encoding='utf-8'))
            del stand_cfg['linux_l5_content']
            del stand_cfg['upgrade_old_setup']
            calls: list[list[str]] = []

            def fake_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, '', '')

            code = stand.run_qualification(stand_cfg, root, dry_run=True, runner=fake_runner)
            self.assertEqual(2, code)
            self.assertEqual(len(release_gate.REQUIRED_SETS) - 2, len(calls))

    def test_prepare_stand_discovers_all_stage_12_artifacts_and_preserves_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                'runs',
                'artifacts/windows',
                'artifacts/linux-l3',
                'artifacts/linux-l4',
                'artifacts/linux-l5',
                'artifacts/linux-proxy',
                'artifacts/linux-source',
            ):
                (root / rel).mkdir(parents=True, exist_ok=True)
            for rel, payload in (
                ('artifacts/sing-box.exe', b'sb-win'),
                ('artifacts/sing-box', b'sb-linux'),
                ('artifacts/xray.exe', b'xray-win'),
                ('artifacts/xray', b'xray-linux'),
                ('artifacts/upgrade-old-setup.exe', b'old-setup'),
                ('artifacts/upgrade-new-setup.exe', b'new-setup'),
                ('images/windows/image.json', b'{}'),
                ('images/ovmf/OVMF_CODE.fd', b'ovmf'),
                ('images/linux.qcow2', b'linux-img'),
                ('images/lab-v5m.qcow2', b'lab-v5m'),
                ('images/lab-v5n.qcow2', b'lab-v5n'),
                ('images/lab-v5o.qcow2', b'lab-v5o'),
                ('lab/ca.crt', b'ca'),
                ('lab/https.crt', b'https'),
                ('lab/doh.crt', b'doh'),
                ('lab/proto.crt', b'proto'),
                ('lab/twohop.crt', b'twohop'),
                ('lab/twohop-untrusted.crt', b'twohop-bad'),
            ):
                _write_file(root / rel, payload)
            (root / 'images/linux.stand-id').write_text('qga-linux-5b\n', encoding='utf-8')

            generated = prepare_stand.generate(root, {'macos': {'ssh_port': 2222}})
            self.assertIn('linux_l4_content', generated)
            self.assertIn('linux_l5_content', generated)
            self.assertIn('xray_win', generated)
            self.assertIn('upgrade_old_setup', generated)
            self.assertIn('upgrade_new_setup', generated)
            self.assertIn('lab_v5o', generated['images'])
            self.assertEqual(generated['images']['linux']['stand_id'], 'qga-linux-5b')
            self.assertIn('xray_sha256', generated['lab'])
            self.assertIn('proto_cert_sha256', generated['lab'])
            self.assertIn('twohop_cert_sha256', generated['lab'])
            self.assertIn('twohop_untrusted_cert_sha256', generated['lab'])
            self.assertEqual({'ssh_port': 2222}, generated['macos'])

    def test_extract_run_token_supports_linux_and_windows_lab_summaries(self) -> None:
        token = 'a' * 32
        self.assertEqual(
            token,
            stand._extract_run_token(json.dumps({
                'identities': {'lab_id': token, 'host_run_id': f'{token}-test', 'lab_run_id': f'{token}-lab'},
                'lab': {'lab_id': token},
            })),
        )
        self.assertEqual(
            token,
            stand._extract_run_token(json.dumps({
                'lab': {'lab_id': token},
            })),
        )
        self.assertEqual(
            token,
            stand._extract_run_token(json.dumps({
                'artifact_directories': {'test': f'/tmp/runs/{token}-test', 'lab': f'/tmp/runs/{token}-lab'},
            })),
        )

    def test_prepare_stand_build_passes_deb_flag_for_linux_l5(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checkout = root / 'checkout'
            for name in prepare_stand.profile_of('l5').sources:
                _write_file(checkout / 'tools/vm/linux' / name, b'#!/bin/sh\n')
            config: dict[str, Any] = {'lab': {'sing_box_sha256': HEX_A}}
            with self.assertRaises(ValueError):
                prepare_stand.build('linux-l5', root, dict(config))
            config['upgrade_old_deb'] = '/packages/old.deb'
            captured: list[list[Any]] = []

            def fake_run(cmd: list[Any], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                captured.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, '', '')

            with (
                patch.object(prepare_stand.subprocess, 'run', side_effect=fake_run),
                patch.object(prepare_stand, 'validate_package'),
                patch.object(prepare_stand.shutil, 'copyfile'),
            ):
                prepare_stand.build('linux-l5', root, config)

            self.assertEqual(1, len(captured))
            self.assertEqual(['--deb', '/packages/old.deb'], captured[0][2:4])

    def test_build_and_stage_builds_desktop_proxy_for_proxy_suites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            win_bin = root / 'win-bin'
            release_dir = root / 'target/release'
            examples_dir = release_dir / 'examples'
            release_dir.mkdir(parents=True)
            examples_dir.mkdir(parents=True)
            rosetun = release_dir / 'rosetun.exe'
            helper = release_dir / 'rosetun-helper.exe'
            desktop = examples_dir / 'desktop_proxy.exe'
            rosetun.write_bytes(b'rosetun')
            helper.write_bytes(b'helper')
            desktop.write_bytes(b'desktop')
            stand_cfg: dict[str, Any] = {'win_bin': str(win_bin)}
            captured: list[list[str]] = []

            def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                captured.append(list(cmd))
                if 'desktop_proxy' in cmd:
                    out = json.dumps({
                        'reason': 'compiler-artifact',
                        'executable': 'D:/repo/target/release/examples/desktop_proxy.exe',
                        'target': {'kind': ['example'], 'name': 'desktop_proxy'},
                    }) + '\n'
                else:
                    out = '\n'.join(
                        json.dumps({
                            'reason': 'compiler-artifact',
                            'executable': f'D:/repo/target/release/{name}.exe',
                            'target': {'kind': ['bin'], 'name': name},
                        })
                        for name in ('rosetun', 'rosetun-helper')
                    ) + '\n'
                return subprocess.CompletedProcess(cmd, 0, out, '')

            with (
                patch.object(stand.shutil, 'which', return_value='cargo.exe'),
                patch.object(stand.subprocess, 'run', side_effect=fake_run),
                patch.object(linux_l2, 'source_identity', return_value=SOURCE),
            ):
                stand.build_and_stage('windows-proxy', stand_cfg, root)

            self.assertEqual(2, len(captured))
            self.assertIn('desktop_proxy', captured[1])
            self.assertEqual(b'desktop', (win_bin / 'desktop_proxy.exe').read_bytes())
            for name in ('rosetun.exe', 'rosetun-helper.exe', 'desktop_proxy.exe'):
                self.assertEqual(SOURCE, artifacts.recorded_source(win_bin / name, stand.sha256_file(win_bin / name)))


if __name__ == '__main__':
    unittest.main()
