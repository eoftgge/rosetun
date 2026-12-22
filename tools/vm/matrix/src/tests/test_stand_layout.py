"""The stand directory: what each suite needs of it, the lock of its inputs, and the commands that read it."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import tomllib
from typing import Any
import unittest
from unittest.mock import Mock, patch

from tools.vm import stand, stand_layout
from tools.vm.matrix import REPOSITORY_ROOT, artifacts, execution, linux_l2, windows_list_lab, windows_smoke

SOURCE = {'source_sha': 'a' * 40, 'source_dirty': False, 'source_dirty_digest': 'b' * 64}
OTHER = dict(SOURCE, source_sha='c' * 40)
VM_SUITES = tuple(suite for suite in stand.SUITES if suite not in stand.MACOS_SUITES)
ENGINE = b'artifacts/sing-box.exe'


class LayoutTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        patcher = patch.object(linux_l2, 'source_identity', return_value=SOURCE)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fill(self, *suites: str, root: Path | None = None) -> Path:
        """A stand directory with the inputs of these suites and nothing else."""
        root = root or self.root
        for suite in suites:
            for item in stand_layout.REQUIRED[suite]:
                path = root / item.path
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'stand-one\n' if item.form == 'stand-id' else item.path.encode())
        return root

    def build(self, suite: str, root: Path, source: dict[str, Any] = SOURCE) -> None:
        config, _ = stand_layout.load(root, [], REPOSITORY_ROOT)
        for path in stand.built_files(suite, config):
            path.parent.mkdir(parents=True, exist_ok=True)
            if suite in stand.LINUX_LAB_SUITES:
                path.write_text(json.dumps(source), encoding='utf-8')
            else:
                path.write_bytes(path.name.encode())
                artifacts.write_record(path, source)

    def run_main(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = stand.main([*arguments, '--stand-dir', str(self.root)])
            except SystemExit as error:
                code = error.code if isinstance(error.code, int) else 1
                err.write(str(error.code))
        return code, out.getvalue(), err.getvalue()

    def test_every_suite_runs_on_exactly_its_own_inputs(self) -> None:
        self.assertEqual(set(stand.SUITES), set(stand_layout.REQUIRED))
        for suite in VM_SUITES:
            with self.subTest(suite=suite):
                root = self.fill(suite, root=self.root / suite)
                self.build(suite, root)
                with patch.object(windows_list_lab, 'SING_BOX_SHA256', hashlib.sha256(ENGINE).hexdigest()):
                    loaded = stand.load_execution(root, suite)
                    checked = (execution.validate(loaded) if suite in stand.LINUX_LAB_SUITES
                               else windows_smoke.validate(loaded))
                self.assertEqual(suite, checked['suite'])
                self.assertEqual(hashlib.sha256(b'lab/sing-box').hexdigest(), checked['lab']['tunnel']['sing_box_sha256'])
                if suite in stand.LINUX_LAB_SUITES:
                    self.assertEqual('stand-one', checked['stand_id'])
                    if suite != 'linux-l5':
                        self.assertEqual(hashlib.sha256(b'artifacts/sing-box').hexdigest(),
                                         checked['l3']['sing_box_sha256'])
                for path in {item.path for item in stand_layout.REQUIRED[suite]}:
                    held = (root / path).read_bytes()
                    (root / path).unlink()
                    _, problems = stand_layout.load(root, [suite], REPOSITORY_ROOT)
                    self.assertEqual([f'missing {path}'], problems[suite])
                    (root / path).write_bytes(held)

    def test_a_changed_input_stops_only_its_suites_until_it_is_accepted(self) -> None:
        self.fill('linux-l3', 'windows-lan')
        suites = ['linux-l3', 'windows-lan']
        self.assertEqual({suite: [] for suite in suites}, stand_layout.load(self.root, suites, REPOSITORY_ROOT)[1])
        image = self.root / 'images/linux.qcow2'
        old = hashlib.sha256(image.read_bytes()).hexdigest()
        image.write_bytes(b'another image')
        for _ in range(2):
            _, problems = stand_layout.load(self.root, suites, REPOSITORY_ROOT)
            self.assertIn('stand.py accept images/linux.qcow2', problems['linux-l3'][0])
            self.assertEqual([], problems['windows-lan'])
        code, _, err = self.run_main('linux-l3', '--build')
        self.assertEqual(2, code)
        self.assertIn('images/linux.qcow2', err)
        code, out, _ = self.run_main('accept', 'images/linux.qcow2')
        self.assertEqual(0, code)
        self.assertIn(f'(was {old})', out)
        config, problems = stand_layout.load(self.root, suites, REPOSITORY_ROOT)
        self.assertEqual([], problems['linux-l3'])
        self.assertEqual(hashlib.sha256(b'another image').hexdigest(), config['images']['linux']['sha256'])
        for name in ('builds/windows/rosetun.exe', '../outside', 'images/lab-v5o.qcow2'):
            self.assertEqual(2, self.run_main('accept', name)[0])

    def test_a_recorded_file_is_not_hashed_again(self) -> None:
        self.fill('linux-l3')
        stand_layout.load(self.root, ['linux-l3'], REPOSITORY_ROOT)
        with patch.object(artifacts, 'file_sha256', side_effect=AssertionError('hashed again')):
            self.assertEqual([], stand_layout.load(self.root, ['linux-l3'], REPOSITORY_ROOT)[1]['linux-l3'])

    def test_a_damaged_lock_is_refused(self) -> None:
        self.fill('linux-l3')
        (self.root / 'stand.lock').write_text('{"files": {}}', encoding='utf-8')
        self.assertEqual(2, self.run_main('check')[0])

    def test_stand_toml_replaces_files_and_brings_macos(self) -> None:
        self.fill('linux-l3')
        (self.root / 'images/linux.stand-id').unlink()
        (self.root / 'stand.toml').write_text(
            '[images.linux]\nstand_id = "other"\n[lab]\nnode_port = 9000\n[macos]\nssh_user = "testuser"\n'
            'known_hosts = "/hosts"\ncontrol_ip = "192.0.2.1"\n', encoding='utf-8')
        config, problems = stand_layout.load(self.root, stand.SUITES, REPOSITORY_ROOT)
        self.assertEqual([], problems['linux-l3'])
        self.assertEqual(('other', 'linux', 9000), (config['images']['linux']['stand_id'],
                                                    config['images']['linux']['identifier'], config['lab']['node_port']))
        self.assertEqual([], problems['macos-pf'])
        self.assertEqual(['missing [macos] doh_ip in stand.toml'], problems['macos-tunnel'])

    def test_check_tells_what_is_missing_and_what_is_built(self) -> None:
        self.fill('linux-l3', 'linux-l5')
        code, out, _ = self.run_main('check', 'linux-l3')
        self.assertEqual(0, code)
        self.assertRegex(out, r'linux-l3 +ready, needs --build')
        self.build('linux-l3', self.root)
        self.assertRegex(self.run_main('check', 'linux-l3')[1], r'linux-l3 +ready, built from this commit')
        self.assertIn('upgrade-old.deb is not the published package', self.run_main('check', 'linux-l5')[1])
        code, out, _ = self.run_main('check')
        self.assertEqual(1, code)
        self.assertRegex(out, r'windows-list +not ready, \d+ to fix: check windows-list\n')
        self.assertIn('    missing images/windows/image.json\n', self.run_main('check', 'windows-list')[1])
        self.assertEqual(2, self.run_main('check', 'linux-l9')[0])

    def test_a_run_needs_a_build_and_says_when_it_is_of_another_commit(self) -> None:
        self.fill('linux-l3')
        with patch.object(stand.subprocess, 'run', return_value=Mock(returncode=0)) as run:
            code, _, err = self.run_main('linux-l3')
            self.assertEqual((2, 0), (code, run.call_count))
            self.assertIn('--build', err)
            self.build('linux-l3', self.root, OTHER)
            code, _, err = self.run_main('linux-l3', '--dry-run')
            self.assertEqual((0, 1), (code, run.call_count))
            self.assertIn('note: linux-l3 artifacts were not built from this commit', err)

    def test_a_linux_build_stages_the_whole_content(self) -> None:
        self.fill('linux-proxy')
        config, _ = stand_layout.load(self.root, ['linux-proxy'], REPOSITORY_ROOT)
        profile = linux_l2.profile_of('proxy')

        def fake_run(cmd: list[str], **kwargs: Any) -> Mock:
            self.assertEqual('--proxy', cmd[2])
            self.assertEqual(str(self.root / 'builds/cargo-linux'), kwargs['env']['CARGO_TARGET_DIR'])
            Path(cmd[3]).mkdir()
            for name in (*profile.attested, 'provenance.json'):
                (Path(cmd[3]) / name).write_bytes(name.encode())
            return Mock(returncode=0)

        with patch.object(stand.subprocess, 'run', side_effect=fake_run):
            stand.build_and_stage('linux-proxy', config, REPOSITORY_ROOT)
        content = self.root / 'builds/linux-proxy'
        staged = {path.relative_to(content).as_posix() for path in content.rglob('*') if path.is_file()}
        generated = {'job.env', *('artifacts/' + name for name in profile.requests)}
        self.assertEqual(set(profile.payload) - generated, staged)

    def test_the_default_is_the_directory_and_then_the_old_file(self) -> None:
        home = self.root / 'home'
        home.mkdir()
        (home / 'stand.toml').write_text(f"state_root = '{(home / 'state').as_posix()}'\n", encoding='utf-8')
        with (patch.object(stand.Path, 'home', return_value=home),
              patch.object(stand_layout, 'DEFAULT_DIRECTORY', home / 'rosetun-qemu'),
              patch.object(stand.subprocess, 'run', return_value=Mock(returncode=0)) as run):
            self.assertEqual(0, stand.main(['linux-l3', '--recover']))
            self.assertEqual(str(home / 'state' / 'linux-l3'), run.call_args.args[0][-1])
            (home / 'rosetun-qemu').mkdir()
            self.assertEqual(0, stand.main(['linux-l3', '--recover']))
            self.assertEqual(str((home / 'rosetun-qemu').resolve() / 'runs' / 'linux-l3'), run.call_args.args[0][-1])


if __name__ == '__main__':
    unittest.main()
