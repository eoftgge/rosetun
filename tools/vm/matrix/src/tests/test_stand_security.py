"""Offline checks for the stand launchers and the Sonoma lab."""

import contextlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools.vm import stand
from tools.vm.matrix import linux_l2
from tools.vm.macos import lab_proxy, sonoma_stand as mac


class StandSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / 'stand.toml'
        self.config.write_text(f"state_root = '{self.root / 'state'}'\n", encoding='utf-8')
        self.cfg = mac.load_macos_config({'macos': {
            'osx_kvm_dir': str(self.root), 'known_hosts': str(self.root / 'known_hosts'),
            'control_ip': '192.0.2.1', 'ssh_user': 'testuser',
        }})
        self.cfg.known_hosts.touch()

    def test_preview_never_builds(self) -> None:
        with patch.object(stand, 'build_and_stage') as build, patch.object(stand, 'render_config', return_value=''), \
                patch.object(stand.subprocess, 'run', return_value=Mock(returncode=0)) as run:
            for mode in ('--dry-run', '--print-config'):
                self.assertEqual(stand.main(['windows-list', '--stand', str(self.config), mode, '--build']), 0)
            build.assert_not_called()
            self.assertIn('--dry-run', run.call_args.args[0])
            run.assert_called_once()
            self.assertFalse((self.root / 'state').exists())

    def test_unsupported_modes_do_not_launch(self) -> None:
        with patch.object(stand.subprocess, 'run') as run, contextlib.redirect_stderr(io.StringIO()):
            for suite in ('macos-pf', 'macos-tunnel', 'qualify'):
                for option in ('--print-config', '--recover'):
                    with self.assertRaises(SystemExit) as error:
                        stand.main([suite, '--stand', str(self.config), option])
                    self.assertEqual(error.exception.code, 2)
            run.assert_not_called()

    def test_windows_build_requires_cargo_and_both_reported_outputs(self) -> None:
        release = self.root / 'target' / 'release'
        release.mkdir(parents=True)
        output = self.root / 'bin'
        config = {'win_bin': str(output)}
        records = []
        for name in ('rosetun', 'rosetun-helper'):
            path = release / (name + '.exe')
            path.touch()
            records.append(json.dumps(dict(reason='compiler-artifact', executable=str(path),
                                           target=dict(name=name, kind=['bin']))))
        source = {'source_sha': 'a' * 40, 'source_dirty': False, 'source_dirty_digest': '0' * 64}
        identity = patch.object(linux_l2, 'source_identity', return_value=source)
        identity.start()
        self.addCleanup(identity.stop)
        with patch.object(stand.shutil, 'which', return_value=None), self.assertRaises(SystemExit):
            stand.build_and_stage('windows-list', config, self.root)
        with patch.object(stand.shutil, 'which', return_value='cargo.exe'), patch.object(stand.subprocess, 'run') as run:
            run.return_value.stdout = records[0]
            with self.assertRaises(SystemExit):
                stand.build_and_stage('windows-list', config, self.root)
            self.assertFalse(output.exists())
            run.return_value.stdout = '\n'.join(records)
            stand.build_and_stage('windows-list', config, self.root)
            self.assertEqual({'rosetun.exe', 'rosetun.exe.provenance.json', 'rosetun-helper.exe',
                              'rosetun-helper.exe.provenance.json'}, {path.name for path in output.iterdir()})

    def test_running_preview_and_host_key(self) -> None:
        args = mac.ssh_base_args(self.cfg)
        self.assertIn('StrictHostKeyChecking=yes', args)
        self.assertIn(f'UserKnownHostsFile="{self.cfg.known_hosts.as_posix()}"', args)
        with patch.object(mac, 'subprocess') as processes, patch.object(mac.ipaddress, 'IPv4Address') as ip:
            ip.return_value.is_multicast = False
            self.assertEqual(mac.run_suite(self.cfg, connect_running=True, dry_run=True, build=True), 0)
            self.cfg.known_hosts.unlink()
            with self.assertRaises(ValueError):
                mac.run_suite(self.cfg, connect_running=True)
            self.assertFalse(processes.mock_calls)

    def test_guest_cleanup_and_untrusted_directory(self) -> None:
        with patch.object(mac.subprocess, 'run') as run:
            run.return_value.stdout = '/private/var/tmp/rosetun.abcdefghijkl'
            with self.assertRaises(RuntimeError), mac.guest_workspace(self.cfg, mac.GUEST_SCRIPT, False):
                raise RuntimeError('interrupted')
            self.assertTrue(run.call_args.args[0][-1].endswith('rm -rf ' + run.return_value.stdout))
            run.reset_mock()
            run.return_value.stdout = '/private/var/tmp/rosetun.abcdefghijkl/..'
            with self.assertRaises(ValueError), mac.guest_workspace(self.cfg, mac.GUEST_SCRIPT, False):
                self.fail('accepted unsafe directory')
            run.assert_called_once()

    def test_proxy_policy(self) -> None:
        with self.assertRaises(ValueError):
            lab_proxy.LabSocks5Server('127.0.0.1')
        for host, port, allowed in [('127.0.0.1', 443, False), ('192.0.2.1', 80, False),
                                    ('192.0.2.1', 443, True), ('198.51.100.10', 18080, False)]:
            with self.subTest(host=host, port=port), patch.object(socket, 'create_connection') as connect, \
                    patch.object(lab_proxy, '_relay'):
                conn = Mock()
                conn.recv.side_effect = [bytes([5, 1]), bytes([0]), bytes([5, 1, 0, 1]),
                                         socket.inet_aton(host), port.to_bytes(2, 'big'), b'GET / HTTP/1.0\r\n\r\n']
                lab_proxy._handle_client(conn, '192.0.2.1')
                self.assertEqual(connect.called, allowed)
                if host == lab_proxy.SENTINEL_HOST:
                    conn.sendall.assert_called_with(lab_proxy.SENTINEL_HTTP_RESPONSE)
                elif not allowed:
                    self.assertEqual(conn.sendall.call_args.args[0][1], 2)

    def test_control_distinguishes_unavailable_service_from_block(self) -> None:
        bash = 'bash'
        if os.name == 'nt':
            git_bash = Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/bin/bash.exe'
            if not git_bash.is_file():
                self.skipTest('requires Git Bash on Windows')
            bash = str(git_bash)
        (self.root / 'control').write_text('http://192.0.2.1/', encoding='ascii')
        probe = mac.GUEST_SCRIPT.with_name('probe.sh')
        script = """
            set -euo pipefail
            WORK_DIR=$1
            . "$2"
            fail() { exit 1; }
            probe_http() { printf '%s' "$mock_peer"; return "$status"; }
            mock_peer=$3
            status=$4
            "$5" test
        """
        for check, peer, status, expected in [
            ('require_control', '192.0.2.1', 0, 0),
            ('require_control', '', 28, 2),
            ('assert_blocked', '192.0.2.1', 28, 1),
            ('assert_blocked', '', 28, 0),
            ('assert_blocked', '', 2, 2),
        ]:
            with self.subTest(check=check, peer=peer, status=status):
                result = subprocess.run([bash, '-c', script, 'probe', self.root.as_posix(), probe.as_posix(),
                                         peer, str(status), check],
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)
