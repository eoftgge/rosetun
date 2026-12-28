"""Unit tests for tools/vm/macos/sonoma_stand.py."""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

MACOS_DIR = Path(__file__).resolve().parents[1]
if str(MACOS_DIR) not in sys.path:
    sys.path.insert(0, str(MACOS_DIR))

import sonoma_stand


class SonomaStandTests(unittest.TestCase):
    def _make_stand(self, root: Path) -> dict:
        osx = root / 'OSX-KVM'
        (osx / 'OpenCore').mkdir(parents=True)
        for rel in (
            'mac_hdd_ng.img',
            'OpenCore/OpenCore.qcow2',
            'OVMF_CODE_4M.fd',
            'OVMF_VARS-1920x1080.fd',
        ):
            (osx / rel).write_bytes(b'stub')
        return {
            'macos': {
                'osx_kvm_dir': str(osx),
                'ssh_user': 'testuser',
                'ssh_port': 2222,
                'memory_mib': 4096,
                'vcpus': 4,
            }
        }

    def test_loads_defaults_from_osx_kvm_dir_and_validates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = sonoma_stand.load_macos_config(self._make_stand(Path(tmp)))
            sonoma_stand.validate_paths(cfg)
            self.assertEqual(cfg.hdd_image.name, 'mac_hdd_ng.img')
            self.assertEqual(cfg.opencore_image.name, 'OpenCore.qcow2')
            self.assertEqual(cfg.ssh_port, 2222)

    def test_missing_macos_section_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            sonoma_stand.load_macos_config({})

    def test_builds_cow_overlay_and_headless_qemu_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = sonoma_stand.load_macos_config(self._make_stand(root))
            overlay = root / 'overlay.qcow2'
            vars_copy = root / 'OVMF_VARS.fd'

            ov_cmd = sonoma_stand.build_overlay_command(cfg, overlay)
            self.assertEqual(ov_cmd[:6], ['/usr/bin/qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2'])
            self.assertIn(str(cfg.hdd_image), ov_cmd)
            self.assertEqual(ov_cmd[-1], str(overlay))

            q_cmd = sonoma_stand.build_qemu_command(cfg, overlay, vars_copy, headless=True)
            self.assertIn('-enable-kvm', q_cmd)
            self.assertIn('q35', q_cmd)
            self.assertIn('user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22', q_cmd)
            self.assertIn(f'id=MacHDD,if=none,format=qcow2,file={overlay}', q_cmd)
            self.assertIn(f'if=pflash,format=raw,file={vars_copy}', q_cmd)
            self.assertIn('-display', q_cmd)
            self.assertIn('none', q_cmd)

    def test_guest_scripts_exist(self) -> None:
        self.assertTrue(sonoma_stand.GUEST_SCRIPT.is_file())
        self.assertTrue(sonoma_stand.TUNNEL_SCRIPT.is_file())
        for script in (sonoma_stand.GUEST_SCRIPT, sonoma_stand.TUNNEL_SCRIPT):
            text = script.read_text(encoding='utf-8')
            self.assertNotRegex(text, r"printf\s+['\"]-")

    def test_wait_for_ssh_retries_boot_keys_until_ssh_is_ready(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stand = self._make_stand(Path(tmp))
            stand['macos']['known_hosts'] = str(Path(tmp) / 'known_hosts')
            stand['macos']['boot_keys'] = ['ret']
            stand['macos']['boot_keys_delay_seconds'] = 20
            stand['macos']['boot_timeout_seconds'] = 120
            cfg = sonoma_stand.load_macos_config(stand)

            class FakeProc:
                def poll(self) -> None:
                    return None

            clock = [0.0]

            def monotonic() -> float:
                return clock[0]

            def sleep(seconds: float) -> None:
                clock[0] += seconds

            attempts = 0

            def fake_ssh(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
                nonlocal attempts
                attempts += 1
                rc = 0 if clock[0] >= 45.0 else 255
                return subprocess.CompletedProcess('ssh', rc, '', 'refused' if rc else '')

            sent_at: list[float] = []

            def fake_send(sock: Path, keys: tuple[str, ...]) -> None:
                self.assertEqual(keys, ('ret',))
                sent_at.append(clock[0])

            with (
                patch.object(sonoma_stand.time, 'monotonic', side_effect=monotonic),
                patch.object(sonoma_stand.time, 'sleep', side_effect=sleep),
                patch.object(sonoma_stand.subprocess, 'run', side_effect=fake_ssh),
                patch.object(sonoma_stand, 'send_monitor_keys', side_effect=fake_send),
            ):
                sonoma_stand.wait_for_ssh(cfg, FakeProc(), monitor_socket=Path(tmp) / 'monitor.sock')

            self.assertEqual(len(sent_at), 2)
            self.assertGreaterEqual(sent_at[0], 20.0)
            self.assertGreaterEqual(sent_at[1] - sent_at[0], 20.0)

    def test_lab_socks5_server_echoes_sentinel_and_refuses_other_targets(self) -> None:
        import ipaddress
        import socket
        import struct
        import lab_proxy

        with lab_proxy.LabSocks5Server('1.1.1.1') as proxy:
            # Sentinel target succeeds and returns HTTP 200 ROSETUN-TUNNEL-OK.
            with socket.create_connection((proxy.host, proxy.port), timeout=5) as sock:
                sock.sendall(b'\x05\x01\x00')
                self.assertEqual(sock.recv(2), b'\x05\x00')
                ip_bytes = ipaddress.IPv4Address(lab_proxy.SENTINEL_HOST).packed
                sock.sendall(b'\x05\x01\x00\x01' + ip_bytes + struct.pack('!H', lab_proxy.SENTINEL_PORT))
                reply = sock.recv(10)
                self.assertEqual(reply[:2], b'\x05\x00')
                sock.sendall(b'GET / HTTP/1.1\r\nHost: sentinel\r\n\r\n')
                response = b''
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                self.assertIn(b'200 OK', response)
                self.assertTrue(response.endswith(lab_proxy.SENTINEL_BODY))

            # Disallowed local target is refused cleanly by policy (REP=0x02).
            with socket.create_connection((proxy.host, proxy.port), timeout=5) as sock:
                sock.sendall(b'\x05\x01\x00')
                self.assertEqual(sock.recv(2), b'\x05\x00')
                ip_bytes = ipaddress.IPv4Address('127.0.0.1').packed
                sock.sendall(b'\x05\x01\x00\x01' + ip_bytes + struct.pack('!H', 1))
                reply = sock.recv(10)
                self.assertEqual(reply[:2], b'\x05\x02')

    def test_record_macos_evidence_produces_verified_packable_runs(self) -> None:
        from tools.vm.matrix import release_evidence, resources as matrix_resources

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = sonoma_stand.load_macos_config(self._make_stand(root))
            state_dir = root / 'state'
            out_dir = root / 'pack'
            source = {
                'source_sha': 'a' * 40,
                'source_dirty': False,
                'source_dirty_digest': '0' * 64,
            }
            run_ids: list[str] = []
            for suite in ('pf', 'tunnel'):
                summary = sonoma_stand.record_macos_evidence(
                    state_dir,
                    cfg,
                    suite=suite,
                    exit_code=0,
                    started_utc='2026-12-17T00:00:00+00:00',
                    finished_utc='2026-12-17T00:01:00+00:00',
                    connect_running=True,
                    reboot_check=suite == 'pf',
                    build=True,
                    install_pkg=False,
                    process_resource=sonoma_stand._process_identity(12345, '/usr/bin/python3'),
                    process_returncode=0,
                    controller_source=source,
                )
                run_id = summary['run_id']
                run_ids.append(run_id)
                run_dir = state_dir / 'runs' / run_id
                manifest = matrix_resources.read_manifest(run_dir, run_id=run_id)
                self.assertTrue(matrix_resources.completion_verified(run_dir, manifest))

            result = release_evidence.build_pack(state_dir, run_ids, out_dir)
            self.assertTrue(result['built'])
            pack_manifest = release_evidence._parse((out_dir / 'manifest.json').read_bytes())
            self.assertIn('macos-pf', pack_manifest['sets'])
            self.assertIn('macos-tunnel', pack_manifest['sets'])
            for set_name in ('macos-pf', 'macos-tunnel'):
                entry = pack_manifest['sets'][set_name]
                self.assertEqual(entry['run_count'], 1)
                self.assertTrue(entry['all_exit_zero'])
                self.assertTrue(entry['all_windows_as_expected'])
                self.assertTrue(entry['all_findings_empty'])
                self.assertTrue(entry['all_unproven_empty'])

    def test_a_macos_run_without_a_build_or_a_reboot_is_no_evidence(self) -> None:
        from tools.vm.matrix import release_evidence

        source = {'source_sha': 'a' * 40, 'source_dirty': False, 'source_dirty_digest': '0' * 64}
        for suite, build, reboot, reason in (('tunnel', False, False, 'artifacts-not-from-source'),
                                             ('pf', False, True, 'artifacts-not-from-source'),
                                             ('pf', True, False, 'reboot-not-checked')):
            with self.subTest(suite=suite, build=build, reboot=reboot), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                summary = sonoma_stand.record_macos_evidence(
                    root / 'state', sonoma_stand.load_macos_config(self._make_stand(root)), suite=suite, exit_code=0,
                    started_utc='2026-12-17T00:00:00+00:00', finished_utc='2026-12-17T00:01:00+00:00',
                    connect_running=False, reboot_check=reboot, build=build, install_pkg=not build,
                    process_resource=sonoma_stand._process_identity(12345, '/usr/bin/python3'),
                    process_returncode=0, controller_source=source)
                with self.assertRaises(release_evidence.EvidenceRefused) as caught:
                    release_evidence.build_pack(root / 'state', [summary['run_id']], root / 'pack')
                self.assertEqual(reason, caught.exception.reason)

    def test_the_pf_suite_reboots_a_running_mac_too(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = sonoma_stand.load_macos_config(self._make_stand(Path(tmp)))
            phases: list[str] = []

            def checks(*args: object, phase: str, **kwargs: object) -> int:
                phases.append(phase)
                return 255 if phase == 'pre-reboot' else 0

            with (patch.object(sonoma_stand, 'guest_workspace'), patch.object(sonoma_stand, 'wait_for_ssh') as up,
                  patch.object(sonoma_stand, 'wait_for_ssh_down') as down,
                  patch.object(sonoma_stand, 'run_guest_checks', side_effect=checks)):
                self.assertEqual(0, sonoma_stand.run_pf_checks(cfg, None, reboot_check=True, install_pkg=False))
                self.assertEqual(['pre-reboot', 'post-reboot'], phases)
                self.assertEqual((1, 1), (down.call_count, up.call_count))
                phases.clear()
                self.assertEqual(0, sonoma_stand.run_pf_checks(cfg, None, reboot_check=False, install_pkg=False))
                self.assertEqual(['all'], phases)

    @unittest.skipUnless(sys.platform == 'linux', 'needs /proc and Unix sockets')
    def test_failure_diagnostics_record_the_machine_and_a_silent_monitor(self) -> None:
        def serve(listener: socket.socket, silent_from: str | None) -> None:
            connection, _ = listener.accept()
            with connection:
                connection.sendall(b"QEMU 10.0 monitor - type 'help' for more information\r\n(qemu) ")
                for raw in connection.makefile('rb'):
                    command = raw.decode().strip()
                    if silent_from is not None and command.startswith(silent_from):
                        return
                    # Like the real monitor: the command is echoed with cursor codes, piece by piece.
                    connection.sendall(b'i\x1b[K\x1b[Di' + command[1:].encode() + b'\x1b[K\r\n')
                    connection.sendall(b'answer (qemu) to ' + command.encode() + b'\r\n(qemu) ')

        for silent_from in (None, 'info block'):
            with self.subTest(silent_from=silent_from), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp) / 'work'
                work.mkdir()
                (work / 'qemu.log').write_text('qemu said this\n', encoding='utf-8')
                stand = self._make_stand(Path(tmp))
                stand['macos']['known_hosts'] = str(Path(tmp) / 'known_hosts')
                cfg = sonoma_stand.load_macos_config(stand)
                proc = subprocess.Popen(['sleep', '60'])
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                        listener.bind(str(work / 'monitor.sock'))
                        listener.listen(1)
                        thread = threading.Thread(target=serve, args=(listener, silent_from), daemon=True)
                        thread.start()
                        with patch.object(sonoma_stand.subprocess, 'run', side_effect=subprocess.TimeoutExpired('ssh', 20)):
                            saved = sonoma_stand.save_failure_diagnostics(
                                cfg, proc, work, work / 'monitor.sock', RuntimeError('build failed'))
                        thread.join(5)
                finally:
                    proc.kill()
                    proc.wait()
                self.addCleanup(shutil.rmtree, saved)
                report = (saved / 'report.txt').read_text(encoding='utf-8')
                self.assertIn('RuntimeError: build failed', report)
                self.assertIn(f'{proc.pid} sleep', report)
                self.assertIn('== monitor: info status\nanswer (qemu) to info status\n', report)
                self.assertIn('not available: TimeoutExpired', report)
                self.assertIn('qemu said this', report)
                self.assertEqual(silent_from is None, 'filter-dump' in report)
                self.assertEqual(silent_from is not None, 'monitor stopped answering' in report)

    @unittest.skipUnless(os.name == 'posix', 'the stand runs on Linux')
    def test_a_failed_build_saves_diagnostics_and_keeps_its_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stand = self._make_stand(Path(tmp))
            known = Path(tmp) / 'known_hosts'
            known.write_text('', encoding='utf-8')
            # Only validated here; nothing connects. The stand wants a public address.
            stand['macos'].update(known_hosts=str(known), control_ip='1.1.1.1', qemu_executable='/bin/sleep')
            cfg = sonoma_stand.load_macos_config(stand)
            with (patch.object(sonoma_stand, 'validate_paths'),
                  patch.object(sonoma_stand, 'build_overlay_command', return_value=['true']),
                  patch.object(sonoma_stand, 'build_qemu_command', return_value=['sleep', '60']),
                  patch.object(sonoma_stand, 'wait_for_ssh'),
                  patch.object(sonoma_stand, 'sync_and_build_in_guest', side_effect=RuntimeError('build failed')),
                  patch.object(sonoma_stand, 'save_failure_diagnostics', side_effect=OSError('no space')) as save):
                with self.assertRaisesRegex(RuntimeError, 'build failed'):
                    sonoma_stand.run_suite(cfg, suite='pf', build=True)
            save.assert_called_once()

    def test_retiring_the_installed_rosetun_survives_a_cut_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stand = self._make_stand(Path(tmp))
            stand['macos']['known_hosts'] = str(Path(tmp) / 'known_hosts')
            cfg = sonoma_stand.load_macos_config(stand)

        def answer(code: int, stderr: str = '') -> subprocess.CompletedProcess:
            return subprocess.CompletedProcess('ssh', code, '', stderr)

        for answers, calls, error in (
            ([answer(0)], 1, None),
            ([answer(255, 'Timeout, server not responding.'), subprocess.TimeoutExpired('ssh', 150), answer(0)], 3, None),
            ([answer(1, 'the installed helper service does not stop')], 1, 'helper service does not stop'),
            ([answer(255, 'refused')] * 3, 3, 'refused'),
        ):
            with (self.subTest(calls=calls, error=error),
                  patch.object(sonoma_stand.subprocess, 'run', side_effect=answers) as run):
                if error is None:
                    sonoma_stand.retire_installed_rosetun(cfg)
                else:
                    with self.assertRaisesRegex(RuntimeError, error):
                        sonoma_stand.retire_installed_rosetun(cfg)
                self.assertEqual(calls, run.call_count)

    def test_engines_come_from_the_pins_of_the_package(self) -> None:
        script = sonoma_stand.PACKAGE_SCRIPT.read_text(encoding='utf-8')
        seen = set()
        for machine in ('x86_64', 'arm64'):
            for url, sha256, _ in sonoma_stand.engine_archives(machine).values():
                self.assertRegex(sha256, r'^[0-9a-f]{64}$')
                self.assertIn(sha256, script)
                seen.add(url.rpartition('/')[2])
        self.assertEqual(4, len(seen))
        # The package script names the same files.
        for name in ('Xray-macos-64.zip', 'Xray-macos-arm64-v8a.zip', 'darwin-amd64', 'darwin-arm64'):
            self.assertIn(name, script)
            self.assertTrue(any(name in found for found in seen), name)
        with self.assertRaises(ValueError):
            sonoma_stand.engine_archives('ppc')

    def test_an_engine_is_checked_unpacked_and_cached(self) -> None:
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, 'w') as archive:
            archive.writestr('xray', b'xray program')
        tarred = io.BytesIO()
        with tarfile.open(fileobj=tarred, mode='w:gz') as archive:
            entry = tarfile.TarInfo('sb/sing-box')
            entry.size = len(b'sing-box program')
            archive.addfile(entry, io.BytesIO(b'sing-box program'))
        for url, data, member, program in (
            ('https://example.com/x.zip', packed.getvalue(), 'xray', b'xray program'),
            ('https://example.com/s.tar.gz', tarred.getvalue(), 'sb/sing-box', b'sing-box program'),
        ):
            sha256 = hashlib.sha256(data).hexdigest()
            with (self.subTest(url=url), tempfile.TemporaryDirectory() as tmp,
                  patch.object(sonoma_stand.urllib.request, 'urlopen', side_effect=lambda *a, **k: io.BytesIO(data)) as get):
                cache = Path(tmp) / 'cache'
                with self.assertRaisesRegex(RuntimeError, 'expected'):
                    sonoma_stand.fetch_engine(url, '0' * 64, member, cache)
                self.assertFalse(cache.exists())
                for _ in range(2):
                    self.assertEqual(program, sonoma_stand.fetch_engine(url, sha256, member, cache))
                self.assertEqual(2, get.call_count)

    def test_physical_mac_config_does_not_require_osx_kvm_dir(self) -> None:
        cfg = sonoma_stand.load_macos_config({
            'macos': {
                'ssh_user': 'macuser',
                'ssh_host': '192.0.2.50',
                'ssh_port': 22,
                'proxy_host': '192.0.2.10',
                'stand_id': 'macos-physical',
                'control_ip': '198.51.100.2',
                'doh_ip': '198.51.100.53',
            }
        })
        self.assertEqual(cfg.ssh_host, '192.0.2.50')
        self.assertEqual(cfg.ssh_port, 22)
        self.assertEqual(cfg.proxy_host, '192.0.2.10')
        self.assertEqual(cfg.stand_id, 'macos-physical')


if __name__ == '__main__':
    unittest.main()
