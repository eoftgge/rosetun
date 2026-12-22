"""Unit tests for tools/vm/macos/sonoma_stand.py."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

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
