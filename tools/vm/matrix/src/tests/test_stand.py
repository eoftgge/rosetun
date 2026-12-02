"""Unit tests for the thin QEMU stand launcher (`tools/vm/stand.py`)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.vm import stand
from tools.vm.matrix import execution, windows_list_lab, windows_smoke

HEX_A = 'a' * 64
HEX_B = 'b' * 64
HEX_C = 'c' * 64
HEX_D = 'd' * 64
HEX_E = 'e' * 64
HEX_F = 'f' * 64


def _write_file(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class StandLauncherTests(unittest.TestCase):
    def _build_stand_toml(self, root: Path) -> tuple[Path, dict[str, str]]:
        win_bin = root / 'win-bin'
        hashes = {
            'rosetun': _write_file(win_bin / 'rosetun.exe', b'rosetun-bin'),
            'helper': _write_file(win_bin / 'rosetun-helper-privileged.exe', b'helper-bin'),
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


if __name__ == '__main__':
    unittest.main()
