"""Unit tests for tools/release/assemble.py."""

import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from assemble import (
    assemble_release,
    extract_evidence_archive,
    is_next_minor_prerelease,
    read_workspace_version,
    requires_release_gate,
    validate_tag_rules,
    verify_evidence_gate,
)


class ReleaseAssemblyTests(unittest.TestCase):
    def test_workspace_version_reads_stable_and_prerelease(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / 'Cargo.toml'
            manifest.write_text('[workspace.package]\nversion = "0.7.0-beta.1"\n', encoding='utf-8')
            self.assertEqual(read_workspace_version(manifest), '0.7.0-beta.1')
            manifest.write_text('[workspace.package]\nversion = "0.7.0"\n', encoding='utf-8')
            self.assertEqual(read_workspace_version(manifest), '0.7.0')
            manifest.write_text('[workspace.package]\nversion = "bad"\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                read_workspace_version(manifest)

    def test_tag_validation_enforces_branch_and_uniqueness_rules(self):
        self.assertTrue(is_next_minor_prerelease('0.6.1', '0.7.0-beta.1'))
        self.assertTrue(is_next_minor_prerelease('0.6.1', '1.0.0-alpha.1'))
        self.assertFalse(is_next_minor_prerelease('0.6.1', '0.6.2-beta.1'))
        self.assertFalse(is_next_minor_prerelease('0.6.1', '0.7.0'))

        # Stable tag on master passes.
        validate_tag_rules(
            tag='v0.7.0',
            version='0.7.0',
            on_master=True,
            on_dev=False,
            master_version='0.6.0',
            existing_tags=['v0.6.0'],
        )
        # Next-minor beta on dev passes.
        validate_tag_rules(
            tag='v0.7.0-beta.1',
            version='0.7.0-beta.1',
            on_master=False,
            on_dev=True,
            master_version='0.6.0',
            existing_tags=['v0.6.0'],
        )
        # Stable tag on dev only fails.
        with self.assertRaisesRegex(ValueError, 'master'):
            validate_tag_rules(
                tag='v0.7.0',
                version='0.7.0',
                on_master=False,
                on_dev=True,
                master_version='0.6.0',
                existing_tags=[],
            )
        # Existing tag (including draft) fails.
        with self.assertRaisesRegex(ValueError, 'already exists'):
            validate_tag_rules(
                tag='v0.7.0',
                version='0.7.0',
                on_master=True,
                on_dev=True,
                master_version='0.7.0',
                existing_tags=['v0.7.0'],
            )
        # Mismatched tag fails.
        with self.assertRaisesRegex(ValueError, 'does not match'):
            validate_tag_rules(
                tag='v0.7.1',
                version='0.7.0',
                on_master=True,
                on_dev=True,
                master_version='0.6.0',
                existing_tags=[],
            )

    def test_assemble_renames_tilde_deb_appends_hashes_and_fills_notes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / 'Cargo.toml'
            manifest.write_text('[workspace.package]\nversion = "0.7.0-beta.1"\n', encoding='utf-8')
            assets = root / 'installer'
            assets.mkdir()

            files = {
                'rosetun-0.7.0-beta.1-setup.exe': b'win-setup',
                'rosetun-0.7.0-beta.1-windows-arm64-setup.exe': b'win-arm64-setup',
                'rosetun_0.7.0~beta.1_amd64.deb': b'debian-pkg',
                'rosetun_0.7.0~beta.1_arm64.deb': b'debian-arm64-pkg',
                'rosetun-0.7.0-beta.1-linux-amd64.tar.gz': b'linux-tar',
                'rosetun-0.7.0-beta.1-linux-arm64.tar.gz': b'linux-arm64-tar',
                'rosetun-0.7.0-beta.1-macos-arm64-experimental.pkg': b'macos-pkg',
                'rosetun-0.7.0-beta.1-macos-x86_64-experimental.pkg': b'macos-x86-pkg',
                'sing-box-1.14.10-source.tar.gz': b'sing-box-src',
                'xray-26.12.22-source.tar.gz': b'xray-src',
            }
            for name, payload in files.items():
                (assets / name).write_bytes(payload)

            setup_hash = hashlib.sha256(b'win-setup').hexdigest()
            (assets / 'SHA256SUMS.txt').write_text(
                f'{setup_hash}  rosetun-0.7.0-beta.1-setup.exe\n',
                encoding='utf-8',
            )
            (assets / 'release-notes.md').write_text(
                'win_arm64={{setup_arm64}} {{sha256_arm64}}\n'
                'deb={{deb}} {{deb_sha256}}\n'
                'deb_arm64={{deb_arm64}} {{deb_arm64_sha256}}\n'
                'linux={{linux_archive}} {{linux_archive_sha256}}\n'
                'linux_arm64={{linux_arm64_archive}} {{linux_arm64_archive_sha256}}\n'
                'macos={{macos_pkg}} {{macos_pkg_sha256}}\n'
                'macos_x86={{macos_x86_64_pkg}} {{macos_x86_64_pkg_sha256}}\n',
                encoding='utf-8',
            )

            outputs = assemble_release(assets, manifest)
            self.assertEqual(outputs['version'], '0.7.0-beta.1')
            self.assertEqual(outputs['prerelease'], 'true')
            self.assertTrue(outputs['setup_arm64'].endswith('rosetun-0.7.0-beta.1-windows-arm64-setup.exe'))
            self.assertTrue(outputs['deb'].endswith('rosetun_0.7.0-beta.1_amd64.deb'))
            self.assertTrue(outputs['deb_arm64'].endswith('rosetun_0.7.0-beta.1_arm64.deb'))
            self.assertTrue(outputs['macos_x86_64'].endswith('rosetun-0.7.0-beta.1-macos-x86_64-experimental.pkg'))
            self.assertFalse((assets / 'rosetun_0.7.0~beta.1_amd64.deb').exists())
            self.assertTrue((assets / 'rosetun_0.7.0-beta.1_amd64.deb').exists())
            self.assertFalse((assets / 'rosetun_0.7.0~beta.1_arm64.deb').exists())
            self.assertTrue((assets / 'rosetun_0.7.0-beta.1_arm64.deb').exists())

            win_arm64_hash = hashlib.sha256(b'win-arm64-setup').hexdigest()
            deb_hash = hashlib.sha256(b'debian-pkg').hexdigest()
            deb_arm64_hash = hashlib.sha256(b'debian-arm64-pkg').hexdigest()
            linux_hash = hashlib.sha256(b'linux-tar').hexdigest()
            linux_arm64_hash = hashlib.sha256(b'linux-arm64-tar').hexdigest()
            macos_hash = hashlib.sha256(b'macos-pkg').hexdigest()
            macos_x86_hash = hashlib.sha256(b'macos-x86-pkg').hexdigest()

            sums = (assets / 'SHA256SUMS.txt').read_text(encoding='utf-8')
            self.assertIn(f'{win_arm64_hash}  rosetun-0.7.0-beta.1-windows-arm64-setup.exe\n', sums)
            self.assertIn(f'{deb_hash}  rosetun_0.7.0-beta.1_amd64.deb\n', sums)
            self.assertIn(f'{deb_arm64_hash}  rosetun_0.7.0-beta.1_arm64.deb\n', sums)
            self.assertIn(f'{linux_hash}  rosetun-0.7.0-beta.1-linux-amd64.tar.gz\n', sums)
            self.assertIn(f'{linux_arm64_hash}  rosetun-0.7.0-beta.1-linux-arm64.tar.gz\n', sums)
            self.assertIn(f'{macos_hash}  rosetun-0.7.0-beta.1-macos-arm64-experimental.pkg\n', sums)
            self.assertIn(f'{macos_x86_hash}  rosetun-0.7.0-beta.1-macos-x86_64-experimental.pkg\n', sums)

            notes = (assets / 'release-notes.md').read_text(encoding='utf-8')
            self.assertIn(f'win_arm64=rosetun-0.7.0-beta.1-windows-arm64-setup.exe {win_arm64_hash}', notes)
            self.assertIn(f'deb=rosetun_0.7.0-beta.1_amd64.deb {deb_hash}', notes)
            self.assertIn(f'deb_arm64=rosetun_0.7.0-beta.1_arm64.deb {deb_arm64_hash}', notes)
            self.assertIn(f'linux=rosetun-0.7.0-beta.1-linux-amd64.tar.gz {linux_hash}', notes)
            self.assertIn(f'linux_arm64=rosetun-0.7.0-beta.1-linux-arm64.tar.gz {linux_arm64_hash}', notes)
            self.assertIn(f'macos=rosetun-0.7.0-beta.1-macos-arm64-experimental.pkg {macos_hash}', notes)
            self.assertIn(f'macos_x86=rosetun-0.7.0-beta.1-macos-x86_64-experimental.pkg {macos_x86_hash}', notes)

    def test_assemble_rejects_unexpanded_placeholders(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / 'Cargo.toml'
            manifest.write_text('[workspace.package]\nversion = "0.7.0"\n', encoding='utf-8')
            assets = root / 'installer'
            assets.mkdir()
            for name in (
                'rosetun-0.7.0-setup.exe',
                'rosetun-0.7.0-windows-arm64-setup.exe',
                'rosetun_0.7.0_amd64.deb',
                'rosetun_0.7.0_arm64.deb',
                'rosetun-0.7.0-linux-amd64.tar.gz',
                'rosetun-0.7.0-linux-arm64.tar.gz',
                'rosetun-0.7.0-macos-arm64-experimental.pkg',
                'rosetun-0.7.0-macos-x86_64-experimental.pkg',
                'sing-box-1.14.10-source.tar.gz',
                'xray-26.12.22-source.tar.gz',
            ):
                (assets / name).write_bytes(b'x')
            (assets / 'SHA256SUMS.txt').write_text('', encoding='utf-8')
            (assets / 'release-notes.md').write_text(
                '{{setup_arm64}} {{sha256_arm64}} '
                '{{deb}} {{deb_sha256}} {{deb_arm64}} {{deb_arm64_sha256}} '
                '{{linux_archive}} {{linux_archive_sha256}} '
                '{{linux_arm64_archive}} {{linux_arm64_archive_sha256}} '
                '{{macos_pkg}} {{macos_pkg_sha256}} '
                '{{macos_x86_64_pkg}} {{macos_x86_64_pkg_sha256}} {{forgotten}}',
                encoding='utf-8',
            )
            with self.assertRaisesRegex(ValueError, 'forgotten'):
                assemble_release(assets, manifest)

    def test_real_release_notes_template_has_no_unhandled_placeholders(self):
        repo_root = Path(__file__).resolve().parents[2]
        template = (repo_root / 'installer' / 'release-notes.md').read_text(encoding='utf-8')
        # Simulate the substitutions performed by installer/windows/build.ps1 -Release.
        simulated = (
            template.replace('{{version}}', '0.7.0')
            .replace('{{setup}}', 'rosetun-0.7.0-setup.exe')
            .replace('{{sha256}}', '0' * 64)
            .replace('{{sing_box_version}}', '1.14.10')
            .replace('{{xray_version}}', '26.12.22')
            .replace('{{wintun_version}}', '0.14.1')
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / 'Cargo.toml'
            manifest.write_text('[workspace.package]\nversion = "0.7.0"\n', encoding='utf-8')
            assets = root / 'installer'
            assets.mkdir()
            for name in (
                'rosetun-0.7.0-setup.exe',
                'rosetun-0.7.0-windows-arm64-setup.exe',
                'rosetun_0.7.0_amd64.deb',
                'rosetun_0.7.0_arm64.deb',
                'rosetun-0.7.0-linux-amd64.tar.gz',
                'rosetun-0.7.0-linux-arm64.tar.gz',
                'rosetun-0.7.0-macos-arm64-experimental.pkg',
                'rosetun-0.7.0-macos-x86_64-experimental.pkg',
                'sing-box-1.14.10-source.tar.gz',
                'xray-26.12.22-source.tar.gz',
            ):
                (assets / name).write_bytes(b'payload')
            (assets / 'SHA256SUMS.txt').write_text(f'{"0" * 64}  rosetun-0.7.0-setup.exe\n', encoding='utf-8')
            (assets / 'release-notes.md').write_text(simulated, encoding='utf-8')

            outputs = assemble_release(assets, manifest)
            self.assertEqual(outputs['version'], '0.7.0')
            self.assertEqual(outputs['prerelease'], 'false')
            final_notes = (assets / 'release-notes.md').read_text(encoding='utf-8')
            self.assertNotIn('{{', final_notes)
            self.assertIn('rosetun-0.7.0-windows-arm64-setup.exe', final_notes)
            self.assertIn('rosetun_0.7.0_arm64.deb', final_notes)
            self.assertIn('rosetun-0.7.0-linux-arm64.tar.gz', final_notes)
            self.assertIn('rosetun-0.7.0-macos-arm64-experimental.pkg', final_notes)
            self.assertIn('rosetun-0.7.0-macos-x86_64-experimental.pkg', final_notes)

    def test_requires_release_gate_only_for_stable_one_zero_plus(self):
        self.assertFalse(requires_release_gate('0.9.0'))
        self.assertFalse(requires_release_gate('0.9.1'))
        self.assertFalse(requires_release_gate('1.0.0-alpha.1'))
        self.assertFalse(requires_release_gate('1.0.0-beta.1'))
        self.assertTrue(requires_release_gate('1.0.0'))
        self.assertTrue(requires_release_gate('1.2.3'))
        self.assertTrue(requires_release_gate('2.0.0'))

    def test_extract_evidence_archive_rejects_traversal_and_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            traversal = root / 'bad.tar.gz'
            with tarfile.open(traversal, 'w:gz') as tar:
                info = tarfile.TarInfo('../escape.txt')
                data = b'nope'
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            with self.assertRaises(ValueError):
                extract_evidence_archive(traversal, root / 'out1')

            symlink_tar = root / 'link.tar.gz'
            with tarfile.open(symlink_tar, 'w:gz') as tar:
                info = tarfile.TarInfo('manifest.json')
                info.type = tarfile.SYMTYPE
                info.linkname = '/etc/passwd'
                tar.addfile(info)
            with self.assertRaises(ValueError):
                extract_evidence_archive(symlink_tar, root / 'out2')

    def test_verify_evidence_gate_extracts_and_checks_pack(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'evidence.tar.gz'
            with tarfile.open(archive, 'w:gz') as tar:
                info = tarfile.TarInfo('pack/manifest.json')
                payload = b'{"schema": "rosetun.matrix.release-evidence.v1"}\n'
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))

            with patch('tools.vm.matrix.release_gate.verify_pack', return_value=({'release_gate': True}, 0)) as mock_verify:
                result = verify_evidence_gate(sha='a' * 40, evidence_archive=archive)
                self.assertTrue(result['release_gate'])
                mock_verify.assert_called_once()

            with patch(
                'tools.vm.matrix.release_gate.verify_pack',
                return_value=({'release_gate': False, 'reasons': ['signature-missing']}, 1),
            ):
                with self.assertRaises(ValueError):
                    verify_evidence_gate(sha='a' * 40, evidence_archive=archive)

    def test_arch_pkgbuild_local_source_checksums_match_files(self):
        import re

        repo_root = Path(__file__).resolve().parents[2]
        arch_dir = repo_root / 'packaging' / 'arch'
        pkgbuild = (arch_dir / 'PKGBUILD').read_text(encoding='utf-8')
        src_match = re.search(r'^source=\((.*?)\)', pkgbuild, re.M | re.S)
        sum_match = re.search(r'^sha256sums=\((.*?)\)', pkgbuild, re.M | re.S)
        self.assertIsNotNone(src_match, 'PKGBUILD missing source=()')
        self.assertIsNotNone(sum_match, 'PKGBUILD missing sha256sums=()')
        assert src_match is not None and sum_match is not None
        sources = re.findall(r"""['"]([^'"]+)['"]""", src_match.group(1))
        sums = re.findall(r"""['"]([^'"]+)['"]""", sum_match.group(1))
        self.assertEqual(len(sources), len(sums))
        checked = 0
        for source, expected in zip(sources, sums):
            if '://' in source or source.startswith('$'):
                continue
            target = arch_dir / source
            self.assertTrue(target.is_file(), f'missing PKGBUILD source {source}')
            raw = target.read_bytes().replace(b'\r\n', b'\n')
            self.assertEqual(hashlib.sha256(raw).hexdigest(), expected, f'stale sha256sum for {source}')
            checked += 1
        self.assertGreaterEqual(checked, 2)


if __name__ == '__main__':
    unittest.main()
