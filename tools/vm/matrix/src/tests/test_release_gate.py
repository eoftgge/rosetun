"""Offline tests for Stage 12 release gate verification and owner signing."""

from __future__ import annotations

import base64
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any
import unittest

from .. import cli, release_gate


COMMIT_A = 'a' * 40
COMMIT_B = 'b' * 40


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _make_signature_text(trusted_comment: str, *, prefix: bytes = b'ED') -> str:
    payload = base64.b64encode(prefix + b'\x01' * 72).decode('ascii')
    global_sig = base64.b64encode(b'\x02' * 64).decode('ascii')
    return (
        'untrusted comment: signature from rosetun test key\n'
        f'{payload}\n'
        f'trusted comment: {trusted_comment}\n'
        f'{global_sig}\n'
    )


def _write_complete_pack(
    pack_dir: Path,
    *,
    commit: str = COMMIT_A,
    overrides: dict | None = None,
) -> Path:
    """Build a synthetic complete Stage 12 evidence pack covering all 22 required sets."""
    pack_dir.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {}
    sets: dict[str, dict] = {}
    runs: list[dict] = []

    for set_name, min_runs in release_gate.REQUIRED_SETS.items():
        set_runs: list[str] = []
        parity_name = f'parity-{set_name[len("linux-"):] if set_name.startswith("linux-") else set_name}.tsv'
        files[parity_name] = b'id\trequired\tresult1\tnote\ncheck.one\tyes\tPASS\t\n'
        for idx in range(1, min_runs + 1):
            token = f'{set_name}-run{idx}'
            set_runs.append(token)
            lab_dir = f'{token}-lab'
            test_dir = f'{token}-test'
            summary_bytes = json.dumps({'suite': set_name, 'exit_code': 0}).encode('utf-8')
            files[f'runs/{lab_dir}/execution-summary.json'] = summary_bytes
            files[f'runs/{test_dir}/execution-summary.json'] = summary_bytes
            runs.append({
                'run': token,
                'suite': set_name,
                'commit': commit,
                'source_dirty': False,
                'source_dirty_digest': None,
                'images': {},
                'directories': [lab_dir, test_dir],
                'exit_code': 0,
                'outcome': 'accepted',
                'summary_schema': 'rosetun.matrix.execution-summary.v1',
                'summary_sha256': _sha256(summary_bytes),
                'completion_verified': True,
                'attached': False,
                'artifacts_from_source': True,
                'findings': [],
                'unproven': [],
                'pcap': None,
                'started_utc': f'2026-12-01T00:0{idx}:00Z',
                'finished_utc': f'2026-12-01T00:1{idx}:00Z',
                'windows': 1,
                'window_counts_all_as_expected': True,
                'scenario_counts': {'PASS': 1},
            })
        sets[set_name] = {
            'commit': commit,
            'runs': set_runs,
            'parity': parity_name,
            'run_count': len(set_runs),
            'consecutive': True,
            'all_exit_zero': True,
            'all_windows_as_expected': True,
            'all_findings_empty': True,
            'all_unproven_empty': True,
        }

    files['parity-summary.json'] = b'{}\n'

    manifest = {
        'schema': release_gate.EVIDENCE_SCHEMA,
        'release_gate': False,
        'security_invariants': 'UNVERIFIED',
        'owner_signature': None,
        'sets': sets,
        'runs': runs,
        'files': {name: {'bytes': len(raw), 'sha256': _sha256(raw)} for name, raw in sorted(files.items())},
    }
    if overrides:
        overrides['mutate'](manifest, files)
        manifest['files'] = {
            name: {'bytes': len(raw), 'sha256': _sha256(raw)} for name, raw in sorted(files.items())
        }

    for rel, raw in sorted(files.items()):
        target = pack_dir.joinpath(*rel.split('/'))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    (pack_dir / 'manifest.json').write_bytes(
        (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode('utf-8')
    )
    return pack_dir


class ReleaseGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.pubkey = self.root / 'minisign.pub'
        self.pubkey.write_text('untrusted comment: test\nRWTestKey\n', encoding='utf-8')
        self.seckey = self.root / 'minisign.key'
        self.seckey.write_text('untrusted comment: secret\nRWTestSecret\n', encoding='utf-8')

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _fake_minisign_ok(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if '-S' in cmd:
            sig_index = cmd.index('-x') + 1
            comment_index = cmd.index('-t') + 1
            Path(cmd[sig_index]).write_text(_make_signature_text(cmd[comment_index]), encoding='utf-8')
        return subprocess.CompletedProcess(cmd, 0, '', '')

    def _fake_minisign_fail(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, '', 'verification failed')

    def test_complete_pack_fails_closed_when_unsigned_by_default(self) -> None:
        pack = _write_complete_pack(self.root / 'pack')
        result, code = release_gate.verify_pack(
            pack,
            expected_commit=COMMIT_A,
            public_key=self.pubkey,
            minisign_bin='minisign',
            run=self._fake_minisign_ok,
        )
        self.assertEqual(1, code)
        self.assertFalse(result['release_gate'])
        self.assertTrue(result['unsigned_passed'])
        self.assertFalse(result['owner_signed'])
        self.assertEqual('UNVERIFIED', result['security_invariants'])
        self.assertEqual(['signature-missing'], result['reasons'])

    def test_complete_pack_passes_allow_unsigned_locally_without_setting_release_gate(self) -> None:
        pack = _write_complete_pack(self.root / 'pack')
        result, code = release_gate.verify_pack(
            pack,
            expected_commit=COMMIT_A,
            public_key=self.pubkey,
            allow_unsigned=True,
            minisign_bin='minisign',
            run=self._fake_minisign_ok,
        )
        self.assertEqual(0, code)
        self.assertFalse(result['release_gate'])
        self.assertTrue(result['unsigned_passed'])
        self.assertFalse(result['owner_signed'])
        self.assertEqual([], result['reasons'])

    def test_a_pack_that_does_not_vouch_for_its_artifacts_or_its_row_fails(self) -> None:
        def mutate(manifest: dict[str, Any], files: dict[str, bytes]) -> None:
            del manifest['runs'][0]['artifacts_from_source']
            del manifest['sets']['windows-list']['consecutive']

        pack = _write_complete_pack(self.root / 'pack', overrides={'mutate': mutate})
        result, code = release_gate.verify_pack(pack, public_key=self.pubkey, allow_unsigned=True)
        self.assertEqual(1, code)
        self.assertEqual(['set-failed:windows-list:consecutive', 'artifacts-not-from-source:linux-l3-run1'],
                         result['reasons'])

    def test_signed_complete_pack_passes_release_gate(self) -> None:
        pack = _write_complete_pack(self.root / 'pack')
        sign_res, sign_code = release_gate.sign_pack(
            pack,
            secret_key=self.seckey,
            public_key=self.pubkey,
            minisign_bin='minisign',
            run=self._fake_minisign_ok,
        )
        self.assertEqual(0, sign_code)
        self.assertTrue(sign_res['signed'])
        self.assertTrue(sign_res['release_gate'])
        self.assertEqual(f'rosetun-evidence {COMMIT_A}', sign_res['trusted_comment'])

        result, code = release_gate.verify_pack(
            pack,
            expected_commit=COMMIT_A,
            public_key=self.pubkey,
            minisign_bin='minisign',
            run=self._fake_minisign_ok,
        )
        self.assertEqual(0, code)
        self.assertTrue(result['release_gate'])
        self.assertTrue(result['owner_signed'])
        self.assertEqual('VERIFIED', result['security_invariants'])
        self.assertEqual([], result['reasons'])

    def test_legacy_ed_signature_is_rejected(self) -> None:
        pack = _write_complete_pack(self.root / 'pack')
        (pack / release_gate.SIGNATURE_FILENAME).write_text(
            _make_signature_text(f'rosetun-evidence {COMMIT_A}', prefix=b'Ed'),
            encoding='utf-8',
        )
        result, code = release_gate.verify_pack(
            pack,
            expected_commit=COMMIT_A,
            public_key=self.pubkey,
            allow_unsigned=True,
            minisign_bin='minisign',
            run=self._fake_minisign_ok,
        )
        self.assertEqual(1, code)
        self.assertFalse(result['release_gate'])
        self.assertIn('signature-not-prehashed', result['reasons'])

    def test_trusted_comment_mismatch_is_rejected(self) -> None:
        pack = _write_complete_pack(self.root / 'pack')
        (pack / release_gate.SIGNATURE_FILENAME).write_text(
            _make_signature_text(f'rosetun-evidence {COMMIT_B}'),
            encoding='utf-8',
        )
        result, code = release_gate.verify_pack(
            pack,
            public_key=self.pubkey,
            minisign_bin='minisign',
            run=self._fake_minisign_ok,
        )
        self.assertEqual(1, code)
        self.assertIn('signature-trusted-comment-mismatch', result['reasons'])

    def test_minisign_verification_failure_is_rejected(self) -> None:
        pack = _write_complete_pack(self.root / 'pack')
        (pack / release_gate.SIGNATURE_FILENAME).write_text(
            _make_signature_text(f'rosetun-evidence {COMMIT_A}'),
            encoding='utf-8',
        )
        result, code = release_gate.verify_pack(
            pack,
            public_key=self.pubkey,
            minisign_bin='minisign',
            run=self._fake_minisign_fail,
        )
        self.assertEqual(1, code)
        self.assertIn('signature-invalid', result['reasons'])

    def test_missing_required_set_fails_gate_and_refuses_signing(self) -> None:
        def mutate(manifest: dict[str, Any], _files: dict[str, bytes]) -> None:
            del manifest['sets']['windows-twohop']

        pack = _write_complete_pack(self.root / 'pack', overrides={'mutate': mutate})
        result, code = release_gate.verify_pack(pack, allow_unsigned=True)
        self.assertEqual(1, code)
        self.assertIn('windows-twohop', result['missing_sets'])
        self.assertIn('missing-set:windows-twohop', result['reasons'])

        sign_res, sign_code = release_gate.sign_pack(
            pack,
            secret_key=self.seckey,
            public_key=self.pubkey,
            minisign_bin='minisign',
            run=self._fake_minisign_ok,
        )
        self.assertEqual(1, sign_code)
        self.assertFalse(sign_res['signed'])
        self.assertFalse((pack / release_gate.SIGNATURE_FILENAME).exists())

    def test_windows_set_with_fewer_than_three_runs_fails(self) -> None:
        def mutate(manifest: dict[str, Any], _files: dict[str, bytes]) -> None:
            manifest['sets']['windows-list']['runs'] = manifest['sets']['windows-list']['runs'][:2]
            manifest['sets']['windows-list']['run_count'] = 2

        pack = _write_complete_pack(self.root / 'pack', overrides={'mutate': mutate})
        result, code = release_gate.verify_pack(pack, allow_unsigned=True)
        self.assertEqual(1, code)
        self.assertIn('insufficient-runs:windows-list:2/3', result['reasons'])

    def test_tampered_file_and_unexpected_file_are_detected(self) -> None:
        pack = _write_complete_pack(self.root / 'pack')
        (pack / 'parity-l3.tsv').write_bytes(b'tampered!\n')
        (pack / 'extra.txt').write_text('surprise', encoding='utf-8')
        result, code = release_gate.verify_pack(pack, allow_unsigned=True)
        self.assertEqual(1, code)
        self.assertTrue(any(r.startswith('file-size-mismatch:parity-l3.tsv') or r.startswith('file-hash-mismatch:parity-l3.tsv')
                            for r in result['reasons']))
        self.assertIn('unexpected-file:extra.txt', result['reasons'])

    def test_multiple_commits_and_commit_mismatch_fail(self) -> None:
        def mutate(manifest: dict[str, Any], _files: dict[str, bytes]) -> None:
            manifest['sets']['linux-l3']['commit'] = COMMIT_B

        pack = _write_complete_pack(self.root / 'pack', overrides={'mutate': mutate})
        result, code = release_gate.verify_pack(pack, expected_commit=COMMIT_A, allow_unsigned=True)
        self.assertEqual(1, code)
        self.assertIn('multiple-commits', result['reasons'])
        self.assertIn('commit-mismatch', result['reasons'])

    def test_run_findings_dirty_and_nonzero_exit_fail(self) -> None:
        def mutate(manifest: dict[str, Any], _files: dict[str, bytes]) -> None:
            manifest['runs'][0]['findings'] = ['leak-detected']
            manifest['runs'][0]['source_dirty'] = True
            manifest['runs'][0]['exit_code'] = 1

        pack = _write_complete_pack(self.root / 'pack', overrides={'mutate': mutate})
        result, code = release_gate.verify_pack(pack, allow_unsigned=True)
        self.assertEqual(1, code)
        token = 'linux-l3-run1'
        self.assertIn(f'findings-present:{token}', result['reasons'])
        self.assertIn(f'source-dirty:{token}', result['reasons'])
        self.assertIn(f'nonzero-exit:{token}', result['reasons'])

    def test_cli_gate_allow_unsigned_and_invalid_input(self) -> None:
        pack = _write_complete_pack(self.root / 'pack')
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(['gate', '--pack', str(pack), '--commit', COMMIT_A, '--allow-unsigned'])
        self.assertEqual(0, code)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload['unsigned_passed'])
        self.assertFalse(payload['release_gate'])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            code2 = cli.main(['gate', '--pack', str(self.root / 'missing-pack')])
        self.assertEqual(2, code2)
        self.assertFalse(json.loads(buf2.getvalue())['release_gate'])


if __name__ == '__main__':
    unittest.main()
