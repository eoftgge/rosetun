"""Stage 12 release gate verification and owner signing for QEMU evidence packs.

Verifies that a built evidence pack covers every required Linux, Windows, and
macOS suite for a single clean commit, has intact file hashes, zero
findings/unverified items, and a valid prehashed minisign signature bound to
that commit.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

from tools.vm.matrix import REPOSITORY_ROOT
from .report import _invalid_constant, _unique_object
from .resources import _no_links, _regular_file

SCHEMA = 'rosetun.matrix.release-gate.v1'
SIGN_SCHEMA = 'rosetun.matrix.release-evidence-sign.v1'
EVIDENCE_SCHEMA = 'rosetun.matrix.release-evidence.v1'
SIGNATURE_FILENAME = 'manifest.json.minisig'
TRUSTED_COMMENT_PREFIX = 'rosetun-evidence '
MAX_FILE_BYTES = 16 * 1024 * 1024
SHA_RE = re.compile(r'^[0-9a-f]{40}$')
SHA256_RE = re.compile(r'^[0-9a-f]{64}$')

LINUX_MIN_RUNS = 1
WINDOWS_MIN_RUNS = 3
MACOS_MIN_RUNS = 1

REQUIRED_LINUX_SETS: tuple[str, ...] = (
    'linux-l3',
    'linux-l4',
    'linux-l5',
    'linux-proxy',
)
REQUIRED_MACOS_SETS: tuple[str, ...] = (
    'macos-pf',
    'macos-tunnel',
)
REQUIRED_WINDOWS_SINGLE_SETS: tuple[str, ...] = (
    'windows-list',
    'windows-proxy',
    'windows-lan',
    'windows-upgrade',
    'windows-protocols',
    'windows-twohop',
)
REQUIRED_WINDOWS_FAILURE_CASES: tuple[str, ...] = (
    'engine-killed',
    'helper-killed',
    'no-network',
    'apply-rules',
    'reconnect',
    'temporary',
    'dns-lock',
)
# `full` runs every check of `core`, so `core` stays a quick trial run and is no evidence of its own.
REQUIRED_WINDOWS_LOCKDOWN_CASES: tuple[str, ...] = (
    'reboot',
    'full',
)
REQUIRED_WINDOWS_SETS: tuple[str, ...] = (
    *REQUIRED_WINDOWS_SINGLE_SETS,
    *(f'windows-failure-{case}' for case in REQUIRED_WINDOWS_FAILURE_CASES),
    *(f'windows-lockdown-{case}' for case in REQUIRED_WINDOWS_LOCKDOWN_CASES),
)
# One run is enough here: the crashes, reconnects and reboots these touch are repeated by the other sets.
WINDOWS_ONCE_SETS: frozenset[str] = frozenset({'windows-list', 'windows-upgrade', 'windows-protocols'})
REQUIRED_SETS: dict[str, int] = {
    **{name: LINUX_MIN_RUNS for name in REQUIRED_LINUX_SETS},
    **{name: 1 if name in WINDOWS_ONCE_SETS else WINDOWS_MIN_RUNS for name in REQUIRED_WINDOWS_SETS},
    **{name: MACOS_MIN_RUNS for name in REQUIRED_MACOS_SETS},
}


class GateError(ValueError):
    """Raised when release gate inputs or signing preconditions are invalid."""


def default_public_key() -> Path:
    return REPOSITORY_ROOT / 'crates' / 'rosetun-core' / 'keys' / 'minisign.pub'


def expected_trusted_comment(commit: str) -> str:
    return f'{TRUSTED_COMMENT_PREFIX}{commit}'


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _parse_json(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError('invalid JSON input') from None


def _safe_pack_file(pack_root: Path, relative: str) -> Path:
    if not relative or relative.startswith('/') or '\\' in relative:
        raise ValueError(f'unsafe relative path: {relative}')
    parts = relative.split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise ValueError(f'unsafe relative path: {relative}')
    current = pack_root
    for part in parts:
        current = current / part
        if os.path.islink(current):
            raise ValueError(f'symlink inside evidence pack: {relative}')
    return current


def _list_pack_files(pack_root: Path) -> list[str]:
    found: list[str] = []
    for root, dirs, files in os.walk(pack_root, followlinks=False):
        dirs.sort()
        files.sort()
        root_path = Path(root)
        for name in dirs:
            if os.path.islink(root_path / name):
                raise ValueError(f'symlink directory inside evidence pack: {name}')
        for name in files:
            full = root_path / name
            if os.path.islink(full):
                raise ValueError(f'symlink file inside evidence pack: {name}')
            found.append(full.relative_to(pack_root).as_posix())
    return sorted(found)


def verify_signature_format(signature_path: Path, trusted_comment: str) -> str | None:
    """Validate that a minisign signature file is prehashed (ED) with the exact trusted comment."""
    if os.path.islink(signature_path) or not signature_path.is_file():
        return 'signature-missing'
    try:
        lines = signature_path.read_text(encoding='utf-8').splitlines()
    except (OSError, UnicodeDecodeError):
        return 'signature-unreadable'
    if len(lines) < 4:
        return 'signature-incomplete'
    try:
        payload = base64.b64decode(lines[1].strip(), validate=True)
    except (ValueError, binascii.Error):
        return 'signature-invalid-base64'
    if len(payload) < 2 or payload[:2] != b'ED':
        return 'signature-not-prehashed'
    expected_line = f'trusted comment: {trusted_comment}'
    comments = [line for line in lines if line.startswith('trusted comment:')]
    if len(comments) != 1 or comments[0] != expected_line:
        return 'signature-trusted-comment-mismatch'
    return None


def _verify_minisign(
    manifest_path: Path,
    signature_path: Path,
    public_key: Path,
    trusted_comment: str,
    *,
    minisign_bin: str | None = None,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> tuple[bool, str | None]:
    fmt_error = verify_signature_format(signature_path, trusted_comment)
    if fmt_error is not None:
        return False, fmt_error
    if os.path.islink(public_key) or not public_key.is_file():
        return False, 'public-key-not-found'
    executable = minisign_bin if minisign_bin is not None else shutil.which('minisign')
    if not executable:
        return False, 'minisign-not-found'
    completed = run(
        [executable, '-V', '-p', str(public_key), '-m', str(manifest_path), '-x', str(signature_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        return False, 'signature-invalid'
    return True, None


def verify_pack(
    pack_dir: Path | str,
    *,
    expected_commit: str | None = None,
    public_key: Path | str | None = None,
    signature_path: Path | str | None = None,
    allow_unsigned: bool = False,
    minisign_bin: str | None = None,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> tuple[dict[str, Any], int]:
    """Verify an evidence pack against Stage 12 release gate rules.

    Returns (result_dict, exit_code). Exit code 0 requires either a full signed
    pass (`release_gate: true`) or, when `allow_unsigned=True`, a clean unsigned
    pass with no signature errors (`unsigned_passed: true, release_gate: false`).
    """
    if expected_commit is not None and not SHA_RE.fullmatch(expected_commit):
        raise ValueError('expected_commit must be a 40-character lowercase hex SHA')
    pack = Path(pack_dir).absolute()
    _no_links(pack)
    if not pack.is_dir():
        raise ValueError('evidence pack directory does not exist')

    manifest_path = pack / 'manifest.json'
    _regular_file(manifest_path)
    if manifest_path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError('manifest.json is too large')
    manifest_raw = manifest_path.read_bytes()
    manifest_sha256 = _sha256_bytes(manifest_raw)
    manifest = _parse_json(manifest_raw)
    if type(manifest) is not dict:
        raise ValueError('manifest.json must be a JSON object')

    unsigned_reasons: list[str] = []
    sig_reasons: list[str] = []

    if manifest.get('schema') != EVIDENCE_SCHEMA:
        unsigned_reasons.append('manifest-schema-invalid')

    sets_raw = manifest.get('sets')
    runs_raw = manifest.get('runs')
    files_raw = manifest.get('files')
    if type(sets_raw) is not dict:
        unsigned_reasons.append('manifest-sets-invalid')
        sets_raw = {}
    if type(runs_raw) is not list:
        unsigned_reasons.append('manifest-runs-invalid')
        runs_raw = []
    if type(files_raw) is not dict:
        unsigned_reasons.append('manifest-files-invalid')
        files_raw = {}

    sig_file = Path(signature_path).absolute() if signature_path is not None else pack / SIGNATURE_FILENAME
    allowed_extra = {'manifest.json'}
    try:
        sig_rel = sig_file.relative_to(pack).as_posix()
        allowed_extra.add(sig_rel)
    except ValueError:
        pass
    allowed_extra.add(SIGNATURE_FILENAME)

    # Verify every listed file's byte count and SHA-256 digest on disk.
    verified_files: set[str] = set()
    for rel, meta in sorted(files_raw.items()):
        if type(rel) is not str or type(meta) is not dict:
            unsigned_reasons.append(f'file-record-invalid:{rel}')
            continue
        expected_bytes = meta.get('bytes')
        expected_hash = meta.get('sha256')
        if type(expected_bytes) is not int or expected_bytes < 0 or type(expected_hash) is not str or not SHA256_RE.fullmatch(expected_hash):
            unsigned_reasons.append(f'file-record-invalid:{rel}')
            continue
        try:
            target = _safe_pack_file(pack, rel)
        except ValueError:
            unsigned_reasons.append(f'file-path-unsafe:{rel}')
            continue
        if not target.is_file():
            unsigned_reasons.append(f'file-missing:{rel}')
            continue
        if target.stat().st_size != expected_bytes:
            unsigned_reasons.append(f'file-size-mismatch:{rel}')
            continue
        if target.stat().st_size > MAX_FILE_BYTES:
            unsigned_reasons.append(f'file-too-large:{rel}')
            continue
        if _sha256_bytes(target.read_bytes()) != expected_hash:
            unsigned_reasons.append(f'file-hash-mismatch:{rel}')
            continue
        verified_files.add(rel)

    # Reject any unexpected files placed inside the pack directory.
    try:
        actual_files = _list_pack_files(pack)
    except ValueError:
        unsigned_reasons.append('symlink-in-pack')
        actual_files = []
    for rel in actual_files:
        if rel not in verified_files and rel not in allowed_extra:
            unsigned_reasons.append(f'unexpected-file:{rel}')

    # Index runs by token for per-run invariant checks.
    runs_by_token: dict[str, dict[str, Any]] = {}
    for entry in runs_raw:
        if type(entry) is not dict or type(entry.get('run')) is not str:
            unsigned_reasons.append('run-record-invalid')
            continue
        token = entry['run']
        if token in runs_by_token:
            unsigned_reasons.append(f'duplicate-run-record:{token}')
            continue
        runs_by_token[token] = entry

    missing_sets: list[str] = []
    commits: set[str] = set()
    referenced_runs: set[str] = set()

    for set_name, min_runs in REQUIRED_SETS.items():
        entry = sets_raw.get(set_name)
        if type(entry) is not dict:
            missing_sets.append(set_name)
            unsigned_reasons.append(f'missing-set:{set_name}')
            continue
        run_list = entry.get('runs')
        run_count = entry.get('run_count')
        if type(run_list) is not list or not all(type(r) is str for r in run_list) or type(run_count) is not int:
            unsigned_reasons.append(f'set-invalid:{set_name}')
            continue
        if len(run_list) != run_count:
            unsigned_reasons.append(f'set-run-count-mismatch:{set_name}')
        if run_count < min_runs:
            unsigned_reasons.append(f'insufficient-runs:{set_name}:{run_count}/{min_runs}')
        for flag in ('all_exit_zero', 'all_windows_as_expected', 'all_findings_empty', 'all_unproven_empty',
                     'consecutive'):
            if entry.get(flag) is not True:
                unsigned_reasons.append(f'set-failed:{set_name}:{flag}')
        set_commit = entry.get('commit')
        if type(set_commit) is not str or not SHA_RE.fullmatch(set_commit):
            unsigned_reasons.append(f'invalid-commit:{set_name}')
        else:
            commits.add(set_commit)
        parity_file = entry.get('parity')
        if type(parity_file) is not str or parity_file not in verified_files:
            unsigned_reasons.append(f'missing-parity-table:{set_name}')
        for token in run_list:
            referenced_runs.add(token)
            if token not in runs_by_token:
                unsigned_reasons.append(f'missing-run-record:{token}')

    # Validate every run record in the pack (defense-in-depth).
    for token, record in sorted(runs_by_token.items()):
        run_commit = record.get('commit')
        if type(run_commit) is not str or not SHA_RE.fullmatch(run_commit):
            unsigned_reasons.append(f'invalid-run-commit:{token}')
        else:
            commits.add(run_commit)
        if record.get('source_dirty') is not False:
            unsigned_reasons.append(f'source-dirty:{token}')
        if record.get('exit_code') != 0:
            unsigned_reasons.append(f'nonzero-exit:{token}')
        if record.get('completion_verified') is not True:
            unsigned_reasons.append(f'completion-not-verified:{token}')
        if record.get('artifacts_from_source') is not True:
            unsigned_reasons.append(f'artifacts-not-from-source:{token}')
        if record.get('attached') is not False:
            unsigned_reasons.append(f'attached-run:{token}')
        if record.get('window_counts_all_as_expected') is not True:
            unsigned_reasons.append(f'windows-unexpected:{token}')
        if record.get('findings') != []:
            unsigned_reasons.append(f'findings-present:{token}')
        if record.get('unproven') != []:
            unsigned_reasons.append(f'unproven-present:{token}')
        directories = record.get('directories')
        if type(directories) is not list or not directories or not all(type(d) is str for d in directories):
            unsigned_reasons.append(f'missing-run-directories:{token}')
        else:
            for directory in directories:
                if f'runs/{directory}/execution-summary.json' not in verified_files:
                    unsigned_reasons.append(f'missing-summary-file:{token}:{directory}')

    pack_commit: str | None = None
    if len(commits) == 1:
        pack_commit = next(iter(commits))
    elif len(commits) > 1:
        unsigned_reasons.append('multiple-commits')
    else:
        unsigned_reasons.append('commit-unknown')

    if expected_commit is not None and pack_commit != expected_commit:
        unsigned_reasons.append('commit-mismatch')

    # Verify owner minisign signature bound to pack_commit.
    pubkey_path = Path(public_key).absolute() if public_key is not None else default_public_key()
    owner_signed = False
    if os.path.lexists(sig_file):
        if pack_commit is None:
            sig_reasons.append('signature-commit-unknown')
        else:
            ok, err = _verify_minisign(
                manifest_path,
                sig_file,
                pubkey_path,
                expected_trusted_comment(pack_commit),
                minisign_bin=minisign_bin,
                run=run,
            )
            if ok:
                owner_signed = True
            elif err is not None:
                sig_reasons.append(err)
    elif not allow_unsigned:
        sig_reasons.append('signature-missing')

    unsigned_passed = not unsigned_reasons
    passed = unsigned_passed and owner_signed and not sig_reasons
    reasons = [*unsigned_reasons, *sig_reasons]
    exit_code = 0 if (passed or (allow_unsigned and unsigned_passed and not sig_reasons)) else 1

    result: dict[str, Any] = {
        'schema': SCHEMA,
        'pack': str(pack),
        'commit': pack_commit,
        'manifest_sha256': manifest_sha256,
        'release_gate': passed,
        'unsigned_passed': unsigned_passed,
        'owner_signed': owner_signed,
        'security_invariants': 'VERIFIED' if passed else 'UNVERIFIED',
        'required_sets': len(REQUIRED_SETS),
        'present_sets': sorted(str(k) for k in sets_raw),
        'missing_sets': missing_sets,
        'reasons': reasons,
        'exit_code': exit_code,
    }
    return result, exit_code


def sign_pack(
    pack_dir: Path | str,
    *,
    secret_key: Path | str,
    public_key: Path | str | None = None,
    minisign_bin: str | None = None,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> tuple[dict[str, Any], int]:
    """Sign a complete, verified evidence pack's manifest.json with minisign."""
    pack = Path(pack_dir).absolute()
    check, code = verify_pack(pack, public_key=public_key, allow_unsigned=True, minisign_bin=minisign_bin, run=run)
    if code != 0 or not check['unsigned_passed'] or not check['commit']:
        return {
            'schema': SIGN_SCHEMA,
            'signed': False,
            'pack': str(pack),
            'commit': check['commit'],
            'reasons': check['reasons'] or ['pack-not-ready'],
            'release_gate': False,
            'exit_code': 1,
        }, 1

    sec_path = Path(secret_key).absolute()
    if os.path.islink(sec_path) or not sec_path.is_file():
        raise GateError('secret key file was not found')
    pubkey_path = Path(public_key).absolute() if public_key is not None else default_public_key()
    if os.path.islink(pubkey_path) or not pubkey_path.is_file():
        raise GateError('public key file was not found')
    executable = minisign_bin if minisign_bin is not None else shutil.which('minisign')
    if not executable:
        raise GateError('minisign was not found on PATH')

    manifest_path = pack / 'manifest.json'
    sig_path = pack / SIGNATURE_FILENAME
    comment = expected_trusted_comment(check['commit'])

    # -H forces prehashed ("ED") signatures so older minisign builds never emit legacy ("Ed").
    completed = run(
        [executable, '-S', '-H', '-s', str(sec_path), '-m', str(manifest_path), '-x', str(sig_path), '-t', comment],
        check=False,
    )
    if completed.returncode != 0:
        raise GateError(f'minisign signing failed (exit code {completed.returncode})')

    verified, verify_code = verify_pack(
        pack,
        expected_commit=check['commit'],
        public_key=pubkey_path,
        signature_path=sig_path,
        allow_unsigned=False,
        minisign_bin=executable,
        run=run,
    )
    if verify_code != 0 or not verified['release_gate']:
        raise GateError('newly created signature failed verification: ' + ', '.join(verified['reasons']))

    return {
        'schema': SIGN_SCHEMA,
        'signed': True,
        'pack': str(pack),
        'commit': check['commit'],
        'manifest_sha256': verified['manifest_sha256'],
        'signature': str(sig_path),
        'trusted_comment': comment,
        'release_gate': True,
        'exit_code': 0,
    }, 0
