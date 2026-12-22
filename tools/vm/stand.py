#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["qemu.qmp==0.0.6"]
# ///
"""Thin stand launcher for Rosetun QEMU VM matrices.

Reads one small stand.toml describing host paths and VM images, hashes fresh
Rosetun binaries automatically, generates the exact schema TOML expected by
`python -m tools.vm.matrix run`, and invokes the matrix with the right flags.

Examples:
  uv run tools/vm/stand.py windows-proxy --stand ~/stand.toml --dry-run
  uv run tools/vm/stand.py windows-proxy --stand ~/stand.toml
  uv run tools/vm/stand.py windows-failure --stand ~/stand.toml --case dns-lock
  uv run tools/vm/stand.py windows-lockdown --stand ~/stand.toml --case core
  uv run tools/vm/stand.py linux-l3 --stand ~/stand.toml
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import Any

SUITES = (
    'linux-l3',
    'linux-l4',
    'linux-l5',
    'linux-proxy',
    'windows-list',
    'windows-proxy',
    'windows-failure',
    'windows-lockdown',
    'windows-lan',
    'windows-upgrade',
    'windows-protocols',
    'windows-twohop',
    'macos-pf',
    'macos-tunnel',
)
LINUX_LAB_SUITES = {'linux-l3', 'linux-l4', 'linux-l5', 'linux-proxy'}
MACOS_SUITES = {'macos-pf', 'macos-tunnel'}
LINUX_CONTENT_KEYS = {
    'linux-l3': 'linux_l3_content',
    'linux-l4': 'linux_l4_content',
    'linux-l5': 'linux_l5_content',
    'linux-proxy': 'linux_proxy_content',
}
QUALIFY_LINUX_SUITES: tuple[tuple[str, str | None], ...] = (
    ('linux-l3', None),
    ('linux-l4', None),
    ('linux-l5', None),
    ('linux-proxy', None),
)
QUALIFY_MACOS_SUITES: tuple[tuple[str, str | None], ...] = (
    ('macos-pf', None),
    ('macos-tunnel', None),
)
QUALIFY_WINDOWS_SUITES: tuple[tuple[str, str | None], ...] = (
    ('windows-list', None),
    ('windows-proxy', None),
    ('windows-lan', None),
    ('windows-upgrade', None),
    ('windows-protocols', None),
    ('windows-twohop', None),
    ('windows-failure', 'engine-killed'),
    ('windows-failure', 'helper-killed'),
    ('windows-failure', 'no-network'),
    ('windows-failure', 'apply-rules'),
    ('windows-failure', 'reconnect'),
    ('windows-failure', 'temporary'),
    ('windows-failure', 'dns-lock'),
    ('windows-lockdown', 'core'),
    ('windows-lockdown', 'reboot'),
    ('windows-lockdown', 'full'),
)


def sha256_file(path: Path) -> str:
    if not path.is_file():
        raise FileNotFoundError(f'missing required file: {path}')
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest().lower()


def q(value: str) -> str:
    escaped = value.replace('\\', '\\\\').replace('"', '\\"')
    return f'"{escaped}"'


def image_block(section: str, spec: dict[str, Any]) -> str:
    path = Path(spec['path'])
    size_bytes = int(spec.get('size_bytes') or path.stat().st_size)
    sha256 = spec.get('sha256') or sha256_file(path)
    return '\n'.join([
        f'[{section}]',
        'schema = "rosetun.matrix.image.v1"',
        f'identifier = {q(spec["identifier"])}',
        'guest_os = "linux"',
        'architecture = "x86_64"',
        f'path = {q(str(path))}',
        f'size_bytes = {size_bytes}',
        f'sha256 = {q(sha256)}',
        'format = "qcow2"',
        'profile = "bios-i440fx-v1"',
    ])


def lab_qemu_block(stand: dict[str, Any]) -> str:
    qemu = stand.get('qemu', {})
    return '\n'.join([
        '[lab.qemu]',
        'schema = "rosetun.matrix.qemu.v1"',
        f'executable = {q(qemu.get("executable", "/usr/bin/qemu-system-x86_64"))}',
        f'image_executable = {q(qemu.get("image_executable", "/usr/bin/qemu-img"))}',
        f'bios = {q(qemu.get("seabios", "/usr/share/seabios/bios.bin"))}',
        f'machine = {q(qemu.get("linux_machine", "pc-i440fx-10.0"))}',
        'accelerator = "kvm"',
        'cpu = "host"',
        f'memory_mib = {int(qemu.get("lab_memory_mib", 2048))}',
        f'vcpus = {int(qemu.get("lab_vcpus", 2))}',
        'qga = true',
    ])


def windows_qemu_block(stand: dict[str, Any]) -> str:
    qemu = stand.get('qemu', {})
    return '\n'.join([
        '[qemu]',
        'schema = "rosetun.matrix.qemu.v1"',
        f'executable = {q(qemu.get("executable", "/usr/bin/qemu-system-x86_64"))}',
        f'image_executable = {q(qemu.get("image_executable", "/usr/bin/qemu-img"))}',
        f'bios = {q(stand["ovmf_bios"])}',
        'machine = "q35"',
        'accelerator = "kvm"',
        'cpu = "host"',
        f'memory_mib = {int(qemu.get("windows_memory_mib", 4096))}',
        f'vcpus = {int(qemu.get("windows_vcpus", 4))}',
        'qga = true',
        f'swtpm = {q(qemu.get("swtpm", "/usr/bin/swtpm"))}',
    ])


def lab_common_blocks(
    stand: dict[str, Any],
    lab_image_key: str,
    *,
    include_ca: bool,
    include_qemu: bool,
    extra_lab_keys: tuple[str, ...] = (),
) -> str:
    lab = stand['lab']
    lines = [
        '[lab]',
        f'https_cert_sha256 = {q(lab["https_cert_sha256"])}',
        f'doh_cert_sha256 = {q(lab["doh_cert_sha256"])}',
    ]
    for key in extra_lab_keys:
        lines.append(f'{key} = {q(lab[key])}')
    if include_ca:
        lines.append(f'ca_certificate = {q(lab["ca_certificate"])}')
    blocks = ['\n'.join(lines), image_block('lab.image', stand['images'][lab_image_key])]
    if include_qemu:
        blocks.append(lab_qemu_block(stand))
    blocks.append('\n'.join([
        '[lab.tunnel]',
        f'sing_box_sha256 = {q(lab["sing_box_sha256"])}',
        f'ca_sha256 = {q(lab["ca_sha256"])}',
        f'node_port = {int(lab.get("node_port", 8388))}',
    ]))
    return '\n\n'.join(blocks)


def render_config(
    suite: str,
    stand: dict[str, Any],
    state_dir: Path,
    *,
    case: str | None,
) -> str:
    qemu = stand.get('qemu', {})
    xorriso = qemu.get('xorriso', '/usr/bin/xorriso')
    stand_id = f'{suite}-stand'

    if suite in LINUX_LAB_SUITES:
        linux_image = stand['images']['linux']
        stand_id = linux_image.get('stand_id', stand_id)
        content_key = LINUX_CONTENT_KEYS[suite]
        lab_key = 'lab_v5m'
        job_timeout = 600 if suite == 'linux-l4' else 900
        exec_deadline = 2460 if suite == 'linux-l4' else 1080
        l3_lines = ['[l3]']
        if suite != 'linux-l5':
            l3_lines.append(f'sing_box_sha256 = {q(stand["lab"]["sing_box_sha256"])}')
        l3_lines.extend([
            'host_address = "192.0.2.1"',
            f'node_port = {int(stand["lab"].get("node_port", 8388))}',
            'probe_address = "203.0.113.2"',
            'dns_probe_address = "203.0.113.53"',
        ])
        parts = [
            '\n'.join([
                'schema = "rosetun.matrix.execution.v3"',
                f'suite = {q(suite)}',
                'mode = "exploratory"',
                'platform = "linux-x86_64-kvm"',
                f'state_directory = {q(str(state_dir))}',
                f'stand_id = {q(stand_id)}',
                f'xorriso = {q(xorriso)}',
                f'content_directory = {q(stand[content_key])}',
                f'source_checkout = {q(stand["linux_source"])}',
            ]),
            image_block('image', linux_image),
            '\n'.join([
                '[qemu]',
                'schema = "rosetun.matrix.qemu.v1"',
                f'executable = {q(qemu.get("executable", "/usr/bin/qemu-system-x86_64"))}',
                f'image_executable = {q(qemu.get("image_executable", "/usr/bin/qemu-img"))}',
                f'bios = {q(qemu.get("seabios", "/usr/share/seabios/bios.bin"))}',
                f'machine = {q(qemu.get("linux_machine", "pc-i440fx-10.0"))}',
                'accelerator = "kvm"',
                'cpu = "host"',
                f'memory_mib = {int(qemu.get("linux_memory_mib", 2048))}',
                f'vcpus = {int(qemu.get("linux_vcpus", 2))}',
                'qga = true',
            ]),
            '[accounts]\nuser_a = "l2a"\nuser_b = "l2b"',
            f'[timeouts]\nscenario = 30\nunit = 180\njob = {job_timeout}',
            f'[deadlines]\npreparation = 600\nboot = 300\nimport = 900\nexecution = {exec_deadline}',
            '\n'.join(l3_lines),
            lab_common_blocks(stand, lab_key, include_ca=False, include_qemu=False),
        ]
        return '\n\n'.join(parts) + '\n'

    win_bin = Path(stand['win_bin'])
    rosetun = win_bin / 'rosetun.exe'
    helper = win_bin / 'rosetun-helper.exe'
    sing_box = Path(stand['sing_box_win'])
    rosetun_sha = sha256_file(rosetun)
    helper_sha = sha256_file(helper)
    sing_box_sha = sha256_file(sing_box)
    extra_lab_keys: tuple[str, ...] = ()

    if suite == 'windows-list':
        schema = 'rosetun.matrix.execution.windows.v3'
        lab_key = 'lab_v5m'
        suite_block = '\n'.join([
            '[list]',
            'agent_wait_seconds = 300',
            'script_seconds = 300',
            'settle_seconds = 60',
            'runner_seconds = 900',
            'poll_seconds = 20',
            'shutdown_wait_seconds = 240',
            f'xorriso = {q(xorriso)}',
            f'rosetun = {q(str(rosetun))}',
            f'rosetun_sha256 = {q(rosetun_sha)}',
            f'helper = {q(str(helper))}',
            f'helper_sha256 = {q(helper_sha)}',
            f'sing_box = {q(str(sing_box))}',
            f'sing_box_sha256 = {q(sing_box_sha)}',
        ])
    elif suite == 'windows-proxy':
        desktop_proxy = win_bin / 'desktop_proxy.exe'
        desktop_sha = sha256_file(desktop_proxy)
        schema = 'rosetun.matrix.execution.windows.v6'
        lab_key = 'lab_v5n'
        suite_block = '\n'.join([
            '[proxy]',
            'proxy_port = 10808',
            'agent_wait_seconds = 180',
            'script_seconds = 120',
            'settle_seconds = 60',
            'runner_seconds = 1200',
            'poll_seconds = 10',
            'shutdown_wait_seconds = 240',
            f'xorriso = {q(xorriso)}',
            f'rosetun = {q(str(rosetun))}',
            f'rosetun_sha256 = {q(rosetun_sha)}',
            f'helper = {q(str(helper))}',
            f'helper_sha256 = {q(helper_sha)}',
            f'desktop_proxy = {q(str(desktop_proxy))}',
            f'desktop_proxy_sha256 = {q(desktop_sha)}',
            f'sing_box = {q(str(sing_box))}',
            f'sing_box_sha256 = {q(sing_box_sha)}',
        ])
    elif suite == 'windows-failure':
        schema = 'rosetun.matrix.execution.windows.v4'
        lab_key = 'lab_v5m'
        suite_block = '\n'.join([
            '[failure]',
            f'case = {q(case or "dns-lock")}',
            'agent_wait_seconds = 300',
            'script_seconds = 300',
            'settle_seconds = 60',
            'runner_seconds = 900',
            'poll_seconds = 20',
            'shutdown_wait_seconds = 240',
            f'xorriso = {q(xorriso)}',
            f'rosetun = {q(str(rosetun))}',
            f'rosetun_sha256 = {q(rosetun_sha)}',
            f'helper = {q(str(helper))}',
            f'helper_sha256 = {q(helper_sha)}',
            f'sing_box = {q(str(sing_box))}',
            f'sing_box_sha256 = {q(sing_box_sha)}',
        ])
    elif suite == 'windows-lockdown':
        schema = 'rosetun.matrix.execution.windows.v5'
        lab_key = 'lab_v5m'
        suite_block = '\n'.join([
            '[lockdown]',
            f'case = {q(case or "full")}',
            f'power_cut_repeats = {0 if case == "core" else 3}',
            'power_cut_delay_seconds = 2',
            'agent_wait_seconds = 180',
            'script_seconds = 120',
            'settle_seconds = 60',
            'runner_seconds = 1500',
            'poll_seconds = 5',
            'shutdown_wait_seconds = 240',
            f'xorriso = {q(xorriso)}',
            f'rosetun = {q(str(rosetun))}',
            f'rosetun_sha256 = {q(rosetun_sha)}',
            f'helper = {q(str(helper))}',
            f'helper_sha256 = {q(helper_sha)}',
            f'sing_box = {q(str(sing_box))}',
            f'sing_box_sha256 = {q(sing_box_sha)}',
        ])
    elif suite == 'windows-lan':
        schema = 'rosetun.matrix.execution.windows.v7'
        lab_key = 'lab_v5n'
        suite_block = '\n'.join([
            '[lan]',
            'long_session_seconds = 600',
            'agent_wait_seconds = 180',
            'script_seconds = 120',
            'settle_seconds = 60',
            'runner_seconds = 1600',
            'poll_seconds = 10',
            'shutdown_wait_seconds = 240',
            f'xorriso = {q(xorriso)}',
            f'rosetun = {q(str(rosetun))}',
            f'rosetun_sha256 = {q(rosetun_sha)}',
            f'helper = {q(str(helper))}',
            f'helper_sha256 = {q(helper_sha)}',
            f'sing_box = {q(str(sing_box))}',
            f'sing_box_sha256 = {q(sing_box_sha)}',
        ])
    elif suite == 'windows-upgrade':
        old_setup = Path(stand['upgrade_old_setup'])
        new_setup = Path(stand['upgrade_new_setup'])
        old_setup_sha = sha256_file(old_setup)
        new_setup_sha = sha256_file(new_setup)
        schema = 'rosetun.matrix.execution.windows.v8'
        lab_key = 'lab_v5n'
        suite_block = '\n'.join([
            '[upgrade]',
            'agent_wait_seconds = 180',
            'script_seconds = 120',
            'settle_seconds = 60',
            'runner_seconds = 1600',
            'setup_timeout_seconds = 180',
            'poll_seconds = 10',
            'shutdown_wait_seconds = 240',
            f'xorriso = {q(xorriso)}',
            f'old_setup = {q(str(old_setup))}',
            f'old_setup_sha256 = {q(old_setup_sha)}',
            f'new_setup = {q(str(new_setup))}',
            f'new_setup_sha256 = {q(new_setup_sha)}',
            f'rosetun = {q(str(rosetun))}',
            f'rosetun_sha256 = {q(rosetun_sha)}',
            f'helper = {q(str(helper))}',
            f'helper_sha256 = {q(helper_sha)}',
            f'sing_box = {q(str(sing_box))}',
            f'sing_box_sha256 = {q(sing_box_sha)}',
        ])
    elif suite == 'windows-protocols':
        xray = Path(stand['xray_win'])
        xray_sha = sha256_file(xray)
        schema = 'rosetun.matrix.execution.windows.v9'
        lab_key = 'lab_v5o'
        extra_lab_keys = ('xray_sha256', 'proto_cert_sha256')
        suite_block = '\n'.join([
            '[protocols]',
            'agent_wait_seconds = 180',
            'script_seconds = 120',
            'settle_seconds = 60',
            'runner_seconds = 1200',
            'poll_seconds = 10',
            'shutdown_wait_seconds = 240',
            f'xorriso = {q(xorriso)}',
            f'rosetun = {q(str(rosetun))}',
            f'rosetun_sha256 = {q(rosetun_sha)}',
            f'helper = {q(str(helper))}',
            f'helper_sha256 = {q(helper_sha)}',
            f'sing_box = {q(str(sing_box))}',
            f'sing_box_sha256 = {q(sing_box_sha)}',
            f'xray = {q(str(xray))}',
            f'xray_sha256 = {q(xray_sha)}',
        ])
    elif suite == 'windows-twohop':
        xray = Path(stand['xray_win'])
        xray_sha = sha256_file(xray)
        schema = 'rosetun.matrix.execution.windows.v10'
        lab_key = 'lab_v5o'
        extra_lab_keys = (
            'xray_sha256',
            'proto_cert_sha256',
            'twohop_cert_sha256',
            'twohop_untrusted_cert_sha256',
        )
        suite_block = '\n'.join([
            '[twohop]',
            'proxy_port = 10808',
            'agent_wait_seconds = 180',
            'script_seconds = 120',
            'settle_seconds = 60',
            'runner_seconds = 1600',
            'poll_seconds = 10',
            'shutdown_wait_seconds = 240',
            f'xorriso = {q(xorriso)}',
            f'rosetun = {q(str(rosetun))}',
            f'rosetun_sha256 = {q(rosetun_sha)}',
            f'helper = {q(str(helper))}',
            f'helper_sha256 = {q(helper_sha)}',
            f'sing_box = {q(str(sing_box))}',
            f'sing_box_sha256 = {q(sing_box_sha)}',
            f'xray = {q(str(xray))}',
            f'xray_sha256 = {q(xray_sha)}',
        ])
    else:
        raise SystemExit(f'stand.py: unsupported suite {suite}')

    parts = [
        '\n'.join([
            f'schema = {q(schema)}',
            f'suite = {q(suite)}',
            'mode = "exploratory"',
            'platform = "linux-x86_64-kvm"',
            f'state_directory = {q(str(state_dir))}',
            f'stand_id = {q(stand_id)}',
            f'image_descriptor = {q(stand["windows_image_descriptor"])}',
        ]),
        windows_qemu_block(stand),
        suite_block,
        '[deadlines]\npreparation = 1800\nboot = 300',
        lab_common_blocks(
            stand,
            lab_key,
            include_ca=True,
            include_qemu=True,
            extra_lab_keys=extra_lab_keys,
        ),
    ]
    return '\n\n'.join(parts) + '\n'


def load_execution(path: Path, suite: str, *, case: str | None = None) -> dict[str, Any]:
    with path.open('rb') as handle:
        stand = tomllib.load(handle)
    try:
        state_dir = Path(stand['state_root']) / suite
        rendered = render_config(suite, stand, state_dir, case=case)
    except KeyError:
        raise ValueError('missing required stand setting') from None
    return tomllib.loads(rendered)


def _matrix_modules(repo_root: Path) -> tuple[Any, Any]:
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from tools.vm.matrix import artifacts, linux_l2
    return artifacts, linux_l2


def _unchanged_source(repo_root: Path, before: dict[str, Any]) -> None:
    if _matrix_modules(repo_root)[1].source_identity(repo_root) != before:
        raise SystemExit('stand.py: the checkout changed during the build')


def _copy_linux_sources(profile: Any, repo_root: Path, content_dir: Path) -> None:
    for rel in profile.sources:
        dst = content_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        raw = (repo_root / 'tools' / 'vm' / 'linux' / rel).read_bytes()
        dst.write_bytes(raw.replace(b'\r\n', b'\n').rstrip(b'\n') + b'\n')


def _build_linux_packages(stand: dict[str, Any], repo_root: Path) -> None:
    """Build the package of this commit and stage it with the published one it upgrades."""
    previous = stand.get('upgrade_old_deb')
    if not previous:
        raise SystemExit('stand.py: linux-l5 --build needs upgrade_old_deb in stand.toml')
    _, linux_l2 = _matrix_modules(repo_root)
    content_dir = Path(stand[LINUX_CONTENT_KEYS['linux-l5']])
    artifacts_dir = content_dir / 'artifacts'
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    before = linux_l2.source_identity(repo_root)
    with tempfile.TemporaryDirectory(prefix='rosetun-l5-') as temporary:
        built = Path(temporary) / 'artifacts'
        print('stand.py: building the Debian package...', file=sys.stderr, flush=True)
        subprocess.run(
            ['bash', str(repo_root / 'tools' / 'vm' / 'linux' / 'build-artifacts.sh'), '--deb', str(previous), str(built)],
            cwd=repo_root,
            check=True,
            stdout=2,
        )
        _unchanged_source(repo_root, before)
        for name in ('rosetun-old.deb', 'rosetun-new.deb', 'provenance.json'):
            shutil.copyfile(built / name, artifacts_dir / name)
    _copy_linux_sources(linux_l2.profile_of('l5'), repo_root, content_dir)


def build_windows_setup(repo_root: Path, destination: Path) -> None:
    """Build the installer of this commit and stage it with the record of its source."""
    artifacts, linux_l2 = _matrix_modules(repo_root)
    powershell = shutil.which('pwsh.exe')
    if not powershell:
        raise SystemExit('stand.py: building the installer requires pwsh.exe')
    version = tomllib.loads((repo_root / 'Cargo.toml').read_text(encoding='utf-8'))['workspace']['package']['version']
    before = linux_l2.source_identity(repo_root)
    print('stand.py: building the Windows installer...', file=sys.stderr, flush=True)
    subprocess.run([powershell, '-NoProfile', '-File', 'installer/windows/build.ps1'], cwd=repo_root, check=True, stdout=2)
    _unchanged_source(repo_root, before)
    built = repo_root / 'target' / 'installer' / f'rosetun-{version}-setup.exe'
    if not built.is_file():
        raise SystemExit(f'stand.py: the build did not produce {built.name}')
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(built, destination)
    artifacts.write_record(destination, before)


def evidence_problems(stand: dict[str, Any], repo_root: Path, *, platform: str = 'all', build: bool = False) -> list[str]:
    """What would make the evidence pack refuse these runs, found before hours of them."""
    artifacts, linux_l2 = _matrix_modules(repo_root)
    source = linux_l2.source_identity(repo_root)
    problems: list[str] = []
    if source['source_dirty']:
        problems.append('the checkout has uncommitted changes')

    def is_pinned(key: str, path: Path | None, expected: str) -> None:
        if path is None or not path.is_file() or artifacts.file_sha256(path) != expected:
            problems.append(f'{key} is not the published package of {artifacts.PREVIOUS_VERSION}')

    if platform in ('all', 'linux'):
        for suite, key in LINUX_CONTENT_KEYS.items():
            content = stand.get(key)
            if not content:
                problems.append(f'{key} is missing in stand.toml')
                continue
            directory = Path(content) / 'artifacts'
            try:
                record = json.loads((directory / 'provenance.json').read_text(encoding='utf-8'))
            except (OSError, ValueError):
                record = None
            if artifacts.source_fields(record) != source:
                problems.append(f'{suite} artifacts were not built from this commit')
            if suite == 'linux-l5':
                is_pinned('rosetun-old.deb', directory / 'rosetun-old.deb', artifacts.PREVIOUS_DEB_SHA256)
    if platform in ('all', 'windows'):
        win_bin = Path(stand['win_bin'])
        built = [win_bin / name for name in ('rosetun.exe', 'rosetun-helper.exe', 'desktop_proxy.exe')]
        if stand.get('upgrade_new_setup'):
            built.append(Path(stand['upgrade_new_setup']))
        else:
            problems.append('upgrade_new_setup is missing in stand.toml')
        for path in built:
            if not path.is_file() or artifacts.recorded_source(path, artifacts.file_sha256(path)) != source:
                problems.append(f'{path.name} was not built from this commit')
        old_setup = stand.get('upgrade_old_setup')
        is_pinned('upgrade_old_setup', Path(old_setup) if old_setup else None, artifacts.PREVIOUS_SETUP_SHA256)
    if platform in ('all', 'macos') and not build:
        problems.append('macOS suites count only with --build, which tests the binaries of this commit')
    return problems


def _sync_linux_stage(suite: str, stand: dict[str, Any], repo_root: Path, release_dir: Path) -> None:
    content_key = LINUX_CONTENT_KEYS[suite]
    content_dir = Path(stand[content_key])
    artifacts_dir = content_dir / 'artifacts'
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    _, linux_l2 = _matrix_modules(repo_root)
    profile = linux_l2.profile_of(suite.removeprefix('linux-'))

    if profile.packages:
        # The packages are built, or taken from the previous release, together with their own record.
        raise SystemExit(f'stand.py: {suite} packages cannot be staged from cargo output')

    for name in ('rosetun', 'rosetun-helper'):
        if name in profile.binaries:
            shutil.copy2(release_dir / name, artifacts_dir / name)
    if 'desktop_proxy' in profile.binaries:
        shutil.copy2(release_dir / 'examples' / 'desktop_proxy', artifacts_dir / 'desktop_proxy')

    if 'sing-box' in profile.binaries and not (artifacts_dir / 'sing-box').is_file():
        l3_dir = stand.get('linux_l3_content')
        if l3_dir:
            candidate = Path(l3_dir) / 'artifacts' / 'sing-box'
            if candidate.is_file():
                shutil.copy2(candidate, artifacts_dir / 'sing-box')

    _copy_linux_sources(profile, repo_root, content_dir)
    for name, rel in profile.packaged:
        src = repo_root / rel
        if src.is_file():
            raw = src.read_bytes().replace(b'\r\n', b'\n')
            (artifacts_dir / name).write_bytes(raw)

    provenance = artifacts_dir / 'provenance.json'
    identity = linux_l2.source_identity(repo_root)
    if provenance.is_file():
        data = json.loads(provenance.read_text(encoding='utf-8'))
    else:
        data = {
            'schema': 1,
            'target': 'x86_64-unknown-linux-gnu',
            'stage': profile.stage,
            'artifacts': {},
        }
    data['schema'] = 1
    data['target'] = 'x86_64-unknown-linux-gnu'
    data['stage'] = profile.stage
    data.update(identity)
    data['commit'] = identity['source_sha']
    artifacts_meta = data.setdefault('artifacts', {})
    if isinstance(artifacts_meta, dict):
        for name in profile.attested:
            artifact_path = artifacts_dir / name
            if artifact_path.is_file():
                entry = artifacts_meta.get(name)
                if not isinstance(entry, dict):
                    entry = {}
                    artifacts_meta[name] = entry
                entry['sha256'] = sha256_file(artifact_path)
    provenance.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')


def build_and_stage(suite: str, stand: dict[str, Any], repo_root: Path) -> None:
    """Build release binaries and stage them into the stand's artifact directory."""
    if suite == 'linux-l5':
        _build_linux_packages(stand, repo_root)
        stand['linux_source'] = str(repo_root)
        return

    artifacts, linux_l2 = _matrix_modules(repo_root)
    before = linux_l2.source_identity(repo_root)
    if suite in LINUX_LAB_SUITES:
        print('stand.py: building Linux release binaries...', file=sys.stderr, flush=True)
        subprocess.run(
            ['cargo', 'build', '--release', '-p', 'rosetun-helper', '-p', 'rosetun-cli'],
            cwd=repo_root,
            check=True,
        )
        if suite == 'linux-proxy':
            subprocess.run(
                ['cargo', 'build', '--release', '-p', 'rosetun-shell', '--example', 'desktop_proxy'],
                cwd=repo_root,
                check=True,
            )
        _unchanged_source(repo_root, before)
        _sync_linux_stage(suite, stand, repo_root, repo_root / 'target' / 'release')
        stand['linux_source'] = str(repo_root)
        return

    win_bin = Path(stand['win_bin'])
    cargo_win = shutil.which('cargo.exe')
    if not cargo_win:
        raise SystemExit('stand.py: --build requires cargo.exe for Windows')
    print('stand.py: building Windows release binaries via cargo.exe...', file=sys.stderr, flush=True)
    build = subprocess.run(
        [cargo_win, 'build', '--release', '--target-dir', 'target', '--message-format=json-render-diagnostics',
         '-p', 'rosetun-helper', '-p', 'rosetun-cli'],
        cwd=repo_root,
        check=True,
        stdout=subprocess.PIPE,
        encoding='utf-8',
    )
    release_dir = repo_root / 'target' / 'release'
    produced = {
        Path(item['executable'].replace('\\', '/')).name
        for item in map(json.loads, build.stdout.splitlines())
        if item.get('reason') == 'compiler-artifact' and item.get('executable')
        and item['target']['kind'] == ['bin']
        and item['executable'].replace('\\', '/').endswith('/target/release/' + item['target']['name'] + '.exe')
    }
    binaries = ('rosetun.exe', 'rosetun-helper.exe')
    for name in binaries:
        if name not in produced or not (release_dir / name).is_file():
            raise SystemExit(f'stand.py: Windows build did not produce {name}')
    _unchanged_source(repo_root, before)
    win_bin.mkdir(parents=True, exist_ok=True)
    for name in binaries:
        shutil.copy2(release_dir / name, win_bin / name)
        artifacts.write_record(win_bin / name, before)
    if suite == 'windows-proxy':
        desktop_build = subprocess.run(
            [cargo_win, 'build', '--release', '--target-dir', 'target', '--message-format=json-render-diagnostics',
             '-p', 'rosetun-shell', '--example', 'desktop_proxy'],
            cwd=repo_root,
            check=True,
            stdout=subprocess.PIPE,
            encoding='utf-8',
        )
        desktop_produced = {
            Path(item['executable'].replace('\\', '/')).name
            for item in map(json.loads, desktop_build.stdout.splitlines())
            if item.get('reason') == 'compiler-artifact' and item.get('executable')
            and 'example' in item['target']['kind']
            and item['executable'].replace('\\', '/').endswith('/target/release/examples/' + item['target']['name'] + '.exe')
        }
        desktop_exe = release_dir / 'examples' / 'desktop_proxy.exe'
        if 'desktop_proxy.exe' not in desktop_produced or not desktop_exe.is_file():
            raise SystemExit('stand.py: Windows build did not produce desktop_proxy.exe')
        _unchanged_source(repo_root, before)
        shutil.copy2(desktop_exe, win_bin / 'desktop_proxy.exe')
        artifacts.write_record(win_bin / 'desktop_proxy.exe', before)
    if suite == 'windows-upgrade':
        build_windows_setup(repo_root, Path(stand['upgrade_new_setup']))


def qualification_steps(*, platform: str = 'all', windows_runs: int = 3) -> list[tuple[str, str | None, int]]:
    if platform not in ('all', 'linux', 'windows', 'macos'):
        raise ValueError(f'unsupported qualification platform: {platform}')
    if windows_runs < 1:
        raise ValueError('windows_runs must be at least 1')
    steps: list[tuple[str, str | None, int]] = []
    if platform in ('all', 'linux'):
        steps.extend((suite, case, 1) for suite, case in QUALIFY_LINUX_SUITES)
    if platform in ('all', 'windows'):
        steps.extend((suite, case, windows_runs) for suite, case in QUALIFY_WINDOWS_SUITES)
    if platform in ('all', 'macos'):
        steps.extend((suite, case, 1) for suite, case in QUALIFY_MACOS_SUITES)
    return steps


def _strip_role_suffix(name: str) -> str:
    for suffix in ('-test', '-lab'):
        if name.endswith(suffix):
            return name[:-len(suffix)]
    return name


def _extract_run_token(stdout: str) -> str:
    payload = json.loads(stdout)
    if isinstance(payload, dict):
        identities = payload.get('identities')
        if isinstance(identities, dict):
            if isinstance(identities.get('lab_id'), str) and identities['lab_id']:
                return identities['lab_id']
            for key in ('host_run_id', 'lab_run_id'):
                value = identities.get(key)
                if isinstance(value, str) and value:
                    return _strip_role_suffix(value)
        lab = payload.get('lab')
        if isinstance(lab, dict):
            for key in ('lab_id', 'run_id'):
                value = lab.get(key)
                if isinstance(value, str) and value:
                    return _strip_role_suffix(value)
        artifacts = payload.get('artifact_directories')
        if isinstance(artifacts, dict):
            for role in ('test', 'lab'):
                value = artifacts.get(role)
                if isinstance(value, str) and value:
                    return _strip_role_suffix(Path(value).name)
        for key in ('run_id', 'run'):
            value = payload.get(key)
            if isinstance(value, str) and value:
                return _strip_role_suffix(value)
        for key in ('run_directory', 'directory'):
            value = payload.get(key)
            if isinstance(value, str) and value:
                return _strip_role_suffix(Path(value).name)
    raise ValueError('could not determine run_id from matrix JSON output')


def _archive_finished_run(
    state_dir: Path,
    run_token: str,
    repo_root: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    for candidate in (f'{run_token}-lab', f'{run_token}-test', run_token):
        if (state_dir / 'runs' / candidate).is_dir():
            res = runner(
                [
                    sys.executable,
                    '-B',
                    '-m',
                    'tools.vm.matrix',
                    'recover',
                    '--state-directory',
                    str(state_dir),
                    '--run-id',
                    candidate,
                    '--archive',
                ],
                cwd=repo_root,
                check=False,
            )
            if res.returncode != 0:
                return res.returncode
    return 0


def run_qualification(
    stand: dict[str, Any],
    repo_root: Path,
    *,
    platform: str = 'all',
    windows_runs: int = 3,
    out_dir: Path | None = None,
    state_dir: Path | None = None,
    stand_path: Path | None = None,
    macos_connect_running: bool = False,
    dry_run: bool = False,
    build: bool = False,
    expected_commit: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    steps = qualification_steps(platform=platform, windows_runs=windows_runs)
    qual_state = state_dir if state_dir is not None else Path(stand['state_root']) / 'qualify'
    if not dry_run:
        qual_state.mkdir(parents=True, exist_ok=True)

    if build and not dry_run:
        if platform in ('all', 'linux'):
            initial_linux = 'linux-proxy' if LINUX_CONTENT_KEYS['linux-proxy'] in stand else 'linux-l3'
            build_and_stage(initial_linux, stand, repo_root)
            release_dir = repo_root / 'target' / 'release'
            for extra_suite in ('linux-l3', 'linux-l4', 'linux-proxy'):
                if extra_suite != initial_linux and LINUX_CONTENT_KEYS[extra_suite] in stand:
                    _sync_linux_stage(extra_suite, stand, repo_root, release_dir)
            if LINUX_CONTENT_KEYS['linux-l5'] in stand:
                build_and_stage('linux-l5', stand, repo_root)
        if platform in ('all', 'windows'):
            build_and_stage('windows-proxy', stand, repo_root)
            if stand.get('upgrade_new_setup'):
                build_windows_setup(repo_root, Path(stand['upgrade_new_setup']))

    if out_dir is not None and not dry_run:
        problems = evidence_problems(stand, repo_root, platform=platform, build=build)
        if problems:
            for problem in problems:
                print(f'stand.py qualify: {problem}', file=sys.stderr, flush=True)
            return 2

    collected_runs: list[str] = []
    dry_run_failures: list[str] = []
    for suite, case, count in steps:
        iterations = 1 if dry_run else count
        for attempt in range(1, iterations + 1):
            label = f'{suite}:{case}' if case else suite
            print(f'stand.py qualify: [{label}] run {attempt}/{count}' + (' (dry-run)' if dry_run else ''),
                  file=sys.stderr, flush=True)
            if suite in MACOS_SUITES:
                if not isinstance(stand.get('macos'), dict):
                    msg = f'[{label}] missing stand.toml section: [macos]'
                    print(f'stand.py qualify: {msg}', file=sys.stderr, flush=True)
                    if dry_run:
                        dry_run_failures.append(msg)
                        continue
                    return 2
                macos_suite = 'tunnel' if suite == 'macos-tunnel' else 'pf'
                cmd = [
                    sys.executable,
                    '-B',
                    str(repo_root / 'tools' / 'vm' / 'macos' / 'sonoma_stand.py'),
                    '--stand',
                    str(stand_path if stand_path is not None else qual_state / 'stand.toml'),
                    '--suite',
                    macos_suite,
                ]
                if macos_connect_running:
                    cmd.append('--connect-running')
                if build and not dry_run:
                    cmd.append('--build')
                if dry_run:
                    cmd.append('--dry-run')
                    res = runner(cmd, cwd=repo_root, check=False)
                    if res.returncode != 0:
                        dry_run_failures.append(f'[{label}] dry-run failed (exit {res.returncode})')
                else:
                    cmd.extend(['--state-directory', str(qual_state), '--json'])
                    res = runner(cmd, cwd=repo_root, check=False, capture_output=True, text=True)
                    if res.returncode != 0:
                        if res.stdout:
                            sys.stdout.write(res.stdout)
                        if res.stderr:
                            sys.stderr.write(res.stderr)
                        return res.returncode
                    run_token = _extract_run_token(res.stdout)
                    archive_code = _archive_finished_run(qual_state, run_token, repo_root, runner=runner)
                    if archive_code != 0:
                        return archive_code
                    collected_runs.append(run_token)
                continue
            try:
                rendered = render_config(suite, stand, qual_state, case=case)
            except KeyError as error:
                msg = f'[{label}] missing stand.toml key: {error}'
                print(f'stand.py qualify: {msg}', file=sys.stderr, flush=True)
                if dry_run:
                    dry_run_failures.append(msg)
                    continue
                return 2
            except FileNotFoundError as error:
                msg = f'[{label}] {error}'
                print(f'stand.py qualify: {msg}', file=sys.stderr, flush=True)
                if dry_run:
                    dry_run_failures.append(msg)
                    continue
                return 2
            with tempfile.NamedTemporaryFile('w', suffix='.toml', encoding='utf-8', delete=False) as handle:
                handle.write(rendered)
                config_path = Path(handle.name)
            try:
                cmd = [sys.executable, '-B', '-m', 'tools.vm.matrix', 'run', suite, '--config', str(config_path)]
                if suite in LINUX_LAB_SUITES:
                    cmd.append('--lab')
                if dry_run:
                    cmd.append('--dry-run')
                    res = runner(cmd, cwd=repo_root, check=False)
                    if res.returncode != 0:
                        dry_run_failures.append(f'[{label}] dry-run failed (exit {res.returncode})')
                else:
                    cmd.append('--json')
                    res = runner(cmd, cwd=repo_root, check=False, capture_output=True, text=True)
                    if res.returncode != 0:
                        if res.stdout:
                            sys.stdout.write(res.stdout)
                        if res.stderr:
                            sys.stderr.write(res.stderr)
                        return res.returncode
                    run_token = _extract_run_token(res.stdout)
                    archive_code = _archive_finished_run(qual_state, run_token, repo_root, runner=runner)
                    if archive_code != 0:
                        return archive_code
                    collected_runs.append(run_token)
            finally:
                config_path.unlink(missing_ok=True)

    if dry_run:
        if dry_run_failures:
            print(f'stand.py qualify: dry-run failed ({len(dry_run_failures)}/{len(steps)} sets):',
                  file=sys.stderr, flush=True)
            for item in dry_run_failures:
                print(f'  - {item}', file=sys.stderr, flush=True)
            return 2
        total = sum(count for _, _, count in steps)
        print(f'stand.py qualify: dry-run passed ({len(steps)} sets, {total} planned runs)',
              file=sys.stderr, flush=True)
        return 0

    if out_dir is not None:
        ev_cmd = [
            sys.executable,
            '-B',
            '-m',
            'tools.vm.matrix',
            'evidence',
            '--state-directory',
            str(qual_state),
            '--include-archive',
            '--out',
            str(out_dir),
        ]
        for token in collected_runs:
            ev_cmd.extend(['--run', token])
        ev_res = runner(ev_cmd, cwd=repo_root, check=False)
        if ev_res.returncode != 0:
            return ev_res.returncode

        if platform == 'all' and windows_runs >= 3:
            gate_cmd = [
                sys.executable,
                '-B',
                '-m',
                'tools.vm.matrix',
                'gate',
                '--pack',
                str(out_dir),
                '--allow-unsigned',
            ]
            if expected_commit is not None:
                gate_cmd.extend(['--commit', expected_commit])
            gate_res = runner(gate_cmd, cwd=repo_root, check=False)
            return gate_res.returncode

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Run a Rosetun QEMU matrix suite or full qualification from stand.toml.')
    parser.add_argument('suite', choices=(*SUITES, 'qualify'), help='Matrix suite to run, or "qualify" for full 1.0 qualification')
    parser.add_argument(
        '--stand',
        type=Path,
        default=Path.home() / 'stand.toml',
        help='Path to stand.toml (default: ~/stand.toml)',
    )
    parser.add_argument('--case', help='Optional case for windows-failure / windows-lockdown')
    parser.add_argument('--build', action='store_true', help='Build release binaries and copy them into the stand first')
    parser.add_argument('--dry-run', action='store_true', help='Validate config and print plan only')
    parser.add_argument('--json', action='store_true', help='Print the full machine-readable result')
    parser.add_argument('--print-config', action='store_true', help='Print generated TOML and exit')
    parser.add_argument('--recover', action='store_true', help='Inspect stuck runs for this suite')
    parser.add_argument('--platform', choices=('all', 'linux', 'windows', 'macos'), default='all',
                        help='Qualification scope for "qualify" (default: all)')
    parser.add_argument('--windows-runs', type=int, default=3,
                        help='Consecutive runs per Windows set in "qualify" (default: 3)')
    parser.add_argument('--connect-running', action='store_true',
                        help='Run macOS suites against an already-running VM or physical Mac')
    parser.add_argument('--out', type=Path, help='Evidence pack output directory for "qualify"')
    parser.add_argument('--state-dir', type=Path, help='Override qualification state directory for "qualify"')
    parser.add_argument('--commit', help='Expected 40-hex commit SHA for final unsigned gate check in "qualify"')
    args = parser.parse_args(argv)
    if args.suite in ('macos-pf', 'macos-tunnel', 'qualify') and (args.recover or args.print_config):
        parser.error('--recover and --print-config are unsupported for this suite')
    if args.recover and (args.dry_run or args.print_config or args.build):
        parser.error('--recover cannot be combined with preview or build options')

    if not args.stand.is_file():
        raise SystemExit(f'stand.py: stand config not found: {args.stand}')
    stand = tomllib.loads(args.stand.read_text(encoding='utf-8'))

    repo_root = Path(__file__).resolve().parents[2]
    if args.suite == 'qualify':
        return run_qualification(
            stand,
            repo_root,
            platform=args.platform,
            windows_runs=args.windows_runs,
            out_dir=args.out,
            state_dir=args.state_dir,
            stand_path=args.stand,
            macos_connect_running=args.connect_running,
            dry_run=args.dry_run,
            build=args.build,
            expected_commit=args.commit,
        )
    if args.suite in ('macos-pf', 'macos-tunnel'):
        macos_suite = 'tunnel' if args.suite == 'macos-tunnel' else 'pf'
        cmd = [
            sys.executable,
            '-B',
            str(repo_root / 'tools' / 'vm' / 'macos' / 'sonoma_stand.py'),
            '--stand',
            str(args.stand),
            '--suite',
            macos_suite,
        ]
        if args.connect_running:
            cmd.append('--connect-running')
        if args.state_dir is not None:
            cmd.extend(['--state-directory', str(args.state_dir)])
        if args.json:
            cmd.append('--json')
        if args.dry_run:
            cmd.append('--dry-run')
        if args.build:
            cmd.append('--build')
        return subprocess.run(cmd, cwd=repo_root, check=False).returncode

    state_dir = Path(stand['state_root']) / args.suite

    if args.recover:
        cmd = [sys.executable, '-B', '-m', 'tools.vm.matrix', 'recover', '--state-directory', str(state_dir)]
        return subprocess.run(cmd, cwd=repo_root, check=False).returncode

    if args.build and not (args.dry_run or args.print_config):
        build_and_stage(args.suite, stand, repo_root)

    try:
        rendered = render_config(args.suite, stand, state_dir, case=args.case)
    except KeyError as error:
        parser.exit(2, f'stand.py: missing required key in stand.toml: {error}\n')
    except FileNotFoundError as error:
        parser.exit(2, f'stand.py: {error}\n')
    if args.print_config:
        sys.stdout.write(rendered)
        return 0

    if not args.dry_run:
        state_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', suffix='.toml', encoding='utf-8', delete=False) as handle:
        handle.write(rendered)
        config_path = Path(handle.name)

    try:
        cmd = [sys.executable, '-B', '-m', 'tools.vm.matrix', 'run', args.suite, '--config', str(config_path)]
        if args.suite in LINUX_LAB_SUITES:
            cmd.append('--lab')
        if args.dry_run:
            cmd.append('--dry-run')
        if args.json:
            cmd.append('--json')
        return subprocess.run(cmd, cwd=repo_root, check=False).returncode
    finally:
        config_path.unlink(missing_ok=True)


if __name__ == '__main__':
    raise SystemExit(main())
