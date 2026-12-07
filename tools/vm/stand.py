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
LINUX_CONTENT_KEYS = {
    'linux-l3': 'linux_l3_content',
    'linux-l4': 'linux_l4_content',
    'linux-l5': 'linux_l5_content',
    'linux-proxy': 'linux_proxy_content',
}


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
    helper = win_bin / 'rosetun-helper-privileged.exe'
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


def build_and_stage(suite: str, stand: dict[str, Any], repo_root: Path) -> None:
    """Build release binaries and stage them into the stand's artifact directory."""
    if suite in LINUX_LAB_SUITES:
        content_key = LINUX_CONTENT_KEYS[suite]
        content_dir = Path(stand[content_key])
        artifacts_dir = content_dir / 'artifacts'
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        print('stand.py: building Linux release binaries...', file=sys.stderr, flush=True)
        subprocess.run(
            ['cargo', 'build', '--release', '-p', 'rosetun-helper-privileged', '-p', 'rosetun'],
            cwd=repo_root,
            check=True,
        )
        release_dir = repo_root / 'target' / 'release'
        for name in ('rosetun', 'rosetun-helper-privileged'):
            shutil.copy2(release_dir / name, artifacts_dir / name)
        # Keep guest scripts and provenance in sync with the repo checkout.
        guest_src = repo_root / 'tools' / 'vm' / 'linux' / 'guest'
        guest_dst = content_dir / 'guest'
        if guest_src.is_dir() and guest_dst.is_dir():
            for script in guest_src.glob('*.sh'):
                if (guest_dst / script.name).exists():
                    shutil.copy2(script, guest_dst / script.name)
        provenance = artifacts_dir / 'provenance.json'
        if provenance.is_file():
            if str(repo_root) not in sys.path:
                sys.path.insert(0, str(repo_root))
            from tools.vm.matrix.linux_l2 import source_identity

            identity = source_identity(repo_root)
            data = json.loads(provenance.read_text(encoding='utf-8'))
            data.update(identity)
            if not identity['source_dirty']:
                data.pop('source_dirty_digest', None)
            data['commit'] = identity['source_sha']
            artifacts_meta = data.get('artifacts')
            if isinstance(artifacts_meta, dict):
                for name in ('rosetun', 'rosetun-helper-privileged'):
                    if isinstance(artifacts_meta.get(name), dict) and (artifacts_dir / name).is_file():
                        artifacts_meta[name]['sha256'] = sha256_file(artifacts_dir / name)
            provenance.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
        return

    win_bin = Path(stand['win_bin'])
    win_bin.mkdir(parents=True, exist_ok=True)
    cargo_win = shutil.which('cargo.exe')
    if cargo_win:
        print('stand.py: building Windows release binaries via cargo.exe...', file=sys.stderr, flush=True)
        subprocess.run(
            [cargo_win, 'build', '--release', '-p', 'rosetun-helper-privileged', '-p', 'rosetun'],
            cwd=repo_root,
            check=True,
        )
    release_dir = repo_root / 'target' / 'release'
    for name in ('rosetun.exe', 'rosetun-helper-privileged.exe'):
        src = release_dir / name
        if not src.is_file():
            raise SystemExit(f'stand.py: missing built Windows binary: {src}')
        shutil.copy2(src, win_bin / name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Run a Rosetun QEMU matrix suite from one stand.toml.')
    parser.add_argument('suite', choices=SUITES, help='Matrix suite to run')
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
    args = parser.parse_args(argv)

    if not args.stand.is_file():
        raise SystemExit(f'stand.py: stand config not found: {args.stand}')
    stand = tomllib.loads(args.stand.read_text(encoding='utf-8'))

    repo_root = Path(__file__).resolve().parents[2]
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
        if args.dry_run:
            cmd.append('--dry-run')
        if args.build:
            cmd.append('--build')
        return subprocess.run(cmd, cwd=repo_root, check=False).returncode

    state_dir = Path(stand['state_root']) / args.suite

    if args.recover:
        cmd = [sys.executable, '-B', '-m', 'tools.vm.matrix', 'recover', '--state-directory', str(state_dir)]
        return subprocess.run(cmd, cwd=repo_root, check=False).returncode

    if args.build:
        build_and_stage(args.suite, stand, repo_root)

    try:
        rendered = render_config(args.suite, stand, state_dir, case=args.case)
    except FileNotFoundError as error:
        parser.exit(2, f'stand.py: {error}\n')
    if args.print_config:
        sys.stdout.write(rendered)
        return 0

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
