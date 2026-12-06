#!/usr/bin/env python3
"""Headless QEMU KVM stand runner for macOS Sonoma (OSX-KVM).

Creates a disposable qcow2 CoW overlay on top of an existing OSX-KVM
`mac_hdd_ng.img` and a copy of `OVMF_VARS`, boots Sonoma headless with
SSH port forwarding, copies and runs `guest/run-macos-pf.sh` over SSH,
and cleanly shuts down and deletes the overlay afterwards.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

DEFAULT_CPU = (
    'Skylake-Client,-hle,-rtm,kvm=on,vendor=GenuineIntel,+invtsc,'
    'vmware-cpuid-freq=on,+ssse3,+sse4.2,+popcnt,+avx,+aes,+xsave,+xsaveopt,check'
)
APPLESMC_OSK = 'ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc'
GUEST_SCRIPT = Path(__file__).resolve().parent / 'guest' / 'run-macos-pf.sh'


@dataclass(frozen=True)
class SonomaConfig:
    osx_kvm_dir: Path
    hdd_image: Path
    opencore_image: Path
    ovmf_code: Path
    ovmf_vars: Path
    qemu_executable: str = '/usr/bin/qemu-system-x86_64'
    qemu_img_executable: str = '/usr/bin/qemu-img'
    memory_mib: int = 4096
    vcpus: int = 4
    cpu: str = DEFAULT_CPU
    ssh_user: str = 'sandaar'
    ssh_port: int = 2222
    ssh_key: Path | None = None
    pkg_path: Path | None = None
    boot_timeout_seconds: int = 240
    mac_address: str = '52:54:00:c9:18:27'
    boot_keys: tuple[str, ...] = ()
    boot_keys_delay_seconds: int = 8


def load_macos_config(stand: dict[str, Any]) -> SonomaConfig:
    section = stand.get('macos')
    if not isinstance(section, dict):
        raise ValueError('stand.toml is missing a [macos] section')
    osx_kvm_dir = Path(section['osx_kvm_dir'])
    qemu = stand.get('qemu', {})
    ssh_key = Path(section['ssh_key']) if section.get('ssh_key') else None
    pkg_path = Path(section['pkg_path']) if section.get('pkg_path') else None
    return SonomaConfig(
        osx_kvm_dir=osx_kvm_dir,
        hdd_image=Path(section.get('hdd_image', osx_kvm_dir / 'mac_hdd_ng.img')),
        opencore_image=Path(section.get('opencore_image', osx_kvm_dir / 'OpenCore' / 'OpenCore.qcow2')),
        ovmf_code=Path(section.get('ovmf_code', osx_kvm_dir / 'OVMF_CODE_4M.fd')),
        ovmf_vars=Path(section.get('ovmf_vars', osx_kvm_dir / 'OVMF_VARS-1920x1080.fd')),
        qemu_executable=str(section.get('qemu_executable', qemu.get('executable', '/usr/bin/qemu-system-x86_64'))),
        qemu_img_executable=str(section.get('qemu_img_executable', qemu.get('image_executable', '/usr/bin/qemu-img'))),
        memory_mib=int(section.get('memory_mib', 4096)),
        vcpus=int(section.get('vcpus', 4)),
        cpu=str(section.get('cpu', DEFAULT_CPU)),
        ssh_user=str(section.get('ssh_user', 'sandaar')),
        ssh_port=int(section.get('ssh_port', 2222)),
        ssh_key=ssh_key,
        pkg_path=pkg_path,
        boot_timeout_seconds=int(section.get('boot_timeout_seconds', 240)),
        mac_address=str(section.get('mac_address', '52:54:00:c9:18:27')),
        boot_keys=tuple(section.get('boot_keys', [])),
        boot_keys_delay_seconds=int(section.get('boot_keys_delay_seconds', 8)),
    )


def validate_paths(cfg: SonomaConfig) -> None:
    required = [
        ('hdd_image', cfg.hdd_image),
        ('opencore_image', cfg.opencore_image),
        ('ovmf_code', cfg.ovmf_code),
        ('ovmf_vars', cfg.ovmf_vars),
    ]
    if cfg.ssh_key is not None:
        required.append(('ssh_key', cfg.ssh_key))
    if cfg.pkg_path is not None:
        required.append(('pkg_path', cfg.pkg_path))
    for name, path in required:
        if not path.is_file():
            raise FileNotFoundError(f'missing macOS stand file ({name}): {path}')


def build_overlay_command(cfg: SonomaConfig, overlay_path: Path) -> list[str]:
    return [
        cfg.qemu_img_executable,
        'create',
        '-f',
        'qcow2',
        '-F',
        'qcow2',
        '-b',
        str(cfg.hdd_image),
        str(overlay_path),
    ]


def build_qemu_command(
    cfg: SonomaConfig,
    overlay_hdd: Path,
    vars_copy: Path,
    *,
    headless: bool = True,
    monitor_socket: Path | None = None,
) -> list[str]:
    cores = max(1, cfg.vcpus // 2)
    args = [
        cfg.qemu_executable,
        '-enable-kvm',
        '-m',
        str(cfg.memory_mib),
        '-cpu',
        cfg.cpu,
        '-machine',
        'q35',
        '-smp',
        f'{cfg.vcpus},cores={cores},sockets=1',
        '-device',
        'qemu-xhci,id=xhci',
        '-device',
        'usb-kbd,bus=xhci.0',
        '-device',
        'usb-tablet,bus=xhci.0',
        '-device',
        'usb-ehci,id=ehci',
        '-device',
        f'isa-applesmc,osk={APPLESMC_OSK}',
        '-drive',
        f'if=pflash,format=raw,readonly=on,file={cfg.ovmf_code}',
        '-drive',
        f'if=pflash,format=raw,file={vars_copy}',
        '-smbios',
        'type=2',
        '-device',
        'ich9-intel-hda',
        '-device',
        'hda-duplex',
        '-device',
        'ich9-ahci,id=sata',
        '-drive',
        f'id=OpenCoreBoot,if=none,snapshot=on,format=qcow2,file={cfg.opencore_image}',
        '-device',
        'ide-hd,bus=sata.2,drive=OpenCoreBoot',
        '-drive',
        f'id=MacHDD,if=none,format=qcow2,file={overlay_hdd}',
        '-device',
        'ide-hd,bus=sata.4,drive=MacHDD',
        '-netdev',
        f'user,id=net0,hostfwd=tcp:127.0.0.1:{cfg.ssh_port}-:22',
        '-device',
        f'virtio-net-pci,netdev=net0,id=net0,mac={cfg.mac_address}',
        '-device',
        'vmware-svga',
    ]
    if monitor_socket is not None:
        args.extend(['-monitor', f'unix:{monitor_socket},server,nowait'])
    if headless:
        args.extend(['-display', 'none', '-serial', 'none'])
    return args


def send_monitor_keys(monitor_socket: Path, keys: tuple[str, ...]) -> None:
    if not keys or not monitor_socket.exists():
        return
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5.0)
        sock.connect(str(monitor_socket))
        for key in keys:
            sock.sendall(f'sendkey {key}\n'.encode('ascii'))
            time.sleep(0.5)


def ssh_base_args(cfg: SonomaConfig) -> list[str]:
    args = [
        '-o',
        'BatchMode=yes',
        '-o',
        'StrictHostKeyChecking=no',
        '-o',
        'UserKnownHostsFile=/dev/null',
        '-o',
        'ConnectTimeout=5',
        '-p',
        str(cfg.ssh_port),
    ]
    if cfg.ssh_key is not None:
        args.extend(['-i', str(cfg.ssh_key)])
    return args


def scp_base_args(cfg: SonomaConfig) -> list[str]:
    args = [
        '-o',
        'BatchMode=yes',
        '-o',
        'StrictHostKeyChecking=no',
        '-o',
        'UserKnownHostsFile=/dev/null',
        '-o',
        'ConnectTimeout=5',
        '-P',
        str(cfg.ssh_port),
    ]
    if cfg.ssh_key is not None:
        args.extend(['-i', str(cfg.ssh_key)])
    return args


def wait_for_ssh(cfg: SonomaConfig, proc: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + cfg.boot_timeout_seconds
    target = f'{cfg.ssh_user}@127.0.0.1'
    last_err = ''
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f'QEMU exited early with code {proc.returncode}')
        probe = subprocess.run(
            ['ssh', *ssh_base_args(cfg), target, 'true'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if probe.returncode == 0:
            return
        err = (probe.stderr or '').strip()
        if err:
            last_err = err.splitlines()[-1]
        time.sleep(3)
    detail = f' (last ssh error: {last_err})' if last_err else ''
    raise TimeoutError(f'macOS SSH did not become ready within {cfg.boot_timeout_seconds}s{detail}')


def run_guest_checks(cfg: SonomaConfig) -> int:
    target = f'{cfg.ssh_user}@127.0.0.1'
    subprocess.run(
        ['scp', *scp_base_args(cfg), str(GUEST_SCRIPT), f'{target}:/tmp/run-macos-pf.sh'],
        check=True,
    )
    remote_args = ['sudo', 'bash', '/tmp/run-macos-pf.sh']
    if cfg.pkg_path is not None:
        subprocess.run(
            ['scp', *scp_base_args(cfg), str(cfg.pkg_path), f'{target}:/tmp/rosetun.pkg'],
            check=True,
        )
        remote_args.extend(['--pkg', '/tmp/rosetun.pkg'])
    result = subprocess.run(
        ['ssh', *ssh_base_args(cfg), target, *remote_args],
        check=False,
    )
    return result.returncode


def run_suite(
    cfg: SonomaConfig,
    *,
    dry_run: bool = False,
    keep_overlay: bool = False,
    headless: bool = True,
    connect_running: bool = False,
) -> int:
    if connect_running:
        if cfg.pkg_path is not None and not cfg.pkg_path.is_file():
            raise FileNotFoundError(f'missing macOS stand file (pkg_path): {cfg.pkg_path}')
        return run_guest_checks(cfg)

    validate_paths(cfg)
    if dry_run:
        fake_overlay = Path('/tmp/rosetun-sonoma/mac_hdd_overlay.qcow2')
        fake_vars = Path('/tmp/rosetun-sonoma/OVMF_VARS.fd')
        print('Overlay command:', ' '.join(build_overlay_command(cfg, fake_overlay)))
        print('QEMU command:', ' '.join(build_qemu_command(cfg, fake_overlay, fake_vars, headless=headless)))
        print('Guest script:', GUEST_SCRIPT)
        return 0

    work_dir = Path(tempfile.mkdtemp(prefix='rosetun-sonoma-'))
    overlay = work_dir / 'mac_hdd_overlay.qcow2'
    vars_copy = work_dir / 'OVMF_VARS.fd'
    proc: subprocess.Popen[bytes] | None = None
    try:
        subprocess.run(build_overlay_command(cfg, overlay), check=True)
        shutil.copy2(cfg.ovmf_vars, vars_copy)
        monitor_socket = work_dir / 'monitor.sock'
        qemu_cmd = build_qemu_command(
            cfg,
            overlay,
            vars_copy,
            headless=headless,
            monitor_socket=monitor_socket,
        )
        stdio = subprocess.DEVNULL if headless else None
        proc = subprocess.Popen(qemu_cmd, stdout=stdio, stderr=stdio)
        if cfg.boot_keys:
            time.sleep(cfg.boot_keys_delay_seconds)
            if proc.poll() is None:
                send_monitor_keys(monitor_socket, cfg.boot_keys)
        wait_for_ssh(cfg, proc)

        rc = run_guest_checks(cfg)
        target = f'{cfg.ssh_user}@127.0.0.1'
        subprocess.run(
            ['ssh', *ssh_base_args(cfg), target, 'sudo', 'shutdown', '-h', 'now'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=10)
        return rc
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        if keep_overlay:
            print(f'sonoma_stand.py: kept overlay in {work_dir}', file=sys.stderr)
        else:
            shutil.rmtree(work_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Run Rosetun macOS Sonoma pf stand checks via QEMU KVM.')
    parser.add_argument('--stand', type=Path, default=Path.home() / 'stand.toml')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--keep-overlay', action='store_true')
    parser.add_argument('--gui', action='store_true', help='Show the QEMU window instead of running headless')
    parser.add_argument(
        '--connect-running',
        action='store_true',
        help='Skip launching QEMU and run checks against an already-running macOS VM on ssh_port',
    )
    args = parser.parse_args(argv)

    if not args.stand.is_file():
        raise SystemExit(f'sonoma_stand.py: stand config not found: {args.stand}')
    stand = tomllib.loads(args.stand.read_text(encoding='utf-8'))
    try:
        cfg = load_macos_config(stand)
        return run_suite(
            cfg,
            dry_run=args.dry_run,
            keep_overlay=args.keep_overlay,
            headless=not args.gui,
            connect_running=args.connect_running,
        )
    except (FileNotFoundError, ValueError) as error:
        raise SystemExit(f'sonoma_stand.py: {error}') from error


if __name__ == '__main__':
    raise SystemExit(main())
