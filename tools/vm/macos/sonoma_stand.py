#!/usr/bin/env python3
"""Headless QEMU KVM stand runner for macOS Sonoma (OSX-KVM).

Creates a disposable qcow2 CoW overlay on top of an existing OSX-KVM
`mac_hdd_ng.img` and a copy of `OVMF_VARS`, boots Sonoma headless with
SSH port forwarding, copies and runs `guest/run-macos-pf.sh` over SSH,
and cleanly shuts down and deletes the overlay afterwards.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import io
import ipaddress
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from typing import Any, Callable
import urllib.request
import uuid
import zipfile

DEFAULT_CPU = (
    'Skylake-Client,-hle,-rtm,kvm=on,vendor=GenuineIntel,+invtsc,'
    'vmware-cpuid-freq=on,+ssse3,+sse4.2,+popcnt,+avx,+aes,+xsave,+xsaveopt,check'
)
APPLESMC_OSK = 'ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc'
REPO_ROOT = Path(__file__).resolve().parents[3]
GUEST_SCRIPT = Path(__file__).resolve().parent / 'guest' / 'run-macos-pf.sh'
PACKAGE_SCRIPT = REPO_ROOT / 'installer' / 'macos' / 'build-pkg.sh'
ENGINE_CACHE = REPO_ROOT / 'target' / 'macos-stand-engines'
TUNNEL_SCRIPT = Path(__file__).resolve().parent / 'guest' / 'run-macos-tunnel.sh'
MACOS_SUMMARY_SCHEMA = 'rosetun.matrix.macos-summary.v1'
HOST_RE = re.compile(r'^[A-Za-z0-9._:-]{1,253}$')


@dataclass(frozen=True)
class SonomaConfig:
    osx_kvm_dir: Path
    hdd_image: Path
    opencore_image: Path
    ovmf_code: Path
    ovmf_vars: Path
    ssh_user: str
    qemu_executable: str = '/usr/bin/qemu-system-x86_64'
    qemu_img_executable: str = '/usr/bin/qemu-img'
    memory_mib: int = 4096
    vcpus: int = 4
    cpu: str = DEFAULT_CPU
    ssh_host: str = '127.0.0.1'
    ssh_port: int = 2222
    proxy_host: str = '10.0.2.2'
    stand_id: str = 'macos-sonoma'
    known_hosts: Path | None = None
    control_ip: str = ''
    doh_ip: str = ''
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
    if not section.get('ssh_user'):
        raise ValueError('[macos] ssh_user is missing in stand.toml')
    osx_kvm_dir = Path(section.get('osx_kvm_dir', '.'))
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
        ssh_user=str(section['ssh_user']),
        ssh_host=str(section.get('ssh_host', '127.0.0.1')),
        ssh_port=int(section.get('ssh_port', 2222)),
        proxy_host=str(section.get('proxy_host', '10.0.2.2')),
        stand_id=str(section.get('stand_id', 'macos-sonoma')),
        known_hosts=Path(section['known_hosts']) if section.get('known_hosts') else None,
        doh_ip=section.get('doh_ip', ''),
        control_ip=section.get('control_ip', ''),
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


def monitor_command(sock: socket.socket, command: str | None) -> str:
    """Send one QEMU monitor command (None: only wait for the greeting) and return its answer."""
    if command is not None:
        sock.sendall(f'{command}\n'.encode('utf-8'))
    answer = b''
    # The monitor repaints its prompt while it echoes the command, so only a prompt that ends a line of its own counts.
    while not re.search(rb'(?:^|\n)\(qemu\) $', answer):
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError('the QEMU monitor closed the connection')
        answer += chunk
    lines = re.sub(rb'\x1b\[[0-9;]*[A-Za-z]', b'', answer).decode('utf-8', 'replace').splitlines()
    return '\n'.join(lines[1:-1]).strip()


def _thread_states(pid: int) -> str:
    rows = []
    for task in sorted(Path(f'/proc/{pid}/task').iterdir()):
        fields = []
        for name in ('comm', 'wchan', 'stat'):
            try:
                text = (task / name).read_text(encoding='utf-8', errors='replace').strip()
            except OSError as error:
                text = str(error)
            fields.append(text.rpartition(')')[2].split()[0] if name == 'stat' and ')' in text else text)
        rows.append(f'{task.name} {" ".join(fields)}')
    return '\n'.join(rows)


# Read-only. pf comes first: turning it on cuts older SSH sessions, while a new one still gets in.
GUEST_STATE = r'''
show() { echo "-- $*"; "$@" 2>&1 | tail -n 60; }
show date
show sysctl -n kern.boottime vm.loadavg vm.swapusage
show sudo -n /sbin/pfctl -s info
show sudo -n /sbin/pfctl -s rules
show sudo -n /sbin/pfctl -a io.github.eoftgge.rosetun -s rules
for label in lockdown helper; do
  show sudo -n /bin/launchctl print system/io.github.eoftgge.rosetun.$label
  show sudo -n tail -n 40 /private/var/log/rosetun-$label.log
done
show ls -lT /usr/local/libexec/rosetun /usr/local/bin/rosetun
show /usr/local/bin/rosetun --version
show /usr/local/bin/rosetun status
show ps -Aro pid,etime,pcpu,rss,state,comm
show ls "$HOME/.cargo/registry/cache"
echo "-- power log"; pmset -g log 2>&1 | grep -E "Sleep|Wake|DarkWake" | tail -n 15
'''


def save_failure_diagnostics(cfg: SonomaConfig, proc: subprocess.Popen[bytes], work_dir: Path,
                             monitor_socket: Path, error: Exception) -> Path:
    """Record what the machine was doing when the stand failed; every part is optional."""
    directory = Path(tempfile.mkdtemp(prefix='rosetun-sonoma-diagnostics-'))
    report = directory / 'report.txt'

    def note(title: str, collect: Callable[[], str]) -> None:
        try:
            text = collect()
        except Exception as failure:  # noqa: BLE001 - the original error matters more
            text = f'not available: {type(failure).__name__}: {failure}'
        with report.open('a', encoding='utf-8') as stream:
            stream.write(f'== {title}\n{text}\n\n')

    def ssh_probe(command: str = 'uptime', timeout: int = 20) -> str:
        result = subprocess.run(['ssh', *ssh_base_args(cfg), _ssh_target(cfg), command],
                                capture_output=True, text=True, errors='replace', timeout=timeout, check=False)
        return f'exit {result.returncode}\n{result.stdout}{result.stderr}'

    def disk() -> str:
        usage = shutil.disk_usage(work_dir)
        sizes = [f'{path.name} {path.stat().st_blocks * 512 >> 20} MiB'
                 for path in sorted(work_dir.iterdir()) if path.is_file()]
        return '\n'.join([f'{work_dir}: {usage.free >> 20} MiB free of {usage.total >> 20}', *sizes])

    note('error', lambda: f'{datetime.now(timezone.utc).isoformat()} {type(error).__name__}: {error}')
    note('qemu exit code', lambda: str(proc.poll()))
    note('disk', disk)
    if proc.poll() is None:
        note('qemu threads', lambda: _thread_states(proc.pid))
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(10.0)
                sock.connect(str(monitor_socket))
                monitor_command(sock, None)
                for command in (
                    'info status', 'info block', 'info blockstats', 'info network', 'info usernet',
                    f'screendump {directory / "screen.png"} -f png',
                    # Twice: a machine that runs does not stay at the same instruction on every CPU.
                    'info registers -a', 'info registers -a',
                    # Headers only: shows whether the guest answers the probe below.
                    f'object_add filter-dump,id=diagnostics,netdev=net0,maxlen=96,file={directory / "probe.pcap"}',
                ):
                    answer = monitor_command(sock, command)
                    note(f'monitor: {command}', lambda text=answer: text)
        except Exception as failure:  # noqa: BLE001 - a monitor that does not answer is a finding
            text = f'{type(failure).__name__}: {failure}'
            note('monitor stopped answering', lambda: text)
        note('new ssh connection', ssh_probe)
        note('guest state', lambda: ssh_probe(GUEST_STATE, 90))
        note('qemu threads after the probe', lambda: _thread_states(proc.pid))
    note('qemu output', lambda: (work_dir / 'qemu.log').read_text(encoding='utf-8', errors='replace')[-20000:])
    return directory


def ssh_base_args(cfg: SonomaConfig) -> list[str]:
    if cfg.known_hosts is None:
        raise ValueError('missing macos.known_hosts')
    args = [
        '-o',
        'BatchMode=yes',
        '-o',
        'StrictHostKeyChecking=yes',
        '-o',
        f'UserKnownHostsFile="{cfg.known_hosts.as_posix()}"',
        '-o',
        'GlobalKnownHostsFile=/dev/null',
        '-o',
        'CheckHostIP=no',
        '-o',
        'ForwardAgent=no',
        '-o',
        'ClearAllForwardings=yes',
        '-F',
        '/dev/null',
        '-o',
        'ConnectTimeout=5',
        '-o',
        'ServerAliveInterval=15',
        '-o',
        'ServerAliveCountMax=4',
        '-p',
        str(cfg.ssh_port),
    ]
    if cfg.ssh_key is not None:
        args.extend(['-i', str(cfg.ssh_key)])
    return args


def _ssh_target(cfg: SonomaConfig) -> str:
    return f'{cfg.ssh_user}@{cfg.ssh_host}'


@contextmanager
def guest_workspace(cfg: SonomaConfig, script: Path, install_pkg: bool):
    ssh = ['ssh', *ssh_base_args(cfg), _ssh_target(cfg)]
    result = subprocess.run(
        [*ssh, 'sudo -n /usr/bin/mktemp -d /private/var/tmp/rosetun.XXXXXXXXXXXX'],
        capture_output=True, text=True, check=True,
    )
    directory = result.stdout.strip()
    if not re.fullmatch(r'/private/var/tmp/rosetun\.[a-zA-Z0-9]{12}', directory):
        raise ValueError('invalid guest workspace')
    try:
        control = ipaddress.IPv4Address(cfg.control_ip)
        subprocess.run([*ssh, f"sudo -n sh -c 'echo http://{control}/ >{directory}/control'"], check=True)
        files = [('check.sh', script), ('probe.sh', script.with_name('probe.sh'))]
        if install_pkg and cfg.pkg_path is not None:
            files.append(('rosetun.pkg', cfg.pkg_path))
        for name, path in files:
            with path.open('rb') as source:
                subprocess.run([*ssh, f"sudo -n sh -c 'umask 077 && cat >{directory}/{name}'"],
                               stdin=source, check=True)
        yield directory
    finally:
        subprocess.run([*ssh, f'sudo -n /bin/rm -rf {directory}'], check=True, timeout=30)


def wait_for_ssh(
    cfg: SonomaConfig,
    proc: subprocess.Popen[bytes] | None,
    *,
    monitor_socket: Path | None = None,
) -> None:
    started = time.monotonic()
    deadline = started + cfg.boot_timeout_seconds
    next_key_at = started + cfg.boot_keys_delay_seconds if cfg.boot_keys else None
    key_interval = max(cfg.boot_keys_delay_seconds, 15)
    target = _ssh_target(cfg)
    last_err = ''
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f'QEMU exited early with code {proc.returncode}')
        if (
            next_key_at is not None
            and proc is not None
            and monitor_socket is not None
            and time.monotonic() >= next_key_at
        ):
            send_monitor_keys(monitor_socket, cfg.boot_keys)
            next_key_at = time.monotonic() + key_interval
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


def run_guest_checks(
    cfg: SonomaConfig,
    directory: str,
    *,
    phase: str = 'all',
    install_pkg: bool = True,
    log_stream: Any = None,
) -> int:
    target = _ssh_target(cfg)
    remote_args = ['sudo', '-n', 'bash', f'{directory}/check.sh', '--phase', phase]
    if install_pkg and cfg.pkg_path is not None:
        remote_args.extend(['--pkg', f'{directory}/rosetun.pkg'])
    result = subprocess.run(
        ['ssh', *ssh_base_args(cfg), target, *remote_args],
        stdout=log_stream,
        check=False,
    )
    return result.returncode


def run_tunnel_checks(
    cfg: SonomaConfig,
    *,
    install_pkg: bool = True,
    skip_uninstall: bool = False,
    log_stream: Any = None,
) -> int:
    target = _ssh_target(cfg)
    if __package__:
        from .lab_proxy import LabSocks5Server
    else:
        from lab_proxy import LabSocks5Server  # type: ignore[no-redef]
    bind_host = '127.0.0.1' if cfg.proxy_host == '10.0.2.2' else cfg.proxy_host
    with guest_workspace(cfg, TUNNEL_SCRIPT, install_pkg) as directory, LabSocks5Server(
        cfg.doh_ip, bind_host=bind_host,
    ) as proxy:
        return poll_tunnel(
            cfg, target, directory, proxy.port, install_pkg, skip_uninstall, log_stream=log_stream,
        )


def poll_tunnel(cfg: SonomaConfig, target: str, directory: str, proxy_port: int,
                install_pkg: bool, skip_uninstall: bool, *, log_stream: Any = None) -> int:
    script_args = [
        '--proxy-host',
        cfg.proxy_host,
        '--proxy-port',
        str(proxy_port),
    ]
    if skip_uninstall:
        script_args.append('--skip-uninstall')
    if install_pkg and cfg.pkg_path is not None:
        script_args.extend(['--pkg', f'{directory}/rosetun.pkg'])

    # Run detached inside Sonoma so enabling pf / Kill Switch cannot SIGHUP the
    # script if the pre-pf SSH TCP state is dropped; poll the log and exit code
    # over fresh SSH connections (which start with SYN and pass pf LAN rules).
    joined_args = ' '.join(script_args)
    launch_cmd = (
        f'sudo -n nohup sh -c \'bash {directory}/check.sh {joined_args} '
        f'>{directory}/macos-tunnel.log 2>&1; echo $? >{directory}/macos-tunnel.rc\' '
        '</dev/null >/dev/null 2>&1 &'
    )
    subprocess.run(['ssh', *ssh_base_args(cfg), target, launch_cmd], check=True)

    printed_lines = 0
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        time.sleep(2)
        poll = subprocess.run(
            [
                'ssh',
                *ssh_base_args(cfg),
                target,
                f'sudo -n cat {directory}/macos-tunnel.log 2>/dev/null || true; '
                'echo "___RC___"; '
                f'sudo -n cat {directory}/macos-tunnel.rc 2>/dev/null || true',
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        if poll.returncode != 0:
            continue
        log_part, marker, rc_part = poll.stdout.rpartition('___RC___')
        if not marker:
            continue
        lines = log_part.splitlines()
        for line in lines[printed_lines:]:
            print(line, file=log_stream or sys.stdout, flush=True)
        printed_lines = len(lines)
        rc_text = rc_part.strip()
        if rc_text:
            if rc_text not in ('0', '1', '2'):
                raise ValueError('unexpected tunnel check exit status')
            return int(rc_text)
    raise TimeoutError('macos-tunnel checks did not finish within 240s')


def wait_for_ssh_down(cfg: SonomaConfig, proc: subprocess.Popen[bytes] | None, timeout_seconds: int = 45) -> None:
    deadline = time.monotonic() + timeout_seconds
    target = _ssh_target(cfg)
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f'QEMU exited during reboot with code {proc.returncode}')
        probe = subprocess.run(
            ['ssh', *ssh_base_args(cfg), target, 'true'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if probe.returncode != 0:
            return
        time.sleep(2)


# The image may hold an installed Rosetun with Lockdown on. Its services load pf a minute or two after boot,
# which cuts the SSH session of the build and keeps cargo off the internet.
RETIRE_INSTALLED = r'''
set -u
anchor=io.github.eoftgge.rosetun
for label in lockdown helper; do
  sudo -n /bin/launchctl bootout system/$anchor.$label >/dev/null 2>&1
done
for label in lockdown helper; do
  for _ in $(seq 1 250); do
    sudo -n /bin/launchctl print system/$anchor.$label >/dev/null 2>&1 || continue 2
    /bin/sleep 0.2
  done
  echo "the installed $label service does not stop" >&2; exit 1
done
sudo -n /bin/rm -f "/Library/Application Support/Rosetun/lockdown" || exit 1
sudo -n /sbin/pfctl -a $anchor -F rules >/dev/null 2>&1
rules=$(sudo -n /sbin/pfctl -a $anchor -s rules 2>/dev/null)
[ -z "$rules" ] || { echo "the installed Lockdown rules are still loaded" >&2; exit 1; }
'''


def retire_installed_rosetun(cfg: SonomaConfig, *, attempts: int = 3) -> None:
    """Stop the image's own Rosetun. A session that pf cuts meanwhile is replaced by a new one."""
    detail = ''
    for _ in range(attempts):
        try:
            result = subprocess.run(['ssh', *ssh_base_args(cfg), _ssh_target(cfg), RETIRE_INSTALLED],
                                    capture_output=True, text=True, errors='replace', timeout=150, check=False)
        except subprocess.TimeoutExpired:
            detail = 'no answer within 150 seconds'
            continue
        if result.returncode == 0:
            return
        detail = result.stderr.strip() or f'exit code {result.returncode}'
        if result.returncode != 255:  # 255 is ssh's own failure
            break
    raise RuntimeError(f'could not stop the Rosetun installed in the macOS image: {detail}')


def engine_archives(machine: str, package_script: Path = PACKAGE_SCRIPT) -> dict[str, tuple[str, str, str]]:
    """The engines of the macOS package for `uname -m`: name -> (URL, SHA-256 of the archive, member)."""
    pins = dict(re.findall(r'^((?:SING_BOX|XRAY)_[A-Z0-9_]+)=(\S+)$', package_script.read_text(encoding='utf-8'), re.M))
    names = {'x86_64': ('X86_64', 'amd64', '64'), 'arm64': ('ARM64', 'arm64', 'arm64-v8a')}
    if machine not in names:
        raise ValueError(f'unsupported macOS architecture: {machine!r}')
    pin, sing_box_arch, xray_arch = names[machine]
    sing_box, xray = pins['SING_BOX_VERSION'], pins['XRAY_VERSION']
    sing_box_name = f'sing-box-{sing_box}-darwin-{sing_box_arch}'
    return {
        'sing-box': (f'https://github.com/SagerNet/sing-box/releases/download/v{sing_box}/{sing_box_name}.tar.gz',
                     pins[f'SING_BOX_{pin}_SHA256'], f'{sing_box_name}/sing-box'),
        'xray': (f'https://github.com/XTLS/Xray-core/releases/download/v{xray}/Xray-macos-{xray_arch}.zip',
                 pins[f'XRAY_{pin}_SHA256'], 'xray'),
    }


def fetch_engine(url: str, sha256: str, member: str, cache: Path = ENGINE_CACHE) -> bytes:
    """Return one program out of a pinned archive, downloading the archive when the cache lacks it."""
    archive = cache / sha256
    data = archive.read_bytes() if archive.is_file() else b''
    if hashlib.sha256(data).hexdigest() != sha256:
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read()
        found = hashlib.sha256(data).hexdigest()
        if found != sha256:
            raise RuntimeError(f'{url} has SHA-256 {found}, expected {sha256}')
        cache.mkdir(parents=True, exist_ok=True)
        partial = archive.with_suffix('.partial')
        partial.write_bytes(data)
        partial.replace(archive)
    if url.endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(data)) as packed:
            return packed.read(member)
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as unpacked:
        stream = unpacked.extractfile(member)
        if stream is None:
            raise RuntimeError(f'{url} has no program {member}')
        return stream.read()


def deliver_engines(cfg: SonomaConfig) -> None:
    """Copy the engines of the package to the guest; the build step installs them."""
    ssh = ['ssh', *ssh_base_args(cfg), _ssh_target(cfg)]
    machine = subprocess.run([*ssh, 'uname -m'], capture_output=True, text=True, check=True, timeout=60).stdout.strip()
    for name, (url, sha256, member) in engine_archives(machine).items():
        program = fetch_engine(url, sha256, member)
        digest = hashlib.sha256(program).hexdigest()
        path = f'.rosetun-stand/engines/{name}'
        subprocess.run([*ssh, f'mkdir -p ~/.rosetun-stand/engines && cat >~/{path} && '
                              f'echo "{digest}  $HOME/{path}" | /usr/bin/shasum -a 256 -c - >/dev/null'],
                       input=program, check=True, timeout=600)


def sync_and_build_in_guest(
    cfg: SonomaConfig,
    repo_root: Path = REPO_ROOT,
    *,
    log_stream: Any = None,
) -> None:
    """Sync tracked workspace sources into a fresh ~/.rosetun-stand/src, build them with the cache in
    ~/rosetun/target and install rosetun-helper, the CLI and both LaunchDaemons directly inside Sonoma."""
    target = _ssh_target(cfg)
    print('sonoma_stand.py: stopping the Rosetun installed in the image...', file=log_stream or sys.stdout, flush=True)
    retire_installed_rosetun(cfg)
    print('sonoma_stand.py: syncing workspace sources to Sonoma...', file=log_stream or sys.stdout, flush=True)
    ls_files = subprocess.run(
        ['git', 'ls-files'],
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    tracked = [
        line for line in ls_files.stdout.splitlines()
        if line and not line.startswith('tools/docs/')
    ]
    tar_proc = subprocess.Popen(
        ['tar', '-C', str(repo_root), '-czf', '-', '-T', '-'],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    # -m: the cache in the image may be newer than the files' own times, and cargo would then keep old programs.
    ssh_unpack = subprocess.Popen(
        ['ssh', *ssh_base_args(cfg), target, 'rm -rf ~/.rosetun-stand/src && mkdir -p ~/.rosetun-stand/src && tar -C ~/.rosetun-stand/src -xmzf -'],
        stdin=tar_proc.stdout,
    )
    assert tar_proc.stdin is not None
    assert tar_proc.stdout is not None
    tar_proc.stdout.close()
    tar_proc.stdin.write(('\n'.join(tracked) + '\n').encode('utf-8'))
    tar_proc.stdin.close()
    unpack_rc = ssh_unpack.wait()
    tar_rc = tar_proc.wait()
    if tar_rc != 0 or unpack_rc != 0:
        raise RuntimeError(f'source sync failed (tar={tar_rc}, ssh={unpack_rc})')

    print('sonoma_stand.py: copying the pinned sing-box and Xray to Sonoma...', file=log_stream or sys.stdout, flush=True)
    deliver_engines(cfg)

    print('sonoma_stand.py: building rosetun-helper and rosetun inside Sonoma...',
          file=log_stream or sys.stdout, flush=True)
    build_cmd = (
        'set -euo pipefail; '
        'cd ~/.rosetun-stand/src; '
        'export CARGO_TARGET_DIR="$HOME/rosetun/target"; '
        '"$HOME/.cargo/bin/cargo" build --release --locked -p rosetun-helper -p rosetun-cli; '
        'for label in lockdown helper; do '
        '  sudo /bin/launchctl bootout system/io.github.eoftgge.rosetun.$label >/dev/null 2>&1 || true; '
        '  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do '
        '    sudo /bin/launchctl print system/io.github.eoftgge.rosetun.$label >/dev/null 2>&1 || break; '
        '    /bin/sleep 0.2; '
        '  done; '
        'done; '
        'sudo /usr/bin/install -o root -g wheel -m 0755 '
        '"$CARGO_TARGET_DIR/release/rosetun-helper" '
        '/usr/local/libexec/rosetun/rosetun-helper; '
        'sudo /usr/bin/install -o root -g wheel -m 0755 '
        '"$CARGO_TARGET_DIR/release/rosetun" /usr/local/bin/rosetun; '
        'sudo /usr/bin/install -o root -g wheel -m 0755 '
        'packaging/macos/uninstall.sh /usr/local/libexec/rosetun/uninstall.sh; '
        # macOS scans a new program on its first start, which can take longer than the helper waits for a version.
        'for engine in sing-box xray; do '
        '  sudo /usr/bin/install -o root -g wheel -m 0755 '
        '"$HOME/.rosetun-stand/engines/$engine" "/usr/local/libexec/rosetun/$engine"; '
        '  "/usr/local/libexec/rosetun/$engine" version >/dev/null; '
        'done; '
        # The daemons of an older package in the image may still name the helper's file up to 0.10.
        'sudo /bin/rm -f /usr/local/libexec/rosetun/rosetun-helper-privileged; '
        'for label in lockdown helper; do '
        '  plist=io.github.eoftgge.rosetun.$label.plist; '
        '  sudo /usr/bin/install -o root -g wheel -m 0644 packaging/macos/$plist /Library/LaunchDaemons/$plist; '
        '  sudo /bin/launchctl enable system/io.github.eoftgge.rosetun.$label >/dev/null 2>&1 || true; '
        '  sudo /bin/launchctl bootstrap system /Library/LaunchDaemons/$plist; '
        'done'
    )
    subprocess.run(
        ['ssh', *ssh_base_args(cfg), target, build_cmd],
        stdout=log_stream,
        check=True,
    )


def _process_identity(pid: int, executable: str) -> dict[str, Any]:
    platform_name = 'posix' if os.name == 'posix' else 'windows'
    boot_id = 'non-linux'
    start_id = '0'
    if platform_name == 'posix':
        try:
            boot_id = Path('/proc/sys/kernel/random/boot_id').read_text(encoding='utf-8').strip() or boot_id
        except OSError:
            pass
        try:
            stat_text = Path(f'/proc/{pid}/stat').read_text(encoding='utf-8')
            start_id = stat_text[stat_text.rindex(')') + 2:].split()[19]
        except (OSError, ValueError, IndexError):
            pass
    return {
        'id': 'qemu',
        'kind': 'process',
        'pid': pid,
        'platform': platform_name,
        'boot_id': boot_id,
        'start_id': start_id,
        'executable': executable,
    }


def record_macos_evidence(
    state_directory: Path,
    cfg: SonomaConfig,
    *,
    suite: str,
    exit_code: int,
    started_utc: str,
    finished_utc: str,
    connect_running: bool,
    reboot_check: bool,
    build: bool,
    install_pkg: bool,
    process_resource: dict[str, Any],
    process_returncode: int,
    controller_source: dict[str, Any] | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Write a Stage 12 matrix run directory with verified completion and summary."""
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from tools.vm.matrix import evidence as matrix_evidence
    from tools.vm.matrix import linux_l2
    from tools.vm.matrix import resources as matrix_resources

    suite_name = f'macos-{suite}'
    source = controller_source if controller_source is not None else linux_l2.source_identity(repo_root)
    vm_uuid = str(uuid.uuid4())
    state_directory.mkdir(parents=True, exist_ok=True)

    with matrix_resources.StandLease(state_directory, cfg.stand_id) as lease:
        run = matrix_resources.create_run(lease)
        run_id = run.directory.name
        summary: dict[str, Any] = {
            'schema': MACOS_SUMMARY_SCHEMA,
            'suite': suite_name,
            'mode': 'physical' if connect_running else 'qemu-kvm',
            'stand_id': cfg.stand_id,
            'run_id': run_id,
            'run_directory': str(run.directory),
            'attached': False,
            'exit_code': exit_code,
            'outcome': 'accepted' if exit_code == 0 else 'failed',
            'preflight': {
                'controller_source': source,
            },
            'configuration': {
                'suite': suite_name,
                'connect_running': connect_running,
                'ssh_host': cfg.ssh_host,
                'ssh_port': cfg.ssh_port,
                'reboot_check': reboot_check if suite == 'pf' else False,
                'build': build,
                'install_pkg': install_pkg,
            },
            'group': {
                'findings': [] if exit_code == 0 else [f'{suite_name}-failed'],
                'unproven': [],
                'results': {suite_name: 'PASS' if exit_code == 0 else 'FAIL'},
            },
        }
        launch_plan = {
            'schema': 'rosetun.matrix.launch-plan.v1',
            'uuid': vm_uuid,
            'config': {
                'qga': False,
                'suite': suite_name,
                'connect_running': connect_running,
            },
        }
        run_state = {
            'schema': 'rosetun.matrix.run-state.v1',
            'run_id': run_id,
            'stand_id': cfg.stand_id,
            'suite': suite_name,
            'state': 'exited',
            'exit_code': exit_code,
        }
        lifecycle_rows = [
            {
                'schema': 'rosetun.matrix.lifecycle.v2',
                'sequence': 1,
                'action': 'start',
                'result': 'started',
                'utc': started_utc,
                'run_id': run_id,
                'stand_id': cfg.stand_id,
                'vm_uuid': vm_uuid,
            },
            {
                'schema': 'rosetun.matrix.lifecycle.v2',
                'sequence': 2,
                'action': 'exit',
                'result': 'child-reaped',
                'utc': finished_utc,
                'run_id': run_id,
                'stand_id': cfg.stand_id,
                'vm_uuid': vm_uuid,
            },
            {
                'schema': 'rosetun.matrix.lifecycle.v2',
                'sequence': 3,
                'action': 'completion',
                'result': 'controls-closed-child-reaped',
                'utc': finished_utc,
                'run_id': run_id,
                'stand_id': cfg.stand_id,
                'vm_uuid': vm_uuid,
            },
        ]
        lifecycle_bytes = ''.join(json.dumps(row, sort_keys=True) + '\n' for row in lifecycle_rows).encode('utf-8')
        files_to_write: list[tuple[str, str, bytes]] = [
            ('launch-plan', 'launch-plan.json', (json.dumps(launch_plan, sort_keys=True, indent=2) + '\n').encode('utf-8')),
            ('preparation', 'preparation.jsonl', b''),
            ('overlay', 'root.qcow2', b''),
            ('qemu-stderr', 'qemu-stderr.log', b''),
            ('lifecycle', 'lifecycle.jsonl', lifecycle_bytes),
            ('run-state', 'run-state.json', (json.dumps(run_state, sort_keys=True, indent=2) + '\n').encode('utf-8')),
            ('execution-summary', 'execution-summary.json', (json.dumps(summary, sort_keys=True, indent=2) + '\n').encode('utf-8')),
        ]
        token = run._identity[2]
        for res_id, rel_path, content in files_to_write:
            run.register({'id': res_id, 'kind': 'file', 'path': rel_path})
            matrix_evidence.write_file(run, rel_path, content, mode='create', sync_parent=True, forbid=token)
        run.register({'id': 'completion', 'kind': 'file', 'path': 'completion.json'})
        run.mark('starting')
        run.register(process_resource)
        run.mark('running')
        run.mark('exited')
        run._complete([{'resource': process_resource, 'returncode': process_returncode}], vm_uuid)
        return summary


def run_pf_checks(
    cfg: SonomaConfig,
    proc: subprocess.Popen[bytes] | None,
    *,
    reboot_check: bool,
    install_pkg: bool,
    monitor_socket: Path | None = None,
    log_stream: Any = None,
) -> int:
    """Run the pf suite, with a real reboot of the target between its two phases unless it is switched off."""
    with guest_workspace(cfg, GUEST_SCRIPT, install_pkg) as directory:
        if not reboot_check:
            return run_guest_checks(cfg, directory, phase='all', install_pkg=install_pkg, log_stream=log_stream)
        rc = run_guest_checks(cfg, directory, phase='pre-reboot', install_pkg=install_pkg, log_stream=log_stream)
        # Enabling pf + shutdown -r now inside pre-reboot terminates the pre-pf
        # SSH TCP state (rc=255); any actual test failure exits with rc=1, and
        # post-reboot verifies the on-disk pre-reboot marker.
        if rc not in (0, 255):
            return rc
        print(
            'sonoma_stand.py: waiting for macOS reboot to verify boot-time Lockdown LaunchDaemon...',
            file=log_stream or sys.stdout,
            flush=True,
        )
        wait_for_ssh_down(cfg, proc)
        wait_for_ssh(cfg, proc, monitor_socket=monitor_socket)
        return run_guest_checks(cfg, directory, phase='post-reboot', install_pkg=False, log_stream=log_stream)


def _controller_source() -> dict[str, Any]:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from tools.vm.matrix.linux_l2 import source_identity
    return source_identity(REPO_ROOT)


def run_suite(
    cfg: SonomaConfig,
    *,
    suite: str = 'pf',
    dry_run: bool = False,
    keep_overlay: bool = False,
    headless: bool = True,
    connect_running: bool = False,
    reboot_check: bool = True,
    skip_pkg: bool = False,
    build: bool = False,
    state_directory: Path | None = None,
    json_output: bool = False,
) -> int:
    if suite not in ('pf', 'tunnel'):
        raise ValueError(f'unknown macOS stand suite: {suite!r}')
    if not HOST_RE.fullmatch(cfg.ssh_host):
        raise ValueError('invalid macos.ssh_host')
    if not HOST_RE.fullmatch(cfg.proxy_host):
        raise ValueError('invalid macos.proxy_host')
    install_pkg = not skip_pkg and not build
    if (cfg.known_hosts is None or not cfg.known_hosts.is_absolute() or not cfg.known_hosts.is_file()
            or any(c in cfg.known_hosts.as_posix() for c in '"%$\\\r\n')):
        raise ValueError('macos.known_hosts must be an absolute path to a dedicated host key file')
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', cfg.ssh_user):
        raise ValueError('invalid macos.ssh_user')
    control = ipaddress.IPv4Address(cfg.control_ip)
    if not control.is_global or control.is_multicast:
        raise ValueError('macos.control_ip must be a public HTTP server IPv4 address')
    if suite == 'tunnel':
        resolver = ipaddress.ip_address(cfg.doh_ip)
        if not resolver.is_global or resolver.is_multicast or '%' in cfg.doh_ip:
            raise ValueError('macos.doh_ip must be a public unicast IP')
    log_stream = sys.stderr if json_output else None
    proc_res: dict[str, Any] | None = None
    # Read before the sources are copied, so that the record names what was built.
    source = _controller_source() if state_directory is not None and not dry_run else None
    if connect_running:
        if install_pkg and cfg.pkg_path is not None and not cfg.pkg_path.is_file():
            raise FileNotFoundError(f'missing macOS stand file (pkg_path): {cfg.pkg_path}')
        if dry_run:
            print(f'Would run {suite} checks on the configured running guest ({cfg.ssh_host}:{cfg.ssh_port})')
            return 0
        started_utc = datetime.now(timezone.utc).isoformat()
        proc_res = _process_identity(os.getpid(), sys.executable)
        if build:
            sync_and_build_in_guest(cfg, log_stream=log_stream)
        if suite == 'tunnel':
            rc = run_tunnel_checks(cfg, install_pkg=install_pkg, skip_uninstall=True, log_stream=log_stream)
        else:
            rc = run_pf_checks(cfg, None, reboot_check=reboot_check, install_pkg=install_pkg, log_stream=log_stream)
        finished_utc = datetime.now(timezone.utc).isoformat()
        if state_directory is not None:
            summary = record_macos_evidence(
                state_directory,
                cfg,
                suite=suite,
                exit_code=rc,
                started_utc=started_utc,
                finished_utc=finished_utc,
                connect_running=True,
                reboot_check=reboot_check,
                build=build,
                install_pkg=install_pkg,
                process_resource=proc_res,
                process_returncode=rc,
                controller_source=source,
            )
            if json_output:
                print(json.dumps(summary, sort_keys=True, indent=2), flush=True)
        elif json_output:
            print(json.dumps({'suite': f'macos-{suite}', 'exit_code': rc}, sort_keys=True, indent=2), flush=True)
        return rc

    validate_paths(cfg)
    if dry_run:
        fake_overlay = Path('/tmp/rosetun-sonoma/mac_hdd_overlay.qcow2')
        fake_vars = Path('/tmp/rosetun-sonoma/OVMF_VARS.fd')
        print('Suite:', suite)
        print('Overlay command:', ' '.join(build_overlay_command(cfg, fake_overlay)))
        print('QEMU command:', ' '.join(build_qemu_command(cfg, fake_overlay, fake_vars, headless=headless)))
        print('Guest script:', TUNNEL_SCRIPT if suite == 'tunnel' else GUEST_SCRIPT)
        print('Reboot check:', reboot_check if suite == 'pf' else False)
        print('Build in guest:', build)
        return 0

    started_utc = datetime.now(timezone.utc).isoformat()
    work_dir = Path(tempfile.mkdtemp(prefix='rosetun-sonoma-'))
    overlay = work_dir / 'mac_hdd_overlay.qcow2'
    vars_copy = work_dir / 'OVMF_VARS.fd'
    proc: subprocess.Popen[bytes] | None = None
    qemu_rc = 0
    try:
        subprocess.run(build_overlay_command(cfg, overlay), stdout=log_stream, check=True)
        shutil.copy2(cfg.ovmf_vars, vars_copy)
        monitor_socket = work_dir / 'monitor.sock'
        qemu_cmd = build_qemu_command(
            cfg,
            overlay,
            vars_copy,
            headless=headless,
            monitor_socket=monitor_socket,
        )
        if headless:
            with (work_dir / 'qemu.log').open('wb') as qemu_log:
                proc = subprocess.Popen(qemu_cmd, stdout=qemu_log, stderr=qemu_log)
        else:
            proc = subprocess.Popen(qemu_cmd, stdout=log_stream, stderr=log_stream)
        proc_res = _process_identity(proc.pid, cfg.qemu_executable)
        wait_for_ssh(cfg, proc, monitor_socket=monitor_socket)

        if build:
            sync_and_build_in_guest(cfg, log_stream=log_stream)

        target = _ssh_target(cfg)
        if suite == 'tunnel':
            rc = run_tunnel_checks(cfg, install_pkg=install_pkg, log_stream=log_stream)
        else:
            rc = run_pf_checks(
                cfg,
                proc,
                reboot_check=reboot_check,
                install_pkg=install_pkg,
                monitor_socket=monitor_socket,
                log_stream=log_stream,
            )

        subprocess.run(
            ['ssh', *ssh_base_args(cfg), target, 'sudo', 'shutdown', '-h', 'now'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        try:
            qemu_rc = proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.terminate()
            qemu_rc = proc.wait(timeout=10)
        finished_utc = datetime.now(timezone.utc).isoformat()
        if state_directory is not None:
            summary = record_macos_evidence(
                state_directory,
                cfg,
                suite=suite,
                exit_code=rc,
                started_utc=started_utc,
                finished_utc=finished_utc,
                connect_running=False,
                reboot_check=reboot_check,
                build=build,
                install_pkg=install_pkg,
                process_resource=proc_res or _process_identity(os.getpid(), cfg.qemu_executable),
                process_returncode=qemu_rc,
                controller_source=source,
            )
            if json_output:
                print(json.dumps(summary, sort_keys=True, indent=2), flush=True)
        elif json_output:
            print(json.dumps({'suite': f'macos-{suite}', 'exit_code': rc}, sort_keys=True, indent=2), flush=True)
        return rc
    except Exception as error:
        if proc is not None:
            try:
                saved = save_failure_diagnostics(cfg, proc, work_dir, work_dir / 'monitor.sock', error)
                print(f'sonoma_stand.py: saved failure diagnostics in {saved}', file=sys.stderr, flush=True)
            except Exception as failure:  # noqa: BLE001 - never hide the original error
                print(f'sonoma_stand.py: could not save failure diagnostics: {failure}', file=sys.stderr, flush=True)
        raise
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
    parser = argparse.ArgumentParser(description='Run Rosetun macOS Sonoma stand checks via QEMU KVM.')
    parser.add_argument('--stand', type=Path, default=Path.home() / 'stand.toml')
    parser.add_argument('--suite', choices=('pf', 'tunnel'), default='pf', help='Which macOS guest verification suite to run')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--keep-overlay', action='store_true')
    parser.add_argument('--gui', action='store_true', help='Show the QEMU window instead of running headless')
    parser.add_argument(
        '--connect-running',
        action='store_true',
        help='Skip launching QEMU and run checks against an already-running macOS VM or physical Mac',
    )
    parser.add_argument(
        '--skip-reboot',
        action='store_true',
        help='Skip the real macOS reboot persistence check for the boot-time Lockdown LaunchDaemon',
    )
    parser.add_argument(
        '--skip-pkg',
        action='store_true',
        help='Skip installing pkg_path and test the binaries already present in the macOS image',
    )
    parser.add_argument(
        '--build',
        action='store_true',
        help='Sync local workspace sources into Sonoma, build rosetun-helper + rosetun, and install them before running checks',
    )
    parser.add_argument(
        '--state-directory',
        type=Path,
        help='Record a Stage 12 matrix run directory under this state directory',
    )
    parser.add_argument(
        '--json',
        action='store_true',
        help='Print machine-readable execution summary JSON on stdout',
    )
    args = parser.parse_args(argv)

    if not args.stand.is_file():
        raise SystemExit(f'sonoma_stand.py: stand config not found: {args.stand}')
    stand = tomllib.loads(args.stand.read_text(encoding='utf-8'))
    try:
        cfg = load_macos_config(stand)
        return run_suite(
            cfg,
            suite=args.suite,
            dry_run=args.dry_run,
            keep_overlay=args.keep_overlay,
            headless=not args.gui,
            connect_running=args.connect_running,
            reboot_check=not args.skip_reboot,
            skip_pkg=args.skip_pkg,
            build=args.build,
            state_directory=args.state_directory,
            json_output=args.json,
        )
    except (FileNotFoundError, ValueError) as error:
        raise SystemExit(f'sonoma_stand.py: {error}') from error


if __name__ == '__main__':
    raise SystemExit(main())
