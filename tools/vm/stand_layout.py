"""The stand directory: files under fixed names, and what each suite needs of them.

`load` turns the directory into the settings that a full stand.toml spells out. An optional stand.toml in it holds
only what cannot be found there, such as [macos] and [qemu], and wins over the layout. The digest of every input is
kept in stand.lock from its first use on, so a file that changes later stops the suites that use it until the owner
accepts it.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import tempfile
import tomllib
from typing import Any

from tools.vm.matrix import artifacts
from tools.vm.matrix.images import _identity
from tools.vm.matrix.resources import _identifier

DEFAULT_DIRECTORY = Path.home() / 'rosetun-qemu'
LOCK_SCHEMA = 'rosetun.stand-lock.v1'


@dataclass(frozen=True)
class Input:
    path: str                    # below the stand directory
    settings: tuple[str, ...]    # dotted names of the settings the file supplies
    form: str = 'path'           # what they hold: path, sha256, image or stand-id


CA = Input('lab/ca.crt', ('lab.ca_sha256',), 'sha256')
CA_FILE = Input('lab/ca.crt', ('lab.ca_certificate',))
LAB = (
    CA,
    Input('lab/https.crt', ('lab.https_cert_sha256',), 'sha256'),
    Input('lab/doh.crt', ('lab.doh_cert_sha256',), 'sha256'),
    # The programs inside the lab images, which need not be the versions under test.
    Input('lab/sing-box', ('lab.sing_box_sha256',), 'sha256'),
)
LAB_V5M = Input('images/lab-v5m.qcow2', ('images.lab_v5m',), 'image')
LAB_V5N = Input('images/lab-v5n.qcow2', ('images.lab_v5n',), 'image')
LAB_V5O = Input('images/lab-v5o.qcow2', ('images.lab_v5o',), 'image')
LINUX = (
    Input('images/linux.qcow2', ('images.linux',), 'image'),
    Input('images/linux.stand-id', ('images.linux.stand_id',), 'stand-id'),
    LAB_V5M,
    *LAB,
)
LINUX_ENGINE = (
    Input('artifacts/sing-box', ('sing_box_linux',)),
    Input('artifacts/sing-box', ('sing_box_linux_sha256',), 'sha256'),
)
WINDOWS = (
    Input('images/windows/image.json', ('windows_image_descriptor',)),
    Input('images/ovmf/OVMF_CODE.fd', ('ovmf_bios',)),
    Input('artifacts/sing-box.exe', ('sing_box_win',)),
    CA_FILE,
    *LAB,
)
PROTOCOLS = (
    LAB_V5O,
    Input('artifacts/xray.exe', ('xray_win',)),
    Input('lab/xray', ('lab.xray_sha256',), 'sha256'),
    Input('lab/proto.crt', ('lab.proto_cert_sha256',), 'sha256'),
)
REQUIRED: dict[str, tuple[Input, ...]] = {
    'linux-l3': (*LINUX, *LINUX_ENGINE),
    'linux-l4': (*LINUX, *LINUX_ENGINE),
    'linux-l5': (*LINUX, Input('artifacts/upgrade-old.deb', ('upgrade_old_deb',))),
    'linux-proxy': (*LINUX, *LINUX_ENGINE),
    'windows-list': (*WINDOWS, LAB_V5M),
    'windows-failure': (*WINDOWS, LAB_V5M),
    'windows-lockdown': (*WINDOWS, LAB_V5M),
    'windows-proxy': (*WINDOWS, LAB_V5N),
    'windows-lan': (*WINDOWS, LAB_V5N),
    'windows-upgrade': (*WINDOWS, LAB_V5N, Input('artifacts/upgrade-old-setup.exe', ('upgrade_old_setup',))),
    'windows-protocols': (*WINDOWS, *PROTOCOLS),
    'windows-twohop': (
        *WINDOWS, *PROTOCOLS,
        Input('lab/twohop.crt', ('lab.twohop_cert_sha256',), 'sha256'),
        Input('lab/twohop-untrusted.crt', ('lab.twohop_untrusted_cert_sha256',), 'sha256'),
    ),
    'macos-pf': (),
    'macos-tunnel': (),
}
MACOS_SETTINGS = {
    'macos-pf': ('ssh_user', 'known_hosts', 'control_ip'),
    'macos-tunnel': ('ssh_user', 'known_hosts', 'control_ip', 'doh_ip'),
}
PINNED = {
    'artifacts/upgrade-old.deb': artifacts.PREVIOUS_DEB_SHA256,
    'artifacts/upgrade-old-setup.exe': artifacts.PREVIOUS_SETUP_SHA256,
}


class Lock:
    """The recorded digest of each input, and the identity of the file it was read from."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.path = directory / 'stand.lock'
        self.files: dict[str, dict[str, Any]] = {}
        if self.path.exists():
            value = json.loads(self.path.read_text(encoding='utf-8'))
            files = value.get('files') if isinstance(value, dict) and value.get('schema') == LOCK_SCHEMA else None
            if not isinstance(files, dict) or not all(
                    isinstance(row, dict) and isinstance(row.get('sha256'), str) for row in files.values()):
                raise ValueError(f'{self.path} is damaged')
            self.files = files

    def _read(self, relative: str) -> dict[str, Any]:
        path = (self.directory / relative).resolve(strict=True)
        before = _identity(path.stat())
        digest = artifacts.file_sha256(path)
        if _identity(path.stat()) != before:
            raise ValueError(f'{relative} changed while it was read')
        return {'sha256': digest, 'identity': list(before)}

    def digest(self, relative: str) -> str | None:
        """The digest of an input, recorded at its first use; None when it is not the recorded file any more."""
        known = self.files.get(relative)
        path = (self.directory / relative).resolve(strict=True)
        if known is not None and known.get('identity') == list(_identity(path.stat())):
            return known['sha256']
        found = self._read(relative)
        if known is not None and known['sha256'] != found['sha256']:
            return None
        self.files[relative] = found
        self.save()
        return found['sha256']

    def accept(self, relative: str) -> tuple[str | None, str]:
        """Record the file as it is now; returns the previous digest and the new one."""
        previous = self.files.get(relative, {}).get('sha256')
        self.files[relative] = self._read(relative)
        self.save()
        return previous, self.files[relative]['sha256']

    def save(self) -> None:
        content = json.dumps({'schema': LOCK_SCHEMA, 'files': self.files}, sort_keys=True, indent=2) + '\n'
        with tempfile.NamedTemporaryFile('w', dir=self.directory, encoding='utf-8', delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(content)
        try:
            temporary.replace(self.path)
        finally:
            temporary.unlink(missing_ok=True)


def read_settings(directory: Path) -> dict[str, Any]:
    path = directory / 'stand.toml'
    return tomllib.loads(path.read_text(encoding='utf-8')) if path.is_file() else {}


def _given(settings: dict[str, Any], name: str, form: str) -> bool:
    """Whether the owner's stand.toml supplies the setting itself."""
    value: Any = settings
    for part in name.split('.'):
        if not isinstance(value, dict) or part not in value:
            return False
        value = value[part]
    return form != 'image' or isinstance(value, dict) and 'path' in value


def _put(config: dict[str, Any], name: str, value: Any) -> None:
    *tables, last = name.split('.')
    for table in tables:
        config = config.setdefault(table, {})
    if isinstance(value, dict):
        config.setdefault(last, {}).update(value)
    else:
        config[last] = value


def _merge(base: dict[str, Any], over: dict[str, Any]) -> None:
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value


def load(directory: Path, suites: Iterable[str], repo_root: Path) -> tuple[dict[str, Any], dict[str, list[str]]]:
    """The settings of the chosen suites, and for each of them what is missing or not as recorded."""
    directory = directory.resolve(strict=True)
    settings = read_settings(directory)
    lock = Lock(directory)
    builds = directory / 'builds'
    config: dict[str, Any] = {
        'state_root': str(directory / 'runs'),
        'linux_source': str(repo_root),
        'cargo_target_linux': str(builds / 'cargo-linux'),
        'win_bin': str(builds / 'windows'),
        'upgrade_new_setup': str(builds / 'windows' / 'rosetun-new-setup.exe'),
        **{f'linux_{stage}_content': str(builds / f'linux-{stage}') for stage in ('l3', 'l4', 'l5', 'proxy')},
        'lab': {},
        'images': {},
    }
    results: dict[tuple[str, tuple[str, ...]], str | None] = {}

    def supply(item: Input) -> str | None:
        path = directory / item.path
        if not path.is_file():
            return f'missing {item.path}'
        if item.form == 'stand-id':
            try:
                identifier = path.read_text(encoding='utf-8').strip()
                _identifier(identifier)
            except ValueError:
                return f'{item.path} does not hold a stand identifier'
            _put(config, item.settings[0], identifier)
            return None
        digest = lock.digest(item.path)
        if digest is None:
            return f'{item.path} is not the file recorded in stand.lock; to use it: stand.py accept {item.path}'
        # The controller refuses links, and an image is named after the file itself.
        real = path.resolve(strict=True)
        value: Any = str(real)
        if item.form == 'sha256':
            value = digest
        elif item.form == 'image':
            value = {'identifier': real.stem, 'path': str(real), 'size_bytes': real.stat().st_size, 'sha256': digest}
        for name in item.settings:
            _put(config, name, value)
        return None

    problems: dict[str, list[str]] = {}
    for suite in suites:
        found: list[str] = []
        for item in REQUIRED[suite]:
            if all(_given(settings, name, item.form) for name in item.settings):
                continue
            key = (item.path, item.settings)
            if key not in results:
                results[key] = supply(item)
            problem = results[key]
            if problem is not None and problem not in found:
                found.append(problem)
        if suite in MACOS_SETTINGS:
            section = settings.get('macos')
            given = section if isinstance(section, dict) else {}
            found.extend(f'missing [macos] {name} in stand.toml' for name in MACOS_SETTINGS[suite] if not given.get(name))
        problems[suite] = found
    _merge(config, settings)
    return config, problems


def unpinned(directory: Path, suite: str) -> list[str]:
    """Files of the previous release that are not the published ones; only the release evidence insists on them."""
    lock = Lock(directory.resolve(strict=True))
    return [f'{item.path} is not the published package of {artifacts.PREVIOUS_VERSION}'
            for item in REQUIRED[suite] if item.path in PINNED and (directory / item.path).is_file()
            and lock.digest(item.path) not in (None, PINNED[item.path])]


def accept(directory: Path, names: Sequence[str]) -> list[str]:
    """Record the named inputs as they are now; returns one line for each."""
    directory = directory.resolve(strict=True)
    known = {item.path for items in REQUIRED.values() for item in items if item.form != 'stand-id'}
    for name in names:
        if name not in known:
            raise ValueError(f'{name} is not an input of the stand')
        if not (directory / name).is_file():
            raise ValueError(f'missing {name}')
    lock = Lock(directory)
    lines = []
    for name in names:
        previous, current = lock.accept(name)
        lines.append(f'{name}: {current}' + (f' (was {previous})' if previous not in (None, current) else ''))
    return lines
