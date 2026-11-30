"""Generate the local QEMU stand configuration and optionally stage a fresh build."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

from . import stand
from .matrix.linux_l2 import profile_of, validate_package
from .matrix.resources import _identifier


def generate(directory, settings):
    def locate(relative, *, directory_required=False):
        path = (directory / relative).resolve(strict=True)
        if not (path.is_dir() if directory_required else path.is_file()):
            raise ValueError(f'invalid stand input: {relative}')
        return path

    result = {
        'state_root': str(locate('runs', directory_required=True)),
        'win_bin': str(locate('artifacts/windows', directory_required=True)),
        'sing_box_win': str(locate('artifacts/sing-box.exe')),
        'windows_image_descriptor': str(locate('images/windows/image.json')),
        'ovmf_bios': str(locate('images/ovmf/OVMF_CODE.fd')),
        'linux_l3_content': str(locate('artifacts/linux-l3', directory_required=True)),
        'linux_proxy_content': str(locate('artifacts/linux-proxy', directory_required=True)),
        'linux_source': str(locate('artifacts/linux-source', directory_required=True)),
    }
    ca = locate('lab/ca.crt')
    result['qemu'] = settings.get('qemu', {})
    result['lab'] = {
        'ca_certificate': str(ca),
        'https_cert_sha256': stand.sha256_file(locate('lab/https.crt')),
        'doh_cert_sha256': stand.sha256_file(locate('lab/doh.crt')),
        'sing_box_sha256': stand.sha256_file(locate('artifacts/sing-box')),
        'ca_sha256': stand.sha256_file(ca),
    }
    if 'node_port' in settings.get('lab', {}):
        result['lab']['node_port'] = settings['lab']['node_port']
    result['images'] = {}
    for name, filename in (('linux', 'linux.qcow2'), ('lab_v5m', 'lab-v5m.qcow2'), ('lab_v5n', 'lab-v5n.qcow2')):
        path = locate(Path('images') / filename)
        result['images'][name] = {'identifier': path.stem, 'path': str(path),
                                  'size_bytes': path.stat().st_size, 'sha256': stand.sha256_file(path)}
    identity = directory / 'images/linux.stand-id'
    linux_image = result['images']['linux']
    previous_image = settings.get('images', {}).get('linux', {})
    stand_id = None
    if identity.exists():
        stand_id = identity.read_text(encoding='utf-8').strip()
    elif all(previous_image.get(key) == linux_image[key] for key in ('path', 'sha256')):
        stand_id = previous_image.get('stand_id')
    if stand_id is not None:
        _identifier(stand_id)
        linux_image['stand_id'] = stand_id
    return result


def build(suite, directory, configuration):
    checkout = (directory / 'checkout').resolve(strict=True)
    build_root = directory / 'builds'
    build_root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f'.{suite}-', dir=build_root) as temporary:
        staging = Path(temporary) / 'content'
        destination = build_root / Path(temporary).name.removeprefix('.')
        staging.mkdir()
        if suite in stand.LINUX_LAB_SUITES:
            stage = 'proxy' if suite == 'linux-proxy' else 'l3'
            profile = profile_of(stage)
            artifacts = staging / 'artifacts'
            env = dict(os.environ, CARGO_TARGET_DIR=str(build_root / 'cargo-linux'))
            subprocess.run(['bash', checkout / 'tools/vm/linux/build-artifacts.sh', f'--{stage}', artifacts],
                           cwd=checkout, env=env, check=True, stdout=2)
            for name in profile.sources:
                target = staging / name
                target.parent.mkdir(exist_ok=True)
                raw = (checkout / 'tools/vm/linux' / name).read_bytes()
                target.write_bytes(raw.replace(b'\r\n', b'\n').rstrip(b'\n') + b'\n')
            for name, source in profile.packaged:
                shutil.copyfile(checkout / source, artifacts / name)
            shutil.copyfile(directory / 'artifacts/sing-box', artifacts / 'sing-box')
            validate_package(staging, checkout=checkout, immutable=True, profile=stage,
                             sing_box_sha256=configuration['lab']['sing_box_sha256'], without_requests=True)
            updates = {f'linux_{stage}_content': str(destination), 'linux_source': str(checkout)}
        else:
            cargo = shutil.which('cargo.exe')
            if not cargo:
                raise ValueError('Windows build requires cargo.exe in WSL')
            target = checkout / 'target/stand-windows'
            target_windows = subprocess.check_output(['wslpath', '-w', target], text=True).strip()
            command = [cargo, '+1.99.1', 'build', '--locked', '--release', '--target-dir', target_windows]
            subprocess.run([*command, '-p', 'rosetun', '-p', 'rosetun-helper-privileged'],
                           cwd=checkout, check=True, stdout=2)
            for name in ('rosetun.exe', 'rosetun-helper-privileged.exe'):
                shutil.copyfile(target / 'release' / name, staging / name)
            if suite == 'windows-proxy':
                subprocess.run([*command, '-p', 'rosetun-shell', '--example', 'desktop_proxy'],
                               cwd=checkout, check=True, stdout=2)
                shutil.copyfile(target / 'release/examples/desktop_proxy.exe', staging / 'desktop_proxy.exe')
            updates = {'win_bin': str(destination)}
        staging.rename(destination)
    configuration.update(updates)


def write_config(output, configuration):
    def render(table, section=''):
        lines = [f'[{section}]'] if section else []
        for key, value in table.items():
            if not isinstance(value, dict):
                if type(value) not in (bool, int, str):
                    raise ValueError('unsupported stand setting type')
                lines.append(f'{key} = {json.dumps(value, ensure_ascii=False)}')
        for key, value in table.items():
            if isinstance(value, dict):
                lines.extend(['', *render(value, f'{section}.{key}' if section else key)])
        return lines

    content = '\n'.join(render(configuration)) + '\n'
    if tomllib.loads(content) != configuration:
        raise ValueError('cannot serialize stand configuration')
    with tempfile.NamedTemporaryFile(dir=output.parent, mode='w', encoding='utf-8', delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(content)
            handle.close()
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Generate a stand TOML from the local QEMU stand layout')
    parser.add_argument('directory', type=Path)
    parser.add_argument('--build', choices=stand.SUITES, help='compile and stage the selected suite artifacts')
    parser.add_argument('--output', type=Path, help='output file (default: stand.toml in the stand directory)')
    args = parser.parse_args(argv)
    try:
        directory = args.directory.resolve(strict=True)
        current = directory / 'stand.toml'
        settings = tomllib.loads(current.read_text(encoding='utf-8')) if current.exists() else {}
        configuration = generate(directory, settings)
        output = args.output or current
        if args.build:
            if output.resolve() == current:
                raise ValueError('--build requires a separate --output path')
            build(args.build, directory, configuration)
        write_config(output, configuration)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(2, f'{parser.prog}: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
