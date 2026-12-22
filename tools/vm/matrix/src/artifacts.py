"""Where the Rosetun files of a run came from: the record a build leaves beside each file, and the pinned previous release.

A digest alone says which bytes ran, not which commit they were built from. The build step writes the record right
after it made the file; the preflight only reads it. It is a record, not a proof of build origin.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
from typing import Any

SCHEMA = 'rosetun.matrix.artifact.v1'
SUFFIX = '.provenance.json'
SOURCE_FIELDS = ('source_sha', 'source_dirty', 'source_dirty_digest')
RECORD_LIMIT = 4096

# The published packages the upgrade suites start from, as the signed SHA256SUMS.txt of that release lists them.
# Move these to the newest stable release once it is out.
PREVIOUS_VERSION = '0.10.0'
PREVIOUS_DEB_SHA256 = '342d21054643075a7ab28d680df632ba79250543bda9230e1c0489d91145036e'
PREVIOUS_SETUP_SHA256 = '3cfa747afbc6c041a2facebed33f429d52711ee994a3591b32a4cdb40b64b2eb'

# Files of the Windows disc that a build of the tested commit makes.
WINDOWS_BUILT = ('rosetun.exe', 'rosetun-helper.exe', 'desktop_proxy.exe', 'new-setup.exe')


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def source_fields(value: Any) -> dict[str, Any] | None:
    """The identity of a checkout, or None for anything that is not one."""
    if not isinstance(value, Mapping) or any(field not in value for field in SOURCE_FIELDS):
        return None
    return {field: value[field] for field in SOURCE_FIELDS}


def record_path(path: Path) -> Path:
    return path.with_name(path.name + SUFFIX)


def write_record(path: Path, source: Mapping[str, Any]) -> None:
    fields = source_fields(source)
    if fields is None:
        raise ValueError('artifact source is not a checkout identity')
    record = {'schema': SCHEMA, 'sha256': file_sha256(path), **fields}
    record_path(path).write_text(json.dumps(record, sort_keys=True, indent=2) + '\n', encoding='utf-8')


def recorded_source(path: Path, sha256: str) -> dict[str, Any] | None:
    """The checkout a file was built from, or None when nothing vouches for exactly these bytes."""
    try:
        with record_path(path).open('rb') as stream:
            raw = stream.read(RECORD_LIMIT + 1)
        record = json.loads(raw.decode('utf-8')) if len(raw) <= RECORD_LIMIT else None
    except (OSError, ValueError):
        return None
    if type(record) is not dict or record.get('schema') != SCHEMA or record.get('sha256') != sha256:
        return None
    return source_fields(record)
