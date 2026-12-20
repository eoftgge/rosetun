"""Snapshot the existing TSV contract without translating evidence categories."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from tools.vm.matrix import VM_ROOT

LINUX_ROOT = VM_ROOT / "linux"
SUITES = {
    "linux-l2": "scenarios.tsv",
    "linux-l3": "scenarios-l3.tsv",
    "linux-l4": "scenarios-l4.tsv",
    "linux-l5": "scenarios-l5.tsv",
    "linux-proxy": "scenarios-proxy.tsv",
    "linux-reboot-smoke": "scenarios-reboot-smoke.tsv",
}
FIELDS = ("id", "required", "evidence", "group", "detail", "title")


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def validate_snapshot(rows: Any) -> list[dict[str, Any]]:
    if not isinstance(rows, list) or not rows:
        raise ValueError("catalog must be a nonempty array")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != set(FIELDS):
            raise ValueError("invalid catalog fields")
        if type(row["required"]) is not bool:
            raise ValueError("catalog required must be boolean")
        if any(not isinstance(row[key], str) or not row[key].strip()
               for key in FIELDS if key != "required"):
            raise ValueError("catalog text fields must be nonempty strings")
        key = row["id"].casefold()
        if key in seen:
            raise ValueError("duplicate catalog scenario id")
        seen.add(key)
    return rows


def read_catalog(path: Path | str) -> list[dict[str, Any]]:
    return parse_catalog(Path(path).read_text(encoding="utf-8-sig"))


def parse_catalog(text: str) -> list[dict[str, Any]]:
    """Parse a retained TSV snapshot using the same contract as file input."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or lines[0].split("\t") != list(FIELDS):
        raise ValueError("unexpected catalog header")
    rows = []
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) != len(FIELDS) or parts[1] not in ("yes", "no"):
            raise ValueError("malformed catalog row")
        row: dict[str, Any] = dict(zip(FIELDS, parts))
        row["required"] = parts[1] == "yes"
        rows.append(row)
    return validate_snapshot(rows)
