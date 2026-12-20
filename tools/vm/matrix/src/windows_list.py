"""Explicit adapter for opt-in Windows List artifacts, independent of Linux JSON."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from tools.vm.matrix import VM_ROOT
from .catalog import digest, validate_snapshot
from .report import read_json

ROOT = VM_ROOT / 'windows'
PREFIX = 'rosetun.windows-list.'
IDENTITY = {'run_id', 'vm_id', 'boot_id'}


def make_plan(profile_name: str, profile: dict[str, Any]) -> dict[str, Any]:
    rows, _ = read_json(ROOT / 'list-checks.json')
    validate_snapshot(rows)
    plan = dict(schema=PREFIX + 'plan.v2', suite='windows-list', profile=profile_name,
                policy=dict(profile), identity=None, catalog=rows, catalog_digest=digest(rows))
    return validate_plan(plan)


def validate_plan(plan: Any) -> dict[str, Any]:
    if isinstance(plan, dict) and plan.get('schema') == PREFIX + 'plan.v1':
        raise ValueError('Windows List plan.v1 has no catalog digest; record a new run with plan.v2')
    if (not isinstance(plan, dict) or set(plan) != {'schema', 'suite', 'profile', 'policy', 'identity', 'catalog', 'catalog_digest'}
            or plan['schema'] != PREFIX + 'plan.v2' or plan['suite'] != 'windows-list'
            or not isinstance(plan['profile'], str) or not plan['profile'].strip()
            or not isinstance(plan['policy'], dict) or set(plan['policy']) != {'mode'}
            or plan['policy']['mode'] not in ('exploratory', 'release')):
        raise ValueError('invalid Windows List plan')
    validate_snapshot(plan['catalog'])
    if not isinstance(plan['catalog_digest'], str) or plan['catalog_digest'] != digest(plan['catalog']):
        raise ValueError('Windows List catalog digest mismatch')
    identity = plan['identity']
    if identity is not None and (not isinstance(identity, dict) or set(identity) != IDENTITY
            or any(not isinstance(v, str) or not v.strip() for v in identity.values())):
        raise ValueError('invalid Windows List plan identity')
    return plan


def assess(report: Any, status: Any, events: Sequence[Any], plan: dict[str, Any],
           event_problems: Sequence[str] = ()) -> dict[str, Any]:
    import sys
    from .windows_results import assess as shared
    return shared(report, status, events, plan, event_problems, adapter=sys.modules[__name__])


def assess_files(report_path: str | Path, plan_path: str | Path) -> dict[str, Any]:
    import sys
    from .windows_results import assess_files as shared
    return shared(report_path, plan_path, adapter=sys.modules[__name__])
