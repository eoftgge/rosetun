"""Compact terminal output for matrix runs and dry runs."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any


DETAIL_LIMIT = 6
DETAIL_WIDTH = 180
VERDICTS = {0: 'PASSED', 1: 'FINDINGS', 2: 'UNVERIFIED', 130: 'INTERRUPTED'}
CHECK_LABELS = {
    'PASS': 'passed', 'FAIL': 'failed', 'ERROR': 'errors',
    'SKIP': 'skipped', 'UNVERIFIED': 'unverified',
}


def _details(lines: list[str], title: str, items: Iterable[str]) -> None:
    unique_items = list(dict.fromkeys(items))
    if unique_items:
        lines.append(title)
        lines.extend('  ' + (item if len(item) <= DETAIL_WIDTH else item[:DETAIL_WIDTH - 3] + '...')
                     for item in unique_items[:DETAIL_LIMIT])
        remaining = len(unique_items) - DETAIL_LIMIT
        if remaining > 0:
            lines.append(f'  {remaining} more in the run report')


def _checks(lines: list[str], result: dict[str, Any], execution: dict[str, Any]) -> set[str]:
    assessment = execution.get('assessment') or result.get('assessment') or {}
    legacy = result.get('legacy') or {}
    rows = legacy.get('scenarios') or execution.get('checks') or assessment.get('rows') or ()
    checks = [(row.get('result', row.get('execution')), row) for row in rows if isinstance(row, dict)]
    counts = Counter(status for status, _ in checks)
    totals = ', '.join(f'{counts[key]} {label}' for key, label in CHECK_LABELS.items() if counts[key])
    if totals:
        lines.append(f'Checks    {totals}')
    failed = {row['id'] for status, row in checks if status == 'FAIL'}
    _details(lines, 'Checks to review', (
        '  '.join(filter(None, (status, row['id'], row.get('reason'))))
        for kind in ('FAIL', 'ERROR', 'UNVERIFIED')
        for status, row in checks if status == kind
    ))
    return failed


def _artifacts(lines: list[str], result: dict[str, Any], config: dict[str, Any]) -> None:
    artifacts = result.get('artifact_directories') or {}
    completion = result.get('completion')
    if not artifacts and config.get('state_directory'):
        run_id = (result.get('identities') or {}).get('host_run_id')
        if run_id:
            artifacts = {'test': str(Path(config['state_directory']) / 'runs' / run_id)}
    if artifacts:
        lines.append('Run files')
        for role, directory in sorted(artifacts.items(), key=lambda item: (item[0] != 'test', item[0])):
            verified = completion.get(role) if isinstance(completion, dict) else completion
            state = 'shutdown verified' if verified else 'shutdown unverified'
            lines.append(f'  {role}  {directory}  ({state})')


def format_run(result: dict[str, Any], suite: str, code: int, *, dry_run: bool = False) -> str:
    config = result.get('configuration') or {}
    execution = result.get('execution') or {}
    preview = dry_run and code == 0
    outcome = 'DRY RUN' if preview else VERDICTS.get(code, 'ERROR')
    lines = [f'{suite}  {outcome} (exit {code})']
    if case := result.get('case') or execution.get('case'):
        lines.append(f'Case      {case}')
    if stand := config.get('stand_id'):
        lines.append(f'Stand     {stand}')

    if preview:
        if directory := config.get('state_directory'):
            lines.append(f'State     {directory}')
        if checks := result.get('checks'):
            lines.append(f'Checks    {len(checks)} planned')
        if actions := result.get('actions'):
            lines.append('Planned stages')
            lines.extend(f'  {number:2}. {action}' for number, action in enumerate(actions, start=1))
    else:
        if error := result.get('error'):
            lines.append(f'Error     {error}')
        if stages := result.get('stages'):
            completed = sum(row['state'] == 'completed' for row in stages)
            lines.append(f'Stages    {completed}/{len(stages)} completed')
        _details(lines, 'Controller errors', (
            f'{row.get("stage", "run")}  {row.get("reason") or row.get("kind", "unknown error")}'
            for row in result.get('errors', ())
        ))
        failed = _checks(lines, result, execution)
        group = result.get('group') or {}
        _details(lines, 'Findings', (
            finding for finding in (group.get('findings') or execution.get('findings') or ())
            if finding.removeprefix('check-failed:') not in failed
        ))
        _details(lines, 'Unverified', group.get('unproven') or execution.get('unverified') or ())
        control = result.get('control_result') or result.get('control')
        if isinstance(control, dict):
            status = 'met' if control.get('met') else 'not met'
            lines.append(f'Control   {control["name"]} ({status})')
        elif control:
            lines.append(f'Control   {control} (unverified)')
        if result.get('leak'):
            lines.append(f'Wire leak  {result["leak"]}')
        _artifacts(lines, result, config)

    # The JSON output escaped control characters. Keep terminal output safe too.
    return '\n'.join(''.join(ch if ch.isprintable() else '?' for ch in line) for line in lines)
