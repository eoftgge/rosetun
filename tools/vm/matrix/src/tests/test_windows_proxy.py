from __future__ import annotations

from typing import Any
import copy
import unittest

from tools.vm.matrix.catalog import digest
from tools.vm.matrix.windows_proxy import COMPONENTS, assess, make_plan, validate_plan


def synthetic_run(use_host_node: Any = True) -> Any:
    plan = make_plan('test', {'mode': 'exploratory'}, use_host_node)
    identity = {
        'run_id': 'synthetic-run',
        'vm_id': 'synthetic-vm',
        'boot_id': 'synthetic-boot',
    }
    plan['identity'] = copy.deepcopy(identity)
    events = [
        {
            'schema': 'rosetun.windows-proxy.event.v1',
            'sequence': index,
            'id': row['id'],
            'result': 'FAIL' if index == 1 else 'PASS',
            'reason': 'condition-exception' if index == 1 else 'checked',
            'run_id': identity['run_id'],
        }
        for index, row in enumerate(plan['catalog'], start=1)
    ]
    report = {
        'schema': 'rosetun.windows-proxy.report.v1',
        'suite': 'windows-proxy',
        'identity': copy.deepcopy(identity),
        'boot_id_at_end': identity['boot_id'],
        'cleanup': {
            'status': 'PASS',
            'components': {component: 'PASS' for component in COMPONENTS},
        },
        'checks': [
            {
                'id': event['id'],
                'result': event['result'],
                'reason': event['reason'],
            }
            for event in events
        ],
    }
    status = {
        'schema': 'rosetun.windows-proxy.status.v1',
        'suite': 'windows-proxy',
        'identity': copy.deepcopy(identity),
        'state': 'complete',
        'aborted': False,
        'rows': len(events),
    }
    return plan, report, status, events


class ProxyPolicyTests(unittest.TestCase):
    def test_plan_variants_and_digest(self) -> None:
        for use in (True, False):
            plan = make_plan('test', {'mode': 'exploratory'}, use)
            self.assertEqual(len(plan['catalog']), 46)
            self.assertEqual(len({r['id'] for r in plan['catalog']}), 46)
            self.assertEqual(sum(not r['required'] for r in plan['catalog']), 0 if use else 2)
            self.assertEqual(plan['catalog_digest'], digest(plan['catalog']))
            plan['catalog_digest'] = 'wrong'
            with self.assertRaises(ValueError):
                validate_plan(plan)

    def test_corrupt_artifacts_identities_skips_and_components(self) -> None:
        plan, report, status, events = synthetic_run()
        cases = []
        for name in ('run_id', 'vm_id', 'boot_id'):
            r = copy.deepcopy(report)
            r['identity'][name] = 'foreign'
            cases.append((r, status, events))
        r = copy.deepcopy(report)
        r['boot_id_at_end'] = 'foreign'
        cases.append((r, status, events))
        for component in COMPONENTS:
            for state in ('ERROR', 'UNVERIFIED'):
                r = copy.deepcopy(report)
                r['cleanup']['components'][component] = state
                cases.append((r, status, events))
        e = copy.deepcopy(events)
        e[1].update(result='SKIP', reason='host-node-disabled')
        cases.append((report, status, e))
        e = copy.deepcopy(events)
        e[1]['run_id'] = 'foreign'
        cases.append((report, status, e))
        e = copy.deepcopy(events)
        e[1]['sequence'] = True
        cases.append((report, status, e))
        e = copy.deepcopy(events)
        e[1]['sequence'] = 1
        cases.append((report, status, e))
        e = copy.deepcopy(events)
        e[1]['id'] = e[0]['id']
        cases.append((report, status, e))
        cases.extend([
            (None, status, events),
            (report, None, events),
            (report, {}, events),
            (report, status, events[:25]),
        ])
        for r, s, e in cases:
            value = assess(r, s, e, plan)
            self.assertEqual(value['execution']['status'], 'FAIL')
            self.assertFalse(value['acceptance']['accepted'])
            self.assertEqual(value['validation']['status'], 'ERROR')
        bad_plan = copy.deepcopy(plan)
        bad_plan['catalog_digest'] = 'wrong'
        self.assertEqual(assess(report, status, events, bad_plan)['execution']['status'], 'FAIL')
