from __future__ import annotations

from typing import Any
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools.vm.matrix import CONFIGS, REPOSITORY_ROOT
from tools.vm.matrix.catalog import LINUX_ROOT, SUITES, canonical, digest, read_catalog
from tools.vm.matrix.config import load_profile, make_plan, validate_plan
from tools.vm.matrix.cli import main
from tools.vm.matrix.report import assess, assess_files, read_json
from tools.vm.matrix.resources import StandLease, create_run

ROOT = REPOSITORY_ROOT
PACKAGE = CONFIGS


def synthetic_inputs(suite: Any = "linux-l2", mode: Any = "exploratory") -> Any:
    plan = make_plan(suite, "synthetic-test", {
        "mode": mode, "run_id": "synthetic-test-run", "boot_id": "synthetic-test-boot",
    })
    report = {
        "schema": 1, "run_id": "synthetic-test-run",
        "guest": {"boot_id": "synthetic-test-boot", "boot_id_at_end": "synthetic-test-boot"},
        "cleanup": {"status": "PASS"},
        "scenarios": [{"id": row["id"], "evidence": row["evidence"],
                       "result": "SKIP" if row["evidence"] == "not-run" else "PASS"}
                      for row in plan["catalog"]],
    }
    if suite in ("linux-l4", "linux-reboot-smoke"):
        report["guest"]["boot_ids"] = ["synthetic-test-boot"]
    summarize(report)
    return plan, report, {"run_id": "synthetic-test-run", "state": "finished"}


def summarize(report: Any) -> None:
    counts = {name.lower(): sum(row["result"] == name for row in report["scenarios"])
              for name in ("PASS", "FAIL", "ERROR", "SKIP")}
    overall = "ERROR" if counts["error"] or report["cleanup"]["status"] != "PASS" else "FAIL" if counts["fail"] else "PASS"
    report["summary"] = {**counts, "total": len(report["scenarios"]), "overall": overall,
                         "coverage": "none" if overall != "PASS" else "partial" if counts["skip"] else "complete"}


class CatalogTests(unittest.TestCase):
    def test_all_existing_catalogs_keep_their_fields(self) -> None:
        expected_counts = {"linux-l2": 34, "linux-l3": 65, "linux-l4": 27,
                           "linux-l5": 17, "linux-proxy": 47, "linux-reboot-smoke": 3}
        for suite, filename in SUITES.items():
            with self.subTest(suite=suite):
                rows = read_catalog(LINUX_ROOT / filename)
                self.assertEqual(len(rows), expected_counts[suite])
                # `dev` lists `route.bypass-warning` first in the L3 catalog; the preflight row follows it.
                preflight = rows[1] if suite == "linux-l3" else rows[0]
                if suite == "linux-l3":
                    self.assertEqual(rows[0]["id"], "route.bypass-warning")
                    self.assertTrue(rows[0]["required"])
                self.assertEqual(preflight["id"], "preflight.identity")
                self.assertTrue(preflight["required"])
                self.assertEqual(preflight["evidence"], "infrastructure")

    def test_catalog_structure_and_duplicate_ids_are_rejected(self) -> None:
        header = "id\trequired\tevidence\tgroup\tdetail\ttitle\n"
        row = "test.id\tyes\ttransport-fixture\ttest\t-\ttest title\n"
        invalid = ["", header, "wrong\n" + row, header + "short\tyes\n",
                   header + row.replace("yes", "maybe"), header + row + row,
                   header + row + row.replace("test.id", "TEST.ID"),
                   header + row.replace("test.id", ""), header + row.replace("transport-fixture", "")]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "catalog.tsv"
            for content in invalid:
                with self.subTest(content=content):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        read_catalog(path)

    def test_plan_and_digest_are_deterministic_and_sensitive_to_catalog(self) -> None:
        first = make_plan("linux-l2", "test", {"mode": "exploratory"})
        second = make_plan("linux-l2", "test", {"mode": "exploratory"})
        self.assertEqual(canonical(first), canonical(second))
        self.assertEqual(first["catalog_digest"], digest(first["catalog"]))
        second["catalog"][0]["evidence"] = "not-run"
        self.assertNotEqual(first["catalog_digest"], digest(second["catalog"]))
        with self.assertRaises(ValueError):
            validate_plan(second)

    def test_config_and_plan_reject_unknown_schema_and_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            for content in ('schema=9\n[profiles.test]\nmode="release"',
                            'schema=1\n[profiles.test]\nmode="typo"',
                            'schema=1\n[profiles.test]\nmode="release"\nrun_id="test"',
                            'schema=1\n[profiles.test]\nmode="release"\nbackend="qemu"'):
                path.write_text(content, encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_profile(path, "test")
        plan, _, _ = synthetic_inputs()
        for field, value in (("schema", "unknown"), ("schema", 1), ("planned_reboots", True),
                             ("suite", []), ("catalog", []), ("policy", {"mode": "typo"})):
            bad = copy.deepcopy(plan)
            bad[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_plan(bad)


class NotRunClassTests(unittest.TestCase):
    """The evidence class of a scenario that has no check yet: read by the catalog, kept by the plan, skipped by the report."""

    def setUp(self) -> None:
        self.plan, self.report, self.status = synthetic_inputs('linux-l3')
        self.unrun = [row['id'] for row in read_catalog(LINUX_ROOT / 'scenarios-l3.tsv') if row['evidence'] == 'not-run']

    def test_the_catalog_reads_the_class_as_it_is_and_the_plan_keeps_it_for_both_catalogs_that_have_it(self) -> None:
        self.assertEqual(22, len(self.unrun))
        expected = {'linux-l3': (self.unrun, {'two-hop', 'protocols'}),
                    'linux-proxy': ([i for i in self.unrun if i.startswith('two-hop.')], {'two-hop'})}
        for suite, (expected_ids, expected_groups) in expected.items():
            with self.subTest(suite=suite):
                plan = make_plan(suite, 'test', {'mode': 'exploratory'})
                rows = [row for row in plan['catalog'] if row['evidence'] == 'not-run']
                self.assertEqual(expected_ids, [row['id'] for row in rows])
                self.assertFalse(any(row['required'] for row in rows))
                self.assertEqual(expected_groups, {row['group'] for row in rows})
                validate_plan(plan)

    def test_a_skip_of_an_optional_scenario_of_the_class_is_no_problem_and_the_run_is_partial(self) -> None:
        result = assess(self.report, self.status, self.plan)
        self.assertEqual(('PASS', []), (result['validation']['status'], result['validation']['problems']))
        self.assertEqual(22, result['execution']['counts']['SKIP'])
        self.assertEqual('partial', result['coverage'])
        rows = {row['id']: row for row in result['rows']}
        self.assertEqual({'SKIP'}, {rows[i]['execution'] for i in self.unrun})
        self.assertEqual([[]], [rows[i]['problems'] for i in self.unrun[:1]])
        self.assertTrue(result['acceptance']['accepted'])

    def test_a_scenario_of_the_class_that_claims_a_pass_is_a_problem_of_the_report(self) -> None:
        self.report['scenarios'][-1]['result'] = 'PASS'
        from tools.vm.matrix.tests.test_matrix import summarize
        summarize(self.report)
        result = assess(self.report, self.status, self.plan)
        self.assertEqual(['protocol.anytls: scenario without a check claims PASS'],
                         result['validation']['problems'])

    def test_a_class_the_catalog_does_not_declare_is_not_accepted_in_its_place(self) -> None:
        self.plan['catalog'][-1]['evidence'] = 'not-run-typo'
        with self.assertRaises(ValueError):
            validate_plan(self.plan)


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan, self.report, self.status = synthetic_inputs()

    def judge(self) -> Any:
        return assess(self.report, self.status, self.plan)

    def assert_invalid(self) -> Any:
        result = self.judge()
        self.assertEqual(result["validation"]["status"], "ERROR")
        self.assertFalse(result["acceptance"]["accepted"])
        self.assertFalse(result["acceptance"]["release"])
        return result

    def test_complete_reports_for_every_suite(self) -> None:
        for suite in SUITES:
            plan, report, status = synthetic_inputs(suite)
            result = assess(report, status, plan)
            self.assertEqual(result["legacy_verdict"], "PASS", result["validation"])
            self.assertTrue(result["acceptance"]["exploratory"])

    def test_missing_required_and_optional_scenarios_are_errors(self) -> None:
        for index in (0, -1):
            with self.subTest(index=index):
                _, self.report, _ = synthetic_inputs()
                del self.report["scenarios"][index]
                summarize(self.report)
                self.assert_invalid()

    def test_required_skip_fail_error_and_unverified_block_acceptance(self) -> None:
        for status in ("SKIP", "FAIL", "ERROR", "UNVERIFIED"):
            with self.subTest(status=status):
                self.report["scenarios"][0]["result"] = status
                summarize(self.report)
                result = self.judge()
                self.assertFalse(result["acceptance"]["accepted"])
                self.assertFalse(result["acceptance"]["release"])

    def test_unknown_and_duplicate_scenarios_are_errors(self) -> None:
        for scenario_id in ("unknown.synthetic", self.report["scenarios"][0]["id"]):
            _, self.report, _ = synthetic_inputs()
            self.report["scenarios"].append({"id": scenario_id, "result": "PASS", "evidence": "infrastructure"})
            summarize(self.report)
            self.assert_invalid()

    def test_foreign_run_and_status_and_unfinished_job_are_errors(self) -> None:
        for target, field, value in (("report", "run_id", "foreign"),
                                     ("status", "run_id", "foreign"),
                                     ("status", "state", "running")):
            self.plan, self.report, self.status = synthetic_inputs()
            getattr(self, target)[field] = value
            self.assert_invalid()
        self.status = None
        self.assert_invalid()

    def test_plans_without_identity_cannot_accept_reports(self) -> None:
        self.plan["policy"] = {"mode": "exploratory"}
        self.assert_invalid()

    def test_status_boot_must_match_final_report_boot_when_present(self) -> None:
        self.status["boot_id"] = "synthetic-test-boot"
        self.assertEqual(self.judge()["legacy_verdict"], "PASS")
        self.status["boot_id"] = "foreign"
        self.assert_invalid()
        self.plan, self.report, self.status = synthetic_inputs("linux-l4")
        self.report["guest"].update(boot_ids=["synthetic-test-boot", "second"],
                                    boot_id_at_end="second")
        self.status["boot_id"] = "second"
        self.assertEqual(self.judge()["legacy_verdict"], "PASS")

    def test_boot_changes_and_bad_chains_are_errors(self) -> None:
        for field in ("boot_id", "boot_id_at_end"):
            _, self.report, _ = synthetic_inputs()
            self.report["guest"][field] = "foreign"
            self.assert_invalid()
        boot = "synthetic-test-boot"
        self.plan, self.report, self.status = synthetic_inputs("linux-l4")
        for boots, end in (([], boot), (["foreign"], "foreign"),
                           ([boot, "second", "second"], "second"),
                           ([boot, "second"], "third"),
                           ([boot, "second", "third", "fourth"], "fourth"),
                           ([boot, ""], ""), ([boot, {}], boot)):
            with self.subTest(boots=boots):
                self.report["guest"].update(boot_ids=boots, boot_id_at_end=end)
                self.assert_invalid()
        for boots in ([boot], [boot, "second"], [boot, "second", "third"]):
            self.report["guest"].update(boot_ids=boots, boot_id_at_end=boots[-1])
            self.assertEqual(self.judge()["legacy_verdict"], "PASS")
        self.plan, self.report, self.status = synthetic_inputs()
        self.report["guest"]["boot_ids"] = [boot, "second"]
        self.assert_invalid()

    def test_unknown_schema_and_status_are_errors(self) -> None:
        for schema in (9, True, "1", None):
            self.report["schema"] = schema
            self.assert_invalid()
        self.report["schema"] = 1
        for status in ("unknown", "pass", None, [], {}):
            self.report["scenarios"][0]["result"] = status
            self.assert_invalid()

    def test_summary_counts_total_overall_and_coverage_are_checked(self) -> None:
        for field, value in (("pass", 0), ("pass", True), ("total", -1),
                             ("overall", "unknown"), ("overall", "FAIL"),
                             ("coverage", "complete")):
            _, self.report, _ = synthetic_inputs()
            self.report["summary"][field] = value
            self.assert_invalid()
        del self.report["summary"]
        self.assert_invalid()

    def test_evidence_cannot_be_missing_or_relabelled(self) -> None:
        for value in (None, "external-packet-capture"):
            self.report["scenarios"][0]["evidence"] = value
            self.assert_invalid()
        del self.report["scenarios"][0]["evidence"]
        self.assert_invalid()

    def test_not_run_cannot_claim_pass(self) -> None:
        self.report["scenarios"][-1]["result"] = "PASS"
        summarize(self.report)
        self.assert_invalid()

    def test_execution_pass_does_not_verify_an_invariant(self) -> None:
        result = self.judge()
        self.assertEqual(result["execution"]["status"], "PASS")
        self.assertEqual(result["invariant"]["status"], "UNVERIFIED")
        self.assertTrue(all(row["invariant"] == "UNVERIFIED" for row in result["rows"]))
        self.assertFalse(result["acceptance"]["release"])

    def test_fail_survives_infrastructure_error_and_duplicate_row(self) -> None:
        failed = copy.deepcopy(self.report["scenarios"][0])
        failed["result"] = "FAIL"
        self.report["scenarios"].append(failed)
        self.report["cleanup"]["status"] = "ERROR"
        summarize(self.report)
        result = self.assert_invalid()
        self.assertEqual(result["execution"]["status"], "FAIL")
        self.assertEqual(result["execution"]["counts"]["FAIL"], 1)
        self.assertEqual(result["execution"]["failures"][0]["id"], failed["id"])

    def test_cleanup_is_independent_and_required(self) -> None:
        for status in ("FAIL", "ERROR", "SKIP", "UNVERIFIED", "unknown", None):
            self.report["cleanup"]["status"] = status
            self.assert_invalid()
        del self.report["cleanup"]
        self.assert_invalid()

    def test_exploratory_partial_coverage_is_not_release_acceptance(self) -> None:
        result = self.judge()
        self.assertTrue(result["acceptance"]["accepted"])
        self.assertEqual(result["coverage"], "partial")
        self.plan["policy"]["mode"] = "release"
        result = self.judge()
        self.assertFalse(result["acceptance"]["accepted"])
        self.assertFalse(result["acceptance"]["release"])

    def test_arbitrary_json_shapes_do_not_crash_or_pass(self) -> None:
        for value in (None, [], 1, "text", {}):
            result = assess(value, self.status, self.plan)
            self.assertEqual(result["validation"]["status"], "ERROR")
        for key in ("guest", "scenarios", "summary", "cleanup"):
            _, self.report, _ = synthetic_inputs()
            self.report[key] = 1
            self.assert_invalid()


class FileAndCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.plan, self.report, self.status = synthetic_inputs()
        self.save()

    def save(self) -> None:
        for name, value in (("plan", self.plan), ("report", self.report), ("status", self.status)):
            (self.directory / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")

    def cli(self, *args: Any) -> Any:
        return subprocess.run([sys.executable, "-B", "-m", "tools.vm.matrix", *map(str, args)],
                              cwd=ROOT, capture_output=True, text=True, check=False)

    def report_cli(self) -> Any:
        return self.cli("report", self.directory / "report.json", "--plan", self.directory / "plan.json")

    def test_report_uses_only_saved_snapshot_and_leaves_raw_files_unchanged(self) -> None:
        paths = list(self.directory.glob("*.json"))
        before = {path: path.read_bytes() for path in paths}
        with patch("tools.vm.matrix.config.read_catalog", side_effect=AssertionError("live catalog read")):
            result = assess_files(self.directory / "report.json", self.directory / "plan.json")
        self.assertTrue(result["acceptance"]["accepted"])
        self.assertEqual(before, {path: path.read_bytes() for path in paths})
        self.assertEqual(len(result["sources"]["report_sha256"]), 64)

    def test_invalid_truncated_and_ambiguous_json_are_rejected(self) -> None:
        path = self.directory / "report.json"
        for text in ("", '{"schema":', '{"schema":1,"schema":1}', '{"x":NaN}', '{"x":Infinity}'):
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(ValueError):
                read_json(path)
            result = self.report_cli()
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertFalse(json.loads(result.stdout)["acceptance"]["accepted"])

    def test_cli_exit_codes(self) -> None:
        self.assertEqual(self.report_cli().returncode, 0)
        self.plan["policy"]["mode"] = "release"
        self.save()
        self.assertEqual(self.report_cli().returncode, 1)
        self.plan["policy"]["mode"] = "exploratory"
        self.report["scenarios"][0]["result"] = "FAIL"
        summarize(self.report)
        self.save()
        self.assertEqual(self.report_cli().returncode, 1)
        self.report["summary"]["total"] = -1
        self.save()
        self.assertEqual(self.report_cli().returncode, 2)
        self.assertEqual(self.cli("plan", "unknown").returncode, 2)
        self.assertEqual(self.cli("report", self.directory / "missing", "--plan", self.directory / "plan.json").returncode, 2)

    def test_missing_or_invalid_status_cannot_hide_a_fail(self) -> None:
        self.report["scenarios"][0]["result"] = "FAIL"
        summarize(self.report)
        self.save()
        path = self.directory / "status.json"
        for exists in (True, False):
            if exists:
                path.write_text("{", encoding="utf-8")
            else:
                path.unlink()
            result = self.report_cli()
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)["execution"]["status"], "FAIL")

    def test_doctor_and_plan_run_from_repository_root(self) -> None:
        result = self.cli("doctor")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(json.loads(result.stdout)["qemu"]["qualified"])
        for suite in SUITES:
            args = ("plan", suite, "--config", PACKAGE / "example.toml", "--profile", "exploratory")
            first, second = self.cli(*args), self.cli(*args)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout, second.stdout)
            self.assertNotIn("run_id", json.loads(first.stdout)["policy"])


class StandCliTests(unittest.TestCase):
    def test_run_prints_the_stage_error_and_artifacts_in_text_by_default(self) -> None:
        from tools.vm.matrix import execution, orchestrator

        arguments = ['run', 'linux-proxy', '--config', 'synthetic']
        result = dict(
            exit_code=2,
            configuration={'stand_id': 'stand', 'timeouts': {'job': 900}},
            stages=[{'stage': 'receipt', 'state': 'completed'}, {'stage': 'job-create', 'state': 'error'}],
            errors=[{'stage': 'job-create', 'kind': 'JobError', 'reason': 'l2-provenance-checkout-mismatch'}],
            artifact_directories={'test': '/srv/runs/run-a-test'},
            completion={'test': True},
        )
        with (patch.object(execution, 'load_execution', return_value={'suite': 'linux-proxy'}),
              patch.object(orchestrator, 'run_linux_proxy', return_value=result)):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(2, main(arguments))
            text = output.getvalue()
            self.assertIn('linux-proxy  UNVERIFIED (exit 2)', text)
            self.assertIn('1/2 completed', text)
            self.assertIn('job-create  l2-provenance-checkout-mismatch', text)
            self.assertIn('/srv/runs/run-a-test  (shutdown verified)', text)
            self.assertNotIn('timeouts', text)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(2, main([*arguments, '--json']))
            self.assertEqual(result, json.loads(output.getvalue()))

    def test_text_summary_keeps_check_totals_and_bounds_the_problem_list(self) -> None:
        from tools.vm.matrix.console import format_run

        result = dict(execution=dict(
            checks=[dict(id=f'check-{number}', result='FAIL') for number in range(8)]
                   + [dict(id='baseline', result='PASS')],
            findings=['check-failed:check-0', 'window-detected:session'],
        ))
        text = format_run(result, 'windows-proxy', 1)
        self.assertIn('1 passed, 8 failed', text)
        self.assertIn('FAIL  check-0', text)
        self.assertIn('2 more in the run report', text)
        self.assertIn('window-detected:session', text)
        self.assertNotIn('check-failed:check-0', text)

    def test_stand_dry_run_validates_each_supported_suite(self) -> None:
        from tools.vm import stand
        from tools.vm.matrix import execution, windows_list_lab, windows_smoke

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for directory in ('win-bin', 'qual-images'):
                (root / directory).mkdir()
            for name in ('rosetun.exe', 'rosetun-helper-privileged.exe', 'desktop_proxy.exe', 'xray.exe'):
                (root / 'win-bin' / name).write_bytes(b'test artifact')
            (root / 'win-bin' / 'rosetun-old-setup.exe').write_bytes(b'old setup')
            (root / 'win-bin' / 'rosetun-new-setup.exe').write_bytes(b'new setup')
            for name in ('test-v6d', 'lab-v5m', 'lab-v5n', 'lab-v5o'):
                (root / 'qual-images' / f'{name}.qcow2').write_bytes(b'test image')
            (root / 'sing-box.exe').write_bytes(b'test artifact')
            sample = (CONFIGS / 'stand.example.toml').read_text(encoding='utf-8')
            sample = sample.replace('/home/user', root.as_posix()).replace(
                '/mnt/d/Repositories/rosetun/tools', root.as_posix())
            source = root / 'stand.toml'
            source.write_text(sample, encoding='utf-8')

            for suite in stand.SUITES:
                if suite.startswith('macos-'):
                    continue
                controller = execution if suite in stand.LINUX_LAB_SUITES else windows_smoke
                selection = ['--case', 'core'] if suite == 'windows-lockdown' else []
                with (self.subTest(suite=suite),
                      patch.object(windows_list_lab, 'SING_BOX_SHA256', hashlib.sha256(b'test artifact').hexdigest()),
                      patch.object(controller, 'preflight', return_value={}) as preflight,
                      contextlib.redirect_stdout(io.StringIO()) as output):
                    code = main(['run', suite, '--stand', str(source), '--dry-run', *selection])
                    self.assertEqual(code, 0, output.getvalue())
                    self.assertIn(f'{suite}  DRY RUN (exit 0)', output.getvalue())
                    preflight.assert_called_once()
                    config, = preflight.call_args.args
                    self.assertEqual(preflight.call_args.kwargs, {'dry_run': True})
                    self.assertEqual(config['suite'], suite)
                    stand_id = 'qga-linux-5b' if suite in stand.LINUX_LAB_SUITES else f'{suite}-stand'
                    self.assertEqual(config['stand_id'], stand_id)
                    self.assertEqual(Path(config['state_directory']), root / 'stand-runs' / suite)
                    if selection:
                        self.assertEqual(config['lockdown']['case'], 'core')
                        self.assertEqual(config['lockdown']['power_cut_repeats'], 0)
            self.assertFalse((root / 'stand-runs').exists())


class RecoverArchiveCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "state"
        with StandLease(self.root, "stand-a") as lease:
            self.run = create_run(lease, "run-a")
            self.run.register({"id": "qemu", "kind": "process", "pid": 4242, "platform": "posix",
                               "boot_id": "boot-a", "start_id": "777", "executable": "/usr/bin/qemu"})

    def tree(self) -> Any:
        return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file() and "archive" not in p.parts}

    def call(self, *args: Any, boot: Any = "boot-b") -> Any:
        def read(path: Any) -> Any:
            if path.endswith("boot_id"):
                return boot
            raise FileNotFoundError(path)
        out = io.StringIO()
        with patch("tools.vm.matrix.resources._proc_text", side_effect=read), contextlib.redirect_stdout(out):
            code = main(["recover", "--state-directory", str(self.root), *args])
        return code, json.loads(out.getvalue())

    def test_recover_without_archive_only_reads_and_shows_the_status(self) -> None:
        before = self.tree()
        code, result = self.call()
        self.assertEqual(0, code)
        self.assertTrue(result["dry_run"])
        self.assertEqual("absent", result["runs"][0]["process_status"])
        self.assertEqual(before, self.tree())
        self.assertFalse((self.root / "archive").exists())

    def test_archive_moves_the_run_and_the_next_acquire_passes(self) -> None:
        code, result = self.call("--run-id", "run-a", "--archive")
        self.assertEqual((0, True), (code, result["archived"]))
        self.assertTrue((self.root / "archive" / "run-a" / "manifest.json").is_file())
        self.assertTrue((self.root / "archive" / "run-a.archive.json").is_file())
        with StandLease(self.root, "stand-a"):
            pass

    def test_archive_refuses_a_matching_process_with_a_named_reason(self) -> None:
        # The fake /proc has no entry for the pid, so a matching boot id is "absent";
        # an unreadable stat file is what makes the status unknown here.
        before = self.tree()

        def read(path: Any) -> Any:
            if path.endswith("boot_id"):
                return "boot-a"
            raise PermissionError(path)
        out = io.StringIO()
        with patch("tools.vm.matrix.resources._proc_text", side_effect=read), contextlib.redirect_stdout(out):
            code = main(["recover", "--state-directory", str(self.root), "--run-id", "run-a", "--archive"])
        result = json.loads(out.getvalue())
        self.assertEqual(1, code)
        self.assertEqual({"archived": False, "reason": "process-unknown"},
                         {k: result[k] for k in ("archived", "reason")})
        self.assertEqual(before, self.tree())

    def test_archive_needs_run_id_and_run_id_needs_archive(self) -> None:
        for args in (("--archive",), ("--run-id", "run-a")):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    self.call(*args)
                self.assertEqual(2, caught.exception.code)
        self.assertTrue((self.root / "runs" / "run-a").is_dir())

    def test_archive_of_unreadable_run_is_refused(self) -> None:
        (self.root / "runs" / "broken").mkdir()
        code, result = self.call("--run-id", "broken", "--archive")
        self.assertEqual((1, "run-manifest-invalid"), (code, result["reason"]))
        self.assertTrue((self.root / "runs" / "broken").is_dir())


if __name__ == "__main__":
    unittest.main()
