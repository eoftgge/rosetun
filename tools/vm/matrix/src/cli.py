"""Read-only inspection and explicit exploratory execution."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any

from .. import stand
from .catalog import LINUX_ROOT, SUITES
from .lab_protocol import CONTROLS
from .l3_summary import CONTROLS as L3_CONTROLS
from .config import PROTOCOLS_SUITE, TWOHOP_SUITE, UPGRADE_SUITE, load_profile, make_plan
from .console import format_run
from .report import ASSESSMENT_SCHEMA, assess_files
from .resources import ArchiveRefused, archive_run, inspect_runs, recovery_plan


def doctor() -> dict[str, Any]:
    paths = list(SUITES.values()) + ["RosetunLinuxVm.psm1", "tests/Test-LinuxHarness.ps1"]
    paths += [f"guest/run-{name}.sh" for name in ("l2", "l3", "l4", "l5", "proxy")]
    files = {path: (LINUX_ROOT / path).is_file() for path in paths}
    supported = sys.version_info >= (3, 11)
    return {"schema": "rosetun.matrix.doctor.v1", "os": "Windows" if os.name == "nt" else os.uname().sysname,
            "architecture": os.environ.get("PROCESSOR_ARCHITECTURE", "unknown") if os.name == "nt" else os.uname().machine,
            "python": '.'.join(str(n) for n in sys.version_info[:3]),
            "python_supported": supported, "files": files,
            "qemu": {"found_in_path": shutil.which("qemu-system-x86_64") is not None,
                     "qualified": False}, "ready": supported and all(files.values())}


def _print_result(args: argparse.Namespace, result: dict[str, Any], code: int) -> int:
    if args.command in ('run', 'lab-smoke') and not args.json:
        print(format_run(result, getattr(args, 'suite', args.command), code, dry_run=args.dry_run))
    else:
        print(json.dumps(result, ensure_ascii=True, sort_keys=True, indent=2))
    return code


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plan, run, inspect or assess Rosetun VM suites")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor", help="inspect local prerequisites without executing binaries")
    lab = commands.add_parser('lab-smoke', help='qualify the isolated two-VM infrastructure only')
    lab.add_argument('--config', required=True)
    lab.add_argument('--dry-run', action='store_true')
    lab.add_argument('--canary', action='store_true',
                     help='send a deliberate leak and succeed only if exactly that leak is detected')
    lab.add_argument('--control', choices=CONTROLS,
                     help='a negative control of the observer: exit 0 only on exactly the refusal it is there to show')
    lab.add_argument('--tunnel', action='store_true',
                     help='also qualify the lab VPN node and HTTPS target (needs a lab.v2 configuration)')
    lab.add_argument('--dns', action='store_true',
                     help='also qualify the lab resolver and DoH target with sing-box (needs --tunnel)')
    lab.add_argument('--evidence-disk', action='store_true',
                     help='keep the capture on a separate disk of the lab machine and read it after it stops')
    run = commands.add_parser('run', help='execute a Linux or Windows VM suite on a selected stand')
    run.add_argument('suite', choices=['linux-l2', 'linux-l3', 'linux-proxy', 'linux-l5', 'linux-l4',
                                       'linux-reboot-smoke', 'windows-boot-smoke', 'windows-reboot-smoke',
                                       'windows-lab-smoke', 'windows-list', 'windows-failure', 'windows-lockdown',
                                       'windows-proxy', 'windows-lan', UPGRADE_SUITE, PROTOCOLS_SUITE, TWOHOP_SUITE])
    source = run.add_mutually_exclusive_group(required=True)
    source.add_argument('--config', help='suite-specific execution TOML')
    source.add_argument('--stand', type=Path, help='shared stand TOML for ' + ', '.join(stand.SUITES))
    run.add_argument('--case', help='select a windows-failure or windows-lockdown case with --stand')
    run.add_argument('--dry-run', action='store_true', help='validate the inputs and print a plan without starting VMs')
    run.add_argument('--lab', action='store_true',
                     help='run linux-l3, linux-proxy, linux-l5 or linux-l4 inside the two-machine lab (needs an '
                          'execution.v3 configuration)')
    run.add_argument('--control', choices=L3_CONTROLS,
                     help='with --lab: the positive control of the observer; exit 0 only if it saw what the control did')
    run.add_argument('--diagnostic', action='store_true',
                     help='with --lab, linux-l3 only: ask the engine to name destinations; the run is never a '
                          'qualification (exit 2 or more)')
    for command in (run, lab):
        command.add_argument('--json', action='store_true', help='print the full machine-readable result')
    attach = commands.add_parser('attach', help='connect to a live run whose controller died and finish it')
    attach.add_argument('--state-directory', required=True)
    attach.add_argument('--run-id', required=True)
    evidence = commands.add_parser('evidence', help='copy the records of chosen finished runs into a new release '
                                   'evidence directory, with summary tables (reads the state, accepts nothing)')
    evidence.add_argument('--state-directory', required=True)
    evidence.add_argument('--run', action='append', required=True, dest='runs',
                          help='a run as `runs` lists it, or the base identifier of a lab run (-lab and -test); repeatable')
    evidence.add_argument('--out', required=True, help='a directory that does not exist yet')
    evidence.add_argument('--include-archive', action='store_true',
                          help='also read reconciled runs already moved into state/archive/ by `recover --archive`')
    gate = commands.add_parser('gate', help='verify an evidence pack against Stage 12 release gate rules')
    gate.add_argument('--pack', required=True, help='evidence pack directory built by `evidence`')
    gate.add_argument('--commit', help='expected 40-character lowercase git commit SHA')
    gate.add_argument('--public-key', help='path to minisign public key (defaults to repository key)')
    gate.add_argument('--signature', help='path to minisign signature (defaults to <pack>/manifest.json.minisig)')
    gate.add_argument('--allow-unsigned', action='store_true',
                      help='exit 0 if all unsigned checks pass and no signature is present (release_gate stays false)')
    sign_ev = commands.add_parser('sign-evidence', help='verify an evidence pack and sign manifest.json with minisign')
    sign_ev.add_argument('--pack', required=True, help='evidence pack directory built by `evidence`')
    sign_ev.add_argument('--secret-key', required=True, help='path to owner minisign secret key')
    sign_ev.add_argument('--public-key', help='path to minisign public key (defaults to repository key)')
    plan = commands.add_parser("plan", help="write a deterministic catalog snapshot to stdout")
    plan.add_argument("suite", choices=[*SUITES, "windows-list", "windows-proxy", "windows-failure",
                                        "windows-lockdown", "windows-lan", UPGRADE_SUITE, PROTOCOLS_SUITE,
                                        TWOHOP_SUITE])
    plan.add_argument("--without-host-node", action="store_true", help="plan the limited Windows Proxy variant")
    plan.add_argument("--config", required=True)
    plan.add_argument("--profile", required=True)
    report = commands.add_parser("report", help="assess saved report.json and adjacent status.json")
    report.add_argument("report_path")
    report.add_argument("--plan", required=True)
    for name in ("runs", "recover"):
        command = commands.add_parser(name, help="read local resource records (no cleanup)")
        command.add_argument("--state-directory", required=True)
        if name == "recover":
            command.add_argument("--run-id")
            command.add_argument("--archive", action="store_true",
                                 help="move one run with no live VM process to archive/ (no deletion)")
            command.add_argument("--close", action="store_true",
                                 help="connect to one live run, quit its VM and record completion")
    args = parser.parse_args(argv)
    if args.command == 'run':
        if args.stand is not None and args.suite not in stand.SUITES:
            run.error('this suite requires --config')
        if args.case is not None and (args.stand is None or args.suite not in ('windows-failure', 'windows-lockdown')):
            run.error('--case requires --stand and windows-failure or windows-lockdown')
        if args.stand is not None and args.suite in stand.LINUX_LAB_SUITES:
            args.lab = True
    if args.command == "recover" and (args.archive and args.close or bool(args.archive or args.close) != bool(args.run_id)):
        parser.error("--run-id goes with exactly one of --archive and --close")
    if args.command == 'lab-smoke' and args.control and (args.canary or args.tunnel):
        parser.error('--control cannot go with --canary or --tunnel')
    try:
        stand_config = None
        if args.command == 'run' and args.stand is not None:
            stand_config = stand.load_execution(args.stand, args.suite, case=args.case)
        if args.command == 'lab-smoke':
            from .lab import load_lab, plan_lab, lab_smoke
            config = load_lab(args.config)
            options = {**({'tunnel': True} if args.tunnel else {}),
                       **({'evidence_disk': True} if args.evidence_disk else {}),
                       **({'dns': True} if args.dns else {}),
                       **({'control': args.control} if args.control else {})}
            result = plan_lab(config, **options) if args.dry_run else lab_smoke(config, canary=args.canary, **options)
            code = 0 if args.dry_run else result['exit_code']
        elif args.command == 'run' and args.suite in ('windows-boot-smoke', 'windows-reboot-smoke', 'windows-lab-smoke',
                                                      'windows-list', 'windows-failure', 'windows-lockdown',
                                                      'windows-proxy', 'windows-lan', UPGRADE_SUITE,
                                                      PROTOCOLS_SUITE, TWOHOP_SUITE):
            # Windows execution configs already select whether the suite needs a lab.
            from . import (windows_failure, windows_lab, windows_lan, windows_list_lab, windows_lockdown,
                           windows_protocols, windows_proxy_lab, windows_smoke, windows_twohop, windows_upgrade)
            if args.lab or args.control or args.diagnostic:
                raise ValueError('--lab, --control and --diagnostic are not for the Windows suites')
            config = windows_smoke.load(args.config) if stand_config is None else windows_smoke.validate(stand_config)
            if config['suite'] != args.suite:
                raise ValueError('configuration is for another suite')
            if args.dry_run:
                result, code = windows_smoke.preflight(config, dry_run=True), 0
            else:
                run = {'windows-boot-smoke': windows_smoke.run_windows_boot_smoke,
                       'windows-reboot-smoke': windows_smoke.run_windows_reboot_smoke,
                       'windows-lab-smoke': windows_lab.run_windows_lab_smoke,
                       'windows-list': windows_list_lab.run_windows_list,
                       'windows-failure': windows_failure.run,
                       'windows-lockdown': windows_lockdown.run,
                       'windows-proxy': windows_proxy_lab.run,
                       'windows-lan': windows_lan.run,
                       UPGRADE_SUITE: windows_upgrade.run,
                       PROTOCOLS_SUITE: windows_protocols.run,
                       TWOHOP_SUITE: windows_twohop.run}[args.suite]
                result = run(config)
                code = result['exit_code']
        elif args.command == 'run':
            from .execution import lab_of, load_execution, preflight, suite_of, validate
            config = load_execution(args.config) if stand_config is None else validate(stand_config)
            if suite_of(config) != args.suite:
                raise ValueError('configuration is for another suite')
            # A version 3 configuration is the lab's and nothing else's; versions 1 and 2 never are.
            if args.lab != (lab_of(config) is not None):
                raise ValueError('--lab and the lab block of the configuration go together')
            if args.diagnostic and (not args.lab or args.suite != 'linux-l3'):
                raise ValueError('--diagnostic needs --lab and linux-l3')
            if args.control and (not args.lab or args.diagnostic or
                                 args.suite not in ('linux-l3', 'linux-proxy', 'linux-l5', 'linux-l4')):
                raise ValueError('--control needs --lab and cannot go with --diagnostic')
            if args.dry_run:
                result, code = preflight(config, dry_run=True), 0
            else:
                from . import l3_lab, orchestrator
                if args.lab:
                    run = {'linux-proxy': l3_lab.run_linux_proxy_lab, 'linux-l5': l3_lab.run_linux_l5_lab,
                           'linux-l4': l3_lab.run_linux_l4_lab}.get(args.suite, l3_lab.run_linux_l3_lab)
                else:
                    run = {'linux-l3': orchestrator.run_linux_l3, 'linux-proxy': orchestrator.run_linux_proxy,
                           'linux-l5': orchestrator.run_linux_l5, 'linux-l4': orchestrator.run_linux_l4,
                           'linux-reboot-smoke': orchestrator.run_linux_reboot_smoke}.get(
                        args.suite, orchestrator.run_linux_l2)
                result = run(config, **({'diagnostic': True} if args.diagnostic else {}),
                             **({'control': args.control} if args.control else {}))
                code = result['exit_code']
        elif args.command == 'evidence':
            from . import release_evidence
            try:
                result, code = release_evidence.build_pack(args.state_directory, args.runs, args.out,
                                                           include_archive=args.include_archive), 0
            except release_evidence.EvidenceRefused as error:
                result, code = release_evidence.refusal(error), 1
        elif args.command == 'gate':
            from . import release_gate
            result, code = release_gate.verify_pack(
                args.pack,
                expected_commit=args.commit,
                public_key=args.public_key,
                signature_path=args.signature,
                allow_unsigned=args.allow_unsigned,
            )
        elif args.command == 'sign-evidence':
            from . import release_gate
            result, code = release_gate.sign_pack(
                args.pack,
                secret_key=args.secret_key,
                public_key=args.public_key,
            )
        elif args.command == 'attach':
            from .orchestrator import attach_run
            result = attach_run(args.state_directory, args.run_id)
            code = result['exit_code']
        elif args.command == "recover" and args.close:
            from .orchestrator import close_run
            result, code = close_run(args.state_directory, args.run_id)
        elif args.command == "recover" and args.archive:
            try:
                result, code = archive_run(args.state_directory, args.run_id), 0
            except ArchiveRefused as refusal:
                result, code = {"schema": "rosetun.matrix.archive.v1", "archived": False,
                                "reason": refusal.reason, "cleanup_executed": False}, 1
        elif args.command in ("runs", "recover"):
            result = (recovery_plan(args.state_directory) if args.command == "recover" else
                      {"schema": "rosetun.matrix.runs.v1", "runs": inspect_runs(args.state_directory)})
            code = 0
        elif args.command == "doctor":
            result = doctor()
            code = 0 if result["ready"] else 1
        elif args.command == "plan":
            profile = load_profile(args.config, args.profile)
            if args.without_host_node and args.suite != 'windows-proxy':
                raise ValueError('coverage option requires Windows Proxy')
            if args.suite == 'windows-proxy':
                from .windows_proxy import make_plan as proxy_plan
                result = proxy_plan(args.profile, profile, use_host_node=not args.without_host_node)
            else:
                result = make_plan(args.suite, args.profile, profile)
            code = 0
        else:
            result = assess_files(args.report_path, args.plan)
            code = 2 if result["validation"]["status"] == "ERROR" else 0 if result["acceptance"]["accepted"] else 1
    except KeyboardInterrupt:
        if args.command == 'lab-smoke':
            return _print_result(args, dict(schema='rosetun.matrix.lab-summary.v1', exit_code=130,
                                            qualified=False, security_invariants='UNVERIFIED', release_gate=False), 130)
        if args.command != 'run':
            raise
        return _print_result(args, dict(schema='rosetun.matrix.execution-summary.v1', exit_code=130,
                                        error='interrupted before execution', release_gate=False,
                                        security_invariants='UNVERIFIED'), 130)
    except (OSError, ValueError, TypeError, RecursionError):
        if args.command == 'lab-smoke':
            return _print_result(args, dict(schema='rosetun.matrix.lab-summary.v1', exit_code=2,
                                            error='invalid lab configuration or prerequisites', qualified=False,
                                            security_invariants='UNVERIFIED', release_gate=False), 2)
        if args.command == 'run':
            result = dict(schema='rosetun.matrix.execution-summary.v1', exit_code=2,
                          error='invalid or unreadable execution configuration/local prerequisites',
                          mode='exploratory only; release unsupported',
                          security_invariants='UNVERIFIED', release_gate=False)
            return _print_result(args, result, 2)
        if args.command == 'evidence':
            print(json.dumps({'schema': 'rosetun.matrix.release-evidence-result.v1', 'built': False,
                              'error': 'resource state is unreadable or invalid', 'release_gate': False,
                              'security_invariants': 'UNVERIFIED', 'owner_signature': None}, sort_keys=True, indent=2))
            return 2
        if args.command in ('gate', 'sign-evidence'):
            schema = ('rosetun.matrix.release-gate.v1' if args.command == 'gate'
                      else 'rosetun.matrix.release-evidence-sign.v1')
            print(json.dumps({'schema': schema, 'error': 'evidence pack or gate input is unreadable or invalid',
                              'release_gate': False, 'security_invariants': 'UNVERIFIED', 'exit_code': 2},
                             sort_keys=True, indent=2))
            return 2
        if args.command in ("runs", "recover", "attach"):
            print(json.dumps({"error": "resource state is unreadable or invalid", "cleanup_executed": False}))
            return 2
        # Parser and OS exceptions may include input data or local account paths.
        result = {"schema": ASSESSMENT_SCHEMA, "validation": {"status": "ERROR",
                  "problems": ["input is unreadable or violates the documented schema"]},
                  "acceptance": {"accepted": False, "release": False}}
        code = 2
    return _print_result(args, result, code)
