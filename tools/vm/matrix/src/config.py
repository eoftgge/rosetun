"""Small, versioned TOML profiles and self-contained plans."""

from __future__ import annotations

import json
from pathlib import Path
import tomllib
from typing import Any

from .catalog import LINUX_ROOT, SUITES, digest, read_catalog, validate_snapshot

PLAN_SCHEMA = "rosetun.matrix.plan.v1"
FAILURE_SUITE = "windows-failure"
FAILURE_CATALOG = LINUX_ROOT.parent / "windows" / "failure-core.tsv"
LOCKDOWN_SUITE = "windows-lockdown"
LOCKDOWN_CATALOG = LINUX_ROOT.parent / "windows" / "lockdown-core.tsv"
LAN_SUITE = "windows-lan"
LAN_CATALOG = LINUX_ROOT.parent / "windows" / "lan-core.tsv"
UPGRADE_SUITE = "windows-upgrade"
UPGRADE_CATALOG = LINUX_ROOT.parent / "windows" / "upgrade-checks.json"
PROTOCOLS_SUITE = "windows-protocols"
PROTOCOLS_CATALOG = LINUX_ROOT.parent / "windows" / "protocols-checks.tsv"
TWOHOP_SUITE = "windows-twohop"
TWOHOP_CATALOG = LINUX_ROOT.parent / "windows" / "two-hop-scenarios.tsv"
WIRE_SUITES = (FAILURE_SUITE, LOCKDOWN_SUITE, LAN_SUITE, UPGRADE_SUITE, PROTOCOLS_SUITE, TWOHOP_SUITE)
# The guest resets a suite plans: any other reset of its run is an error.
PLANNED_REBOOTS = {"linux-l4": 2, "linux-reboot-smoke": 1, "windows-reboot-smoke": 1}
# The suites whose job runs in phases of the job timeout each, one more than its reboots (see `job_span`).
PHASES = {"linux-l4": 3}


# How long the controller gives the new boot of a planned guest reset before its agent must answer.
REBOOT_SECONDS = 240


def planned_reboots_of(suite: str) -> int:
    return PLANNED_REBOOTS.get(suite, 0)


def job_span(suite: str, job_timeout: int) -> int:
    """The longest a job of the suite may take: each phase gets the job timeout, each planned reboot its room.

    A job of one phase has the job timeout alone. Only the suites of `PHASES` run in several, each at the job timeout
    (the guest's systemd limits every phase by it); the reboot smoke job reboots once inside its one phase.
    """
    phases = PHASES.get(suite, 1)
    return job_timeout * phases + REBOOT_SECONDS * (phases - 1)


def wait_seconds(suite: str, job_timeout: int) -> int:
    """How long the controller waits for the job's status to be final: its span and 125 seconds for the end."""
    return job_span(suite, job_timeout) + 125


def validate_profile(profile: Any) -> dict[str, Any]:
    if not isinstance(profile, dict) or set(profile) - {"mode", "run_id", "boot_id"}:
        raise ValueError("unknown profile fields")
    if profile.get("mode") not in ("exploratory", "release"):
        raise ValueError("profile mode must be exploratory or release")
    if ("run_id" in profile) != ("boot_id" in profile):
        raise ValueError("run_id and boot_id must be supplied together")
    for key in ("run_id", "boot_id"):
        if key in profile and (not isinstance(profile[key], str) or not profile[key].strip()):
            raise ValueError("expected identity must be a nonempty string")
    return profile


def load_profile(path: str | Path, name: str) -> dict[str, Any]:
    with Path(path).open("rb") as source:
        config = tomllib.load(source)
    if set(config) != {"schema", "profiles"} or type(config["schema"]) is not int or config["schema"] != 1:
        raise ValueError("unsupported configuration schema or fields")
    profiles = config["profiles"]
    if not isinstance(profiles, dict) or name not in profiles:
        raise ValueError("profile not found")
    for profile in profiles.values():
        validate_profile(profile)
    return profiles[name]


def upgrade_catalog() -> list[dict[str, Any]]:
    return validate_snapshot(json.loads(UPGRADE_CATALOG.read_text(encoding="utf-8-sig")))


def twohop_catalog(path: str | Path = TWOHOP_CATALOG) -> list[dict[str, Any]]:
    """Parse two-hop-scenarios.tsv (`id`, `mode`, `expectation`) into the standard 6-field catalog snapshot."""
    lines = [line for line in Path(path).read_text(encoding="utf-8-sig").splitlines() if line.strip()]
    if not lines or lines[0].split("\t") != ["id", "mode", "expectation"]:
        raise ValueError("unexpected two-hop catalog header")
    rows = []
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) != 3 or parts[1] not in ("tun", "system-proxy"):
            raise ValueError("malformed two-hop catalog row")
        scenario_id, mode, expectation = parts
        rows.append({
            "id": f"{scenario_id}:{mode}",
            "required": True,
            "evidence": "wire",
            "group": f"twohop-{mode}",
            "detail": mode,
            "title": expectation,
        })
    return validate_snapshot(rows)


def make_plan(suite: str, profile_name: str, profile: dict[str, Any]) -> dict[str, Any]:
    validate_profile(profile)
    if suite == "windows-proxy":
        from .windows_proxy import make_plan as proxy_plan
        return proxy_plan(profile_name, profile)
    if suite == "windows-list":
        from .windows_list import make_plan as list_plan
        return list_plan(profile_name, profile)
    if suite not in SUITES and suite not in WIRE_SUITES:
        raise ValueError("unknown suite")
    if suite == UPGRADE_SUITE:
        rows = upgrade_catalog()
    elif suite == TWOHOP_SUITE:
        rows = twohop_catalog()
    else:
        catalog_path = (FAILURE_CATALOG if suite == FAILURE_SUITE else
                        LOCKDOWN_CATALOG if suite == LOCKDOWN_SUITE else
                        LAN_CATALOG if suite == LAN_SUITE else
                        PROTOCOLS_CATALOG if suite == PROTOCOLS_SUITE else LINUX_ROOT / SUITES[suite])
        rows = read_catalog(catalog_path)
    return {
        "schema": PLAN_SCHEMA,
        "suite": suite,
        "profile": profile_name,
        "policy": dict(profile),
        "planned_reboots": planned_reboots_of(suite),
        "catalog": rows,
        "catalog_digest": digest(rows),
    }


def validate_plan(plan: Any) -> dict[str, Any]:
    if isinstance(plan, dict) and plan.get("schema") in ("rosetun.windows-list.plan.v1", "rosetun.windows-list.plan.v2"):
        from .windows_list import validate_plan as validate_windows_plan
        return validate_windows_plan(plan)
    if isinstance(plan, dict) and plan.get("schema") == "rosetun.windows-proxy.plan.v1":
        from .windows_proxy import validate_plan as proxy_plan
        return proxy_plan(plan)
    fields = {"schema", "suite", "profile", "policy", "planned_reboots", "catalog", "catalog_digest"}
    if not isinstance(plan, dict) or set(plan) != fields or plan["schema"] != PLAN_SCHEMA:
        raise ValueError("unsupported plan schema or fields")
    if not isinstance(plan["suite"], str) or (plan["suite"] not in SUITES and plan["suite"] not in WIRE_SUITES):
        raise ValueError("unknown plan suite")
    if not isinstance(plan["profile"], str) or not plan["profile"].strip():
        raise ValueError("invalid plan profile")
    validate_profile(plan["policy"])
    if type(plan["planned_reboots"]) is not int or plan["planned_reboots"] != planned_reboots_of(plan["suite"]):
        raise ValueError("invalid planned reboot limit")
    validate_snapshot(plan["catalog"])
    if plan["catalog_digest"] != digest(plan["catalog"]):
        raise ValueError("catalog digest mismatch")
    return plan
