# Release Evidence Packs and Stage 12 Release Gate

`python3 -B -m tools.vm.matrix evidence` copies selected finished run records from a stand state
directory into a new, deterministic evidence directory and builds summary tables. It is strictly
read-only against the state directory and keeps `release_gate: false` in the unsigned pack.

QEMU matrices are self-sufficient (legacy Hyper-V parity tables are no longer required). Stage 12
release acceptance is enforced by `python3 -B -m tools.vm.matrix gate` and owner signing via
`python3 -B -m tools.vm.matrix sign-evidence`.

For the suite catalog and CLI overview, see [../README.md](../README.md).

## Command and options

```sh
python3 -B -m tools.vm.matrix evidence \
  --state-directory STATE \
  [--include-archive] \
  --run RUN [--run RUN ...] \
  --out DIR
```

- `--run`: a run directory as listed by `runs` (`<id>-test`, `<id>-lab`), or the base identifier of
  a lab run (representing both `<id>-lab` and `<id>-test`). Each run must be named once; argument
  order does not affect output bytes.
- `--include-archive`: also searches reconciled runs previously moved into `STATE/archive/` by
  `recover --archive`. Without this flag, only `STATE/runs/` is searched. Packing from `archive/`
  produces byte-identical `runs/<directory>/` output to packing from `runs/`.
- `--out`: must not already exist and must lie outside `STATE`. The pack is staged in `DIR.partial`
  and atomically renamed on success, leaving nothing on refusal or error.
- **Exit codes:** `0` pack built; `1` refused (`built: false`, `reason`, and `run` when attributable
  to one run); `2` unreadable or invalid state directory.

## Supported suites and set grouping

| Platform | Suites | Parity table filename |
| --- | --- | --- |
| Linux lab | `linux-l3`, `linux-proxy`, `linux-l4`, `linux-l5` | `parity-l3.tsv`, `parity-proxy.tsv`, `parity-l4.tsv`, `parity-l5.tsv` |
| Windows lab (single-case) | `windows-list`, `windows-proxy`, `windows-lan`, `windows-upgrade`, `windows-protocols`, `windows-twohop` | `parity-<suite>.tsv` |
| Windows lab (per-case) | `windows-failure` (`engine-killed`, `helper-killed`, `no-network`, `apply-rules`, `reconnect`, `temporary`, `dns-lock`), `windows-lockdown` (`core`, `reboot`, `full`) | `parity-windows-failure-<case>.tsv`, `parity-windows-lockdown-<case>.tsv` |
| macOS stand (QEMU KVM or physical `--connect-running`) | `macos-pf`, `macos-tunnel` | `parity-macos-pf.tsv`, `parity-macos-tunnel.tsv` |

Diagnostic infrastructure smokes (`windows-boot-smoke`, `windows-reboot-smoke`,
`windows-lab-smoke`, `linux-reboot-smoke`) are refused with `diagnostic-run`.

## Collecting three consecutive clean Windows runs

Because each run holds the stand until archived (`recover --run-id <id> --archive`), consecutive
runs are archived into `STATE/archive/` between executions and packed together with
`--include-archive`:

```sh
python3 -B -m tools.vm.matrix evidence \
  --state-directory STATE \
  --include-archive \
  --run RUN1 --run RUN2 --run RUN3 \
  --out ./evidence-windows-lan
```

All runs in a set must come from the same clean commit (`source_dirty: false`, identical
`source_sha`). Different suites in the same pack may come from different commits if needed.

The builder looks through `STATE/runs/` and `STATE/archive/` for a run that started between the
chosen ones and is not in the pack. A run of the same set and commit, or one that left no readable
summary, refuses the pack with `runs-not-consecutive`: repeat the row, do not pick around it. A run
that was deleted from the state directory cannot be seen.

## Where the tested files came from

A pack takes only runs that tested what their own commit builds (`artifacts-not-from-source`):

- **Linux:** `artifacts/provenance.json` names the commit of the controller.
- **Windows:** `--build` writes `<file>.provenance.json` beside `rosetun.exe`, `rosetun-helper.exe`,
  `desktop_proxy.exe` and the new setup. The preflight records the source only while the file still
  has the recorded SHA-256. Files copied into `win_bin` by hand have no record.
- **macOS:** the run used `--build`. A `--pkg` run stays exploratory. `macos-pf` also needs its
  reboot, so `--skip-reboot` is refused with `reboot-not-checked`.

`linux-l5` and `windows-upgrade` must start from the published previous release, whose SHA-256 is
pinned in `src/artifacts.py` (`not-the-previous-release` otherwise). Move the pins after each stable
release. These records name a build; they do not prove who made it.

## Pack layout

```text
<DIR>/
  manifest.json             # rosetun.matrix.release-evidence.v1
  parity-summary.json       # per-suite, per-run factual records
  parity-<set>.tsv          # one TSV table per suite/case set
  runs/<directory>/         # byte-for-byte copied evidence files
```

- **`runs/<directory>/`:** copies only `execution-summary.json`, `completion.json`,
  `run-state.json`, `lifecycle.jsonl`, and any `report.json` under `linux-*` or `windows-*`. Never
  copies `manifest.json` (contains `owner_token`), execution identities, disks, media ISOs, or
  `capture.pcap`. When `capture.pcap` is present in the lab directory, it is hashed and verified
  against the summary (`pcap-does-not-match-its-record` on mismatch). Any copied file containing a
  run's owner token or a private key aborts the pack (`secret-in-evidence`).
- **`parity-<set>.tsv`:** columns `id`, `required`, `result1..N`, `crosscheck1..N`, `window`,
  `window_verdict1..N`, and `note`. Runs are
  ordered by start time. For Windows suites, `preflight.checks` establishes row order and any
  `disagree:<id>` finding marks `DISAGREE` in `crosscheck1..N`.
- **`parity-summary.json`:** factual per-suite/per-run data (commit, `source_dirty`, images,
  directories, exit code, summary SHA-256, capture size/SHA-256, lifecycle start/end timestamps,
  windows, scenario counts, and optional `case` / `window_verdicts`).
- **`manifest.json` (`rosetun.matrix.release-evidence.v1`):**
  - Top-level invariants: `release_gate: false`, `security_invariants: "UNVERIFIED"`,
    `owner_signature: null`.
  - `sets`: per-set `commit`, run list, table path, and factual counters (`run_count`, `consecutive`,
    `all_exit_zero`, `all_windows_as_expected`, `all_findings_empty`, `all_unproven_empty`).
  - `runs`: per-run metadata (`run`, `suite`, `commit`, `source_dirty`, `source_dirty_digest`,
    `images`, `directories`, `exit_code`, `outcome`, `summary_schema`, `summary_sha256`,
    `completion_verified`, `attached`, `artifacts_from_source`, `findings`, `unproven`, `pcap`, `started_utc`,
    `finished_utc`, `windows`, `window_counts_all_as_expected`, `scenario_counts`, plus optional
    `case` and `window_verdicts`).
  - `files`: byte size and SHA-256 of every file in the pack except `manifest.json`.
- **Determinism:** sorted keys and file lists, no pack build timestamp; the same runs yield
  identical bytes.

## Refusal codes

`run-not-found`, `duplicate-run`, `run-in-runs-and-archive`, `completion-not-verified`,
`summaries-differ` (`-lab` and `-test` summaries differ), `summary-invalid`, `source-unknown`,
`source-dirty`, `artifacts-not-from-source`, `not-the-previous-release`, `reboot-not-checked`,
`runs-not-consecutive`, `commits-differ-in-a-set`, `diagnostic-run`, `attached-run` (`attached: true` or
missing `attached: false` on non-lab runs), `pcap-does-not-match-its-record`, `secret-in-evidence`,
`set-names-collide`, `out-exists`, `out-parent-missing`, `out-inside-state`.

## Stage 12 release gate and owner signing

`gate` verifies an evidence pack (`rosetun.matrix.release-gate.v1`) and fails closed unless every
requirement holds:

- **Required sets (21 total):**
  - Linux (`>= 1` clean run each): `linux-l3`, `linux-l4`, `linux-l5`, `linux-proxy`.
  - Windows (`>= 3` consecutive clean runs each): `windows-proxy`, `windows-lan`, `windows-twohop`,
    all 7 `windows-failure` cases (`engine-killed`, `helper-killed`, `no-network`, `apply-rules`,
    `reconnect`, `temporary`, `dns-lock`), and the `windows-lockdown` cases `reboot` and `full`.
    `full` runs every check of `core`, so a `core` run is only a quick trial.
  - Windows (`>= 1` clean run each): `windows-list`, `windows-upgrade`, `windows-protocols`.
  - macOS (`>= 1` clean run each): `macos-pf`, `macos-tunnel` (from QEMU KVM or a physical macOS
    machine via `--connect-running`).
- **Single clean commit:** every set and run shares one 40-hex commit SHA (`source_dirty: false`),
  matching `--commit` when supplied.
- **File integrity:** every file in `manifest.json` matches its recorded size and SHA-256 on disk,
  and no unexpected files or symlinks exist inside the pack.
- **Run invariants:** every run has `exit_code == 0`, `completion_verified: true`, `attached: false`,
  `artifacts_from_source: true`,
  `window_counts_all_as_expected: true`, empty `findings`, and empty `unproven`.
- **Set invariants:** every set has `consecutive: true`.
- **Owner signature:** `manifest.json.minisig` is a prehashed (`ED`) minisign signature over
  `manifest.json` verified against `crates/rosetun-core/keys/minisign.pub` (or `--public-key`)
  with exact trusted comment `rosetun-evidence <commit>`.

```sh
# Local completeness check before signing (exits 0 with unsigned_passed=true, release_gate=false)
python3 -B -m tools.vm.matrix gate --pack ./evidence-1.0.0 --commit <SHA> --allow-unsigned

# Sign the verified pack locally with the owner's minisign secret key
python3 -B -m tools.vm.matrix sign-evidence --pack ./evidence-1.0.0 --secret-key /path/to/rosetun.key

# Strict release gate check (exits 0 only with release_gate=true and valid signature)
python3 -B -m tools.vm.matrix gate --pack ./evidence-1.0.0 --commit <SHA>
```

For stable `v1.0.0+` releases, `.github/workflows/release.yml` downloads
`evidence-<GITHUB_SHA>.tar.gz` from the `release-evidence` GitHub release and runs `gate` against
`$GITHUB_SHA` before building release assets.

## CI

- `vm-matrix.yml` runs `tests/test_release_evidence.py` and `tests/test_release_gate.py` on both
  Ubuntu 24.04 and Windows 2025 (with the single real-controller test guarded by `controller_only`).
  Offline CI requires no KVM.
