# VM Matrix Controller and Assessment Foundation

Python 3.11+ and the standard library are sufficient for offline planning, assessment, evidence
packing, and unit tests. Run commands from the repository root (`python3 -B -m tools.vm.matrix ...`).
Live QEMU/KVM execution requires Linux x86_64 with KVM, QEMU 10.0.13, `qemu.qmp==0.0.6`, `xorriso`,
and (for Windows guests) `swtpm`. QEMU matrices are self-sufficient; legacy scripts in
[../linux/README.md](../linux/README.md) and [../windows/README.md](../windows/README.md) remain
for reference only.

## Quick start

On the Linux KVM host, put the inputs of the suite into `~/rosetun-qemu` (or name another directory
with `--stand-dir`) and run from the repository root:

```sh
uv run tools/vm/stand.py check                 # which suites have everything they need
uv run tools/vm/stand.py check linux-l3        # what this one still needs
uv run tools/vm/stand.py linux-l3 --build      # build this checkout and run the suite
uv run tools/vm/stand.py linux-l3 --dry-run    # check the inputs and print the plan
uv run tools/vm/stand.py linux-l3 --rerun      # clear an interrupted run and start over
```

A suite asks only for its own files. `uv` installs the pinned QMP dependency.
Runs and dry runs print a terminal summary. A finished run shows check totals, the main failures
and the run directories. For the full report, open `execution-summary.json` in one of those
directories. Pass `--json` when a script needs to parse stdout. Use `--case` for Windows Failure or
Lockdown (defaults to `dns-lock` and `full`, respectively).

### Stand directory

Files may be links to files elsewhere.

| File | Needed by |
| --- | --- |
| `lab/ca.crt`, `lab/https.crt`, `lab/doh.crt`, `lab/sing-box` (the program inside the lab images) | every Linux and Windows suite |
| `artifacts/sing-box` (the version under test) | Linux except `linux-l5` |
| `images/linux.qcow2`, `images/linux.stand-id` (the value of `/etc/rosetun-l2-stand-id` in that image) | Linux |
| `images/windows/image.json`, `images/ovmf/OVMF_CODE.fd`, `artifacts/sing-box.exe` | Windows |
| `images/lab-v5m.qcow2` | Linux, `windows-list`, `windows-failure`, `windows-lockdown` |
| `images/lab-v5n.qcow2` | `windows-proxy`, `windows-lan`, `windows-upgrade` |
| `images/lab-v5o.qcow2`, `artifacts/xray.exe`, `lab/xray` (inside the lab image), `lab/proto.crt` | `windows-protocols`, `windows-twohop` |
| `lab/twohop.crt`, `lab/twohop-untrusted.crt` | `windows-twohop` |
| `artifacts/upgrade-old.deb` | `linux-l5` |
| `artifacts/upgrade-old-setup.exe` | `windows-upgrade` |
| `[macos]` in `stand.toml`, see [the macOS guide](../macos/README.md) | macOS |

The two `upgrade-old` files are the published packages of the release pinned in `src/artifacts.py`.
The launcher makes the rest: `builds/` (what `--build` made), `runs/<suite>/` (run state) and
`stand.lock`.

- **`stand.lock`** keeps the SHA-256 of each input from its first use. A file that changes later stops
  the suites that use it. After replacing one on purpose, run
  `uv run tools/vm/stand.py accept images/linux.qcow2`.
- **`stand.toml`** is optional and holds only what differs from the layout: `[macos]`, `[qemu]`,
  `lab.node_port`, or another path. Its values win over the files of the directory, so an old complete
  file left there keeps deciding everything; `check` names what it replaces.
- **`--build`** needs Debian 13 with the project's Rust toolchain for Linux suites. Windows builds under
  WSL use native `cargo.exe` and need a checkout on a Windows drive. A base Windows image is prepared
  with the [Windows image builder](../windows-image/README.md).

A complete file made from [stand.example.toml](configs/stand.example.toml) still works through
`--stand FILE`, and `~/stand.toml` is used when `~/rosetun-qemu` does not exist.
`python3 -B -m tools.vm.matrix run SUITE --stand` takes the directory or such a file. For custom
execution settings, pass a suite-specific TOML with `--config`.

> **Important:** Individual QEMU runs and unsigned evidence packs keep `release_gate: false` and
> `security_invariants: "UNVERIFIED"`. Release acceptance requires passing the Stage 12 `gate`
> check over a complete, owner-signed evidence pack (`sign-evidence` + `gate`). See
> [docs/EVIDENCE.md](docs/EVIDENCE.md).

## Documentation index

The controller and its tests live in [src/](src/). Example configurations live in [configs/](configs/).

| Document | Contents |
| --- | --- |
| [docs/CONTROLLER.md](docs/CONTROLLER.md) | Stand leases, resource ledgers, blocked-stand recovery, Stage W run-state & `attach`, QEMU/QGA lifecycle, planned reboots & `power_cycle`, image digest cache, offline `plan`/`report` schemas & limits |
| [docs/LAB.md](docs/LAB.md) | Isolated two-VM wire topology, `lab-smoke` & observer controls, frame classification & window verdicts, lab images (`lab-v5m`, `lab-v5n`, `lab-v5o`) & `lab-action-requested` protocol |
| [docs/LINUX.md](docs/LINUX.md) | Read-only ISO media delivery (`l2_media`), owner-prepared L2 execution, QGA smoke delivery, and Linux lab suites (`linux-l2`, `linux-l3`, `linux-proxy`, `linux-l5`, `linux-l4`, `linux-reboot-smoke`) |
| [docs/WINDOWS.md](docs/WINDOWS.md) | Windows launch profile (`windows-uefi-q35-v1`) & smokes (`9b`–`9d`), autonomous Windows lab matrices (`10a`–`10f`), and artifact contracts |
| [docs/EVIDENCE.md](docs/EVIDENCE.md) | Release evidence packs (`evidence`), Stage 12 release gate (`gate`), and owner minisign signing (`sign-evidence`) |

## Suite catalog

### Linux suites

| Suite | Checks (active / `not-run`) | Config schema / example | Scope |
| --- | --- | --- | --- |
| `linux-l2` | 34 / 0 | `execution.v1` / [execution.example.toml](configs/execution.example.toml) | Single-VM IPC transport & helper unit tests |
| `linux-l3` | 43 / 20 | `execution.v2`–`v3` / [execution-l3-lab.example.toml](configs/execution-l3-lab.example.toml) | Kill switch, DNS lock, routing, LAN, IPv6 (`--lab`) |
| `linux-proxy` | 27 / 20 | `execution.v2`–`v3` (`suite = "linux-proxy"`) | System proxy, strict KS, LAN sharing, Lockdown (`--lab`) |
| `linux-l5` | 17 / 0 | `execution.v2`–`v3` (`suite = "linux-l5"`) | `.deb` install, upgrade under KS/Lockdown, remove, purge (`--lab`) |
| `linux-l4` | 27 / 0 | `execution.v2`–`v3` / [execution-l4-lab.example.toml](configs/execution-l4-lab.example.toml) | Lockdown persistence across 2 planned reboots / 3 boots (`--lab`) |
| `linux-reboot-smoke` | 3 / 0 | `execution.v2` / [execution-reboot-smoke.example.toml](configs/execution-reboot-smoke.example.toml) | Single-VM planned reboot controller smoke (1 reboot) |

### Windows smokes and lab matrices

| Suite | Checks | Config schema / example | Lab image | Scope |
| --- | --- | --- | --- | --- |
| `windows-boot-smoke` | — | `execution.windows.v1` / [execution-windows-boot-smoke.example.toml](configs/execution-windows-boot-smoke.example.toml) | — | Single-VM UEFI + `swtpm` boot, screendump, ACPI shutdown |
| `windows-reboot-smoke` | — | `execution.windows.v1` / [execution-windows-reboot-smoke.example.toml](configs/execution-windows-reboot-smoke.example.toml) | — | Single-VM Windows QGA (`BootId`, UTF-8) + 1 planned restart |
| `windows-lab-smoke` | 10 probes | `execution.windows.v2` / [execution-windows-lab-smoke.example.toml](configs/execution-windows-lab-smoke.example.toml) | `lab-v5m` | Two-VM wire probes (`probes`) + 600 s noise report (`rest`) |
| `windows-list` | 11 | `execution.windows.v3` / [execution-windows-list.example.toml](configs/execution-windows-list.example.toml) | `lab-v5m` | Text & compiled SRS rule-set list routing (Stage 10a) |
| `windows-failure` | 12–24 / case | `execution.windows.v4` / [execution-windows-failure.example.toml](configs/execution-windows-failure.example.toml) | `lab-v5m`/`v5n` | 7 failure core cases: crash, no-network, apply, reconnect, temp, DNS lock (Stage 10b) |
| `windows-lockdown` | 62 / 18–24 / 77 | `execution.windows.v5` / [execution-windows-lockdown.example.toml](configs/execution-windows-lockdown.example.toml) | `lab-v5m` | Lockdown `core`, `reboot`, `full` (8 boots: 1 reboot + 6 `power_cycle` cuts, Stage 10c) |
| `windows-proxy` | 46 | `execution.windows.v6` / [execution-windows-proxy.example.toml](configs/execution-windows-proxy.example.toml) | `lab-v5n` | System proxy, WinINet desktop settings, LAN sharing, Lockdown (Stage 10d) |
| `windows-lan` | 72 | `execution.windows.v7` / [execution-windows-lan.example.toml](configs/execution-windows-lan.example.toml) | `lab-v5n` | Local network, mDNS/SSDP/broadcast, 600 s session, live IP change (Stage 10d) |
| `windows-upgrade` | 46 | `execution.windows.v8` / [execution-windows-upgrade.example.toml](configs/execution-windows-upgrade.example.toml) | `lab-v5n` | Inno Setup silent upgrade under Lockdown, KS hold, no-KS, interrupted setup (Stage 10e) |
| `windows-protocols` | 17 | `execution.windows.v9` / [execution-windows-protocols.example.toml](configs/execution-windows-protocols.example.toml) | `lab-v5o` | Hysteria2, TUIC outage, AnyTLS, Xray REALITY/XHTTP, 2nd node, DHCP renew (Stage 10f) |
| `windows-twohop` | 40 | `execution.windows.v10` / [execution-windows-twohop.example.toml](configs/execution-windows-twohop.example.toml) | `lab-v5o` | 20 two-hop proxy chain scenarios x 2 modes (`tun` + `system-proxy`, Stage 10f) |

## CLI quick reference

```sh
# Offline diagnostics, planning, and assessment
python3 -B -m tools.vm.matrix doctor
python3 -B -m tools.vm.matrix plan <suite> --config tools/vm/matrix/configs/example.toml --profile exploratory
python3 -B -m tools.vm.matrix report <report.json> --plan <plan.json>

# Stand inspection, recovery, and reattach
python3 -B -m tools.vm.matrix runs --state-directory STATE
python3 -B -m tools.vm.matrix recover --state-directory STATE
python3 -B -m tools.vm.matrix recover --state-directory STATE --run-id RUN_ID --close
python3 -B -m tools.vm.matrix recover --state-directory STATE --run-id RUN_ID --archive
python3 -B -m tools.vm.matrix attach  --state-directory STATE --run-id RUN_ID

# Isolated two-VM lab smoke and matrix execution (Linux KVM stand)
python3 -B -m tools.vm.matrix lab-smoke --config /srv/lab.toml [--dry-run] [--canary] [--tunnel --dns --evidence-disk]
python3 -B -m tools.vm.matrix run <suite> --config CONFIG [--dry-run] [--lab] [--control stop-helper] [--diagnostic]

# Deterministic release evidence packs (read-only against state)
python3 -B -m tools.vm.matrix evidence --state-directory STATE [--include-archive] --run RUN1 --run RUN2 --out DIR
```

**Exit codes (general convention):**
- `0`: command succeeded (for `run`, all checks and judged windows passed with verified completion;
  for `evidence`, pack built; never means release approval).
- `1`: behavioral finding or unaccepted valid assessment (`findings`, failed check, wire leak or
  mismatch, cleanup failure, or `evidence` refusal).
- `2`: input/CLI error, infrastructure failure, or `unverified` run (missing window/marker/fixture,
  boot-chain mismatch, unverified completion, or `--diagnostic`).
- `130`: interrupted.

## Stand recovery quick reference

An unfinished run keeps its stand locked (`stand-has-unresolved-runs`). To archive dead runs and
start over in one step, use `stand.py SUITE [--case CASE] --rerun`. Otherwise inspect first with `recover`
(read-only):

1. `process_status: alive` -> close gracefully via QMP with `recover --run-id R --close` (or
   `attach --run-id R` for non-lab `linux-l2`/`linux-l3` runs past `submit`), then archive.
2. `process_status: absent` (or finished with verified completion) -> move out of `runs/` with
   `recover --run-id R --archive`.
3. `process_status: unknown` -> check live QEMU processes with `pgrep -af qemu-system` for the run's
   `root.qcow2` path, stop only a verified match, and move manually. Never delete lock files under
   `locks/`.

See [docs/CONTROLLER.md#blocked-stands-and-recovery](docs/CONTROLLER.md#blocked-stands-and-recovery)
for full details.

## Offline tests in CI

`.github/workflows/vm-matrix.yml` runs the offline test suite without KVM on two runners:

```sh
python -m unittest tools.vm.matrix.tests
```

- **Ubuntu 24.04 (Python 3.13, stand version):** runs the full controller, lab, Linux, Windows
  controller, and evidence tests (skips only the ~18 PowerShell-only tests when `pwsh` is absent),
  plus a validation pass over every `execution*.example.toml` configuration.
- **Windows 2025 (Python 3.11):** runs all schema, assessment, Windows PowerShell producer/AST
  tests, and cross-platform evidence tests; Linux-only QEMU controller tests (`lifecycle.start`,
  `/proc`, pidfd, 107-byte `AF_UNIX` control sockets, `st_ctime` identity checks) are explicitly
  skipped via `tests/posix_only.py`. Windows stays on Python 3.11 because Python 3.13 on Windows
  reports `st_ctime` differently for open file descriptors versus paths.
- **PowerShell syntax/AST checks:** `pwsh -NoProfile -File tools/vm/windows/tests/Test-RosetunScriptArguments.ps1`
  verifies all PowerShell scripts under `tools/vm/`.
