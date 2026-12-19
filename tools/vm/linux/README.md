# Linux VM Runners, Catalogs, and Artifact Builders

Autonomous Linux matrices with independent wire-level leak observation run in the isolated
QEMU/KVM lab — see [../matrix/docs/LINUX.md](../matrix/docs/LINUX.md) (`linux-l2`, `linux-l3`,
`linux-proxy`, `linux-l5`, `linux-l4`, `linux-reboot-smoke`).

## Build target note

Builds here intentionally target **Debian 13**, including WSL clones and L5 `.deb` packages
(`--stand-debian13`). They validate Debian 13 only. Portable Linux releases are compiled and
packaged on **Debian 12 (glibc 2.36)** in the pinned container defined in
`.github/workflows/release.yml` (see `installer/README.md` for local Docker/Podman reproduction).

## Directory contents

| Path | Purpose |
| --- | --- |
| `guest/lab-entry.py` | Isolated QEMU lab VM router, fixtures, and `AF_PACKET` observer entry point |
| `guest/run-{l2,l3,l4,l5,proxy,reboot-smoke,smoke}.sh` | Autonomous guest matrix runners executed inside the QEMU lab VM |
| `guest/{start.sh,launch.sh,lib.sh,install-launcher.sh,stage-l2.py,stage-smoke.py}` | Guest staging, media import, `systemd-run` dispatcher, and lab marker helpers |
| `scenarios*.tsv` | Authoritative scenario catalogs: L2 (34), L3 (63), Proxy (47), L4 (27), L5 (17), reboot-smoke (3) |
| `build-artifacts.sh`, `build-in-wsl.sh`, `l2_test_artifacts.py` | Stage artifact builders (`--l2`, `--l3`, `--proxy`, `--l4`, `--deb`) and `provenance.json` generator |
| `prepare-l3-image.py` | Helper for preparing Linux QEMU lab/test images |
| `tests/` | Offline shell and Python self-tests (`selftest-lib.sh`, `selftest-smoke.sh`, `test_l2_test_artifacts.py`) |
