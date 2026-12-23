# macOS Stand Checks (QEMU Sonoma KVM & Physical Mac)

Use a dedicated guest (or dedicated test Mac) and an isolated host account. Both
suites (`macos-pf`, `macos-tunnel`) change the macOS firewall (`pf`) and can
install software as root. The default QEMU KVM runner discards the overlay on
exit. With `--connect-running`, changes persist on the target macOS host (and
`macos-tunnel` skips `uninstall.sh`), and `macos-pf` reboots that host unless
`--skip-reboot` is given.

## Stand configuration (`[macos]` in `~/rosetun-qemu/stand.toml`)

Copy the section from the [stand example](../matrix/configs/stand.example.toml);
the macOS suites need nothing else of that file. `stand.py check macos-pf` names
what is missing. Settings of `[macos]`:

- `ssh_user` (required): the account on the macOS target.
- `known_hosts`: absolute path to a dedicated OpenSSH host key file. Verify the
  target public host key out-of-band.
  - QEMU KVM default: `[127.0.0.1]:2222 ssh-ed25519 <public-key>`
  - Physical Mac over LAN (port 22): `<mac-ip> ssh-ed25519 <public-key>`
  - The runner ignores user/global SSH configs; set `ssh_key` explicitly if the
    key is outside default locations.
- `control_ip`: public IPv4 address serving HTTP on TCP 80 that the lab is
  authorized to contact (baseline connectivity check before/after blocking).
- `doh_ip` (required for `macos-tunnel`): numeric public unicast IP of the
  configured DoH resolver. The test SOCKS5 proxy only forwards TCP 443 to this
  address and answers the synthetic HTTP sentinel (`198.51.100.10:18080`)
  locally.
- **Physical Mac overrides (with `--connect-running`):**
  - `ssh_host`: LAN IPv4/hostname of the Mac (default `127.0.0.1`).
  - `ssh_port`: SSH port on the Mac (usually `22`; default `2222`).
  - `proxy_host`: LAN IPv4 of the controller machine reachable from the Mac
    (default `10.0.2.2` for QEMU SLIRP). `LabSocks5Server` binds to `proxy_host`
    when it differs from `10.0.2.2`.
  - `osx_kvm_dir` is optional when `--connect-running` is used.

## Target macOS prerequisites

1. Enable **Remote Login (SSH)** and authorize the controller's SSH public key
   for `ssh_user`.
2. Grant `ssh_user` noninteractive `sudo` (`NOPASSWD: ALL` in
   `/etc/sudoers.d/rosetun-stand`) so the guest scripts can manage `pfctl`,
   `launchctl`, and `installer`.
3. If using `--build`, install Rust (`rustup`, MSRV 1.99) and Xcode Command Line
   Tools on the macOS target so `sonoma_stand.py --build` can compile and
   install `rosetun-helper`, `rosetun` and both LaunchDaemons in place.
4. For `macos-pf` / `macos-tunnel` with `--pkg` instead of `--build`, set
   `pkg_path` in `[macos]` to a built macOS `.pkg`. Release evidence needs
   `--build`: nothing ties a `.pkg` to the tested commit.
5. On a physical Mac turn FileVault off, or be there to unlock it: SSH does not
   answer after the reboot of `macos-pf` until the disk is unlocked.

`--build` first stops a Rosetun that is already installed and turns its Lockdown
off, on a physical Mac too: otherwise its `pf` rules cut the build's SSH session
and block the crate download. The target needs internet access when its cargo
cache lacks a crate of `Cargo.lock`. It also installs the sing-box and Xray pinned in
`installer/macos/build-pkg.sh`; the controller downloads them once into
`target/macos-stand-engines` and checks their SHA-256.

## Running & Stage 12 qualification

```sh
# Dry-run validation (no SSH connection)
uv run tools/vm/stand.py macos-pf --dry-run
uv run tools/vm/stand.py macos-tunnel --dry-run

# Single suite (QEMU Sonoma KVM)
uv run tools/vm/stand.py macos-pf --build
uv run tools/vm/stand.py macos-tunnel --build

# Stage 12 qualification (records verified evidence under ~/stand-runs/qualify)
uv run tools/vm/stand.py qualify --platform macos --build

# Same on a physical Mac over LAN
uv run tools/vm/stand.py qualify --platform macos --connect-running --build
```

The runner stages scripts and optional packages in a private root-owned
directory under `/private/var/tmp` that survives the PF reboot. If SSH is lost
during cleanup on a persistent machine, inspect and remove the remaining
`/private/var/tmp/rosetun.*` directory before reuse.

When the QEMU runner fails before a suite ends, it saves the state of the machine
in `/tmp/rosetun-sonoma-diagnostics-*` (start with `report.txt`) and prints the
path. The files hold addresses and service logs of the guest: do not publish them.
