+++
title = "Build from source"
weight = 14

[extra]
group = "Reference"
overview = "Build from source"
+++

Use Rust 1.99 or newer, with the MSVC toolchain on Windows. Run `cargo build --release` to build the binaries and `cargo test --workspace` to run tests.

- **Windows installer:** `./installer/windows/build.ps1` builds `target/installer/rosetun-<version>-setup.exe`. See the [installer instructions](https://github.com/eoftgge/rosetun/blob/master/installer/README.md).
- **Linux release assets:** `installer/linux/build-deb.sh --release` builds the Debian package and Linux archive from the same binaries. The release build runs as a regular user in the pinned Debian 12 container. Tests on the local Debian 13 stand use a separate build. [Packaging instructions](https://github.com/eoftgge/rosetun/blob/master/installer/README.md#debian-package)
- **Experimental macOS packages.** On macOS, run `installer/macos/build-pkg.sh --release --arch arm64 --allow-unsigned` for Apple Silicon or use `--arch x86_64` for Intel. The packages appear in `target/macos/`. With Developer ID credentials, the script can sign and notarize the package. [macOS packaging instructions](https://github.com/eoftgge/rosetun/blob/master/installer/README.md#macos-packages-experimental)
- **Failure testing** on virtual machines: the [VM test rig](https://github.com/eoftgge/rosetun/blob/master/tools/README.md).

## Source layout {#source-layout}

The three programs and the crates they are built from are in `crates/`:

| Crate | Purpose |
| --- | --- |
| `rosetun-gui` | The desktop app and its tray icon |
| `rosetun-cli` | The `rosetun` command |
| `rosetun-helper` | The system service: the session, protection and starting the cores |
| `rosetun-dataplane` | TUN, routes, rules, DNS and connections |
| `rosetun-engines` | Configuring and running Xray and sing-box |
| `rosetun-policy` | Kill Switch, DNS lock and Lockdown: WFP, nftables, pf |
| `rosetun-ipc` | The protocol and connection between the service and the apps |
| `rosetun-core` | Logic the apps share: subscriptions, lists, rules |
| `rosetun-config` | The settings format and its migrations |

The service ties `rosetun-dataplane`, `rosetun-engines` and `rosetun-policy` together; they do not depend on each other. The remaining crates are small: subscription parsing, translations and access to the operating system.

Before committing, run `git config core.hooksPath tools/hooks` once. The hooks reject AI attribution and non-Conventional commit messages, patch files, real proxy hosts and your Windows account name in added lines, and unformatted code on push. CI runs the same message and added-line checks.
