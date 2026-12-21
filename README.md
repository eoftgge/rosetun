English | [Русский](README.ru.md)

<p align="center"><img src="site/static/assets/banner.svg" alt="Rosetun: VPN client for Windows and Linux" width="100%"></p>

<p align="center">
  <a href="https://eoftgge.github.io/rosetun/en/"><img src="https://img.shields.io/badge/Website-8C2338?style=for-the-badge" alt="Website"></a>
  <a href="https://eoftgge.github.io/rosetun/en/docs/"><img src="https://img.shields.io/badge/Documentation-432D36?style=for-the-badge" alt="Documentation"></a>
  <a href="https://eoftgge.github.io/rosetun/en/help/"><img src="https://img.shields.io/badge/Help-432D36?style=for-the-badge" alt="Help"></a>
  <a href="https://eoftgge.github.io/rosetun/en/providers/"><img src="https://img.shields.io/badge/For%20providers-432D36?style=for-the-badge" alt="For providers"></a>
</p>

<p align="center">
<img alt="CI" src="https://img.shields.io/github/actions/workflow/status/eoftgge/rosetun/ci.yml?style=for-the-badge&logo=rust">
<img alt="GitHub issues by-label" src="https://img.shields.io/github/issues/eoftgge/rosetun/bug?style=for-the-badge&logo=github">
</p>

<p align="center">
  <a href="https://github.com/eoftgge/rosetun/releases/latest"><img src=".github/assets/download.svg" alt="Download" height="56"></a>
</p>

Rosetun is a native VPN client for Windows and Linux, with experimental support for macOS.

Native TUN, routing, system DNS, Kill Switch and Lockdown run inside a dedicated system service, separate from the interface and proxy cores. Xray and sing-box run as isolated transport workers.

Rosetun is maintained by one developer with help from coding agents. Problems can be reported in [Issues](https://github.com/eoftgge/rosetun/issues).

## Features

- Native TUN and System proxy modes. Server, rule and DNS changes apply live without recreating the tunnel interface, and soft reconnect refreshes the proxy tunnel (including Kill Switch changes) without dropping `Direct` connections.
- Kill Switch, built-in DNS-over-HTTPS (with Serve-Stale) and Lockdown, which keeps the network closed across service crashes and restarts.
- Traffic splitting by application (name, file, folder or path regex), domain (including regex), IP, destination port, lists (`v2fly`, `Runetfreedom`) and groups, with templates, separate exits, per-rule traffic priority, route checking in the search field and separate VPN / Direct traffic counters.
- Import of provider subscriptions, QR codes, `rosetun://` links, manual proxies (direct or chained through another server) and local configs (Xray JSON with balancers, sing-box JSON, WireGuard `.conf`, link lists) in the app and CLI.
- Local network access, automatic reconnect after sleep or drops, system tray, notifications, CLI, 10 colour themes (dark and light), English and Russian interfaces.

On Windows, **Advanced → Virtual networks** (experimental) or `rosetun lockdown virtual-networks on` as administrator requests DHCP, DNS and IPv4 forwarding to the active tunnel for detected Hyper-V Default Switch, WSL and Docker NAT adapters. Start the guests first and use TUN with automatic routes and Lockdown. Run the command with `off` to revoke access. Forwarding blocks on those adapters remain until Lockdown is disabled. This mode relies on Windows NAT and needs validation on your Windows configuration. It excludes mirrored networking, external switches and mobile hotspots.

## Install

The desktop app in Rosetun 0.10 requires Direct3D 12 on Windows, Vulkan on Linux or Metal on macOS. On Linux, install the Vulkan loader and a compatible driver.

- Windows 11 (x64 / ARM64): download the `-setup.exe` installer from the release linked above. [Windows installation](https://eoftgge.github.io/rosetun/en/docs/install/#windows)
- Debian 13 (amd64 / arm64): install the `.deb` package, add your account to the `rosetun` group and restart the computer. The guide lists requirements for Ubuntu and Linux Mint. [Debian installation](https://eoftgge.github.io/rosetun/en/docs/install/#debian-13)
- Arch Linux: build `rosetun-bin` with the recipe in this repository. [Arch installation](https://eoftgge.github.io/rosetun/en/docs/install/#arch-linux)
- macOS, experimental builds: choose the Apple Silicon (`arm64`) or Intel (`x86_64`) `.pkg` for macOS 14 or later. Kill Switch and Lockdown work via `pf` (`io.github.eoftgge.rosetun` anchor) and a boot-time `LaunchDaemon`. [macOS installation](https://eoftgge.github.io/rosetun/en/docs/install/#macos) · [macOS support](https://eoftgge.github.io/rosetun/en/docs/macos/)

## Documentation

- [User guide](https://eoftgge.github.io/rosetun/en/docs/)
- [Help and troubleshooting](https://eoftgge.github.io/rosetun/en/help/)
- [For providers](https://eoftgge.github.io/rosetun/en/providers/)
- [Build from source](https://eoftgge.github.io/rosetun/en/docs/build/)
- [Security policy and private reporting](SECURITY.md)
- [Security model](https://eoftgge.github.io/rosetun/en/docs/security/)

## Licenses

Rosetun: GPL-3.0-or-later, © 2026 Sandaar. [LICENSE](LICENSE).
sing-box: GPL-3.0-or-later; Xray-core: MPL-2.0; Wintun: [Prebuilt Binaries License](installer/third-party/wintun-prebuilt-binaries-license.txt); fonts: OFL-1.1; country flags: MIT.
[Full notices, component sources and installed licenses](https://eoftgge.github.io/rosetun/en/docs/licenses/).
Rosetun is not affiliated with sing-box, SagerNet or Project X.
