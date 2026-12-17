# Rosetun {{version}}

## What’s new

- **Two-hop proxies and exits.** In **Edit proxy → Connect through**, choose a first hop for a manual HTTP, HTTPS or SOCKS5 proxy with a numeric IP address. Both tunnel traffic and server delay checks use that hop. Two-hop exits are now stable.
- **Windows Lockdown.** In **Settings → Advanced → Incoming connections**, allow up to 16 TCP ports over IPv4 for the current VPN session. Administrator approval is required. Anyone permitted by Windows Firewall can reach services on those ports and see your real IP address. Disconnecting the VPN closes the exception.
- **CLI and desktop settings.** Use `rosetun status --json` for scripts and `rosetun settings show` for saved preferences. New commands configure the kill switch, connection mode, local proxy, LAN access and DNS. Run `rosetun --help` for the full list.
- **Applying changes.** Selecting a server now waits for **Reconnect**. Switching screens or hiding the window leaves pending changes in the bottom bar. Use **Apply now** or **Revert**. The list update interval now sits under its automatic update switch.
- **Desktop improvements.** Server search collapses, proxy rows have globe icons, and adding an exit has a separate selection step. Custom DNS stays selected when unrelated settings reload. The app icon, error messages and rule editor have also been refined.
- **Networking.** The native tunnel processes TCP and UDP packets more efficiently and drops directed UDP broadcasts to its own subnet. Windows diagnostics no longer check for Zapret or WinDivert.

Includes sing-box {{sing_box_version}} and [Xray-core {{xray_version}}](https://github.com/XTLS/Xray-core/releases/tag/v{{xray_version}}). Building from source requires Rust 1.99 or later.

## Download

- **Windows 11 x64:** `{{setup}}`, SHA-256 `{{sha256}}`
- **Windows 11 ARM64:** `{{setup_arm64}}`, SHA-256 `{{sha256_arm64}}`
- **Debian / Ubuntu amd64:** `{{deb}}`, SHA-256 `{{deb_sha256}}`
- **Debian / Ubuntu arm64:** `{{deb_arm64}}`, SHA-256 `{{deb_arm64_sha256}}`
- **Linux archive amd64:** `{{linux_archive}}`, SHA-256 `{{linux_archive_sha256}}`
- **Linux archive arm64:** `{{linux_arm64_archive}}`, SHA-256 `{{linux_arm64_archive_sha256}}`
- **macOS Apple Silicon (experimental):** `{{macos_pkg}}`, SHA-256 `{{macos_pkg_sha256}}`
- **macOS Intel (experimental):** `{{macos_x86_64_pkg}}`, SHA-256 `{{macos_x86_64_pkg_sha256}}`

[Install and verify](https://eoftgge.github.io/rosetun/en/docs/install/) · [Licenses](https://eoftgge.github.io/rosetun/en/docs/licenses/)
