# Rosetun {{version}}

## What’s new

- **Two-hop proxies and exits:** manual HTTP, HTTPS and SOCKS5 proxies with a literal IP address can now connect through another server (**Edit proxy → Connect through**). Both the main tunnel and server delay checks route through the chosen first hop, allowing blocked proxies to be used and tested directly from the server list. Two-hop exits are no longer marked experimental.
- **Predictable switching and settings:** selecting another server in the list now waits for an explicit **Reconnect** instead of interrupting the active session immediately. Settings changes no longer auto-apply on screen switches or window hide — apply or revert them explicitly from the bottom bar.
- **Refreshed server list and visuals:** collapsible server search, cleaner server rows without per-row Xray badges, globe badges for proxies alongside flagged servers, smoother rose petal geometry, and fixes for rule chip controls and input focus.
- **Reliability and diagnostics:** drop directed broadcast UDP packets inside the TUN subnet in the native data plane; removed obsolete Zapret/WinDivert checks on Windows; hardened QEMU qualification suites and macOS lab checks.

sing-box {{sing_box_version}}, [Xray-core {{xray_version}}](https://github.com/XTLS/Xray-core/releases/tag/v{{xray_version}}). Rust 1.99+ to build. Settings upgrade to format 16 with a `config.v15.json` backup; older versions cannot open them.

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
