# Rosetun {{version}}

## What’s new

- **Reconnect** button on the connection screen. Direct connections stay alive.
- Live rule changes close only the connections whose route changed.
- Faster DNS with stale-answer fallback.
- Faster data plane. Parallel TUN queues on Linux.
- Traffic counters separate VPN and Direct.
- Lockdown keeps direct traffic working on an active TUN session.
- Kill switch and Lockdown on macOS (`pf` firewall with boot-time protection).
- Configurable HTTPS delay check URL (**Settings → Network & DNS**, `rosetun delay --url`) and delay checks on the **Exits** tab.
- 10 colour themes and a refreshed connection screen.
- Configurable list auto-update interval.
- Quieter logs unless **Verbose log** is on.

sing-box {{sing_box_version}}, [Xray-core {{xray_version}}](https://github.com/XTLS/Xray-core/releases/tag/v{{xray_version}}). Rust 1.99+ to build. Settings upgrade to format 15 with a `config.v14.json` backup; older versions cannot open them.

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
