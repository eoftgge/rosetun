# Rosetun {{version}}

## What’s new

- **macOS desktop:** check VPN status, connect, disconnect, or reopen Rosetun from the menu bar. Enable **Start at sign-in** under **Settings → Interface**. VPN auto-connect is a separate setting.
- **macOS protection:** the kill switch, DNS lock and boot-time Lockdown use `pf`. Change Lockdown in **Settings → Connection** with macOS administrator approval. If the service cannot start, use the [macOS emergency reset](https://eoftgge.github.io/rosetun/en/docs/troubleshooting/).
- **Reconnect and live rules:** reconnecting preserves direct connections. Changing rules closes only connections whose routes changed. With Lockdown on, direct routes still work during an active TUN session.
- **Performance and traffic:** faster data plane, parallel TUN queues on Linux, faster DNS with stale-answer fallback, and separate counters for VPN and direct traffic.
- **Interface and diagnostics:** 10 colour themes, a refreshed connection screen, a configurable HTTPS delay-check URL (**Settings → Network & DNS** or `rosetun delay --url`), and delay checks on the **Exits** tab.
- **Maintenance:** choose how often lists update. Logs are quieter unless **Verbose log** is on.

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
