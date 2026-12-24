+++
title = "macOS support"
weight = 15

[extra]
group = "Reference"
overview = "macOS support"
+++

**macOS · experimental builds.** Separate `.pkg` installers are available for Apple Silicon (`arm64`) and Intel (`x86_64`). Both require macOS 14 Sonoma or later. CI builds both packages, and automated checks for `pf` Kill Switch, Lockdown (including reboot persistence), Native TUN (`utun`), `ProcessMatch`, SystemProxy and uninstall run in a macOS Sonoma virtual machine. Testing on physical Macs and Developer ID notarization are still pending. Report problems in [Issues](https://github.com/eoftgge/rosetun/issues).

## What works {#what-works}

- **Native TUN tunnel (`utun`)** inside the Rosetun service with bundled Xray and sing-box outbound workers (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS, WireGuard, REALITY, XHTTP, Xray balancers and TCP `finalmask`, TLS fragmentation, two-hop exits).
- **`launchd` system daemon** (`io.github.eoftgge.rosetun.helper` in `/Library/LaunchDaemons/`) managing the tunnel, routes, system DNS (`SCDynamicStore`), the `pf` anchor and workers as `root`.
- **Kill switch, DNS lock and Lockdown (`pf`):** enforced through a dedicated `pf` anchor (`io.github.eoftgge.rosetun`) wired into `/etc/pf.conf`, plus a boot-time `LaunchDaemon` (`io.github.eoftgge.rosetun.lockdown`) that arms Lockdown at startup before sign-in. See [emergency reset](../troubleshooting/) if the service does not start.
- **Changing Lockdown:** the switch on the connection screen or under Settings → Connection opens the macOS administrator prompt. Canceling the prompt leaves protection unchanged.
- **Desktop app and CLI:** `Rosetun.app` in `/Applications/` and `rosetun` in `/usr/local/bin/rosetun`, including in-app `.pkg` updates verified with `minisign` and SHA-256.
- **Routing rules:** by domain, IP, GeoIP/GeoSite, lists, rule groups and running programs.
- **Reconnect:** automatic tunnel reconnect when the active physical interface changes (for example, between Wi-Fi and Ethernet).
- **Subscriptions and UI:** Russian and English following the system locale, bundled Noto Color Emoji, macOS system font fallback and opening folders in Finder.

## Protection limits {#protection-limits}

- **Boot-time Lockdown:** Rosetun only lets you arm Lockdown if its boot daemon is registered and enabled. If it becomes unavailable while Lockdown is on, you can still turn Lockdown off.
- **`pf` user-based permits:** macOS `pf` filters local sockets by POSIX user rather than by executable path (WFP) or cgroup (`nftables`), so outbound workers and the service are permitted under `root`.
- **Third-party firewalls:** coexistence with other software managing `/etc/pf.conf` or Network Extension filters (such as Little Snitch or LuLu) has not been tested. See [Protection guarantees](../guarantees/).

## Platform notes {#platform-notes}

- **Rules by program:** running processes are read through `libproc`. On macOS, applications often send network traffic from helper or XPC subprocesses with a different executable name than the main app. You may need to match that helper process directly; path matching on macOS is case-sensitive.
- **Menu bar:** check the VPN status, connect or disconnect, reopen the window, or quit Rosetun. Settings → Interface lets you keep Rosetun in the menu bar when you close the window.
- **Start at sign-in:** enable it in Settings → Interface. Approve it in macOS Login Items if prompted. It opens the app after sign-in; whether the VPN connects is controlled separately.
- **Notifications and deep links:** native notifications and `rosetun://` links are not supported yet. Add subscriptions by link, from the clipboard or from a QR code image.
- **Files and paths:** user settings live in `~/.config/rosetun`, helper state and lists in `/Library/Application Support/Rosetun`, the service socket in `/private/var/run/rosetun/helper.sock`, and the service log in `/private/var/log/rosetun-helper.log`.
- **Install and uninstall:** see [macOS installation](../install/#macos). To remove Rosetun, run `sudo /usr/local/libexec/rosetun/uninstall.sh`.
