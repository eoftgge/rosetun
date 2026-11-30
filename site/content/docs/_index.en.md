+++
title = "Documentation"
sort_by = "weight"
template = "docs.html"
page_template = "doc.html"

[extra]
toc_labels = { "history" = "History" }
+++

## New in 0.8 {#new-in-08}

- Native Rust data plane and TUN (`sing-tun` removed). The service owns TUN (Wintun, `/dev/net/tun`, `utun`), routes, the built-in DoH resolver, sniffer (TLS/HTTP/QUIC), rules and connection tracking directly. Xray and sing-box run as unprivileged outbound workers. [How it works](../docs/how-it-works/)
- Switching servers, rules or DNS applies live without dropping TUN. On Linux, TUN works with `ufw` and `firewalld` without manual firewall rules, and system DNS handles `systemd-resolved` and NetworkManager transactionally with crash recovery.
- "Add server" has a "Config" tab (file picker or paste) alongside `rosetun sub import` in the CLI for Xray JSON (including balancers and `burstObservatory`), sing-box JSON, WireGuard `.conf` and link lists. In "Automatically (Xray + sing-box)" mode, all Xray-supported protocols go straight to Xray. [Subscriptions and servers](../docs/subscriptions/)
- Signed (`minisign` + SHA-256) in-app updates work on Windows (`.exe`), Linux (`.deb`) and macOS (`.pkg`). [Install and update](../docs/install/)
- Lockdown is now a standard feature on Windows and Linux. Experimental macOS packages are available for Apple Silicon and Intel. Kill switch and Lockdown are unavailable on macOS. [macOS support](../docs/macos/)

## Documentation history {#history}

- [0.7.0 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.7.0)
- [0.6.0 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.6.0)
- [0.5.1 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.5.1)
- [0.4 reference (Windows)](https://github.com/eoftgge/rosetun/blob/v0.4.0/README.md)
