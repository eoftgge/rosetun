+++
title = "How it works"
weight = 11

[extra]
group = "Protection and privacy"
+++

<pre class="diagram"><code>Windows
GUI / CLI
    │ named pipe
    ▼
Rosetun (SYSTEM) ── TUN + rules + DNS + WFP protection
    │ loopback SOCKS5
    ├── Xray (outbound worker)
    └── sing-box (outbound worker)

Linux
GUI / CLI (rosetun group)
    │ socket
    ▼
Rosetun (root) ── TUN + rules + DNS + nftables + cgroup
    │ loopback SOCKS5
    ├── Xray (outbound worker)
    └── sing-box (outbound worker)
        rosetun-engine account</code></pre>

The service (`rosetun-helper`) runs the native TUN, system routes, built-in DNS-over-HTTPS, sniffer, rules, process lookup and connection table itself. Xray and sing-box are started when needed as unprivileged loopback SOCKS5 outbound workers. In "Automatically" mode, all protocols Xray supports (VLESS, VMess, Trojan, Shadowsocks, balancers) go straight to Xray and sing-box does not start. The service owns protection, so closing the window does not remove it. In the proxy mode there is no TUN: the service listens as a local proxy.

Windows. The kill switch and DNS lock are WFP filters in the service's dynamic session, so Windows removes them if the service stops or crashes (fail-open). This avoids leaving the computer permanently offline. The service opens the Wintun adapter itself (`wintun.dll`, extracted at install time and verified by SHA-256) and runs sing-box from its protected copy, `data\engines\sing-box.exe`, which only SYSTEM and Administrators can open. The copy is refreshed and checked by SHA-256 when the service starts; if it cannot be made, connecting fails rather than running the installed `sing-box.exe`.

With Lockdown on, Rosetun also keeps persistent WFP filters in its own sublayer that block everything outside the tunnel. Windows keeps them across a service crash and a restart, and the Base Filtering Engine (BFE) restores them at boot, with boot-time filters covering the time before it starts (fail-closed). They are removed only by turning Lockdown off, by `rosetun policy reset` or by uninstalling Rosetun. An update's hold is the same set with a marker.

Linux. The firewall is one nftables table, `inet rosetun`, written in one transaction. The service runs in a cgroup with two leaves, `helper` and `engines`, and the table permits by cgroup, not by program path or account. Outbound Xray and sing-box workers run as `rosetun-engine`, which has no login, no home and no other group, with zero Linux capabilities (only `CAP_NET_RAW` is granted to isolated server URL-test probes so they can bind to the physical interface). The service runs them only from root-owned files. TUN, routes, process lookup and systemd-resolved DNS registration are handled by the service itself.

The table outlives the service, so a crash leaves it in place, and the restarted service keeps the network closed. It does not outlive a restart of the computer: Lockdown's record in `/var/lib/rosetun/lockdown` does, and `rosetun-lockdown.service` writes the table again before any network comes up. The app and the `rosetun` command get out under Lockdown only from their own systemd scopes.

What Lockdown leaves open. The engines get through only when the service starts them. The app and the `rosetun` command get out only over TCP and DNS, and only while not connected. But a program running under your account can still go out through the `rosetun` command, among many other ways.

systemd restarts the service after a crash without a start rate limit. Package upgrades mark the stop as an upgrade before stopping the service, so the protection table stays in place for the new service.

## About Rosetun {#about-rosetun}

Rosetun is a native VPN client for Windows, Linux and macOS (experimental). The system service manages TUN, routing, rules and DNS-over-HTTPS, while Xray and sing-box run as isolated outbound workers. The kill switch and DNS protection work at the OS firewall level.

Rosetun is maintained by one developer with help from coding agents. Problems can be reported in [Issues](https://github.com/eoftgge/rosetun/issues). The source code is mirrored on [Codeberg](https://codeberg.org/eoftgge/rosetun).

## Security {#security}

What counts as a vulnerability is on the [Security model](../security/) page; [SECURITY.md](https://github.com/eoftgge/rosetun/blob/master/SECURITY.md) explains private vulnerability reporting.
