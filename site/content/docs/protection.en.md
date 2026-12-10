+++
title = "Connection and protection"
weight = 2

[extra]
group = "Getting started"
overview = "Connection and protection"
+++

In Settings → Connection, Lockdown is nested under Kill switch. While Lockdown is on, the parent stays on and cannot be turned off: **On together with Lockdown**. The **Settings** link in the Protection card opens this section.

- A **Kill switch** blocks traffic when the tunnel drops. A **DNS lock** keeps system DNS from leaving outside the tunnel when the kill switch is off. It depends on the firewall: if it cannot be set, Rosetun still connects and says so. Rosetun uses WFP on Windows, `nftables` on Linux, and a dedicated `pf` anchor (`io.github.eoftgge.rosetun`) on macOS. [macOS support](../macos/)
- **Lockdown** (Settings → Connection) closes the internet to everything outside the tunnel, also while disconnected, after a restart (from boot, before you sign in) and if the service stops or crashes. While it is on, the kill switch is always on. Incoming connections are blocked too, except from your network when **Local network** is on. Turning it on and off asks for confirmation and an administrator's rights: UAC on Windows, polkit on Linux, or the system administrator prompt on macOS. `rosetun lockdown` needs a terminal opened as administrator, or `sudo`. The way out is under [Troubleshooting](../troubleshooting/).
- **The protection in place** shows on the connection screen, in the tray tooltip and in `rosetun status`, which also says what is missing and whether it stays if the service crashes:
  ```
  protection: kill switch
  if the service crashes: this stays in place
  ```
- **The network stays closed through an update**, with the kill switch on, on both systems, and **after a service crash** on Linux only. See [Protection guarantees](../guarantees/).
- On Linux the service checks its firewall table every two seconds and puts it back if another program removed or changed it. `rosetun status` says when it did, or that it cannot.
- **Reconnect** in the server bar, in the tray menu or `rosetun reconnect` restarts the proxy tunnel and applies pending settings (including the kill switch). In Native TUN mode the reconnect is soft: the adapter and `Direct` connections stay up, only proxied flows are closed.
- Server, rules and DNS can change live while connected (Live Apply), without recreating TUN. Active TCP connections are reset selectively, only if their route changed. The kill switch keeps protecting meanwhile.
- **Reconnect automatically** after sleep, a network outage or an engine failure, with a DNS watchdog while connected.

## Tunnel bypass warning {#bypass-warning}

Without the kill switch, Rosetun checks whether the ordinary route still uses
the TUN. If it persistently selects another interface, the main screen shows
**A route bypasses VPN · turn on the kill switch** and the tray announces the
episode once. The button saves the kill switch for the next connection:
reconnect to apply it. The warning clears when the route returns.

This checks selected routes, not the path of every connection. It cannot detect
every bypass or stalled engine and does not replace the kill switch. Deliberate
**Direct** rules are not what this warning detects. It does not run in system
proxy mode.
