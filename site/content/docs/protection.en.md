+++
title = "Connection and protection"
weight = 2

[extra]
group = "Getting started"
overview = "Connection and protection"
+++

On the connection screen and in **Settings → Connection**, Lockdown is under Kill switch. While Lockdown is on, Kill switch stays on and cannot be turned off: **On together with Lockdown**.

- A **Kill switch** blocks traffic when the tunnel drops. A **DNS lock** keeps system DNS from leaving outside the tunnel when the kill switch is off. It depends on the firewall: if it cannot be set, Rosetun still connects and says so. Rosetun uses WFP on Windows, `nftables` on Linux, and a dedicated `pf` anchor (`io.github.eoftgge.rosetun`) on macOS. [macOS support](../macos/)
- **Lockdown** closes the internet to everything outside the tunnel, also while disconnected, after a restart (from boot, before you sign in) and if the service stops or crashes. While it is on, the kill switch is always on. So that a restart does not leave you offline, Rosetun offers to start at sign-in and connect when you turn Lockdown on. Without that, the connection screen reminds you until you choose **Connect at sign-in** or **Dismiss**. Incoming connections are blocked by default. Exceptions include **Local network** and, on Windows, [temporary TCP ports](../protection/#server-ports). Turning it on and off asks for confirmation and an administrator's rights: UAC on Windows, polkit on Linux, or the system administrator prompt on macOS. `rosetun policy lockdown on` needs a terminal opened as administrator, or `sudo`. The way out is under [Troubleshooting](../troubleshooting/).
- **The protection in place** shows on the connection screen, in the tray tooltip and in `rosetun status`, which also says what is missing and whether it stays if the service crashes:
  ```
  protection: kill switch
  if the service crashes: this stays in place
  ```
- **The network stays closed through an update**, with the kill switch on, on both systems, and **after a service crash** on Linux only. See [Protection guarantees](../guarantees/).
- On Linux the service checks its firewall table every two seconds and puts it back if another program removed or changed it. `rosetun status` says when it did, or that it cannot.
- **Reconnect** in the app or tray and `rosetun reconnect` use saved settings. With the same native TUN parameters, engine and LAN policy, a soft reconnect keeps the adapter and direct connections alive. To reuse the current session settings, run `rosetun reconnect --current`.
- Server, rules and DNS can change live while connected (Live Apply), without recreating TUN. Active TCP connections are reset selectively, only if their route changed. The kill switch keeps protecting meanwhile.
- **Reconnect automatically** after sleep, a network outage or an engine failure, with a DNS watchdog while connected.

## What apps can see on your computer {#local-privacy}

An app that can read network settings may see the virtual TUN adapter or the system proxy. Kill switch and Lockdown restrict network connections. The app’s permissions determine which files, device details and system settings it can read.

Open **Connections** on the **Traffic** tab to see the destination and the rule that matched. If an app sends telemetry to a separate domain, you can create a **Block** [rule](../rules/) for that domain. If telemetry and regular requests share an HTTPS connection, blocking it interrupts both.

Rules by program require TUN mode. Rosetun cannot identify the program in system proxy mode. Even in TUN mode, if Rosetun cannot identify the program, a rule for that program will not match. The remaining rules and the default action then determine what happens.

## Virtual networks on Windows {#virtual-networks}

**Settings → Advanced → Virtual networks (experimental)** lets guests on supported Hyper-V NAT adapters, such as the Hyper-V Default Switch and eligible WSL 2 or Docker Desktop networks, use the current TUN connection under Lockdown.

1. Start the guests. Connect with **TUN**, automatic routes and **Lockdown** enabled.
2. Turn on **Virtual networks (experimental)** and approve the administrator prompt. From an administrator terminal, you can also run `rosetun policy virtual-networks on`.
3. Check `rosetun status` and verify connectivity from a guest. If Windows recreates the virtual switch, turn the setting off and on again to detect the adapter.

The exception allows DHCP, DNS and IPv4 forwarding to the tunnel. Windows still manages NAT and routing. Mirrored WSL networking and mobile hotspots are outside the scope of the feature.

Turn off the setting or run `rosetun policy virtual-networks off` to revoke access. Disconnecting also ends the exception. Direct forwarding from the selected adapters remains blocked until you turn off Lockdown.

## Incoming connections on Windows {#server-ports}

If you host a server, you can let it accept TCP connections over IPv4 while Lockdown is on. **Anyone allowed by Windows Firewall can reach any service listening on the selected ports and see your real IP address.** Only open ports you intend to share.

1. Enable Lockdown and connect to the VPN.
2. Open **Settings → Advanced → Incoming connections**. Enter the TCP ports on the Windows host, separated by commas. Choose up to 16 distinct ports from 1024 to 65535.
3. Turn on **Incoming connections** and approve the administrator prompt. Check the active ports with `rosetun status`.

For example, if Docker publishes a Minecraft Java server on TCP port 25565, run `rosetun policy server-ports 25565` in an administrator terminal. Use the published Windows port if it differs from the container port.

To change ports, turn off access first. To close the exception immediately, run `rosetun policy server-ports off`. Disconnecting the VPN also closes it. The exception does not open UDP or IPv6, change outgoing traffic rules or set up router port forwarding.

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
