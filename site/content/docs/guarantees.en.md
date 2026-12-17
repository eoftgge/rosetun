+++
title = "Protection guarantees"
weight = 8

[extra]
group = "Protection and privacy"
overview = "Overview"
+++

What stays closed outside the tunnel at each moment:

- **open:** Rosetun closes nothing. While connected in TUN, programs' traffic still goes into the tunnel; nothing stops it from going around if the tunnel fails.
- **DNS closed:** system DNS cannot leave outside the tunnel; everything else is open.
- **closed:** nothing leaves outside the tunnel. In the proxy mode, nothing but the engine and loopback.
- **held:** closed, and it stays closed until you connect or run `rosetun open-network`.
- **\*** read from the code: no matrix scenario covers this cell. Every other cell has a scenario in [`tools/vm`](https://github.com/eoftgge/rosetun/blob/master/tools/README.md); a release's notes say which matrices were run for it.

"No protection" means the kill switch is off and there is no DNS lock: the firewall refused it, or the tunnel has no DNS of its own. On Windows sing-box closes port 53 outside the tunnel by itself while it runs, so system DNS can leave only while it restarts or after the service stops. On Linux a program that picks the physical interface itself can send DNS past the tunnel even while connected.

## Windows {#windows}

The table describes outbound traffic. [Temporary server ports](../protection/#server-ports) allow incoming TCP over IPv4 during a Lockdown session. They close if the service stops or crashes. The Lockdown block remains in place.

| Event | No protection | DNS lock | Kill switch | Lockdown | Proxy | Proxy, kill switch |
|---|---|---|---|---|---|---|
| Disconnected | open | open | open | closed | open | open\* |
| Connected | open | DNS closed | closed | closed | open | closed |
| Engine restart | open | DNS closed | closed | closed\* | open\* | closed |
| Service crash | open\* | open | open | closed | open\* | open\* |
| Service stopped | open\* | open\* | open | closed | open\* | open\* |
| Update | open\* | open | held | closed | open\* | held\* |
| Restart of the computer | open\* | open\* | open\* | closed | open\* | open\* |

## Linux {#linux}

| Event | No protection | DNS lock | Kill switch | Lockdown | Proxy | Proxy, kill switch |
|---|---|---|---|---|---|---|
| Disconnected | open | open | open | closed | open | open |
| Connected | open | DNS closed | closed | closed | open | closed |
| Engine restart | open | DNS closed\* | closed | closed\* | open\* | closed |
| Service crash | open\* | DNS closed until the service restarts, then open | held | closed | open\* | held\* |
| Service stopped | open\* | open\* | open | closed | open\* | open |
| Update | open\* | DNS closed until the new service starts, then open\* | held | closed | open\* | held\* |
| Restart of the computer | open\* | open\* | open\* | closed | open\* | open\* |

The main difference: **on Windows a service crash opens the network**, because the firewall removes a session's filters along with its process, and only Lockdown stays. On Linux the firewall table outlives the service, so the kill switch keeps the network closed after a crash. A computer restart opens the network on both systems, except under Lockdown. On Windows a hold from an update is Lockdown's persistent set, so by the code it also survives a restart (no scenario covers it); on Linux it does not.

## macOS {#macos}

In the experimental macOS builds, **kill switch, DNS lock and Lockdown work through `pf`** (dedicated anchor `io.github.eoftgge.rosetun` in `/etc/pf.conf` and boot-time daemon `io.github.eoftgge.rosetun.lockdown`). As on Linux, the `pf` anchor outlives a service crash, and Lockdown survives restarts to block inbound and outbound traffic before sign-in. Worker permits on macOS are scoped by POSIX user (`root`) rather than by cgroup or executable path. [macOS support](../macos/)

On Linux and macOS, boot-time restore needs the installed helper binary. Deleting it is not an uninstall: rules already in the firewall can remain active until reboot, but Rosetun cannot restore them at the next boot. On Windows, the system firewall restores persistent Lockdown rules even if the helper is missing. See [recovery](../troubleshooting/).

**Not tested:**

- Windows 10 in the failure tests: it is only known to run on one tester's computer;
- other firewalls and antivirus programs with their own network filters, and firewalld on Linux (Rosetun's units start after it; `nftables.service` is covered);
- sleep and hibernation with Lockdown on real hardware (Windows: only a virtual machine's sleep; Linux: not at all);
- a power cut on Linux;
- going back to 0.4;
- on Linux, **Local network** from a program that does not pick the interface itself;
- on Linux, the window, the tray and the polkit prompt in an automated run: no matrix drives a desktop. GNOME was checked by hand; KDE Plasma was not, on Wayland or X11;
- automated checks on physical Mac hardware and Apple Silicon (`macos-pf` and `macos-tunnel` automated suites run in a macOS Sonoma `x86_64` virtual machine).

Lockdown protects against accidental leaks: the VPN drops, the service stops, the computer boots. It does not protect against malware you run yourself. The main protection is still the kill switch.
