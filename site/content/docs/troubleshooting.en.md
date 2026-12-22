+++
title = "Troubleshooting"
weight = 12

[extra]
group = "Reference"
overview = "Troubleshooting"
+++

- Start with **System check** (Settings → Service and log). After a failed connection it runs by itself and shows the first finding under the error.
- **No network at all: Lockdown is on and Rosetun does not open.** This removes Lockdown without the service. On Windows, in a terminal opened as administrator:
  ```
  & 'C:\Program Files\Rosetun\rosetun.exe' reset-firewall
  ```
  Use your own folder if you installed elsewhere. On Linux:
  ```
  sudo rosetun policy reset
  ```
  On macOS:
  ```
  sudo /usr/local/bin/rosetun policy reset
  ```
  The helper binary must still be installed. If it was deleted, reinstall Rosetun over the existing installation from a verified package, then retry the command if needed. Do not delete the helper to uninstall Rosetun; use the platform's [uninstall instructions](../install/).
- **The network is closed after an update or a crash**, and `rosetun status` says `network: held closed`. Connect, or open it: **Open network** on the connection screen or `rosetun policy open`. If the service is not working, run `rosetun policy reset` as above.
- **A site does not open right after connecting.** Browsers keep their own DNS cache. Rosetun clears the Windows DNS cache when it connects and disconnects, but not the browser’s. Restart the browser.
- **Another VPN client** in TUN mode can stop the tunnel from starting. Disconnect it and retry.
- **Windows: “Windows still holds the tunnel of the last session”.** Windows kept the adapter from the previous session, which can happen after fast startup. Restart the computer and connect again.
- **Linux: no access to the Rosetun service.** Your account is not in the `rosetun` group, or your session started before you joined it. Press **Add me**, or run `sudo usermod -aG rosetun "$USER"`, and restart the computer.
- **Linux: the tunnel’s DNS is missing from systemd-resolved.** Check that the service is running, then reconnect. With the tunnel up, `resolvectl status rosetun0` should show a DNS server for the link. [System DNS on Arch](../install/#arch-dns)
- **Linux: Rosetun says another program changed the firewall rules.** `nftables.service` and firewalld can start with `flush ruleset`, which removes Rosetun’s table. The service puts it back within seconds, and `rosetun status` says when. If it says `firewall rules: cannot be checked or put back`, treat the network as unprotected and reconnect.
- **Linux: KDE programs do not use the proxy.** Check that `~/.config/kioslaverc` has `ProxyType=1` under `[Proxy Settings]` and that `XDG_CURRENT_DESKTOP` contains `KDE`. Otherwise Rosetun shows the address to enter yourself. KDE programs reread the settings on a signal and Chromium watches the file; restart other programs. The `rosetun` command never changes these settings.
- **Linux: under Lockdown, subscriptions do not update without a connection.** Rosetun was started outside your desktop session, as the window says. Restart it from the desktop.
- **A subscription update through VPN fails while connected.** Check that the main server works and try again. If the VPN request fails, Rosetun stops the update. [Subscription updates](../subscriptions/#updates)
- **Linux: the file dialog does not open.** Check that `xdg-desktop-portal` and a backend for your desktop are installed. You can import and export rules through the clipboard. [Linux support](../linux/)
- **TLS fragmentation** works only for servers that Xray carries (VLESS, VMess, Trojan, Shadowsocks without TCP `finalmask`) and helps with some providers only. Hysteria2, TUIC, AnyTLS, WireGuard, HTTP or SOCKS5 servers and streams with `finalmask` connect without it. It is unavailable while **Without Xray** is selected.
- **“No network connection.”** The system has no working network, so the server is not to blame. Connecting fails at once. While connected, a short network change does not break the session. With **Reconnect automatically** on, Rosetun waits for the network and reconnects when it returns. The kill switch keeps the internet closed all that time.
- **Wi-Fi with a sign-in page** (a hotel or a café) or **a wrong clock** with **Lockdown** on. Without the tunnel the sign-in page cannot open and the system (including `systemd-timesyncd` on Linux) cannot set the time, and the tunnel cannot start without them. Turn Lockdown off for a moment, sign in or correct the clock (on Linux dual-booted with Windows, keep the hardware clock in UTC: `timedatectl set-local-rtc 0`), connect, and turn Lockdown on again. Once connected, time sync runs through the tunnel.
- **A server in Docker or WSL is unreachable from the internet.** Check the TCP port published on Windows, [allow that port in Lockdown](../protection/#server-ports) and verify it with `rosetun status`. Test from another network. If the connection still fails, check Windows Firewall, router forwarding and the return route while TUN is active.
- **A virtual machine has no internet access under Lockdown.** This can happen with Hyper-V on Windows. A server port exception cannot restore outbound access. On Linux, virtual machines and containers lose network access while Rosetun is disconnected.
- **Windows. The window fails to open or renders incorrectly after an update.** Check Direct3D 12 support and update the graphics driver. If the window opens, use **Collect report** and attach it to your issue description.
- **Linux. The window fails to open after upgrading to 0.10.** Check that the Vulkan loader and a Vulkan driver for your graphics adapter are installed. The `.deb` package pulls in the loader. If you installed from an archive or on Arch Linux, check both components.
- **Windows: setup stops because standard users can change a folder under `C:\Program Files\Rosetun`.** This usually follows **Continue** in File Explorer, which gives your account permanent access to a protected Rosetun folder such as `data`. Uninstall Rosetun and install it again. To read the service log, use **Collect report** or an editor run as administrator.

**Report a problem** in [Issues](https://github.com/eoftgge/rosetun/issues), with the steps and the error text. Attach **Collect report** (Settings → Service and log). On Linux the report includes the service log from the system journal when your account may read it (the groups `adm` and `systemd-journal` on Debian). If not, it says so and asks for nothing as root. Add the output below by hand, removing addresses, links and names first: unlike the report, these logs are not cleaned.

```
rosetun status
sudo journalctl -u rosetun-helper -b --no-pager
cat ~/.config/rosetun/rosetun-gui.log
```

Report a vulnerability privately: see [SECURITY.md](https://github.com/eoftgge/rosetun/blob/master/SECURITY.md).
