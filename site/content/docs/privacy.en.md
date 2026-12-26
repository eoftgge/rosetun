+++
title = "Privacy and network access"
weight = 9

[extra]
group = "Protection and privacy"
overview = "Privacy and network access"
+++

Rosetun makes these network requests:

- **To the VPN server** for the tunnel. **Quick check**, with the tunnel down, also tries a TCP connection to each server it checks.
- **Full check and delay.** Full check and a full delay on the connection screen by default send two HTTPS requests at once: to `https://cp.cloudflare.com/generate_204` and `https://www.gstatic.com/generate_204`. They go through the server being checked, the current server or each exit’s server. Full check connects to each server directly, outside the tunnel (or through the chosen first-hop server for a manual proxy with **Connect through** set). While connecting and while connected, the service sends the same requests through the current server to check that it works. This cannot be turned off. A repeated delay (the default) sends two requests in a row over one connection, to `https://cp.cloudflare.com/generate_204` only, through the same servers. If a custom **Check URL** is set in **Settings → Network & DNS**, full check and delay send requests only to that URL. If a server uses an Xray balancer with `observatory` or `burstObservatory`, Xray periodically probes the check URL from the configuration through the balancer’s members. The direct `connectivity` check in `burstObservatory` is not run, so probes never bypass the tunnel.
- **To your subscription provider** to fetch and update servers. The default is `User-Agent: Rosetun/<version>`. Per subscription you can pick `Happ` (`Happ/4.0.0`) or your own `User-Agent`. A subscription URL may contain credentials. An HTTP subscription sends its token unencrypted. With **Send device ID** on (the default), the request also carries:

  | Header | Windows | Linux |
  |---|---|---|
  | `x-hwid` | A SHA-256 hash, cut to 16 bytes, of `MachineGuid`; provider scope also includes the subscription host | The same, using `/etc/machine-id` |
  | `x-device-os` | `Windows` | `Linux` |
  | `x-ver-os` | The version and build from the registry | `PRETTY_NAME` from `os-release` |
  | `x-device-model` | The computer’s model from the BIOS, or `PC` | The model from `/sys/class/dmi/id/product_name`, or `PC` |

  `MachineGuid` and `machine-id` themselves are not sent, and neither are your account name or your adapters’ addresses. Provider scope gives each host a different ID; machine scope uses the same ID for all subscriptions on the device. If a redirect changes the scheme, host or port, the request stops sending all four device headers. On macOS, device ID headers are not sent yet.
- **To list addresses** you gave, from the base list catalog or from a subscription: when a list is added, updated, or auto-updated. Auto-update is turned off for all lists under **Auto-update lists**, or per list in **List settings**. Rosetun sends `ETag` / `Last-Modified` from the previous download, so an unchanged list is not downloaded again. In TUN the request follows your rules; in system proxy mode it uses the session’s local proxy.
- **To the DNS-over-HTTPS resolver** through the tunnel. On connect the service checks DNS by querying `example.com`, and while the tunnel is up it asks for random names under `example.com`.
- **To `https://1.1.1.1/cdn-cgi/trace`** for the public IP and country on the connection screen. When connected the request goes through the current server. On Linux without rules by program it follows your rules: if a Direct rule covers that address or Direct is the default, it shows your own IP. When disconnected, after a failed connection or when the service is unavailable, it goes directly. The IP is hidden by default and not written to the log. Exits make no requests of their own: their country comes from the server name.
- **To `https://api.github.com/repos/eoftgge/rosetun/releases`** for the release list: at launch if it has never been checked or the last successful check was over a day ago, then once a day, and on **Check now**. If GitHub refuses it for its hourly limit (403 or 429), which happens behind a shared VPN address, Rosetun reads `https://github.com/eoftgge/rosetun/releases.atom` instead. If GitHub does not give the list, Rosetun asks the mirror: `https://codeberg.org/api/v1/repos/eoftgge/rosetun/releases`. In TUN the request follows your rules; in system proxy mode it uses the session’s local proxy. Automatic checks are on by default and turn off under **Settings → About → Check for updates**. The settings file keeps the last successful check time, the version found, any skipped version and the version the tray has announced. Nothing downloads or installs by itself. On Windows (`.exe`), Debian/Ubuntu (`.deb`) and macOS (`.pkg`), **Download** fetches `SHA256SUMS.txt`, `SHA256SUMS.txt.minisig` and the installer from GitHub Releases, checks the `minisign` signature and SHA-256, and only then offers **Install and restart**. If GitHub does not give the files, Rosetun takes them from Codeberg and checks them the same way.
- **To `https://api.github.com/repos/eoftgge/rosetun/contents/sponsors.json`** for the list of the project’s sponsors: once per launch, when you open **Settings → About**. While there are no sponsors, nothing is shown. The request takes the same path as the update check and is not made when **Check for updates** is off. The list is not saved. A sponsor’s site opens in your browser only when you click **Open**.
- **System check** sends an HTTP `HEAD` request to `http://cp.cloudflare.com/`, unencrypted, to compare your clock with its `Date` header. It runs on **Check**, by itself after a failed connection and in **Collect report**. Without a tunnel it goes directly; when connected, through the tunnel. Without a connection it also sends two DNS queries to `1.1.1.1`, one over UDP and one over TCP, for the service name `whoami.cloudflare`, and compares the answers to see whether the network replaces DNS. Cloudflare sees your IP address, as with any DNS query to it. While connected, or while the kill switch holds after a failure, it sends no DNS queries, and **Collect report** shows the last result without asking again.
- **DNS watchdog.** If DNS stops answering, the service sends HTTP `HEAD` requests through the tunnel to `1.1.1.1:80` and to `connectivitycheck.gstatic.com/generate_204`, to tell a DNS failure from a lost path. The second name is resolved through the tunnel’s DNS when the connection starts.
- **Before connecting,** system DNS resolves the VPN server’s name. The operating system may also resolve provider and ping hostnames.
- **When changing servers** while connected, the new server’s name is resolved through the current tunnel.

**Not sent.** There is no telemetry and no Rosetun account. The automatic update check only reports a new version; an installer downloads only when you click **Download**. Program icons come from this computer. On Windows a program on a network drive gets no icon, so showing one never connects to another computer. The service talks to the sing-box and Xray outbound workers only over local loopback.

**Subscriptions while connected** use the main VPN server by default, regardless of rules, in TUN and system proxy mode. The provider sees the VPN address. A failure is never retried directly. Turning off **Update subscriptions through VPN** restores the ordinary path, and a **Direct** rule in TUN can then show your real IP to the provider. Without a connection the ordinary path is used. See [Updates through VPN](../subscriptions/#updates).

**Incoming connections on Windows.** [Allowing a server port](../protection/#server-ports) makes your real IP address visible to clients that connect directly. The exception covers any service listening on that port, even if you replace the original server.

**With Lockdown on and no connection,** Rosetun itself (the app and the `rosetun` command) still reaches the internet directly: your subscription provider, list addresses, `cp.cloudflare.com` for **System check**, and the other requests above that go directly when disconnected (server checks, the public IP, the update check). Other programs do not. Your subscription provider then sees your real IP address, just as without Lockdown.

**Logs** stay on this computer.

- The service log is in `data\logs` under the install folder on Windows, for administrators only. On Linux it is in the system journal, for root and the journal’s readers (the groups `adm` and `systemd-journal` on Debian). On macOS it is `/private/var/log/rosetun-helper.log`. **Collect report** gets it only for the Windows account that started the session. On Linux it reads the journal as your own account, with the machine name removed. If your account may not read it, the report has a note instead.
- When **Verbose log** is off, destination addresses in engine messages are replaced with `[hidden]`. The VPN server’s name or address and the cause of an error can remain. Site addresses are logged only while the temporary **Verbose log** setting is on.
- **Local network** writes the networks it opens to the service log, and a public network only as `public`.
