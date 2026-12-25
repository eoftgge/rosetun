+++
title = "Subscriptions and servers"
weight = 7

[extra]
group = "Setup"
overview = "Subscriptions and servers"
+++

- Provider subscriptions as plain or base64 link lists, Xray JSON, sing-box JSON and WireGuard `.conf` files. Add one by URL, from a QR code in a file or on the clipboard, or through a provider’s `rosetun://` link. Windows can also read a QR code from a selected region of the screen. On Linux an image file opens through the [desktop portal](../linux/).
- **Manual proxies.** Add an HTTP, HTTPS or SOCKS5 proxy on the **Proxy** tab. If you entered an IP address, you can choose a first hop under **Connect through** in the proxy editor. Both the tunnel and delay checks use that server. CLI: `rosetun sub via <id> <subscription-id> <server-id>`, or `--none` to connect directly.
- **Send device ID** (HWID) is on by default: panels that limit devices answer "subscription not found" without it. Turn it off for a subscription in the add dialog (`--no-hwid` in the CLI). See [Privacy and network access](../privacy/).
- **User-Agent** is chosen per subscription when adding or in **Edit subscription**: **Rosetun (default)**, **Happ** (`Happ/4.0.0`), or **Custom**. You need it when a provider returns different configs depending on the client.
- **Nodes:** VLESS, VMess, Trojan, Shadowsocks, Hysteria2 (Salamander obfuscation and port hopping), TUIC v5, AnyTLS and WireGuard.
- **Transports:** TCP, WebSocket, gRPC and HTTPUpgrade for TCP-based nodes, and XHTTP (SplitHTTP) through Xray. Security: plain, TLS (including `enableSessionResumption`) and Reality.
- **Xray JSON:** `routing.balancers` (`random`, `roundRobin`, `leastPing`, `leastLoad` and `fallbackTag`) with `observatory` / `burstObservatory`, and `streamSettings.finalmask.tcp` (`header-custom`).
- **How they run.** Hysteria2 and TUIC v5 use QUIC over UDP, AnyTLS uses TCP over TLS or Reality. All three work from `hysteria2://`, `tuic://`, `anytls://` links and sing-box JSON. WireGuard uses UDP and works from `wireguard://` and `wg://` links, sing-box JSON, Xray JSON and `.conf` files, including Cloudflare WARP `reserved` bytes.
- **Not supported yet.** Such servers are skipped and named by protocol in the update report: XHTTP with a separate download server, UDP `finalmask` and `finalmask` types other than TCP `header-custom`, mKCP, QUIC and HTTP/2 transports, VLESS encryption, Shadowsocks plugins, certificate pinning (`pcs`, `vcn`, custom certificates), ECH and other protocols (such as AmneziaWG).
- **Unknown options.** If a server has an option Rosetun does not know, the server is imported, and the subscription card names the option and asks whether to keep the server. Rosetun remembers the answer for this subscription and applies it to later updates; it asks separately about new options. To get the servers back, use **Bring back** in the expanded card. In the CLI: `rosetun sub options ID --keep` or `--skip`.
- **Connection through Xray** (Settings → Advanced):
  - **Automatically** (default): Xray directly for every protocol it supports (VLESS, VMess with `alterId = 0`, Trojan, Shadowsocks, XHTTP, Xray balancers and TCP `finalmask`), and sing-box does not start. sing-box handles Hysteria2, TUIC, AnyTLS, WireGuard, external HTTP/SOCKS5 proxies and legacy VMess.
  - **Without Xray**: sing-box connects to every server. Servers using XHTTP, Xray balancers or `finalmask` cannot connect in this mode.
  - **Xray for all servers**: like **Automatically**, every supported protocol goes through Xray except Hysteria2, TUIC, AnyTLS and WireGuard, which always use sing-box.
  
  The connection screen shows which core handles the current server.
- **TLS fragmentation** (Settings → Advanced) splits the first packets to the server. This helps when a provider cuts the connection by its first packet. Servers that Xray carries (without TCP `finalmask`) go through Xray while it is on. The connection screen says whether it applies to the current server.
- **DNS through the tunnel** via a configurable DNS-over-HTTPS resolver.
- **Server checks:** **Quick check** (TCP ping to the server) and **Full check** (an HTTPS request through each server, even while connected, through the same chain as the connection).

## Updates through VPN {#updates}

**Settings → Connection → Update subscriptions through VPN** is on by default.
While connected, subscription downloads and updates use the main VPN server,
even when a rule sends the provider's site directly. This works in TUN and
system proxy mode, in the app and in `rosetun sub update`.

A failed VPN request shows an error and is never retried directly. Without a
connection, or with the setting off, the ordinary path is used; in TUN it
follows your rules. If the service is unavailable and the connection state is
unknown, the enabled setting stops the update with an error. Turn it off only
when you want to use the ordinary path. Lists and app update checks are not
changed by this setting.
