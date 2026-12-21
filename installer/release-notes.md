# Rosetun {{version}}

## What’s new

- **More flexible rules and traffic priority.** Rules and rule groups now support regular expressions (`regex:…`) for domains and program paths, entire program folders (`dir:…`), and destination ports or ranges (`tcp:443`, `udp:27015-27050`, `port:443`). External rule lists also evaluate destination port and TCP/UDP conditions, and rule checks accept `tcp:host:port` and `udp:host:port`. Under **Advanced** next to **Send to**, set **High**, **Normal** or **Low** traffic priority so latency-sensitive apps go first while background downloads yield under load.
- **Two-hop proxies and exits.** In **Edit proxy → Connect through**, choose a first hop for a manual HTTP, HTTPS or SOCKS5 proxy with a numeric IP address. Both tunnel traffic and server delay checks use that hop. Two-hop exits are now stable.
- **Windows Lockdown.** In **Settings → Advanced → Incoming connections**, allow up to 16 TCP ports over IPv4 for the current VPN session. Administrator approval is required. Anyone permitted by Windows Firewall can reach services on those ports and see your real IP address. Disconnecting the VPN closes the exception.
- **Virtual networks in Windows Lockdown (experimental).** Start your guests, connect in TUN mode with automatic routes and Lockdown enabled, then turn on **Settings → Advanced → Virtual networks (experimental)** with administrator approval. Supported Hyper-V NAT adapters, including eligible WSL 2 and Docker Desktop networks, get DHCP, DNS and IPv4 forwarding to the tunnel. Use `rosetun status` to check the setting. Turn it off or disconnect to revoke access. Direct forwarding from the selected adapters stays blocked until you turn off Lockdown. Mirrored WSL networking and mobile hotspots are out of scope.
- **CLI and desktop settings.** Use `rosetun status --json` for scripts and `rosetun settings show` for saved preferences. New commands configure the kill switch, connection mode, local proxy, LAN access and DNS. Run `rosetun --help` for the full list.
- **Connection screen and applying changes.** Pin favorite servers, collapse server search, and spot manual proxies by their globe badge. The connect button (including a petal rendering fix while connecting), app icon, animated external IP toggle, delay refresh button, error banners, and unified rule and group editors have been refined, and adding an exit now uses a dedicated step. Selecting another server waits for **Reconnect**, switching screens or hiding the window keeps pending edits in the bottom bar (**Apply now** / **Revert**), custom DNS stays selected across unrelated reloads, the traffic chart scrolls smoothly across jitter, and the list update interval sits under its auto-update switch.
- **Lower memory use in the Windows tray.** Rosetun can start in the tray without creating a window. After you hide the window in the tray for 15 seconds, Rosetun releases its graphics resources and bundled fonts. The VPN and tray controls stay active. Reopening the window may take a little longer.
- **Desktop graphics requirements.** The app now uses wgpu on all platforms. It requires Direct3D 12 on Windows, Vulkan on Linux or Metal on macOS. The OpenGL fallback and `ROSETUN_RENDERER` override have been removed. On Linux, check that you have a compatible Vulkan driver. The `.deb` package depends on the Vulkan loader.
- **Networking and fixes.** The native tunnel processes TCP and UDP packets more efficiently, drops directed UDP broadcasts to its own subnet, preserves active UDP NAT mappings, and refreshes UDP proxy flows on routing changes. Built-in DNS now resolves unordered CNAME chains, retains reverse names through stale replies, and keeps full capacity after rejecting excess queries. Changing private-network access now prompts for a reconnect, Windows diagnostics no longer check for Zapret or WinDivert, and experimental macOS app bundles are signed with login-item error logging.

Includes sing-box {{sing_box_version}} and [Xray-core {{xray_version}}](https://github.com/XTLS/Xray-core/releases/tag/v{{xray_version}}). Building from source requires Rust 1.99 or later.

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
