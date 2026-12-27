# Rosetun {{version}}

## What’s new

- **More connections at once.** The tunnel now carries up to 8,192 TCP connections instead of 512, so torrents, browsers with many tabs and other busy apps no longer run into the limit. Direct connections whose other side disappeared are detected and closed.
- **Domain rules for more QUIC traffic.** Rules by domain now also apply when an app splits the start of a QUIC (HTTP/3) connection across several packets, and keep applying when a UDP connection is routed again.
- **Rules by program on busy Linux systems.** Rules keep applying when many connections open at once.
- **Less memory on Windows.** The app reserves less graphics memory, and file dialogs no longer leave Explorer extensions loaded in it.
- **A complete CLI.** `rosetun` now also manages rules, rule sets, temporary rules, lists, exits and all connection settings. Commands are grouped by subject, each has its own `--help`, and `rosetun completions` prints a shell completion script. Command names from 0.10 still work. Scripts that read the text of `rosetun settings show` need a small change: names now match `rosetun settings set`, such as `proxy.port`. Or use the new `--json`.
- **The same checks in the app and the CLI.** The CLI now refuses proxy mode while rules by program are on, asks before turning on the kill switch in proxy mode (add `--yes` in scripts), and keeps your private networks choice when you turn local network access off.
- **Steadier UDP.** A UDP socket that fails is replaced instead of silently losing replies, and an app that talks to many addresses at once keeps its active ones. On Windows, UDP through the local SOCKS5 proxy survives an unreachable port and no longer delays disconnecting.
- **Better UDP under load.** One slow connection no longer holds up the others, packets stay in order when a connection starts, and torrents and other apps that talk to many addresses keep more of them active. **Low** priority now also slows outgoing UDP while **High** traffic is active.
- **VPN server in your own network.** On Windows, connecting to a VPN server in your local network with **Local network** on no longer times out. With the kill switch on, other programs cannot reach that server's address, the same as with any other VPN server.
- **Connection fixes.** A failed idle connection no longer keeps the processor busy, built-in DNS starts even when Windows has reserved blocks of ports, and changing servers without a full reconnect stops the sing-box or Xray process that is no longer needed.
- **A rose that opens.** The connect button is now a rose on a stem: a bud while you are disconnected, it opens as the VPN connects. If the connection is lost and your traffic is blocked, it closes into a coloured bud and the ring closes around it.
- **Notifications on Windows.** Rosetun now really shows a notification when the VPN drops, comes back or cannot connect, and when a new version is out. Before, Windows refused every one of them.
- **Flags in the tray menu.** Servers in the tray menu show their country flag instead of a code such as [JP]. On Windows, the tooltip of the tray icon names the country in words. If you turned flags off in Settings, the codes stay.
- **Lockdown on the Connection screen.** Turn Lockdown on or off right under **Kill switch**. **Connect at startup** stays in **Settings → Connection**.
- **No surprise after a restart with Lockdown.** Lockdown keeps the internet closed until Rosetun connects. When you turn it on, Rosetun now offers to start at sign-in and connect. If Lockdown is already on without that, the Connection screen says so until you set it up or dismiss it.
- **New fonts.** The app and website now use Alice for the Rosetun logo and Golos Text for interface text.
- **Clearer interface.** In a wide window the Connection screen shows the external IP, protocol, delay and traffic in one row. The Traffic screen scrolls as one page instead of putting the connections list in a separate scroll box. Drop-down lists show their choices in full. List settings show the update interval you chose instead of always saying 12 hours, TLS fragmentation is marked as an Xray feature, **Disconnect** is easier to read and **Reconnect** is less prominent. The winter snowman in the header has twig arms and a clearer hat and face.
- **Nothing applies behind your back.** In the app, a new proxy port or **Access from the local network** now waits until you press **Reconnect** instead of restarting the connection. Choosing a server in the tray or changing a temporary rule, in the app or with `rosetun rule temporary`, no longer applies rule and DNS edits that still wait for **Apply now** or `rosetun apply`.
- **Updates when GitHub is unavailable.** If GitHub does not answer, Rosetun looks for new versions and downloads them from its mirror on [Codeberg](https://codeberg.org/eoftgge/rosetun). The signature is checked the same way.
- **Safer import of servers.** A server that pins its certificate or hides its name with ECH is now skipped with the reason in the import report. Before, Rosetun dropped these settings silently, and a pinned server with `allowInsecure` could end up accepting any certificate. Such a server disappears from the list on the next subscription update. Delete it by hand if you added it from a link or if no server of the subscription can be imported any more: then the update fails and the old list stays. VLESS, VMess and Trojan links with `fm` (finalmask) now import with it.
- **You decide about unknown options.** When a server has an option Rosetun does not know, the subscription card names it and asks whether to keep the server or leave it out. The answer is remembered for later updates. In the CLI, use `rosetun sub options`.
- **Renamed service program.** The background service now runs from `rosetun-helper` (`rosetun-helper.exe` on Windows) instead of `rosetun-helper-privileged`. The installer replaces it. Update any firewall or antivirus exception that names the old file.

Settings move to format 17. On the first save, Rosetun keeps your old settings beside the new ones: `config.v16.json` coming from 0.10, `config.v15.json` coming from 0.9. Favorite servers now live in the settings file too, and their old file is kept as `favorites.v16.json`.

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
