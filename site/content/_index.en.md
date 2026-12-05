+++
title = "Rosetun"
description = 'Rosetun. VPN client. Subscriptions, rules and connection protection.'
template = "index.html"

[extra]
headline = 'Your traffic. Your rules.'
lead = 'VPN client for Windows and Linux: subscriptions, rules, kill switch and Lockdown.'
download_windows = 'Download for Windows'
download_linux = 'Download for Linux'
download_macos = 'macOS · experimental builds'
all_releases = 'All releases'
verify_download = 'Verify download'
features_eyebrow = 'MADE FOR YOUR ROUTINE'
features_title = 'One connection. More choice.'
note = 'Rosetun protects against accidental leaks, not malware running under your account. If the service crashes, the block goes away on Windows without Lockdown; on Linux the kill switch stays. Third-party firewalls, antivirus software, hibernation and sleep on real hardware are untested. <a href="docs/privacy/">Network requests and protection model</a>'
screens_title = 'A look at the interface'
screens_lead = 'Explore the key features of Rosetun in one interface.'
lightbox_label = 'Screenshot preview'
lightbox_close = 'Close preview'

[[extra.features]]
title = 'Connection protection'
text = 'The kill switch closes the network if the tunnel drops, and keeps it closed during an update. The DNS lock keeps DNS in the tunnel when the kill switch is off. Lockdown stays on without a connection and after a restart. The window and rosetun status show what is on.'

[[extra.features]]
title = 'Your rules'
text = 'Send apps, websites, IP addresses and rule groups through the VPN, direct, or to a block. There are templates, GeoIP, GeoSite and your own lists. Ctrl+Z undoes an edit; temporary rules last until you disconnect. Rules by app work on Windows and Linux (<a href="docs/rules/">Linux limitations</a>).'

[[extra.features]]
title = 'More than one exit'
text = 'Pick another country or server for a single rule. If that server disappears, the traffic is blocked and never goes direct.'

[[extra.features]]
title = 'Subscriptions at hand'
text = 'Add a subscription by link, QR code or the rosetun:// button on your provider’s site. Your own HTTP, HTTPS or SOCKS5 proxy works too. Device ID sharing can be turned off per subscription.'

[[extra.features]]
title = 'Connection choices'
text = 'VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS and WireGuard, on sing-box and Xray. Transports and limits are on the provider page.'

[[extra.features]]
title = 'Privacy'
text = 'No telemetry. Rosetun contacts your provider, servers, DNS, lists, GitHub and network check services. Connections stay in memory and are not written to disk.'

[[extra.features]]
title = 'TUN or system proxy'
text = '''TUN takes all of this computer's traffic. System proxy is for when TUN gets in the way: it covers the programs that use it. A strict kill switch and access from your network are optional.'''

[[extra.features]]
title = 'Your local network'
text = 'A printer, a NAS and game streaming go past the tunnel. On Windows only your own network is open; private networks behind the router are a separate option. On Linux every private range is open.'

[[extra.screens]]
image = 'main'
alt = 'Rosetun: Connection and protection'
caption = 'Connection and Protection'

[[extra.screens]]
image = 'traffic'
alt = 'Rosetun: Traffic and connections'
caption = 'Traffic and Connections'

[[extra.screens]]
image = 'rules'
alt = 'Rosetun: Routing rules'
caption = 'Routing Rules'

[[extra.screens]]
image = 'lists'
alt = 'Rosetun: Lists'
caption = 'Lists: SRS, Xray geosite and geoip'

[[extra.screens]]
image = 'exits'
alt = 'Rosetun: Exit nodes'
caption = 'Exit Nodes'

[[extra.screens]]
image = 'settings'
alt = 'Rosetun: Settings'
caption = 'Settings'
+++

{%- set r = load_data(path="data/release.json", required=false) -%}
<p class="release-detail"><span>{% if r %}Version {{ r.version }}{% else %}Stable release. Files and checksums are on GitHub Releases.{% endif %}</span></p>
<p class="eyebrow">DOWNLOAD</p>

<h2>Verify the installer</h2>

The installer has no Windows code-signing certificate yet. Compare its SHA-256 with the line below and SHA256SUMS.txt from the release.

```
Get-FileHash .\{{ r?.installer or "rosetun-VERSION-setup.exe" }} -Algorithm SHA256
```

[SHA256SUMS.txt]({{ r?.checksum_url or "https://github.com/eoftgge/rosetun/releases/latest" }})

```
{{ r?.sha256_line or "SHA256SUMS.txt: checksum is listed in the release file" }}
```

For public tagged releases, the workflow creates an installer provenance attestation. Verify it with GitHub CLI. This verifies build provenance; it is not a Windows code signature.

```
gh attestation verify .\{{ r?.installer or "rosetun-VERSION-setup.exe" }} --repo eoftgge/rosetun
```

<p>The Debian and macOS packages are listed in SHA256SUMS.txt and have build attestations. See <a href="docs/install/#debian-13">Debian 13</a> and <a href="docs/install/#macos">macOS</a>.</p>

<p><a href="help/">Installation and first launch</a></p>
