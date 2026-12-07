+++
title = "Everyday use"
weight = 4

[extra]
group = "Getting started"
overview = "Everyday use"
+++

- **Start at sign-in.** On Windows it is a scheduled task, on Linux an autostart entry in your home folder. Turn it on in Settings.
- **Tray icon** shows the state by shape. The rose is coloured only while connected; otherwise it is grey with a badge in the corner: connecting, traffic blocked, connection failed, service not running. The menu connects, disconnects, reconnects, switches between your five most recent servers and opens the window.
- **Notifications** appear when the VPN drops, comes back or cannot connect. They name no server, since they can show on the lock screen. Turn them off in Settings › General.
- **Quitting** while connected asks whether to disconnect or keep the VPN. The service holds the VPN without the window. The answer can be remembered (Settings › General › **When quitting Rosetun**).
- **New versions** are offered on the connection screen, in the tray menu and by one notification per version, until you update or skip it. Nothing downloads by itself. On Windows (`.exe`), Debian/Ubuntu (`.deb`) and macOS (`.pkg`) the notice downloads the installer, checks it against the signed `SHA256SUMS.txt` and starts the update with **Install and restart**. On Arch Linux and archive builds, update by hand.
- **Look.** English and Russian interface, ten colour themes (8 dark, 2 light), **Country display** as flags or two-letter codes, **Reduce motion**. Emoji in server names come from the bundled Noto Color Emoji, other scripts from system fonts. Right-to-left text shows without shaping.
- **Lists** update automatically. The interval is configurable, from 6 hours to 7 days.
- **Delay** on the connection screen and on the **Exits** tab is measured in two ways. The choice is in **Settings → Network & DNS**, saved at once, and the hint on the number says which one is in use. **Repeated request** (the default) times a second request over a connection that is already open, so it is close to a ping. **Full request** opens a site from scratch, with encryption to the server and to the site, so the number is higher. You can also set a custom **Check URL** (`https://`) there; leaving it empty uses Cloudflare and Google. `rosetun delay --mode full|repeated --url <URL>` measures either way against any URL; without flags it uses the saved settings.
- **System check** (Settings → Service and log) looks for a wrong clock, other VPN clients or their adapters, and a network that replaces DNS answers. On Windows it also looks for a system proxy and for Zapret or WinDivert intercepting packets. It runs by itself after a failed connection and changes nothing.
- **Collect report** (Settings → Service and log) saves one text file for a bug report: versions, settings without secrets, connection state, system check and logs. IP addresses, links, domains, email addresses, keys and passwords, server, subscription, list and rule set names, and your account name are removed. On Linux the file is chosen in the desktop’s own dialog; without one it is saved next to the settings.
- **Command line:** `rosetun status`, `temporary`, `connect`, `apply`, `probe`, `delay`, `exits`, `select`, `sub add|update|list|remove`, `rules test|export|import`, `nodes`, `config`, `connections`, `connections close`, `xray auto|off|always`, `lan on|off`, `lockdown on|off`, `reconnect`, `open-network`, `reset-firewall`, `disconnect`, `shutdown`.
