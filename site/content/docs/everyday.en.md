+++
title = "Everyday use"
weight = 4

[extra]
group = "Getting started"
overview = "Everyday use"
+++

- **Start at sign-in.** On Windows it is a scheduled task, on Linux an autostart entry in your home folder. Turn it on in Settings.
- **The connect button** is a rose on a stem. It is a bud while disconnected and opens as the VPN connects. If the connection is lost and traffic is blocked, it closes into a coloured bud and the ring closes around it. If the service is not running, the bud is grey and has no ring.
- **Tray icon** shows the state by shape. The rose is coloured only while connected; otherwise it is grey with a badge in the corner: connecting, traffic blocked, connection failed, service not running. The menu connects, disconnects, reconnects, switches between your five most recent servers and opens the window.
- **Memory use in the Windows tray.** Starting with Rosetun 0.10, launching directly into the tray skips window creation. When you hide the window in the tray, Rosetun keeps it ready for 15 seconds, then releases its graphics resources. Reopening can take a little longer. Your VPN stays connected and the tray menu works throughout. Minimizing to the taskbar keeps the window in memory.
- **Notifications** appear when the VPN drops, comes back or cannot connect. They name no server, since they can show on the lock screen. Turn them off in Settings › General.
- **Quitting** while connected asks whether to disconnect or keep the VPN. The service holds the VPN without the window. The answer can be remembered (Settings › General › **When quitting Rosetun**).
- **New versions** are offered on the connection screen, in the tray menu and by one notification per version, until you update or skip it. Nothing downloads by itself. On Windows (`.exe`), Debian/Ubuntu (`.deb`) and macOS (`.pkg`) the notice downloads the installer, checks it against the signed `SHA256SUMS.txt` and starts the update with **Install and restart**. On Arch Linux and archive builds, update by hand.
- **Look.** English and Russian interface, ten colour themes (8 dark, 2 light), **Country display** as flags or two-letter codes, **Reduce motion**. Emoji in server names come from the bundled Noto Color Emoji, other scripts from system fonts. Right-to-left text shows without shaping.
- **List updates.** In **Settings → Connection**, choose an interval from 6 hours to 7 days under **Update lists automatically**. Turning updates off keeps the selected interval.
- **Delay** on the connection screen and on the **Exits** tab is measured in two ways. The choice is in **Settings → Network & DNS**, saved at once, and the hint on the number says which one is in use. **Repeated request** (the default) times a second request over a connection that is already open, so it is close to a ping. **Full request** opens a site from scratch, with encryption to the server and to the site, so the number is higher. You can also set a custom **Check URL** (`https://`) there; leaving it empty uses Cloudflare and Google. Run `rosetun delay` to use the saved mode and URL. `rosetun delay --mode full` or `rosetun delay --mode repeated` overrides the mode for one check.
- **System check** (Settings → Service and log) looks for a wrong clock, other VPN clients or their adapters, a network that replaces DNS answers, and on Windows a system proxy. It runs by itself after a failed connection and changes nothing.
- **Collect report** (Settings → Service and log) saves one text file for a bug report: versions, settings without secrets, connection state, system check and logs. IP addresses, links, domains, email addresses, keys and passwords, server, subscription, list and rule set names, and your account name are removed. On Linux the file is chosen in the desktop’s own dialog; without one it is saved next to the settings.

## Command line {#cli}

Commands follow the sections of the app. `rosetun --help` lists them, and each command has its own help, such as `rosetun rule add --help`.

| Commands | What they manage |
| --- | --- |
| `status`, `connect`, `apply`, `disconnect`, `reconnect`, `delay`, `connection` | The session |
| `sub`, `node` | Subscriptions and servers |
| `rule`, `ruleset`, `list`, `exit` | Routing |
| `settings` | Saved settings |
| `policy` | Lockdown, the kill switch and a closed network |

Command names from 0.10, such as `rosetun lockdown on` or `rosetun rules test`, still work.

Compare saved preferences with the running session before making changes.

| Command | What it shows |
| --- | --- |
| `rosetun settings show` | Saved connection and update preferences; `--json` for scripts |
| `rosetun settings show dns` | Saved DNS resolver, with the custom path hidden |
| `rosetun status` | Current mode, protection, LAN policy and active ports |
| `rosetun status --json` | Service status as JSON on standard output |

These examples save preferences. Pick only the ones you need.

```
rosetun policy kill-switch on
rosetun settings set auto-reconnect on
rosetun settings set subscriptions-via-vpn on
rosetun settings set delay-mode repeated
rosetun settings set dns quad9
```

Use `rosetun apply` for live changes such as DNS and rules. It keeps the current connection mode and protection. Since 0.10, **`rosetun reconnect` reads saved settings**, including changes to the kill switch and mode. To restart the existing session with its current settings, use `rosetun reconnect --current`. Run Apply and Reconnect from the account that connected.

Choose `rosetun settings set mode tun` or `rosetun settings set mode proxy`. Set the local port with `rosetun settings set proxy.port 10808`. Only the desktop app manages the [system proxy preferences](../modes/). For a server that needs incoming connections, see [Windows Lockdown](../protection/#server-ports).

`rosetun settings set --help` lists every setting and its values. `rosetun settings reset` puts settings back to defaults and keeps servers and rules; disconnect first. Commands that are hard to take back ask first. In a script, add `--yes`.

`rosetun completions bash` prints a completion script. PowerShell, zsh, fish and elvish work too.
