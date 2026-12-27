+++
title = "Rules"
weight = 5

[extra]
group = "Setup"
+++

- **Rules** for programs (by name, file, entire folder or path pattern), websites, regular expressions, IP addresses, subnets, destination ports, lists and **rule groups**. Actions: **Through VPN**, **Direct**, **Block**. Includes a **Templates** catalog and per-rule traffic priority.
- **Exits.** A rule can send its traffic through another country or a specific server while the rest goes through the server on the main screen. The chosen country or server appears on the **Exits** tab. There you can change the server, turn on a fallback (any server of the same country) and check exit delay while connected. If an exit’s server disappears, its rules block traffic and never go direct.
- **Lists.** GeoIP and GeoSite (Xray `.dat` files), sing-box rule sets (`.srs`), a base list catalog (`v2fly`, `Runetfreedom`; download with confirmation) and your own text lists from a file or a link. A list from a link is downloaded again only when it has changed. Auto-update is on or off for all lists at once, or per list in **List settings**.
- **Subscription routing import.** If a provider sends a `routing` header or a `happ://routing/...` link, Rosetun offers to import the rules into a separate set.
- **Undo.** Ctrl+Z steps back through your edits, **Revert** returns to the rules applied to the connection, Del removes the selected rule without asking.
- **Temporary rules** last until you disconnect. They apply at once, show beside the active set on the connection screen and are never saved.
- **Switch rule sets** on the Connection screen. Selecting a set does not change the running connection. Choose **Apply now** in the notice at the bottom of the window, **Revert** to keep the applied rules, or leave the selection for the next connection.
- **Connections** on the Traffic tab: what your programs are connected to right now, which route each connection took and why (rule, list or default). You can create a rule or close a connection from there. The list stays in memory, is visible only to the account that connected and is cleared on disconnect. It never goes to disk or to the log.

## Conditions and traffic priority {#priority}

- **Programs.** In the rule dialog (**Advanced** next to **Send to**) and in the group editor, choose how a program matches: **By name** (any folder), **This file**, **Entire folder** (including subfolders) or **Regexp** on the full path. In a group’s text input, use `dir:` for a folder and `regex:` for a path pattern.
- **Addresses, patterns and ports.** The address field accepts domains, IP addresses/subnets, regular expressions (`regex:…`) and destination ports or ranges (`tcp:443`, `udp:27015-27050`, `port:443`). Destination port and `tcp`/`udp` transport conditions also work inside external `.srs` and JSON rule lists.
- **Traffic priority.** Under **Advanced** next to **Send to** (for a rule or group, except Block), pick **High**, **Normal** or **Low**. High-priority flows (such as games or voice) are served first; while they are active, low-priority traffic (torrents, background downloads) yields bandwidth. When no high-priority traffic is active, low-priority flows run at full speed.

## Groups and templates {#groups}

A group combines several websites, programs, IP addresses or lists: one name, one toggle, one route. It takes a single row in the table. You can reorder it, disable it, export it and undo with Ctrl+Z.

- **Templates.** The **Templates** button next to **+ Add rule** opens ready-made sets: Russian sites, Messengers, YouTube, Torrents, AI services, Claude, Gemini, ChatGPT, Social media, Streaming & music, Games & launchers. You can preview what is inside and pick a route right away. Once added, a template is an ordinary group.
- **Custom groups.** Select two or more rules and click **Group**. Or click **New group** in the Templates dialog.
- **Editing.** The arrow on a group (or a double-click on its row) expands its conditions in the table. You can remove one condition, open the group editor or ungroup it.

## Check an address {#test}

On the Rules tab, type a site, IP address, `tcp:host:port`, `udp:host:port` or program into **Search or check address**. A line below says where the set sends it, and which rule, list or default is behind that. Nothing connects and nothing goes over the network. The rule’s number leads to it in the table. Temporary rules of the running connection count.

Sometimes the answer stays open. The line says so and shows what the rules say otherwise. This happens when:
- the address is private and **Local network** is on: it depends on your network, which only the service knows;
- a program’s name alone cannot meet a rule on a full path, and a site’s name cannot meet a rule on an IP address;
- the list cannot be read here, such as an uploaded `.srs`.

CLI: `rosetun rule add domain:example.com --to direct` adds a rule to the active set, `rosetun rule list` shows the order, and `rosetun rule move <id> <position>` changes it. Run `rosetun apply` to bring the changes into the session. `rosetun rule temporary add` adds a rule for the current session only. `rosetun ruleset` manages sets, and `rosetun list` manages lists for `list:<id>` rules.

`rosetun rule test <address|tcp:host:port|udp:host:port|program>` prints the same line and exits with 0, also for an open answer. Input that is not a site, IP address, endpoint or program exits with 2.

## Programs on Linux {#programs-on-linux}

If a short connection closes before its program can be identified, it matches no rule by program. The rules after them apply: by site, IP, then the default. Program names and paths on Linux are case-sensitive.

## Two-hop exits {#two-hop}

An exit can reach its server through another exit, so traffic goes A → B. Both are proxy exits of the same connection.

1. Add servers A and B, then create their exits on the **Exits** tab.
2. Edit exit B. Set **Connect through** to A and save. The path reads **A → B**.
3. Point the rule you want at **B**. Press **Apply** for a running connection.

Only the traffic that the rule selects changes. The computer’s other traffic does not go through B. In System proxy mode a program must use the local proxy; other traffic keeps its rules and protection.

An exit follows the proxy’s **Connect through** setting by default. The editor shows **Server default** and the first server’s name. Select another exit to override this path. Choose **Server default** to follow the proxy’s setting again. When the proxy has no first hop, this option reads **Directly**.

**Cancel** discards the changes in the editor. If **Apply** fails, the saved rules, DNS and exit paths come back. Temporary rules stay. Before deleting an exit that another exit connects through, change the dependent exit’s path.

Limits:

- Exactly two exits. An exit cannot connect through itself; there are no cycles or third hops.
- B is an HTTP, HTTPS or SOCKS5 proxy, with an IPv4 or IPv6 address, not a name. HTTPS verifies the certificate; set the expected TLS server name where needed.
- A can be any server sing-box can reach, including one through Xray, such as VLESS with Xray set to **Automatically**. B through Xray and TLS fragmentation do not work for this path.
- Rosetun does not resolve B’s name, so B’s address must be a number. A’s name is resolved by the usual rules. DNS for the sites you open follows your DNS settings: it does not go through B.
- UDP, including QUIC, that a rule sends through B is blocked. It does not fall back to A or go direct. Other rules behave as before.
- A missing exit, an unreachable proxy, wrong credentials or a failed HTTPS handshake never switch to a shorter path. After a changed subscription, country fallback or mode, the path is checked again.
- B’s delay measures the whole path A → B. The exit IP on the connection screen belongs to the main route, not to B’s public address.

CLI: `rosetun exit add --country NL` or `rosetun exit add --node <subscription-id> <server-id>` creates an exit, `rosetun exit change <id> --via <exit-id>` sends it through another one, and `rosetun exit list` shows the IDs. Use `exit:<id>` as a rule’s destination.

**Connect through** appears when at least one other exit is usable. If TLS fragmentation is the only obstacle, the editor offers to turn it off. If a saved path becomes unavailable, you can choose **Directly**.

## Export and import {#exchange}

In Rules, pick a set in the picker (for example, Main) and open the three-dot menu beside it. There you can export all or selected rules of the set, and import rules. The set does not have to be active.

Export goes to the clipboard or to a JSON file. To import, use the same menu and pick a file or the clipboard. On Linux, file dialogs use XDG Desktop Portal. If there is no dialog, use the clipboard.

In the preview, pick an existing set and click Add or Replace. Or pick New set, enter a name and click Import. A new set is created only after you confirm and does not become active by itself. Duplicates are skipped. The whole import, including the default rule and list references, is undone with one Ctrl+Z.

Before importing you see destinations, duplicates, invalid and disabled rules, and unavailable servers. The default rule changes only if you tick its separate checkbox. Broad Direct rules carry a warning. Rules cannot be imported through a `rosetun://` link.

List contents are never exported. List links are included only after you confirm the displayed hosts, since links can contain access keys. Without confirmation, list rules arrive disabled and ask for a list. File lists also arrive disabled and ask for the file. Import downloads nothing.

Program names are translated between Windows and Linux: `firefox.exe` becomes `firefox`, with Linux case kept. Paths, folders and path patterns from the other system stay disabled. Rule priorities and port conditions are preserved across export and import. A server is matched by exact name, subscription name and country. If there is no match or it is ambiguous, the rule gets Through VPN with a warning.

The exchange format does not depend on settings: `format: "rosetun-rules"`, `version: 1`, app version, source system, optional default rule, rules and referenced lists. Internal IDs, server addresses and ports, keys and passwords, list contents and hashes, and update times are left out. List references are zero-based numbers inside the document. Unknown fields and versions are rejected. Invalid individual rules are reported and skipped. Limits: 4 MiB and 10,000 rules or lists.

```
{
  "format": "rosetun-rules",
  "version": 1,
  "exported_by": "0.6.0",
  "system": "windows",
  "default_target": "proxy",
  "rules": [
    {"enabled": true, "matcher": {"domain": {"suffix": "example.com"}}, "target": "proxy"},
    {"enabled": true, "matcher": {"ip_cidr": "192.0.2.0/24"}, "target": "block"}
  ],
  "lists": []
}
```

CLI: `rosetun rule export [--selected-ids 1,2] [--with-list-urls] [FILE|-]`; `rosetun rule import [--replace] [--yes] FILE|-`. Export without a file name writes to standard output. Import prints a preview and asks before saving. `--yes` approves the rules and keeps the existing default rule; a separate question approves changing it. If the document comes from standard input, confirmation is read from the terminal. Treat a document with list links as a secret and review Direct rules before importing.
