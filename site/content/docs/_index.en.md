+++
title = "Documentation"
sort_by = "weight"
template = "docs.html"
page_template = "doc.html"

[extra]
toc_labels = { "history" = "History" }
+++

## New in 0.10 {#new-in-010}

- [More rule conditions and traffic priority](../docs/rules/#priority): regular expressions, entire program folders, destination ports (`tcp:`, `udp:`, `port:`) and **High / Normal / Low** traffic priority.
- Choose a [first hop for a manual proxy](../docs/subscriptions/). Rosetun uses it for both the tunnel and server checks.
- On Windows, allow [incoming TCP connections](../docs/protection/#server-ports) while Lockdown is on.
- On Windows, allow [supported virtual networks](../docs/protection/#virtual-networks) to use the active TUN connection under Lockdown. This feature is experimental.
- [Configure Rosetun from the command line](../docs/everyday/#cli) and read the connection status as JSON. If a script needs the previous reconnect behaviour, use `rosetun reconnect --current`.
- [Upgrading from 0.9](../docs/install/#update) changes the settings format. Back up your settings first.

## New in 0.9 {#new-in-09}

- **Reconnect** button on the connection screen. Direct connections stay up. [Connection and protection](../docs/protection/)
- When rules change live, only connections with a new route are closed.
- VPN and direct traffic are counted separately.
- Ten colour themes. [Everyday use](../docs/everyday/)
- List auto-update interval is configurable: 6 hours to 7 days.

## Documentation history {#history}

- [0.9.0 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.9.0)
- [0.8.0 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.8.0)
- [0.7.0 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.7.0)
- [0.6.0 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.6.0)
- [0.5.1 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.5.1)
- [0.4 reference (Windows)](https://github.com/eoftgge/rosetun/blob/v0.4.0/README.md)
