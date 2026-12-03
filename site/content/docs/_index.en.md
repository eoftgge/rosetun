+++
title = "Documentation"
sort_by = "weight"
template = "docs.html"
page_template = "doc.html"

[extra]
toc_labels = { "history" = "History" }
+++

## New in 0.9 {#new-in-09}

- **Soft Native TUN reconnect and main-screen action:** a **Reconnect** action is now right inside the server bar. In Native TUN mode it restarts only the proxy workers, applies protection updates (including Kill switch) live and closes only proxied flows, leaving `Direct` connections (such as games and local apps) alive. [Connection and protection](../docs/protection/)
- **Selective TCP reset on Live Apply and faster DNS:** updating rules live now closes only active TCP connections whose route changed, while orphaned flows after a TUN restart receive a synthetic `TCP RST`. The built-in DoH resolver adds RFC 8767 Serve-Stale with background prefetch and forwards known domain names to proxy exits for optimal CDN routing.
- **Data-plane performance and traffic accounting:** separate **VPN** and **Direct** traffic counters with even 1-second sampling; zero-copy `UdpFastPath` and Linux `IFF_MULTI_QUEUE` TUN support; preserved Native TUN permits when toggling Lockdown.
- **10 colour themes and refreshed UI:** 10 WCAG-verified themes (8 dark and 2 light, including **Rose Garden**, **Rosé Pine / Dawn**, **Catppuccin Mocha**, **Tokyo Night**, **Kanagawa**, **Everforest**, **Pure Black** and **One Light**), a rebalanced connection screen with a 2×2 metrics grid, clean header and refined rose button, configurable list auto-update interval (6 h – 7 d) and a unified pending-apply bar. [Everyday use](../docs/everyday/)

## Documentation history {#history}

- [0.8.0 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.8.0)
- [0.7.0 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.7.0)
- [0.6.0 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.6.0)
- [0.5.1 release notes](https://github.com/eoftgge/rosetun/releases/tag/v0.5.1)
- [0.4 reference (Windows)](https://github.com/eoftgge/rosetun/blob/v0.4.0/README.md)
