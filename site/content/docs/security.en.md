+++
title = "Security model"
weight = 10

[extra]
group = "Protection and privacy"
+++

This page says what Rosetun protects, what counts as a vulnerability and what does not. To report one privately: [Security → Report a vulnerability](https://github.com/eoftgge/rosetun/security/advisories/new). [SECURITY.md](https://github.com/eoftgge/rosetun/blob/master/SECURITY.md) says which versions get fixes and how reports are handled. How the protection works: [How it works](../how-it-works/). What stays closed at each moment: [Protection guarantees](../guarantees/).

## What to report {#what-to-report}

**On both systems:**

- **Traffic outside the tunnel:** a way around the kill switch, the DNS lock or Lockdown, including from another account on the same computer while connected. Name the moment and the mode, as in the table of [Protection guarantees](../guarantees/), in a cell where the network should be closed.
- **Leaks:** subscription links, credentials, server addresses or visited sites in logs, in **Collect report**, in notifications or in the interface where they should be hidden.
- **Rule exchange:** an import that changes a rule set before confirmation, or an export that includes list URLs without consent.
- **Subscription updates:** a direct request after a VPN request fails, with **Update subscriptions through VPN** on. Include the connection mode and whether Rosetun showed an active connection. [Subscription updates](../subscriptions/#updates)
- **Input from outside:** a `rosetun://` link that adds or downloads anything before you confirm it; a subscription or list that makes Rosetun write outside its folders or run anything; an update offer that points anywhere but this repository's releases; a program icon read from a network path.

**On Windows:**

- **The SYSTEM service and its named pipe:** a standard account controlling another account's tunnel, changing Lockdown without administrator rights, or a program posing as the service to the app or the `rosetun` command.
- **The installation:** ways for a standard account to change the installation folder or its ancestors, `data` or `data\engines`, and so replace or start a program the service runs.
- **The proxy mode's filters:** with **Access from the local network** on, a device outside this computer's own networks reaching the proxy, or the proxy reachable after the session ended.
- **The update's hold:** traffic leaving while the installer holds the network closed.

**On Linux:**

- **The service's socket and the group `rosetun`** (`/run/rosetun/helper.sock`, mode 0660): an account outside the group reaching the service, a member controlling another account's tunnel or changing Lockdown without root, or a program posing as the service, which the client checks runs as root.
- **polkit:** the action `io.github.eoftgge.rosetun.lockdown` running anything but `/usr/lib/rosetun/rosetun`, or running without an administrator's password; the rule for `rosetun-engine` giving more than the DNS settings of a link in systemd-resolved.
- **The account `rosetun-engine`:** a session outbound worker getting any Linux capabilities (must be an empty set; only `CAP_NET_RAW` is permitted for isolated server URL-test probes), another group, or a way into the service; the service running an engine from a file that is not root's. Any engine receiving `CAP_NET_ADMIN`, `CAP_SYS_PTRACE` or `CAP_DAC_READ_SEARCH` is a vulnerability.
- **The nftables table `inet rosetun`:** an account without root changing it, or a change the service does not notice or put back; a program outside the engines' cgroup getting the engines' permit, or outside the app's and the command's scopes getting theirs under Lockdown.
- **`/var/lib/rosetun`:** the folder, Lockdown's record or the lists readable or writable without root; a damaged record that leaves the network open.
- **The `.deb` package:** a maintainer script that opens the network during an upgrade, removes the way out before Lockdown is gone, or leaves a file others can write; an upgrade marker in `/run/rosetun` that an ordinary account can set.
- **`rosetun://` links through the socket** in `$XDG_RUNTIME_DIR`: another account delivering a link to your Rosetun, or the `.desktop` handler running anything but `rosetun-gui --open-url`.

**On macOS (experimental builds):**

- **The service socket** (`/private/var/run/rosetun/helper.sock`, `root:staff`, mode 0660): one account controlling another account's tunnel, or a program posing as the service (the client verifies the service runs as `root`).
- **Installation and engine verification:** `/usr/local/libexec/rosetun` or installed engines writable without `root`, or the service launching an engine that fails ownership and permission verification.
- **`/Library/Application Support/Rosetun`:** the folder, Lockdown's record, `pf-anchor.conf` or lists readable or writable without `root`; a damaged Lockdown record leaving the network open.
- **The `pf` anchor `io.github.eoftgge.rosetun` and Lockdown `LaunchDaemon`:** traffic from a non-`root` process leaving outside the tunnel under kill switch or Lockdown, or `io.github.eoftgge.rosetun.lockdown` failing to enable `pf` at boot (see [macOS support](../macos/)).

In your message, give the Rosetun version, system, connection mode, protection settings and steps to reproduce. **Collect report** (Settings → Service and log) makes a redacted report. Review it before attaching and leave out subscription links, server links, credentials and raw logs.

## Out of scope {#out-of-scope}

- Malware already running under your account or as administrator. Lockdown stops accidental leaks, not a program you run yourself (see [How it works](../how-it-works/)).
- An administrator or root changing Rosetun, its service or its firewall rules.
- What your VPN server or subscription provider can see by design: the traffic the server carries, and your real IP address when Rosetun updates a subscription without a connection or uses an ordinary direct path with VPN updates switched off. See [Updates through VPN](../subscriptions/#updates).
- Bugs in sing-box, Xray or Wintun themselves: report them to those projects. If the hole comes from how Rosetun runs them, report it to us. 0.4 fixed one such case: while connected, sing-box's own firewall permit let any account start Rosetun's `sing-box.exe` and get around the tunnel.

## A folder that was ever writable {#writable-folder}

Install-folder checks look at current ownership and ACLs. They cannot see handles opened while the folder or a file was writable: changing the ACL does not revoke them. If an untrusted account could ever write to an installation, do not run its binaries and do not treat an in-place upgrade as a repair. Disable the service with trusted administrative tools, reboot to clear old handles, then reinstall into a fresh protected folder.

To check that a download is the file Rosetun published, see [Verify the download](../install/#verify-the-download).
