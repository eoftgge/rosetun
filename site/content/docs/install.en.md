+++
title = "Install"
weight = 1

[extra]
group = "Getting started"
toc_labels = { "debian-13" = "Debian 13", "macos" = "macOS" }
+++

{%- set r = load_data(path="data/release.json", required=false) -%}
## Requirements {#requirements}

**Windows:** Windows 11 (x64 or ARM64). Windows 10 works on one tester's computer; failure tests have not run there.

**Linux:** amd64 or arm64 with systemd, nftables and cgroup v2. Tested on Debian 13. With polkit (`pkexec`, `polkitd`) you can change Lockdown in the app; without it use `sudo rosetun policy lockdown on` or `sudo rosetun policy lockdown off`.

**macOS · experimental builds:** macOS 14 Sonoma or later on Apple Silicon (`arm64`) or Intel (`x86_64`). Kill switch and Lockdown work through `pf` and a boot-time `LaunchDaemon`.

**Graphics for the desktop app.** The window requires Direct3D 12 on Windows, Vulkan on Linux or Metal on macOS. On Linux, install both the Vulkan loader and a compatible driver. The `.deb` package lists the loader as a dependency. The CLI and helper can run without a graphical desktop.

## Windows {#windows}

Download `{{ r?.installer or "rosetun-<version>-setup.exe" }}` from [Releases]({{ r?.download_url or "https://github.com/eoftgge/rosetun/releases" }}). The installer is not code-signed yet. If SmartScreen says "Windows protected your PC", select **More info**, then **Run anyway**. [Code signing policy](https://github.com/eoftgge/rosetun/blob/master/CODE_SIGNING_POLICY.md).

You can choose the install folder, but not inside a user profile or anywhere standard users can change: the service runs as SYSTEM. Uninstalling keeps your settings in `%APPDATA%\Rosetun`. If you want, the uninstaller deletes the settings, subscriptions and rules too.

**Update:** run the new installer over the old version. With the kill switch on, the network stays closed during the update and the app starts and connects by itself. If it cannot, the connection screen has **Connect** and **Open network** (`rosetun policy open` does the same). Lockdown stays on.

On Windows (`.exe`), Debian/Ubuntu (`.deb`) and macOS (`.pkg`), the new-version notice offers **Download**. The app downloads the installer, verifies its `minisign` signature and SHA-256, and the button becomes **Install and restart**. Installing needs administrator rights (UAC, `pkexec` or `osascript`). There are also **Release page** and **Skip this version**. On Arch Linux and archive builds, update by hand.

{% if not r?.deb_url %}

No Debian package is available in this release. See GitHub Releases.

{% endif %}

## Debian / Ubuntu / Linux Mint {#debian-13}

**Distributions (amd64, glibc 2.36 or newer):** Debian 13 is covered by the system test matrices. The same `.deb` should work on Ubuntu 24.04+, Linux Mint 22+ and other Debian/Ubuntu derivatives with the same or newer glibc, systemd, nftables and polkit. Ubuntu has not been checked by hand yet.

Systems without systemd, and Flatpak, Snap and AppImage packages, are unsupported: Rosetun needs a system service with access to the firewall and the TUN device.

{% if r?.deb_url %}

Download `{{ r?.deb or "rosetun_<version>_amd64.deb" }}` from [Releases]({{ r?.deb_url or "https://github.com/eoftgge/rosetun/releases" }}), [verify it](../install/#verify-the-download), install it and add yourself to the group that may reach the service:

```
sudo apt install ./{{ r?.deb or "rosetun_<version>_amd64.deb" }}
sudo usermod -aG rosetun "$USER"
```

{% endif %}

Then **restart the computer**. Logging out is not enough: the systemd user manager can outlive it and pass old groups to the programs it starts. If you skipped the second command, the window offers the same with **Add me**.

**Update:** install the new package the same way. With the kill switch on, the network stays closed during the update: an open window restarts and connects by itself. Without a window, `rosetun status` says `network: held closed`, `rosetun connect` connects and `rosetun policy open` opens the network. Lockdown stays on.

**Remove:** `sudo apt remove rosetun` takes Lockdown off first. If that fails, the removal stops and Rosetun stays, so you can still open the network.

**Purge:** `sudo apt purge rosetun` also removes the lists and state in `/var/lib/rosetun`. Your settings and autostart in `~/.config/rosetun` and the `rosetun` group stay.

## Arch Linux {#arch-linux}

The `rosetun-bin` recipe is in the Rosetun repository. Review the recipe for your release before building.

```
git clone --branch v{{ r?.version or "VERSION" }} https://github.com/eoftgge/rosetun.git
cd rosetun
bash tools/arch/update-pkgbuild.sh v{{ r?.version or "VERSION" }}
cd packaging/arch
makepkg -si
sudo systemctl enable --now rosetun-helper rosetun-lockdown
sudo usermod -aG rosetun "$USER"
sudo reboot
```

The package installs the release files with matching sing-box and Xray builds.

### System DNS in TUN mode {#arch-dns}

Enable `systemd-resolved` so Rosetun can register the tunnel’s DNS server in the system.

```sh
sudo systemctl enable --now systemd-resolved.service
```

If Rosetun is already connected, reconnect. Then check the DNS servers on the tunnel interface and try a system lookup.

```sh
resolvectl status rosetun0
timeout 5s getent ahosts example.org
```

The tunnel’s DNS should appear under **DNS Servers**. If it does but the lookup still fails, check that the system uses `systemd-resolved`: `/etc/resolv.conf` should be a symlink to `/run/systemd/resolve/stub-resolv.conf`. [systemd-resolved manual](https://man.archlinux.org/man/systemd-resolved.service.8.en)

**Update:** update the package, then run `sudo rosetun-helper --restart-for-upgrade`. A plain `systemctl restart` opens the network when the kill switch is on; this command keeps it closed until you reconnect or run `rosetun policy open`. You enable the services; the package never does.

**Remove:** `sudo pacman -R rosetun-bin`. A hook takes Lockdown off before deleting files and stops the removal if that fails. To get out first: `sudo rosetun policy reset`. Settings and the group stay.

**Testing.** The GUI has been checked by hand on Arch. The automated Linux matrices cover Debian 13.

## macOS · experimental builds {#macos}

Kill switch and Lockdown work through `pf` (`io.github.eoftgge.rosetun` anchor) and a boot-time `LaunchDaemon`. More in [macOS support](../macos/).

{% if r?.macos_url or r?.macos_x86_64_url %}

Download the package for your processor, [verify it](../install/#verify-the-download) and open the `.pkg`. Or install it from Terminal with the command below.

{% if r?.macos_url %}

**Apple Silicon (`arm64`).** [Download `{{ r.macos }}`]({{ r.macos_url }}).

```
sudo installer -pkg ./{{ r.macos }} -target /
```

{% endif %}

{% if r?.macos_x86_64_url %}

**Intel (`x86_64`).** [Download `{{ r.macos_x86_64 }}`]({{ r.macos_x86_64_url }}).

```
sudo installer -pkg ./{{ r.macos_x86_64 }} -target /
```

{% endif %}

{% else %}

No experimental macOS package is available in this stable release. See [GitHub Releases](https://github.com/eoftgge/rosetun/releases).

{% endif %}

The installer puts `/Applications/Rosetun.app`, `/usr/local/bin/rosetun`, the helper and engines in `/usr/local/libexec/rosetun` (owned by `root:wheel`), and starts the `launchd` service (`/Library/LaunchDaemons/io.github.eoftgge.rosetun.helper.plist`). Settings live in `~/.config/rosetun`.

If the `.pkg` is not signed with an Apple Developer ID, Gatekeeper may refuse a double-click. Verify the checksum and attestation below, then open it from the context menu (**Open**) or install it with `sudo installer`.

**Update:** run the new `.pkg` over the installed one. The installer stops the service, replaces the files and starts it again. Settings in `~/.config/rosetun` are kept.

**Remove:** run in Terminal:

```
sudo /usr/local/libexec/rosetun/uninstall.sh
```

The script stops the `launchd` service and removes `Rosetun.app`, the CLI, helper, engines, socket, `/private/var/log/rosetun-helper.log` and the `pkgutil` receipt. Settings in `~/.config/rosetun` stay. With `--purge` it also removes helper state and lists in `/Library/Application Support/Rosetun`.

## Updating to 1.0 {#update}

First copy your settings folder: `%APPDATA%\Rosetun` on Windows, `~/.config/rosetun` on Linux and macOS. The copy contains your subscription URLs, so keep it private.

Update as described above for your system. Update the desktop app, CLI and helper together.

**From 0.10.** On the first save, Rosetun converts the settings from format 16 to **format 17** and keeps the old file beside it as `config.v16.json`. Favorite servers move into the settings too, and their old file becomes `favorites.v16.json`. The service program is now called `rosetun-helper` (`rosetun-helper.exe` on Windows). If your firewall or antivirus has an exception for `rosetun-helper-privileged`, update it.

**From 0.9.** On the first save, Rosetun converts the settings from format 15 to **format 17** and keeps the old file beside it as `config.v15.json`. If you upgrade directly from 0.8, look for `config.v14.json`: the backup name follows the original file format.

## Going back to an earlier version {#rollback}

1. Disconnect to restore your system proxy settings.
2. Uninstall 1.0, keeping your settings. On Debian use `apt remove`: `apt purge` would delete data.
3. Earlier versions cannot open format 17: restore your old `config.json` from the backup, or copy `config.v16.json` (for 0.10) or `config.v15.json` (for 0.9) to `config.json`. To get favorites back in 0.10, rename `favorites.v16.json` to `favorites.json`. Keep the format 17 file separately if you want your newer changes.
4. Install the earlier version.

## Verify the download {#verify-the-download}

`SHA256SUMS.txt` in each release lists the installers and packages. For releases built from a tag, GitHub also has a provenance attestation. It says which workflow built the file and is not a code signature.

From 0.7, `SHA256SUMS.txt` is signed with the release key. Download `SHA256SUMS.txt` and `SHA256SUMS.txt.minisig` from the release page and check the signature with [minisign](https://jedisct1.github.io/minisign/):

```
minisign -Vm SHA256SUMS.txt -P RWSDO2nJ1GqGnPiNy6v88Pz2L8A8Ru/1XSux4rHWdO9FIcLudiCYltbQ
```

The same public key is in the repository: [`minisign.pub`](https://github.com/eoftgge/rosetun/blob/master/crates/rosetun-core/keys/minisign.pub). Releases before 0.7 are not signed.

Windows:

```
Get-FileHash .\{{ r?.installer or "rosetun-<version>-setup.exe" }} -Algorithm SHA256
gh attestation verify .\{{ r?.installer or "rosetun-<version>-setup.exe" }} --repo eoftgge/rosetun
```

{% if r?.deb_url %}

Debian:

```
sha256sum --check --ignore-missing SHA256SUMS.txt
gh attestation verify {{ r?.deb or "rosetun_<version>_amd64.deb" }} --repo eoftgge/rosetun
```

{% endif %}

{% if r?.macos_url %}

macOS (Apple Silicon):

```
shasum -a 256 {{ r.macos }}
gh attestation verify {{ r.macos }} --repo eoftgge/rosetun
```

{% endif %}

{% if r?.macos_x86_64_url %}

macOS (Intel):

```
shasum -a 256 {{ r.macos_x86_64 }}
gh attestation verify {{ r.macos_x86_64 }} --repo eoftgge/rosetun
```

{% endif %}
