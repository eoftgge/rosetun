# Windows installer

Requires Rust 1.99 or newer, Inno Setup 6.3 or newer, `cargo-about` 0.9.2 (`cargo install cargo-about --locked --version 0.9.2 --features cli`), and `curl.exe` (included with Windows 10 and newer).

CI also runs `cargo deny --locked check --warn unmaintained` (advisories, licenses, sources, duplicates; see `deny.toml`). To run it locally, install the same version: `cargo install cargo-deny --locked --version 0.20.2`.

From the repository root, run `./installer/windows/build.ps1` in PowerShell. The result is `target/installer/rosetun-<version>-setup.exe`; the build prints its path and SHA-256. The script checks the pinned sing-box version against the Rust engine and verifies the downloaded executable's SHA-256 before packaging it. A verified copy and its `LICENSE` are reused on subsequent builds. The version comes from `Cargo.toml`; a `-alpha.N` suffix appears only in textual version fields, not the numeric file version.

The default install folder is `C:\Program Files\Rosetun`. On a first install, you may select another safe folder on a local drive; upgrades reuse the previous folder without showing the folder page. The SYSTEM service and Xray run from this folder, and the service copies `sing-box.exe` from it, so a standard user must not be able to modify it or its parents. The installer checks the folder before copying anything, assigns Administrators ownership, and applies a non-inheriting DACL: SYSTEM and Administrators have full access, while Users can read and run the installed files. Service data remains readable only by SYSTEM and Administrators. An unsafe existing installation cannot be upgraded: uninstall it and reinstall in a safe folder.

The installer places these files in the chosen folder:

| Path | Purpose |
| --- | --- |
| `rosetun-gui.exe` | Desktop GUI and tray application |
| `rosetun-helper.exe` | Windows service and manual service management |
| `rosetun.exe` | Command-line client |
| `sing-box.exe` | Outbound worker for the protocols Xray does not handle; the service runs its own copy, see below |
| `xray.exe` | Outbound worker for the servers that go through Xray |
| `wintun.dll` | Wintun driver library the service loads for the tunnel adapter |
| `licenses/` | Rosetun, sing-box, Xray and prebuilt Wintun licenses, Wintun notices, sing-box source information, bundled font licenses, and Rust crate license notices |
| `data/` | Service data, created by the service and accessible only to administrators; its log is `data/logs/helper.log` |
| `data/engines/sing-box.exe` | Copy of `sing-box.exe` the service runs, refreshed at service start; only SYSTEM and Administrators can open it, so a standard account cannot start the engine with its WFP permit |

The installer registers the `rosetun://` link scheme for all users under `HKLM\Software\Classes\rosetun` (command `"{app}\rosetun-gui.exe" --open-url "%1"`); uninstall deletes the key.

The `Rosetun` service starts automatically and restarts after a failure. From an elevated PowerShell session, `& 'C:\Program Files\Rosetun\rosetun-helper.exe' --install-service` installs or updates it, and the same executable with `--uninstall-service` removes it. Use the chosen folder instead of `C:\Program Files\Rosetun` if necessary. Upgrades stop the GUI and service before replacing files; with the kill switch on, setup first runs the new helper with `--hold-for-upgrade`, which keeps the network closed until a connect or `rosetun open-network`. At service startup, an unsafe folder is logged as a warning, but the service continues.

The installer runs a temporary copy of the helper with `--verify-install-dir <path>` and `--secure-install-dir <path>` before installing files, then `--finalize-install-dir <path>` after copying and before starting the service. Finalization assigns safe ownership and permissions to newly copied files and rechecks the tree. Verification is read-only. It requires an absolute drive path below the volume root, a fixed local drive with persistent ACLs, and a location outside user profiles and the Windows directory. No existing path component may be a junction or symlink; existing parents must be owned by SYSTEM, Administrators or TrustedInstaller and must not grant standard users the right to modify, delete or rename them. A root ACL that merely permits creating folders is acceptable. The target must be empty or contain an earlier Rosetun helper. An earlier installation's folder and its contents must have trusted owners and no standard-user write rights. A past writable ACL can leave usable handles even after it is repaired; if a previous installation was ever writable by another account, avoid its binaries and an in-place upgrade. Disable the affected service with trusted administrative tools before rebooting, then reinstall into a new protected folder. The secure command atomically creates missing folders with protected ACLs, replaces an existing empty target with a freshly protected directory so old writable handles cannot survive at the installation path, and resets safe old contents to inherited permissions. A post-copy finalization error prevents service startup and returns a nonzero setup exit code, but files already copied are not rolled back; uninstall and reinstall in that case. A failure of `--install-service` likewise returns a nonzero setup exit code, and the installer does not start Rosetun.

Only `DELETE` on the volume root is ignored: the root itself cannot be renamed or deleted. `FILE_DELETE_CHILD`, `WRITE_DAC` and all other dangerous rights on the root still cause a rejection; for example, a root granting `Everyone:(OI)(CI)(F)` (`Все:(OI)(CI)(F)` on Russian Windows) is unsafe.

On failure, install-directory helper commands print `path=<offending folder>` followed by a one-line reason to stdout. The verifier returns:

| Exit code | Meaning |
| --- | --- |
| `0` | Safe to install |
| `2` | Invalid, relative, UNC, or volume-root path |
| `3` | Not a local fixed drive |
| `4` | No persistent filesystem ACLs |
| `5` | Inside the profiles or Windows directory |
| `6` | Reparse point in the path or previous installation contents |
| `7` | Untrusted owner of a parent, installation, or existing content |
| `8` | A parent, installation, or existing content is writable by standard users |
| `9` | Occupied folder without an earlier Rosetun installation |
| `10` | Inspection or security operation failed |

`--secure-install-dir` and `--finalize-install-dir` return `0` on success or a nonzero verification/operation code. A silent install, including `/VERYSILENT /DIR=C:\Example\Rosetun`, runs the same checks and fails with a nonzero setup exit code on an unsafe directory. Uninstall removes the service and installation tree, including `{app}\data`. In interactive removal an unchecked-by-default option can additionally delete settings, subscriptions and rules in the displayed `{userappdata}\Rosetun` folder of the account running the elevated uninstaller. Other accounts' data stays; `/SILENT` and `/VERYSILENT` never delete user data.

The installer is not signed yet, so SmartScreen may warn when it starts: choose **More info** → **Run anyway**. Test installation, upgrades, connectivity and removal on a clean VM snapshot, without the matrix test rig.

## Bundled Wintun license and version updates

The official sing-box 1.14.3 executable embeds the prebuilt Wintun 0.14.1 DLL for its architecture. After verifying either the cached or downloaded sing-box executable, the build scans its bytes for `MZ` and hashes the DLL's exact length at each eligible offset. Packaging stops unless a candidate matches the pin:

| Architecture | Length | SHA-256 |
| --- | --- | --- |
| x64 | 427552 | `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE` |
| ARM64 | 222488 | `F7BA89005544BE9D85231A9E0D5F23B2D15B3311667E2DAD0DEBD344918A3F80` |

The matching bytes are written to `wintun.dll`, which the installer places beside the service. The sing-box executable remains unchanged.

The installer includes `licenses/wintun.txt` and the unchanged `licenses/wintun-prebuilt-binaries-license.txt`. The latter comes from [the upstream 0.14.1 tag](https://git.zx2c4.com/wintun/plain/prebuilt-binaries-license.txt?h=0.14.1), with SHA-256 `9aaf948856ce8845a762121306039ef09d0eeb4d9e4f4c355647d4081e818087`.

When updating sing-box, also review its embedded Wintun version. Download the matching official `wintun-<version>.zip` from `https://www.wintun.net/builds/`, verify the byte length and SHA-256 of `bin/amd64/wintun.dll` and `bin/arm64/wintun.dll`, and compare the archive's license with the unchanged license from that upstream tag. Stop on any mismatch; do not bypass the guard. Update `$wintunVersion`, `$wintunDllLength` and `$wintunDllHash` beside the sing-box pin in `installer/windows/build.ps1`, the vendored license if it changed, and the version/hash documentation here. Review the public license notices and release-note template as well. Verify that the official sing-box executable passes the embedded-DLL guard before releasing.

## Xray configuration checks

After updating Xray, check the actual rendered configurations with the verified
binary before packaging. Set `ROSETUN_TEST_XRAY` to its absolute path, or place it
in `target/installer/xray/`, then run:

```sh
cargo test -q -p rosetun-engines --locked --test xray_check -- --ignored
```

This runs `xray run -test` for session and probe configurations, including
REALITY/Vision, TLS, XHTTP, fragmentation and multiple outbounds. It checks the
exact pinned version and configuration syntax without starting listeners or
connecting to servers. A missing binary fails this explicit check. The owner
still runs the Windows and Linux VM matrices before release.

## Debian package

`installer/linux/build-deb.sh` builds `rosetun_<version>_amd64.deb` on Debian 12 as an ordinary user, with Rust 1.99.1 from rustup. The release workflow pins the Debian image by digest and installs the C linker, `binutils`, Python 3, `dpkg-dev`, `curl`, `unzip` and the Wayland, xkbcommon, X11 and GL/EGL development libraries. Debian 12 has glibc 2.36 and LTS through June 2028. `--release` installs pinned `cargo-about` 0.9.2. The package and Arch archive share the exact same payload; no second compilation or Debian 13 packaging job is needed. Keep `CARGO_TARGET_DIR` on a Linux filesystem: a Windows drive under WSL keeps no file modes, and the script refuses it. The result is `<target>/deb/rosetun_<version>_amd64.deb`; the script prints its SHA-256.

The sing-box and Xray archives are pinned by version and SHA-256 at the top of the script, and the build stops when a version differs from `SUPPORTED_SING_BOX_VERSION` or `SUPPORTED_XRAY_VERSION`. Update them together with `installer/windows/build.ps1`. Two builds of one commit in the same folder give the same bytes: `SOURCE_DATE_EPOCH` is the commit's time unless it is set.

The ABI gate (`python3 installer/linux/check-abi.py <binaries...>`) prints each executable's maximum required GLIBC, GLIBCXX, CXXABI and GCC symbol version and rejects anything newer than Debian 12. Linked dependencies come from `dpkg-shlibdeps` in that same base, including their symbol-derived minimum versions. GUI libraries opened with `dlopen` have conservative Debian 12 version floors. Release CI rebuilds from clean release outputs and compares the two `.deb` SHA-256 values, then resolves the resulting package's dependencies in Debian 13 and Ubuntu 24.04 (including their package naming after the t64 transition). Run the parser regression checks with `python3 -m unittest discover -s installer/linux -p 'test_*.py'`.

The local Linux stand deliberately remains a **Debian 13 build and runtime check**, not evidence of compatibility with older glibc. Its `--stand-debian13` packaging option is refused with `--release`. To reproduce portable releases locally, use the pinned Debian 12 container and build-tool setup in `.github/workflows/release.yml` with Docker or Podman, then build as an ordinary user. Without a container engine in WSL, use release CI; Debian 13 stand packages are not portable release assets.

The file lists in `packaging/linux` go into the package as they are. `packaging/linux/icons` is rendered from the rose: after changing the icon, run `cargo test -p rosetun-gui write_linux_icons -- --ignored`.

## macOS packages (experimental)

`installer/macos/build-pkg.sh --arch arm64` builds the Apple Silicon package on macOS. Use `--arch x86_64` for Intel. Build as an ordinary user with Rust 1.99.1 and the corresponding Rust target installed. Both packages require macOS 14 or later. Output goes to `target/macos/rosetun-<version>-macos-<arch>-experimental.pkg`.

Pass `--release` to install the pinned `cargo-about` 0.9.2 when missing. The script verifies the pinned engine versions and archive SHA-256 digests for the selected architecture. It stages `Rosetun.app` with its bundled licenses, `/usr/local/bin/rosetun`, the helper, engines and uninstaller in `/usr/local/libexec/rosetun`, and `/Library/LaunchDaemons/io.github.eoftgge.rosetun.helper.plist`.

When `APPLE_DEVELOPER_ID_APP` and `APPLE_DEVELOPER_ID_INSTALLER` are set, `build-pkg.sh` signs all Mach-O binaries and `Rosetun.app` inside-out with `codesign --force --options runtime --timestamp`, signs the `.pkg` with `productbuild --sign ... --timestamp`, and submits it to Apple's Notary Service (`xcrun notarytool submit --wait`), staples the ticket (`xcrun stapler staple`), and verifies the package with `spctl --assess --type install`. Provide notarization credentials via `APPLE_NOTARY_KEYCHAIN_PROFILE`, or `APPLE_API_KEY_PATH` + `APPLE_API_KEY_ID` + `APPLE_API_ISSUER_ID`, or `APPLE_ID` + `APPLE_APP_PASSWORD` + `APPLE_TEAM_ID`. For local or unsigned builds without Developer ID identities, pass `--allow-unsigned`.

In `.github/workflows/release.yml`, configure the `MACOS_APP_CERT_P12`, `MACOS_APP_CERT_PASSWORD`, `MACOS_INSTALLER_CERT_P12`, `MACOS_INSTALLER_CERT_PASSWORD`, `APPLE_DEVELOPER_ID_APP`, `APPLE_DEVELOPER_ID_INSTALLER`, and App Store Connect API (`APPLE_API_KEY_P8`, `APPLE_API_KEY_ID`, `APPLE_API_ISSUER_ID`) or Apple ID (`APPLE_ID`, `APPLE_APP_PASSWORD`, `APPLE_TEAM_ID`) secrets to enable Developer ID signing and notarization. When those secrets are absent, the workflow builds unsigned experimental packages for both architectures.

## Releases

Development takes place on `dev`. The default branch, `master`, tracks stable releases. CI runs on both branches. A signed `v<version>` tag matching `Cargo.toml` starts the release workflow. Tag a stable release on `master` or a prerelease of a newer version on `dev`. The workflow creates a draft with the Windows installer, Debian package, Linux archive, experimental Apple Silicon and Intel packages for macOS, engine sources, checksums and bilingual release notes. It attests build provenance for the installer, packages and archive. Debian prerelease filenames use `-` where the package's internal version uses `~`.

For a stable release, set the version in `Cargo.toml` and refresh `Cargo.lock` on `dev`. Use **Actions → Release → Run workflow** on `dev` for a trial build. Check the uploaded assets, rendered notes and checksums, then fast-forward `master` and tag the release commit.

```sh
# Trial: Actions → Release → Run workflow on dev
git switch master
git merge --ff-only dev
git tag -s vX.Y.Z -m "Rosetun X.Y.Z"
git push origin master vX.Y.Z
```

After the draft is ready, sign its `SHA256SUMS.txt` locally and upload the signature before publishing. [Release signing](../tools/release/README.md)

Run `./installer/windows/build.ps1 -Release` to build the Windows installer, verify the engine source archives and render the Windows and engine fields in [release-notes.md](release-notes.md). The release workflow fills in the Debian package, Linux archive and both macOS package fields after those assets are built. The SHA-256 pins for engine sources in `installer/windows/build.ps1` need to match their versions. To ship a fix after release, use a new version and tag.
