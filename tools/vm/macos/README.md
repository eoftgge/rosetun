# Sonoma QEMU checks

Use a dedicated guest and an isolated host account. Both suites change the
guest firewall and can install software as root. The default runner discards
the overlay. With `--connect-running`, changes persist in the existing guest.
The guest still uses QEMU user networking. The SOCKS policy only limits the
test proxy and does not confine other guest traffic.

## Stand configuration

Start with the [stand example](../matrix/configs/stand.example.toml).
Existing stands need these settings in `[macos]`.

- Set `known_hosts` to an absolute path to a dedicated OpenSSH host key file.
  Verify the guest public host key through the trusted image console. For the
  default port use a line of the form `[127.0.0.1]:2222 ssh-ed25519 <public-key>`.
  Update the file after independently verifying any replacement image.
  The runner ignores SSH configuration files. Set `ssh_key` explicitly if
  the login key is outside the default locations.
- Set `control_ip` to a public IPv4 address serving HTTP on port 80 that the
  lab is authorized to contact. Each suite checks connectivity before and
  after blocking. An unavailable control returns exit code 2. A successful
  run only covers the tested connection and timing.
- For `macos-tunnel`, set `doh_ip` to the numeric public address of the
  configured DoH resolver. The proxy only forwards TCP to this address on
  port 443. It answers the synthetic HTTP sentinel locally.

The guest account needs noninteractive sudo for the checks. The runner
stages scripts and optional packages in a private root-owned directory under
`/private/var/tmp` that survives the PF reboot. If SSH is lost during cleanup
on a persistent guest, inspect the remaining run directory before reuse.

Use `--dry-run` to validate the configuration without contacting the guest.
It cannot verify the actual SSH host key or the availability of the control.
