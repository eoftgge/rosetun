//! Linux system DNS integration and ownership-aware `/etc/resolv.conf` management.
//!
//! Linux applications resolve names through two distinct paths:
//! 1. **System NSS (`getaddrinfo` / `nsswitch.conf`)** — talks directly to
//!    `systemd-resolved` over D-Bus/varlink when `resolve` is configured.
//! 2. **Direct `/etc/resolv.conf` readers** (e.g. c-ares / Steam, pure-Go
//!    resolvers, static musl binaries, `dig`) — read `/etc/resolv.conf` and
//!    send UDP/TCP port 53 queries directly to the listed `nameserver`s.
//!
//! When `systemd-resolved` is active in `foreign` mode (common on Arch Linux
//! with NetworkManager managing `/etc/resolv.conf`), registering the tunnel DNS
//! on `rosetun0` via `SetLinkDNS` fixes NSS but leaves `/etc/resolv.conf`
//! pointing at the LAN router (e.g. `192.168.0.1`), which is blocked by the
//! kill switch / DNS lock.
//!
//! This module detects both the `systemd-resolved` mode and `/etc/resolv.conf`
//! ownership, registers `systemd-resolved` per-link DNS when available, and
//! transactionally manages `/etc/resolv.conf` (with an atomic backup in
//! `/var/lib/rosetun/resolv.conf.backup.json` and ownership-aware rollback)
//! whenever `/etc/resolv.conf` does not already route through the tunnel.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rosetun_config::digest_hex;
use serde::{Deserialize, Serialize};
use zbus::blocking::{Connection, connection::Builder, fdo::DBusProxy};
use zbus::fdo::Error;
use zbus::zvariant::OwnedValue;

const RESOLVED: &str = "org.freedesktop.resolve1";
const BUS_TIMEOUT: Duration = Duration::from_millis(500);
const INSTALL_BUS_TIMEOUT: Duration = Duration::from_secs(2);

const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
const RESOLV_BACKUP_PATH: &str = "/var/lib/rosetun/resolv.conf.backup.json";
const SYSTEMD_STUB_PATH: &str = "/run/systemd/resolve/stub-resolv.conf";
const SYSTEMD_UPLINK_PATH: &str = "/run/systemd/resolve/resolv.conf";

const MANAGED_HEADER: &str = "# Managed by Rosetun — restored automatically on disconnect";
const RESOLVED_STUB_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53));
const RESOLVED_PROXY_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 54));

/// Effective `ResolvConfMode` reported by `org.freedesktop.resolve1.Manager`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResolvedMode {
    Stub,
    Uplink,
    Static,
    Foreign,
    Missing,
    Other,
}

impl ResolvedMode {
    fn parse(raw: &str) -> Self {
        match raw.trim() {
            "stub" => Self::Stub,
            "uplink" => Self::Uplink,
            "static" => Self::Static,
            "foreign" => Self::Foreign,
            "missing" => Self::Missing,
            _ => Self::Other,
        }
    }
}

/// Ownership classification of `/etc/resolv.conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResolvConfOwnership {
    /// Symlinked to `systemd-resolved`'s stub file and pointing at `127.0.0.53`.
    SystemdStub,
    /// Symlinked to `systemd-resolved`'s uplink file (`/run/systemd/resolve/resolv.conf`).
    SystemdUplink,
    /// Currently holds Rosetun's temporary managed `/etc/resolv.conf`.
    RosetunManaged,
    /// Managed by NetworkManager, dhcpcd, static file, or missing — does not
    /// follow `systemd-resolved`'s per-link routing automatically.
    Foreign,
}

/// Filesystem paths used by the `/etc/resolv.conf` transaction manager.
/// Parameterized so unit tests run completely isolated in temporary directories.
#[derive(Debug, Clone)]
pub(super) struct ResolvPaths {
    pub(super) resolv_conf: PathBuf,
    pub(super) backup: PathBuf,
}

impl Default for ResolvPaths {
    fn default() -> Self {
        Self {
            resolv_conf: PathBuf::from(RESOLV_CONF_PATH),
            backup: PathBuf::from(RESOLV_BACKUP_PATH),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum BackupOriginal {
    Symlink { target: PathBuf },
    File { bytes_b64: String, mode: u32 },
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ResolvConfBackup {
    original: BackupOriginal,
    managed_sha256: String,
}

/// Snapshot of `systemd-resolved` state over D-Bus (read without starting the service).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ResolvedStatus {
    pub(super) active: bool,
    pub(super) mode: Option<ResolvedMode>,
    pub(super) link_registered: bool,
}

/// Combined health of both NSS (`systemd-resolved`) and direct (`/etc/resolv.conf`) paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SystemDnsHealth {
    /// Both active resolver paths route through the tunnel.
    Healthy,
    /// At least one resolver path is not routed through the tunnel.
    Unregistered(&'static str),
    /// Could not inspect (transient D-Bus or interface lookup issue).
    Unknown,
}

/// Active Linux system DNS lease owned by `NativeTun`.
///
/// Reverts `systemd-resolved` per-link settings and performs ownership-aware
/// rollback of `/etc/resolv.conf` when dropped or closed.
pub(super) struct LinuxSystemDns {
    index: i32,
    servers: Vec<IpAddr>,
    resolved: Option<ResolvedLink>,
    managed_resolv: Option<ManagedResolvConf>,
    paths: ResolvPaths,
}

impl LinuxSystemDns {
    pub(super) fn install(index: i32, servers: Vec<IpAddr>) -> io::Result<Self> {
        let paths = ResolvPaths::default();
        if servers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one tunnel DNS server is required",
            ));
        }

        let (resolved, resolved_mode) = match ResolvedLink::install(index, &servers) {
            Ok(Some((link, mode))) => (Some(link), mode),
            Ok(None) => (None, None),
            Err(error) => {
                tracing::warn!(%error, "could not register tunnel DNS with systemd-resolved");
                (None, None)
            }
        };

        let ownership = classify_resolv_conf(&paths.resolv_conf, resolved_mode);
        tracing::info!(
            resolved_active = resolved.is_some(),
            ?resolved_mode,
            ?ownership,
            "detected Linux system DNS topology"
        );

        let managed_resolv = if needs_resolv_conf_management(resolved.is_some(), ownership) {
            match ManagedResolvConf::install(paths.clone(), &servers) {
                Ok(managed) => {
                    tracing::info!(
                        "temporarily updated /etc/resolv.conf to route direct DNS through the tunnel"
                    );
                    Some(managed)
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "could not update /etc/resolv.conf for direct DNS readers"
                    );
                    None
                }
            }
        } else {
            None
        };

        Ok(Self {
            index,
            servers,
            resolved,
            managed_resolv,
            paths,
        })
    }

    /// Reconciles live system DNS state against external changes (e.g.
    /// NetworkManager rewriting `/etc/resolv.conf` on DHCP renew, or
    /// `systemd-resolved` restarting mid-session).
    pub(super) fn reconcile(&mut self) {
        // 1. Re-register systemd-resolved if it is active and lost our link DNS.
        if let Some(status) = query_resolved_index(self.index, &self.servers) {
            if status.active && !status.link_registered {
                tracing::warn!(
                    "systemd-resolved lost tunnel DNS registration; re-registering link"
                );
                if let Ok(Some((link, _))) = ResolvedLink::install(self.index, &self.servers) {
                    // Replace without calling RevertLink on the old handle (which would
                    // undo the registration we just wrote).
                    if let Some(old) = self.resolved.take() {
                        old.disarm();
                    }
                    self.resolved = Some(link);
                }
            }

            // 2. If `/etc/resolv.conf` drifted to foreign ownership mid-session,
            // take over transactionally.
            if self.managed_resolv.is_none() {
                let ownership = classify_resolv_conf(&self.paths.resolv_conf, status.mode);
                if needs_resolv_conf_management(status.active, ownership) {
                    tracing::warn!(
                        ?ownership,
                        "/etc/resolv.conf ownership changed mid-session; applying tunnel DNS"
                    );
                    if let Ok(managed) =
                        ManagedResolvConf::install(self.paths.clone(), &self.servers)
                    {
                        self.managed_resolv = Some(managed);
                    }
                }
            }
        }

        // 3. If we manage `/etc/resolv.conf` and another daemon (e.g. NetworkManager)
        // overwrote it, refresh the backup to that latest snapshot and re-apply ours.
        if let Some(managed) = self.managed_resolv.as_mut() {
            match managed.reconcile() {
                Ok(true) => tracing::warn!(
                    "/etc/resolv.conf was modified externally during the session; refreshed backup and re-applied tunnel DNS"
                ),
                Ok(false) => {}
                Err(error) => tracing::warn!(%error, "could not reconcile /etc/resolv.conf"),
            }
        }
    }

    pub(super) fn servers(&self) -> &[IpAddr] {
        &self.servers
    }

    pub(super) fn close(&mut self) {
        if let Some(mut managed) = self.managed_resolv.take() {
            managed.restore();
        }
        self.resolved.take();
    }
}

impl Drop for LinuxSystemDns {
    fn drop(&mut self) {
        self.close();
    }
}

/// Recovers any orphaned `/etc/resolv.conf` backup left behind by a previous
/// helper crash (`SIGKILL` or power loss). Safe to call at every startup.
pub(super) fn recover_orphaned_resolv_conf() {
    recover_orphaned_resolv_conf_at(&ResolvPaths::default());
}

fn recover_orphaned_resolv_conf_at(paths: &ResolvPaths) {
    let raw = match fs::read(&paths.backup) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            tracing::warn!(%error, "could not read orphaned resolv.conf backup");
            return;
        }
    };
    let backup: ResolvConfBackup = match serde_json::from_slice(&raw) {
        Ok(backup) => backup,
        Err(error) => {
            tracing::warn!(%error, "orphaned resolv.conf backup is malformed; removing it");
            let _ = fs::remove_file(&paths.backup);
            return;
        }
    };
    match restore_if_owned(paths, &backup) {
        Ok(RestoreOutcome::Restored) => {
            tracing::info!("restored /etc/resolv.conf from orphaned backup after helper restart");
        }
        Ok(RestoreOutcome::SkippedExternalOwner) => {
            tracing::info!(
                "skipped orphaned /etc/resolv.conf restore because another manager already replaced it"
            );
        }
        Err(error) => {
            tracing::warn!(%error, "failed to restore orphaned /etc/resolv.conf backup");
        }
    }
}

/// Verifies BOTH the `systemd-resolved` (NSS) path and the `/etc/resolv.conf`
/// (legacy/direct) path for an active TUN session.
pub(super) fn verify_system_dns(tunnel: &str, expected_servers: &[IpAddr]) -> SystemDnsHealth {
    if expected_servers.is_empty() {
        return SystemDnsHealth::Unregistered("no expected tunnel DNS servers");
    }
    let Some(index) = interface_index(tunnel) else {
        return SystemDnsHealth::Unknown;
    };
    let resolved = query_resolved_index(index, expected_servers);
    let resolv_conf_bytes = fs::read(RESOLV_CONF_PATH).ok();
    evaluate_dns_health(resolved, resolv_conf_bytes.as_deref(), expected_servers)
}

fn evaluate_dns_health(
    resolved: Option<ResolvedStatus>,
    resolv_conf_bytes: Option<&[u8]>,
    expected_servers: &[IpAddr],
) -> SystemDnsHealth {
    // 1. Check systemd-resolved if it is active.
    let (resolved_active, resolved_mode) = match resolved {
        Some(status) if status.active => {
            if !status.link_registered {
                return SystemDnsHealth::Unregistered(
                    "systemd-resolved does not have the tunnel DNS registered on the TUN link",
                );
            }
            (true, status.mode)
        }
        Some(_) => (false, None),
        None => {
            // D-Bus unreachable; still check `/etc/resolv.conf` directly.
            (false, None)
        }
    };

    // 2. Always verify `/etc/resolv.conf` so direct-resolver apps (c-ares, Go,
    // musl, dig) do not hit a blocked/leaking LAN resolver.
    let Some(bytes) = resolv_conf_bytes else {
        return SystemDnsHealth::Unregistered("/etc/resolv.conf is missing or unreadable");
    };
    let nameservers = parse_nameservers(bytes);
    if nameservers.is_empty() {
        return SystemDnsHealth::Unregistered("/etc/resolv.conf lists no nameservers");
    }

    let points_to_tunnel = nameservers.iter().all(|ns| expected_servers.contains(ns));
    if points_to_tunnel {
        return SystemDnsHealth::Healthy;
    }

    let points_to_resolved_stub = resolved_active
        && resolved_mode == Some(ResolvedMode::Stub)
        && nameservers
            .iter()
            .all(|ns| *ns == RESOLVED_STUB_V4 || *ns == RESOLVED_PROXY_V4);
    if points_to_resolved_stub {
        return SystemDnsHealth::Healthy;
    }

    SystemDnsHealth::Unregistered(
        "/etc/resolv.conf points to an external nameserver instead of the tunnel DNS",
    )
}

fn needs_resolv_conf_management(resolved_active: bool, ownership: ResolvConfOwnership) -> bool {
    match ownership {
        ResolvConfOwnership::SystemdStub | ResolvConfOwnership::SystemdUplink => !resolved_active,
        ResolvConfOwnership::Foreign | ResolvConfOwnership::RosetunManaged => true,
    }
}

fn classify_resolv_conf(path: &Path, resolved_mode: Option<ResolvedMode>) -> ResolvConfOwnership {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return ResolvConfOwnership::Foreign;
    };
    if meta.file_type().is_symlink() {
        let target = fs::read_link(path).ok();
        let target_str = target.as_deref().and_then(Path::to_str).unwrap_or_default();
        if resolved_mode == Some(ResolvedMode::Stub)
            && (target_str == SYSTEMD_STUB_PATH
                || target_str.ends_with("/systemd/resolve/stub-resolv.conf"))
            && fs::read(path).ok().is_some_and(|bytes| {
                let servers = parse_nameservers(&bytes);
                !servers.is_empty()
                    && servers
                        .iter()
                        .all(|ns| *ns == RESOLVED_STUB_V4 || *ns == RESOLVED_PROXY_V4)
            })
        {
            return ResolvConfOwnership::SystemdStub;
        }
        if resolved_mode == Some(ResolvedMode::Uplink)
            && (target_str == SYSTEMD_UPLINK_PATH
                || target_str.ends_with("/systemd/resolve/resolv.conf"))
        {
            return ResolvConfOwnership::SystemdUplink;
        }
        return ResolvConfOwnership::Foreign;
    }

    if let Ok(bytes) = fs::read(path)
        && is_rosetun_managed_content(&bytes)
    {
        return ResolvConfOwnership::RosetunManaged;
    }
    ResolvConfOwnership::Foreign
}

fn is_rosetun_managed_content(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.lines().next())
        .is_some_and(|first| first.trim() == MANAGED_HEADER)
}

fn render_managed_resolv_conf(servers: &[IpAddr]) -> Vec<u8> {
    let mut out = String::from(MANAGED_HEADER);
    out.push('\n');
    for server in servers {
        out.push_str("nameserver ");
        out.push_str(&server.to_string());
        out.push('\n');
    }
    out.push_str("options edns0 trust-ad\n");
    out.into_bytes()
}

fn parse_nameservers(bytes: &[u8]) -> Vec<IpAddr> {
    let text = String::from_utf8_lossy(bytes);
    let mut servers = Vec::new();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(raw_ip) = parts.next()
        {
            // Strip optional IPv6 scope ID (`%eth0`) before parsing.
            let ip_part = raw_ip.split('%').next().unwrap_or(raw_ip);
            if let Ok(ip) = ip_part.parse::<IpAddr>() {
                servers.push(ip);
            }
        }
    }
    servers
}

struct ManagedResolvConf {
    paths: ResolvPaths,
    managed_bytes: Vec<u8>,
    backup: ResolvConfBackup,
    restored: bool,
}

impl ManagedResolvConf {
    fn install(paths: ResolvPaths, servers: &[IpAddr]) -> io::Result<Self> {
        let managed_bytes = render_managed_resolv_conf(servers);
        let managed_sha256 = digest_hex(&managed_bytes);

        // If an orphaned backup exists AND `/etc/resolv.conf` is still our managed
        // file from an earlier crash, keep the original backup rather than
        // backing up our own managed file!
        let original = match fs::read(&paths.backup)
            .ok()
            .and_then(|raw| serde_json::from_slice::<ResolvConfBackup>(&raw).ok())
        {
            Some(existing)
                if is_currently_managed(&paths.resolv_conf, &existing.managed_sha256) =>
            {
                existing.original
            }
            _ => snapshot_resolv_conf(&paths.resolv_conf)?,
        };

        let backup = ResolvConfBackup {
            original,
            managed_sha256,
        };
        write_backup_atomic(&paths.backup, &backup)?;

        if let Err(error) = write_file_atomic(&paths.resolv_conf, &managed_bytes, 0o644) {
            let _ = fs::remove_file(&paths.backup);
            return Err(error);
        }

        Ok(Self {
            paths,
            managed_bytes,
            backup,
            restored: false,
        })
    }

    /// Returns `Ok(true)` if an external writer modified `/etc/resolv.conf`
    /// and Rosetun refreshed the backup + re-applied its managed file.
    fn reconcile(&mut self) -> io::Result<bool> {
        if is_currently_managed(&self.paths.resolv_conf, &self.backup.managed_sha256) {
            return Ok(false);
        }
        // Another daemon (e.g. NetworkManager on DHCP renewal) replaced
        // `/etc/resolv.conf`. Capture the fresh state so disconnect restores
        // the latest network configuration instead of a stale one.
        let fresh_original = snapshot_resolv_conf(&self.paths.resolv_conf)?;
        let updated_backup = ResolvConfBackup {
            original: fresh_original,
            managed_sha256: self.backup.managed_sha256.clone(),
        };
        write_backup_atomic(&self.paths.backup, &updated_backup)?;
        write_file_atomic(&self.paths.resolv_conf, &self.managed_bytes, 0o644)?;
        self.backup = updated_backup;
        Ok(true)
    }

    fn restore(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        match restore_if_owned(&self.paths, &self.backup) {
            Ok(RestoreOutcome::Restored) => {
                tracing::info!("restored original /etc/resolv.conf");
            }
            Ok(RestoreOutcome::SkippedExternalOwner) => {
                tracing::info!(
                    "left /etc/resolv.conf untouched on disconnect because another manager replaced it"
                );
            }
            Err(error) => {
                tracing::warn!(%error, "failed to restore /etc/resolv.conf on disconnect");
            }
        }
    }
}

impl Drop for ManagedResolvConf {
    fn drop(&mut self) {
        self.restore();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestoreOutcome {
    Restored,
    SkippedExternalOwner,
}

fn is_currently_managed(resolv_conf: &Path, expected_sha256: &str) -> bool {
    let Ok(meta) = fs::symlink_metadata(resolv_conf) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    fs::read(resolv_conf).ok().is_some_and(|bytes| {
        digest_hex(&bytes) == expected_sha256 || is_rosetun_managed_content(&bytes)
    })
}

fn restore_if_owned(paths: &ResolvPaths, backup: &ResolvConfBackup) -> io::Result<RestoreOutcome> {
    if !is_currently_managed(&paths.resolv_conf, &backup.managed_sha256) {
        let _ = fs::remove_file(&paths.backup);
        return Ok(RestoreOutcome::SkippedExternalOwner);
    }

    match &backup.original {
        BackupOriginal::Symlink { target } => {
            write_symlink_atomic(&paths.resolv_conf, target)?;
        }
        BackupOriginal::File { bytes_b64, mode } => {
            let bytes = BASE64
                .decode(bytes_b64)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            write_file_atomic(&paths.resolv_conf, &bytes, *mode & 0o777)?;
        }
        BackupOriginal::Missing => {
            if let Err(error) = fs::remove_file(&paths.resolv_conf)
                && error.kind() != io::ErrorKind::NotFound
            {
                return Err(error);
            }
        }
    }
    let _ = fs::remove_file(&paths.backup);
    Ok(RestoreOutcome::Restored)
}

fn snapshot_resolv_conf(path: &Path) -> io::Result<BackupOriginal> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(BackupOriginal::Missing);
        }
        Err(error) => return Err(error),
    };
    if meta.file_type().is_symlink() {
        let target = fs::read_link(path)?;
        return Ok(BackupOriginal::Symlink { target });
    }
    let bytes = fs::read(path)?;
    Ok(BackupOriginal::File {
        bytes_b64: BASE64.encode(&bytes),
        mode: meta.mode() & 0o777,
    })
}

fn write_backup_atomic(path: &Path, backup: &ResolvConfBackup) -> io::Result<()> {
    let encoded = serde_json::to_vec(backup)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    write_file_atomic(path, &encoded, 0o600)
}

fn temp_sibling(target: &Path, suffix: &str) -> io::Result<PathBuf> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target path has no parent"))?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("resolv.conf");
    Ok(parent.join(format!(".{name}.rosetun.{}.{suffix}", std::process::id())))
}

fn write_file_atomic(target: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    if let Some(parent) = target.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = temp_sibling(target, "tmp")?;
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let write_result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        // Ensure exact permissions regardless of process umask.
        file.set_permissions(Permissions::from_mode(mode))?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    sync_parent_dir(target);
    Ok(())
}

fn write_symlink_atomic(target: &Path, link_target: &Path) -> io::Result<()> {
    let tmp = temp_sibling(target, "link")?;
    let _ = fs::remove_file(&tmp);
    symlink(link_target, &tmp)?;
    if let Err(error) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    sync_parent_dir(target);
    Ok(())
}

fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

struct ResolvedLink {
    connection: Connection,
    index: i32,
    armed: bool,
}

impl ResolvedLink {
    fn install(
        index: i32,
        servers: &[IpAddr],
    ) -> zbus::Result<Option<(Self, Option<ResolvedMode>)>> {
        let connection = Builder::system()?
            .method_timeout(INSTALL_BUS_TIMEOUT)
            .build()?;
        let proxy = DBusProxy::new(&connection)?;
        if !proxy.name_has_owner(RESOLVED.try_into()?)? {
            return Ok(None);
        }
        drop(proxy);

        let mode = read_resolv_conf_mode(&connection, RESOLVED);
        let link = Self {
            connection,
            index,
            armed: true,
        };
        let encoded: Vec<(i32, Vec<u8>)> = servers
            .iter()
            .map(|address| match address {
                IpAddr::V4(v4) => (libc::AF_INET, v4.octets().to_vec()),
                IpAddr::V6(v6) => (libc::AF_INET6, v6.octets().to_vec()),
            })
            .collect();
        let domains: &[(&str, bool)] = &[(".", true)];
        link.call("SetLinkDNS", &(index, encoded))?;
        link.call("SetLinkDomains", &(index, domains))?;
        link.call("SetLinkDefaultRoute", &(index, true))?;
        Ok(Some((link, mode)))
    }

    fn disarm(mut self) {
        self.armed = false;
    }

    fn call(
        &self,
        method: &str,
        args: &(impl serde::Serialize + zbus::zvariant::DynamicType),
    ) -> zbus::Result<()> {
        self.connection.call_method(
            Some(RESOLVED),
            "/org/freedesktop/resolve1",
            Some("org.freedesktop.resolve1.Manager"),
            method,
            args,
        )?;
        Ok(())
    }
}

impl Drop for ResolvedLink {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.call("RevertLink", &(self.index,));
        }
    }
}

fn interface_index(tunnel: &str) -> Option<i32> {
    let name = CString::new(tunnel).ok()?;
    // SAFETY: the CString remains live and nul-terminated for this call.
    let index = i32::try_from(unsafe { libc::if_nametoindex(name.as_ptr()) }).ok()?;
    (index != 0).then_some(index)
}

fn query_resolved_index(index: i32, expected_servers: &[IpAddr]) -> Option<ResolvedStatus> {
    let connection = Builder::system()
        .ok()?
        .method_timeout(BUS_TIMEOUT)
        .build()
        .ok()?;
    query_resolved_on_bus(&connection, index, expected_servers)
}

fn query_resolved_on_bus(
    connection: &Connection,
    index: i32,
    expected_servers: &[IpAddr],
) -> Option<ResolvedStatus> {
    let dbus = DBusProxy::new(connection).ok()?;
    let owner = match dbus.get_name_owner(RESOLVED.try_into().ok()?) {
        Ok(owner) => owner,
        Err(Error::NameHasNoOwner(_)) => {
            return Some(ResolvedStatus {
                active: false,
                mode: None,
                link_registered: false,
            });
        }
        Err(_) => return None,
    };
    let property: OwnedValue = connection
        .call_method(
            Some(owner.as_str()),
            "/org/freedesktop/resolve1",
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.resolve1.Manager", "DNS"),
        )
        .ok()?
        .body()
        .deserialize()
        .ok()?;
    let entries: Vec<(i32, i32, Vec<u8>)> = property.try_into().ok()?;
    let mode = read_resolv_conf_mode(connection, owner.as_str());
    let link_registered = expected_servers
        .iter()
        .any(|address| has_server(&entries, index, *address));
    Some(ResolvedStatus {
        active: true,
        mode,
        link_registered,
    })
}

fn read_resolv_conf_mode(connection: &Connection, destination: &str) -> Option<ResolvedMode> {
    let property: OwnedValue = connection
        .call_method(
            Some(destination),
            "/org/freedesktop/resolve1",
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.resolve1.Manager", "ResolvConfMode"),
        )
        .ok()?
        .body()
        .deserialize()
        .ok()?;
    let raw: String = property.try_into().ok()?;
    Some(ResolvedMode::parse(&raw))
}

fn has_server(entries: &[(i32, i32, Vec<u8>)], index: i32, address: IpAddr) -> bool {
    entries.iter().any(|(link, family, bytes)| {
        *link == index
            && match address {
                IpAddr::V4(address) => *family == libc::AF_INET && *bytes == address.octets(),
                IpAddr::V6(address) => *family == libc::AF_INET6 && *bytes == address.octets(),
            }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempEnv {
        root: PathBuf,
        paths: ResolvPaths,
    }

    impl TempEnv {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "rosetun-sysdns-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(root.join("etc")).unwrap();
            fs::create_dir_all(root.join("var/lib/rosetun")).unwrap();
            fs::create_dir_all(root.join("run/NetworkManager")).unwrap();
            fs::create_dir_all(root.join("run/systemd/resolve")).unwrap();
            let paths = ResolvPaths {
                resolv_conf: root.join("etc/resolv.conf"),
                backup: root.join("var/lib/rosetun/resolv.conf.backup.json"),
            };
            Self { root, paths }
        }
    }

    impl Drop for TempEnv {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn resolved_dbus_argument_signatures_match_org_freedesktop_resolve1() {
        use zbus::zvariant::Type;

        // Rust fixed-size arrays `[T; N]` serialize as D-Bus structs `(T...)` in
        // zvariant, not arrays `aT`; slices `&[T]` and `Vec<T>` serialize as `aT`.
        assert_eq!(
            <(i32, Vec<(i32, Vec<u8>)>)>::SIGNATURE.to_string(),
            "(ia(iay))"
        );
        assert_eq!(<(i32, &[(&str, bool)])>::SIGNATURE.to_string(), "(ia(sb))");
        assert_eq!(<(i32, bool)>::SIGNATURE.to_string(), "(ib)");
        assert_eq!(<(i32,)>::SIGNATURE.to_string(), "(i)");
    }

    #[test]
    fn only_the_expected_dns_on_the_tunnel_link_counts() {
        let expected = "192.0.2.53".parse().unwrap();
        let mut entries = vec![
            (0, libc::AF_INET, vec![192, 0, 2, 53]),
            (3, libc::AF_INET, vec![192, 0, 2, 53]),
            (9, libc::AF_INET, vec![192, 0, 2, 54]),
        ];
        assert!(!has_server(&entries, 9, expected));
        entries.push((9, libc::AF_INET, vec![192, 0, 2, 53]));
        assert!(has_server(&entries, 9, expected));
    }

    #[test]
    fn foreign_mode_with_resolved_active_is_detected_as_unhealthy_until_resolv_conf_routes_to_tunnel()
     {
        let tun_dns: IpAddr = "172.19.0.2".parse().unwrap();
        let resolved_foreign = Some(ResolvedStatus {
            active: true,
            mode: Some(ResolvedMode::Foreign),
            link_registered: true,
        });

        // Arch Linux + NetworkManager case: resolved has rosetun0 registered,
        // but /etc/resolv.conf still points at the LAN router.
        assert!(matches!(
            evaluate_dns_health(
                resolved_foreign,
                Some(b"# Generated by NetworkManager\nnameserver 192.168.0.1\n"),
                &[tun_dns],
            ),
            SystemDnsHealth::Unregistered(_)
        ));

        // Once Rosetun manages /etc/resolv.conf to point at the tunnel DNS,
        // both paths are healthy.
        let managed = render_managed_resolv_conf(&[tun_dns]);
        assert_eq!(
            evaluate_dns_health(resolved_foreign, Some(&managed), &[tun_dns]),
            SystemDnsHealth::Healthy
        );

        // Standard systemd-resolved stub mode is also healthy without touching /etc/resolv.conf.
        let resolved_stub = Some(ResolvedStatus {
            active: true,
            mode: Some(ResolvedMode::Stub),
            link_registered: true,
        });
        assert_eq!(
            evaluate_dns_health(
                resolved_stub,
                Some(b"nameserver 127.0.0.53\noptions edns0 trust-ad\n"),
                &[tun_dns],
            ),
            SystemDnsHealth::Healthy
        );

        // If systemd-resolved lost link registration, even stub mode is unhealthy.
        let resolved_stub_missing = Some(ResolvedStatus {
            active: true,
            mode: Some(ResolvedMode::Stub),
            link_registered: false,
        });
        assert!(matches!(
            evaluate_dns_health(
                resolved_stub_missing,
                Some(b"nameserver 127.0.0.53\n"),
                &[tun_dns],
            ),
            SystemDnsHealth::Unregistered(_)
        ));
    }

    #[test]
    fn ownership_classification_distinguishes_stub_uplink_and_foreign() {
        let env = TempEnv::new();

        // Regular NetworkManager file -> Foreign even when resolved is active.
        fs::write(
            &env.paths.resolv_conf,
            b"# Generated by NetworkManager\nnameserver 192.0.2.1\n",
        )
        .unwrap();
        assert_eq!(
            classify_resolv_conf(&env.paths.resolv_conf, Some(ResolvedMode::Foreign)),
            ResolvConfOwnership::Foreign
        );
        assert!(needs_resolv_conf_management(
            true,
            ResolvConfOwnership::Foreign
        ));

        // Symlink to systemd stub -> SystemdStub, no /etc/resolv.conf takeover needed.
        fs::remove_file(&env.paths.resolv_conf).unwrap();
        let stub_target = env.root.join("run/systemd/resolve/stub-resolv.conf");
        fs::write(&stub_target, b"nameserver 127.0.0.53\n").unwrap();
        symlink(&stub_target, &env.paths.resolv_conf).unwrap();
        assert_eq!(
            classify_resolv_conf(&env.paths.resolv_conf, Some(ResolvedMode::Stub)),
            ResolvConfOwnership::SystemdStub
        );
        assert!(!needs_resolv_conf_management(
            true,
            ResolvConfOwnership::SystemdStub
        ));
        // If systemd-resolved is NOT running, even a stub symlink needs management.
        assert!(needs_resolv_conf_management(
            false,
            ResolvConfOwnership::SystemdStub
        ));
    }

    #[test]
    fn transactional_install_and_rollback_preserve_networkmanager_symlink_and_target() {
        let env = TempEnv::new();
        let nm_target = env.root.join("run/NetworkManager/resolv.conf");
        let nm_bytes = b"# Generated by NetworkManager\nnameserver 192.0.2.1\n";
        fs::write(&nm_target, nm_bytes).unwrap();
        symlink(&nm_target, &env.paths.resolv_conf).unwrap();

        let tun_dns: IpAddr = "172.19.0.2".parse().unwrap();
        {
            let _managed = ManagedResolvConf::install(env.paths.clone(), &[tun_dns]).unwrap();
            // Active /etc/resolv.conf is a regular file pointing to tunnel DNS.
            let meta = fs::symlink_metadata(&env.paths.resolv_conf).unwrap();
            assert!(meta.file_type().is_file());
            let active = fs::read(&env.paths.resolv_conf).unwrap();
            assert_eq!(parse_nameservers(&active), vec![tun_dns]);
            assert!(is_rosetun_managed_content(&active));
            // Crucially, NetworkManager's underlying file was NOT clobbered.
            assert_eq!(fs::read(&nm_target).unwrap(), nm_bytes);
            assert!(env.paths.backup.is_file());
        }

        // After Drop, the exact symlink is restored and the backup is gone.
        let meta = fs::symlink_metadata(&env.paths.resolv_conf).unwrap();
        assert!(meta.file_type().is_symlink());
        assert_eq!(fs::read_link(&env.paths.resolv_conf).unwrap(), nm_target);
        assert_eq!(fs::read(&env.paths.resolv_conf).unwrap(), nm_bytes);
        assert!(!env.paths.backup.exists());
    }

    #[test]
    fn rollback_does_not_clobber_external_replacement() {
        let env = TempEnv::new();
        fs::write(&env.paths.resolv_conf, b"nameserver 192.0.2.1\n").unwrap();

        let tun_dns: IpAddr = "172.19.0.2".parse().unwrap();
        let mut managed = ManagedResolvConf::install(env.paths.clone(), &[tun_dns]).unwrap();

        // Simulate NetworkManager replacing /etc/resolv.conf right before disconnect.
        let newer = b"# Generated by NetworkManager\nnameserver 198.51.100.1\n";
        fs::write(&env.paths.resolv_conf, newer).unwrap();

        managed.restore();
        assert_eq!(fs::read(&env.paths.resolv_conf).unwrap(), newer);
        assert!(!env.paths.backup.exists());
    }

    #[test]
    fn mid_session_networkmanager_overwrite_is_reconciled_and_restores_latest_network() {
        let env = TempEnv::new();
        fs::write(&env.paths.resolv_conf, b"nameserver 192.0.2.1\n").unwrap();

        let tun_dns: IpAddr = "172.19.0.2".parse().unwrap();
        let mut managed = ManagedResolvConf::install(env.paths.clone(), &[tun_dns]).unwrap();
        assert!(!managed.reconcile().unwrap());

        // NetworkManager writes new DHCP DNS while connected.
        let renewed = b"# Generated by NetworkManager\nnameserver 203.0.113.53\n";
        fs::write(&env.paths.resolv_conf, renewed).unwrap();

        assert!(managed.reconcile().unwrap());
        assert_eq!(
            parse_nameservers(&fs::read(&env.paths.resolv_conf).unwrap()),
            vec![tun_dns]
        );

        // On disconnect, the latest NetworkManager DNS is restored (not the stale pre-roam one).
        drop(managed);
        assert_eq!(fs::read(&env.paths.resolv_conf).unwrap(), renewed);
    }

    #[test]
    fn crash_recovery_restores_orphaned_backup_only_when_rosetun_still_owns_resolv_conf() {
        let env = TempEnv::new();
        let original = b"# Generated by NetworkManager\nnameserver 192.0.2.1\n";
        fs::write(&env.paths.resolv_conf, original).unwrap();

        let tun_dns: IpAddr = "172.19.0.2".parse().unwrap();
        let managed = ManagedResolvConf::install(env.paths.clone(), &[tun_dns]).unwrap();
        // Simulate SIGKILL by forgetting the guard without running Drop.
        std::mem::forget(managed);
        assert!(env.paths.backup.exists());
        assert_eq!(
            parse_nameservers(&fs::read(&env.paths.resolv_conf).unwrap()),
            vec![tun_dns]
        );

        // Restarted helper recovers cleanly.
        recover_orphaned_resolv_conf_at(&env.paths);
        assert_eq!(fs::read(&env.paths.resolv_conf).unwrap(), original);
        assert!(!env.paths.backup.exists());
    }

    #[test]
    #[ignore = "requires a private session bus (dbus-run-session)"]
    fn resolved_registration_can_be_read_without_starting_the_service() {
        struct Resolver;

        #[zbus::interface(name = "org.freedesktop.resolve1.Manager")]
        impl Resolver {
            #[zbus(property, name = "DNS")]
            fn dns(&self) -> Vec<(i32, i32, Vec<u8>)> {
                vec![(9, libc::AF_INET, vec![192, 0, 2, 53])]
            }

            #[zbus(property, name = "ResolvConfMode")]
            fn resolv_conf_mode(&self) -> &'static str {
                "foreign"
            }
        }

        let client = Connection::session().unwrap();
        let address: IpAddr = "192.0.2.53".parse().unwrap();
        assert_eq!(
            query_resolved_on_bus(&client, 9, &[address]),
            Some(ResolvedStatus {
                active: false,
                mode: None,
                link_registered: false,
            })
        );
        let _service = Builder::session()
            .unwrap()
            .name(RESOLVED)
            .unwrap()
            .serve_at("/org/freedesktop/resolve1", Resolver)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            query_resolved_on_bus(&client, 8, &[address]),
            Some(ResolvedStatus {
                active: true,
                mode: Some(ResolvedMode::Foreign),
                link_registered: false,
            })
        );
        assert_eq!(
            query_resolved_on_bus(&client, 9, &[address]),
            Some(ResolvedStatus {
                active: true,
                mode: Some(ResolvedMode::Foreign),
                link_registered: true,
            })
        );
    }
}
