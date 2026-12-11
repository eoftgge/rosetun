//! `/sbin/pfctl` runner and `/etc/pf.conf` anchor wiring for macOS.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::RoutingError;
use crate::pf::{ANCHOR, ANCHOR_FILE, ensure_pf_conf_anchor, parse_enable_token};

const PFCTL: &str = "/sbin/pfctl";
const PF_CONF: &str = "/etc/pf.conf";
// Runtime-only enable token: lives under `/private/var/run` so a reboot
// cannot leave a stale token that tricks `ensure_pf_enabled` into skipping
// `pfctl -E`.
const TOKEN_FILE: &str = "/private/var/run/rosetun/pf.token";
const INACTIVE_ANCHOR_COMMENT: &[u8] = b"# Rosetun pf anchor inactive\n";

pub(super) trait Pf: Send + Sync {
    fn preflight(&self) -> Result<(), RoutingError>;
    fn is_enabled(&self) -> bool;
    fn has_anchor_hook(&self) -> bool;
    fn apply(&self, rules: &str) -> Result<(), RoutingError>;
    fn flush(&self) -> Result<(), RoutingError>;
    fn list_anchor(&self) -> Result<Option<String>, RoutingError>;
}

#[derive(Debug, Default)]
pub(super) struct SystemPf;

impl Pf for SystemPf {
    fn preflight(&self) -> Result<(), RoutingError> {
        let output = Command::new(PFCTL)
            .args(["-s", "info"])
            .output()
            .map_err(|error| RoutingError::Route(format!("cannot run {PFCTL}: {error}")))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(RoutingError::Route(format!(
                "{PFCTL} -s info failed: {}",
                stderr.trim()
            )))
        }
    }

    fn is_enabled(&self) -> bool {
        pf_is_enabled()
    }

    fn has_anchor_hook(&self) -> bool {
        anchor_hook_loaded_in_kernel()
    }

    fn apply(&self, rules: &str) -> Result<(), RoutingError> {
        // Write the anchor file BEFORE reloading `/etc/pf.conf`, because the
        // `load anchor ... from "..."` directive in `/etc/pf.conf` requires
        // the file to exist when `pfctl -f /etc/pf.conf` parses it.
        write_root_file(Path::new(ANCHOR_FILE), rules.as_bytes(), 0o600)?;
        ensure_anchor_hook()?;
        ensure_pf_enabled()?;
        let mut child = Command::new(PFCTL)
            .args(["-a", ANCHOR, "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| RoutingError::Route(format!("cannot spawn {PFCTL}: {error}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(rules.as_bytes())
                .map_err(|error| RoutingError::Route(format!("cannot feed {PFCTL}: {error}")))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|error| RoutingError::Route(format!("cannot wait on {PFCTL}: {error}")))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(RoutingError::Route(format!(
                "{PFCTL} failed to load anchor {ANCHOR}: {}",
                stderr.trim()
            )))
        }
    }

    fn flush(&self) -> Result<(), RoutingError> {
        // Keep the anchor file present (empty comment) rather than deleting it
        // so `/etc/pf.conf` remains valid across reloads and reboots.
        let _ = write_root_file(Path::new(ANCHOR_FILE), INACTIVE_ANCHOR_COMMENT, 0o600);
        let output = Command::new(PFCTL)
            .args(["-a", ANCHOR, "-F", "all"])
            .output()
            .map_err(|error| RoutingError::Route(format!("cannot run {PFCTL}: {error}")))?;
        release_pf_token();
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Flushing an anchor that does not exist yet is harmless.
            if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
                Ok(())
            } else {
                Err(RoutingError::Route(format!(
                    "{PFCTL} failed to flush anchor {ANCHOR}: {}",
                    stderr.trim()
                )))
            }
        }
    }

    fn list_anchor(&self) -> Result<Option<String>, RoutingError> {
        let output = Command::new(PFCTL)
            .args(["-a", ANCHOR, "-sr"])
            .output()
            .map_err(|error| RoutingError::Route(format!("cannot run {PFCTL}: {error}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
                return Ok(None);
            }
            return Err(RoutingError::Route(format!(
                "{PFCTL} -a {ANCHOR} -sr failed: {}",
                stderr.trim()
            )));
        }
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        if stdout.trim().is_empty() {
            Ok(None)
        } else {
            Ok(Some(stdout))
        }
    }
}

fn ensure_anchor_hook() -> Result<(), RoutingError> {
    let existing = fs::read_to_string(PF_CONF)
        .map_err(|error| RoutingError::Route(format!("cannot read {PF_CONF}: {error}")))?;
    let mut needs_reload = false;
    if let Some(updated) = ensure_pf_conf_anchor(&existing) {
        write_root_file(Path::new(PF_CONF), updated.as_bytes(), 0o644)?;
        needs_reload = true;
    } else if !anchor_hook_loaded_in_kernel() {
        needs_reload = true;
    }
    if needs_reload {
        // Reload main pf.conf so the kernel registers the anchor reference.
        let output = Command::new(PFCTL)
            .args(["-f", PF_CONF])
            .output()
            .map_err(|error| RoutingError::Route(format!("cannot reload {PF_CONF}: {error}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(RoutingError::Route(format!(
                "{PFCTL} -f {PF_CONF} failed: {}",
                stderr.trim()
            )));
        }
    }
    Ok(())
}

fn anchor_hook_loaded_in_kernel() -> bool {
    let Ok(output) = Command::new(PFCTL).args(["-sr"]).output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let needle = format!("anchor \"{ANCHOR}\"");
    String::from_utf8_lossy(&output.stdout).contains(&needle)
}

fn pf_is_enabled() -> bool {
    let Ok(output) = Command::new(PFCTL).args(["-s", "info"]).output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    String::from_utf8_lossy(&output.stdout).contains("Status: Enabled")
}

fn ensure_pf_enabled() -> Result<(), RoutingError> {
    if Path::new(TOKEN_FILE).is_file() && pf_is_enabled() {
        return Ok(());
    }
    let output = Command::new(PFCTL)
        .arg("-E")
        .output()
        .map_err(|error| RoutingError::Route(format!("cannot enable pf: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(RoutingError::Route(format!(
            "{PFCTL} -E failed: {}",
            stderr.trim()
        )));
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if let Some(token) = parse_enable_token(&combined) {
        let _ = write_root_file(Path::new(TOKEN_FILE), token.as_bytes(), 0o600);
    }
    Ok(())
}

fn release_pf_token() {
    let Ok(token) = fs::read_to_string(TOKEN_FILE) else {
        return;
    };
    let token = token.trim();
    if !token.is_empty() {
        let _ = Command::new(PFCTL).args(["-X", token]).output();
    }
    let _ = fs::remove_file(TOKEN_FILE);
}

fn write_root_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), RoutingError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            RoutingError::Route(format!("cannot create {}: {error}", parent.display()))
        })?;
    }
    let tmp = temp_path(path);
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp);
        return Err(RoutingError::Route(format!(
            "cannot write {}: {error}",
            path.display()
        )));
    }
    Ok(())
}

fn temp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(format!(".tmp.{}", std::process::id()));
    path.with_file_name(name)
}
