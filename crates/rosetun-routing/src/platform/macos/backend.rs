//! Kill switch, DNS lock and Lockdown on `pf` (macOS).
//!
//! Mirrors `platform/linux.rs`: one anchor (`io.github.eoftgge.rosetun`) holds
//! the entire protection state, replaced atomically on every change from
//! `Shared`. Lockdown is persisted in a root-only record (`state::STATE_FILE`)
//! and restored at boot by a LaunchDaemon before the user logs in.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::lan::LanAccess;
use crate::pf::{self, InterfaceName, LeftBehind, PfLockdown, PfRules, PfUser};
use crate::{
    BootRestore, FirewallReset, LockdownApps, LockdownStatus, ProtectionCapabilities,
    ProtectionCheck, ProtectionScope, ProtectionSession, RoutingBackend, RoutingError,
    RoutingGuard, RoutingPlan, TunnelInterface,
};

use super::connected::tunnel_interface_by_ipv4;
use super::pf_ctl::{Pf, SystemPf};
use super::state::{self, Saved, Stored};

/// POSIX account that owns the privileged helper (`rosetun-helper-privileged`)
/// and outbound proxy workers on macOS.
const HELPER_USER: &str = "root";
const LOCKDOWN_LABEL: &str = "io.github.eoftgge.rosetun.lockdown";
const LOCKDOWN_PLIST: &str = "/Library/LaunchDaemons/io.github.eoftgge.rosetun.lockdown.plist";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct LockdownRules {
    allow_lan: bool,
    private_networks: bool,
}

impl LockdownRules {
    fn saved(self) -> Saved {
        Saved {
            allow_lan: self.allow_lan,
            private_networks: self.private_networks,
        }
    }
}

#[derive(Debug, Clone)]
struct SessionRules {
    system_proxy: bool,
    scope: ProtectionScope,
    allow_lan: bool,
    lan: LanAccess,
    shared_proxy: Option<u16>,
    tunnel: Option<InterfaceName>,
}

impl SessionRules {
    fn of(plan: &RoutingPlan, tunnel: Option<InterfaceName>) -> Self {
        Self {
            system_proxy: plan.proxy_application.is_some(),
            scope: plan.scope,
            allow_lan: plan.allow_lan,
            lan: plan.lan.clone(),
            shared_proxy: plan.shared_proxy,
            tunnel,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Shared {
    session: Option<SessionRules>,
    /// Left-behind kill switch anchor found at startup without Lockdown.
    hold: bool,
    lockdown: Option<LockdownRules>,
    lockdown_lan: LanAccess,
    requested: Option<LockdownRules>,
    requested_lan: LanAccess,
    loaded: bool,
    frozen: bool,
    stopped_for_upgrade: bool,
    written: Option<String>,
}

impl Shared {
    fn expects_anchor(&self) -> bool {
        self.session.is_some() || self.lockdown.is_some() || self.hold
    }
}

#[derive(Debug, Clone)]
struct Paths {
    record: PathBuf,
    upgrade_stop: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            record: PathBuf::from(state::STATE_FILE),
            upgrade_stop: PathBuf::from(state::UPGRADE_STOP_FILE),
        }
    }
}

#[derive(Clone)]
struct Anchor {
    pf: Arc<dyn Pf>,
    shared: Arc<Mutex<Shared>>,
    paths: Paths,
    helper_user: PfUser,
}

impl std::fmt::Debug for Anchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Anchor")
            .field("paths", &self.paths)
            .field("helper_user", &self.helper_user)
            .finish_non_exhaustive()
    }
}

impl Anchor {
    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn change(
        &self,
        shared: &mut Shared,
        mutate: impl FnOnce(&mut Shared),
    ) -> Result<(), RoutingError> {
        if shared.frozen {
            return Ok(());
        }
        let mut next = shared.clone();
        mutate(&mut next);
        if next.expects_anchor() {
            let rendered = render_shared(&next, &self.helper_user);
            self.pf.apply(&rendered)?;
            next.written = self.read_back(&next);
        } else {
            self.pf.flush()?;
            next.written = None;
        }
        *shared = next;
        Ok(())
    }

    fn read_back(&self, shared: &Shared) -> Option<String> {
        if !shared.expects_anchor() {
            return None;
        }
        match self.pf.list_anchor() {
            Ok(listing) => listing.as_deref().map(pf::normalized),
            Err(error) => {
                tracing::warn!(%error, "could not read back the pf anchor just written");
                None
            }
        }
    }

    fn ensure_loaded(&self, shared: &mut Shared) -> Result<(), RoutingError> {
        if shared.loaded {
            return Ok(());
        }
        let stored = state::read(&self.paths.record);
        let stopped_for_upgrade = state::take_upgrade_stop(&self.paths.upgrade_stop);
        let existing = self.pf.list_anchor()?;

        if let Some(saved) = stored.lockdown() {
            shared.lockdown = Some(LockdownRules {
                allow_lan: saved.allow_lan,
                private_networks: saved.private_networks,
            });
            shared.lockdown_lan = LanAccess {
                private_networks: saved.private_networks,
                ..LanAccess::default()
            };
            // Re-apply Lockdown with helper DNS permit now that the service is up.
            let rendered = render_shared(shared, &self.helper_user);
            self.pf.apply(&rendered)?;
            shared.written = self.read_back(shared);
            shared.loaded = true;
            return Ok(());
        }

        if let Some(listing) = existing {
            match pf::classify(&listing) {
                LeftBehind::DnsLock => {
                    self.pf.flush()?;
                }
                LeftBehind::KillSwitch | LeftBehind::Unknown => {
                    shared.hold = true;
                    shared.stopped_for_upgrade = stopped_for_upgrade;
                    let rendered = render_shared(shared, &self.helper_user);
                    self.pf.apply(&rendered)?;
                    shared.written = self.read_back(shared);
                }
            }
        }
        shared.loaded = true;
        Ok(())
    }
}

fn render_shared(shared: &Shared, helper_user: &PfUser) -> String {
    if let Some(session) = &shared.session {
        let lockdown = shared.lockdown.map(|rules| PfLockdown {
            lan: rules.allow_lan,
            helper: Some(helper_user),
        });
        let lan = if session.allow_lan
            || lockdown.is_some_and(|item| item.lan)
            || session.shared_proxy.is_some()
        {
            Some(&session.lan)
        } else {
            None
        };
        return pf::render(&PfRules {
            scope: session.scope,
            allow_lan: session.allow_lan,
            lan,
            engines: Some(helper_user),
            proxy_helper: session.system_proxy.then_some(helper_user),
            hold: None,
            tunnel: session.tunnel.as_ref(),
            shared_proxy: session.shared_proxy,
            lockdown,
        });
    }
    if let Some(lockdown) = shared.lockdown {
        return pf::render(&PfRules {
            scope: ProtectionScope::AllTraffic,
            allow_lan: lockdown.allow_lan,
            lan: lockdown.allow_lan.then_some(&shared.lockdown_lan),
            engines: None,
            proxy_helper: None,
            hold: None,
            tunnel: None,
            shared_proxy: None,
            lockdown: Some(PfLockdown {
                lan: lockdown.allow_lan,
                helper: Some(helper_user),
            }),
        });
    }
    // Hold after crash or upgrade stop.
    pf::render(&PfRules {
        scope: ProtectionScope::AllTraffic,
        allow_lan: false,
        lan: None,
        engines: None,
        proxy_helper: None,
        hold: Some(helper_user),
        tunnel: None,
        shared_proxy: None,
        lockdown: None,
    })
}

#[derive(Debug)]
pub(crate) struct PfBackend {
    anchor: Anchor,
}

impl PfBackend {
    pub(crate) fn new() -> Self {
        Self {
            anchor: Anchor {
                pf: Arc::new(SystemPf),
                shared: Arc::new(Mutex::new(Shared::default())),
                paths: Paths::default(),
                helper_user: PfUser::new(HELPER_USER).expect("valid static pf user"),
            },
        }
    }
}

impl Default for PfBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn boot_daemon_available() -> bool {
    Path::new(LOCKDOWN_PLIST).is_file()
        && Command::new("/bin/launchctl")
            .args(["print", "system/io.github.eoftgge.rosetun.lockdown"])
            .output()
            .is_ok_and(|output| output.status.success())
        && Command::new("/bin/launchctl")
            .args(["print-disabled", "system"])
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && boot_daemon_enabled(&String::from_utf8_lossy(&output.stdout))
            })
}

fn boot_daemon_enabled(disabled_overrides: &str) -> bool {
    disabled_overrides.lines().all(|line| {
        let Some((label, value)) = line.split_once("=>") else {
            return true;
        };
        label.trim().trim_matches('"') != LOCKDOWN_LABEL
            || matches!(value.trim(), "enabled" | "false")
    })
}

fn active_anchor(pf: &dyn Pf) -> Result<Option<String>, RoutingError> {
    if !pf.is_enabled() || !pf.has_anchor_hook() {
        return Ok(None);
    }
    pf.list_anchor()
}

impl RoutingBackend for PfBackend {
    fn name(&self) -> &'static str {
        "macos-pf"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        ProtectionCapabilities {
            kill_switch: true,
            lockdown: boot_daemon_available(),
        }
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        self.anchor.pf.preflight()
    }

    fn verify_protection(&self) -> Result<ProtectionCheck, RoutingError> {
        let mut shared = self.anchor.lock();
        if shared.frozen || !shared.expects_anchor() {
            return Ok(ProtectionCheck::Intact);
        }
        let current = active_anchor(self.anchor.pf.as_ref())?
            .as_deref()
            .map(pf::normalized);
        if current.is_some() && current == shared.written {
            return Ok(ProtectionCheck::Intact);
        }
        let rendered = render_shared(&shared, &self.anchor.helper_user);
        self.anchor.pf.apply(&rendered)?;
        let listing = active_anchor(self.anchor.pf.as_ref())?.ok_or_else(|| {
            RoutingError::Route("the pf anchor is not active after repair".into())
        })?;
        shared.written = Some(pf::normalized(&listing));
        Ok(ProtectionCheck::Restored)
    }

    fn begin_protection(
        &mut self,
        plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        let mut shared = self.anchor.lock();
        self.anchor.ensure_loaded(&mut shared)?;
        self.anchor.change(&mut shared, |state| {
            state.hold = false;
            state.session = Some(SessionRules::of(plan, None));
        })?;
        Ok(RoutingGuard::from_session(PfSession {
            anchor: self.anchor.clone(),
            active: true,
        }))
    }

    fn lockdown_status(&self) -> Result<LockdownStatus, RoutingError> {
        let mut shared = self.anchor.lock();
        self.anchor.ensure_loaded(&mut shared)?;
        if shared.hold {
            return Ok(LockdownStatus {
                enabled: true,
                complete: true,
                allow_lan: false,
                private_networks: false,
                sublayer_weight: None,
                upgrade_hold: true,
                hold_after_crash: !shared.stopped_for_upgrade,
            });
        }
        if let Some(rules) = shared.lockdown {
            return Ok(LockdownStatus {
                enabled: true,
                complete: true,
                allow_lan: rules.allow_lan,
                private_networks: rules.private_networks,
                sublayer_weight: None,
                upgrade_hold: false,
                hold_after_crash: false,
            });
        }
        Ok(LockdownStatus::default())
    }

    fn enable_lockdown(
        &self,
        lan: Option<&LanAccess>,
        _apps: &LockdownApps,
    ) -> Result<LockdownStatus, RoutingError> {
        let mut shared = self.anchor.lock();
        self.anchor.ensure_loaded(&mut shared)?;
        if shared.lockdown.is_none() && !boot_daemon_available() {
            return Err(RoutingError::Route(
                "the Lockdown boot daemon is not available".into(),
            ));
        }
        let rules = LockdownRules {
            allow_lan: lan.is_some(),
            private_networks: lan.is_some_and(|access| access.private_networks),
        };
        let lan_access = lan.cloned().unwrap_or_default();
        if shared.hold {
            shared.requested = Some(rules);
            shared.requested_lan = lan_access;
            return Ok(LockdownStatus {
                enabled: true,
                complete: true,
                allow_lan: rules.allow_lan,
                private_networks: rules.private_networks,
                sublayer_weight: None,
                upgrade_hold: true,
                hold_after_crash: !shared.stopped_for_upgrade,
            });
        }
        let before = shared.lockdown;
        state::write(&self.anchor.paths.record, rules.saved()).map_err(|error| {
            RoutingError::Route(format!("cannot write the Lockdown record: {error}"))
        })?;
        if let Err(error) = self.anchor.change(&mut shared, |state| {
            state.lockdown = Some(rules);
            state.lockdown_lan = lan_access;
        }) {
            restore_record(&self.anchor.paths.record, before);
            return Err(error);
        }
        Ok(LockdownStatus {
            enabled: true,
            complete: true,
            allow_lan: rules.allow_lan,
            private_networks: rules.private_networks,
            sublayer_weight: None,
            upgrade_hold: false,
            hold_after_crash: false,
        })
    }

    fn disable_lockdown(&self) -> Result<bool, RoutingError> {
        let mut shared = self.anchor.lock();
        self.anchor.ensure_loaded(&mut shared)?;
        let was_active = shared.lockdown.is_some() || shared.hold;
        let before = shared.lockdown;
        state::remove(&self.anchor.paths.record).map_err(|error| {
            RoutingError::Route(format!("cannot remove the Lockdown record: {error}"))
        })?;
        if let Err(error) = self.anchor.change(&mut shared, |state| {
            state.lockdown = None;
            state.lockdown_lan = LanAccess::default();
            state.hold = false;
            state.requested = None;
            state.requested_lan = LanAccess::default();
        }) {
            restore_record(&self.anchor.paths.record, before);
            return Err(error);
        }
        Ok(was_active)
    }

    fn end_upgrade_hold(&self) -> Result<(), RoutingError> {
        let mut shared = self.anchor.lock();
        self.anchor.ensure_loaded(&mut shared)?;
        if !shared.hold {
            return Ok(());
        }
        let rules = shared.requested.unwrap_or_default();
        let lan = std::mem::take(&mut shared.requested_lan);
        state::write(&self.anchor.paths.record, rules.saved()).map_err(|error| {
            RoutingError::Route(format!("cannot write the Lockdown record: {error}"))
        })?;
        self.anchor.change(&mut shared, |state| {
            state.hold = false;
            state.requested = None;
            state.lockdown = Some(rules);
            state.lockdown_lan = lan;
        })
    }

    fn permit_in_lockdown(&mut self, _binaries: &[&Path]) -> Result<RoutingGuard, RoutingError> {
        // Under macOS pf, outbound probe workers run under `HELPER_USER` and
        // already receive helper permits when a session is active; for probes
        // while disconnected, temporarily permit `HELPER_USER` TCP/UDP.
        let mut shared = self.anchor.lock();
        self.anchor.ensure_loaded(&mut shared)?;
        if shared.session.is_some() || shared.lockdown.is_none() {
            return Ok(RoutingGuard::new(|| Ok(())));
        }
        let anchor = self.anchor.clone();
        let rules = pf::render(&PfRules {
            scope: ProtectionScope::AllTraffic,
            allow_lan: shared.lockdown.is_some_and(|item| item.allow_lan),
            lan: shared
                .lockdown
                .is_some_and(|item| item.allow_lan)
                .then_some(&shared.lockdown_lan),
            engines: Some(&self.anchor.helper_user),
            proxy_helper: None,
            hold: None,
            tunnel: None,
            shared_proxy: None,
            lockdown: shared.lockdown.map(|item| PfLockdown {
                lan: item.allow_lan,
                helper: Some(&self.anchor.helper_user),
            }),
        });
        self.anchor.pf.apply(&rules)?;
        Ok(RoutingGuard::new(move || {
            let mut shared = anchor.lock();
            if shared.session.is_none() && shared.lockdown.is_some() && !shared.frozen {
                let restored = render_shared(&shared, &anchor.helper_user);
                anchor.pf.apply(&restored)?;
                shared.written = anchor.read_back(&shared);
            }
            Ok(())
        }))
    }

    fn keep_protection_on_stop(&self) {
        let mut shared = self.anchor.lock();
        shared.frozen = true;
        if shared.expects_anchor() {
            let _ = state::mark_upgrade_stop(&self.anchor.paths.upgrade_stop);
        }
    }

    fn release_on_stop(&self) -> Result<(), RoutingError> {
        let mut shared = self.anchor.lock();
        if shared.frozen {
            return Ok(());
        }
        if shared.hold {
            self.anchor.change(&mut shared, |state| {
                state.hold = false;
            })?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct PfSession {
    anchor: Anchor,
    active: bool,
}

impl ProtectionSession for PfSession {
    fn prepare_reconnect(
        &mut self,
        plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<(), RoutingError> {
        let mut shared = self.anchor.lock();
        self.anchor.change(&mut shared, |state| {
            state.session = Some(SessionRules::of(plan, None));
        })
    }

    fn update_live_policy(
        &mut self,
        plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<(), RoutingError> {
        let mut shared = self.anchor.lock();
        let existing_tunnel = shared
            .session
            .as_ref()
            .and_then(|session| session.tunnel.clone());
        self.anchor.change(&mut shared, |state| {
            state.session = Some(SessionRules::of(plan, existing_tunnel));
        })
    }

    fn authorize_tunnel(&mut self, tunnel: &TunnelInterface) -> Result<(), RoutingError> {
        let discovered = tunnel_interface_by_ipv4(tunnel.ipv4)
            .map_err(|error| RoutingError::Tun {
                name: tunnel.alias.clone(),
                reason: error.to_string(),
            })?
            .unwrap_or_else(|| tunnel.alias.clone());
        let iface = InterfaceName::new(&discovered)?;
        let mut shared = self.anchor.lock();
        self.anchor.change(&mut shared, |state| {
            if let Some(session) = &mut state.session {
                session.tunnel = Some(iface);
            }
        })
    }

    fn permit_probe_binary(&mut self, _binary: &Path) -> Result<(), RoutingError> {
        Ok(())
    }

    fn remove_probe_binary(&mut self, _binary: &Path) -> Result<(), RoutingError> {
        Ok(())
    }

    fn set_lockdown(&mut self, _lockdown: bool) -> Result<(), RoutingError> {
        // pf uses one anchor for both session and Lockdown; no separate sublayer migration.
        Ok(())
    }

    fn teardown(&mut self) -> Result<(), RoutingError> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        let mut shared = self.anchor.lock();
        self.anchor.change(&mut shared, |state| {
            state.session = None;
        })
    }
}

impl Drop for PfSession {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

fn restore_record(path: &Path, before: Option<LockdownRules>) {
    match before {
        Some(rules) => {
            let _ = state::write(path, rules.saved());
        }
        None => {
            let _ = state::remove(path);
        }
    }
}

/// Boot-time LaunchDaemon entry: loads Lockdown's `pf` anchor from its disk
/// record before any network is used.
pub(crate) fn restore_at_boot() -> Result<BootRestore, RoutingError> {
    let pf = SystemPf;
    // At macOS startup `com.apple.pfctl` loads `/etc/pf.conf` (and therefore
    // `pf-anchor.conf`) while leaving `pf` disabled. Only treat the anchor as
    // already in place when `pf` is actually enabled in the kernel.
    if active_anchor(&pf)?.is_some() {
        return Ok(BootRestore::AlreadyInPlace);
    }
    let stored = state::read(Path::new(state::STATE_FILE));
    match stored {
        Stored::Missing => Ok(BootRestore::Off),
        Stored::Saved(saved) => {
            let boot_lan = LanAccess {
                private_networks: saved.private_networks,
                ..LanAccess::default()
            };
            let rules = pf::render(&PfRules {
                scope: ProtectionScope::AllTraffic,
                allow_lan: saved.allow_lan,
                lan: saved.allow_lan.then_some(&boot_lan),
                engines: None,
                proxy_helper: None,
                hold: None,
                tunnel: None,
                shared_proxy: None,
                lockdown: Some(PfLockdown {
                    lan: saved.allow_lan,
                    helper: None,
                }),
            });
            pf.apply(&rules)?;
            Ok(BootRestore::On {
                allow_lan: saved.allow_lan,
            })
        }
        Stored::Corrupt(reason) => {
            let rules = pf::render(&PfRules {
                scope: ProtectionScope::AllTraffic,
                allow_lan: false,
                lan: None,
                engines: None,
                proxy_helper: None,
                hold: None,
                tunnel: None,
                shared_proxy: None,
                lockdown: Some(PfLockdown {
                    lan: false,
                    helper: None,
                }),
            });
            pf.apply(&rules)?;
            Ok(BootRestore::Corrupt { reason })
        }
    }
}

/// Emergency `reset-firewall`: flushes Rosetun's `pf` anchor and removes
/// Lockdown's disk record.
pub(crate) fn reset_firewall() -> Result<FirewallReset, RoutingError> {
    let pf = SystemPf;
    let had_table = pf.list_anchor()?.is_some();
    pf.flush()?;
    let had_record = state::remove(Path::new(state::STATE_FILE)).map_err(|error| {
        RoutingError::Route(format!("cannot remove the Lockdown record: {error}"))
    })?;
    Ok(FirewallReset {
        table: had_table,
        record: had_record,
    })
}

pub(crate) fn lockdown_status() -> Result<LockdownStatus, RoutingError> {
    PfBackend::new().lockdown_status()
}

pub(crate) fn lockdown_enable(
    lan: Option<&LanAccess>,
    apps: &LockdownApps,
) -> Result<LockdownStatus, RoutingError> {
    PfBackend::new().enable_lockdown(lan, apps)
}

pub(crate) fn lockdown_disable() -> Result<bool, RoutingError> {
    PfBackend::new().disable_lockdown()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PfState {
        enabled: bool,
        hook: bool,
    }

    impl Pf for PfState {
        fn preflight(&self) -> Result<(), RoutingError> {
            Ok(())
        }

        fn is_enabled(&self) -> bool {
            self.enabled
        }

        fn has_anchor_hook(&self) -> bool {
            self.hook
        }

        fn apply(&self, _rules: &str) -> Result<(), RoutingError> {
            panic!("reading the active anchor must not apply rules");
        }

        fn flush(&self) -> Result<(), RoutingError> {
            panic!("reading the active anchor must not flush rules");
        }

        fn list_anchor(&self) -> Result<Option<String>, RoutingError> {
            Ok(Some("block drop all".into()))
        }
    }

    #[test]
    fn an_installed_anchor_is_only_active_with_pf_enabled_and_a_hook() {
        for enabled in [false, true] {
            for hook in [false, true] {
                let pf = PfState { enabled, hook };
                assert_eq!(active_anchor(&pf).unwrap().is_some(), enabled && hook);
            }
        }
    }

    #[test]
    fn lockdown_requires_its_own_boot_daemon_not_to_be_disabled() {
        assert!(boot_daemon_enabled("disabled services = {\n}"));
        assert!(boot_daemon_enabled(&format!(
            "\"{LOCKDOWN_LABEL}\" => enabled"
        )));
        assert!(!boot_daemon_enabled(&format!(
            "\"{LOCKDOWN_LABEL}\" => disabled"
        )));
        assert!(!boot_daemon_enabled(&format!(
            "\"{LOCKDOWN_LABEL}\" => true"
        )));
        assert!(boot_daemon_enabled(
            "\"io.github.eoftgge.rosetun.helper\" => disabled"
        ));
    }
}
