#[cfg(target_os = "linux")]
pub mod cgroup;
pub mod errors;
pub mod lan;
#[cfg(target_os = "linux")]
mod nftables;
pub mod pf;
pub mod platform;
mod route;
pub mod upgrade_hold;

pub use errors::RoutingError;
pub use platform::backend;
#[cfg(target_os = "linux")]
pub use platform::backend_with_cgroups;
pub use platform::{
    TunnelAdapterState, tunnel_adapter_present, tunnel_adapter_state, tunnel_interface_by_ipv4,
};
pub use rosetun_config::ProtectionCapabilities;
pub use route::route_interface;

/// Lockdown: persistent WFP objects that keep the machine blocked outside the
/// tunnel while disconnected, after a service crash and across reboots. The
/// objects themselves are the only record of whether it is on.
pub mod lockdown {
    use crate::{LockdownApps, LockdownStatus, RoutingError};

    /// Only the connected session owns this guard. No persistent or boot permits.
    pub fn permit_virtual_networks(
        tunnel: &crate::TunnelInterface,
    ) -> Result<crate::RoutingGuard, RoutingError> {
        crate::platform::permit_virtual_networks(tunnel)
    }

    /// Only the connected session owns this guard. No persistent or boot permits.
    pub fn permit_server_ports(ports: &[u16]) -> Result<crate::RoutingGuard, RoutingError> {
        crate::platform::permit_server_ports(ports)
    }

    /// Reads which Lockdown objects exist.
    pub fn status() -> Result<LockdownStatus, RoutingError> {
        crate::platform::lockdown_status()
    }

    /// Adds what is missing and removes what no longer applies, in one
    /// transaction, then flushes the change to disk.
    pub fn enable(
        lan: Option<&crate::lan::LanAccess>,
        apps: &LockdownApps,
    ) -> Result<LockdownStatus, RoutingError> {
        crate::platform::lockdown_enable(lan, apps)
    }

    /// Removes every Lockdown object by its fixed key, in one transaction,
    /// then flushes. Absent objects are not an error; returns whether anything
    /// was removed. Fails with `FWP_E_IN_USE` while a running session still
    /// has filters in the Lockdown sublayer.
    pub fn disable() -> Result<bool, RoutingError> {
        crate::platform::lockdown_disable()
    }

    /// Linux/macOS, at boot: Lockdown's firewall rules from its record, before any network.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn restore_at_boot() -> Result<crate::BootRestore, RoutingError> {
        crate::platform::restore_at_boot()
    }

    /// Linux/macOS, `reset-firewall`: removes Rosetun's firewall rules and Lockdown's record.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn reset_firewall() -> Result<crate::FirewallReset, RoutingError> {
        crate::platform::reset_firewall()
    }
}

/// What one `release_broadcast_route` did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteRelease {
    pub removed: usize,
    /// The first Windows error code.
    pub failure: Option<u32>,
}

/// What the boot unit did (Linux/macOS).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootRestore {
    /// No record: Lockdown is off.
    Off,
    On {
        allow_lan: bool,
    },
    /// The record could not be trusted: Lockdown's set went up without the
    /// local network.
    Corrupt {
        reason: String,
    },
    /// Rosetun's table was there already; it is the service's and stays.
    AlreadyInPlace,
}

/// What `reset-firewall` removed (Linux/macOS).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallReset {
    pub table: bool,
    pub record: bool,
}

/// The computer's own segment: the connected networks of its physical
/// adapters, minus what `query` excludes. Empty where the platform has no
/// segment support.
pub fn lan_segment(query: &lan::SegmentQuery<'_>) -> std::io::Result<lan::SegmentScan> {
    platform::lan_segment(query)
}

/// The firewall's whole ruleset as JSON, to see what other programs redirect (Linux;
/// `Unsupported` elsewhere). Needs the rights the service has.
pub fn ruleset_json() -> Result<String, RoutingError> {
    platform::ruleset_json()
}

/// Where a shared local proxy listens besides loopback, where no filter limits
/// who reaches it (Linux): the private addresses of the physical interfaces.
/// Nothing where filters do it instead.
pub fn shared_proxy_addresses() -> Vec<std::net::IpAddr> {
    platform::shared_proxy_addresses()
}

/// Sends limited broadcast that no program chose an adapter for to the local
/// network: takes the system's route for it off the validated tunnel (Windows;
/// nothing elsewhere). Safe to call repeatedly. The route comes back with the
/// next adapter.
pub fn release_broadcast_route(tunnel: &TunnelInterface) -> RouteRelease {
    platform::release_broadcast_route(tunnel)
}

/// Choose the physical default route: a probe engine without its own TUN would
/// otherwise follow the connected session's default route back into that tunnel.
pub fn physical_default_interface(exclude_alias: &str) -> Option<String> {
    platform::physical_default_interface(exclude_alias)
}

pub type PrepareClosure =
    Box<dyn FnMut(&RoutingPlan, &[&std::path::Path]) -> Result<(), RoutingError> + Send>;
pub type AuthorizeClosure = Box<dyn FnMut(&TunnelInterface) -> Result<(), RoutingError> + Send>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionScope {
    /// Kill switch: outside the tunnel only the engine, loopback and DHCP pass.
    AllTraffic,
    /// DNS lock: only port 53 is confined to the tunnel; other traffic is untouched.
    DnsOnly,
    /// A shared local proxy without a kill switch: outbound is untouched, and
    /// only the proxy's port is limited to the computer's own networks.
    SharedProxy,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RoutingPlan {
    /// Service executable that owns the running SystemProxy data plane.
    pub proxy_application: Option<std::path::PathBuf>,
    pub scope: ProtectionScope,
    /// "Local network": other programs may reach what `lan` holds. Ignored
    /// for DNS-only protection.
    pub allow_lan: bool,
    /// The segment and options "Local network" opens; only with `allow_lan`.
    pub lan: lan::LanAccess,
    /// Puts the session's filters into the Lockdown sublayer instead of the
    /// Rosetun one, above Lockdown's own block.
    pub lockdown: bool,
    /// The local proxy's port when other devices may use it: from the
    /// networks `lan.segment` holds and from nowhere else.
    pub shared_proxy: Option<u16>,
}

impl std::fmt::Debug for RoutingPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingPlan")
            .field("system_proxy", &self.proxy_application.is_some())
            .field("scope", &self.scope)
            .field("allow_lan", &self.allow_lan)
            .field("lan", &self.lan)
            .field("lockdown", &self.lockdown)
            .field("shared_proxy", &self.shared_proxy)
            .finish()
    }
}

/// What exists of Lockdown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LockdownStatus {
    /// The Lockdown provider exists.
    pub enabled: bool,
    /// Provider, sublayer and every filter of the base set are present, and
    /// with `allow_lan` every LAN filter too. Application permits are not
    /// counted: a missing program has none.
    pub complete: bool,
    pub allow_lan: bool,
    /// "Private networks behind the router" is part of the LAN set.
    pub private_networks: bool,
    /// The weight BFE stored for the sublayer, which may differ from the one
    /// requested.
    pub sublayer_weight: Option<u16>,
    /// The objects are an upgrade's hold, not a Lockdown the user turned on
    /// (see `upgrade_hold`). Only with `enabled`.
    pub upgrade_hold: bool,
    /// The hold was left by a crash rather than a stop for an upgrade. Only
    /// with `upgrade_hold`; Linux alone tells them apart, as a crash leaves
    /// nothing behind on Windows.
    pub hold_after_crash: bool,
}

/// Programs Lockdown permits by application ID so a subscription can be
/// updated without the tunnel. `None` (a program that is not installed) adds
/// no permit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockdownApps {
    /// The GUI and the CLI get DNS and TCP to any port, only while no session
    /// runs: a session under Lockdown removes their permits in the
    /// transaction that adds its own filters, and the service passes `None`
    /// for both while a session's filters stay.
    pub gui: Option<std::path::PathBuf>,
    pub cli: Option<std::path::PathBuf>,
    /// The service itself, permitted DNS only: it resolves server names
    /// with its own queries, since the system resolver's are blocked.
    pub service: Option<std::path::PathBuf>,
}

/// What a look at the protection in the system found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionCheck {
    /// It is as this service wrote it, or nothing is expected.
    Intact,
    /// Something else changed or removed it, and it has been put back.
    Restored,
}

pub trait RoutingBackend: std::fmt::Debug + Send {
    fn name(&self) -> &'static str;

    /// What this backend implements, which the helper reports to clients.
    /// No default: a new backend has to answer, and answer for what it
    /// does, not for whether `preflight` passes at this moment.
    fn capabilities(&self) -> ProtectionCapabilities;

    fn preflight(&self) -> Result<(), RoutingError>;

    /// Whether the protection in the system is still what this service
    /// wrote, and puts it back if not. Only where another program can remove
    /// it without the service knowing and nothing else holds it in place:
    /// nftables' `flush ruleset`. WFP keeps a dynamic session's filters away
    /// from anyone else's session.
    fn verify_protection(&self) -> Result<ProtectionCheck, RoutingError> {
        Ok(ProtectionCheck::Intact)
    }

    /// Why the kill switch is not available, in words for an error message,
    /// when `capabilities` says so.
    fn unavailable_reason(&self) -> Option<String> {
        None
    }

    /// Installs bootstrap protection before the engine starts. The returned
    /// guard owns the platform protection session until disconnect.
    fn begin_protection(
        &mut self,
        plan: &RoutingPlan,
        engine_binaries: &[&std::path::Path],
    ) -> Result<RoutingGuard, RoutingError>;

    fn lockdown_status(&self) -> Result<LockdownStatus, RoutingError> {
        Ok(LockdownStatus::default())
    }

    /// Ensures Lockdown's persistent sublayer exists before a live session
    /// moves its permits into it, so the persistent block never lands before
    /// the session's permits. No-op on platforms without a separate sublayer.
    fn prepare_lockdown_sublayer(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    /// `lan` with "Local network" on.
    fn enable_lockdown(
        &self,
        _lan: Option<&lan::LanAccess>,
        _apps: &LockdownApps,
    ) -> Result<LockdownStatus, RoutingError> {
        Err(RoutingError::Unsupported)
    }

    fn disable_lockdown(&self) -> Result<bool, RoutingError> {
        Err(RoutingError::Unsupported)
    }

    /// Keeps Lockdown and drops the upgrade hold's marker, so Lockdown is the
    /// user's from now on. Disabling Lockdown removes the marker anyway.
    fn end_upgrade_hold(&self) -> Result<(), RoutingError> {
        Err(RoutingError::Unsupported)
    }

    /// Permits these programs in the Lockdown sublayer for as long as the
    /// guard lives, for server checks while no session is running.
    fn permit_in_lockdown(
        &mut self,
        _binaries: &[&std::path::Path],
    ) -> Result<RoutingGuard, RoutingError> {
        Err(RoutingError::Unsupported)
    }

    /// Permits temporary inbound IPv4 TCP server ports in the Lockdown sublayer
    /// for as long as the guard lives.
    fn permit_server_ports(&self, _ports: &[u16]) -> Result<RoutingGuard, RoutingError> {
        Err(RoutingError::Unsupported)
    }

    /// Permits supported guest virtual networks through `tunnel` in the
    /// Lockdown sublayer for as long as the guard lives.
    fn permit_virtual_networks(
        &self,
        _tunnel: &TunnelInterface,
    ) -> Result<RoutingGuard, RoutingError> {
        Err(RoutingError::Unsupported)
    }

    /// A client connected: programs Lockdown permits by where they run, not
    /// by their file (Linux scopes), may have appeared or been made again.
    /// Nothing elsewhere.
    fn refresh_lockdown_programs(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    /// The service stops for a package upgrade, before the session's
    /// teardown: from here on it changes no rule, so whatever closes the
    /// network keeps closing it for the new version to find, as after a
    /// crash. Nothing on Windows, where the installer places its own hold.
    fn keep_protection_on_stop(&self) {}

    /// The service stops normally, after the session's teardown: removes
    /// what only a crash may leave behind. Nothing on Windows, where a
    /// dynamic WFP session dies with the process anyway and the upgrade
    /// hold must outlive the installer's stop.
    fn release_on_stop(&self) -> Result<(), RoutingError> {
        Ok(())
    }
}

/// A tunnel interface that the routing backend can authorize.
///
/// Platform routing discovers the concrete OS identity itself. On Windows this
/// means resolving `alias` to an interface LUID and validating `ipv4` before
/// adding `FWPM_CONDITION_IP_LOCAL_INTERFACE` filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInterface {
    pub alias: String,
    pub ipv4: std::net::Ipv4Addr,
}

impl TryFrom<&rosetun_config::TunSettings> for TunnelInterface {
    type Error = RoutingError;

    fn try_from(settings: &rosetun_config::TunSettings) -> Result<Self, Self::Error> {
        let (address, _) = settings
            .ipv4
            .split_once('/')
            .ok_or_else(|| RoutingError::Tun {
                name: settings.name.clone(),
                reason: "the IPv4 address must use CIDR notation".to_owned(),
            })?;
        let ipv4 = address.parse().map_err(|error| RoutingError::Tun {
            name: settings.name.clone(),
            reason: format!("invalid IPv4 address: {error}"),
        })?;

        Ok(Self {
            alias: settings.name.clone(),
            ipv4,
        })
    }
}

pub(crate) trait ProtectionSession: std::fmt::Debug + Send {
    /// Removes stale tunnel authorization and updates bootstrap protection
    /// atomically, without closing the existing protection session.
    fn prepare_reconnect(
        &mut self,
        plan: &RoutingPlan,
        engine_binaries: &[&std::path::Path],
    ) -> Result<(), RoutingError>;
    /// Changes bootstrap protection while preserving the active tunnel's authorization.
    fn update_live_policy(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&std::path::Path],
    ) -> Result<(), RoutingError> {
        Err(RoutingError::Unsupported)
    }
    fn authorize_tunnel(&mut self, tunnel: &TunnelInterface) -> Result<(), RoutingError>;
    fn authorize_native_listeners(
        &mut self,
        _application: &std::path::Path,
        _listeners: &[(std::net::IpAddr, u16)],
    ) -> Result<(), RoutingError> {
        Err(RoutingError::Unsupported)
    }
    fn permit_probe_binary(&mut self, binary: &std::path::Path) -> Result<(), RoutingError>;
    fn remove_probe_binary(&mut self, binary: &std::path::Path) -> Result<(), RoutingError>;
    /// Moves every filter of the session into the Lockdown sublayer or back,
    /// in one transaction, so there is no moment without them.
    fn set_lockdown(&mut self, lockdown: bool) -> Result<(), RoutingError>;
    fn teardown(&mut self) -> Result<(), RoutingError>;
}

pub struct RoutingGuard {
    session: Option<Box<dyn ProtectionSession>>,
}

impl std::fmt::Debug for RoutingGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingGuard")
            .field("armed", &self.session.is_some())
            .finish()
    }
}

impl RoutingGuard {
    pub fn new(revert: impl FnOnce() -> Result<(), RoutingError> + Send + 'static) -> Self {
        Self::new_with_authorizer(|_| Ok(()), revert)
    }

    /// Creates a guard whose phase-2 authorization is implemented by closures.
    ///
    /// This is intended for routing backends that do not need a dedicated
    /// platform session type but still need to authorize a discovered tunnel.
    pub fn new_with_authorizer(
        authorize: impl FnMut(&TunnelInterface) -> Result<(), RoutingError> + Send + 'static,
        revert: impl FnOnce() -> Result<(), RoutingError> + Send + 'static,
    ) -> Self {
        Self::new_with_reconnector(|_, _| Err(RoutingError::Unsupported), authorize, revert)
    }

    /// Creates a guard with explicit protected-reconnect support.
    pub fn new_with_reconnector(
        prepare: impl FnMut(&RoutingPlan, &[&std::path::Path]) -> Result<(), RoutingError>
        + Send
        + 'static,
        authorize: impl FnMut(&TunnelInterface) -> Result<(), RoutingError> + Send + 'static,
        revert: impl FnOnce() -> Result<(), RoutingError> + Send + 'static,
    ) -> Self {
        Self {
            session: Some(Box::new(ClosureSession {
                prepare: Box::new(prepare),
                live_policy: None,
                authorize: Box::new(authorize),
                lockdown: Box::new(|_| Ok(())),
                revert: Some(Box::new(revert)),
            })),
        }
    }

    /// Creates a guard whose `update_live_policy` uses a dedicated closure so
    /// tests can distinguish in-place policy updates from `prepare_reconnect`.
    pub fn new_with_live_policy(
        prepare: impl FnMut(&RoutingPlan, &[&std::path::Path]) -> Result<(), RoutingError>
        + Send
        + 'static,
        live_policy: impl FnMut(&RoutingPlan, &[&std::path::Path]) -> Result<(), RoutingError>
        + Send
        + 'static,
        authorize: impl FnMut(&TunnelInterface) -> Result<(), RoutingError> + Send + 'static,
        revert: impl FnOnce() -> Result<(), RoutingError> + Send + 'static,
    ) -> Self {
        Self {
            session: Some(Box::new(ClosureSession {
                prepare: Box::new(prepare),
                live_policy: Some(Box::new(live_policy)),
                authorize: Box::new(authorize),
                lockdown: Box::new(|_| Ok(())),
                revert: Some(Box::new(revert)),
            })),
        }
    }

    /// A guard whose moves between the Rosetun and Lockdown sublayers are
    /// implemented by a closure; everything else succeeds and does nothing.
    pub fn new_with_lockdown(
        lockdown: impl FnMut(bool) -> Result<(), RoutingError> + Send + 'static,
    ) -> Self {
        Self {
            session: Some(Box::new(ClosureSession {
                prepare: Box::new(|_, _| Ok(())),
                live_policy: None,
                authorize: Box::new(|_| Ok(())),
                lockdown: Box::new(lockdown),
                revert: Some(Box::new(|| Ok(()))),
            })),
        }
    }

    pub fn noop() -> Self {
        Self::new_with_reconnector(|_, _| Ok(()), |_| Ok(()), || Ok(()))
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) fn from_session(session: impl ProtectionSession + 'static) -> Self {
        Self {
            session: Some(Box::new(session)),
        }
    }

    pub fn prepare_reconnect(
        &mut self,
        plan: &RoutingPlan,
        engine_binaries: &[&std::path::Path],
    ) -> Result<(), RoutingError> {
        self.session
            .as_mut()
            .ok_or_else(|| RoutingError::Route("routing protection is not active".to_owned()))?
            .prepare_reconnect(plan, engine_binaries)
    }

    /// Changes the policy of a running session without clearing its tunnel permits.
    pub fn update_live_policy(
        &mut self,
        plan: &RoutingPlan,
        engine_binaries: &[&std::path::Path],
    ) -> Result<(), RoutingError> {
        self.session
            .as_mut()
            .ok_or_else(|| RoutingError::Route("routing protection is not active".to_owned()))?
            .update_live_policy(plan, engine_binaries)
    }

    /// Adds phase-2 authorization after the engine has created its TUN adapter.
    pub fn authorize_tunnel(&mut self, tunnel: &TunnelInterface) -> Result<(), RoutingError> {
        match self.session.as_mut() {
            Some(session) => session.authorize_tunnel(tunnel),
            None => Err(RoutingError::Route(
                "routing protection is not active".to_owned(),
            )),
        }
    }

    pub fn permit_probe_binary(&mut self, binary: &std::path::Path) -> Result<(), RoutingError> {
        self.session
            .as_mut()
            .ok_or_else(|| RoutingError::Route("routing protection is not active".to_owned()))?
            .permit_probe_binary(binary)
    }

    /// Authorizes only translated TCP from each configured synthetic peer.
    pub fn authorize_native_listeners(
        &mut self,
        application: &std::path::Path,
        listeners: &[(std::net::IpAddr, u16)],
    ) -> Result<(), RoutingError> {
        self.session
            .as_mut()
            .ok_or_else(|| RoutingError::Route("routing protection is not active".to_owned()))?
            .authorize_native_listeners(application, listeners)
    }

    pub fn remove_probe_binary(&mut self, binary: &std::path::Path) -> Result<(), RoutingError> {
        match self.session.as_mut() {
            Some(session) => session.remove_probe_binary(binary),
            None => Ok(()),
        }
    }

    pub fn set_lockdown(&mut self, lockdown: bool) -> Result<(), RoutingError> {
        self.session
            .as_mut()
            .ok_or_else(|| RoutingError::Route("routing protection is not active".to_owned()))?
            .set_lockdown(lockdown)
    }

    pub fn revert(mut self) -> Result<(), RoutingError> {
        self.revert_in_place()
    }

    pub fn revert_in_place(&mut self) -> Result<(), RoutingError> {
        match self.session.take() {
            Some(mut session) => session.teardown(),
            None => Ok(()),
        }
    }
}

impl Drop for RoutingGuard {
    fn drop(&mut self) {
        if let Some(mut session) = self.session.take()
            && let Err(error) = session.teardown()
        {
            tracing::error!(%error, "failed to tear down routing protection");
        }
    }
}

struct ClosureSession {
    prepare: PrepareClosure,
    live_policy: Option<PrepareClosure>,
    authorize: AuthorizeClosure,
    lockdown: Box<dyn FnMut(bool) -> Result<(), RoutingError> + Send>,
    revert: Option<Box<dyn FnOnce() -> Result<(), RoutingError> + Send>>,
}

impl std::fmt::Debug for ClosureSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClosureSession")
            .field("armed", &self.revert.is_some())
            .finish_non_exhaustive()
    }
}

impl ProtectionSession for ClosureSession {
    fn prepare_reconnect(
        &mut self,
        plan: &RoutingPlan,
        engine_binaries: &[&std::path::Path],
    ) -> Result<(), RoutingError> {
        (self.prepare)(plan, engine_binaries)
    }

    fn update_live_policy(
        &mut self,
        plan: &RoutingPlan,
        engine_binaries: &[&std::path::Path],
    ) -> Result<(), RoutingError> {
        match self.live_policy.as_mut() {
            Some(live_policy) => live_policy(plan, engine_binaries),
            None => (self.prepare)(plan, engine_binaries),
        }
    }

    fn authorize_tunnel(&mut self, tunnel: &TunnelInterface) -> Result<(), RoutingError> {
        (self.authorize)(tunnel)
    }

    fn permit_probe_binary(&mut self, _binary: &std::path::Path) -> Result<(), RoutingError> {
        Ok(())
    }

    fn remove_probe_binary(&mut self, _binary: &std::path::Path) -> Result<(), RoutingError> {
        Ok(())
    }

    fn set_lockdown(&mut self, lockdown: bool) -> Result<(), RoutingError> {
        (self.lockdown)(lockdown)
    }

    fn teardown(&mut self) -> Result<(), RoutingError> {
        match self.revert.take() {
            Some(revert) => revert(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rosetun_config::TunSettings;

    use super::{RoutingError, TunnelInterface};

    #[test]
    fn tunnel_interface_uses_alias_and_address_from_cidr() {
        let settings = TunSettings {
            name: "rosetun0".to_owned(),
            ipv4: "172.19.0.1/30".to_owned(),
            ..Default::default()
        };

        let tunnel = TunnelInterface::try_from(&settings).expect("valid tunnel settings");

        assert_eq!(tunnel.alias, "rosetun0");
        assert_eq!(tunnel.ipv4, Ipv4Addr::new(172, 19, 0, 1));
    }

    #[test]
    fn tunnel_interface_rejects_an_address_without_prefix() {
        let settings = TunSettings {
            name: "rosetun0".to_owned(),
            ipv4: "172.19.0.1".to_owned(),
            ..Default::default()
        };

        assert!(matches!(
            TunnelInterface::try_from(&settings),
            Err(RoutingError::Tun { .. })
        ));
    }

    #[test]
    fn tunnel_interface_rejects_invalid_ipv4() {
        let settings = TunSettings {
            name: "rosetun0".to_owned(),
            ipv4: "not-an-address/30".to_owned(),
            ..Default::default()
        };

        assert!(matches!(
            TunnelInterface::try_from(&settings),
            Err(RoutingError::Tun { .. })
        ));
    }
}
