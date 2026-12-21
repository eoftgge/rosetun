mod broadcast_route;
mod filters;
pub(super) mod lockdown;
mod physical;
mod policy;
mod segment;
mod session;
mod tunnel;

pub(super) fn adapters() -> std::io::Result<Vec<crate::lan::Adapter>> {
    segment::adapters()
}

pub(super) fn tunnel_adapter_present(alias: &str) -> std::io::Result<bool> {
    tunnel::adapter_present(alias)
}

pub(super) fn tunnel_adapter_state(
    alias: &str,
) -> std::io::Result<Option<crate::TunnelAdapterState>> {
    tunnel::adapter_state(alias)
}

pub(super) fn release_broadcast_route(tunnel: &crate::TunnelInterface) -> crate::RouteRelease {
    broadcast_route::release(tunnel)
}

use session::Engine;
pub use session::NativeTunGuard;

pub(super) fn physical_default_interface(exclude_alias: &str) -> Option<String> {
    physical::physical_default_interface(exclude_alias)
}

use crate::platform::windows::session::WfpProtectionSession;
use crate::{
    LockdownApps, LockdownStatus, ProtectionCapabilities, RoutingBackend, RoutingError,
    RoutingGuard, RoutingPlan,
};

#[derive(Debug, Default)]
pub(super) struct WfpBackend;

impl WfpBackend {
    pub(super) fn new() -> Self {
        Self
    }
}

impl RoutingBackend for WfpBackend {
    fn name(&self) -> &'static str {
        "windows-wfp"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        ProtectionCapabilities {
            kill_switch: true,
            lockdown: true,
        }
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        let session = Engine::dynamic()?;
        let transaction = session.transaction()?;
        session.add_provider_and_sublayer()?;
        transaction.commit()
    }

    fn begin_protection(
        &mut self,
        plan: &RoutingPlan,
        engine_binaries: &[&std::path::Path],
    ) -> Result<RoutingGuard, RoutingError> {
        Ok(RoutingGuard::from_session(WfpProtectionSession::begin(
            plan,
            engine_binaries,
        )?))
    }

    fn lockdown_status(&self) -> Result<LockdownStatus, RoutingError> {
        lockdown::status()
    }

    fn prepare_lockdown_sublayer(&self) -> Result<(), RoutingError> {
        lockdown::prepare_sublayer()
    }

    fn enable_lockdown(
        &self,
        lan: Option<&crate::lan::LanAccess>,
        apps: &LockdownApps,
    ) -> Result<LockdownStatus, RoutingError> {
        lockdown::enable(lan, apps)
    }

    fn disable_lockdown(&self) -> Result<bool, RoutingError> {
        lockdown::disable()
    }

    fn end_upgrade_hold(&self) -> Result<(), RoutingError> {
        lockdown::end_hold()
    }

    fn permit_in_lockdown(
        &mut self,
        binaries: &[&std::path::Path],
    ) -> Result<RoutingGuard, RoutingError> {
        lockdown::permit_programs(binaries)
    }

    fn permit_server_ports(&self, ports: &[u16]) -> Result<RoutingGuard, RoutingError> {
        lockdown::permit_server_ports(ports)
    }

    fn permit_virtual_networks(
        &self,
        tunnel: &crate::TunnelInterface,
    ) -> Result<RoutingGuard, RoutingError> {
        lockdown::permit_virtual_networks(tunnel)
    }
}
