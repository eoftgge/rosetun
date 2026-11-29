use std::fmt::Display;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;

use rosetun_config::{IpPrefix, TunSettings};
use rosetun_dataplane::NativeTunnel;
use rosetun_dataplane::tun::{
    CaptureRoutes, DeviceSettings, LinuxProcessLookup, LinuxRoutes, NativeDevice, PhysicalEgress,
};
use rosetun_ipc::{ErrorCode, HelperError};

use super::system_dns_linux::LinuxSystemDns;

const MARK: NonZeroU32 = NonZeroU32::new(0x5254_0002).expect("the native mark is nonzero");
const TABLE: NonZeroU32 = NonZeroU32::new(0x5254).expect("the native route table is nonzero");
const PRIORITY: u16 = 12420;

pub(super) struct NativeTun {
    dns: Option<LinuxSystemDns>,
    routes: Option<LinuxRoutes>,
    device: Arc<NativeDevice>,
    settings: DeviceSettings,
}

impl NativeTun {
    pub(super) fn open(settings: &TunSettings) -> Result<Self, HelperError> {
        let settings = DeviceSettings::try_from(settings).map_err(route_error)?;
        let device = NativeDevice::open(&settings).map_err(route_error)?;
        Ok(Self {
            dns: None,
            routes: None,
            device: Arc::new(device),
            settings,
        })
    }

    pub(super) fn name(&self) -> Result<String, HelperError> {
        self.device.name().map_err(route_error)
    }

    pub(super) fn tunnel(&self) -> Result<NativeTunnel, HelperError> {
        // Linux egress uses the policy rule and mark rather than the interface
        // index. A positive device index also confirms that it exists.
        let index = NonZeroU32::new(self.device.index().map_err(route_error)?)
            .ok_or_else(|| route_error("native tunnel has no interface index"))?;
        Ok(NativeTunnel {
            device: self.device.clone(),
            settings: self.settings.clone(),
            egress: PhysicalEgress::new(Some(index), self.settings.ipv6.map(|_| index), MARK),
            process: Arc::new(LinuxProcessLookup::default()),
        })
    }

    pub(super) fn capture(
        &mut self,
        lan: &[IpPrefix],
        servers: &[IpAddr],
        auto_route: bool,
    ) -> Result<(), HelperError> {
        let plan = if auto_route {
            CaptureRoutes::plan(&self.settings, lan).map_err(route_error)?
        } else {
            CaptureRoutes::manual()
        };
        let name = self.device.name().map_err(route_error)?;
        self.routes = Some(
            LinuxRoutes::install(
                &name,
                &plan,
                TABLE,
                MARK,
                PRIORITY,
                servers,
                self.settings.ipv6.is_some(),
            )
            .map_err(route_error)?,
        );
        let index =
            i32::try_from(self.device.index().map_err(route_error)?).map_err(route_error)?;
        let mut dns_servers = vec![self.settings.ipv4.peer];
        if let Some(ipv6) = self.settings.ipv6 {
            dns_servers.push(ipv6.peer);
        }
        self.dns = Some(LinuxSystemDns::install(index, dns_servers).map_err(route_error)?);
        Ok(())
    }

    pub(super) fn reconcile_dns(&mut self) {
        if let Some(dns) = self.dns.as_mut() {
            dns.reconcile();
        }
    }

    pub(super) fn dns_servers(&self) -> Vec<IpAddr> {
        if let Some(dns) = &self.dns {
            dns.servers().to_vec()
        } else {
            let mut servers = vec![self.settings.ipv4.peer];
            if let Some(ipv6) = self.settings.ipv6 {
                servers.push(ipv6.peer);
            }
            servers
        }
    }

    pub(super) fn ensure_endpoints(&mut self, servers: &[IpAddr]) -> Result<(), HelperError> {
        self.routes
            .as_mut()
            .ok_or_else(|| route_error("native routes are unavailable"))?
            .ensure_endpoints(servers)
            .map_err(route_error)
    }

    pub(super) fn retain_endpoints(&mut self, servers: &[IpAddr]) {
        if let Some(routes) = self.routes.as_mut()
            && routes.retain_endpoints(servers).is_err()
        {
            tracing::warn!("could not remove a retired native worker route");
        }
    }

    pub(super) fn close(&mut self) -> Result<(), HelperError> {
        if let Some(mut dns) = self.dns.take() {
            dns.close();
        }
        if let Some(routes) = self.routes.as_mut() {
            routes.close().map_err(route_error)?;
        }
        self.routes.take();
        Ok(())
    }
}

pub(super) fn route_error(error: impl Display) -> HelperError {
    HelperError::new(ErrorCode::RoutingFailed, error.to_string())
}
