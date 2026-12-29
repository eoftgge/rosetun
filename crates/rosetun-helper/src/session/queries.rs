//! Caller identity, ownership checks, list-store IPC commands and read-only
//! session queries.

use std::sync::MutexGuard;
use std::time::Instant;

use rosetun_config::{
    ConnectionState, LiveConnection, ProtectionCapabilities, Rule, Status, TunSettings,
};
use rosetun_ipc::transport::{AccountIdentity, PeerIdentity};
use rosetun_ipc::{ConnectRequest, ErrorCode, HelperError, ListFormat, SessionExit};

use super::Helper;
use super::env::RunningEngine;
use super::lock::SessionHolder;
use super::lockdown;
use super::validate::looks_at_programs;
use crate::list_store::{ListChunk, ListStore};

pub(crate) struct Caller {
    pub(super) account: AccountIdentity,
    pub(super) administrator: bool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Caller {
    pub(crate) fn is_administrator(&self) -> bool {
        self.administrator
    }
}

#[cfg(test)]
impl Caller {
    pub(crate) fn fake(sid: &[u8], administrator: bool) -> Self {
        Self {
            account: AccountIdentity::WindowsSid(sid.to_vec()),
            administrator,
        }
    }
}

impl From<PeerIdentity> for Caller {
    fn from(peer: PeerIdentity) -> Self {
        Self {
            account: peer.account().clone(),
            administrator: peer.is_administrator(),
        }
    }
}

impl Helper {
    fn list_store(&self) -> Result<MutexGuard<'_, ListStore>, HelperError> {
        self.shared
            .lists
            .as_ref()
            .ok_or_else(|| HelperError::new(ErrorCode::Internal, "list storage is unavailable"))?
            .lock()
            .map_err(|_| HelperError::new(ErrorCode::Internal, "list storage is unavailable"))
    }

    pub fn list_status(&self, hashes: &[String]) -> Result<Vec<String>, HelperError> {
        self.list_store()?.status(hashes, Instant::now())
    }

    pub fn put_list_chunk(
        &self,
        owner: u64,
        hash: &str,
        format: ListFormat,
        total_size: u64,
        offset: u64,
        data: &str,
    ) -> Result<(), HelperError> {
        self.list_store()?.put_chunk(
            owner,
            ListChunk {
                hash,
                format,
                total_size,
                offset,
                encoded: data,
            },
            Instant::now(),
        )
    }

    pub fn abort_list_uploads(&self, owner: u64) {
        if let Ok(mut store) = self.list_store() {
            store.abort_owner(owner);
        }
    }

    pub(super) fn expire_list_uploads(&self, now: Instant) {
        if let Ok(mut store) = self.list_store() {
            store.expire(now);
        }
    }

    /// The protection this system can give; clients learn it from `Hello`.
    pub fn protection_capabilities(&self) -> ProtectionCapabilities {
        self.protection
    }

    /// Refuses a request for a kill switch this system cannot give, before
    /// anything of the session is touched. A connect never goes ahead
    /// silently without the protection it was asked for; Lockdown asks for
    /// the kill switch too.
    pub(super) fn require_protection(&self, request: &ConnectRequest) -> Result<(), HelperError> {
        let wanted = request.settings.kill_switch || lockdown::read(&self.shared.lockdown).enabled;
        if wanted && !self.protection.kill_switch {
            let message = match self.protection_unavailable.as_deref() {
                Some(reason) => {
                    format!("the kill switch is not available on this system: {reason}")
                }
                None => "the kill switch is not available on this system".to_owned(),
            };
            return Err(HelperError::new(ErrorCode::ProtectionUnavailable, message));
        }
        Ok(())
    }

    /// Refuses rules by program where nothing can tell which program connects,
    /// before anything of the session is touched: a rule that never matches sends
    /// the program's traffic another way without a word.
    pub(super) fn require_program_lookup(
        &self,
        request: &ConnectRequest,
    ) -> Result<(), HelperError> {
        if request.settings.connection_mode == rosetun_config::ConnectionMode::SystemProxy
            && looks_at_programs(&request.effective_rule_set())
        {
            return Err(HelperError::new(
                ErrorCode::UnsupportedRules,
                "rules by program are unavailable in local proxy mode",
            ));
        }
        Ok(())
    }

    pub fn status(&self) -> Status {
        let mut status = self.with_status(|status| status.clone());
        let lockdown = lockdown::read(&self.shared.lockdown);
        status.lockdown = lockdown.enabled && !lockdown.upgrade_hold;
        if lockdown.enabled {
            status.allow_lan = lockdown.allow_lan;
            status.private_networks = lockdown.allow_lan && lockdown.private_networks;
        } else if status.state != ConnectionState::Connected {
            status.allow_lan = false;
            status.private_networks = false;
        }
        status.upgrade_hold = lockdown.enabled && lockdown.upgrade_hold;
        status.protection = self
            .protection_report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state(lockdown);
        status
    }

    pub(crate) fn temporary_rules_as(&self, caller: &Caller) -> Result<Vec<Rule>, HelperError> {
        self.check_owner(caller)?;
        let session = self.session_for(SessionHolder::Query)?;
        self.check_owner(caller)?;
        Ok(session
            .endpoints
            .request()
            .map(|request| request.temporary_rules.clone())
            .unwrap_or_default())
    }

    pub(crate) fn session_inputs_as(
        &self,
        caller: &Caller,
    ) -> Result<rosetun_ipc::SessionInputs, HelperError> {
        self.check_owner(caller)?;
        let session = self.session_for(SessionHolder::Query)?;
        // Custom DNS settings may include a private resolver path.
        let owner = self.shared.owner.lock().map_err(|_| access_denied())?;
        if owner
            .as_ref()
            .is_some_and(|account| account != &caller.account)
        {
            return Err(access_denied());
        }
        let request = session
            .endpoints
            .request()
            .filter(|_| owner.is_some())
            .ok_or_else(|| {
                HelperError::new(ErrorCode::InvalidState, "the tunnel is not connected")
            })?;
        Ok(rosetun_ipc::SessionInputs {
            selection: request.selection.clone(),
            rule_set: request.rule_set.id.clone(),
            settings: request.settings.clone(),
            temporary_rules: request.temporary_rules.clone(),
            exits: session_exits(request),
        })
    }

    pub(crate) fn session_exits_as(
        &self,
        caller: &Caller,
    ) -> Result<Vec<SessionExit>, HelperError> {
        self.check_owner(caller)?;
        let session = self.session_for(SessionHolder::Query)?;
        self.check_owner(caller)?;
        Ok(session
            .endpoints
            .request()
            .map(session_exits)
            .unwrap_or_default())
    }

    /// The running session's connections. Only the account that connected the
    /// tunnel may read them, administrators included: they are its browsing
    /// history. Each request keeps the list collected for a few more seconds.
    pub(crate) fn connections_as(
        &self,
        caller: &Caller,
    ) -> Result<(Vec<LiveConnection>, Vec<LiveConnection>), HelperError> {
        if !self.check_connections_owner(caller)? {
            return Ok((Vec::new(), Vec::new()));
        }
        let session = self.session_for(SessionHolder::Query)?;
        if !self.check_connections_owner(caller)?
            || !session
                .running
                .as_ref()
                .is_some_and(RunningEngine::has_monitor)
        {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut book = self
            .shared
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        book.watch(Instant::now());
        Ok(book.snapshot())
    }

    /// Closes one connection of the running session, for the same account as
    /// [`Self::connections_as`]. Without a session there is nothing to close,
    /// and an id the engine no longer knows is not an error: the connection
    /// may have closed on its own.
    pub(crate) fn close_connection_as(&self, caller: &Caller, id: &str) -> Result<(), HelperError> {
        if !rosetun_dataplane::valid_connection_id(id) {
            return Err(HelperError::new(
                ErrorCode::InvalidRequest,
                "the connection id is empty or too long",
            ));
        }
        if !self.check_connections_owner(caller)? {
            return Ok(());
        }
        let session = self.session_for(SessionHolder::Query)?;
        if !self.check_connections_owner(caller)? {
            return Ok(());
        }
        if let Some(running) = &session.running {
            running.dataplane.dataplane.close_connection(id);
        }
        Ok(())
    }

    /// Returns false without a session owner, so there is nothing to show.
    fn check_connections_owner(&self, caller: &Caller) -> Result<bool, HelperError> {
        let owner = self.shared.owner.lock().map_err(|_| access_denied())?;
        match owner.as_ref() {
            None => Ok(false),
            Some(account) if account == &caller.account => Ok(true),
            Some(_) => Err(HelperError::new(
                ErrorCode::AccessDenied,
                "only the account that connected the tunnel can read its connections",
            )),
        }
    }

    #[cfg(test)]
    pub fn temporary_rules(&self) -> Result<Vec<Rule>, HelperError> {
        self.temporary_rules_as(&test_caller())
    }

    pub(crate) fn diagnostic_log_as(&self, caller: &Caller) -> Result<String, HelperError> {
        self.check_diagnostic_owner(caller)?;
        #[cfg(windows)]
        let text = {
            let dir = crate::host::data_dir::data_dir().map_err(report_log_error)?;
            crate::host::log_file::report_tail(&dir.join("logs")).map_err(report_log_error)?
        };
        #[cfg(not(windows))]
        let text = String::new();
        self.check_diagnostic_owner(caller)?;
        let printable: String = text
            .chars()
            .map(|ch| {
                if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
                    ' '
                } else {
                    ch
                }
            })
            .collect();
        Ok(rosetun_config::redact_report_text(&printable))
    }

    fn check_diagnostic_owner(&self, caller: &Caller) -> Result<(), HelperError> {
        let owner = self.shared.owner.lock().map_err(|_| access_denied())?;
        let last_owner = self.last_owner.lock().map_err(|_| access_denied())?;
        let expected = owner.as_ref().or(last_owner.as_ref());
        if expected != Some(&caller.account) {
            return Err(HelperError::new(
                ErrorCode::AccessDenied,
                "only the account that started the most recent session can read the diagnostic log",
            ));
        }
        Ok(())
    }

    pub(super) fn effective_tun_name(&self, tun: &TunSettings) -> String {
        self.shared.effective_tun_name(tun)
    }

    pub(super) fn check_owner(&self, caller: &Caller) -> Result<(), HelperError> {
        let owner = self.shared.owner.lock().map_err(|_| access_denied())?;
        if owner
            .as_ref()
            .is_some_and(|account| account != &caller.account && !caller.administrator)
        {
            return Err(access_denied());
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn test_caller() -> Caller {
    Caller::fake(b"test-session-owner", false)
}

pub(crate) fn access_denied() -> HelperError {
    HelperError::new(
        ErrorCode::AccessDenied,
        "the tunnel belongs to another account; only that account or an administrator can control it",
    )
}

#[cfg(windows)]
fn report_log_error(_: std::io::Error) -> HelperError {
    HelperError::new(
        ErrorCode::Internal,
        "could not read the helper diagnostic log",
    )
}

fn session_exits(request: &ConnectRequest) -> Vec<SessionExit> {
    request
        .extra_nodes
        .iter()
        .map(|extra| SessionExit {
            exit: extra.exit.clone(),
            selection: extra.selection.clone(),
        })
        .collect()
}
