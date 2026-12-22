//! `rosetun policy`: Lockdown, the kill switch and the ways out of a closed
//! network. The app runs `policy lockdown`, `policy virtual-networks` and
//! `policy server-ports` elevated, so their arguments are a contract with it.

#[cfg(target_os = "macos")]
use std::path::Path;
use std::process::ExitCode;

use rosetun_config::ProtectionCapabilities;
use rosetun_core::{LanAccess, set_lan_access};
use rosetun_ipc::{ClientError, ErrorCode, HelperClient};

use crate::args::PolicyCommand;
use crate::service::{
    load, local_result, open_store, report_helper_error, require_confirmation, try_connect,
    with_helper,
};

pub(crate) fn run(command: PolicyCommand) -> ExitCode {
    match command {
        PolicyCommand::Lockdown {
            state,
            lan,
            no_save,
        } => run_lockdown(state.into(), lan.map(Into::into), no_save),
        PolicyCommand::KillSwitch { state, lan, yes } => {
            local_result(set_kill_switch(state.into(), lan.map(Into::into), yes))
        }
        PolicyCommand::VirtualNetworks { state } => set_virtual_networks(state.into()),
        PolicyCommand::ServerPorts { ports } => set_server_ports(ports.0),
        PolicyCommand::Open => with_helper(open_network),
        PolicyCommand::Reset => reset_firewall(),
    }
}

fn run_lockdown(enabled: bool, lan: Option<LanAccess>, no_save: bool) -> ExitCode {
    // The local network matters only to Lockdown going on, and the way out must
    // not depend on finding the settings of whoever runs it.
    if !enabled {
        if lan.is_some() {
            return local_result(Err("--lan applies only to turning Lockdown on".to_owned()));
        }
        return with_helper(|client| lockdown(client, false, LanAccess::Off));
    }
    let Some(lan) = lan else {
        return match saved_lan() {
            Ok(lan) => {
                // `sudo` reads root's settings, not those of the account that called it.
                if std::env::var_os("SUDO_USER").is_some() {
                    eprintln!(
                        "note: local network access is {}, from root's settings; pass --lan to choose it",
                        lan.as_str()
                    );
                }
                with_helper(|client| lockdown(client, true, lan))
            }
            Err(message) => local_result(Err(message)),
        };
    };
    let code = with_helper(|client| lockdown(client, true, lan));
    if code == ExitCode::SUCCESS
        && !no_save
        && let Err(message) = save_lan(lan)
    {
        eprintln!("{LAN_NOT_SAVED}: {message}");
    }
    code
}

/// Saves the kill switch, for the next connect or reconnect.
pub(crate) fn set_kill_switch(
    enabled: bool,
    lan: Option<LanAccess>,
    yes: bool,
) -> Result<(), String> {
    let mut client = try_connect();
    let protection = client.as_ref().map(HelperClient::protection);
    let lockdown = client
        .as_mut()
        .and_then(|client| client.status().ok())
        .is_some_and(|status| status.lockdown);
    rosetun_core::check_kill_switch(protection, lockdown).map_err(|error| error.to_string())?;
    let (store, config) = load()?;
    if rosetun_core::kill_switch_needs_confirmation(&config.settings, enabled) {
        require_confirmation(
            "In proxy mode the kill switch cuts off every program that ignores the proxy. Turn it on?",
            yes,
        )?;
    }
    if let Some(lan) = lan {
        save_lan(lan)?;
    }
    rosetun_core::set_kill_switch(&store, enabled).map_err(|error| error.to_string())?;
    println!("saved");
    Ok(())
}

fn set_virtual_networks(enabled: bool) -> ExitCode {
    if !cfg!(windows) {
        return local_result(Err(
            "Lockdown virtual networks are available only on Windows".to_owned(),
        ));
    }
    with_helper(|client| exception_result(client.set_virtual_networks(enabled), "virtual networks"))
}

fn set_server_ports(ports: Vec<u16>) -> ExitCode {
    if !cfg!(windows) {
        return local_result(Err(
            "Lockdown server ports are available only on Windows".to_owned()
        ));
    }
    with_helper(|client| exception_result(client.set_server_ports(ports), "server ports"))
}

fn exception_result(result: Result<(), ClientError>, what: &str) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if lockdown_denied(&error) => {
            eprintln!("{LOCKDOWN_DENIED}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("Failed to change Lockdown {what}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Saves the local network access and has a running Lockdown follow it.
pub(crate) fn change_lan(lan: LanAccess) -> Result<(), String> {
    save_lan(lan)?;
    println!("saved");
    update_lockdown_lan(lan)
}

fn save_lan(lan: LanAccess) -> Result<(), String> {
    set_lan_access(&open_store()?, lan).map_err(|error| error.to_string())
}

fn saved_lan() -> Result<LanAccess, String> {
    let (_, config) = load()?;
    Ok(LanAccess::new(
        config.settings.allow_lan,
        config.settings.private_networks,
    ))
}

const LOCKDOWN_UNAVAILABLE: &str = "Lockdown is not available on this system";

/// The helper can still turn off existing protection if it cannot arm it.
fn lockdown_refusal(protection: ProtectionCapabilities, enabled: bool) -> Option<&'static str> {
    (enabled && !protection.lockdown).then_some(LOCKDOWN_UNAVAILABLE)
}

/// Lockdown has changed by then, so this is a warning and not a failure. A service or a
/// script may run the command with no home folder and so no settings to save to.
const LAN_NOT_SAVED: &str = "Lockdown changed, but the local network choice is not saved, and an administrator's next connect may undo it";

fn lockdown(client: &mut HelperClient, enabled: bool, lan: LanAccess) -> ExitCode {
    if let Some(message) = lockdown_refusal(client.protection(), enabled) {
        eprintln!("{message}");
        return ExitCode::FAILURE;
    }
    match client.set_lockdown(enabled, lan.allow_lan(), lan.private_networks()) {
        Ok(()) => {
            println!("lockdown {}", if enabled { "on" } else { "off" });
            ExitCode::SUCCESS
        }
        Err(error) if lockdown_denied(&error) => {
            eprintln!("{LOCKDOWN_DENIED}");
            ExitCode::FAILURE
        }
        Err(error) => {
            tracing::error!(%error, "failed to change Lockdown");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
const LOCKDOWN_DENIED: &str = "only an administrator can change Lockdown; run this command in a terminal opened as administrator";
#[cfg(not(windows))]
const LOCKDOWN_DENIED: &str =
    "only root can change Lockdown; run it with sudo, as `sudo rosetun policy lockdown on`";

/// The service refuses a Lockdown change from anyone but an administrator.
fn lockdown_denied(error: &ClientError) -> bool {
    matches!(error, ClientError::Helper(helper) if helper.code == ErrorCode::AccessDenied)
}

/// Lockdown keeps its own LAN permits; they follow the setting at once when
/// an administrator runs the command. Otherwise the setting is saved and
/// Lockdown keeps its permits. Without a running service there is nothing
/// to update: the next connect by an administrator brings Lockdown in line.
fn update_lockdown_lan(lan: LanAccess) -> Result<(), String> {
    let Some(mut client) = try_connect() else {
        return Ok(());
    };
    if !client.status().is_ok_and(|status| status.lockdown) {
        return Ok(());
    }
    match client.set_lockdown(true, lan.allow_lan(), lan.private_networks()) {
        Ok(()) => Ok(()),
        Err(error) if lockdown_denied(&error) => {
            eprintln!("{}", lan_kept_by_lockdown(lan));
            Ok(())
        }
        Err(error) => Err(format!("failed to change Lockdown: {error}")),
    }
}

/// Names the choice itself: under `sudo` the saved one is out of reach.
fn lan_kept_by_lockdown(lan: LanAccess) -> String {
    let command = format!("rosetun policy lockdown on --lan {}", lan.as_str());
    let how = if cfg!(windows) {
        format!("`{command}` in a terminal opened as administrator")
    } else {
        format!("`sudo {command}`")
    };
    format!(
        "the setting is saved, but Lockdown keeps its local network access; run {how} to apply it"
    )
}

/// Lifts the hold an upgrade (Windows) or a crash of the service (Linux)
/// left; nothing to do is a success too.
fn open_network(client: &mut HelperClient) -> ExitCode {
    match client.open_network() {
        Ok(()) => {
            println!("network open");
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_helper_error(&error, "failed to open the network");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
const RESET_AS_ADMINISTRATOR: &str =
    "run `rosetun policy reset` from a terminal opened as administrator";
#[cfg(not(windows))]
const RESET_AS_ADMINISTRATOR: &str = "run it as root: `sudo rosetun policy reset`";

#[cfg(windows)]
pub(crate) const LOCKDOWN_HELP: &str = "Only an administrator changes it.
policy reset removes it without the service; run it as administrator.";
#[cfg(target_os = "linux")]
pub(crate) const LOCKDOWN_HELP: &str = "Only root changes it (sudo rosetun policy lockdown on|off);
the desktop asks for an administrator password through polkit.
policy reset removes it without the service, also for the next boot:
sudo rosetun policy reset.";
#[cfg(target_os = "macos")]
pub(crate) const LOCKDOWN_HELP: &str =
    "Only an administrator changes it (sudo rosetun policy lockdown on|off).
policy reset removes it without the service, also for the next boot:
sudo rosetun policy reset.";
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub(crate) const LOCKDOWN_HELP: &str = "Lockdown is not available on this system.";

#[cfg(any(target_os = "macos", test))]
const MACOS_RESET_HELPER: &str = "/usr/local/libexec/rosetun/rosetun-helper";

#[cfg(target_os = "macos")]
fn check_macos_reset_helper() -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::MetadataExt;

    let helper = Path::new(MACOS_RESET_HELPER);
    let chain: Vec<_> = helper.ancestors().collect();
    for path in chain.into_iter().rev() {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            Error::new(
                error.kind(),
                format!("cannot inspect {}: {error}", path.display()),
            )
        })?;
        let expected_type = if path == helper {
            metadata.is_file()
        } else {
            metadata.is_dir()
        };
        if !expected_type || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("untrusted helper path component: {}", path.display()),
            ));
        }
    }
    Ok(())
}

/// Runs the installed helper directly so a stopped service does not prevent a reset.
fn reset_firewall() -> ExitCode {
    #[cfg(target_os = "macos")]
    let helper = {
        if let Err(error) = check_macos_reset_helper() {
            eprintln!("cannot use the installed Rosetun helper: {error}");
            return ExitCode::FAILURE;
        }
        Path::new(MACOS_RESET_HELPER)
    };
    #[cfg(not(target_os = "macos"))]
    let helper = match std::env::current_exe() {
        Ok(exe) => exe.with_file_name(format!("rosetun-helper{}", std::env::consts::EXE_SUFFIX)),
        Err(error) => {
            eprintln!("cannot find the Rosetun folder: {error}");
            return ExitCode::FAILURE;
        }
    };
    match std::process::Command::new(helper.as_os_str())
        .arg("--reset-firewall")
        .status()
    {
        Ok(status) => match status.code() {
            Some(0) => ExitCode::SUCCESS,
            // The helper's `reset_exit::NOT_ADMINISTRATOR` (`NOT_ROOT` on Linux).
            Some(3) => {
                eprintln!("{RESET_AS_ADMINISTRATOR}");
                ExitCode::from(3)
            }
            Some(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
            None => ExitCode::FAILURE,
        },
        Err(error) => {
            eprintln!("cannot run {}: {error}", helper.display());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use rosetun_ipc::HelperError;

    use super::*;

    #[test]
    fn macos_reset_uses_the_helper_installed_for_both_launch_daemons() {
        let executable = format!("<string>{MACOS_RESET_HELPER}</string>");
        for plist in [
            include_str!("../../../packaging/macos/io.github.eoftgge.rosetun.helper.plist"),
            include_str!("../../../packaging/macos/io.github.eoftgge.rosetun.lockdown.plist"),
        ] {
            assert!(plist.lines().any(|line| line.trim() == executable));
        }
    }

    #[test]
    fn a_refused_lockdown_change_asks_for_an_administrator_terminal() {
        let denied = ClientError::Helper(HelperError::new(
            ErrorCode::AccessDenied,
            "only an administrator can change Lockdown",
        ));
        assert!(lockdown_denied(&denied));
        assert!(!lockdown_denied(&ClientError::Closed));
        assert!(!lockdown_denied(&ClientError::Helper(HelperError::new(
            ErrorCode::Busy,
            "a server check is in progress",
        ))));
        #[cfg(windows)]
        assert!(LOCKDOWN_DENIED.contains("administrator"));
        #[cfg(not(windows))]
        assert!(LOCKDOWN_DENIED.contains("sudo rosetun policy lockdown on"));
        assert!(
            lan_kept_by_lockdown(LanAccess::Private)
                .contains("rosetun policy lockdown on --lan private")
        );
    }

    #[test]
    fn lockdown_is_refused_before_the_helper_is_asked_where_there_is_none() {
        let unavailable = ProtectionCapabilities {
            kill_switch: true,
            lockdown: false,
        };
        assert_eq!(
            lockdown_refusal(unavailable, true),
            Some("Lockdown is not available on this system")
        );
        assert_eq!(lockdown_refusal(unavailable, false), None);
        assert_eq!(
            lockdown_refusal(
                ProtectionCapabilities {
                    kill_switch: true,
                    lockdown: true,
                },
                true,
            ),
            None
        );
    }
}
