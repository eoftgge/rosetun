//! Lockdown outside the service (macOS): `--restore-lockdown`, which
//! `io.github.eoftgge.rosetun.lockdown` runs at boot, and `--reset-firewall`,
//! the way out when the service cannot be reached.

use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rosetun_routing::{BootRestore, RoutingError};

const LAUNCHCTL: &str = "/bin/launchctl";
const SERVICE_LABEL: &str = "io.github.eoftgge.rosetun.helper";
const SERVICE_PLIST: &str = "/Library/LaunchDaemons/io.github.eoftgge.rosetun.helper.plist";
const BOOTOUT_WAIT: Duration = Duration::from_secs(5);
const LAUNCHCTL_POLL: Duration = Duration::from_millis(100);
const BOOTSTRAP_ATTEMPTS: usize = 5;
const BOOTSTRAP_RETRY_DELAY: Duration = Duration::from_millis(200);

/// Exit codes of `--restore-lockdown` (matching Linux).
pub(crate) mod restore_exit {
    pub(crate) const FAILED: u8 = 1;
    pub(crate) const CORRUPT: u8 = 4;
    pub(crate) const NOT_ROOT: u8 = 3;
}

/// Exit codes of `--reset-firewall` (matching Windows and Linux).
pub(crate) mod reset_exit {
    pub(crate) const NOT_ROOT: u8 = 3;
    pub(crate) const SERVICE_DID_NOT_STOP: u8 = 4;
    pub(crate) const RULES_REMAIN: u8 = 5;
    pub(crate) const SERVICE_DID_NOT_START: u8 = 6;
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

pub(crate) fn restore_at_boot() -> ExitCode {
    if !is_root() {
        eprintln!("restoring Lockdown needs root");
        return ExitCode::from(restore_exit::NOT_ROOT);
    }
    exit_for_restore(&rosetun_routing::lockdown::restore_at_boot())
}

fn exit_for_restore(result: &Result<BootRestore, RoutingError>) -> ExitCode {
    match result {
        Ok(BootRestore::Off) => {
            println!("Lockdown is off");
            ExitCode::SUCCESS
        }
        Ok(BootRestore::On { allow_lan }) => {
            println!("Lockdown is on (local network: {})", on_off(*allow_lan));
            ExitCode::SUCCESS
        }
        Ok(BootRestore::AlreadyInPlace) => {
            println!("Rosetun's pf anchor is already in place; it stays");
            ExitCode::SUCCESS
        }
        Ok(BootRestore::Corrupt { reason }) => {
            eprintln!(
                "the Lockdown record cannot be trusted ({reason}); Lockdown is on without the local network"
            );
            ExitCode::from(restore_exit::CORRUPT)
        }
        Err(error) => {
            eprintln!("cannot restore Lockdown: {error}");
            ExitCode::from(restore_exit::FAILED)
        }
    }
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

/// Stops a running helper LaunchDaemon first, flushes Rosetun's `pf` anchor
/// and removes the Lockdown record, then bootstraps the daemon again if it
/// was loaded.
pub(crate) fn reset_firewall() -> ExitCode {
    if !is_root() {
        eprintln!("removing Lockdown needs root");
        return ExitCode::from(reset_exit::NOT_ROOT);
    }
    let service_target = format!("system/{SERVICE_LABEL}");
    let was_running = launchctl(&["print", &service_target]).unwrap_or(false);
    if was_running {
        let stopped = launchctl(&["bootout", &service_target]).unwrap_or(false)
            || launchctl(&["bootout", "system", SERVICE_PLIST]).unwrap_or(false);
        if stopped {
            wait_for_bootout(&service_target);
            println!("Rosetun service stopped");
        } else {
            eprintln!("cannot stop the Rosetun service");
            return ExitCode::from(reset_exit::SERVICE_DID_NOT_STOP);
        }
    }
    let code = match rosetun_routing::lockdown::reset_firewall() {
        Ok(reset) if reset.table || reset.record => {
            println!("Lockdown removed");
            ExitCode::SUCCESS
        }
        Ok(_) => {
            println!("Lockdown was not on; nothing to remove");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("cannot remove Lockdown: {error}");
            ExitCode::from(reset_exit::RULES_REMAIN)
        }
    };
    if was_running && !bootstrap_with_retry(&service_target) {
        eprintln!("cannot start the Rosetun service again");
        if code == ExitCode::SUCCESS {
            return ExitCode::from(reset_exit::SERVICE_DID_NOT_START);
        }
    }
    code
}

/// `launchctl bootout` returns asynchronously while `launchd` is still tearing
/// down the daemon; wait until `launchctl print` confirms the job is gone so a
/// subsequent `bootstrap` does not race with `Operation already in progress`.
fn wait_for_bootout(service_target: &str) {
    let deadline = Instant::now() + BOOTOUT_WAIT;
    while Instant::now() < deadline {
        if !launchctl(&["print", service_target]).unwrap_or(false) {
            return;
        }
        thread::sleep(LAUNCHCTL_POLL);
    }
}

fn bootstrap_with_retry(service_target: &str) -> bool {
    for attempt in 0..BOOTSTRAP_ATTEMPTS {
        if matches!(launchctl(&["bootstrap", "system", SERVICE_PLIST]), Ok(true))
            || launchctl(&["print", service_target]).unwrap_or(false)
        {
            return true;
        }
        if attempt + 1 < BOOTSTRAP_ATTEMPTS {
            thread::sleep(BOOTSTRAP_RETRY_DELAY);
        }
    }
    false
}

fn launchctl(arguments: &[&str]) -> std::io::Result<bool> {
    Command::new(LAUNCHCTL)
        .args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_corrupt_record_fails_the_unit_but_only_after_closing_the_network() {
        assert_eq!(
            exit_for_restore(&Ok(BootRestore::Corrupt {
                reason: "x".to_owned()
            })),
            ExitCode::from(restore_exit::CORRUPT)
        );
        for done in [
            BootRestore::Off,
            BootRestore::On { allow_lan: true },
            BootRestore::AlreadyInPlace,
        ] {
            assert_eq!(exit_for_restore(&Ok(done)), ExitCode::SUCCESS);
        }
        assert_eq!(
            exit_for_restore(&Err(RoutingError::Unavailable("no pfctl".to_owned()))),
            ExitCode::from(restore_exit::FAILED)
        );
    }
}
