//! What the helper needs from the system it runs on: the service, its folders
//! and logs, signals, and the commands of the installers.

#[cfg(target_os = "linux")]
pub(crate) mod cgroup;
#[cfg(windows)]
pub(crate) mod data_dir;
#[cfg(windows)]
pub(crate) mod engine_copy;
pub(crate) mod foreign_rules;
#[cfg(windows)]
pub(crate) mod install_dir;
#[cfg(target_os = "linux")]
pub(crate) mod lockdown_linux;
#[cfg(target_os = "macos")]
pub(crate) mod lockdown_macos;
#[cfg(windows)]
pub(crate) mod log_file;
pub(crate) mod log_gate;
#[cfg(windows)]
pub(crate) mod process_job;
#[cfg(target_os = "linux")]
pub(crate) mod restart_linux;
#[cfg(target_os = "linux")]
pub(crate) mod sd_notify;
#[cfg(windows)]
pub(crate) mod service;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod signals;
#[cfg(windows)]
pub(crate) mod upgrade_hold;
