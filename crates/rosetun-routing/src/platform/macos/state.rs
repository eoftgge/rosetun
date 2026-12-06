//! Lockdown's record on disk (macOS). Mirrors `platform/linux/state.rs`:
//! three strict lines in a root-only file (`/Library/Application Support/Rosetun/lockdown`).
//! A corrupt record keeps the network closed (Lockdown without "Local network").

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(crate) const STATE_FILE: &str = "/Library/Application Support/Rosetun/lockdown";
pub(super) const UPGRADE_STOP_FILE: &str = "/Library/Application Support/Rosetun/upgrade-stop";

const HEADER: &str = "rosetun lockdown 1";
const MAX_BYTES: u64 = 256;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Saved {
    pub(crate) allow_lan: bool,
    pub(crate) private_networks: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stored {
    Missing,
    Saved(Saved),
    Corrupt(String),
}

impl Stored {
    pub(crate) fn lockdown(&self) -> Option<Saved> {
        match self {
            Self::Missing => None,
            Self::Saved(saved) => Some(*saved),
            Self::Corrupt(_) => Some(Saved::default()),
        }
    }
}

pub(crate) fn render(saved: Saved) -> String {
    let word = |value: bool| if value { "yes" } else { "no" };
    format!(
        "{HEADER}\nallow_lan={}\nprivate_networks={}\n",
        word(saved.allow_lan),
        word(saved.allow_lan && saved.private_networks)
    )
}

pub(crate) fn parse(text: &str) -> Result<Saved, String> {
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| "the record does not end with a newline".to_owned())?;
    let lines: Vec<&str> = body.split('\n').collect();
    let [header, allow_lan, private_networks] = lines.as_slice() else {
        return Err(format!("the record has {} lines, not 3", lines.len()));
    };
    if *header != HEADER {
        return Err("the record has an unknown header or version".to_owned());
    }
    let value = |line: &str, key: &str| -> Result<bool, String> {
        match line
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
        {
            Some("yes") => Ok(true),
            Some("no") => Ok(false),
            _ => Err(format!("the record has no valid {key} line")),
        }
    };
    let saved = Saved {
        allow_lan: value(allow_lan, "allow_lan")?,
        private_networks: value(private_networks, "private_networks")?,
    };
    if saved.private_networks && !saved.allow_lan {
        return Err("private networks are on without the local network".to_owned());
    }
    Ok(saved)
}

pub(crate) fn read(path: &Path) -> Stored {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Stored::Missing,
        Err(error) => return Stored::Corrupt(format!("cannot open the record: {error}")),
    };
    match read_trusted(&file) {
        Ok(text) => parse(&text).map_or_else(Stored::Corrupt, Stored::Saved),
        Err(reason) => Stored::Corrupt(reason),
    }
}

fn read_trusted(file: &File) -> Result<String, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot stat the record: {error}"))?;
    if !metadata.is_file() {
        return Err("the record is not a regular file".to_owned());
    }
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err("the record is not owned by the service account".to_owned());
    }
    if metadata.mode() & 0o077 != 0 {
        return Err("the record is accessible to other accounts".to_owned());
    }
    if metadata.len() > MAX_BYTES {
        return Err("the record is larger than expected".to_owned());
    }
    let mut text = String::new();
    file.take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| format!("cannot read the record: {error}"))?;
    Ok(text)
}

pub(crate) fn write(path: &Path, saved: Saved) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = temp_path(path);
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        file.write_all(render(saved).as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub(crate) fn remove(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn take_upgrade_stop(path: &Path) -> bool {
    remove(path).unwrap_or(false)
}

pub(super) fn mark_upgrade_stop(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(b"upgrade\n")?;
    file.sync_all()
}

fn temp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(format!(".tmp.{}", std::process::id()));
    path.with_file_name(name)
}
