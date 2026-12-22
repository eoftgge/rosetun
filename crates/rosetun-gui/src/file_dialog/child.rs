//! Windows' file dialog in a short-lived process of its own.
//!
//! The dialog loads every Explorer extension on the computer into the process that shows it,
//! some with the whole .NET runtime, and they stay until that process ends. The main process
//! may live in the tray for weeks, so it starts this program again to ask for one path.
//!
//! The request is one JSON line on stdin, the answer JSON on stdout. Stdin stays open while
//! the dialog is up: its end tells the child that the main process is gone.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::Filter;

/// Passed to this program to show one file dialog and end.
const FILE_DIALOG_ARG: &str = "--file-dialog";

/// The title, the proposed name when saving, and the filter's name and extensions.
type Request = (String, Option<String>, Option<(String, Vec<String>)>);
/// UTF-16 units, as a Windows path need not be valid Unicode. `None` is a cancelled dialog.
type Answer = Option<Vec<u16>>;

pub(super) fn ask(
    title: &str,
    file_name: Option<&str>,
    filter: Option<Filter<'_>>,
) -> io::Result<Option<PathBuf>> {
    let mut command = Command::new(std::env::current_exe()?);
    command.arg(FILE_DIALOG_ARG);
    let filter = filter.map(|filter| (filter.name, filter.extensions));
    exchange(
        &mut command,
        &serde_json::to_string(&(title, file_name, filter))?,
    )
}

fn exchange(command: &mut Command, request: &str) -> io::Result<Option<PathBuf>> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // Held until the child ends; `wait` would close a pipe left in `child`.
    let mut stdin = child.stdin.take();
    let sent = stdin
        .as_mut()
        .map_or(Ok(()), |stdin| writeln!(stdin, "{request}"));
    if sent.is_err() {
        // A child that never got its request must not wait for it.
        stdin = None;
    }
    let mut answer = Vec::new();
    let read = child
        .stdout
        .take()
        .map_or(Ok(0), |mut stdout| stdout.read_to_end(&mut answer));
    let status = child.wait()?;
    drop(stdin);
    sent?;
    read?;
    if !status.success() {
        return Err(io::Error::other("the file dialog process failed"));
    }
    let answer: Answer = serde_json::from_slice(&answer)?;
    Ok(answer.map(|path| OsString::from_wide(&path).into()))
}

fn encode(path: Option<&Path>) -> serde_json::Result<String> {
    let answer: Answer = path.map(|path| path.as_os_str().encode_wide().collect());
    serde_json::to_string(&answer)
}

/// Whether this process was started to show a file dialog.
pub(crate) fn requested() -> bool {
    std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == FILE_DIALOG_ARG)
}

/// Shows the dialog the main process asked for and writes its answer.
pub(crate) fn run() -> io::Result<()> {
    let mut request = String::new();
    io::stdin().read_line(&mut request)?;
    let (title, file_name, filter): Request = serde_json::from_str(&request)?;
    std::thread::Builder::new()
        .name("rosetun-dialog-owner".into())
        .spawn(|| {
            let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
            std::process::exit(1);
        })?;
    // Without it the dialog is only blurry.
    let _ = rosetun_shell::enable_per_monitor_dpi();

    let mut dialog = rfd::FileDialog::new().set_title(title);
    if let Some((name, extensions)) = filter {
        dialog = dialog.add_filter(name, &extensions);
    }
    let path = match file_name {
        Some(name) => dialog.set_file_name(name).save_file(),
        None => dialog.pick_file(),
    };
    let mut stdout = io::stdout();
    stdout.write_all(encode(path.as_deref())?.as_bytes())?;
    stdout.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(script: &str) -> Command {
        let mut command = Command::new("cmd");
        command.args(["/d", "/c", script]);
        command
    }

    #[test]
    fn a_request_reaches_the_child_whole() {
        let filter = ("Списки", ["txt", "json"].as_slice());
        let line = serde_json::to_string(&("A\n\"B\"", Some("rules.json"), Some(filter))).unwrap();
        assert!(!line.contains('\n'));
        let (title, file_name, filter): Request = serde_json::from_str(&line).unwrap();
        assert_eq!(title, "A\n\"B\"");
        assert_eq!(file_name.as_deref(), Some("rules.json"));
        let extensions = vec!["txt".to_owned(), "json".to_owned()];
        assert_eq!(filter, Some(("Списки".to_owned(), extensions)));
    }

    #[test]
    fn a_path_that_is_not_unicode_survives_the_pipe() {
        let path = PathBuf::from(OsString::from_wide(&[0x43, 0x3A, 0x5C, 0xD800, 0x44F]));
        let answer = encode(Some(&path)).unwrap();
        let picked = exchange(&mut cmd(&format!("echo {answer}")), "{}").unwrap();
        assert_eq!(picked, Some(path));
    }

    #[test]
    fn a_cancelled_dialog_is_no_path() {
        let answer = encode(None).unwrap();
        let picked = exchange(&mut cmd(&format!("echo {answer}")), "{}").unwrap();
        assert_eq!(picked, None);
    }

    #[test]
    fn a_failed_child_is_an_error_and_not_a_cancelled_dialog() {
        assert!(exchange(&mut cmd("echo null& exit 1"), "{}").is_err());
        assert!(exchange(&mut cmd("exit 0"), "{}").is_err());
    }
}
