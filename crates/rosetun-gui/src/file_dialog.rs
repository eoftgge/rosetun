//! The system's file dialogs: Windows' own through `rfd` in a child process, on Linux the XDG Desktop
//! Portal (`rosetun_shell::pick_file`). `rfd`'s portal backend was not taken: it loads
//! libdbus by name beside the D-Bus connection the shell already has, and it answers
//! every failure with "no file", which leaves nothing to tell the user.

#[cfg(windows)]
pub(crate) mod child;

use std::path::PathBuf;

/// A group of files the dialog offers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Filter<'a> {
    pub(crate) name: &'a str,
    pub(crate) extensions: &'a [&'a str],
}

/// The system has no file dialog to ask; the caller offers typing the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unavailable;

/// One existing file. `Ok(None)` is a cancelled dialog.
pub(crate) fn pick_file(
    title: &str,
    filter: Option<Filter<'_>>,
) -> Result<Option<PathBuf>, Unavailable> {
    #[cfg(windows)]
    {
        child::ask(title, None, filter).map_err(child_failed)
    }
    #[cfg(target_os = "linux")]
    {
        let filters: Vec<rosetun_shell::FileFilter<'_>> = filter
            .map(|filter| rosetun_shell::FileFilter {
                name: filter.name,
                extensions: filter.extensions,
            })
            .into_iter()
            .collect();
        rosetun_shell::pick_file(title, &filters).map_err(unavailable)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (title, filter.map(|filter| (filter.name, filter.extensions)));
        Err(Unavailable)
    }
}

/// Where to save, proposing `file_name`. `Ok(None)` is a cancelled dialog.
pub(crate) fn save_file(
    title: &str,
    file_name: &str,
    filter: Option<Filter<'_>>,
) -> Result<Option<PathBuf>, Unavailable> {
    #[cfg(windows)]
    {
        child::ask(title, Some(file_name), filter).map_err(child_failed)
    }
    #[cfg(target_os = "linux")]
    {
        let filters: Vec<rosetun_shell::FileFilter<'_>> = filter
            .map(|filter| rosetun_shell::FileFilter {
                name: filter.name,
                extensions: filter.extensions,
            })
            .into_iter()
            .collect();
        rosetun_shell::save_file(title, file_name, &filters).map_err(unavailable)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (title, file_name, filter);
        Err(Unavailable)
    }
}

#[cfg(windows)]
#[expect(
    clippy::needless_pass_by_value,
    reason = "the signature map_err asks for"
)]
fn child_failed(error: std::io::Error) -> Unavailable {
    // Only the kind: the text could quote the answer, which is a path.
    tracing::warn!(kind = ?error.kind(), "no file dialog");
    Unavailable
}

#[cfg(target_os = "linux")]
fn unavailable(error: rosetun_shell::FileDialogError) -> Unavailable {
    // The reason is a bus or portal message; it holds no path.
    tracing::warn!(%error, "no file dialog");
    Unavailable
}
