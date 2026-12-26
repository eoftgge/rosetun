use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use rosetun_config::{AppConfig, ConfigError, FormatError, from_json};

static NEXT_BACKUP_TEMP: AtomicU64 = AtomicU64::new(0);
static NEXT_SAVE_TEMP: AtomicU64 = AtomicU64::new(0);
static WRITE_LOCKS: LazyLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(thiserror::Error)]
pub enum StoreError {
    #[error("could not determine the configuration directory")]
    NoConfigDir,
    #[error("could not access {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    // serde_json's message can quote input values, credentials included, so
    // only the position is shown.
    #[error("invalid JSON in {} at line {}, column {}", path.display(), source.line(), source.column())]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("unexpected value in the configuration at {}", path.display())]
    Format { path: PathBuf },
    #[error("invalid configuration in {}: {source}", path.display())]
    Invalid {
        path: PathBuf,
        #[source]
        source: ConfigError,
    },
}

impl std::fmt::Debug for StoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "StoreError({self})")
    }
}

#[derive(Debug, Clone)]
pub struct Store {
    path: PathBuf,
    write_lock: Arc<Mutex<()>>,
    #[cfg(test)]
    fail_next_save: Arc<AtomicBool>,
}

fn write_lock_for(path: &Path) -> Arc<Mutex<()>> {
    let key = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let mut locks = WRITE_LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    lock
}

fn lock_config(path: &Path) -> Result<File, StoreError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| StoreError::Io {
        path: parent.to_owned(),
        source,
    })?;
    let mut name = path
        .file_name()
        .ok_or_else(|| StoreError::Io {
            path: path.to_owned(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "configuration path must name a file",
            ),
        })?
        .to_os_string();
    name.push(".lock");
    let lock_path = parent.join(name);
    let mut options = OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&lock_path).map_err(|source| StoreError::Io {
        path: lock_path.clone(),
        source,
    })?;
    file.lock().map_err(|source| StoreError::Io {
        path: lock_path,
        source,
    })?;
    Ok(file)
}

impl Store {
    pub fn open_default() -> Result<Self, StoreError> {
        Ok(Self::at(config_path()?))
    }

    pub fn at(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        Self {
            write_lock: write_lock_for(&path),
            path,
            #[cfg(test)]
            fail_next_save: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<AppConfig, StoreError> {
        load(&self.path)
    }

    /// Whether 0.10 left favorites beside the settings that cannot be read.
    pub fn old_favorites_unreadable(&self) -> bool {
        crate::favorites::old_unreadable(&self.path)
    }

    /// Loads the current file, applies `change` and saves the result.
    /// An error from `change` leaves the file untouched.
    pub fn modify<T, E>(&self, change: impl FnOnce(&mut AppConfig) -> Result<T, E>) -> Result<T, E>
    where
        E: From<StoreError>,
    {
        self.modify_with_sidecar(change, |_| Ok(()), |_| Ok(()), |_| {})
    }

    pub(crate) fn modify_with_sidecar<T, E>(
        &self,
        change: impl FnOnce(&mut AppConfig) -> Result<T, E>,
        publish: impl FnOnce(&T) -> Result<(), E>,
        rollback: impl FnOnce(&T) -> Result<(), E>,
        cleanup: impl FnOnce(&T),
    ) -> Result<T, E>
    where
        E: From<StoreError>,
    {
        let _write = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _file_lock = lock_config(&self.path).map_err(E::from)?;
        let LoadedConfig {
            mut config,
            original,
            migrated_from,
            old_favorites,
        } = load_with_source(&self.path).map_err(E::from)?;
        let result = change(&mut config)?;
        config.validate().map_err(|source| {
            E::from(StoreError::Invalid {
                path: self.path.clone(),
                source,
            })
        })?;
        if let (Some(original), Some(version)) = (original, migrated_from) {
            backup(&self.path, version, &original).map_err(E::from)?;
        }
        publish(&result)?;
        if let Err(error) = self.save_config(&config) {
            let save_error = E::from(error);
            rollback(&result)?;
            return Err(save_error);
        }
        if old_favorites {
            crate::favorites::retire_old(&self.path);
        }
        cleanup(&result);
        Ok(result)
    }

    fn save_config(&self, config: &AppConfig) -> Result<(), StoreError> {
        #[cfg(test)]
        if self.fail_next_save.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Io {
                path: self.path.clone(),
                source: io::Error::other("test config save failure"),
            });
        }
        save(&self.path, config)
    }

    #[cfg(test)]
    pub(crate) fn fail_next_save_for_test(&self) {
        self.fail_next_save.store(true, Ordering::SeqCst);
    }

    pub(crate) fn with_config<T, E>(
        &self,
        action: impl FnOnce(&AppConfig) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<StoreError>,
    {
        let _write = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let config = load(&self.path).map_err(E::from)?;
        action(&config)
    }
}

fn config_path() -> Result<PathBuf, StoreError> {
    config_path_with(|name| std::env::var_os(name), cfg!(windows))
}

fn config_path_with(
    lookup: impl Fn(&str) -> Option<OsString>,
    windows: bool,
) -> Result<PathBuf, StoreError> {
    let nonempty = |name| lookup(name).filter(|value| !value.is_empty());

    if let Some(path) = nonempty("ROSETUN_CONFIG") {
        return Ok(PathBuf::from(path));
    }

    if windows {
        return nonempty("APPDATA")
            .map(|directory| PathBuf::from(directory).join("Rosetun").join("config.json"))
            .ok_or(StoreError::NoConfigDir);
    }

    let directory = nonempty("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| nonempty("HOME").map(|home| PathBuf::from(home).join(".config")))
        .ok_or(StoreError::NoConfigDir)?;

    Ok(directory.join("rosetun").join("config.json"))
}

struct LoadedConfig {
    config: AppConfig,
    original: Option<Vec<u8>>,
    migrated_from: Option<u32>,
    /// The favorites of 0.10 were read from their own file into `config`.
    old_favorites: bool,
}

fn load(path: &Path) -> Result<AppConfig, StoreError> {
    Ok(load_with_source(path)?.config)
}

fn load_with_source(path: &Path) -> Result<LoadedConfig, StoreError> {
    let contents = match fs::read(path) {
        Ok(contents) => contents,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(LoadedConfig {
                config: AppConfig::default(),
                original: None,
                migrated_from: None,
                old_favorites: false,
            });
        }
        Err(source) => {
            return Err(StoreError::Io {
                path: path.to_owned(),
                source,
            });
        }
    };

    let json = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&contents);
    let (mut config, migrated_from) = from_json(json).map_err(|error| match error {
        FormatError::Json(source) => StoreError::Parse {
            path: path.to_owned(),
            source,
        },
        FormatError::UnexpectedValue => StoreError::Format {
            path: path.to_owned(),
        },
        FormatError::Config(source) => StoreError::Invalid {
            path: path.to_owned(),
            source,
        },
    })?;

    let old_favorites = crate::favorites::import_old(path, &mut config);

    Ok(LoadedConfig {
        config,
        original: Some(contents),
        migrated_from,
        old_favorites,
    })
}

fn backup_path(path: &Path, version: u32) -> Result<PathBuf, StoreError> {
    let stem = path.file_stem().ok_or_else(|| StoreError::Io {
        path: path.to_owned(),
        source: io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration path must name a file",
        ),
    })?;
    let mut name = stem.to_os_string();
    name.push(format!(".v{version}"));
    if let Some(extension) = path.extension()
        && !extension.is_empty()
    {
        name.push(".");
        name.push(extension);
    }
    Ok(path.with_file_name(name))
}

fn existing_backup(path: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(StoreError::Io {
            path: path.to_owned(),
            source: io::Error::new(
                io::ErrorKind::AlreadyExists,
                "backup path is not a regular file",
            ),
        }),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(StoreError::Io {
            path: path.to_owned(),
            source,
        }),
    }
}

fn backup(path: &Path, version: u32, contents: &[u8]) -> Result<(), StoreError> {
    backup_with_link(path, version, contents, |from, to| fs::hard_link(from, to))
}

fn backup_with_link(
    path: &Path,
    version: u32,
    contents: &[u8],
    link: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> Result<(), StoreError> {
    let destination = backup_path(path, version)?;
    if existing_backup(&destination)? {
        return Ok(());
    }

    let (temporary_path, mut file) = loop {
        let mut name = destination
            .file_name()
            .expect("backup has a file name")
            .to_os_string();
        let sequence = NEXT_BACKUP_TEMP.fetch_add(1, Ordering::Relaxed);
        name.push(format!(".tmp-{}-{sequence}", std::process::id()));
        let temporary_path = destination.with_file_name(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temporary_path) {
            Ok(file) => break (temporary_path, file),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(StoreError::Io {
                    path: temporary_path,
                    source,
                });
            }
        }
    };

    let write_result = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = write_result {
        let _ = fs::remove_file(&temporary_path);
        return Err(StoreError::Io {
            path: temporary_path,
            source,
        });
    }

    let publish_result = publish_backup(&temporary_path, &destination, contents, link);
    let cleanup_result = fs::remove_file(&temporary_path).map_err(|source| StoreError::Io {
        path: temporary_path,
        source,
    });
    publish_result?;
    cleanup_result
}

fn publish_backup(
    temporary_path: &Path,
    destination: &Path,
    contents: &[u8],
    link: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> Result<(), StoreError> {
    match link(temporary_path, destination) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
            if existing_backup(destination)? {
                Ok(())
            } else {
                Err(StoreError::Io {
                    path: destination.to_owned(),
                    source,
                })
            }
        }
        Err(_) => {
            // Hard links are not available everywhere, and rename would overwrite on Windows.
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = match options.open(destination) {
                Ok(file) => file,
                Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                    return if existing_backup(destination)? {
                        Ok(())
                    } else {
                        Err(StoreError::Io {
                            path: destination.to_owned(),
                            source,
                        })
                    };
                }
                Err(source) => {
                    return Err(StoreError::Io {
                        path: destination.to_owned(),
                        source,
                    });
                }
            };
            let write_result = file.write_all(contents).and_then(|()| file.sync_all());
            drop(file);
            if let Err(source) = write_result {
                let _ = fs::remove_file(destination);
                return Err(StoreError::Io {
                    path: destination.to_owned(),
                    source,
                });
            }
            Ok(())
        }
    }
}

fn save(path: &Path, config: &AppConfig) -> Result<(), StoreError> {
    config.validate().map_err(|source| StoreError::Invalid {
        path: path.to_owned(),
        source,
    })?;

    let contents = serde_json::to_vec_pretty(config).map_err(|source| StoreError::Parse {
        path: path.to_owned(),
        source,
    })?;

    let file_name = path.file_name().ok_or_else(|| StoreError::Io {
        path: path.to_owned(),
        source: io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration path must name a file",
        ),
    })?;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    fs::create_dir_all(parent).map_err(|source| StoreError::Io {
        path: parent.to_owned(),
        source,
    })?;

    let (temporary_path, mut file) = loop {
        let mut name = file_name.to_os_string();
        let sequence = NEXT_SAVE_TEMP.fetch_add(1, Ordering::Relaxed);
        name.push(format!(".{}.{sequence}.tmp", std::process::id()));
        let temporary_path = parent.join(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temporary_path) {
            Ok(file) => break (temporary_path, file),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(StoreError::Io {
                    path: temporary_path,
                    source,
                });
            }
        }
    };

    let write_result = file.write_all(&contents).and_then(|()| file.sync_all());
    drop(file);
    let result = write_result
        .map_err(|source| StoreError::Io {
            path: temporary_path.clone(),
            source,
        })
        .and_then(|()| {
            fs::rename(&temporary_path, path).map_err(|source| StoreError::Io {
                path: path.to_owned(),
                source,
            })
        });
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
