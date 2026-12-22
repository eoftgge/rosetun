mod availability;
mod formats;
mod last_good;
mod prepare;

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rosetun_config::{
    List, ListCategoryError, ListFormat, ListId, ListSource, RuleMatcher, digest_hex,
};
use sha2::{Digest, Sha256};

use crate::fetch::{ListFetch, ListValidators};
use crate::{FetchError, Store, StoreError, Timeouts};

pub use availability::{MissingListCategory, inspect_missing_categories};
pub use formats::{ListParseError, ListPayload, PayloadFormat, TextErrorKind, TextLineError};
pub(crate) use prepare::{Chosen, choose_payload};
pub use prepare::{
    ListOperation, ListPreparationError, PreparedConnection, PreparedListPayload, prepare_lists,
    send_prepared,
};

pub const MAX_LIST_BYTES: usize = 128 * 1024 * 1024;
/// How often background auto-update refreshes URL-backed rule lists.
pub const LIST_AUTO_UPDATE_SECS: u64 = 24 * 60 * 60;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Built-in base list source offered in the Lists catalog for 1-click download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub format: ListFormat,
}

pub const LIST_PRESETS: &[ListPreset] = &[
    ListPreset {
        id: "v2fly-geosite",
        name: "v2fly Geosite",
        url: "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
        format: ListFormat::GeoSite,
    },
    ListPreset {
        id: "v2fly-geoip",
        name: "v2fly GeoIP",
        url: "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
        format: ListFormat::GeoIp,
    },
    ListPreset {
        id: "runetfreedom-geosite",
        name: "Runetfreedom Geosite",
        url: "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geosite.dat",
        format: ListFormat::GeoSite,
    },
    ListPreset {
        id: "runetfreedom-geoip",
        name: "Runetfreedom GeoIP",
        url: "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geoip.dat",
        format: ListFormat::GeoIp,
    },
];

pub fn set_list_auto_update(store: &Store, id: &ListId, enabled: bool) -> Result<List, ListError> {
    let mut updated = None;
    store.modify(|config| {
        let Some(list) = config.lists.iter_mut().find(|item| &item.id == id) else {
            return Ok::<_, StoreError>(());
        };
        list.auto_update = enabled;
        updated = Some(list.clone());
        Ok(())
    })?;
    updated.ok_or(ListError::NotFound)
}

/// URL-backed lists that are eligible for background auto-update at `now_unix`.
pub fn lists_due_for_auto_update(config: &rosetun_config::AppConfig, now_unix: u64) -> Vec<ListId> {
    if !config.interface.auto_update_lists {
        return Vec::new();
    }
    let interval_secs = config.interface.list_auto_update_interval_secs();
    config
        .lists
        .iter()
        .filter(|list| {
            list.auto_update
                && matches!(list.source, ListSource::Url(_))
                && list
                    .updated_at
                    .is_none_or(|at| now_unix.saturating_sub(at) >= interval_secs)
        })
        .map(|list| list.id.clone())
        .collect()
}

#[derive(Debug, thiserror::Error)]
pub enum ListError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("invalid list URL")]
    InvalidUrl,
    #[error("list name must not be empty")]
    EmptyName,
    #[error("local file name must not be empty")]
    EmptyFileName,
    #[error("list does not exist")]
    NotFound,
    #[error("this list URL has already been added")]
    AlreadyExists,
    #[error("this list needs a new local file to update")]
    FileRequired,
    #[error("this update does not match the list source")]
    WrongSource,
    #[error("list source or contents changed while the update was being prepared; retry")]
    ChangedDuringUpdate,
    #[error("list is used by rule sets: {}", .sets.join(", "))]
    InUse { sets: Vec<String> },
    #[error("list exceeds the 128 MiB size limit")]
    TooLarge,
    #[error("the stored list does not match its saved checksum and size")]
    Integrity,
    #[error(transparent)]
    Category(#[from] ListCategoryError),
    #[error(transparent)]
    Parse(#[from] ListParseError),
    #[error("list request failed: {0}")]
    Fetch(#[from] FetchError),
    #[error("could not access list data: {0}")]
    Io(#[from] io::Error),
    #[error("system clock is before the Unix epoch")]
    Clock(#[from] std::time::SystemTimeError),
}

pub type UpdateListError = ListError;
pub type ListUpdateResult = (ListId, Result<List, UpdateListError>);

struct CommittedList {
    current: List,
    previous: Option<List>,
}

fn list_dir(store: &Store) -> Result<PathBuf, ListError> {
    let parent = store.path().parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration path has no directory",
        )
    })?;
    Ok(parent.join("lists"))
}

fn list_path(directory: &Path, list: &List) -> PathBuf {
    directory.join(format!("{}.{}", list.id, list.format.extension()))
}

fn http_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".http.json");
    PathBuf::from(name)
}

fn previous_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".previous");
    PathBuf::from(name)
}

fn temporary_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(
        ".tmp-{}-{}",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    PathBuf::from(name)
}

fn checksum(bytes: &[u8]) -> String {
    digest_hex(&Sha256::digest(bytes))
}

fn read_verified(directory: &Path, list: &List) -> Result<Vec<u8>, ListError> {
    let mut bytes = Vec::new();
    fs::File::open(list_path(directory, list))?
        .take(MAX_LIST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_LIST_BYTES
        || list.size != Some(bytes.len() as u64)
        || list.sha256.as_deref() != Some(checksum(&bytes).as_str())
    {
        return Err(ListError::Integrity);
    }
    Ok(bytes)
}

fn file_matches(directory: &Path, list: &List) -> bool {
    let (Some(expected_size), Some(expected_sha)) = (list.size, list.sha256.as_deref()) else {
        return false;
    };
    let Ok(mut file) = fs::File::open(list_path(directory, list)) else {
        return false;
    };
    let mut hash = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 32 * 1024];
    loop {
        let Ok(count) = file.read(&mut buffer) else {
            return false;
        };
        if count == 0 {
            break;
        }
        size += count as u64;
        if size > MAX_LIST_BYTES as u64 {
            return false;
        }
        hash.update(&buffer[..count]);
    }
    size == expected_size && digest_hex(&hash.finalize()) == expected_sha
}

fn header_value_is_safe(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn read_http_metadata(path: &Path, sha256: &str) -> Option<ListValidators> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(8193)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 8192 {
        return None;
    }
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let fields = json.as_object()?;
    if fields.get("sha256")?.as_str()? != sha256 {
        return None;
    }
    let header = |name| -> Option<Option<String>> {
        match fields.get(name) {
            Some(serde_json::Value::String(value)) if header_value_is_safe(value) => {
                Some(Some(value.clone()))
            }
            Some(serde_json::Value::Null) | None => Some(None),
            _ => None,
        }
    };
    let validators = ListValidators {
        etag: header("etag")?,
        last_modified: header("last_modified")?,
    };
    (!validators.is_empty()).then_some(validators)
}

fn cached_validators(directory: &Path, list: &List) -> Option<ListValidators> {
    let sha256 = list.sha256.as_deref()?;
    let validators = read_http_metadata(&http_path(&list_path(directory, list)), sha256)?;
    file_matches(directory, list).then_some(validators)
}

fn current_time() -> Result<u64, ListError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn file_name(name: &str) -> Result<String, ListError> {
    let name = name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if name.is_empty() || matches!(name, "." | "..") {
        return Err(ListError::EmptyFileName);
    }
    Ok(name.to_owned())
}

fn next_id(config: &rosetun_config::AppConfig) -> ListId {
    let occupied: HashSet<_> = config.lists.iter().map(|list| list.id.as_str()).collect();
    let mut value = 1_u64;
    loop {
        let id = value.to_string();
        if !occupied.contains(id.as_str()) {
            return ListId::new(id);
        }
        value += 1;
    }
}

fn publish_file(directory: &Path, change: &CommittedList, bytes: &[u8]) -> Result<(), ListError> {
    fs::create_dir_all(directory)?;
    let destination = list_path(directory, &change.current);
    let temp = temporary_path(&destination);
    let result = (|| -> Result<(), ListError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);

        let old = change
            .previous
            .as_ref()
            .map(|list| list_path(directory, list));
        if old.as_ref() != Some(&destination) && destination.exists() {
            return Err(
                io::Error::new(io::ErrorKind::AlreadyExists, "list path already exists").into(),
            );
        }
        let old_exists = match old.as_deref().map(fs::symlink_metadata) {
            Some(Ok(_)) => true,
            Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => false,
            Some(Err(error)) => return Err(error.into()),
            None => false,
        };
        if let Some(old) = old.as_ref().filter(|_| old_exists) {
            let backup = previous_path(old);
            if backup.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "list backup already exists",
                )
                .into());
            }
            fs::rename(old, &backup)?;
        }
        if let Err(error) = fs::rename(&temp, &destination) {
            if let Some(old) = old.filter(|_| old_exists) {
                fs::rename(previous_path(&old), old)?;
            }
            return Err(error.into());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn remove_if_exists(path: &Path) -> Result<(), ListError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn write_http_metadata(
    path: &Path,
    validators: &ListValidators,
    sha256: &str,
) -> Result<(), ListError> {
    let contents = serde_json::to_vec(&serde_json::json!({
        "etag": validators.etag,
        "last_modified": validators.last_modified,
        "sha256": sha256,
    }))
    .expect("HTTP metadata is serializable");
    let temp = temporary_path(path);
    let result = (|| -> Result<(), ListError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(&contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn old_http_path(directory: &Path, change: &CommittedList) -> Option<PathBuf> {
    change
        .previous
        .as_ref()
        .map(|previous| http_path(&list_path(directory, previous)))
}

fn restore_http_metadata(directory: &Path, change: &CommittedList) -> Result<(), ListError> {
    let current = http_path(&list_path(directory, &change.current));
    remove_if_exists(&current)?;
    if let Some(old) = old_http_path(directory, change) {
        let backup = previous_path(&old);
        if backup.exists() {
            fs::rename(backup, old)?;
        }
    }
    Ok(())
}

fn publish_list(
    directory: &Path,
    change: &CommittedList,
    bytes: &[u8],
    validators: Option<&ListValidators>,
) -> Result<(), ListError> {
    let old = old_http_path(directory, change);
    if let Some(old) = old.as_ref().filter(|path| path.exists()) {
        let backup = previous_path(old);
        if backup.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "HTTP metadata backup already exists",
            )
            .into());
        }
        fs::rename(old, backup)?;
    }
    let mut published = false;
    let result = (|| -> Result<(), ListError> {
        publish_file(directory, change, bytes)?;
        published = true;
        let current = http_path(&list_path(directory, &change.current));
        match validators.filter(|value| !value.is_empty()) {
            Some(validators) => write_http_metadata(
                &current,
                validators,
                change
                    .current
                    .sha256
                    .as_deref()
                    .expect("committed list has checksum"),
            ),
            None => remove_if_exists(&current),
        }
    })();
    if result.is_err() {
        if published {
            rollback_file(directory, change)?;
        }
        restore_http_metadata(directory, change)?;
    }
    result
}

fn rollback_list(directory: &Path, change: &CommittedList) -> Result<(), ListError> {
    rollback_file(directory, change)?;
    restore_http_metadata(directory, change)
}

fn rollback_file(directory: &Path, change: &CommittedList) -> Result<(), ListError> {
    let current = list_path(directory, &change.current);
    fs::remove_file(current)?;
    if let Some(previous) = &change.previous {
        let old = list_path(directory, previous);
        let backup = previous_path(&old);
        if backup.exists() {
            fs::rename(backup, old)?;
        }
    }
    Ok(())
}

fn cleanup_previous(directory: &Path, previous: Option<&List>) {
    if let Some(previous) = previous {
        let path = list_path(directory, previous);
        for backup in [previous_path(&path), previous_path(&http_path(&path))] {
            if let Err(error) = fs::remove_file(backup)
                && error.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(%error, "could not remove previous list data");
            }
        }
    }
}

fn commit_list(
    store: &Store,
    requested: Option<&List>,
    name: String,
    source: ListSource,
    inspected: formats::InspectedList,
    validators: Option<ListValidators>,
    updated_at: u64,
) -> Result<List, ListError> {
    let directory = list_dir(store)?;
    let size = inspected.bytes.len() as u64;
    let sha256 = checksum(&inspected.bytes);
    let formats::InspectedList {
        format,
        categories,
        bytes,
    } = inspected;
    let change = store.modify_with_sidecar(
        |config| {
            let previous = if let Some(requested) = requested {
                let current = config
                    .lists
                    .iter()
                    .find(|item| item.id == requested.id)
                    .ok_or(ListError::NotFound)?;
                if current.source != requested.source
                    || current.sha256 != requested.sha256
                    || current.size != requested.size
                {
                    return Err(ListError::ChangedDuringUpdate);
                }
                Some(current.clone())
            } else {
                if let ListSource::Url(url) = &source
                    && config
                        .lists
                        .iter()
                        .any(|item| item.source == ListSource::Url(url.clone()))
                {
                    return Err(ListError::AlreadyExists);
                }
                None
            };
            let id = previous
                .as_ref()
                .map_or_else(|| next_id(config), |item| item.id.clone());
            let name = previous.as_ref().map_or(name, |item| item.name.clone());
            let auto_update = previous.as_ref().is_none_or(|item| item.auto_update);
            let current = List {
                id,
                name,
                source,
                format,
                updated_at: Some(updated_at),
                size: Some(size),
                sha256: Some(sha256),
                categories,
                auto_update,
            };
            if let Some(previous) = &previous {
                let index = config
                    .lists
                    .iter()
                    .position(|item| item.id == previous.id)
                    .expect("list exists");
                config.lists[index] = current.clone();
            } else {
                config.lists.push(current.clone());
            }
            Ok::<_, ListError>(CommittedList { current, previous })
        },
        |change| publish_list(&directory, change, &bytes, validators.as_ref()),
        |change| rollback_list(&directory, change),
        |change| cleanup_previous(&directory, change.previous.as_ref()),
    )?;
    Ok(change.current)
}

pub fn add_list_from_url(
    store: &Store,
    input: &str,
    name: &str,
    timeouts: Timeouts,
) -> Result<List, ListError> {
    let parsed = url::Url::parse(input.trim()).map_err(|_| ListError::InvalidUrl)?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ListError::InvalidUrl);
    }
    let name = if name.trim().is_empty() {
        parsed.host_str().ok_or(ListError::InvalidUrl)?.to_owned()
    } else {
        name.trim().to_owned()
    };
    let ListFetch::Modified { bytes, validators } =
        crate::fetch::fetch_list_bytes(parsed.as_str(), timeouts, None)?
    else {
        return Err(ListError::Fetch(FetchError::HttpStatus(304)));
    };
    let inspected = formats::inspect(&bytes, Some(parsed.path()))?;
    commit_list(
        store,
        None,
        name,
        ListSource::Url(parsed.to_string()),
        inspected,
        Some(validators),
        current_time()?,
    )
}

/// A list file and its name, read no further than the size limit.
pub fn read_list_file(path: &Path) -> Result<(String, Vec<u8>), ListError> {
    let name = path
        .file_name()
        .ok_or(ListError::EmptyFileName)?
        .to_string_lossy()
        .into_owned();
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_LIST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_LIST_BYTES {
        return Err(ListError::TooLarge);
    }
    Ok((name, bytes))
}

pub fn add_list_from_bytes(
    store: &Store,
    name: &str,
    original_name: &str,
    bytes: &[u8],
) -> Result<List, ListError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ListError::EmptyName);
    }
    if bytes.len() > MAX_LIST_BYTES {
        return Err(ListError::TooLarge);
    }
    let original_name = file_name(original_name)?;
    let inspected = formats::inspect(bytes, Some(&original_name))?;
    commit_list(
        store,
        None,
        name.to_owned(),
        ListSource::File { original_name },
        inspected,
        None,
        current_time()?,
    )
}

pub fn update_list(
    store: &Store,
    id: &ListId,
    replacement: Option<(&str, &[u8])>,
    timeouts: Timeouts,
) -> Result<List, UpdateListError> {
    update_list_with(
        store,
        id,
        replacement,
        timeouts,
        &mut crate::fetch::fetch_list_bytes,
    )
}

fn update_list_with(
    store: &Store,
    id: &ListId,
    replacement: Option<(&str, &[u8])>,
    timeouts: Timeouts,
    fetch: &mut impl FnMut(&str, Timeouts, Option<&ListValidators>) -> Result<ListFetch, FetchError>,
) -> Result<List, UpdateListError> {
    let requested = store
        .load()?
        .lists
        .into_iter()
        .find(|item| &item.id == id)
        .ok_or(ListError::NotFound)?;
    let directory = list_dir(store)?;
    let (response, name, source) = match (&requested.source, replacement) {
        (ListSource::Url(url), None) => {
            let validators = cached_validators(&directory, &requested);
            let response = fetch(url, timeouts, validators.as_ref())?;
            (
                response,
                url::Url::parse(url)
                    .map_err(|_| ListError::InvalidUrl)?
                    .path()
                    .to_owned(),
                requested.source.clone(),
            )
        }
        (ListSource::File { .. }, Some((original_name, bytes))) => {
            if bytes.len() > MAX_LIST_BYTES {
                return Err(ListError::TooLarge);
            }
            let original_name = file_name(original_name)?;
            (
                ListFetch::Modified {
                    bytes: bytes.to_vec(),
                    validators: ListValidators::default(),
                },
                original_name.clone(),
                ListSource::File { original_name },
            )
        }
        (ListSource::File { .. }, None) => return Err(ListError::FileRequired),
        (ListSource::Url(_), Some(_)) => return Err(ListError::WrongSource),
    };
    let response = if matches!(response, ListFetch::NotModified)
        && cached_validators(&directory, &requested).is_none()
    {
        let ListSource::Url(url) = &requested.source else {
            unreachable!("only URL lists are fetched")
        };
        match fetch(url, timeouts, None)? {
            ListFetch::NotModified => return Err(ListError::Fetch(FetchError::HttpStatus(304))),
            modified => modified,
        }
    } else {
        response
    };
    match response {
        ListFetch::NotModified => {
            let updated_at = current_time()?;
            store.modify(|config| {
                let current = config
                    .lists
                    .iter_mut()
                    .find(|item| item.id == requested.id)
                    .ok_or(ListError::NotFound)?;
                if current.source != requested.source
                    || current.sha256 != requested.sha256
                    || current.size != requested.size
                {
                    return Err(ListError::ChangedDuringUpdate);
                }
                if !file_matches(&directory, current) {
                    return Err(ListError::Integrity);
                }
                current.updated_at = Some(updated_at);
                Ok(current.clone())
            })
        }
        ListFetch::Modified { bytes, validators } => {
            let inspected = formats::inspect(&bytes, Some(&name))?;
            let validators = matches!(&source, ListSource::Url(_)).then_some(validators);
            commit_list(
                store,
                Some(&requested),
                requested.name.clone(),
                source,
                inspected,
                validators,
                current_time()?,
            )
        }
    }
}

pub fn update_all_lists(
    store: &Store,
    timeouts: Timeouts,
) -> Result<Vec<ListUpdateResult>, StoreError> {
    update_all_lists_with(store, timeouts, &mut crate::fetch::fetch_list_bytes)
}

fn update_all_lists_with(
    store: &Store,
    timeouts: Timeouts,
    fetch: &mut impl FnMut(&str, Timeouts, Option<&ListValidators>) -> Result<ListFetch, FetchError>,
) -> Result<Vec<ListUpdateResult>, StoreError> {
    let ids: Vec<_> = store
        .load()?
        .lists
        .into_iter()
        .filter(|list| matches!(list.source, ListSource::Url(_)))
        .map(|list| list.id)
        .collect();
    Ok(ids
        .into_iter()
        .map(|id| {
            let result = update_list_with(store, &id, None, timeouts, fetch);
            (id, result)
        })
        .collect())
}

pub fn rename_list(store: &Store, id: &ListId, name: &str) -> Result<List, ListError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ListError::EmptyName);
    }
    store.modify(|config| {
        let list = config
            .lists
            .iter_mut()
            .find(|item| &item.id == id)
            .ok_or(ListError::NotFound)?;
        list.name = name.to_owned();
        Ok(list.clone())
    })
}

pub fn update_list_settings(
    store: &Store,
    id: &ListId,
    name: &str,
    auto_update: bool,
) -> Result<List, ListError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ListError::EmptyName);
    }
    store.modify(|config| {
        let list = config
            .lists
            .iter_mut()
            .find(|item| &item.id == id)
            .ok_or(ListError::NotFound)?;
        list.name = name.to_owned();
        if matches!(list.source, ListSource::Url(_)) {
            list.auto_update = auto_update;
        }
        Ok(list.clone())
    })
}

fn publish_removal(directory: &Path, list: &List) -> Result<(), ListError> {
    let path = list_path(directory, list);
    let metadata = http_path(&path);
    fs::rename(&path, previous_path(&path))?;
    if metadata.exists()
        && let Err(error) = fs::rename(&metadata, previous_path(&metadata))
    {
        fs::rename(previous_path(&path), path)?;
        return Err(error.into());
    }
    Ok(())
}

fn rollback_removal(directory: &Path, list: &List) -> Result<(), ListError> {
    let path = list_path(directory, list);
    fs::rename(previous_path(&path), &path)?;
    let metadata = http_path(&path);
    let backup = previous_path(&metadata);
    if backup.exists() {
        fs::rename(backup, metadata)?;
    }
    Ok(())
}

pub fn remove_list(store: &Store, id: &ListId) -> Result<(), ListError> {
    let directory = list_dir(store)?;
    store.modify_with_sidecar(
        |config| {
            let sets: Vec<_> = config
                .rule_sets
                .iter()
                .filter(|set| {
                    set.rules
                        .iter()
                        .any(|rule| matcher_uses_list(&rule.matcher, id))
                })
                .map(|set| set.name.clone())
                .collect();
            if !sets.is_empty() {
                return Err(ListError::InUse { sets });
            }
            let index = config
                .lists
                .iter()
                .position(|item| &item.id == id)
                .ok_or(ListError::NotFound)?;
            Ok::<_, ListError>(config.lists.remove(index))
        },
        |list| publish_removal(&directory, list),
        |list| rollback_removal(&directory, list),
        |list| cleanup_previous(&directory, Some(list)),
    )?;
    Ok(())
}

fn matcher_uses_list(matcher: &RuleMatcher, id: &ListId) -> bool {
    match matcher {
        RuleMatcher::List { list, .. } => list == id,
        RuleMatcher::Group { items, .. } => items.iter().any(|item| matcher_uses_list(item, id)),
        _ => false,
    }
}

pub fn text_entry_count(store: &Store, id: &ListId) -> Result<Option<usize>, ListError> {
    let config = store.load()?;
    let list = config
        .lists
        .iter()
        .find(|list| &list.id == id)
        .ok_or(ListError::NotFound)?;
    if list.format != ListFormat::Text {
        return Ok(None);
    }
    let bytes = read_verified(&list_dir(store)?, list)?;
    Ok(Some(formats::text_entry_count(&bytes)?))
}

pub fn list_payload(
    store: &Store,
    id: &ListId,
    category: Option<&str>,
) -> Result<ListPayload, ListError> {
    let list = store
        .load()?
        .lists
        .into_iter()
        .find(|item| &item.id == id)
        .ok_or(ListError::NotFound)?;
    let bytes = read_verified(&list_dir(store)?, &list)?;
    let category_check = list.validate_category(category);
    if matches!(category_check, Err(ListCategoryError::Unknown)) {
        let _ = formats::inspect(&bytes, Some(list.format.extension()))?;
    }
    category_check?;
    Ok(formats::payload(&bytes, list.format, category)?)
}

pub fn reconcile_lists(store: &Store) -> Result<(), ListError> {
    let directory = list_dir(store)?;
    store.with_config(|config| {
        if !directory.exists() {
            return Ok(());
        }
        let mut active = HashSet::new();
        for list in &config.lists {
            let path = list_path(&directory, list);
            let backup = previous_path(&path);
            if backup.exists() {
                if read_verified(&directory, list).is_ok() {
                    fs::remove_file(&backup)?;
                } else {
                    let mut bytes = Vec::new();
                    fs::File::open(&backup)?
                        .take(MAX_LIST_BYTES as u64 + 1)
                        .read_to_end(&mut bytes)?;
                    if bytes.len() > MAX_LIST_BYTES
                        || list.size != Some(bytes.len() as u64)
                        || list.sha256.as_deref() != Some(checksum(&bytes).as_str())
                    {
                        return Err(ListError::Integrity);
                    }
                    if path.exists() {
                        fs::remove_file(&path)?;
                    }
                    fs::rename(&backup, &path)?;
                }
            }
            read_verified(&directory, list)?;
            let metadata = http_path(&path);
            let metadata_backup = previous_path(&metadata);
            if metadata_backup.exists() {
                let current_valid = list
                    .sha256
                    .as_deref()
                    .is_some_and(|sha256| read_http_metadata(&metadata, sha256).is_some());
                if current_valid {
                    fs::remove_file(&metadata_backup)?;
                } else {
                    remove_if_exists(&metadata)?;
                    fs::rename(&metadata_backup, &metadata)?;
                }
            }
            active.insert(
                path.file_name()
                    .expect("list path has a name")
                    .to_os_string(),
            );
            active.insert(
                metadata
                    .file_name()
                    .expect("HTTP metadata path has a name")
                    .to_os_string(),
            );
        }
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(text) = name.to_str() else { continue };
            if active.contains(&name) {
                continue;
            }
            let final_name = text.strip_suffix(".previous").unwrap_or(text);
            let final_name = final_name.strip_suffix(".http.json").unwrap_or(final_name);
            let Some((id, extension)) = final_name.split_once('.') else {
                continue;
            };
            if !id.is_empty()
                && id.bytes().all(|byte| byte.is_ascii_digit())
                && matches!(extension, "srs" | "json" | "dat" | "txt")
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests;
