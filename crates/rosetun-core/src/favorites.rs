//! Favorite servers. Release 0.10 kept them in `favorites.json` beside the settings; format 17
//! keeps them in the subscriptions.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use rosetun_config::{AppConfig, NodeId, SubscriptionId};

use crate::{Store, StoreError};

pub type Favorites = BTreeSet<(SubscriptionId, NodeId)>;

const OLD_FILE: &str = "favorites.json";
const OLD_FILE_BACKUP: &str = "favorites.v16.json";
const MAX_OLD_BYTES: u64 = 1024 * 1024;

/// The favorites whose server is still in its subscription.
pub fn favorites(config: &AppConfig) -> Favorites {
    config
        .subscriptions
        .iter()
        .flat_map(|subscription| {
            subscription
                .favorites
                .iter()
                .filter(|node| subscription.node(node).is_some())
                .map(|node| (subscription.id.clone(), node.clone()))
        })
        .collect()
}

/// Replaces the favorites. Servers that are gone drop out in the same save.
pub fn set_favorites(store: &Store, items: &Favorites) -> Result<(), StoreError> {
    store.modify(|config| {
        for subscription in &mut config.subscriptions {
            subscription.favorites.clear();
        }
        add(config, items);
        Ok(())
    })
}

fn add(config: &mut AppConfig, items: &Favorites) {
    for subscription in &mut config.subscriptions {
        for (id, node) in items {
            if *id == subscription.id
                && subscription.node(node).is_some()
                && !subscription.favorites.contains(node)
            {
                subscription.favorites.push(node.clone());
            }
        }
    }
}

/// Adds what 0.10 left beside the settings at `config_path`. Returns whether there was such a file
/// to retire once the settings are saved. An unreadable one stays where it is.
pub(crate) fn import_old(config_path: &Path, config: &mut AppConfig) -> bool {
    match read_old(config_path) {
        Ok(Some(items)) => {
            add(config, &items);
            true
        }
        Ok(None) => false,
        Err(error) => {
            tracing::warn!(kind = ?error.kind(), "could not read the favorites of an earlier version");
            false
        }
    }
}

/// Moves the imported file out of the way. If that fails, the next save tries again.
pub(crate) fn retire_old(config_path: &Path) {
    let from = config_path.with_file_name(OLD_FILE);
    if let Err(error) = fs::rename(from, config_path.with_file_name(OLD_FILE_BACKUP)) {
        tracing::warn!(kind = ?error.kind(), "could not rename the favorites of an earlier version");
    }
}

pub(crate) fn old_unreadable(config_path: &Path) -> bool {
    read_old(config_path).is_err()
}

fn read_old(config_path: &Path) -> io::Result<Option<Favorites>> {
    let file = match File::open(config_path.with_file_name(OLD_FILE)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take(MAX_OLD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_OLD_BYTES {
        return Err(io::Error::other("favorites file too large"));
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}
