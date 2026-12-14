use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use rosetun_config::{NodeId, SubscriptionId};

pub(crate) type Favorites = BTreeSet<(SubscriptionId, NodeId)>;

const MAX_BYTES: u64 = 1024 * 1024;

pub(crate) fn load(config: &Path) -> io::Result<Favorites> {
    let file = match File::open(config.with_file_name("favorites.json")) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Favorites::new()),
        Err(err) => return Err(err),
    };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("favorites file too large"));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub(crate) fn save(config: &Path, items: &Favorites) -> io::Result<()> {
    let bytes = serde_json::to_vec(items)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("favorites file too large"));
    }
    let temp = config.with_file_name(format!("favorites.{}.tmp", std::process::id()));
    let mut file = File::create_new(&temp)?;
    let result = file.write_all(&bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&temp, config.with_file_name("favorites.json")));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn favorites_round_trip_independently_from_the_configuration() {
        let dir = std::env::temp_dir().join(format!("rosetun-favorites-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let config = dir.join("config.json");
        assert!(load(&config).unwrap().is_empty());
        let favorites = Favorites::from([
            (SubscriptionId::new("first"), NodeId::new("node")),
            (SubscriptionId::new("second"), NodeId::new("node")),
        ]);
        save(&config, &favorites).unwrap();
        assert_eq!(load(&config).unwrap(), favorites);
        save(&config, &Favorites::new()).unwrap();
        assert!(load(&config).unwrap().is_empty());
        assert!(!config.exists());
        fs::remove_file(dir.join("favorites.json")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
