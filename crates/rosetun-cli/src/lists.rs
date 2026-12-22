//! `rosetun list`: site and address lists that rules refer to.

use std::path::Path;

use rosetun_config::{List, ListFormat, ListId, ListSource};
use rosetun_core::{Timeouts, read_list_file, terminal_text};

use crate::args::ListCommand;
use crate::service::{follow_service_status, load};

pub(crate) fn run(command: ListCommand) -> Result<(), String> {
    match command {
        ListCommand::List => list(),
        ListCommand::Add { source, name } => add(&source, &name),
        ListCommand::Update { id, file } => update(id.as_deref(), file.as_deref()),
        ListCommand::Rename { id, name } => {
            let (store, _) = load()?;
            rosetun_core::rename_list(&store, &ListId::new(id), &name)
                .map_err(|error| error.to_string())?;
            println!("saved");
            Ok(())
        }
        ListCommand::Remove { id } => {
            let (store, _) = load()?;
            rosetun_core::remove_list(&store, &ListId::new(id))
                .map_err(|error| error.to_string())?;
            println!("list removed");
            Ok(())
        }
    }
}

fn is_url(source: &str) -> bool {
    let source = source.trim_start().to_ascii_lowercase();
    source.starts_with("http://") || source.starts_with("https://")
}

fn list() -> Result<(), String> {
    let (_, config) = load()?;
    println!("ID\tNAME\tFORMAT\tCATEGORIES\tBYTES\tSOURCE");
    for list in &config.lists {
        println!("{}", line(list));
    }
    Ok(())
}

fn line(list: &List) -> String {
    let format = match list.format {
        ListFormat::SingBoxBinary => "srs",
        ListFormat::SingBoxSource => "json",
        ListFormat::GeoSite => "geosite",
        ListFormat::GeoIp => "geoip",
        ListFormat::Text => "text",
    };
    let source = match &list.source {
        ListSource::Url(url) => rosetun_core::redacted_subscription_url(url),
        ListSource::File { original_name } => format!("file {}", terminal_text(original_name)),
    };
    format!(
        "{}\t{}\t{format}\t{}\t{}\t{source}",
        terminal_text(list.id.as_str()),
        terminal_text(&list.name),
        list.categories.len(),
        list.size
            .map_or_else(|| "-".to_owned(), |size| size.to_string()),
    )
}

fn add(source: &str, name: &str) -> Result<(), String> {
    let list = if is_url(source) {
        follow_service_status();
        let (store, _) = load()?;
        rosetun_core::add_list_from_url(&store, source, name, Timeouts::default())
    } else {
        let (store, _) = load()?;
        read_list_file(Path::new(source)).and_then(|(original, bytes)| {
            rosetun_core::add_list_from_bytes(&store, name, &original, &bytes)
        })
    }
    .map_err(|error| error.to_string())?;
    println!("list added: {}", terminal_text(list.id.as_str()));
    Ok(())
}

fn update(id: Option<&str>, file: Option<&Path>) -> Result<(), String> {
    if file.is_none() {
        follow_service_status();
    }
    let (store, _) = load()?;
    let results = match id {
        None => rosetun_core::update_all_lists(&store, Timeouts::default())
            .map_err(|error| error.to_string())?,
        Some(id) => {
            let id = ListId::new(id);
            let replacement = file
                .map(read_list_file)
                .transpose()
                .map_err(|error| error.to_string())?;
            let result = rosetun_core::update_list(
                &store,
                &id,
                replacement
                    .as_ref()
                    .map(|(name, bytes)| (name.as_str(), bytes.as_slice())),
                Timeouts::default(),
            );
            vec![(id, result)]
        }
    };
    let mut failed = false;
    for (id, result) in results {
        let id = terminal_text(id.as_str());
        match result {
            Ok(_) => println!("{id}: updated"),
            Err(error) => {
                eprintln!("{id}: {error}");
                failed = true;
            }
        }
    }
    if failed {
        Err("one or more lists could not be updated".to_owned())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_line_hides_the_address_behind_its_host() {
        let mut list = List {
            id: ListId::new("1"),
            name: "Ads".into(),
            source: ListSource::Url("https://lists.example.com/private-token.srs".into()),
            format: ListFormat::SingBoxBinary,
            updated_at: None,
            size: Some(10),
            sha256: None,
            categories: Vec::new(),
            auto_update: true,
        };
        assert_eq!(
            line(&list),
            "1\tAds\tsrs\t0\t10\thttps://lists.example.com/…"
        );
        list.source = ListSource::File {
            original_name: "ads.srs".into(),
        };
        assert!(line(&list).ends_with("\tfile ads.srs"));
    }

    #[test]
    fn only_a_web_address_is_downloaded() {
        assert!(is_url("HTTPS://example.com/list.srs"));
        for path in ["lists/ads.srs", "C:\\lists\\ads.srs", "http.txt"] {
            assert!(!is_url(path));
        }
    }
}
