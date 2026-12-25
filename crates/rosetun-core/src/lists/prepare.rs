use std::collections::{HashMap, HashSet};
use std::fmt;

use base64::Engine as _;
use rosetun_config::{
    AppConfig, ListCategoryError, ListFormat as StoredFormat, ListId, ListRef, Rule, RuleId,
    RuleMatcher, UploadedListFormat, digest_hex, list_tag,
};
use rosetun_ipc::{
    ClientError, ConnectRequest, ErrorCode, HelperClient, ListFormat, MAX_LIST_CHUNK_BYTES,
    MAX_LIST_PAYLOAD_BYTES, TemporaryUpdate,
};
use sha2::{Digest, Sha256};

use super::{ListError, ListParseError, ListPayload, PayloadFormat, last_good, list_payload};
use crate::{Store, StoreError};

const MAX_PREPARED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_REFERENCES: usize = 256;

#[derive(Clone, Copy)]
enum Selected {
    Current,
    LastGood,
    Skipped,
}

pub struct PreparedListPayload {
    pub sha256: String,
    pub format: UploadedListFormat,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for PreparedListPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedListPayload")
            .field("sha256", &self.sha256)
            .field("format", &self.format)
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

pub struct PreparedConnection {
    pub request: ConnectRequest,
    pub payloads: Vec<PreparedListPayload>,
    pub missing_categories: Vec<RuleId>,
    pub skipped_categories: Vec<RuleId>,
}

impl fmt::Debug for PreparedConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedConnection")
            .field("list_count", &self.request.lists.len())
            .field("payload_count", &self.payloads.len())
            .field("missing_category_count", &self.missing_categories.len())
            .field("skipped_category_count", &self.skipped_categories.len())
            .finish()
    }
}

#[derive(thiserror::Error)]
pub enum ListPreparationError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("could not prepare a referenced list: {0}")]
    List(#[from] ListError),
    #[error("connection lists exceed the service's storage limits")]
    TooMany,
}

impl fmt::Debug for ListPreparationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Store(_) => "ListPreparationError::Store(<redacted>)",
            Self::List(_) => "ListPreparationError::List(<redacted>)",
            Self::TooMany => "ListPreparationError::TooMany",
        })
    }
}

/// What the engine gets for one list rule.
pub(crate) struct Chosen {
    /// `None` when the rule is left out of the request.
    pub(crate) payload: Option<ListPayload>,
    /// The `.dat` category vanished and the last good payload stands in.
    pub(crate) missing: bool,
    dat: bool,
}

/// The payload of one list rule: the current one, or the last good one of a
/// `.dat` category that vanished.
pub(crate) fn choose_payload(
    store: &Store,
    config: &AppConfig,
    list: &ListId,
    category: Option<&str>,
) -> Result<Chosen, ListError> {
    let dat = config.lists.iter().any(|item| {
        item.id == *list && matches!(item.format, StoredFormat::GeoSite | StoredFormat::GeoIp)
    });
    let last_good = || last_good::load(store, &list_tag(list, category));
    let (payload, missing) = match list_payload(store, list, category) {
        Ok(payload) => (Some(payload), false),
        Err(ListError::Category(ListCategoryError::Unknown)) if dat => (last_good()?, true),
        Err(ListError::Parse(ListParseError::EmptyResult)) if dat && category.is_some() => {
            (last_good()?, true)
        }
        Err(error) => return Err(error),
    };
    Ok(Chosen {
        payload,
        missing,
        dat,
    })
}

pub fn prepare_lists(
    store: &Store,
    request: ConnectRequest,
) -> Result<PreparedConnection, ListPreparationError> {
    prepare(store, request, &[])
}

/// Prepares the lists of new temporary rules, which `request` holds alone. `running` are the
/// session's other temporary rules: the service has their lists, and the last good versions
/// stay stored for them.
pub fn prepare_temporary_lists(
    store: &Store,
    request: ConnectRequest,
    running: &[Rule],
) -> Result<PreparedConnection, ListPreparationError> {
    prepare(store, request, running)
}

fn prepare(
    store: &Store,
    mut request: ConnectRequest,
    running: &[Rule],
) -> Result<PreparedConnection, ListPreparationError> {
    let config = store.load()?;
    let referenced: HashSet<_> = config
        .rule_sets
        .iter()
        .flat_map(|set| set.rules.iter())
        .chain(request.temporary_rules.iter())
        .chain(request.rule_set.rules.iter())
        .chain(running)
        .filter_map(|rule| match &rule.matcher {
            RuleMatcher::List { list, category } => Some(list_tag(list, category.as_deref())),
            _ => None,
        })
        .collect();
    let mut selected = HashMap::<(ListId, Option<String>), Selected>::new();
    let mut references = Vec::new();
    let mut payloads = Vec::<PreparedListPayload>::new();
    let mut updates = Vec::new();
    let mut missing_categories = Vec::new();
    let mut skipped_categories = Vec::new();
    let mut total_bytes = 0_u64;
    request.lists.clear();

    for rule in request
        .temporary_rules
        .iter_mut()
        .chain(request.rule_set.rules.iter_mut())
        .filter(|rule| rule.enabled)
    {
        let RuleMatcher::List { list, category } = &rule.matcher else {
            continue;
        };
        let key = (list.clone(), category.clone());
        let value = if let Some(cached) = selected.get(&key) {
            *cached
        } else {
            let tag = list_tag(list, category.as_deref());
            let Chosen {
                payload,
                missing,
                dat,
            } = choose_payload(store, &config, list, category.as_deref())?;
            let value = if let Some(payload) = payload {
                let format = match payload.format {
                    PayloadFormat::Binary => UploadedListFormat::Binary,
                    PayloadFormat::Source => UploadedListFormat::Source,
                };
                let sha256 = digest_hex(&Sha256::digest(&payload.bytes));
                let reference = ListRef {
                    tag: tag.clone(),
                    sha256: sha256.clone(),
                    format,
                };
                if !payloads
                    .iter()
                    .any(|item| item.sha256 == sha256 && item.format == format)
                {
                    let size = payload.bytes.len() as u64;
                    total_bytes = total_bytes
                        .checked_add(size)
                        .filter(|total| *total <= MAX_PREPARED_BYTES)
                        .ok_or(ListPreparationError::TooMany)?;
                    if size > MAX_LIST_PAYLOAD_BYTES {
                        return Err(ListPreparationError::TooMany);
                    }
                    payloads.push(PreparedListPayload {
                        sha256: sha256.clone(),
                        format,
                        bytes: payload.bytes,
                    });
                }
                if dat && !missing {
                    updates.push((tag, sha256, format));
                }
                references.push(reference.clone());
                if missing {
                    Selected::LastGood
                } else {
                    Selected::Current
                }
            } else {
                Selected::Skipped
            };
            selected.insert(key, value);
            value
        };
        match value {
            Selected::Current => {}
            Selected::LastGood => missing_categories.push(rule.id.clone()),
            Selected::Skipped => {
                rule.enabled = false;
                missing_categories.push(rule.id.clone());
                skipped_categories.push(rule.id.clone());
            }
        }
    }
    if references.len() > MAX_REFERENCES {
        return Err(ListPreparationError::TooMany);
    }
    for (tag, sha256, format) in updates {
        let payload = payloads
            .iter()
            .find(|item| item.sha256 == sha256 && item.format == format)
            .expect("successful category payload exists");
        let format = match format {
            UploadedListFormat::Binary => PayloadFormat::Binary,
            UploadedListFormat::Source => PayloadFormat::Source,
        };
        last_good::save(store, &tag, format, &payload.bytes)?;
    }
    last_good::prune(store, &referenced)?;
    request.lists = references;
    Ok(PreparedConnection {
        request,
        payloads,
        missing_categories,
        skipped_categories,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListOperation {
    Connect,
    Apply,
    Reconnect,
}

trait ListClient {
    fn list_status(&mut self, hashes: Vec<String>) -> Result<Vec<String>, ClientError>;
    fn put_chunk(
        &mut self,
        sha256: &str,
        format: ListFormat,
        total_size: u64,
        offset: u64,
        data: String,
    ) -> Result<(), ClientError>;
    fn connect(&mut self, request: ConnectRequest) -> Result<(), ClientError>;
    fn apply(&mut self, request: ConnectRequest) -> Result<(), ClientError>;
    fn reconnect(&mut self, request: ConnectRequest) -> Result<(), ClientError>;
}

impl ListClient for HelperClient {
    fn list_status(&mut self, hashes: Vec<String>) -> Result<Vec<String>, ClientError> {
        HelperClient::list_status(self, hashes)
    }

    fn put_chunk(
        &mut self,
        sha256: &str,
        format: ListFormat,
        total_size: u64,
        offset: u64,
        data: String,
    ) -> Result<(), ClientError> {
        HelperClient::put_list_chunk(self, sha256, format, total_size, offset, data)
    }

    fn connect(&mut self, request: ConnectRequest) -> Result<(), ClientError> {
        HelperClient::connect_tunnel(self, request)
    }

    fn apply(&mut self, request: ConnectRequest) -> Result<(), ClientError> {
        HelperClient::apply_tunnel(self, request)
    }

    fn reconnect(&mut self, request: ConnectRequest) -> Result<(), ClientError> {
        HelperClient::reconnect_tunnel_with(self, request)
    }
}

pub fn send_prepared(
    client: &mut HelperClient,
    prepared: &PreparedConnection,
    operation: ListOperation,
) -> Result<(), ClientError> {
    send_with(client, prepared, operation)
}

fn send_with(
    client: &mut impl ListClient,
    prepared: &PreparedConnection,
    operation: ListOperation,
) -> Result<(), ClientError> {
    with_lists(client, prepared, |client| match operation {
        ListOperation::Connect => client.connect(prepared.request.clone()),
        ListOperation::Apply => client.apply(prepared.request.clone()),
        ListOperation::Reconnect => client.reconnect(prepared.request.clone()),
    })
}

/// Sends new temporary rules, uploading the lists `prepared` holds for them first.
pub fn send_temporary(
    client: &mut HelperClient,
    prepared: &PreparedConnection,
    update: &TemporaryUpdate,
) -> Result<(), ClientError> {
    with_lists(client, prepared, |client| {
        client.set_temporary_rules(update.clone())
    })
}

/// Uploads what the service lacks, then sends; once more if a list went in between.
fn with_lists<C: ListClient>(
    client: &mut C,
    prepared: &PreparedConnection,
    send: impl Fn(&mut C) -> Result<(), ClientError>,
) -> Result<(), ClientError> {
    let mut retried = false;
    loop {
        upload_missing(client, prepared)?;
        match send(client) {
            Err(ClientError::Helper(error)) if error.code == ErrorCode::ListMissing && !retried => {
                retried = true;
            }
            other => return other,
        }
    }
}

fn upload_missing(
    client: &mut impl ListClient,
    prepared: &PreparedConnection,
) -> Result<(), ClientError> {
    let hashes: Vec<_> = prepared
        .payloads
        .iter()
        .map(|payload| payload.sha256.clone())
        .collect();
    let missing = client.list_status(hashes)?;
    let mut seen = HashSet::new();
    for hash in missing {
        if !seen.insert(hash.clone()) {
            continue;
        }
        let payload = prepared
            .payloads
            .iter()
            .find(|payload| payload.sha256 == hash)
            .ok_or(ClientError::Unexpected)?;
        for (index, bytes) in payload.bytes.chunks(MAX_LIST_CHUNK_BYTES).enumerate() {
            client.put_chunk(
                &payload.sha256,
                payload.format,
                payload.bytes.len() as u64,
                (index * MAX_LIST_CHUNK_BYTES) as u64,
                base64::engine::general_purpose::STANDARD.encode(bytes),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
