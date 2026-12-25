//! Downloads a release's installer or package and proves it is the one the
//! maintainer signed: the minisign signature over `SHA256SUMS.txt`, the
//! version in its trusted comment, then the asset's SHA-256 from that list.
//! Nothing is kept unless every step passes.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use minisign_verify::{PublicKey, Signature};
use sha2::{Digest, Sha256};
use ureq::tls::{RootCerts, TlsConfig};
use url::Url;

use crate::fetch::DEFAULT_USER_AGENT;

/// The maintainer's public key; the secret key never leaves the maintainer's computer.
const RELEASE_KEY: &str = include_str!("../keys/minisign.pub");
const SUMS_FILE: &str = "SHA256SUMS.txt";
const SIGNATURE_FILE: &str = "SHA256SUMS.txt.minisig";
/// Where releases are, in the order they are asked. The mirror is there for when GitHub is
/// blocked or the repository is gone; what it gives passes the same checks.
const SOURCES: &[Source] = &[
    Source {
        name: "GitHub",
        prefix: "https://github.com/eoftgge/rosetun/releases/download/",
        // GitHub answers a release asset with a redirect to its storage host.
        hosts: &[
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
        ],
    },
    Source {
        name: "Codeberg",
        prefix: "https://codeberg.org/eoftgge/rosetun/releases/download/",
        hosts: &["codeberg.org"],
    },
];
const MAX_REDIRECTS: usize = 4;
const MAX_SUMS_BYTES: u64 = 64 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;
const MAX_VERSION_CHARS: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// A stalled transfer ends the download; a slow one does not.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug)]
struct Source {
    name: &'static str,
    prefix: &'static str,
    hosts: &'static [&'static str],
}

impl Source {
    fn asset_url(&self, version: &str, file: &str) -> String {
        format!("{}v{version}/{file}", self.prefix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdatePlatform {
    WindowsX64,
    WindowsArm64,
    LinuxX64Deb,
    LinuxArm64Deb,
    MacosArm64Pkg,
    MacosX86_64Pkg,
    Unsupported,
}

impl UpdatePlatform {
    const fn current() -> Self {
        if cfg!(all(windows, target_arch = "aarch64")) {
            Self::WindowsArm64
        } else if cfg!(all(windows, target_arch = "x86_64")) || cfg!(windows) {
            Self::WindowsX64
        } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            Self::LinuxX64Deb
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            Self::LinuxArm64Deb
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            Self::MacosArm64Pkg
        } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            Self::MacosX86_64Pkg
        } else {
            Self::Unsupported
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateDownloadError {
    #[error("the release version is not valid")]
    InvalidVersion,
    #[error("request failed")]
    Request,
    #[error("the request through the VPN failed")]
    VpnRequest,
    #[error("HTTP status {0}")]
    Status(u16),
    #[error("the download was redirected to an unexpected address")]
    Redirect,
    #[error("the release is not signed")]
    Unsigned,
    #[error("the release signature is not valid")]
    BadSignature,
    #[error("the signature belongs to another version")]
    WrongVersion,
    #[error("the installer is missing from the signed list")]
    NotListed,
    #[error("the installer does not match the signed list")]
    Mismatch,
    #[error("the download is too large")]
    TooLarge,
    #[error("the download was cancelled")]
    Cancelled,
    #[error("the download could not be saved")]
    Save,
}

impl UpdateDownloadError {
    /// The source did not give the files. A file that failed a check is never this: that ends
    /// the download instead of asking elsewhere.
    fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Request | Self::VpnRequest | Self::Status(_) | Self::Redirect | Self::Unsigned
        )
    }
}

/// An installer that passed every check, with the hash it must still have when it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedUpdate {
    pub version: String,
    pub path: PathBuf,
    sha256: [u8; 32],
}

impl DownloadedUpdate {
    /// An update that never passed a check, for other crates' tests.
    #[cfg(feature = "test-support")]
    pub fn for_tests(version: &str, path: PathBuf) -> Self {
        Self {
            version: version.to_owned(),
            path,
            sha256: [0; 32],
        }
    }

    /// Lowercase hexadecimal SHA-256 of the verified installer, for privileged
    /// installers that re-check a root-owned copy before executing it.
    pub fn sha256_hex(&self) -> String {
        rosetun_config::digest_hex(&self.sha256)
    }

    /// Hashes the file again right before it runs: another program of the
    /// same user may have replaced it since the download.
    pub fn verify(&self) -> Result<(), UpdateDownloadError> {
        let mut file = File::open(&self.path).map_err(|_| UpdateDownloadError::Mismatch)?;
        let digest = hash_copy(
            &mut file,
            None,
            MAX_INSTALLER_BYTES,
            &AtomicBool::new(false),
            |_| {},
        )
        .map_err(|_| UpdateDownloadError::Mismatch)?;
        if digest == self.sha256 {
            Ok(())
        } else {
            Err(UpdateDownloadError::Mismatch)
        }
    }
}

fn validate_version(version: &str) -> Result<(), UpdateDownloadError> {
    let valid = !version.is_empty()
        && version.len() <= MAX_VERSION_CHARS
        && version.starts_with(|character: char| character.is_ascii_digit())
        && version
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-'));
    if valid {
        Ok(())
    } else {
        Err(UpdateDownloadError::InvalidVersion)
    }
}

fn installer_candidates(
    version: &str,
    platform: UpdatePlatform,
) -> Result<Vec<String>, UpdateDownloadError> {
    validate_version(version)?;
    match platform {
        UpdatePlatform::WindowsX64 => Ok(vec![format!("rosetun-{version}-setup.exe")]),
        UpdatePlatform::WindowsArm64 => {
            Ok(vec![format!("rosetun-{version}-windows-arm64-setup.exe")])
        }
        UpdatePlatform::LinuxX64Deb => Ok(vec![format!("rosetun_{version}_amd64.deb")]),
        UpdatePlatform::LinuxArm64Deb => Ok(vec![format!("rosetun_{version}_arm64.deb")]),
        UpdatePlatform::MacosArm64Pkg => Ok(vec![
            format!("rosetun-{version}-macos-arm64.pkg"),
            format!("rosetun-{version}-macos-arm64-experimental.pkg"),
        ]),
        UpdatePlatform::MacosX86_64Pkg => Ok(vec![
            format!("rosetun-{version}-macos-x86_64.pkg"),
            format!("rosetun-{version}-macos-x86_64-experimental.pkg"),
        ]),
        UpdatePlatform::Unsupported => Err(UpdateDownloadError::NotListed),
    }
}

fn select_listed_installer(
    sums: &[u8],
    version: &str,
    platform: UpdatePlatform,
) -> Result<(String, [u8; 32]), UpdateDownloadError> {
    let candidates = installer_candidates(version, platform)?;
    for candidate in candidates {
        match listed_hash(sums, &candidate) {
            Ok(hash) => return Ok((candidate, hash)),
            Err(UpdateDownloadError::NotListed) => continue,
            Err(other) => return Err(other),
        }
    }
    Err(UpdateDownloadError::NotListed)
}

/// Downloads the installer of `version` into `directory` and checks it.
/// With `via_vpn` and a connected session, every request goes through the
/// VPN and a failure there ends the download; there is no direct retry.
/// `progress` receives the bytes received and the size when the server gives it; it starts
/// over when the mirror takes over.
pub fn download_update(
    version: &str,
    directory: &Path,
    via_vpn: bool,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<DownloadedUpdate, UpdateDownloadError> {
    let platform = UpdatePlatform::current();
    let _ = installer_candidates(version, platform)?;
    let vpn = if via_vpn {
        crate::fetch::helper_vpn_proxy("rosetun-update")
            .map_err(|_| UpdateDownloadError::VpnRequest)?
    } else {
        None
    };
    let through_vpn = vpn.is_some();
    let agent = agent(vpn.or_else(crate::resolve::agent_proxy));
    first_available(SOURCES, cancelled, |source| {
        download_from(
            source,
            &agent,
            version,
            platform,
            directory,
            cancelled,
            &mut progress,
        )
        .map_err(|error| match error {
            UpdateDownloadError::Request if through_vpn => UpdateDownloadError::VpnRequest,
            other => other,
        })
    })
}

/// The first source that has the release. When none has it, the first one's error stays: the
/// mirror's would only hide what happened.
fn first_available<T>(
    sources: &[Source],
    cancelled: &AtomicBool,
    mut attempt: impl FnMut(&Source) -> Result<T, UpdateDownloadError>,
) -> Result<T, UpdateDownloadError> {
    let mut first = None;
    for source in sources {
        if cancelled.load(Ordering::Relaxed) {
            return Err(UpdateDownloadError::Cancelled);
        }
        match attempt(source) {
            Err(error) if error.is_unavailable() => {
                tracing::info!(source = source.name, %error, "release files are unavailable");
                first.get_or_insert(error);
            }
            result => return result,
        }
    }
    Err(first.unwrap_or(UpdateDownloadError::Request))
}

fn download_from(
    source: &Source,
    agent: &ureq::Agent,
    version: &str,
    platform: UpdatePlatform,
    directory: &Path,
    cancelled: &AtomicBool,
    progress: &mut impl FnMut(u64, Option<u64>),
) -> Result<DownloadedUpdate, UpdateDownloadError> {
    let signature = match get_small(
        agent,
        source,
        &source.asset_url(version, SIGNATURE_FILE),
        MAX_SIGNATURE_BYTES,
    ) {
        Err(UpdateDownloadError::Status(404)) => return Err(UpdateDownloadError::Unsigned),
        result => result?,
    };
    let signature = String::from_utf8(signature).map_err(|_| UpdateDownloadError::BadSignature)?;
    let sums = get_small(
        agent,
        source,
        &source.asset_url(version, SUMS_FILE),
        MAX_SUMS_BYTES,
    )?;
    verify_sums(&sums, &signature, RELEASE_KEY, version)?;
    let (name, expected) = select_listed_installer(&sums, version, platform)?;

    create_private_dir(directory)?;
    remove_stale(directory, &name);
    let target = directory.join(&name);
    let partial = directory.join(format!("{name}.partial"));
    let _ = fs::remove_file(&partial);
    let result = (|| {
        let mut response = open(agent, source, &source.asset_url(version, &name))?;
        let total = response
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if total.is_some_and(|total| total > MAX_INSTALLER_BYTES) {
            return Err(UpdateDownloadError::TooLarge);
        }
        let mut file = create_private_file(&partial)?;
        let digest = hash_copy(
            &mut response.body_mut().as_reader(),
            Some(&mut file),
            MAX_INSTALLER_BYTES,
            cancelled,
            |received| progress(received, total),
        )?;
        file.sync_all().map_err(|_| UpdateDownloadError::Save)?;
        drop(file);
        if digest != expected {
            return Err(UpdateDownloadError::Mismatch);
        }
        fs::rename(&partial, &target).map_err(|_| UpdateDownloadError::Save)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result?;
    Ok(DownloadedUpdate {
        version: version.to_owned(),
        path: target,
        sha256: expected,
    })
}

fn create_private_dir(directory: &Path) -> Result<(), UpdateDownloadError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)
            .map_err(|_| UpdateDownloadError::Save)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .map_err(|_| UpdateDownloadError::Save)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(directory).map_err(|_| UpdateDownloadError::Save)
    }
}

fn create_private_file(path: &Path) -> Result<File, UpdateDownloadError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|_| UpdateDownloadError::Save)
}

fn agent(proxy: Option<ureq::Proxy>) -> ureq::Agent {
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    crate::resolve::agent(
        ureq::Agent::config_builder()
            .proxy(proxy)
            .tls_config(tls)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_per_read(Some(READ_TIMEOUT))
            // Redirects are followed by hand, so each address is checked first.
            .max_redirects(0)
            .https_only(true)
            .http_status_as_error(false)
            .build(),
    )
}

fn allowed(source: &Source, url: &str) -> Result<Url, UpdateDownloadError> {
    let url = Url::parse(url).map_err(|_| UpdateDownloadError::Redirect)?;
    let host = url.host_str().unwrap_or_default();
    if url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && source.hosts.contains(&host)
    {
        Ok(url)
    } else {
        Err(UpdateDownloadError::Redirect)
    }
}

fn open(
    agent: &ureq::Agent,
    source: &Source,
    url: &str,
) -> Result<ureq::http::Response<ureq::Body>, UpdateDownloadError> {
    let mut url = allowed(source, url)?;
    for _ in 0..=MAX_REDIRECTS {
        // ureq errors can contain the request URI; never forward them.
        let response = agent
            .get(url.as_str())
            .header("User-Agent", DEFAULT_USER_AGENT)
            .call()
            .map_err(|_| UpdateDownloadError::Request)?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .ok_or(UpdateDownloadError::Redirect)?;
            let next = url
                .join(location)
                .map_err(|_| UpdateDownloadError::Redirect)?;
            url = allowed(source, next.as_str())?;
            continue;
        }
        if status != 200 {
            return Err(UpdateDownloadError::Status(status));
        }
        return Ok(response);
    }
    Err(UpdateDownloadError::Redirect)
}

fn get_small(
    agent: &ureq::Agent,
    source: &Source,
    url: &str,
    limit: u64,
) -> Result<Vec<u8>, UpdateDownloadError> {
    let mut response = open(agent, source, url)?;
    let mut body = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(limit + 1)
        .read_to_end(&mut body)
        .map_err(|_| UpdateDownloadError::Request)?;
    if body.len() as u64 > limit {
        return Err(UpdateDownloadError::TooLarge);
    }
    Ok(body)
}

/// Checks the signature over `sums` and that it was made for `version`, so a
/// signed list of an older release cannot pass for a newer one.
fn verify_sums(
    sums: &[u8],
    signature: &str,
    key: &str,
    version: &str,
) -> Result<(), UpdateDownloadError> {
    let key = PublicKey::decode(key).map_err(|_| UpdateDownloadError::BadSignature)?;
    let signature = Signature::decode(signature).map_err(|_| UpdateDownloadError::BadSignature)?;
    key.verify(sums, &signature, false)
        .map_err(|_| UpdateDownloadError::BadSignature)?;
    if signature.trusted_comment() == format!("rosetun {version}") {
        Ok(())
    } else {
        Err(UpdateDownloadError::WrongVersion)
    }
}

/// The SHA-256 the signed list gives for `name`; a name listed twice is refused.
fn listed_hash(sums: &[u8], name: &str) -> Result<[u8; 32], UpdateDownloadError> {
    let sums = std::str::from_utf8(sums).map_err(|_| UpdateDownloadError::NotListed)?;
    let mut found = None;
    for line in sums.lines() {
        let Some((hash, listed)) = line.split_once(' ') else {
            continue;
        };
        // `sha256sum` writes two spaces, or a space and `*` in binary mode.
        let listed = listed
            .strip_prefix(' ')
            .or_else(|| listed.strip_prefix('*'))
            .unwrap_or(listed);
        if listed != name {
            continue;
        }
        if found.is_some() {
            return Err(UpdateDownloadError::NotListed);
        }
        found = Some(parse_hex(hash).ok_or(UpdateDownloadError::NotListed)?);
    }
    found.ok_or(UpdateDownloadError::NotListed)
}

fn parse_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let mut out = [0; 32];
    for (index, [high, low]) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let value = digit(*high)? * 16 + digit(*low)?;
        out[index] = u8::try_from(value).ok()?;
    }
    Some(out)
}

fn hash_copy(
    reader: &mut impl Read,
    mut sink: Option<&mut File>,
    limit: u64,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64),
) -> Result<[u8; 32], UpdateDownloadError> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; CHUNK_BYTES];
    let mut received = 0_u64;
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err(UpdateDownloadError::Cancelled);
        }
        let read = reader
            .read(&mut buffer)
            .map_err(|_| UpdateDownloadError::Request)?;
        if read == 0 {
            break;
        }
        received += read as u64;
        if received > limit {
            return Err(UpdateDownloadError::TooLarge);
        }
        hasher.update(&buffer[..read]);
        if let Some(file) = sink.as_mut() {
            file.write_all(&buffer[..read])
                .map_err(|_| UpdateDownloadError::Save)?;
        }
        progress(received);
    }
    Ok(hasher.finalize().into())
}

fn is_rosetun_installer_artifact(name: &str) -> bool {
    let base = name.strip_suffix(".partial").unwrap_or(name);
    (base.starts_with("rosetun-") && base.ends_with("-setup.exe"))
        || (base.starts_with("rosetun_")
            && (base.ends_with("_amd64.deb") || base.ends_with("_arm64.deb")))
        || (base.starts_with("rosetun-")
            && (base.ends_with("-macos-arm64.pkg")
                || base.ends_with("-macos-arm64-experimental.pkg")
                || base.ends_with("-macos-x86_64.pkg")
                || base.ends_with("-macos-x86_64-experimental.pkg")))
}

/// Older installers and unfinished downloads in the folder are only Rosetun's own.
fn remove_stale(directory: &Path, keep: &str) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if is_rosetun_installer_artifact(name) && name != keep {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUMS: &[u8] = include_bytes!("../tests/fixtures/updater/SHA256SUMS.txt");
    const TEST_KEY: &str = include_str!("../tests/fixtures/updater/test.pub");
    const GOOD: &str = include_str!("../tests/fixtures/updater/good.minisig");
    const OLD: &str = include_str!("../tests/fixtures/updater/old.minisig");
    const FOREIGN: &str = include_str!("../tests/fixtures/updater/foreign.minisig");

    #[test]
    fn a_list_signed_for_this_version_passes() {
        assert_eq!(verify_sums(SUMS, GOOD, TEST_KEY, "0.7.0"), Ok(()));
    }

    #[test]
    fn a_signature_made_for_another_version_is_refused() {
        assert_eq!(
            verify_sums(SUMS, OLD, TEST_KEY, "0.7.0"),
            Err(UpdateDownloadError::WrongVersion)
        );
        assert_eq!(
            verify_sums(SUMS, GOOD, TEST_KEY, "0.8.0"),
            Err(UpdateDownloadError::WrongVersion)
        );
    }

    #[test]
    fn a_signature_by_another_key_is_refused() {
        assert_eq!(
            verify_sums(SUMS, FOREIGN, TEST_KEY, "0.7.0"),
            Err(UpdateDownloadError::BadSignature)
        );
    }

    #[test]
    fn a_changed_list_or_a_broken_signature_is_refused() {
        let mut changed = SUMS.to_vec();
        changed[0] = if changed[0] == b'0' { b'1' } else { b'0' };
        assert_eq!(
            verify_sums(&changed, GOOD, TEST_KEY, "0.7.0"),
            Err(UpdateDownloadError::BadSignature)
        );
        assert_eq!(
            verify_sums(
                SUMS,
                "untrusted comment: x\nnot a signature\n",
                TEST_KEY,
                "0.7.0"
            ),
            Err(UpdateDownloadError::BadSignature)
        );
        assert_eq!(
            verify_sums(SUMS, "", TEST_KEY, "0.7.0"),
            Err(UpdateDownloadError::BadSignature)
        );
    }

    #[test]
    fn the_test_signatures_do_not_pass_the_release_key() {
        assert!(PublicKey::decode(RELEASE_KEY).is_ok());
        assert_ne!(RELEASE_KEY.lines().nth(1), TEST_KEY.lines().nth(1));
        assert_eq!(
            verify_sums(SUMS, GOOD, RELEASE_KEY, "0.7.0"),
            Err(UpdateDownloadError::BadSignature)
        );
    }

    #[test]
    fn the_installer_hash_comes_from_its_own_line() {
        let installer: [u8; 32] = Sha256::digest(b"installer").into();
        assert_eq!(listed_hash(SUMS, "rosetun-0.7.0-setup.exe"), Ok(installer));
        assert_eq!(
            listed_hash(SUMS, "rosetun-0.7.0-setup"),
            Err(UpdateDownloadError::NotListed)
        );
        let binary = format!("{} *rosetun-0.7.0-setup.exe\n", "ab".repeat(32));
        assert_eq!(
            listed_hash(binary.as_bytes(), "rosetun-0.7.0-setup.exe"),
            Ok([0xab; 32])
        );
        let twice = format!("{0}  a.exe\n{0}  a.exe\n", "ab".repeat(32));
        assert_eq!(
            listed_hash(twice.as_bytes(), "a.exe"),
            Err(UpdateDownloadError::NotListed)
        );
        let short = "abcd  a.exe\n";
        assert_eq!(
            listed_hash(short.as_bytes(), "a.exe"),
            Err(UpdateDownloadError::NotListed)
        );
    }

    #[test]
    fn only_plain_release_versions_name_an_installer_across_platforms() {
        assert_eq!(
            installer_candidates("0.8.0-beta.1", UpdatePlatform::WindowsX64),
            Ok(vec!["rosetun-0.8.0-beta.1-setup.exe".to_owned()])
        );
        assert_eq!(
            installer_candidates("0.8.0-beta.1", UpdatePlatform::WindowsArm64),
            Ok(vec![
                "rosetun-0.8.0-beta.1-windows-arm64-setup.exe".to_owned()
            ])
        );
        assert_eq!(
            installer_candidates("0.8.0-beta.1", UpdatePlatform::LinuxX64Deb),
            Ok(vec!["rosetun_0.8.0-beta.1_amd64.deb".to_owned()])
        );
        assert_eq!(
            installer_candidates("0.8.0-beta.1", UpdatePlatform::LinuxArm64Deb),
            Ok(vec!["rosetun_0.8.0-beta.1_arm64.deb".to_owned()])
        );
        assert_eq!(
            installer_candidates("0.8.0-beta.1", UpdatePlatform::MacosArm64Pkg),
            Ok(vec![
                "rosetun-0.8.0-beta.1-macos-arm64.pkg".to_owned(),
                "rosetun-0.8.0-beta.1-macos-arm64-experimental.pkg".to_owned(),
            ])
        );
        assert_eq!(
            installer_candidates("0.8.0-beta.1", UpdatePlatform::MacosX86_64Pkg),
            Ok(vec![
                "rosetun-0.8.0-beta.1-macos-x86_64.pkg".to_owned(),
                "rosetun-0.8.0-beta.1-macos-x86_64-experimental.pkg".to_owned(),
            ])
        );
        for version in ["", "v0.7.0", "0.7.0/../x", "0.7.0\\x", "0.7 0", "0.7.0?x"] {
            assert_eq!(
                installer_candidates(version, UpdatePlatform::LinuxX64Deb),
                Err(UpdateDownloadError::InvalidVersion),
                "{version:?}"
            );
        }
    }

    #[test]
    fn selects_deb_and_macos_pkg_assets_from_signed_sums() {
        let sums = format!(
            "{}  rosetun_0.8.0_amd64.deb\n{}  rosetun-0.8.0-macos-arm64-experimental.pkg\n{}  rosetun-0.8.0-macos-x86_64-experimental.pkg\n",
            "11".repeat(32),
            "22".repeat(32),
            "44".repeat(32),
        );
        assert_eq!(
            select_listed_installer(sums.as_bytes(), "0.8.0", UpdatePlatform::LinuxX64Deb),
            Ok(("rosetun_0.8.0_amd64.deb".to_owned(), [0x11; 32]))
        );
        assert_eq!(
            select_listed_installer(sums.as_bytes(), "0.8.0", UpdatePlatform::MacosArm64Pkg),
            Ok((
                "rosetun-0.8.0-macos-arm64-experimental.pkg".to_owned(),
                [0x22; 32]
            ))
        );
        assert_eq!(
            select_listed_installer(sums.as_bytes(), "0.8.0", UpdatePlatform::MacosX86_64Pkg),
            Ok((
                "rosetun-0.8.0-macos-x86_64-experimental.pkg".to_owned(),
                [0x44; 32]
            ))
        );
        let stable_macos = format!("{}  rosetun-1.0.0-macos-arm64.pkg\n", "33".repeat(32));
        assert_eq!(
            select_listed_installer(
                stable_macos.as_bytes(),
                "1.0.0",
                UpdatePlatform::MacosArm64Pkg
            ),
            Ok(("rosetun-1.0.0-macos-arm64.pkg".to_owned(), [0x33; 32]))
        );
    }

    #[test]
    fn downloads_and_redirects_stay_on_their_source_over_https() {
        let [github, codeberg] = SOURCES else {
            panic!("two sources");
        };
        for source in SOURCES {
            assert!(allowed(source, &source.asset_url("1.0.0", SUMS_FILE)).is_ok());
        }
        assert!(allowed(github, &codeberg.asset_url("1.0.0", SUMS_FILE)).is_err());
        assert!(allowed(codeberg, &github.asset_url("1.0.0", SUMS_FILE)).is_err());
        for url in [
            "https://github.com/eoftgge/rosetun/releases/download/v0.7.0/a.exe",
            "https://objects.githubusercontent.com/github-production-release-asset/1",
            "https://release-assets.githubusercontent.com/github-production-release-asset/1",
        ] {
            assert!(allowed(github, url).is_ok(), "{url}");
        }
        for url in [
            "http://github.com/eoftgge/rosetun/releases/download/v0.7.0/a.exe",
            "https://github.com:8443/a.exe",
            "https://user@github.com/a.exe",
            "https://github.com.example.com/a.exe",
            "https://example.com/a.exe",
            "https://192.0.2.1/a.exe",
        ] {
            for source in SOURCES {
                assert_eq!(
                    allowed(source, url),
                    Err(UpdateDownloadError::Redirect),
                    "{url}"
                );
            }
        }
    }

    #[test]
    fn the_mirror_is_asked_only_when_github_does_not_give_the_files() {
        let running = AtomicBool::new(false);
        let ask = |answers: [Result<u8, UpdateDownloadError>; 2]| {
            let mut asked = Vec::new();
            let mut answers = answers.into_iter();
            let result = first_available(SOURCES, &running, |source| {
                asked.push(source.name);
                answers.next().unwrap()
            });
            (result, asked.len())
        };
        assert_eq!(ask([Ok(1), Ok(2)]), (Ok(1), 1));
        for error in [
            UpdateDownloadError::Request,
            UpdateDownloadError::VpnRequest,
            UpdateDownloadError::Status(451),
            UpdateDownloadError::Redirect,
            UpdateDownloadError::Unsigned,
        ] {
            assert_eq!(ask([Err(error.clone()), Ok(2)]), (Ok(2), 2));
            assert_eq!(
                ask([Err(error.clone()), Err(UpdateDownloadError::Status(404))]),
                (Err(error), 2)
            );
        }
        for error in [
            UpdateDownloadError::BadSignature,
            UpdateDownloadError::WrongVersion,
            UpdateDownloadError::NotListed,
            UpdateDownloadError::Mismatch,
            UpdateDownloadError::TooLarge,
            UpdateDownloadError::Cancelled,
            UpdateDownloadError::Save,
        ] {
            assert_eq!(ask([Err(error.clone()), Ok(2)]), (Err(error.clone()), 1));
            assert_eq!(
                ask([Err(UpdateDownloadError::Request), Err(error.clone())]),
                (Err(error), 2)
            );
        }
    }

    #[test]
    fn a_cancelled_download_does_not_go_on_to_the_mirror() {
        let cancelled = AtomicBool::new(false);
        let result = first_available(SOURCES, &cancelled, |source| {
            assert_eq!(source.name, "GitHub");
            cancelled.store(true, Ordering::Relaxed);
            Err::<(), _>(UpdateDownloadError::Request)
        });
        assert_eq!(result, Err(UpdateDownloadError::Cancelled));
    }

    #[test]
    fn copying_stops_when_cancelled_or_over_the_limit() {
        let data = vec![7_u8; CHUNK_BYTES * 3];
        let cancelled = AtomicBool::new(true);
        assert_eq!(
            hash_copy(&mut data.as_slice(), None, u64::MAX, &cancelled, |_| {}),
            Err(UpdateDownloadError::Cancelled)
        );
        let running = AtomicBool::new(false);
        assert_eq!(
            hash_copy(&mut data.as_slice(), None, 10, &running, |_| {}),
            Err(UpdateDownloadError::TooLarge)
        );
        let mut seen = 0;
        let digest = hash_copy(&mut data.as_slice(), None, u64::MAX, &running, |received| {
            seen = received;
        });
        assert_eq!(digest, Ok(Sha256::digest(&data).into()));
        assert_eq!(seen, data.len() as u64);
    }

    #[test]
    fn a_replaced_file_fails_the_check_before_it_runs() {
        let directory =
            std::env::temp_dir().join(format!("rosetun-update-test-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("rosetun-0.7.0-setup.exe");
        fs::write(&path, b"installer").unwrap();
        let update = DownloadedUpdate {
            version: "0.7.0".to_owned(),
            path: path.clone(),
            sha256: Sha256::digest(b"installer").into(),
        };
        assert_eq!(update.sha256_hex().len(), 64);
        assert_eq!(parse_hex(&update.sha256_hex()), Some(update.sha256));
        assert_eq!(update.verify(), Ok(()));
        fs::write(&path, b"replaced").unwrap();
        assert_eq!(update.verify(), Err(UpdateDownloadError::Mismatch));
        fs::remove_file(&path).unwrap();
        assert_eq!(update.verify(), Err(UpdateDownloadError::Mismatch));
        fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn only_old_rosetun_installers_are_cleaned_up() {
        let directory =
            std::env::temp_dir().join(format!("rosetun-update-clean-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        for name in [
            "rosetun-0.6.0-setup.exe",
            "rosetun-0.7.0-setup.exe.partial",
            "rosetun_0.6.0_amd64.deb",
            "rosetun_0.7.0_amd64.deb.partial",
            "rosetun-0.6.0-macos-arm64-experimental.pkg",
            "rosetun-0.7.0-macos-arm64.pkg.partial",
            "rosetun-0.7.0-setup.exe",
            "notes.txt",
        ] {
            fs::write(directory.join(name), b"x").unwrap();
        }
        remove_stale(&directory, "rosetun-0.7.0-setup.exe");
        let mut left: Vec<_> = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["notes.txt", "rosetun-0.7.0-setup.exe"]);
        fs::remove_dir_all(&directory).unwrap();
    }
}
