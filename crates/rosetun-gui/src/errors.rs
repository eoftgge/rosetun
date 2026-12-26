use std::collections::BTreeMap;

use rosetun_config::{ConfigError, ListCategoryError};
use rosetun_core::{
    AddFromUrlError, AddSubscriptionError, DnsInputError, ExitError, FetchError,
    FragmentInputError, HappImportError, ListError, ListParseError, ListPreparationError,
    MoveSubscriptionError, ParseError, RemoveSubscriptionError, RenameSubscriptionError,
    RuleInputError, RuleSetError, SelectNodeError, SelectRuleSetError, SettingsError, SkipReason,
    StoreError, SubscriptionUrlError, TextErrorKind, UnsupportedProtocolCounts,
    UnsupportedTransport, UpdateSubscriptionError,
};
use rosetun_ipc::{ClientError, ConnectRequestError, ErrorCode};
use rosetun_processes::ProcessListError;

use crate::display;
use crate::i18n::{Language, tr_in};
use crate::qr::QrError;
use crate::worker::{ConfigWorkerError, HelperCommandError};
use fluent_bundle::FluentArgs;

fn arguments<'a>(values: &[(&'a str, &'a str)]) -> FluentArgs<'a> {
    let mut args = FluentArgs::new();
    for &(name, value) in values {
        args.set(name, value);
    }
    args
}

fn skipped_arguments(count: usize, reason: &str) -> FluentArgs<'_> {
    let mut args = FluentArgs::new();
    args.set("count", count.to_string());
    args.set("reason", reason);
    args
}

pub(crate) fn store(language: Language, error: &StoreError) -> String {
    match error {
        StoreError::NoConfigDir => tr_in(language, "error-config-dir", &FluentArgs::new()),
        StoreError::Io { path, source } => tr_in(
            language,
            "error-config-access",
            &arguments(&[
                ("path", &path.display().to_string()),
                ("detail", &source.to_string()),
            ]),
        ),
        StoreError::Parse { path, source } => tr_in(
            language,
            "error-config-json",
            &arguments(&[
                ("path", &path.display().to_string()),
                ("line", &source.line().to_string()),
                ("column", &source.column().to_string()),
            ]),
        ),
        StoreError::Format { path } => tr_in(
            language,
            "error-config-invalid",
            &arguments(&[
                ("path", &path.display().to_string()),
                (
                    "detail",
                    &tr_in(language, "error-config-value", &FluentArgs::new()),
                ),
            ]),
        ),
        StoreError::Invalid {
            source: ConfigError::UnsupportedVersion { .. },
            ..
        } => tr_in(language, "error-config-version", &FluentArgs::new()),
        StoreError::Invalid { path, source } => tr_in(
            language,
            "error-config-invalid",
            &arguments(&[
                ("path", &path.display().to_string()),
                ("detail", &config(language, source)),
            ]),
        ),
    }
}

pub(crate) fn happ_import(language: Language, error: &HappImportError) -> String {
    match error {
        HappImportError::NoSupportedRules => {
            tr_in(language, "error-happ-routing-empty", &FluentArgs::new())
        }
        HappImportError::List(error) => list(language, error),
        HappImportError::Store(error) => store(language, error),
    }
}

fn config(language: Language, error: &ConfigError) -> String {
    match error {
        ConfigError::InvalidProxy => tr_in(language, "error-proxy-invalid", &FluentArgs::new()),
        ConfigError::UnsupportedVersion { .. } => {
            tr_in(language, "error-config-version", &FluentArgs::new())
        }
        ConfigError::DanglingSelection { subscription, node } => tr_in(
            language,
            "error-config-dangling-node",
            &arguments(&[
                ("subscription", subscription.as_str()),
                ("node", node.as_str()),
            ]),
        ),
        ConfigError::DanglingRuleSet(id) => tr_in(
            language,
            "error-config-dangling-rule-set",
            &arguments(&[("id", id.as_str())]),
        ),
        ConfigError::InvalidListId
        | ConfigError::InvalidListMetadata
        | ConfigError::MissingList
        | ConfigError::InvalidListCategory
        | ConfigError::InvalidExitId
        | ConfigError::InvalidFragment
        | ConfigError::InvalidLocalProxyPort
        | ConfigError::InvalidExitDependency
        | ConfigError::InvalidRuleExit
        | ConfigError::InvalidRuleGroup => error.to_string(),
        ConfigError::InvalidRuleCondition => {
            tr_in(language, "error-rule-condition", &FluentArgs::new())
        }
    }
}

pub(crate) fn config_worker(language: Language, error: &ConfigWorkerError) -> String {
    match error {
        ConfigWorkerError::Store(error) => store(language, error),
        ConfigWorkerError::Metadata(error) => tr_in(
            language,
            "error-config-inspect",
            &arguments(&[("detail", &error.to_string())]),
        ),
    }
}

pub(crate) fn settings(language: Language, error: &SettingsError) -> String {
    match error {
        SettingsError::Store(error) => store(language, error),
        SettingsError::UnsupportedScale => {
            tr_in(language, "error-unsupported-scale", &FluentArgs::new())
        }
    }
}

pub(crate) fn rule_set(language: Language, error: &RuleSetError) -> String {
    match error {
        RuleSetError::Store(error) => store(language, error),
        RuleSetError::SetNotFound => {
            tr_in(language, "error-rule-set-not-found", &FluentArgs::new())
        }
        RuleSetError::RuleNotFound => tr_in(language, "error-rule-not-found", &FluentArgs::new()),
        RuleSetError::ImportChanged => {
            tr_in(language, "rules-transfer-changed", &FluentArgs::new())
        }
        RuleSetError::EmptyName => tr_in(language, "error-rule-set-name-empty", &FluentArgs::new()),
        RuleSetError::DuplicateRule => tr_in(language, "error-duplicate-rule", &FluentArgs::new()),
        RuleSetError::InvalidGroup => tr_in(language, "error-invalid-group", &FluentArgs::new()),
        RuleSetError::ListNotFound => tr_in(language, "error-list-not-found", &FluentArgs::new()),
        RuleSetError::ListCategory(error) => list_category(language, error),
        RuleSetError::Exit(error) => exit(language, error),
    }
}

pub(crate) fn exit(language: Language, error: &ExitError) -> String {
    match error {
        ExitError::Store(error) => store(language, error),
        ExitError::Referenced => tr_in(language, "error-exit-referenced", &FluentArgs::new()),
        ExitError::NotFound => tr_in(language, "error-exit-not-found", &FluentArgs::new()),
        ExitError::NodeNotFound => tr_in(language, "error-exit-node-not-found", &FluentArgs::new()),
        ExitError::EmptyName => tr_in(language, "error-exit-name-empty", &FluentArgs::new()),
        ExitError::TooMany => tr_in(
            language,
            "error-exits-too-many",
            &arguments(&[("count", &rosetun_ipc::MAX_EXTRA_NODES.to_string())]),
        ),
    }
}

pub(crate) fn list(language: Language, error: &ListError) -> String {
    match error {
        ListError::Store(error) => store(language, error),
        ListError::InvalidUrl => tr_in(language, "error-list-url", &FluentArgs::new()),
        ListError::EmptyName => tr_in(language, "error-list-name", &FluentArgs::new()),
        ListError::EmptyFileName => tr_in(language, "error-list-file-name", &FluentArgs::new()),
        ListError::NotFound => tr_in(language, "error-list-not-found", &FluentArgs::new()),
        ListError::AlreadyExists => tr_in(language, "error-list-duplicate", &FluentArgs::new()),
        ListError::FileRequired => tr_in(language, "error-list-file-required", &FluentArgs::new()),
        ListError::WrongSource => tr_in(language, "error-list-wrong-source", &FluentArgs::new()),
        ListError::ChangedDuringUpdate => tr_in(language, "error-list-changed", &FluentArgs::new()),
        ListError::InUse { sets } => tr_in(
            language,
            "error-list-in-use",
            &arguments(&[("sets", &display::safe_text(&sets.join(", ")))]),
        ),
        ListError::TooLarge => tr_in(language, "error-list-too-large", &FluentArgs::new()),
        ListError::Integrity => tr_in(language, "error-list-integrity", &FluentArgs::new()),
        ListError::Category(error) => list_category(language, error),
        ListError::Parse(error) => list_parse(language, error),
        ListError::Fetch(error) => fetch(language, error),
        ListError::Io(_) => tr_in(language, "error-list-io", &FluentArgs::new()),
        ListError::Clock(_) => tr_in(language, "error-clock-before-epoch", &FluentArgs::new()),
    }
}

pub(crate) fn list_category(language: Language, error: &ListCategoryError) -> String {
    match error {
        ListCategoryError::Required => {
            tr_in(language, "error-list-category-required", &FluentArgs::new())
        }
        ListCategoryError::Unexpected => tr_in(
            language,
            "error-list-category-unexpected",
            &FluentArgs::new(),
        ),
        ListCategoryError::Unknown => {
            tr_in(language, "error-list-category-unknown", &FluentArgs::new())
        }
        ListCategoryError::InvalidFilter => {
            tr_in(language, "error-list-category-filter", &FluentArgs::new())
        }
    }
}

fn list_parse(language: Language, error: &ListParseError) -> String {
    match error {
        ListParseError::InputTooLarge => {
            tr_in(language, "error-list-too-large", &FluentArgs::new())
        }
        ListParseError::PayloadTooLarge => {
            tr_in(language, "error-list-payload-too-large", &FluentArgs::new())
        }
        ListParseError::TooManyEntries => {
            tr_in(language, "error-list-too-many-entries", &FluentArgs::new())
        }
        ListParseError::InvalidSrs => tr_in(language, "error-list-invalid-srs", &FluentArgs::new()),
        ListParseError::UnsupportedSrsVersion(version) => tr_in(
            language,
            "error-list-srs-version",
            &arguments(&[("version", &version.to_string())]),
        ),
        ListParseError::InvalidJson | ListParseError::InvalidSource(_) => {
            tr_in(language, "error-list-invalid-json", &FluentArgs::new())
        }
        ListParseError::UnsupportedRuleKey(_) => {
            tr_in(language, "error-list-unsupported-key", &FluentArgs::new())
        }
        ListParseError::InvalidProtobuf | ListParseError::UnknownDatType => {
            tr_in(language, "error-list-invalid-dat", &FluentArgs::new())
        }
        ListParseError::TextLines { errors, remaining } => {
            let mut lines = errors
                .iter()
                .map(|error| {
                    let reason = match error.kind {
                        TextErrorKind::InvalidUtf8 => {
                            tr_in(language, "error-list-text-utf8", &FluentArgs::new())
                        }
                        TextErrorKind::InvalidDomain => {
                            tr_in(language, "error-list-text-domain", &FluentArgs::new())
                        }
                        TextErrorKind::InvalidIpCidr => {
                            tr_in(language, "error-list-text-ip", &FluentArgs::new())
                        }
                        TextErrorKind::EmptyValue => {
                            tr_in(language, "error-list-text-empty", &FluentArgs::new())
                        }
                    };
                    tr_in(
                        language,
                        "error-list-text-line",
                        &arguments(&[("line", &error.line.to_string()), ("reason", &reason)]),
                    )
                })
                .collect::<Vec<_>>();
            if *remaining > 0 {
                lines.push(tr_in(
                    language,
                    "error-list-text-more",
                    &arguments(&[("count", &remaining.to_string())]),
                ));
            }
            tr_in(
                language,
                "error-list-text-lines",
                &arguments(&[("details", &lines.join("; "))]),
            )
        }
        ListParseError::Category(error) => list_category(language, error),
        ListParseError::ReverseMatch => {
            tr_in(language, "error-list-reverse-match", &FluentArgs::new())
        }
        ListParseError::EmptyResult => tr_in(language, "error-list-empty", &FluentArgs::new()),
    }
}

pub(crate) fn rule_input(language: Language, error: &RuleInputError) -> String {
    match error {
        RuleInputError::InvalidRegex => tr_in(language, "error-rule-regex", &FluentArgs::new()),
        RuleInputError::InvalidPort => tr_in(language, "error-rule-port", &FluentArgs::new()),
        RuleInputError::InvalidDomain => {
            tr_in(language, "error-invalid-domain", &FluentArgs::new())
        }
        RuleInputError::IpAddress => tr_in(language, "error-domain-is-ip", &FluentArgs::new()),
        RuleInputError::SingleLabel => {
            tr_in(language, "error-single-label-domain", &FluentArgs::new())
        }
        RuleInputError::InvalidProcess => {
            tr_in(language, "error-invalid-process", &FluentArgs::new())
        }
        RuleInputError::RelativePath => tr_in(language, "error-relative-path", &FluentArgs::new()),
    }
}

pub(crate) fn dns_input(language: Language, error: &DnsInputError) -> String {
    match error {
        DnsInputError::InvalidServer => {
            tr_in(language, "error-invalid-resolver-ip", &FluentArgs::new())
        }
        DnsInputError::InvalidServerName => {
            tr_in(language, "error-invalid-resolver-name", &FluentArgs::new())
        }
        DnsInputError::InvalidPort => tr_in(language, "error-invalid-port", &FluentArgs::new()),
        DnsInputError::InvalidPath => tr_in(language, "error-invalid-dns-path", &FluentArgs::new()),
    }
}

pub(crate) fn fragment_input(language: Language, error: &FragmentInputError) -> String {
    match error {
        FragmentInputError::InvalidPackets => {
            tr_in(language, "error-fragment-packets", &FluentArgs::new())
        }
        FragmentInputError::InvalidLength => {
            tr_in(language, "error-fragment-length", &FluentArgs::new())
        }
        FragmentInputError::InvalidInterval => {
            tr_in(language, "error-fragment-interval", &FluentArgs::new())
        }
    }
}

pub(crate) fn select_node(language: Language, error: &SelectNodeError) -> String {
    match error {
        SelectNodeError::Store(error) => store(language, error),
        SelectNodeError::SubscriptionNotFound => {
            tr_in(language, "error-subscription-not-found", &FluentArgs::new())
        }
        SelectNodeError::NodeNotFound => {
            tr_in(language, "error-node-not-found", &FluentArgs::new())
        }
    }
}

pub(crate) fn select_rule_set(language: Language, error: &SelectRuleSetError) -> String {
    match error {
        SelectRuleSetError::Store(error) => store(language, error),
        SelectRuleSetError::NotFound => {
            tr_in(language, "error-rule-set-not-found", &FluentArgs::new())
        }
    }
}

pub(crate) fn subscription_url(language: Language, error: &SubscriptionUrlError) -> String {
    match error {
        SubscriptionUrlError::Invalid => tr_in(
            language,
            "error-invalid-subscription-url",
            &FluentArgs::new(),
        ),
        SubscriptionUrlError::MissingHost => {
            tr_in(language, "error-missing-host", &FluentArgs::new())
        }
        SubscriptionUrlError::EncryptedHappLink => {
            tr_in(language, "error-encrypted-happ-link", &FluentArgs::new())
        }
        SubscriptionUrlError::UnsupportedScheme => {
            tr_in(language, "error-url-scheme", &FluentArgs::new())
        }
        SubscriptionUrlError::InvalidImportLink => {
            tr_in(language, "error-import-link-invalid", &FluentArgs::new())
        }
        SubscriptionUrlError::ImportLinkWithoutUrl => tr_in(
            language,
            "error-import-link-without-url",
            &FluentArgs::new(),
        ),
        SubscriptionUrlError::ImportLinkWithMultipleUrls => tr_in(
            language,
            "error-import-link-multiple-urls",
            &FluentArgs::new(),
        ),
        SubscriptionUrlError::TooManyNestedLinks => {
            tr_in(language, "error-import-link-nested", &FluentArgs::new())
        }
    }
    .to_owned()
}

pub(crate) fn fetch(language: Language, error: &FetchError) -> String {
    match error {
        FetchError::InvalidUrl => tr_in(
            language,
            "error-invalid-subscription-url",
            &FluentArgs::new(),
        ),
        FetchError::InvalidUserAgent => {
            tr_in(language, "error-fetch-user-agent", &FluentArgs::new())
        }
        FetchError::InvalidDeviceId => tr_in(language, "error-fetch-device-id", &FluentArgs::new()),
        FetchError::RequestFailed => tr_in(language, "error-fetch-failed", &FluentArgs::new()),
        FetchError::VpnUnavailable => {
            tr_in(language, "error-fetch-vpn-unavailable", &FluentArgs::new())
        }
        FetchError::VpnRequestFailed => {
            tr_in(language, "error-fetch-vpn-failed", &FluentArgs::new())
        }
        FetchError::Timeout => tr_in(language, "error-fetch-timeout", &FluentArgs::new()),
        FetchError::HostNotFound => {
            tr_in(language, "error-fetch-host-not-found", &FluentArgs::new())
        }
        FetchError::ConnectionFailed => {
            tr_in(language, "error-fetch-connection", &FluentArgs::new())
        }
        FetchError::TooManyRedirects => {
            tr_in(language, "error-fetch-redirects", &FluentArgs::new())
        }
        FetchError::InsecureRedirect => tr_in(
            language,
            "error-fetch-insecure-redirect",
            &FluentArgs::new(),
        ),
        FetchError::Tls(_) => tr_in(language, "error-fetch-tls", &FluentArgs::new()),
        FetchError::ResponseTooLarge => {
            tr_in(language, "error-fetch-too-large", &FluentArgs::new())
        }
        FetchError::BodyReadFailed => tr_in(language, "error-fetch-body", &FluentArgs::new()),
        FetchError::NotFound { sent_hwid: true } => {
            tr_in(language, "error-fetch-not-found", &FluentArgs::new())
        }
        FetchError::NotFound { sent_hwid: false } => {
            tr_in(language, "error-fetch-not-found-retry", &FluentArgs::new())
        }
        FetchError::AccessDenied => {
            tr_in(language, "error-fetch-access-denied", &FluentArgs::new())
        }
        FetchError::HttpStatus(status) => tr_in(
            language,
            "error-fetch-http-status",
            &arguments(&[("status", &status.to_string())]),
        ),
        FetchError::Parse(error) => parse(language, error),
    }
}

fn parse(language: Language, error: &ParseError) -> String {
    match error {
        ParseError::Empty => tr_in(language, "error-parse-empty", &FluentArgs::new()),
        ParseError::WebPage => tr_in(language, "error-parse-web-page", &FluentArgs::new()),
        ParseError::UnsupportedFormat => tr_in(
            language,
            "error-parse-unsupported-format",
            &FluentArgs::new(),
        ),
        ParseError::EncryptedHappLink => {
            tr_in(language, "error-encrypted-happ-link", &FluentArgs::new())
        }
        ParseError::UnrecognizedFormat => tr_in(
            language,
            "error-parse-unrecognized-format",
            &FluentArgs::new(),
        ),
        ParseError::InvalidUtf8 => tr_in(language, "error-parse-invalid-utf8", &FluentArgs::new()),
        ParseError::InvalidJson { line, column } => tr_in(
            language,
            "error-parse-invalid-json",
            &arguments(&[("line", &line.to_string()), ("column", &column.to_string())]),
        ),
        ParseError::DeviceLimit {
            max_devices_reached,
            not_supported,
            announce,
        } => {
            let title = if *max_devices_reached {
                tr_in(language, "error-device-limit-reached", &FluentArgs::new())
            } else if *not_supported {
                tr_in(language, "error-device-id-rejected", &FluentArgs::new())
            } else {
                tr_in(language, "error-device-policy", &FluentArgs::new())
            };
            let mut output = title.to_owned();
            if let Some(text) = announce {
                output.push('\n');
                output.push_str(&tr_in(
                    language,
                    "error-provider-announce",
                    &arguments(&[("text", text)]),
                ));
            }
            output
        }
        ParseError::NoUsableNodes { skipped, notices } => {
            let mut output = tr_in(language, "error-no-usable-nodes", &FluentArgs::new());
            for text in notices {
                output.push('\n');
                output.push_str(&tr_in(
                    language,
                    "error-provider-notice",
                    &arguments(&[("text", text)]),
                ));
            }
            let grouped = rosetun_core::group_skipped(skipped);
            let unsupported = rosetun_core::group_unsupported_protocols(skipped);
            for line in skipped_lines(language, &grouped, &unsupported) {
                output.push('\n');
                output.push_str(&line);
            }
            output
        }
    }
}

pub(crate) fn skipped_lines(
    language: Language,
    skipped: &BTreeMap<SkipReason, usize>,
    unsupported: &UnsupportedProtocolCounts,
) -> Vec<String> {
    let mut lines = Vec::new();
    for (reason, count) in skipped {
        if *reason == SkipReason::UnsupportedProtocol && !unsupported.protocols.is_empty() {
            let mut parts: Vec<String> = unsupported
                .protocols
                .iter()
                .map(|(name, n)| format!("{name} {n}"))
                .collect();
            if unsupported.other > 0 {
                parts.push(tr_in(
                    language,
                    "skipped-unsupported-other",
                    &arguments(&[("count", &unsupported.other.to_string())]),
                ));
            }
            lines.push(tr_in(
                language,
                "skipped-unsupported-protocols",
                &arguments(&[("protocols", &parts.join(", "))]),
            ));
        } else {
            lines.push(tr_in(
                language,
                "skipped-summary",
                &skipped_arguments(*count, &skip_reason(language, reason)),
            ));
        }
    }
    lines
}

pub(crate) fn skip_reason(language: Language, reason: &SkipReason) -> String {
    match reason {
        SkipReason::InvalidRecord => {
            tr_in(language, "error-skip-invalid-record", &FluentArgs::new())
        }
        SkipReason::InvalidPort => tr_in(language, "error-skip-invalid-port", &FluentArgs::new()),
        SkipReason::MissingField => tr_in(language, "error-skip-missing-field", &FluentArgs::new()),
        SkipReason::InvalidJson { line, column } => tr_in(
            language,
            "error-skip-invalid-json",
            &arguments(&[("line", &line.to_string()), ("column", &column.to_string())]),
        ),
        SkipReason::UnsupportedProtocol => tr_in(
            language,
            "error-skip-unsupported-protocol",
            &FluentArgs::new(),
        ),
        SkipReason::ClientSettings => {
            tr_in(language, "error-skip-client-settings", &FluentArgs::new())
        }
        SkipReason::UnsupportedVmessFormat => {
            tr_in(language, "error-skip-vmess-format", &FluentArgs::new())
        }
        SkipReason::UnsupportedTransport(UnsupportedTransport::Other) => {
            tr_in(language, "error-skip-unknown-transport", &FluentArgs::new())
        }
        SkipReason::UnsupportedTransport(
            transport @ (UnsupportedTransport::Kcp
            | UnsupportedTransport::Quic
            | UnsupportedTransport::H2
            | UnsupportedTransport::Http),
        ) => tr_in(
            language,
            "error-skip-transport",
            &arguments(&[("transport", &transport.to_string())]),
        ),
        SkipReason::UnsupportedTcpHeader => {
            tr_in(language, "error-skip-tcp-header", &FluentArgs::new())
        }
        SkipReason::UnsupportedGrpcMultiMode => {
            tr_in(language, "error-skip-grpc-multi-mode", &FluentArgs::new())
        }
        SkipReason::UnsupportedXhttpMode => {
            tr_in(language, "error-skip-xhttp-mode", &FluentArgs::new())
        }
        SkipReason::InvalidXhttpExtra => {
            tr_in(language, "error-skip-xhttp-extra", &FluentArgs::new())
        }
        SkipReason::XhttpDownloadSettings => {
            tr_in(language, "error-skip-xhttp-download", &FluentArgs::new())
        }
        SkipReason::UnsupportedEncryption => {
            tr_in(language, "error-skip-encryption", &FluentArgs::new())
        }
        SkipReason::UnsupportedFlow => tr_in(language, "error-skip-flow", &FluentArgs::new()),
        SkipReason::UnsupportedSecurity => {
            tr_in(language, "error-skip-security", &FluentArgs::new())
        }
        SkipReason::MissingRealityPublicKey => {
            tr_in(language, "error-skip-reality-key", &FluentArgs::new())
        }
        SkipReason::ShadowsocksPlugin => tr_in(
            language,
            "error-skip-shadowsocks-plugin",
            &FluentArgs::new(),
        ),
        SkipReason::UnsupportedShadowsocksMethod => tr_in(
            language,
            "error-skip-shadowsocks-method",
            &FluentArgs::new(),
        ),
        SkipReason::UnsupportedObfs => {
            tr_in(language, "error-skip-unsupported-obfs", &FluentArgs::new())
        }
        SkipReason::UnsupportedPin => {
            tr_in(language, "error-skip-unsupported-pin", &FluentArgs::new())
        }
        SkipReason::UnsupportedEch => {
            tr_in(language, "error-skip-unsupported-ech", &FluentArgs::new())
        }
        SkipReason::UnsupportedFinalmask => tr_in(
            language,
            "error-skip-unsupported-finalmask",
            &FluentArgs::new(),
        ),
        SkipReason::UnsupportedOption(name) => tr_in(
            language,
            "error-skip-unsupported-option",
            &arguments(&[("name", name)]),
        ),
        SkipReason::ServiceRecord => {
            tr_in(language, "error-skip-service-record", &FluentArgs::new())
        }
    }
}

pub(crate) fn qr(language: Language, error: QrError) -> String {
    let args = FluentArgs::new();
    match error {
        QrError::Unreadable => tr_in(language, "error-qr-unreadable", &args),
        QrError::NotImage => tr_in(language, "error-qr-not-image", &args),
        QrError::TooLarge => tr_in(language, "error-qr-too-large", &args),
        QrError::NotFound => tr_in(language, "error-qr-not-found", &args),
        QrError::NotSubscription => tr_in(language, "error-qr-not-subscription", &args),
        QrError::NoClipboardImage => tr_in(language, "error-qr-no-clipboard-image", &args),
        QrError::Clipboard => tr_in(language, "error-qr-clipboard", &args),
        QrError::ScreenClipUnavailable => {
            tr_in(language, "error-qr-screen-clip-unavailable", &args)
        }
        QrError::FileDialogUnavailable => {
            tr_in(language, "error-qr-file-dialog-unavailable", &args)
        }
        QrError::ScreenClipTimedOut => tr_in(language, "error-qr-screen-clip-timed-out", &args),
    }
}

pub(crate) fn add_subscription(language: Language, error: &AddFromUrlError) -> String {
    match error {
        AddFromUrlError::Proxy => tr_in(language, "error-proxy-invalid", &FluentArgs::new()),
        AddFromUrlError::Url(error) => subscription_url(language, error),
        AddFromUrlError::Store(error) => store(language, error),
        AddFromUrlError::AlreadyExists(id) => tr_in(
            language,
            "error-already-added",
            &arguments(&[("id", &rosetun_core::terminal_text(id.as_str()))]),
        ),
        AddFromUrlError::InvalidUrl(_) => tr_in(
            language,
            "error-invalid-subscription-url",
            &FluentArgs::new(),
        ),
        AddFromUrlError::MissingHost => tr_in(language, "error-missing-host", &FluentArgs::new()),
        AddFromUrlError::Fetch { source, .. } => fetch(language, source),
        AddFromUrlError::Clock(_) => {
            tr_in(language, "error-clock-before-epoch", &FluentArgs::new())
        }
        AddFromUrlError::Commit(error) => match error {
            AddSubscriptionError::Store(error) => store(language, error),
            AddSubscriptionError::AlreadyExists => {
                tr_in(language, "error-url-already-added", &FluentArgs::new())
            }
            AddSubscriptionError::IdExhausted => {
                tr_in(language, "error-ids-exhausted", &FluentArgs::new())
            }
        },
    }
}

pub(crate) fn update_subscription(language: Language, error: &UpdateSubscriptionError) -> String {
    match error {
        UpdateSubscriptionError::Store(error) => store(language, error),
        UpdateSubscriptionError::NotFound => {
            tr_in(language, "error-subscription-not-found", &FluentArgs::new())
        }
        UpdateSubscriptionError::Fetch { source, .. } => fetch(language, source),
        UpdateSubscriptionError::RequestSettingsChanged => tr_in(
            language,
            "error-request-settings-changed",
            &FluentArgs::new(),
        ),
        UpdateSubscriptionError::Clock(_) => {
            tr_in(language, "error-clock-before-epoch", &FluentArgs::new())
        }
    }
}

pub(crate) fn remove_subscription(language: Language, error: &RemoveSubscriptionError) -> String {
    match error {
        RemoveSubscriptionError::Store(error) => store(language, error),
        RemoveSubscriptionError::SubscriptionNotFound => {
            tr_in(language, "error-subscription-not-found", &FluentArgs::new())
        }
    }
}

pub(crate) fn rename_subscription(language: Language, error: &RenameSubscriptionError) -> String {
    match error {
        RenameSubscriptionError::Store(error) => store(language, error),
        RenameSubscriptionError::NotFound => {
            tr_in(language, "error-subscription-not-found", &FluentArgs::new())
        }
        RenameSubscriptionError::EmptyName => tr_in(
            language,
            "error-subscription-name-empty",
            &FluentArgs::new(),
        ),
        RenameSubscriptionError::InvalidUserAgent => {
            tr_in(language, "error-fetch-user-agent", &FluentArgs::new())
        }
    }
}

pub(crate) fn move_subscription(language: Language, error: &MoveSubscriptionError) -> String {
    match error {
        MoveSubscriptionError::Store(error) => store(language, error),
        MoveSubscriptionError::NotFound => {
            tr_in(language, "error-subscription-not-found", &FluentArgs::new())
        }
    }
}

pub(crate) fn answer_options(
    language: Language,
    error: &rosetun_core::AnswerOptionsError,
) -> String {
    use rosetun_core::AnswerOptionsError;
    match error {
        AnswerOptionsError::Store(error) => store(language, error),
        // Another update has changed the list meanwhile; the card shows the new one.
        AnswerOptionsError::NotFound | AnswerOptionsError::UnknownName => {
            tr_in(language, "error-subscription-not-found", &FluentArgs::new())
        }
    }
}

pub(crate) fn process_list(language: Language, error: &ProcessListError) -> String {
    match error {
        ProcessListError::Snapshot(error) => tr_in(
            language,
            "error-process-list",
            &arguments(&[("detail", &error.to_string())]),
        ),
    }
}

pub(crate) fn connect_request(language: Language, error: &ConnectRequestError) -> String {
    match error {
        ConnectRequestError::SelectionMissing | ConnectRequestError::NodeNotFound => {
            tr_in(language, "select-server", &FluentArgs::new())
        }
        ConnectRequestError::UnsupportedExitChain => {
            tr_in(language, "error-code-unsupported-rules", &FluentArgs::new())
        }
        ConnectRequestError::TooManyExtraNodes => {
            tr_in(language, "error-exit-limit", &FluentArgs::new())
        }
        ConnectRequestError::RuleSetNotFound => tr_in(
            language,
            "error-selected-rule-set-missing",
            &FluentArgs::new(),
        ),
    }
}

pub(crate) fn client(language: Language, error: &ClientError) -> String {
    let message = match error {
        ClientError::Transport(detail) => tr_in(
            language,
            "error-helper-transport",
            &arguments(&[("detail", detail)]),
        ),
        ClientError::Unexpected => tr_in(language, "error-helper-unexpected", &FluentArgs::new()),
        ClientError::Closed => tr_in(language, "error-helper-closed", &FluentArgs::new()),
        ClientError::SocketDenied => tr_in(language, "group-access-title", &FluentArgs::new()),
        ClientError::Helper(error) => {
            let title = match error.code {
                ErrorCode::ProtocolMismatch => {
                    tr_in(language, "error-code-protocol-mismatch", &FluentArgs::new())
                }
                ErrorCode::HandshakeRequired => tr_in(
                    language,
                    "error-code-handshake-required",
                    &FluentArgs::new(),
                ),
                ErrorCode::NotPrivileged => {
                    tr_in(language, "error-code-not-privileged", &FluentArgs::new())
                }
                ErrorCode::AccessDenied => {
                    tr_in(language, "error-code-access-denied", &FluentArgs::new())
                }
                ErrorCode::EngineFailed => {
                    tr_in(language, "error-code-engine-failed", &FluentArgs::new())
                }
                ErrorCode::XrayStartFailed => {
                    tr_in(language, "error-code-xray-start-failed", &FluentArgs::new())
                }
                ErrorCode::XrayStopped => {
                    tr_in(language, "error-code-xray-stopped", &FluentArgs::new())
                }
                ErrorCode::NoNetwork => {
                    tr_in(language, "error-code-no-network", &FluentArgs::new())
                }
                ErrorCode::ServerUnreachable => tr_in(
                    language,
                    "error-code-server-unreachable",
                    &FluentArgs::new(),
                ),
                ErrorCode::ServerRejected => {
                    tr_in(language, "error-code-server-rejected", &FluentArgs::new())
                }
                ErrorCode::ServerClosed => {
                    tr_in(language, "error-code-server-closed", &FluentArgs::new())
                }
                ErrorCode::DnsTimeout => {
                    tr_in(language, "error-code-dns-timeout", &FluentArgs::new())
                }
                ErrorCode::ServerNameUnresolved => tr_in(
                    language,
                    "error-code-server-name-unresolved",
                    &FluentArgs::new(),
                ),
                ErrorCode::LocalProxyPortBusy => {
                    let mut args = FluentArgs::new();
                    let port = error
                        .local_proxy_port()
                        .map(|port| port.to_string())
                        .unwrap_or_default();
                    args.set("port", port);
                    tr_in(language, "error-code-local-proxy-port-busy", &args)
                }
                ErrorCode::Cancelled => tr_in(language, "error-code-cancelled", &FluentArgs::new()),
                ErrorCode::EngineNotReady => {
                    tr_in(language, "error-code-engine-not-ready", &FluentArgs::new())
                }
                ErrorCode::RoutingFailed => {
                    tr_in(language, "error-code-routing-failed", &FluentArgs::new())
                }
                ErrorCode::ProtectionUnavailable => tr_in(
                    language,
                    "error-code-protection-unavailable",
                    &FluentArgs::new(),
                ),
                ErrorCode::Busy => tr_in(language, "error-code-busy", &FluentArgs::new()),
                ErrorCode::InvalidState | ErrorCode::InvalidRequest => {
                    tr_in(language, "error-code-invalid-state", &FluentArgs::new())
                }
                ErrorCode::UnsupportedRules => {
                    tr_in(language, "error-code-unsupported-rules", &FluentArgs::new())
                }
                ErrorCode::ListMissing => {
                    tr_in(language, "error-code-list-missing", &FluentArgs::new())
                }
                ErrorCode::NotImplemented => {
                    tr_in(language, "error-code-not-implemented", &FluentArgs::new())
                }
                ErrorCode::Internal => tr_in(language, "error-code-internal", &FluentArgs::new()),
            };
            if error.code == ErrorCode::EngineFailed {
                // The helper's detail is English and internal; it stays in the service log.
                tr_in(
                    language,
                    "error-code-engine-failed-hint",
                    &FluentArgs::new(),
                )
            } else if error.message.is_empty()
                || matches!(
                    error.code,
                    ErrorCode::AccessDenied | ErrorCode::ProtectionUnavailable
                )
            {
                title.to_owned()
            } else {
                format!("{title}: {}", error.message)
            }
        }
    };
    display::safe_multiline(&message)
}

/// What to do when the Lockdown command failed: on Windows a terminal opened
/// as administrator, on Unix `sudo rosetun policy lockdown`.
fn lockdown_command_failed(language: Language) -> String {
    #[cfg(windows)]
    {
        tr_in(language, "lockdown-command-failed", &FluentArgs::new())
    }
    #[cfg(target_os = "linux")]
    {
        tr_in(
            language,
            "lockdown-command-failed-linux",
            &FluentArgs::new(),
        )
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        tr_in(language, "lockdown-unavailable", &FluentArgs::new())
    }
}

pub(crate) fn helper_command(language: Language, error: &HelperCommandError) -> String {
    match error {
        HelperCommandError::Store(error) => store(language, error),
        HelperCommandError::Request(error) => connect_request(language, error),
        HelperCommandError::ListPreparation(error) => match error {
            ListPreparationError::Store(error) => store(language, error),
            ListPreparationError::List(error) => list(language, error),
            ListPreparationError::TooMany => {
                tr_in(language, "error-list-storage-limit", &FluentArgs::new())
            }
        },
        HelperCommandError::Client(error) => client(language, error),
        HelperCommandError::LockdownLaunch(error)
            if error.kind() == std::io::ErrorKind::Unsupported =>
        {
            tr_in(language, "lockdown-unavailable", &FluentArgs::new())
        }
        #[cfg(target_os = "linux")]
        HelperCommandError::LockdownLaunch(error)
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            tr_in(language, "lockdown-no-polkit", &FluentArgs::new())
        }
        HelperCommandError::LockdownLaunch(_) => lockdown_command_failed(language),
        #[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
        HelperCommandError::LockdownCommand(_) => lockdown_command_failed(language),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rosetun_core::{Skipped, Store};
    use rosetun_ipc::HelperError;

    #[test]
    fn duplicate_rule_uses_the_selected_table() {
        let error = RuleSetError::DuplicateRule;
        assert_eq!(
            rule_set(Language::English, &error),
            "this rule is already in the set"
        );
        assert_eq!(
            rule_set(Language::Russian, &error),
            "такое правило уже есть в наборе"
        );
    }

    #[test]
    fn english_subscription_url_errors_match_core() {
        for error in [
            SubscriptionUrlError::Invalid,
            SubscriptionUrlError::MissingHost,
            SubscriptionUrlError::EncryptedHappLink,
            SubscriptionUrlError::UnsupportedScheme,
            SubscriptionUrlError::InvalidImportLink,
            SubscriptionUrlError::ImportLinkWithoutUrl,
            SubscriptionUrlError::ImportLinkWithMultipleUrls,
            SubscriptionUrlError::TooManyNestedLinks,
        ] {
            assert_eq!(
                subscription_url(Language::English, &error),
                error.to_string()
            );
        }
    }

    #[test]
    fn english_skip_reasons_match_core() {
        for reason in [
            SkipReason::InvalidRecord,
            SkipReason::InvalidPort,
            SkipReason::MissingField,
            SkipReason::InvalidJson { line: 2, column: 3 },
            SkipReason::UnsupportedProtocol,
            SkipReason::ClientSettings,
            SkipReason::UnsupportedVmessFormat,
            SkipReason::UnsupportedTcpHeader,
            SkipReason::UnsupportedGrpcMultiMode,
            SkipReason::UnsupportedXhttpMode,
            SkipReason::InvalidXhttpExtra,
            SkipReason::XhttpDownloadSettings,
            SkipReason::UnsupportedEncryption,
            SkipReason::UnsupportedFlow,
            SkipReason::UnsupportedSecurity,
            SkipReason::MissingRealityPublicKey,
            SkipReason::ShadowsocksPlugin,
            SkipReason::UnsupportedShadowsocksMethod,
            SkipReason::UnsupportedObfs,
            SkipReason::UnsupportedPin,
            SkipReason::UnsupportedEch,
            SkipReason::UnsupportedFinalmask,
            SkipReason::UnsupportedOption("udp_relay_mode".to_owned()),
            SkipReason::ServiceRecord,
        ] {
            assert_eq!(skip_reason(Language::English, &reason), reason.to_string());
        }
        for transport in [
            UnsupportedTransport::Kcp,
            UnsupportedTransport::Quic,
            UnsupportedTransport::H2,
            UnsupportedTransport::Http,
            UnsupportedTransport::Other,
        ] {
            let reason = SkipReason::UnsupportedTransport(transport);
            assert_eq!(skip_reason(Language::English, &reason), reason.to_string());
        }
    }

    #[test]
    fn english_fetch_and_simple_parse_errors_match_core() {
        for error in [
            FetchError::InvalidUrl,
            FetchError::InvalidUserAgent,
            FetchError::InvalidDeviceId,
            FetchError::RequestFailed,
            FetchError::Timeout,
            FetchError::HostNotFound,
            FetchError::ConnectionFailed,
            FetchError::TooManyRedirects,
            FetchError::InsecureRedirect,
            FetchError::ResponseTooLarge,
            FetchError::BodyReadFailed,
            FetchError::AccessDenied,
            FetchError::HttpStatus(418),
        ] {
            assert_eq!(fetch(Language::English, &error), error.to_string());
        }
        // The TLS detail is internal; the interface names the likely fix instead.
        assert_eq!(
            fetch(
                Language::English,
                &FetchError::Tls("bad certificate".to_owned())
            ),
            "could not set up a secure connection; check the system clock"
        );
        for error in [
            ParseError::Empty,
            ParseError::WebPage,
            ParseError::UnsupportedFormat,
            ParseError::EncryptedHappLink,
            ParseError::UnrecognizedFormat,
            ParseError::InvalidUtf8,
            ParseError::InvalidJson { line: 2, column: 3 },
        ] {
            let expected = error.to_string();
            assert_eq!(parse(Language::English, &error), expected);
            assert_eq!(
                fetch(Language::English, &FetchError::Parse(error)),
                expected
            );
        }
    }

    #[test]
    fn russian_subscription_errors_use_the_selected_table() {
        assert_eq!(
            fetch(Language::Russian, &FetchError::Timeout),
            "сервер подписки не ответил вовремя"
        );
        assert_eq!(
            fetch(
                Language::Russian,
                &FetchError::NotFound { sent_hwid: false }
            ),
            "подписка не найдена; если провайдер ограничивает число устройств, включите «Отправлять ID устройства» и добавьте подписку снова"
        );
        assert_eq!(
            fetch(Language::Russian, &FetchError::NotFound { sent_hwid: true }),
            "подписка не найдена; проверьте адрес"
        );
        assert_eq!(
            fetch(
                Language::Russian,
                &FetchError::Tls("bad certificate".into())
            ),
            "не удалось установить защищённое соединение; проверьте время на компьютере"
        );
        assert_eq!(
            subscription_url(Language::Russian, &SubscriptionUrlError::UnsupportedScheme),
            "адрес подписки должен начинаться с http:// или https://"
        );
        assert_eq!(
            skip_reason(
                Language::Russian,
                &SkipReason::UnsupportedTransport(UnsupportedTransport::Other)
            ),
            "неизвестный транспорт не поддерживается"
        );
        assert_eq!(
            fetch(
                Language::English,
                &FetchError::NotFound { sent_hwid: false }
            ),
            tr_in(
                Language::English,
                "error-fetch-not-found-retry",
                &FluentArgs::new()
            )
        );
    }

    #[test]
    fn device_limit_announcement_keeps_provider_text() {
        let error = FetchError::Parse(ParseError::DeviceLimit {
            max_devices_reached: true,
            not_supported: true,
            announce: Some("Remove an old device".into()),
        });
        assert_eq!(
            fetch(Language::Russian, &error),
            "достигнут лимит устройств; удалите старое устройство в панели провайдера\nобъявление провайдера: Remove an old device"
        );
        assert_eq!(
            fetch(Language::English, &error),
            "device limit reached for this subscription; remove an old device in your provider's panel\nannounce: Remove an old device"
        );
        assert_eq!(
            parse(
                Language::Russian,
                &ParseError::DeviceLimit {
                    max_devices_reached: false,
                    not_supported: true,
                    announce: None,
                }
            ),
            tr_in(
                Language::Russian,
                "error-device-id-rejected",
                &FluentArgs::new()
            )
        );
    }

    #[test]
    fn no_usable_nodes_localizes_notices_and_grouped_reasons() {
        let error = FetchError::Parse(ParseError::NoUsableNodes {
            skipped: vec![
                Skipped {
                    index: 1,
                    scheme: None,
                    reason: SkipReason::ServiceRecord,
                },
                Skipped {
                    index: 2,
                    scheme: None,
                    reason: SkipReason::ServiceRecord,
                },
                Skipped {
                    index: 3,
                    scheme: Some("vless".into()),
                    reason: SkipReason::UnsupportedTransport(UnsupportedTransport::Kcp),
                },
            ],
            notices: vec!["Subscription expired".into()],
        });
        assert_eq!(
            fetch(Language::Russian, &error),
            "в подписке нет подходящих серверов\nуведомление провайдера: Subscription expired\nПропущено 1: транспорт kcp не поддерживается\nПропущено 2: запись содержит уведомление провайдера"
        );
        assert_eq!(
            fetch(Language::English, &error),
            "subscription contains no usable nodes\nnotice: Subscription expired\nSkipped 1: kcp transport is not supported\nSkipped 2: record contains a provider notice"
        );
    }

    #[test]
    fn fetch_errors_use_sources_instead_of_cli_messages() {
        let error = FetchError::Timeout;
        assert_eq!(
            add_subscription(
                Language::Russian,
                &AddFromUrlError::Fetch {
                    source: error,
                    message: "CLI only".into(),
                }
            ),
            tr_in(Language::Russian, "error-fetch-timeout", &FluentArgs::new())
        );
        assert_eq!(
            update_subscription(
                Language::Russian,
                &UpdateSubscriptionError::Fetch {
                    source: FetchError::Timeout,
                    message: "CLI only".into(),
                }
            ),
            tr_in(Language::Russian, "error-fetch-timeout", &FluentArgs::new())
        );
    }

    #[test]
    fn russian_input_errors_use_plain_wording() {
        assert_eq!(
            rule_input(Language::Russian, &RuleInputError::SingleLabel),
            "введите полный домен, например example.com, или зону целиком: *.ru"
        );
        assert_eq!(
            dns_input(Language::Russian, &DnsInputError::InvalidPort),
            "порт должен быть числом от 1 до 65535"
        );
    }

    #[test]
    fn invalid_json_keeps_only_the_path_and_position() {
        let path = std::env::temp_dir().join(format!(
            "rosetun-gui-invalid-json-{}-{{detail}}.json",
            std::process::id()
        ));
        std::fs::write(&path, "{\"credential\":\"private-token\",\n\"settings\": }").unwrap();
        let error = Store::at(&path).load().unwrap_err();
        std::fs::remove_file(&path).unwrap();
        let StoreError::Parse { source, .. } = &error else {
            panic!("expected a JSON parse error");
        };
        let en = store(Language::English, &error);
        let ru = store(Language::Russian, &error);
        assert_eq!(
            en,
            format!(
                "invalid JSON in {} at line {}, column {}",
                path.display(),
                source.line(),
                source.column()
            )
        );
        assert_eq!(
            ru,
            format!(
                "ошибка JSON в {}: строка {}, столбец {}",
                path.display(),
                source.line(),
                source.column()
            )
        );
        for text in [&en, &ru] {
            assert!(!text.contains("private-token"));
            assert!(!text.contains("credential"));
            assert!(text.contains("{detail}"));
        }
    }

    #[test]
    fn future_configuration_is_left_untouched_in_both_languages() {
        let error = StoreError::Invalid {
            path: "config.json".into(),
            source: ConfigError::UnsupportedVersion {
                found: 3,
                expected: 2,
            },
        };
        assert_eq!(
            store(Language::English, &error),
            tr_in(
                Language::English,
                "error-config-version",
                &FluentArgs::new()
            )
        );
        assert_eq!(
            store(Language::Russian, &error),
            tr_in(
                Language::Russian,
                "error-config-version",
                &FluentArgs::new()
            )
        );
        for language in [Language::English, Language::Russian] {
            let message = store(language, &error);
            assert!(message.contains("Rosetun"));
            assert!(!message.contains("{found}"));
            assert!(!message.contains("{expected}"));
        }
    }

    #[test]
    fn malformed_values_do_not_reveal_their_contents() {
        let path = std::env::temp_dir().join(format!(
            "rosetun-gui-invalid-value-{}.json",
            std::process::id()
        ));
        std::fs::write(
            &path,
            r#"{"version":1,"subscriptions":"https://sub.example.com/test-secret"}"#,
        )
        .unwrap();
        let error = Store::at(&path).load().unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(error, StoreError::Format { .. }));
        for language in [Language::English, Language::Russian] {
            let message = store(language, &error);
            assert!(!message.contains("test-secret"));
            assert!(!message.contains("sub.example.com"));
        }
    }

    #[test]
    fn helper_codes_hide_engine_details_and_preserve_other_details() {
        let detail = "changes were not applied: engine exited with code Some(1)";
        let error = ClientError::Helper(HelperError::new(ErrorCode::EngineFailed, detail));
        assert_eq!(
            client(Language::English, &error),
            "the engine did not start; try again or save a report for support"
        );
        assert_eq!(
            client(Language::Russian, &error),
            "ядро не запустилось; попробуйте ещё раз или соберите отчёт для поддержки"
        );
        for language in [Language::English, Language::Russian] {
            let message = client(language, &error);
            assert!(!message.contains("Some("));
            assert!(!message.contains(detail));
        }
        let denied = ClientError::Helper(HelperError::new(
            ErrorCode::AccessDenied,
            "the tunnel belongs to another account",
        ));
        assert_eq!(
            client(Language::English, &denied),
            "The tunnel was connected from another account. Only that account or an administrator can control it."
        );
        assert_eq!(
            client(Language::Russian, &denied),
            "Туннель подключён из другой учётной записи. Управлять им может только она или администратор."
        );
        let empty = ClientError::Helper(HelperError::new(ErrorCode::EngineFailed, ""));
        assert_eq!(
            client(Language::English, &empty),
            client(Language::English, &error)
        );
        assert_eq!(
            client(Language::Russian, &empty),
            client(Language::Russian, &error)
        );
        let routing = ClientError::Helper(HelperError::new(ErrorCode::RoutingFailed, "boom"));
        assert_eq!(
            client(Language::English, &routing),
            "routing setup failed: boom"
        );
        let unavailable = ClientError::Helper(HelperError::new(
            ErrorCode::ProtectionUnavailable,
            "the kill switch is not available on this system",
        ));
        assert_eq!(
            client(Language::English, &unavailable),
            "Kill switch is not available on this system."
        );
        assert_eq!(
            client(Language::Russian, &unavailable),
            "Kill switch недоступен в этой системе."
        );
        let transport = ClientError::Transport("x".to_owned());
        assert_eq!(
            client(Language::Russian, &transport),
            "нет связи со службой: x"
        );
        let unsafe_detail = ClientError::Transport("socket\u{202e}failed".to_owned());
        assert_eq!(
            client(Language::English, &unsafe_detail),
            "unable to contact the Rosetun service: socket failed"
        );
    }

    #[test]
    fn missing_selection_uses_the_regular_interface_string() {
        assert_eq!(
            connect_request(Language::Russian, &ConnectRequestError::SelectionMissing),
            tr_in(Language::Russian, "select-server", &FluentArgs::new())
        );
        assert_eq!(
            connect_request(Language::English, &ConnectRequestError::RuleSetNotFound),
            "the selected rule set does not exist"
        );
    }

    #[test]
    fn unsupported_protocol_counts_are_named_in_both_languages() {
        let skipped = vec![
            Skipped {
                index: 1,
                scheme: Some("tuic".to_owned()),
                reason: SkipReason::UnsupportedProtocol,
            },
            Skipped {
                index: 2,
                scheme: Some("tuic".to_owned()),
                reason: SkipReason::UnsupportedProtocol,
            },
            Skipped {
                index: 3,
                scheme: Some("wireguard".to_owned()),
                reason: SkipReason::UnsupportedProtocol,
            },
        ];
        let grouped = rosetun_core::group_skipped(&skipped);
        let unsupported = rosetun_core::group_unsupported_protocols(&skipped);
        assert_eq!(
            skipped_lines(Language::Russian, &grouped, &unsupported),
            vec!["Не поддерживаются: TUIC 2, WireGuard 1"]
        );
        assert_eq!(
            skipped_lines(Language::English, &grouped, &unsupported),
            vec!["Unsupported: TUIC 2, WireGuard 1"]
        );

        let mixed = vec![
            Skipped {
                index: 1,
                scheme: Some("wireguard".to_owned()),
                reason: SkipReason::UnsupportedProtocol,
            },
            Skipped {
                index: 2,
                scheme: None,
                reason: SkipReason::UnsupportedProtocol,
            },
        ];
        let mixed_grouped = rosetun_core::group_skipped(&mixed);
        let mixed_unsupported = rosetun_core::group_unsupported_protocols(&mixed);
        assert_eq!(
            skipped_lines(Language::Russian, &mixed_grouped, &mixed_unsupported),
            vec!["Не поддерживаются: WireGuard 1, другие 1"]
        );
        assert_eq!(
            skipped_lines(Language::English, &mixed_grouped, &mixed_unsupported),
            vec!["Unsupported: WireGuard 1, other 1"]
        );

        let unknown_only = vec![Skipped {
            index: 1,
            scheme: None,
            reason: SkipReason::UnsupportedProtocol,
        }];
        let unknown_grouped = rosetun_core::group_skipped(&unknown_only);
        let unknown_unsupported = rosetun_core::group_unsupported_protocols(&unknown_only);
        assert_eq!(
            skipped_lines(Language::Russian, &unknown_grouped, &unknown_unsupported),
            vec!["Пропущено 1: протокол пока не поддерживается"]
        );
        assert_eq!(
            skipped_lines(Language::English, &unknown_grouped, &unknown_unsupported),
            vec!["Skipped 1: protocol is not supported yet"]
        );
    }
}
