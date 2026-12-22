#![forbid(unsafe_code)]

mod check;
mod exit;
mod exits;
mod explain;
mod fetch;
mod guards;
mod happ;
mod lists;
mod ping;
mod resolve;
mod rules;
pub mod rules_exchange;
#[cfg(target_os = "linux")]
mod scope;
mod selection;
mod settings;
pub(crate) mod store;
mod subscription_url;
mod subscriptions;
#[cfg(feature = "system-checks")]
mod system_checks;
mod text;
mod update;
mod update_download;
mod updates;

pub use check::{Answer, InputError, Subject, Unknown, check};
pub use exit::{ExitInfo, ExitInfoError, exit_info, exit_info_via_vpn};
pub use exits::{
    ExitError, NewExit, change_exit_target, change_exit_via, create_exit, create_exit_via,
    delete_exit, exit_for_country, exit_for_node, exit_rule_count, rename_exit, resolve_exits,
    save_exit,
};
pub use explain::{
    Destination, ExplainedRoute, Explanation, Reason, RuleSource, SessionLists, explain,
    explain_connection, read_session_lists,
};
pub use fetch::{
    DEFAULT_USER_AGENT, FetchError, HAPP_USER_AGENT, Timeouts, fetch, is_valid_user_agent,
};
pub use guards::{
    ChangeRefusal, LanAccess, check_connection_mode, check_kill_switch, check_settings_reset,
    check_tls_fragment, exit_path_supported, exits_full, kill_switch_needs_confirmation,
    set_lan_access,
};
pub use happ::{HappImportError, HappImportReport, import_happ_routing};
pub use lists::{
    LIST_AUTO_UPDATE_SECS, LIST_PRESETS, ListError, ListOperation, ListParseError, ListPayload,
    ListPreparationError, ListPreset, ListUpdateResult, MAX_LIST_BYTES, MissingListCategory,
    PayloadFormat, PreparedConnection, PreparedListPayload, TextErrorKind, TextLineError,
    UpdateListError, add_list_from_bytes, add_list_from_url, inspect_missing_categories,
    list_payload, lists_due_for_auto_update, prepare_lists, read_list_file, reconcile_lists,
    remove_list, rename_list, send_prepared, set_list_auto_update, text_entry_count,
    update_all_lists, update_list, update_list_settings,
};
pub use ping::{PING_PARALLEL, PING_TIMEOUT, Ping, ping_all, tcp_ping};
pub use resolve::{follow_service_status, lan_address};
pub use rosetun_subscription::{
    HappRouting, ParseError, SkipReason, Skipped, UnsupportedTransport, parse_happ_routing_uri,
    parse_proxy_uri,
};
pub use rules::{
    AddedRules, AppliedSnapshot, DomainLineError, DomainLines, IpCidrError, IpLineError, IpLines,
    RestoredRuleSets, RuleDestination, RuleInputError, RuleSetError, RuleSetsSnapshot, SetSnapshot,
    add_rule, add_rule_with_priority, add_rules, add_rules_to_group, add_rules_with_priority,
    create_rule_set, delete_rule_set, group_rules, ip_lines_have_local_address, move_rule,
    move_rules, parse_address_input, parse_domain_input, parse_domain_lines, parse_ip_cidr,
    parse_ip_lines, parse_process_input, remove_group_item, remove_rule, remove_rules,
    rename_rule_set, restore_rule_sets, restore_rules_and_dns, rule_value_ascii, rule_value_text,
    set_default_target, set_rule_enabled, set_rule_priority, set_rule_target, temporary_rules,
    temporary_rules_with_priority, ungroup_rule, update_rule, update_rule_with_priority,
    validate_list_matcher, with_subdomains,
};
#[cfg(target_os = "linux")]
pub use scope::{Scope, ScopeProgram, enter_scope};
pub use selection::{
    MAX_RECENT_SERVERS, SelectNodeError, SelectRuleSetError, select_node, select_rule_set,
    set_kill_switch,
};
pub use settings::{
    DnsInputError, DnsPreset, FragmentInputError, INTERFACE_SCALES, SettingChange, SettingsError,
    change_setting, parse_dns_input, parse_fragment_input, parse_local_proxy_port,
    record_update_announced, record_update_check, reset_settings, set_accent, set_dns,
    set_interface_scale, set_language, set_verbose_log, skip_version,
};
pub use store::{Store, StoreError};
pub use subscription_url::{
    MAX_OPEN_LINK_BYTES, OpenLink, SubscriptionUrlError,
    assumes_https as subscription_url_assumes_https, normalize as normalize_subscription_url,
    parse_open_link, redacted as redacted_subscription_url,
};
pub use subscriptions::{
    AddFromUrlError, AddOptions, AddSubscriptionError, CommitUpdateError, MoveSubscriptionError,
    PreparedSubscription, RemoveSubscriptionError, RenameSubscriptionError,
    SUBSCRIPTION_NAME_LIMIT, SUBSCRIPTION_USER_AGENT_LIMIT, SetSubscriptionViaError,
    SubscriptionUpdateResult, UpdateSubscriptionError, add_prepared_subscription, add_subscription,
    commit_subscription_update, import_local_subscription, is_local_import, is_local_proxy,
    is_local_subscription, move_subscription, prepare_subscription, remove_subscription,
    rename_subscription, save_proxy, set_subscription_via, subscription_via_node, update_all,
    update_subscription, update_subscription_settings,
};
#[cfg(feature = "system-checks")]
pub use system_checks::{CheckDetail, CheckKind, CheckResult, CheckStatus, check_system};
pub use text::{
    expiry_text, fetch_error_message, node_address, node_protocol, node_tls, node_transport,
    provider_link, provider_text, skipped_lines, terminal_text, traffic_text, updated_text,
};
pub use update::{
    UnsupportedProtocolCounts, UpdateReport, group_skipped, group_unsupported_protocols,
};
pub use update_download::{DownloadedUpdate, UpdateDownloadError, download_update, installer_name};
pub use updates::{Release, UpdateCheckError, is_newer, latest_release, remembered_release};

pub use rosetun_config::{fragments_tls, is_sensitive_log_target, uses_xray};

#[cfg(test)]
mod tests {
    use super::{Store, StoreError};

    #[test]
    fn store_and_store_error_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send_sync::<Store>();
        assert_send_sync::<StoreError>();
    }
}
