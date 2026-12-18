use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rosetun_config::{ExitId, ProcessMatch, Rule, RuleMatcher, RuleSet, RuleTarget};
use rosetun_processes::RunningProcess;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessGroup {
    pub(crate) name: String,
    pub(crate) path: Option<PathBuf>,
    pub(crate) count: usize,
    pub(crate) windowed: bool,
}

/// What tells one listed program from another: its path, else its name, in the letter
/// case that matters on this system. A choice keeps it, so the list can be read again
/// without losing the choice.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ProgramKey {
    Path(String),
    Name(String),
}

impl ProgramKey {
    pub(crate) fn of_path(path: &Path) -> Self {
        Self::Path(program_case(&path.to_string_lossy()))
    }

    pub(crate) fn of_name(name: &str) -> Self {
        Self::Name(program_case(name))
    }
}

/// A program's name or path as compared: Windows ignores letter case, Linux does not.
fn program_case(text: &str) -> String {
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text.to_owned()
    }
}

/// Whether two program names are one program on this system.
pub(crate) fn same_program_name(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

impl ProcessGroup {
    pub(crate) fn key(&self) -> ProgramKey {
        self.path
            .as_deref()
            .map_or_else(|| ProgramKey::of_name(&self.name), ProgramKey::of_path)
    }
}

pub(crate) fn group_processes(processes: Vec<RunningProcess>) -> Vec<ProcessGroup> {
    let mut groups = BTreeMap::<(bool, String), ProcessGroup>::new();
    for process in processes {
        let windowed = process.has_window && process.pid != std::process::id();
        let key = match &process.path {
            Some(path) => (true, program_case(&path.to_string_lossy())),
            None => (false, program_case(&process.name)),
        };
        groups
            .entry(key)
            .and_modify(|group| {
                group.count += 1;
                group.windowed |= windowed;
            })
            .or_insert(ProcessGroup {
                name: process.name,
                path: process.path,
                count: 1,
                windowed,
            });
    }
    let mut groups: Vec<_> = groups.into_values().collect();
    groups.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.path.cmp(&b.path))
    });
    groups
}

/// Whether the rule dialog can show this rule for editing.
pub(crate) fn editable(matcher: &RuleMatcher) -> bool {
    matches!(
        matcher,
        RuleMatcher::Domain(
            rosetun_config::DomainMatch::Regex(_)
                | rosetun_config::DomainMatch::Exact(_)
                | rosetun_config::DomainMatch::Suffix(_)
        ) | RuleMatcher::Process(_)
            | RuleMatcher::List { .. }
            | RuleMatcher::Port { .. }
            | RuleMatcher::IpCidr(_)
            | RuleMatcher::Group { .. }
    )
}

pub(crate) fn process_matches_filter(process: &ProcessGroup, filter: &str) -> bool {
    let filter = filter.to_lowercase();
    process.name.to_lowercase().contains(&filter)
        || process
            .path
            .as_ref()
            .is_some_and(|path| path.to_string_lossy().to_lowercase().contains(&filter))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ProcessMatchMode {
    #[default]
    Name,
    Path,
    Dir,
    Regex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum TypeFilter {
    #[default]
    All,
    Domains,
    Processes,
    Other,
}

#[derive(Default)]
pub(crate) struct RuleFilter {
    pub(crate) search: String,
    pub(crate) kind: TypeFilter,
    pub(crate) target: Option<RuleTarget>,
    /// Narrows `RuleTarget::Exit` to one exit.
    pub(crate) exit: Option<ExitId>,
}

impl RuleFilter {
    pub(crate) fn is_active(&self) -> bool {
        !self.search.is_empty()
            || self.kind != TypeFilter::All
            || self.target.is_some()
            || self.exit.is_some()
    }
}

/// The line under a rule's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuleCaption {
    ThisAddress,
    WithSubdomains,
    Keyword,
    AnyFolder,
    Regex,
    Directory,
    Port,
    /// The full path of a process rule.
    Path(String),
    Addresses,
    List,
    Group {
        count: usize,
        preview: String,
    },
}

/// Short preview of the first few conditions in a group.
pub(crate) fn group_preview(items: &[RuleMatcher]) -> String {
    const MAX_PREVIEW_ITEMS: usize = 3;
    let mut parts: Vec<String> = items
        .iter()
        .take(MAX_PREVIEW_ITEMS)
        .map(|item| rule_lines(item).0)
        .collect();
    if items.len() > MAX_PREVIEW_ITEMS {
        parts.push("…".to_owned());
    }
    parts.join(", ")
}

/// What a rule row shows: the value in bold and the caption under it.
pub(crate) fn rule_lines(matcher: &RuleMatcher) -> (String, RuleCaption) {
    let value = rosetun_core::rule_value_text(matcher);
    match matcher {
        RuleMatcher::Domain(rosetun_config::DomainMatch::Exact(_)) => {
            (value, RuleCaption::ThisAddress)
        }
        RuleMatcher::Domain(rosetun_config::DomainMatch::Suffix(_)) => (
            value.strip_prefix("*.").unwrap_or(&value).to_owned(),
            RuleCaption::WithSubdomains,
        ),
        RuleMatcher::Domain(rosetun_config::DomainMatch::Keyword(keyword)) => {
            (keyword.clone(), RuleCaption::Keyword)
        }
        RuleMatcher::Process(ProcessMatch::Name(_)) => (value, RuleCaption::AnyFolder),
        RuleMatcher::Process(ProcessMatch::Path(_)) => {
            let name = value
                .rsplit(['/', '\\'])
                .next()
                .filter(|name| !name.is_empty())
                .unwrap_or(&value)
                .to_owned();
            (name, RuleCaption::Path(value))
        }
        RuleMatcher::Port { .. } => (value, RuleCaption::Port),
        RuleMatcher::Domain(rosetun_config::DomainMatch::Regex(s))
        | RuleMatcher::Process(ProcessMatch::PathRegex(s)) => (s.clone(), RuleCaption::Regex),
        RuleMatcher::Process(ProcessMatch::Dir(dir)) => {
            (dir.display().to_string(), RuleCaption::Directory)
        }
        RuleMatcher::IpCidr(_) => (value, RuleCaption::Addresses),
        RuleMatcher::List { .. } => (value, RuleCaption::List),
        RuleMatcher::Group { name, items } => (
            name.clone(),
            RuleCaption::Group {
                count: items.len(),
                preview: group_preview(items),
            },
        ),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RuleCounts {
    pub(crate) domains: usize,
    pub(crate) processes: usize,
    pub(crate) other: usize,
}

impl RuleCounts {
    pub(crate) fn all(&self) -> usize {
        self.domains + self.processes + self.other
    }
}

fn kind(rule: &Rule) -> TypeFilter {
    match &rule.matcher {
        RuleMatcher::Domain(_) => TypeFilter::Domains,
        RuleMatcher::Process(_) => TypeFilter::Processes,
        RuleMatcher::Port { .. } | RuleMatcher::IpCidr(_) | RuleMatcher::List { .. } => {
            TypeFilter::Other
        }
        RuleMatcher::Group { items, .. } => {
            if !items.is_empty()
                && items
                    .iter()
                    .all(|item| matches!(item, RuleMatcher::Domain(_)))
            {
                TypeFilter::Domains
            } else if !items.is_empty()
                && items
                    .iter()
                    .all(|item| matches!(item, RuleMatcher::Process(_)))
            {
                TypeFilter::Processes
            } else {
                TypeFilter::Other
            }
        }
    }
}

pub(crate) fn rule_counts(set: &RuleSet) -> RuleCounts {
    rule_counts_slice(&set.rules)
}

pub(crate) fn rule_counts_slice(rules: &[Rule]) -> RuleCounts {
    let mut counts = RuleCounts::default();
    for rule in rules {
        match kind(rule) {
            TypeFilter::Domains => counts.domains += 1,
            TypeFilter::Processes => counts.processes += 1,
            TypeFilter::Other => counts.other += 1,
            TypeFilter::All => unreachable!(),
        }
    }
    counts
}

pub(crate) fn visible_rules<'a>(set: &'a RuleSet, filter: &RuleFilter) -> Vec<(usize, &'a Rule)> {
    visible_rules_slice(&set.rules, filter)
}

fn matcher_matches_search(matcher: &RuleMatcher, search: &str) -> bool {
    if let RuleMatcher::Group { name, items } = matcher {
        return name.to_lowercase().contains(search)
            || items
                .iter()
                .any(|item| matcher_matches_search(item, search));
    }
    rosetun_core::rule_value_text(matcher)
        .to_lowercase()
        .contains(search)
        || rule_lines(matcher).0.to_lowercase().contains(search)
        || rosetun_core::rule_value_ascii(matcher)
            .is_some_and(|ascii| ascii.to_lowercase().contains(search))
}

pub(crate) fn visible_rules_slice<'a>(
    rules: &'a [Rule],
    filter: &RuleFilter,
) -> Vec<(usize, &'a Rule)> {
    let search = filter.search.to_lowercase();
    rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| {
            (filter.kind == TypeFilter::All || kind(rule) == filter.kind)
                && filter.target.is_none_or(|target| rule.target == target)
                && filter
                    .exit
                    .as_ref()
                    .is_none_or(|exit| rule.exit.as_ref() == Some(exit))
                && (search.is_empty() || matcher_matches_search(&rule.matcher, &search))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rosetun_config::{DomainMatch, ProcessMatch, RuleId, RuleSetId};
    use std::path::PathBuf;

    fn fixture() -> RuleSet {
        let mut set = RuleSet::new(RuleSetId::new("set"), "Test", RuleTarget::Proxy);
        let matchers = [
            RuleMatcher::Domain(DomainMatch::Exact("Example.COM".into())),
            RuleMatcher::Process(ProcessMatch::Name("App.exe".into())),
            RuleMatcher::Domain(DomainMatch::Suffix("example.org".into())),
            RuleMatcher::Domain(DomainMatch::Keyword("News".into())),
            RuleMatcher::IpCidr("10.0.0.0/8".into()),
            RuleMatcher::Process(ProcessMatch::Path(PathBuf::from("C:\\Apps\\other.exe"))),
        ];
        set.rules = matchers
            .into_iter()
            .enumerate()
            .map(|(index, matcher)| Rule {
                id: RuleId::new(index.to_string()),
                enabled: true,
                matcher,
                target: if index % 2 == 0 {
                    RuleTarget::Proxy
                } else {
                    RuleTarget::Block
                },
                exit: None,

                priority: rosetun_config::FlowPriority::Normal,
            })
            .collect();
        set
    }

    fn indices(set: &RuleSet, filter: &RuleFilter) -> Vec<usize> {
        visible_rules(set, filter)
            .into_iter()
            .map(|(index, _)| index)
            .collect()
    }

    fn process(pid: u32, name: &str, path: Option<&str>) -> RunningProcess {
        RunningProcess {
            pid,
            name: name.into(),
            path: path.map(PathBuf::from),
            has_window: false,
        }
    }

    #[test]
    fn edit_dialog_supports_exact_suffix_process_ip_and_group_matchers() {
        for matcher in [
            RuleMatcher::Domain(DomainMatch::Exact("example.com".into())),
            RuleMatcher::Domain(DomainMatch::Suffix("example.com".into())),
            RuleMatcher::Process(ProcessMatch::Name("App.exe".into())),
            RuleMatcher::Process(ProcessMatch::Path(PathBuf::from("C:\\Apps\\App.exe"))),
            RuleMatcher::IpCidr("192.0.2.0/24".into()),
            rosetun_config::RuleTemplate::Youtube.to_group("YouTube"),
        ] {
            assert!(editable(&matcher));
        }
        assert!(!editable(&RuleMatcher::Domain(DomainMatch::Keyword(
            "news".into()
        ))));
    }

    #[cfg(not(windows))]
    #[test]
    fn two_programs_in_different_case_stay_two_and_sort_together() {
        let groups = group_processes(vec![
            process(10, "zeta", Some("/opt/zeta")),
            process(11, "Tool", Some("/opt/Tool")),
            process(12, "tool", Some("/opt/tool")),
            process(13, "tool", Some("/opt/tool")),
            process(14, "Tool", None),
            process(15, "tool", None),
        ]);
        assert_eq!(groups.len(), 5);
        assert_eq!(groups[4].name, "zeta");
        assert_eq!(
            groups
                .iter()
                .find(|group| group.path.as_deref() == Some(Path::new("/opt/tool")))
                .unwrap()
                .count,
            2
        );
        assert_ne!(
            ProgramKey::of_name("Tool"),
            ProgramKey::of_name("tool"),
            "a rule by name matches in its own case"
        );
    }

    #[cfg(windows)]
    #[test]
    fn processes_group_by_path_or_name_and_sort_case_insensitively() {
        let groups = group_processes(vec![
            process(10, "zeta.exe", Some(r"C:\Apps\zeta.exe")),
            process(11, "Beta.exe", None),
            process(12, "Alpha.exe", Some(r"C:\Apps\Alpha.exe")),
            process(13, "alpha.exe", Some(r"c:\apps\alpha.exe")),
            process(14, "beta.exe", None),
            process(15, "Beta.exe", Some(r"C:\Apps\Beta.exe")),
        ]);
        assert_eq!(groups.len(), 4);
        assert_eq!(groups[0].name, "Alpha.exe");
        assert_eq!(groups[0].count, 2);
        assert_eq!(groups[1].name, "Beta.exe");
        assert_eq!(groups[1].count, 2);
        assert!(groups[1].path.is_none());
        assert_eq!(groups[2].name, "Beta.exe");
        assert_eq!(groups[2].count, 1);
        assert_eq!(groups[3].name, "zeta.exe");
    }

    #[test]
    fn grouped_process_is_windowed_when_any_other_pid_has_a_window() {
        let mut visible = process(11, "Editor.exe", Some(r"C:\Apps\Editor.exe"));
        visible.has_window = true;
        let mut self_process = process(std::process::id(), "Rosetun.exe", None);
        self_process.has_window = true;
        let groups = group_processes(vec![
            process(10, "Editor.exe", Some(r"C:\Apps\Editor.exe")),
            visible,
            self_process,
        ]);
        assert!(groups[0].windowed);
        assert_eq!(groups[0].count, 2);
        assert!(!groups[1].windowed);
    }

    #[test]
    fn process_filter_searches_name_and_path_without_case() {
        let group = group_processes(vec![process(
            10,
            "Telegram.exe",
            Some(r"C:\Users\Test\Apps\Telegram.exe"),
        )]);
        assert!(process_matches_filter(&group[0], "TELEGRAM"));
        assert!(process_matches_filter(&group[0], "users\\TEST"));
        assert!(!process_matches_filter(&group[0], "firefox"));
    }

    #[test]
    fn rule_lines_show_value_and_caption_for_each_matcher() {
        let cases = [
            (
                RuleMatcher::Domain(DomainMatch::Exact("xn--d1acufc.xn--p1ai".into())),
                "домен.рф",
                RuleCaption::ThisAddress,
            ),
            (
                RuleMatcher::Domain(DomainMatch::Suffix("example.com".into())),
                "example.com",
                RuleCaption::WithSubdomains,
            ),
            (
                RuleMatcher::Domain(DomainMatch::Keyword("news".into())),
                "news",
                RuleCaption::Keyword,
            ),
            (
                RuleMatcher::Process(ProcessMatch::Name("app.exe".into())),
                "app.exe",
                RuleCaption::AnyFolder,
            ),
            (
                RuleMatcher::Process(ProcessMatch::Path(PathBuf::from(r"C:\Apps\app.exe"))),
                "app.exe",
                RuleCaption::Path(r"C:\Apps\app.exe".into()),
            ),
            (
                RuleMatcher::IpCidr("10.0.0.0/8".into()),
                "10.0.0.0/8",
                RuleCaption::Addresses,
            ),
        ];
        for (matcher, expected_value, expected_caption) in cases {
            assert_eq!(
                rule_lines(&matcher),
                (expected_value.to_owned(), expected_caption)
            );
        }
    }

    #[test]
    fn groups_are_classified_by_items_and_searchable_by_name_and_items() {
        use rosetun_config::RuleTemplate;
        let mut set = RuleSet::new(RuleSetId::new("set"), "Test", RuleTarget::Proxy);
        set.rules = RuleTemplate::STARTER
            .into_iter()
            .enumerate()
            .map(|(index, template)| Rule {
                id: RuleId::new(index.to_string()),
                enabled: true,
                matcher: template.to_group(template.default_name(crate::i18n::Language::Russian)),
                target: template.default_target(),
                exit: None,

                priority: rosetun_config::FlowPriority::Normal,
            })
            .collect();
        // RussianSites (domains), Messengers (mixed -> other), Youtube (domains), Torrents (processes).
        assert_eq!(rule_counts(&set).domains, 2);
        assert_eq!(rule_counts(&set).processes, 1);
        assert_eq!(rule_counts(&set).other, 1);
        let mut filter = RuleFilter {
            kind: TypeFilter::Domains,
            ..RuleFilter::default()
        };
        assert_eq!(indices(&set, &filter), vec![0, 2]);
        filter.kind = TypeFilter::Processes;
        assert_eq!(indices(&set, &filter), vec![3]);
        filter.kind = TypeFilter::Other;
        assert_eq!(indices(&set, &filter), vec![1]);
        let (title, caption) = rule_lines(&set.rules[3].matcher);
        assert_eq!(title, "Торренты");
        assert!(matches!(caption, RuleCaption::Group { count, .. } if count > 0));
        // Search by group name.
        filter.kind = TypeFilter::All;
        filter.search = "торр".into();
        assert_eq!(indices(&set, &filter), vec![3]);
        // Search by condition inside a group.
        filter.search = "youtu.be".into();
        assert_eq!(indices(&set, &filter), vec![2]);
        // Search by process condition inside a mixed group.
        filter.search = "discord".into();
        assert_eq!(indices(&set, &filter), vec![1]);
    }

    #[test]
    fn counts_and_type_filters_include_other_matchers() {
        let set = fixture();
        assert_eq!(
            rule_counts(&set),
            RuleCounts {
                domains: 3,
                processes: 2,
                other: 1
            }
        );
        assert_eq!(rule_counts(&set).all(), 6);
        let mut filter = RuleFilter::default();
        assert_eq!(indices(&set, &filter), vec![0, 1, 2, 3, 4, 5]);
        filter.kind = TypeFilter::Domains;
        assert_eq!(indices(&set, &filter), vec![0, 2, 3]);
        filter.kind = TypeFilter::Processes;
        assert_eq!(indices(&set, &filter), vec![1, 5]);
        filter.kind = TypeFilter::Other;
        assert_eq!(indices(&set, &filter), vec![4]);
    }

    #[test]
    fn temporary_rules_use_the_same_filters_and_counts() {
        let rules = vec![Rule {
            id: RuleId::new("t1"),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Exact("session.example".into())),
            target: RuleTarget::Direct,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        }];
        assert_eq!(rule_counts_slice(&rules).domains, 1);
        let filter = RuleFilter {
            search: "SESSION".into(),
            kind: TypeFilter::Domains,
            target: Some(RuleTarget::Direct),
            exit: None,
        };
        assert_eq!(
            visible_rules_slice(&rules, &filter)[0].1.id,
            RuleId::new("t1")
        );
        assert!(
            visible_rules_slice(
                &rules,
                &RuleFilter {
                    target: Some(RuleTarget::Block),
                    ..filter
                }
            )
            .is_empty()
        );
    }

    #[test]
    fn search_target_and_combined_filters_keep_full_list_indices() {
        let set = fixture();
        let mut filter = RuleFilter {
            search: "EXAMPLE".into(),
            ..RuleFilter::default()
        };
        assert_eq!(indices(&set, &filter), vec![0, 2]);
        filter.search.clear();
        filter.target = Some(RuleTarget::Block);
        assert_eq!(indices(&set, &filter), vec![1, 3, 5]);
        filter.kind = TypeFilter::Domains;
        filter.search = "NEWS".into();
        assert_eq!(indices(&set, &filter), vec![3]);
        assert_eq!(visible_rules(&set, &filter)[0].1.id.as_str(), "3");
    }

    #[test]
    fn exit_filter_keeps_only_that_exits_rules() {
        let rule = |id: &str, exit: Option<&str>| Rule {
            id: RuleId::new(id),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Exact(format!("{id}.example.com"))),
            target: if exit.is_some() {
                RuleTarget::Exit
            } else {
                RuleTarget::Proxy
            },
            exit: exit.map(ExitId::new),

            priority: rosetun_config::FlowPriority::Normal,
        };
        let rules = vec![rule("a", Some("1")), rule("b", Some("2")), rule("c", None)];
        let filter = RuleFilter {
            target: Some(RuleTarget::Exit),
            exit: Some(ExitId::new("2")),
            ..RuleFilter::default()
        };
        assert!(filter.is_active());
        let visible: Vec<_> = visible_rules_slice(&rules, &filter)
            .into_iter()
            .map(|(index, _)| index)
            .collect();
        assert_eq!(visible, [1]);
    }
}
