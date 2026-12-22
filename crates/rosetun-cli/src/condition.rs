//! Rule conditions and destinations as the command line writes them. Values
//! go through the parsers of the app's rule dialog.

use rosetun_config::{ExitId, ListId, Rule, RuleMatcher, RuleTarget};
use rosetun_core::{
    RuleDestination, parse_address_input, parse_domain_input, parse_ip_cidr, parse_process_input,
    rule_value_text, terminal_text, with_subdomains,
};

#[derive(Clone)]
pub(crate) struct Condition(pub(crate) RuleMatcher);

#[derive(Clone)]
pub(crate) struct Destination(pub(crate) RuleDestination);

const EXPECTED: &str = "expected domain:, exact:, regex:, ip:, port:, tcp:, udp:, process: or list: before the value; see --help";

pub(crate) fn parse_condition(input: &str) -> Result<Condition, String> {
    let (kind, value) = input.split_once(':').ok_or(EXPECTED)?;
    let matcher = match kind {
        "domain" => RuleMatcher::Domain(with_subdomains(
            parse_domain_input(value).map_err(|error| error.to_string())?,
            true,
        )),
        "exact" => RuleMatcher::Domain(with_subdomains(
            parse_domain_input(value).map_err(|error| error.to_string())?,
            false,
        )),
        "ip" => RuleMatcher::IpCidr(parse_ip_cidr(value).map_err(|error| error.to_string())?),
        // `port:tcp:443` reads as naturally as `tcp:443`.
        "port" if value.starts_with("tcp:") || value.starts_with("udp:") => {
            parse_address_input(value).map_err(|error| error.to_string())?
        }
        "port" | "tcp" | "udp" | "regex" => {
            parse_address_input(input).map_err(|error| error.to_string())?
        }
        "process" => {
            RuleMatcher::Process(parse_process_input(value).map_err(|error| error.to_string())?)
        }
        "list" => {
            let (list, category) = match value.split_once(':') {
                Some((list, category)) => (list, Some(category.to_owned())),
                None => (value, None),
            };
            RuleMatcher::List {
                list: ListId::new(list),
                category,
            }
        }
        _ => return Err(EXPECTED.to_owned()),
    };
    Ok(Condition(matcher))
}

pub(crate) fn parse_destination(input: &str) -> Result<Destination, String> {
    Ok(Destination(match input {
        "proxy" => RuleDestination::Proxy,
        "direct" => RuleDestination::Direct,
        "block" => RuleDestination::Block,
        _ => match input.strip_prefix("exit:") {
            Some(id) if !id.is_empty() => RuleDestination::Exit(ExitId::new(id)),
            _ => return Err("expected proxy, direct, block or exit:<exit-id>".to_owned()),
        },
    }))
}

pub(crate) fn condition_text(matcher: &RuleMatcher) -> String {
    let value = rule_value_text(matcher);
    terminal_text(&match matcher {
        RuleMatcher::Process(_) => format!("process:{value}"),
        RuleMatcher::IpCidr(_) => format!("ip:{value}"),
        RuleMatcher::Group { items, .. } => format!("group \"{value}\" ({} items)", items.len()),
        _ => value,
    })
}

pub(crate) fn destination_text(rule: &Rule) -> String {
    match (rule.target, &rule.exit) {
        (RuleTarget::Proxy, _) => "proxy".to_owned(),
        (RuleTarget::Direct, _) => "direct".to_owned(),
        (RuleTarget::Exit, Some(exit)) => format!("exit:{}", terminal_text(exit.as_str())),
        (RuleTarget::Block | RuleTarget::Exit, _) => "block".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use rosetun_config::{DomainMatch, PortNetwork, ProcessMatch};

    use super::*;

    fn matcher(input: &str) -> RuleMatcher {
        match parse_condition(input) {
            Ok(condition) => condition.0,
            Err(error) => panic!("{input}: {error}"),
        }
    }

    #[test]
    fn conditions_name_their_kind() {
        let port = |network, start, end| RuleMatcher::Port {
            network,
            start,
            end,
        };
        for (input, expected) in [
            (
                "domain:example.com",
                RuleMatcher::Domain(DomainMatch::Suffix("example.com".into())),
            ),
            (
                "exact:example.com",
                RuleMatcher::Domain(DomainMatch::Exact("example.com".into())),
            ),
            (
                "regex:^ads",
                RuleMatcher::Domain(DomainMatch::Regex("^ads".into())),
            ),
            (
                "ip:192.0.2.0/24",
                RuleMatcher::IpCidr("192.0.2.0/24".into()),
            ),
            ("port:443", port(PortNetwork::Any, 443, 443)),
            ("port:tcp:443", port(PortNetwork::Tcp, 443, 443)),
            ("udp:1000-2000", port(PortNetwork::Udp, 1000, 2000)),
            (
                "process:app.exe",
                RuleMatcher::Process(ProcessMatch::Name("app.exe".into())),
            ),
            (
                "process:C:\\Apps\\app.exe",
                RuleMatcher::Process(ProcessMatch::Path("C:\\Apps\\app.exe".into())),
            ),
            (
                "list:geo:ads",
                RuleMatcher::List {
                    list: ListId::new("geo"),
                    category: Some("ads".into()),
                },
            ),
        ] {
            assert_eq!(matcher(input), expected, "{input}");
        }
    }

    #[test]
    fn a_condition_without_a_known_kind_is_refused() {
        for input in [
            "example.com",
            "host:example.com",
            "ip:example.com",
            "port:0",
        ] {
            assert!(parse_condition(input).is_err(), "accepted {input}");
        }
        for input in ["vpn", "exit:", "exit"] {
            assert!(parse_destination(input).is_err(), "accepted {input}");
        }
    }
}
