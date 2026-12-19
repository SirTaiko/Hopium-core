//! Compiled traffic predicates, independent of OS lookup and payload reads.
use crate::{
    config::{ConfigError, check_count},
    options::{self, Action, Condition, Protocol, Traffic},
    ruleset::View,
};
use std::{collections::HashSet, net::IpAddr, time::Duration};

#[derive(Clone)]
pub(crate) struct Rule {
    pub action: Action,
    pub predicate: Predicate,
}
#[derive(Clone)]
pub(crate) struct Predicate(Condition<Compiled>);

#[derive(Clone)]
struct Compiled {
    traffic: Traffic,
    patterns: Option<regex::RegexSet>,
}

pub(crate) struct Facts<'a> {
    pub inbound: &'a str,
    pub domain: Option<&'a str>,
    pub port: u16,
    pub network: &'static str,
    pub mode: &'a str,
    pub addresses: &'a [IpAddr],
    pub protocol: &'static str,
    pub sets: &'a View,
}
fn private(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || match ip {
            IpAddr::V4(v) => v.is_private() || v.is_link_local(),
            IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
        }
}

impl Predicate {
    /// None means this decision still needs the socket owner. A completed
    /// lookup with no identifiable owner is represented by Some(&None).
    pub fn matches(&self, f: &Facts<'_>, process: Option<&Option<String>>) -> Option<bool> {
        self.0.evaluate(&|leaf| {
            let t = &leaf.traffic;
            Some(
                (t.inbounds.is_empty() || t.inbounds.iter().any(|s| s == f.inbound))
                    && (t.ports.is_empty() || t.ports.contains(&f.port))
                    && (t.networks.is_empty()
                        || t.networks.iter().any(|s| s.as_str() == f.network))
                    && t.mode
                        .is_none_or(|mode| mode.as_str().eq_ignore_ascii_case(f.mode))
                    && (t.protocols.is_empty()
                        || t.protocols.iter().any(|s| s.as_str() == f.protocol))
                    && leaf.matches_address(f)
                    && (t.processes.is_empty()
                        || process?.as_ref().is_some_and(|s| t.processes.contains(s))),
            )
        })
    }
}

impl Compiled {
    fn matches_address(&self, f: &Facts<'_>) -> bool {
        let t = &self.traffic;
        (t.domains.is_empty()
            && t.domain_suffixes.is_empty()
            && self.patterns.is_none()
            && t.prefixes.is_empty()
            && !t.private_ips
            && t.rule_sets.is_empty())
            || f.domain.is_some_and(|d| {
                t.domains.iter().any(|s| s == d)
                    || self.patterns.as_ref().is_some_and(|r| r.is_match(d))
                    || t.domain_suffixes.iter().any(|s| {
                        if s.starts_with('.') {
                            d.ends_with(s)
                        } else {
                            d == s || d.strip_suffix(s).is_some_and(|p| p.ends_with('.'))
                        }
                    })
            })
            || f.addresses.iter().any(|ip| {
                (t.private_ips && private(*ip)) || t.prefixes.iter().any(|n| n.contains(ip))
            })
            || t.rule_sets
                .iter()
                .any(|tag| f.sets.matches(tag, f.addresses))
    }

    fn new(
        mut t: Traffic,
        p: &str,
        inbounds: &HashSet<String>,
        sets: &HashSet<String>,
    ) -> Result<Self, ConfigError> {
        let err = |field: &str, message| ConfigError {
            path: format!("{p}/{field}"),
            message,
        };
        if !cfg!(feature = "process") && !t.processes.is_empty() {
            return Err(err("process_name", "process_name requires process feature"));
        }
        for (field, values) in [
            ("domain_regex", &t.domain_regex),
            ("process_name", &t.processes),
            ("rule_set", &t.rule_sets),
        ] {
            check_count(format!("{p}/{field}"), values.len(), 1024)?;
            if values
                .iter()
                .any(|v| v.is_empty() || v.chars().count() > 512)
            {
                return Err(err(field, "invalid match string length"));
            }
        }
        check_count(format!("{p}/protocol"), t.protocols.len(), 1024)?;
        if t.ports.contains(&0) {
            return Err(err("port", "expected nonzero port"));
        }
        for (i, tag) in t.inbounds.iter().enumerate() {
            if !inbounds.contains(tag) {
                return Err(err(&format!("inbound/{i}"), "unknown inbound"));
            }
        }
        for (i, tag) in t.rule_sets.iter().enumerate() {
            if !sets.contains(tag) {
                return Err(err(&format!("rule_set/{i}"), "unknown rule set"));
            }
        }
        for d in t.domains.iter_mut().chain(t.domain_suffixes.iter_mut()) {
            if d.is_empty() {
                return Err(err("domain", "empty domain"));
            }
            d.make_ascii_lowercase();
            // The final root label is optional. Preserve a leading dot on
            // suffixes, which requires at least one subdomain label.
            if d.len() > 1 && d.ends_with('.') {
                d.pop();
            }
        }
        let patterns = if t.domain_regex.is_empty() {
            None
        } else {
            Some(
                regex::RegexSetBuilder::new(&t.domain_regex)
                    .size_limit(128 * 1024)
                    .dfa_size_limit(128 * 1024)
                    .build()
                    .map_err(|_| err("domain_regex", "invalid or oversized route regex"))?,
            )
        };
        Ok(Self {
            traffic: t,
            patterns,
        })
    }
}

impl Rule {
    pub fn prepare(
        mut rule: options::Rule,
        p: &str,
        inbounds: &HashSet<String>,
        sets: &HashSet<String>,
    ) -> Result<Self, ConfigError> {
        let predicate = Predicate(rule.when.compile(p, 256, &|traffic, path| {
            Compiled::new(traffic, path, inbounds, sets)
        })?);
        if let Action::Sniff { protocols, timeout } = &mut rule.action {
            if protocols.is_empty() {
                *protocols = vec![Protocol::Tls, Protocol::Http, Protocol::Dns, Protocol::Quic];
            }
            check_count(format!("{p}/sniffer"), protocols.len(), 1024)?;
            if timeout.is_zero() {
                *timeout = Duration::from_millis(300);
            }
            if *timeout > Duration::from_secs(10) {
                return Err(ConfigError {
                    path: format!("{p}/timeout"),
                    message: "unsupported sniff timeout",
                });
            }
        }
        Ok(Self {
            predicate,
            action: rule.action,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::{Network, Protocol};

    #[test]
    fn only_undecided_predicates_need_the_socket_owner() {
        let sets = crate::ruleset::Table::default().view();
        let facts = Facts {
            inbound: "test",
            domain: Some("example.test"),
            port: 443,
            network: "tcp",
            mode: "Rule",
            addresses: &[],
            protocol: "tls",
            sets: &sets,
        };
        let owner = |ports| {
            Condition::Match(Traffic {
                processes: vec!["browser".into()],
                ports,
                ..Default::default()
            })
        };
        let network = |net| {
            Condition::Match(Traffic {
                networks: vec![net],
                ..Default::default()
            })
        };
        let port = |p| {
            Condition::Match(Traffic {
                ports: vec![p],
                ..Default::default()
            })
        };
        let http = Condition::Match(Traffic {
            protocols: vec![Protocol::Http],
            ..Default::default()
        });
        let nested = !Condition::Any(vec![owner(vec![]), network(Network::Udp)]);
        for (value, pending, browser, unknown) in [
            (owner(vec![53]), Some(false), false, false),
            (owner(vec![443]), None, true, false),
            (
                Condition::All(vec![owner(vec![]), http]),
                Some(false),
                false,
                false,
            ),
            (
                Condition::Any(vec![owner(vec![]), port(443)]),
                Some(true),
                true,
                true,
            ),
            (
                Condition::All(vec![nested.clone(), network(Network::Tcp)]),
                None,
                false,
                true,
            ),
            (
                !Condition::All(vec![nested, port(80)]),
                Some(true),
                true,
                true,
            ),
        ] {
            let predicate = Predicate(
                value
                    .compile("test", 256, &|traffic, _| {
                        Ok(Compiled {
                            traffic,
                            patterns: None,
                        })
                    })
                    .unwrap(),
            );
            assert_eq!(predicate.matches(&facts, None), pending);
            assert_eq!(
                predicate.matches(&facts, Some(&Some("browser".into()))),
                Some(browser)
            );
            assert_eq!(predicate.matches(&facts, Some(&None)), Some(unknown));
            assert_eq!(
                predicate.matches(&facts, Some(&Some("editor".into()))),
                Some(unknown)
            );
        }
    }
}
