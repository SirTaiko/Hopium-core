//! Compiled traffic predicates, independent of OS lookup and payload reads.
use crate::{
    config::{ConfigError, one_many},
    ruleset::View,
};
use ipnet::IpNet;
use serde::Deserialize;
use std::{collections::HashSet, net::IpAddr, time::Duration};

#[derive(Clone, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Rule {
    pub action: String,
    pub server: String,
    pub strategy: String,
    pub outbound: String,
    #[serde(deserialize_with = "one_many")]
    pub sniffer: Vec<String>,
    timeout: String,
    #[serde(skip)]
    pub wait: Duration,
    #[serde(flatten)]
    pub predicate: Predicate,
}
#[derive(Clone, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Predicate {
    #[serde(rename = "type")]
    kind: String,
    mode: String,
    rules: Vec<Predicate>,
    invert: bool,
    #[serde(deserialize_with = "one_many")]
    inbound: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    domain: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    domain_suffix: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    domain_regex: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    ip_cidr: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    port: Vec<u16>,
    #[serde(deserialize_with = "one_many")]
    network: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    protocol: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    process_name: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    rule_set: Vec<String>,
    clash_mode: String,
    ip_is_private: bool,
    #[serde(skip)]
    prefixes: Vec<IpNet>,
    #[serde(skip)]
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
        if self.kind == "logical" {
            let all = self.mode == "and";
            let mut result = Some(all);
            for rule in &self.rules {
                match rule.matches(f, process) {
                    // A false AND term or a true OR term decides even if
                    // another term needed a process lookup.
                    Some(value) if value != all => return Some(value != self.invert),
                    None => result = None,
                    _ => {}
                }
            }
            return result.map(|value| value != self.invert);
        }
        let matched = (self.inbound.is_empty() || self.inbound.iter().any(|s| s == f.inbound))
            && (self.port.is_empty() || self.port.contains(&f.port))
            && (self.network.is_empty() || self.network.iter().any(|s| s == f.network))
            && (self.clash_mode.is_empty() || self.clash_mode.eq_ignore_ascii_case(f.mode))
            && (self.protocol.is_empty() || self.protocol.iter().any(|s| s == f.protocol))
            && self.matches_address(f)
            && (self.process_name.is_empty()
                || process?
                    .as_ref()
                    .is_some_and(|s| self.process_name.contains(s)));
        Some(matched != self.invert)
    }

    fn matches_address(&self, f: &Facts<'_>) -> bool {
        (self.domain.is_empty()
            && self.domain_suffix.is_empty()
            && self.patterns.is_none()
            && self.prefixes.is_empty()
            && !self.ip_is_private
            && self.rule_set.is_empty())
            || f.domain.is_some_and(|d| {
                self.domain.iter().any(|s| s == d)
                    || self.patterns.as_ref().is_some_and(|r| r.is_match(d))
                    || self.domain_suffix.iter().any(|s| {
                        if s.starts_with('.') {
                            d.ends_with(s)
                        } else {
                            d == s || d.strip_suffix(s).is_some_and(|p| p.ends_with('.'))
                        }
                    })
            })
            || f.addresses.iter().any(|ip| {
                (self.ip_is_private && private(*ip)) || self.prefixes.iter().any(|n| n.contains(ip))
            })
            || self
                .rule_set
                .iter()
                .any(|tag| f.sets.matches(tag, f.addresses))
    }

    fn compile(
        &mut self,
        p: &str,
        inbounds: &HashSet<String>,
        sets: &HashSet<String>,
        depth: usize,
    ) -> Result<(), ConfigError> {
        let err = |field: String, msg| ConfigError {
            path: format!("{p}/{field}"),
            message: msg,
        };
        if depth >= 16 {
            return Err(err("rules".into(), "logical rule nesting exceeds limit"));
        }
        if !cfg!(feature = "process") && !self.process_name.is_empty() {
            return Err(err(
                "process_name".into(),
                "process_name requires process feature",
            ));
        }
        if self.kind == "logical" {
            for (i, r) in self.rules.iter_mut().enumerate() {
                r.compile(&format!("{p}/rules/{i}"), inbounds, sets, depth + 1)?;
            }
            return Ok(());
        }
        for (i, tag) in self.inbound.iter().enumerate() {
            if !inbounds.contains(tag) {
                return Err(err(format!("inbound/{i}"), "unknown inbound"));
            }
        }
        for (i, tag) in self.rule_set.iter().enumerate() {
            if !sets.contains(tag) {
                return Err(err(format!("rule_set/{i}"), "unknown rule set"));
            }
        }
        for (i, cidr) in self.ip_cidr.iter().enumerate() {
            self.prefixes.push(
                cidr.parse()
                    .or_else(|_| cidr.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| err(format!("ip_cidr/{i}"), "invalid IP prefix"))?,
            );
        }
        for d in self.domain.iter_mut().chain(self.domain_suffix.iter_mut()) {
            d.make_ascii_lowercase();
            // The final root label is optional. Preserve a leading dot on
            // suffixes, which requires at least one subdomain label.
            if d.len() > 1 && d.ends_with('.') {
                d.pop();
            }
        }
        if !self.domain_regex.is_empty() {
            self.patterns = Some(
                regex::RegexSetBuilder::new(&self.domain_regex)
                    .size_limit(128 * 1024)
                    .dfa_size_limit(128 * 1024)
                    .build()
                    .map_err(|_| err("domain_regex".into(), "invalid or oversized route regex"))?,
            );
        }
        Ok(())
    }
}
impl Rule {
    pub fn compile(
        &mut self,
        p: &str,
        inbounds: &HashSet<String>,
        sets: &HashSet<String>,
    ) -> Result<(), ConfigError> {
        self.predicate.compile(p, inbounds, sets, 0)?;
        if self.action == "sniff" {
            if self.sniffer.is_empty() {
                self.sniffer = ["tls", "http", "dns", "quic"].map(str::to_owned).into();
            }
            self.wait = crate::sniff::duration(&self.timeout).ok_or_else(|| ConfigError {
                path: format!("{p}/timeout"),
                message: "unsupported sniff timeout",
            })?;
        } else if !self.sniffer.is_empty() || !self.timeout.is_empty() {
            return Err(ConfigError {
                path: format!("{p}/sniffer"),
                message: "sniffer or timeout requires sniff action",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
        let owner = json!({"process_name":"browser"});
        let nested = json!({"type":"logical", "mode":"or", "invert":true,
            "rules":[owner, {"network":"udp"}]});
        for (value, pending, browser, unknown) in [
            (
                json!({"process_name":"browser","port":53}),
                Some(false),
                false,
                false,
            ),
            (
                json!({"process_name":"browser","port":443}),
                None,
                true,
                false,
            ),
            (
                json!({"type":"logical","mode":"and","rules":[owner,{"protocol":"http"}]}),
                Some(false),
                false,
                false,
            ),
            (
                json!({"type":"logical","mode":"or","rules":[owner,{"port":443}]}),
                Some(true),
                true,
                true,
            ),
            (
                json!({"type":"logical","mode":"and","rules":[nested,{"network":"tcp"}]}),
                None,
                false,
                true,
            ),
            (
                json!({"type":"logical","mode":"and","invert":true,"rules":[nested,{"port":80}]}),
                Some(true),
                true,
                true,
            ),
        ] {
            let predicate: Predicate = serde_json::from_value(value).unwrap();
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
