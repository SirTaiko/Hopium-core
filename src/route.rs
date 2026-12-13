//! Compiled traffic predicates, independent of OS lookup and payload reads.
use crate::{
    config::{ConfigError, one_many},
    ruleset::View,
    sniff::Found,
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
    pub host: &'a str,
    pub port: u16,
    pub network: &'static str,
    pub mode: &'a str,
    pub resolved: &'a [IpAddr],
    pub found: &'a Found,
    pub process: Option<&'a str>,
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
    pub fn needs_process(&self) -> bool {
        !self.process_name.is_empty() || self.rules.iter().any(Self::needs_process)
    }
    pub fn matches(&self, f: &Facts<'_>) -> bool {
        let matched = if self.kind == "logical" {
            if self.mode == "and" {
                self.rules.iter().all(|r| r.matches(f))
            } else {
                self.rules.iter().any(|r| r.matches(f))
            }
        } else {
            let ip = f.host.parse::<IpAddr>().ok();
            let is_ip = ip.is_some();
            let addrs = if let Some(ip) = &ip {
                std::slice::from_ref(ip)
            } else {
                f.resolved
            };
            let domain = f
                .found
                .domain
                .as_deref()
                .or_else(|| (!is_ip).then_some(f.host))
                .map(|d| d.trim_end_matches('.').to_ascii_lowercase());
            let addr_match = (self.domain.is_empty()
                && self.domain_suffix.is_empty()
                && self.patterns.is_none()
                && self.prefixes.is_empty()
                && !self.ip_is_private
                && self.rule_set.is_empty())
                || domain.is_some_and(|d| {
                    self.domain.contains(&d)
                        || self.patterns.as_ref().is_some_and(|r| r.is_match(&d))
                        || self.domain_suffix.iter().any(|s| {
                            if s.starts_with('.') {
                                d.ends_with(s)
                            } else {
                                d == *s || d.strip_suffix(s).is_some_and(|p| p.ends_with('.'))
                            }
                        })
                })
                || addrs.iter().any(|ip| {
                    (self.ip_is_private && private(*ip))
                        || self.prefixes.iter().any(|n| n.contains(ip))
                })
                || self.rule_set.iter().any(|tag| f.sets.matches(tag, addrs));
            addr_match
                && (self.inbound.is_empty() || self.inbound.iter().any(|s| s == f.inbound))
                && (self.port.is_empty() || self.port.contains(&f.port))
                && (self.network.is_empty() || self.network.iter().any(|s| s == f.network))
                && (self.clash_mode.is_empty() || self.clash_mode.eq_ignore_ascii_case(f.mode))
                && (self.process_name.is_empty()
                    || f.process
                        .is_some_and(|s| self.process_name.iter().any(|p| p == s)))
                && (self.protocol.is_empty() || self.protocol.iter().any(|s| s == f.found.protocol))
        };
        matched != self.invert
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
