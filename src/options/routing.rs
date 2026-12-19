use super::{IpNet, Network, Resolver, Strategy};
use crate::Mode;
use std::{path::PathBuf, time::Duration};

/// Logical conditions for traffic and DNS rules. Empty groups are rejected.
#[derive(Clone, PartialEq)]
pub enum Condition<T> {
    Match(T),
    All(Vec<Self>),
    Any(Vec<Self>),
    Not(Box<Self>),
}

impl<T> From<T> for Condition<T> {
    fn from(value: T) -> Self {
        Self::Match(value)
    }
}

impl<T> std::ops::Not for Condition<T> {
    type Output = Self;
    fn not(self) -> Self {
        match self {
            Self::Not(inner) => *inner,
            other => Self::Not(Box::new(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Dns,
    Http,
    Tls,
    Quic,
}

impl Protocol {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Quic => "quic",
        }
    }
}

/// A single predicate. Address criteria are alternatives. The other
/// nonempty criteria must all match. An empty predicate matches all traffic.
#[derive(Clone, Default)]
pub struct Traffic {
    pub inbounds: Vec<String>,
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_regex: Vec<String>,
    pub prefixes: Vec<IpNet>,
    pub private_ips: bool,
    pub ports: Vec<u16>,
    pub networks: Vec<Network>,
    pub protocols: Vec<Protocol>,
    pub processes: Vec<String>,
    pub rule_sets: Vec<String>,
    pub mode: Option<Mode>,
}

#[derive(Clone)]
pub enum Action {
    Route(String),
    Reject,
    HijackDns,
    Resolve {
        server: Option<String>,
        strategy: Strategy,
    },
    /// Empty protocols enable all sniffers. Zero timeout selects 300 ms.
    Sniff {
        protocols: Vec<Protocol>,
        timeout: Duration,
    },
}

#[derive(Clone)]
pub struct Rule {
    pub when: Condition<Traffic>,
    pub action: Action,
}

impl Rule {
    pub fn new(when: impl Into<Condition<Traffic>>, action: Action) -> Self {
        Self {
            when: when.into(),
            action,
        }
    }
}

#[derive(Clone)]
pub enum RuleSet {
    Local {
        tag: String,
        path: PathBuf,
    },
    Remote {
        tag: String,
        url: String,
        detour: Option<String>,
        initial_path: Option<PathBuf>,
        /// Zero selects the default of one day.
        update_interval: Duration,
    },
}

/// Rules are evaluated in declaration order. An empty default selects the
/// first outbound.
#[derive(Clone, Default)]
pub struct Routing {
    pub rules: Vec<Rule>,
    pub rule_sets: Vec<RuleSet>,
    pub default: String,
    pub auto_detect_interface: bool,
    pub default_domain_resolver: Option<Resolver>,
}

impl<T> Condition<T> {
    /// Compile both DNS and routing trees with the same depth and inversion semantics.
    pub(crate) fn compile<U>(
        self,
        path: &str,
        limit: usize,
        leaf: &impl Fn(T, &str) -> Result<U, crate::ConfigError>,
    ) -> Result<Condition<U>, crate::ConfigError> {
        self.compile_at(path, 0, limit, leaf)
    }

    fn compile_at<U>(
        mut self,
        path: &str,
        depth: usize,
        limit: usize,
        leaf: &impl Fn(T, &str) -> Result<U, crate::ConfigError>,
    ) -> Result<Condition<U>, crate::ConfigError> {
        if depth >= 16 {
            return Err(crate::ConfigError {
                path: format!("{path}/rules"),
                message: "logical rule nesting exceeds limit",
            });
        }
        let mut invert = false;
        while let Self::Not(inner) = self {
            invert = !invert;
            self = *inner;
        }
        let all = matches!(self, Self::All(_));
        let result = match self {
            Self::Match(value) => Condition::Match(leaf(value, path)?),
            Self::All(items) | Self::Any(items) => {
                if items.is_empty() || items.len() > limit {
                    return Err(crate::ConfigError {
                        path: format!("{path}/rules"),
                        message: "invalid logical group size",
                    });
                }
                let children = items
                    .into_iter()
                    .enumerate()
                    .map(|(i, item)| {
                        item.compile_at(&format!("{path}/rules/{i}"), depth + 1, limit, leaf)
                    })
                    .collect::<Result<_, _>>()?;
                if all {
                    Condition::All(children)
                } else {
                    Condition::Any(children)
                }
            }
            Self::Not(_) => unreachable!(),
        };
        Ok(if invert { !result } else { result })
    }

    /// A pending process lookup only matters if no other term decides the result.
    pub(crate) fn evaluate(&self, leaf: &impl Fn(&T) -> Option<bool>) -> Option<bool> {
        match self {
            Self::Match(value) => leaf(value),
            Self::Not(inner) => inner.evaluate(leaf).map(|v| !v),
            Self::All(items) | Self::Any(items) => {
                let all = matches!(self, Self::All(_));
                let mut result = Some(all);
                for child in items {
                    match child.evaluate(leaf) {
                        Some(value) if value != all => return Some(value),
                        None => result = None,
                        _ => {}
                    }
                }
                result
            }
        }
    }
}
