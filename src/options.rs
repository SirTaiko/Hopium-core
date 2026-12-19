//! Native inputs for [`Config::builder`]. All options are ordinary Rust values.
//! Building resolves file paths and validates the complete graph. Starting the
//! engine is a separate operation and requires the caller's Tokio runtime.
mod dns;
mod routing;
mod transport;

pub use crate::config::{Optimisation, TcpOptions};
pub use dns::*;
pub use ipnet::{IpNet, Ipv4Net};
pub use routing::*;
pub use transport::*;

use crate::{Config, ConfigError};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

/// Reusable inputs for an engine. Keep a copy to edit and submit a new revision.
/// Tags are scoped separately to listeners, outbounds and DNS servers. An empty
/// tag is assigned the zero-based index of its entry.
#[derive(Clone, Default)]
#[must_use]
pub struct ConfigBuilder {
    pub optimisation: Optimisation,
    pub inbounds: Vec<(String, Inbound)>,
    pub outbounds: Vec<(String, Outbound)>,
    pub routing: Routing,
    pub dns: Option<Dns>,
    /// Base filename for persistent rule sets and, if enabled, FakeIP.
    pub cache: Option<Cache>,
    /// TCP addresses used by the embedding application. Only checked for
    /// conflicts, never opened or managed by the engine.
    pub reserved_tcp: Vec<SocketAddr>,
}

#[derive(Clone)]
pub struct Cache {
    pub path: PathBuf,
    pub store_fakeip: bool,
}

impl ConfigBuilder {
    pub fn optimisation(mut self, profile: Optimisation) -> Self {
        self.optimisation = profile;
        self
    }

    pub fn inbound(mut self, tag: impl Into<String>, listener: Inbound) -> Self {
        self.inbounds.push((tag.into(), listener));
        self
    }

    pub fn outbound(mut self, tag: impl Into<String>, outbound: Outbound) -> Self {
        self.outbounds.push((tag.into(), outbound));
        self
    }

    pub fn routing(mut self, routing: Routing) -> Self {
        self.routing = routing;
        self
    }

    pub fn dns(mut self, dns: Dns) -> Self {
        self.dns = Some(dns);
        self
    }

    pub fn cache(mut self, cache: Cache) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Validate and prepare an immutable configuration without binding sockets.
    /// The default outbound is the first one, or direct if none was specified.
    pub fn build(self) -> Result<Config, ConfigError> {
        self.build_at(".")
    }

    /// Resolve relative certificate, cache and rule-set paths against `base`.
    pub fn build_at(self, base: impl AsRef<Path>) -> Result<Config, ConfigError> {
        Config::prepare(self, base.as_ref())
    }
}
