//! Embeddable proxy engine. The caller owns its Tokio runtime and logging subscriber.
mod config;
mod datagram;
mod dns;
mod engine;
mod http;
mod input;
mod json;
mod meter;
mod platform;
mod process;
mod proxy;
mod resolve;
mod route;
mod ruleset;
mod sniff;
#[cfg(feature = "tun")]
mod tun;
mod urltest;
pub mod vless;
mod wire;
pub use config::{Config, ConfigError, MAX_CONFIG_BYTES, SCHEMA};
pub use engine::{Apply, ConnectionInfo, Control, Engine, GroupStatus, Mode, RouteTraffic, Status};
#[cfg(windows)]
pub use hopium_hysteria2::with_windows_upload_timer;

#[cfg(all(target_os = "linux", feature = "tun"))]
pub use tun::adopt_linux_tun;
#[cfg(feature = "tun")]
/// Native TUN handle moved into the data plane by an embedding application.
pub use tun_rs::AsyncDevice as TunDevice;
