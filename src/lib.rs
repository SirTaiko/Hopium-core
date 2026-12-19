//! Embeddable proxy engine for Linux and Windows.
//!
//! Build a validated [`Config`] from [`options`], then pass it to [`Engine::start`].
//! The caller owns its Tokio runtime and logging subscriber.
//!
//! ```
//! use hopium_core::{Config, Engine, Inbound};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = Config::builder()
//!     .inbound("app", Inbound::mixed(([127, 0, 0, 1], 0)))
//!     .build()?;
//! let engine = Engine::start(config).await?;
//! assert_ne!(engine.listeners()[0].1.port(), 0);
//! engine.shutdown().await;
//! # Ok(())
//! # }
//! ```
//!
//! Keep a [`ConfigBuilder`] to prepare new revisions, then use
//! [`Engine::apply_revision`] with the last observed [`Status::revision`].
mod config;
mod datagram;
mod dns;
mod engine;
mod http;
mod input;
mod meter;
pub mod options;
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
pub use config::{Config, ConfigError};
pub use engine::{Apply, ConnectionInfo, Control, Engine, GroupStatus, Mode, RouteTraffic, Status};
#[cfg(windows)]
pub use hopium_hysteria2::with_windows_upload_timer;
pub use options::{ConfigBuilder, Inbound, Optimisation, Outbound};

#[cfg(all(target_os = "linux", feature = "tun"))]
pub use tun::adopt_linux_tun;
#[cfg(feature = "tun")]
/// Native TUN handle moved into the data plane by an embedding application.
pub use tun_rs::AsyncDevice as TunDevice;
