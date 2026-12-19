//! Attach the proxy to the caller's Tokio runtime and wait for one shutdown signal.
use hopium_core::{Config, Engine, Inbound};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = Config::builder()
        .inbound("local", Inbound::mixed(([127, 0, 0, 1], 0)))
        .build()?;
    let engine = Engine::start(cfg).await?;
    println!("Proxy ready on {}", engine.listeners()[0].1);
    let signal = tokio::signal::ctrl_c().await;
    engine.shutdown().await;
    signal?;
    Ok(())
}
