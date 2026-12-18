//! Attach the proxy to the caller's Tokio runtime and wait for one shutdown signal.
use hopium_core::{Config, Engine};
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = Config::parse(
        r#"{
        "inbounds":[{"type":"mixed","tag":"local","listen":"127.0.0.1","listen_port":0}],
        "outbounds":[{"type":"direct","tag":"direct"}]
    }"#,
    )?;
    let engine = Engine::start(cfg).await?;
    println!("Proxy ready on {}", engine.listeners()[0].1);
    tokio::signal::ctrl_c().await?;
    engine.shutdown().await;
    Ok(())
}
