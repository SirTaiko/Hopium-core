//! Change a routing rule on the existing listener, without opening any remote connection.
use hopium_core::{
    Apply, Config, Engine, Inbound,
    options::{Action, Rule, Traffic},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut settings = Config::builder().inbound("local", Inbound::socks(([127, 0, 0, 1], 0)));
    let engine = Engine::start(settings.clone().build()?).await?;
    let listener = engine.listeners()[0].1;
    let revision = engine.status().revision;

    settings.routing.rules.push(Rule::new(
        Traffic {
            domains: vec!["blocked.example".into()],
            ..Traffic::default()
        },
        Action::Reject,
    ));
    let result = engine
        .apply_revision(settings.build()?, Some(revision))
        .await?;
    match result {
        Apply::Applied(new_revision) => {
            assert_eq!(listener, engine.listeners()[0].1);
            println!("Revision {new_revision} active on {listener}");
        }
        Apply::RestartRequired => eprintln!("Revision {revision} remains active"),
    }
    engine.shutdown().await;
    Ok(())
}
