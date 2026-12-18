#[cfg(feature = "cli-api")]
mod control_api;
mod input;
mod json;

use hopium_core::{Config, Engine, MAX_CONFIG_BYTES};
use serde_json::Value;
use std::{
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};
#[cfg(feature = "cli-api")]
use {
    sha2::{Digest, Sha256},
    std::sync::Arc,
};

struct Document {
    config: Config,
    json: Value,
    #[cfg(feature = "cli-api")]
    digest: [u8; 32],
}

fn merge(previous: &mut Value, next: Value) -> io::Result<()> {
    match (previous, next) {
        (Value::Object(previous), Value::Object(next)) => {
            for (key, value) in next {
                match previous.entry(key) {
                    serde_json::map::Entry::Vacant(slot) => {
                        slot.insert(value);
                    }
                    serde_json::map::Entry::Occupied(mut slot) => merge(slot.get_mut(), value)?,
                }
            }
        }
        (Value::Object(_), _) => {
            return Err(io::Error::other(
                "cannot merge a non-object into a configuration object",
            ));
        }
        (Value::Array(previous), Value::Array(mut next)) => previous.append(&mut next),
        (Value::Array(previous), next) => previous.push(next),
        _ => {} // A scalar from the first file stays in force.
    }
    Ok(())
}

fn read_plan(
    files: &[PathBuf],
    directories: &[PathBuf],
) -> Result<Document, Box<dyn std::error::Error>> {
    let mut paths = files.to_vec();
    for directory in directories {
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            if entry.path().extension().is_some_and(|ext| ext == "json")
                && !entry.file_type()?.is_dir()
            {
                paths.push(entry.path());
            }
        }
    }
    if paths.is_empty() {
        return Err("no JSON configuration files".into());
    }
    paths.sort_unstable_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
    let text = if let [path] = paths.as_slice() {
        String::from_utf8(input::read_regular_file(path, MAX_CONFIG_BYTES)?)?
    } else {
        let mut remaining = MAX_CONFIG_BYTES;
        let mut value = Value::Object(serde_json::Map::new());
        for path in paths {
            let contents = String::from_utf8(input::read_regular_file(&path, remaining)?)?;
            remaining -= contents.len();
            let next = json::parse(&contents).map_err(|e| {
                format!(
                    "invalid JSON or duplicate member in {} at line {}, column {}",
                    path.display(),
                    e.line(),
                    e.column()
                )
            })?;
            merge(&mut value, next)?;
        }
        serde_json::to_string(&value)?
    };
    let (config, value) = Config::parse_document(&text)?;
    #[cfg(not(feature = "cli-api"))]
    if config.api_listener().is_some() {
        return Err("this executable was built without the cli-api feature".into());
    }
    Ok(Document {
        config,
        json: value,
        #[cfg(feature = "cli-api")]
        digest: Sha256::digest(text.as_bytes()).into(),
    })
}

const USAGE: &str = "Usage: hopium-core [--disable-color] [-D DIR] <check|format|run> [-c FILE] [-C DIR]\n       hopium-core version [--name]";
fn main() -> ExitCode {
    match command() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
fn command() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let mut op = "";
    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut working_directory = None;
    let mut no_color = false;
    let mut name_only = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(());
            }
            Some("--disable-color") => no_color = true,
            Some("--config" | "-c") => files.push(PathBuf::from(args.next().ok_or(USAGE)?)),
            Some("--config-directory" | "-C") => {
                directories.push(PathBuf::from(args.next().ok_or(USAGE)?));
            }
            Some("--directory" | "-D") => {
                working_directory = Some(PathBuf::from(args.next().ok_or(USAGE)?))
            }
            Some("--name" | "-n") => name_only = true,
            Some("--version" | "version") if op.is_empty() => op = "version",
            Some("check") if op.is_empty() => op = "check",
            Some("format") if op.is_empty() => op = "format",
            Some("run") if op.is_empty() => op = "run",
            _ => return Err(USAGE.into()),
        }
    }
    if op == "version" {
        if name_only {
            println!("{}", env!("CARGO_PKG_VERSION"));
        } else {
            println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        }
        return Ok(());
    } else if op.is_empty() || name_only {
        return Err(USAGE.into());
    }
    if let Some(directory) = working_directory.as_deref() {
        std::fs::create_dir_all(directory)?;
        std::env::set_current_dir(directory)?;
    }
    if files.is_empty() && directories.is_empty() {
        files.push(Path::new("config.json").into());
    }
    let document = read_plan(&files, &directories)?;
    match op {
        "check" => println!("configuration OK"),
        "format" => println!("{}", serde_json::to_string_pretty(&document.json)?),
        "run" => {
            let mut runtime = tokio::runtime::Builder::new_multi_thread();
            if document.json["optimisation"].as_str() != Some("server") {
                if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
                    let available = std::thread::available_parallelism().map_or(1, usize::from);
                    runtime.worker_threads(available.min(2));
                }
                // mio clears the entire completion buffer on each Windows
                // poll. Limit the batch, leaving pending events in the OS.
                #[cfg(windows)]
                runtime.max_io_events_per_tick(64);
            }
            let work = run(document, &files, &directories, no_color);
            #[cfg(windows)]
            let work = hopium_core::with_windows_upload_timer(work);
            runtime.enable_all().build()?.block_on(work)?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

async fn run(
    document: Document,
    files: &[PathBuf],
    directories: &[PathBuf],
    no_color: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(any(unix, feature = "cli-api")))]
    let _ = (files, directories);
    let cfg = document.config;
    let level = cfg
        .log_level()
        .parse::<tracing::level_filters::LevelFilter>()?;
    use tracing_subscriber::{Layer as _, prelude::*};
    let filter = tracing_subscriber::filter::Targets::new()
        .with_target("hopium_core", level)
        .with_target("hopium_hysteria2", level);
    let output = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let output = if no_color {
        output.with_ansi(false)
    } else {
        output
    };
    if cfg.log_timestamp() {
        tracing_subscriber::registry()
            .with(output.with_filter(filter))
            .init();
    } else {
        tracing_subscriber::registry()
            .with(output.without_time().with_filter(filter))
            .init();
    }
    #[cfg(feature = "cli-api")]
    let (engine, api) = {
        let source = (files.len() == 1 && directories.is_empty()).then(|| files[0].as_path());
        let api = control_api::Prepared::bind(&cfg, &document.json, source).await?;
        let control = control_api::initial_control(&document.json);
        let engine = Arc::new(Engine::start_controlled(cfg, control).await?);
        let api = api.map(|api| api.start(engine.clone(), document.digest));
        (engine, api)
    };
    #[cfg(not(feature = "cli-api"))]
    let engine = Engine::start(cfg).await?;
    drop(document.json);
    tracing::info!(
        listeners = engine.listeners().len(),
        workers = tokio::runtime::Handle::current().metrics().num_workers(),
        "proxy ready"
    );
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut hup = signal(SignalKind::hangup())?;
        let mut term = signal(SignalKind::terminate())?;
        let mut sample = tokio::time::interval(std::time::Duration::from_secs(30));
        sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=engine.wait_stopped()=>return Err("engine stopped unexpectedly".into()),
                _=term.recv()=>break,
                _=tokio::signal::ctrl_c()=>break,
                _=sample.tick(), if tracing::enabled!(tracing::Level::DEBUG) => {
                    let runtime = tokio::runtime::Handle::current().metrics();
                    tracing::debug!(
                        connections = engine.status().connections,
                        tasks = runtime.num_alive_tasks(),
                        global_queue = runtime.global_queue_depth(),
                        "runtime sample"
                    );
                }
                _=hup.recv()=>match read_plan(files, directories){
                    Err(e)=>eprintln!("reload rejected: {e}"),
                    Ok(next)=>{
                        #[cfg(feature = "cli-api")]
                        let result = if let Some(api) = &api {
                            api.reload(next).await
                        } else if next.config.api_listener().is_some() {
                            Ok(hopium_core::Apply::RestartRequired)
                        } else {
                            engine.apply(next.config).await
                        };
                        #[cfg(not(feature = "cli-api"))]
                        let result = engine.apply(next.config).await;
                        match result {
                            Ok(hopium_core::Apply::Applied(rev))=>tracing::info!(revision=rev,"configuration applied"),
                            Ok(hopium_core::Apply::RestartRequired)=>eprintln!("reload needs a restart; previous revision active"),
                            Err(_) if !engine.status().running => eprintln!("reload failed; engine stopped"),
                            Err(_)=>eprintln!("reload failed; previous revision active"),
                        }
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let mut interrupt = tokio::signal::windows::ctrl_c()?;
        let mut control_break = tokio::signal::windows::ctrl_break()?;
        tokio::select! {
            _ = engine.wait_stopped() => return Err("engine stopped unexpectedly".into()),
            _ = interrupt.recv() => {},
            _ = control_break.recv() => {},
        }
    }
    #[cfg(not(any(unix, windows)))]
    tokio::select! {_=engine.wait_stopped()=>return Err("engine stopped unexpectedly".into()),result=tokio::signal::ctrl_c()=>result?};
    engine.shutdown().await;
    #[cfg(feature = "cli-api")]
    if let Some(api) = api {
        api.stop().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_keeps_raw_single_file_digest_and_merges_directories_in_name_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.json");
        let raw = "  { \"inbounds\": [{\"type\":\"socks\", \"tag\":\"b\"}] }\n";
        std::fs::write(&path, raw).unwrap();
        let single = read_plan(std::slice::from_ref(&path), &[]).unwrap();
        assert_eq!(single.json["inbounds"][0]["tag"], "b");
        #[cfg(feature = "cli-api")]
        assert_eq!(single.digest[..], Sha256::digest(raw.as_bytes())[..]);
        let another = dir.path().join("a.json");
        std::fs::write(&another, r#"{"inbounds":[{"type":"http","tag":"a"}]}"#).unwrap();
        let directory = &[dir.path().to_owned()];
        let merged = read_plan(&[], directory).unwrap();
        assert_eq!(merged.json["inbounds"][0]["tag"], "a");
        assert_eq!(merged.json["inbounds"][1]["tag"], "b");
        #[cfg(feature = "cli-api")]
        assert_eq!(
            merged.digest[..],
            Sha256::digest(serde_json::to_vec(&merged.json).unwrap())[..]
        );
        std::fs::write(&path, r#"{"route":{"rules":[],"\u0072ules":[]}}"#).unwrap();
        assert!(read_plan(&[path], &[]).is_err());
        assert!(read_plan(&[], directory).is_err());
    }
}
