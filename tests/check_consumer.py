"""Build and run an independent Rust consumer of this checkout using its locked graph."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
env = {**os.environ, "CARGO_TARGET_DIR": str(root / "target"), "CARGO_INCREMENTAL": "0"}
with tempfile.TemporaryDirectory() as work:
    directory = Path(work)
    (directory / "src").mkdir()
    (directory / "Cargo.toml").write_text("""
[workspace]
[package]
name = "example-network-consumer"
version = "0.0.0"
edition = "2024"
publish = false
[dependencies]
tokio = { version = "1", features = ["macros","rt"] }
hopium-core = { path = """ + json.dumps(str(root)) + """, default-features = false, features = ["client"] }
[patch.crates-io]
htrio-quinn = { path = """ + json.dumps(str(root / "vendor/htrio-quinn")) + """ }
htrio-quinn-proto = { path = """ + json.dumps(str(root / "vendor/htrio-quinn-proto")) + """ }
shaped-rustls = { path = """ + json.dumps(str(root / "vendor/shaped-rustls")) + """ }
[profile.dev]
incremental = false
debug = 0
""")
    (directory / "src/main.rs").write_text("""
use hopium_core::{Config,Control,Engine,Inbound,Mode};
#[tokio::main(flavor="current_thread")]
async fn main() {
    let c=Config::builder().inbound("proxy", Inbound::socks(([127,0,0,1],0))).build().unwrap();
    let engine=Engine::start_controlled(c,Control { mode: Some(Mode::Direct), ..Default::default() }).await.unwrap();
    assert_eq!(engine.status().mode,Mode::Direct);
    assert!(engine.listeners()[0].1.ip().is_loopback());
    assert!(engine.listeners()[0].1.port()>0);
    engine.shutdown().await;
}
""")
    # Keep dependency versions from the core graph; let Cargo replace the root package.
    shutil.copyfile(root / "Cargo.lock", directory / "Cargo.lock")
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--offline", "--format-version=1"], cwd=work, env=env,
    ))
    assert not any(p["name"].startswith("tonic") for p in metadata["packages"])
    names = {p["name"] for p in metadata["packages"]}
    assert {"tun-rs", "rusqlite", "hopium-netstack"} <= names
    assert names.isdisjoint({"netstack-smoltcp", "smoltcp", "jsonschema", "hopium-cli"})
    core = next(p for p in metadata["packages"] if p["name"] == "hopium-core")
    # xray-transport still brings in prost via xray-proxy. The engine
    # itself must not build the CLI protobuf services or their generator.
    direct = {d["name"] for d in core["dependencies"]}
    assert direct.isdisjoint({"prost", "tonic", "tonic-build", "jsonschema", "serde_path_to_error", "tracing-subscriber"})
    assert "cli-api" not in core["features"]
    assert all("bin" not in t["kind"] and "custom-build" not in t["kind"] for t in core["targets"])
    assert "hopium-reality-server" not in names
    hy = next(p for p in metadata["packages"] if p["name"] == "hopium-hysteria2")
    hy_node = next(n for n in metadata["resolve"]["nodes"] if n["id"] == hy["id"])
    assert "server" not in hy_node["features"]
    [quinn] = [p for p in metadata["packages"] if p["name"] == "htrio-quinn"]
    assert Path(quinn["manifest_path"]).resolve() == root / "vendor/htrio-quinn/Cargo.toml"
    assert quinn["id"] in hy_node["dependencies"]
    [tls] = [p for p in metadata["packages"] if p["name"] == "shaped-rustls"]
    assert Path(tls["manifest_path"]).resolve() == root / "vendor/shaped-rustls/Cargo.toml"
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    [proto] = [p for p in metadata["packages"] if p["name"] == "htrio-quinn-proto"]
    assert Path(proto["manifest_path"]).resolve() == root / "vendor/htrio-quinn-proto/Cargo.toml"
    assert proto["id"] in nodes[quinn["id"]]["dependencies"]
    assert proto["id"] in hy_node["dependencies"]
    [stack] = [p for p in metadata["packages"] if p["name"] == "hopium-netstack"]
    # The independent workspace must resolve the exact Git revision even
    # when a developer happens to have a sibling stack checkout.
    [dependency] = [d for d in core["dependencies"] if d["name"] == "hopium-netstack"]
    prefix = "git+https://github.com/SirTaiko/Hopium-netstack.git?rev="
    source = dependency["source"] or ""
    assert dependency.get("path") is None and source.startswith(prefix)
    assert stack["source"] == f"{source}#{source.removeprefix(prefix)}"
    assert stack["id"] in nodes[core["id"]]["dependencies"]
    assert "tokio" in nodes[stack["id"]]["features"]
    stack_deps = {d["name"] for d in stack["dependencies"] if d["kind"] is None}
    assert stack_deps.isdisjoint({"hopium-core", "hopium-hysteria2", "hopium-reality-server",
                                  "tun-rs", "netconfig-rs", "windows-sys", "libloading"})
    [transport] = [p for p in metadata["packages"] if p["name"] == "xray-transport"]
    assert tls["id"] in nodes[transport["id"]]["dependencies"]
    assert "hopium-reality-hrr" in nodes[tls["id"]]["features"]
    subprocess.run(["cargo", "run", "--release", "--offline", "--locked", "--quiet"], cwd=work, env=env, check=True)
    print("Independent path dependency: listener ready and shutdown passed")
