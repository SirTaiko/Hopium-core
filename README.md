# Hopium-core

An embeddable Rust proxy engine for Linux and Windows. Construct listeners, outbounds, DNS servers and routing rules with Rust types. Your application owns the Tokio runtime, logging and shutdown.

The command-line program, JSON reader, schema, file examples and local gRPC service live in [Hopium-CLI](https://github.com/SirTaiko/Hopium-CLI). Existing configuration files belong there.

[Embedding guide in Russian](doc/guide.md) · [Examples](examples/) · [Architecture](doc/architecture.md) · [Network policy](doc/network-policy.md)

## Add the crate

Cargo fetches [Hopium-netstack](https://github.com/SirTaiko/Hopium-netstack/tree/76b9643da36bd409b88519ce890d0972d6176d1e) directly from GitHub at the revision pinned in [Cargo.toml](Cargo.toml). No separate stack checkout is required. The `tun` feature compiles the stack with its Tokio adapter. Server-only builds leave the stack out of the binary.

Use the [pinned Rust toolchain](rust-toolchain.toml), a C/C++ toolchain and CMake. This checkout uses local patches for three transitive dependencies. Put the patches in the **consuming workspace root**. The following example assumes the application and `Hopium-core` are sibling directories.

```toml
[dependencies]
hopium-core = { path = "../Hopium-core" }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }

[patch.crates-io]
htrio-quinn = { path = "../Hopium-core/vendor/htrio-quinn" }
htrio-quinn-proto = { path = "../Hopium-core/vendor/htrio-quinn-proto" }
shaped-rustls = { path = "../Hopium-core/vendor/shaped-rustls" }
```

A matching Hopium-CLI checkout with all three patches builds directly with
`cargo build --release --locked` from its own root. Run
`python3 tests/check_quinn_proto.py` there to check both dependency edges.

Use adjacent `Hopium-CLI/` and `Hopium-core/` directories from the same
revision set. This version requires local htrio-quinn 0.11.21 and
htrio-quinn-proto 0.11.28. Older 0.11.19/0.11.26 CLI lockfiles need a
matching update. The historical single-package path override is insufficient.
Rust 1.101.0 is selected by rustup. The package minimum remains 1.97.1.

## Start a proxy

```rust
use hopium_core::{Config, Engine, Inbound};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::builder()
        .inbound("local", Inbound::mixed(([127, 0, 0, 1], 0)))
        .build()?;
    let engine = Engine::start(config).await?;
    println!("HTTP and SOCKS5 on {}", engine.listeners()[0].1);
    let signal = tokio::signal::ctrl_c().await;
    engine.shutdown().await;
    signal?;
    Ok(())
}
```

Run the [complete example](examples/embed.rs) with `cargo run --locked --example embed`. Port zero asks the OS for a free port. With no outbounds configured, traffic goes directly to its destination. This example leaves system routes unchanged.

## Configure and control

- `Config::builder()` returns editable [Rust options](src/options.rs). `build()` checks the graph and prepares local resources. `build_at(dir)` resolves relative PEM, cache and rule-set paths against a specific directory.
- `Engine::start` binds listeners. Use `start_controlled` to set the initial mode and selector choices. `Engine::start_with_tun` accepts a device managed by the host.
- `Engine::apply_revision` checks the expected revision. `Apply::RestartRequired` leaves the active configuration in place. See the [reload example](examples/reload.rs).
- `Engine::subscribe`, `connections` and `route_traffic` expose state and counters. Call `shutdown().await` to release resources.

## Features

| Cargo feature | Capabilities |
| --- | --- |
| Always available | SOCKS5, HTTP, mixed listeners, Direct, Block, SOCKS5, VLESS and Hysteria2 outbounds, selectors, URL tests, DNS and routing |
| `client` | `tun`, `process` and `fakeip` |
| `tun` | TUN and Wintun device integration with [hopium-netstack](doc/native-stack.md) |
| `server` | `vless-inbound` and `hysteria2-inbound` |
| `hysteria2-client-pool` | Allows lazy TCP expansion on eligible client routes. Override per route with `Config::with_hysteria2_tcp_pool` |
| `hysteria2-pooled-loopback` | Enables [local bulk batching](doc/hysteria2.md) on Linux when one client route already permits multiple sessions. Override with `Config::with_hysteria2_pooled_loopback` |
| `hysteria2-datagram-probe` | Experimental [Linux DATAGRAM admission](doc/hysteria2.md) during a periodic BBR RTT probe on short paths |
| `hysteria2-network-upload` | Opt-in [Linux scheduling for concurrent uploads](doc/hysteria2.md) from network TCP listeners. Does not enable session pooling |

Defaults enable `client` and `server`. To select one role, use `default-features = false, features = ["client"]` or `features = ["server"]` with defaults disabled. Choose a runtime profile separately with `Optimisation::Client` (default) or `Optimisation::Server`. Windows TUN requires Wintun.

> For an existing persistent FakeIP store, [move the database and its owner file together](doc/dns.md) before switching builds.

These Hysteria2 options are off by default. On Linux an embedding application can also supply a separate Tokio handle for long Vision TCP transfers with `Config::with_vision_relay_runtime`. See the [duplex measurements and runtime example](doc/duplex-latency.md) for the conditions and trade-offs.

The [Hysteria2 duplex study](doc/hy2-duplex-cause.md) (in Russian) explains how shared send credit and ACK processing affect simultaneous uploads and downloads.

## Verify

```sh
cargo build --locked --lib
cargo test --locked --workspace
cargo tree --locked -i hopium-netstack
cargo doc --locked --no-deps -p hopium-core
python3 tests/check_consumer.py
```

The consumer test uses an independent Cargo workspace and a local listener. It requires the locked dependencies in the Cargo cache.

## License

Available under the [MIT License](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE). See [third-party notices](doc/licenses.md).
