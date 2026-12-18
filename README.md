# Hopium-core

A proxy client and server for Linux and Windows, written in Rust.

Run Hopium-core from the command line or embed it in a Tokio application. Both use the same JSON configuration for listeners, DNS and routing.

[Quick start](#quick-start) · [JSON schema](doc/config.schema.json) · [Examples](examples/) · [Embedding](#embedding) · [Russian guide](doc/guide.md)

## Features

| Component | Capabilities |
| --- | --- |
| Tunnels | VLESS (REALITY, Vision, XUDP) and Hysteria2 (QUIC). Both carry TCP and UDP traffic. |
| Local proxy | SOCKS5, HTTP forwarding and CONNECT, with an option to share a single port. |
| TUN | Linux TUN and Windows Wintun with a built-in TCP/IP stack, automatic routes and route exclusions. |
| Routing | Match domains, IP prefixes, processes and GeoIP rule sets. Select an outbound manually or by latency. |
| DNS | System resolver, UDP, TCP, DNS over TLS, DNS over HTTPS and persistent IPv4 FakeIP mappings. |
| Control | Reload rules, switch outbounds and read traffic counters through Rust or the optional local gRPC API. |

## Quick start

Install rustup, a C/C++ toolchain and CMake. The repository pins [Rust 1.97.1](rust-toolchain.toml).

From the repository root, build the CLI and start the [local proxy](examples/local-proxy.json).

```sh
cargo build --release --locked --bin hopium-core
./target/release/hopium-core check -c examples/local-proxy.json
./target/release/hopium-core run -c examples/local-proxy.json
```

The example accepts HTTP and SOCKS5 on `127.0.0.1:1080` and connects directly to each destination. It leaves system routes unchanged and runs without administrator privileges.

In another terminal, send a request through the proxy.

```sh
curl --noproxy "" --proxy socks5h://127.0.0.1:1080 --head https://example.com/
```

Expect an HTTP status line and response headers. Press **Ctrl+C** in the first terminal to stop the proxy.

On Windows, use `target\release\hopium-core.exe` and `curl.exe`. Only TUN mode needs the separate Wintun DLL.

## Configuration

Define listeners in `inbounds` and connection methods in `outbounds`. Hopium-core evaluates `route.rules` in order. The `route.final` tag selects the fallback outbound.

The CLI reads `config.json` by default. Use `-c FILE` for a single file, `-C DIR` to merge JSON files in name order, or `-D DIR` to set the working directory for relative paths. On Unix, send `SIGHUP` to reload the configuration. Changes that require a restart leave the current configuration active.

The Hysteria2 [client](examples/client.json) and [server](examples/server.json) examples form a local tunnel over UDP port `18443`. Place `ca.pem` in the client's working directory and `server.pem` and `server.key` in the server's.

Cargo features select which protocols are available. The runtime profile defaults to `client` even in a server-only build. The server example explicitly selects `"optimisation": "server"`. Unless `TOKIO_WORKER_THREADS` is set, the CLI limits the client to two Tokio workers and uses Tokio's default worker count for the server. Restart the CLI to change the worker count.

> **Upgrading with persistent FakeIP?** Stop all instances first. If your previous build used a different filename, [move the database and its `.owner` file together](doc/dns.md) before restarting.

## Embedding

The [Rust example](examples/embed.rs) starts a listener on an available port and shuts it down on Ctrl+C. Run it with `cargo run --locked --example embed`.

For a checkout next to your application, add the dependency to your package and put both patches in the workspace root `Cargo.toml`.

```toml
[dependencies]
hopium-core = { path = "../Hopium-core", default-features = false, features = ["client"] }

[patch.crates-io]
htrio-quinn = { path = "../Hopium-core/vendor/htrio-quinn" }
shaped-rustls = { path = "../Hopium-core/vendor/shaped-rustls" }
```

Import `hopium_core::{Config, Engine}` in your application. The `client` feature enables TUN, process matching and FakeIP. Add `server` for inbound VLESS and Hysteria2. The default CLI build includes both features and `cli-api`.

## License

Hopium-core is available under the [MIT License](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE), at your option. See [third-party notices](doc/licenses.md) for individual components.
