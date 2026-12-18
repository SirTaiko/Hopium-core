//! Wire checks against a separate CLI process, using a local HTTP/2 client.
#![cfg(feature = "cli-api")]

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, client::conn::http2::SendRequest, http::HeaderValue};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

#[derive(Clone, PartialEq, Message)]
struct Empty {}

#[derive(Clone, PartialEq, Message)]
struct Selection {
    #[prost(string, tag = "1")]
    group: String,
    #[prost(string, tag = "2")]
    member: String,
}

#[derive(Clone, PartialEq, Message)]
struct ModeStatus {
    #[prost(string, tag = "2")]
    mode: String,
}

#[derive(Clone, PartialEq, Message)]
struct ChangeMode {
    #[prost(string, tag = "3")]
    mode: String,
}

#[derive(Clone, PartialEq, Message)]
struct Apply {
    #[prost(bytes, tag = "1")]
    digest: Vec<u8>,
    #[prost(string, tag = "2")]
    outbound: String,
}

#[derive(Clone, PartialEq, Message)]
struct Revision {
    #[prost(bytes, tag = "1")]
    digest: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct Group {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(string, tag = "4")]
    selected: String,
}

#[derive(Clone, PartialEq, Message)]
struct Groups {
    #[prost(message, repeated, tag = "1")]
    groups: Vec<Group>,
}

#[derive(Clone, PartialEq, Message)]
struct Lookup {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    server: String,
}

#[derive(Clone, PartialEq, Message)]
struct Addresses {
    #[prost(string, repeated, tag = "1")]
    addresses: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
struct Traffic {
    #[prost(uint64, tag = "1")]
    proxy_upload: u64,
    #[prost(uint64, tag = "2")]
    proxy_download: u64,
    #[prost(uint64, tag = "3")]
    direct_upload: u64,
    #[prost(uint64, tag = "4")]
    direct_download: u64,
    #[prost(uint64, tag = "5")]
    interval_ns: u64,
}

struct Core(Child);
impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Rpc {
    client: SendRequest<Full<Bytes>>,
    port: u16,
}
impl Rpc {
    async fn connect(port: u16) -> Self {
        let socket = timeout(Duration::from_secs(8), async {
            loop {
                if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                    break stream;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("CLI API did not accept connections");
        let (client, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
                .await
                .unwrap();
        tokio::spawn(conn);
        Self { client, port }
    }

    async fn call<D: Message + Default>(
        &mut self,
        route: &str,
        authorization: &str,
        payload: impl Message,
        streaming: bool,
    ) -> Result<D, HeaderValue> {
        let mut bytes = vec![0];
        bytes.extend_from_slice(&(payload.encoded_len() as u32).to_be_bytes());
        payload.encode(&mut bytes).unwrap();
        let request = Request::post(format!("http://127.0.0.1:{}{route}", self.port))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("authorization", authorization)
            .body(Full::new(Bytes::from(bytes)))
            .unwrap();
        let response = timeout(Duration::from_secs(5), self.client.send_request(request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 200);
        if let Some(value) = response
            .headers()
            .get("grpc-status")
            .filter(|value| *value != "0")
        {
            return Err(value.clone());
        }
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(frame) = timeout(Duration::from_secs(5), body.frame()).await.unwrap() {
            let frame = frame.unwrap();
            if let Some(bytes) = frame.data_ref() {
                data.extend_from_slice(bytes);
                if streaming && data.len() >= 5 {
                    let size = u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize;
                    if data.len() >= size + 5 {
                        assert_eq!(data[0], 0);
                        return Ok(D::decode(&data[5..5 + size]).unwrap());
                    }
                }
            }
            if let Some(value) = frame
                .trailers_ref()
                .and_then(|trailers| trailers.get("grpc-status"))
                .filter(|value| *value != "0")
            {
                return Err(value.clone());
            }
        }
        assert!(data.len() >= 5 && data[0] == 0);
        assert_eq!(
            u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize,
            data.len() - 5
        );
        Ok(D::decode(&data[5..]).unwrap())
    }
}

async fn transfer(proxy: u16, origin: u16, data: &[u8]) {
    timeout(Duration::from_secs(5), async {
        let mut client = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
        connect.extend_from_slice(&origin.to_be_bytes());
        client.write_all(&connect).await.unwrap();
        let mut connected = [0; 10];
        client.read_exact(&mut connected).await.unwrap();
        assert_eq!(&connected[..4], &[5, 0, 0, 1]);
        client.write_all(data).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, data);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn desktop_api_authenticates_and_applies_mode_and_staged_revision() {
    let operator = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = operator.local_addr().unwrap().port();
    let proxy_port = proxy.local_addr().unwrap().port();
    let peer_port = peer.local_addr().unwrap().port();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    tokio::spawn(async move {
        for _ in 0..2 {
            let (mut client, _) = origin.accept().await.unwrap();
            let mut data = Vec::new();
            client.read_to_end(&mut data).await.unwrap();
            client.write_all(&data).await.unwrap();
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let config_file = temp.path().join("config.json");
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let correct = format!("Bearer {secret}");
    let mut config = json!({
        "$schema": "https://example.test/config.schema.json",
        "services": [{"type":"api","tag":"hopium-api","listen":"127.0.0.1","listen_port":port,"secret":secret,"dashboard":false}],
        "dns": {"servers":[{"type":"local","tag":"physical"}],"strategy":"ipv6_only"},
        "inbounds":[
            {"type":"socks","tag":"app","listen":"127.0.0.1","listen_port":proxy_port},
            {"type":"socks","tag":"peer","listen":"127.0.0.1","listen_port":peer_port}
        ],
        "outbounds":[
            {"type":"direct","tag":"direct"},
            {"type":"socks","tag":"other","server":"127.0.0.1","server_port":peer_port,"network":"tcp"},
            {"type":"selector","tag":"vpn-select","default":"other","outbounds":["direct","other"]}
        ],
        "route":{"final":"vpn-select","rules":[{"inbound":"peer","outbound":"direct"}]}
    });
    let base = serde_json::to_vec_pretty(&config).unwrap();
    let base_digest = Sha256::digest(&base).to_vec();
    std::fs::write(&config_file, base).unwrap();
    drop((operator, proxy, peer));
    let bin = std::env::var_os("HOPIUM_CORE_BIN")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_hopium-core").into());
    let _core = Core(
        Command::new(bin)
            .args(["--disable-color", "run", "-c"])
            .arg(&config_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut rpc = Rpc::connect(port).await;
    let mode_path = "/daemon.StartedService/GetClashModeStatus";
    let mode = rpc
        .call::<ModeStatus>(mode_path, "Bearer wrong", Empty {}, false)
        .await
        .unwrap_err();
    assert_eq!(mode, "16");
    let mode: ModeStatus = rpc
        .call(mode_path, &correct, Empty {}, false)
        .await
        .unwrap();
    assert_eq!(mode.mode, "Direct");
    let groups_path = "/daemon.StartedService/SubscribeGroups";
    let groups: Groups = rpc
        .call(groups_path, &correct, Empty {}, true)
        .await
        .unwrap();
    assert_eq!(groups.groups[0].selected, "direct");
    let status_path = "/daemon.RuntimeConfig/Status";
    let revision: Revision = rpc
        .call(status_path, &correct, Empty {}, false)
        .await
        .unwrap();
    assert_eq!(revision.digest, base_digest);

    let direct = b"direct loopback data";
    transfer(proxy_port, origin_port, direct).await;
    let _: Empty = rpc
        .call(
            "/daemon.StartedService/SelectOutbound",
            &correct,
            Selection {
                group: "vpn-select".into(),
                member: "other".into(),
            },
            false,
        )
        .await
        .unwrap();
    let _: Empty = rpc
        .call(
            "/daemon.StartedService/SetClashMode",
            &correct,
            ChangeMode {
                mode: "Rule".into(),
            },
            false,
        )
        .await
        .unwrap();
    let _: Empty = rpc
        .call(
            "/daemon.StartedService/CloseAllConnections",
            &correct,
            Empty {},
            false,
        )
        .await
        .unwrap();
    let mode: ModeStatus = rpc
        .call(mode_path, &correct, Empty {}, false)
        .await
        .unwrap();
    assert_eq!(mode.mode, "Rule");
    let groups: Groups = rpc
        .call(groups_path, &correct, Empty {}, true)
        .await
        .unwrap();
    assert_eq!(groups.groups[0].selected, "other");
    let proxied = b"proxied loopback data in both directions";
    transfer(proxy_port, origin_port, proxied).await;

    config["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({"domain":"example.test","outbound":"direct"}));
    let staged = serde_json::to_vec_pretty(&config).unwrap();
    let staged_digest = Sha256::digest(&staged).to_vec();
    let pending = temp.path().join("config.json.pending");
    std::fs::write(&pending, staged).unwrap();
    let apply_path = "/daemon.RuntimeConfig/Apply";
    let mut wrong = staged_digest.clone();
    wrong[0] ^= 0xff;
    let bad = rpc
        .call::<Empty>(
            apply_path,
            &correct,
            Apply {
                digest: wrong,
                outbound: "direct".into(),
            },
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(bad, "9");
    let revision: Revision = rpc
        .call(status_path, &correct, Empty {}, false)
        .await
        .unwrap();
    assert_eq!(revision.digest, base_digest);
    let apply = Apply {
        digest: staged_digest.clone(),
        outbound: "direct".into(),
    };
    let _: Empty = rpc
        .call(apply_path, &correct, apply.clone(), false)
        .await
        .unwrap();
    let observed: Revision = rpc
        .call(status_path, &correct, Empty {}, false)
        .await
        .unwrap();
    assert_eq!(observed.digest, staged_digest);
    let groups: Groups = rpc
        .call(groups_path, &correct, Empty {}, true)
        .await
        .unwrap();
    assert_eq!(groups.groups[0].selected, "direct");
    std::fs::remove_file(pending).unwrap();
    let _: Empty = rpc.call(apply_path, &correct, apply, false).await.unwrap();
    let addresses: Addresses = rpc
        .call(
            "/daemon.DNSLookup/LookupIPv4",
            &correct,
            Lookup {
                name: "localhost".into(),
                server: "physical".into(),
            },
            false,
        )
        .await
        .unwrap();
    assert!(addresses.addresses.iter().any(|ip| ip == "127.0.0.1"));
    let sample: Traffic = rpc
        .call("/daemon.RouteTraffic/Subscribe", &correct, Empty {}, true)
        .await
        .unwrap();
    assert_eq!(sample.proxy_upload, proxied.len() as u64);
    assert_eq!(sample.proxy_download, proxied.len() as u64);
    // Both proxy paths share the CLI, so the peer's independent Direct leg is
    // also counted. Connections have already closed when we subscribe.
    assert_eq!(sample.direct_upload, (direct.len() + proxied.len()) as u64);
    assert_eq!(
        sample.direct_download,
        (direct.len() + proxied.len()) as u64
    );
    assert_eq!(sample.interval_ns, 0);
}
