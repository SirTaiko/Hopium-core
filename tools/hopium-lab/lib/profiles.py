"""Ephemeral two-role fixtures. Adapted from the earlier eight-group Linux lab."""

import base64
import datetime as dt
import ipaddress
import json
import os
import re
import secrets
import subprocess
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
PAIRS = {
    "hy2": ["hopium-core", "hysteria", "sing-box"],
    "vless": ["hopium-core", "xray", "sing-box"],
}
ENTRY, COVER, TARGET, SOCKS, IPERF = 32471, 32472, 32473, 35000, 32479
FLOW = "xtls-rprx-vision"
TARGET_NET = "198.18.0.0/20"
VETH = "198.18.250.1"
ORIGIN = "198.18.250.2"
SERVER = "127.0.0.1"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def save(p, data):
    if not isinstance(data, bytes):
        data = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def read(p):
    return json.loads(Path(p).read_bytes())


def b64(v):
    return base64.urlsafe_b64encode(v).decode().rstrip("=")


def addr(i):
    return f"198.18.{1 + i // 125}.{1 + i % 125}"


def group(i):
    return i // 125


def tun_group(i):
    return (i % 125) // 63


def tname(prefix, g, k):
    return f"ht{prefix}{g}{k}"


def tsubnet(g, k):
    return f"198.18.{g + 1}.{k * 64}/26"


def tunaddr(g, k):
    return f"198.18.{208 + k}.{4 * g + 1}"


def proxy_port(i):
    return SOCKS + i


def identity():
    now = dt.datetime.now(dt.timezone.utc)

    def create(name, ca=None):
        k = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        csr = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca[0].subject if ca else subject)
            .public_key(k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=not ca, path_length=None), critical=True)
        )
        if ca:
            csr = csr.add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName("localhost"), x509.DNSName("origin.test")]
                ),
                False,
            ).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        return csr.sign(ca[1] if ca else k, hashes.SHA256()), k

    ca = create("Ephemeral test root")
    cert, key = create("localhost", ca)
    reality = x25519.X25519PrivateKey.generate()
    return dict(
        ca=ca[0].public_bytes(ser.Encoding.PEM),
        crt=cert.public_bytes(ser.Encoding.PEM),
        key=key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()),
        pub=b64(reality.public_key().public_bytes_raw()),
        priv=b64(reality.private_bytes_raw()),
        short=secrets.token_hex(8),
        accounts=[(f"u{i:04}", secrets.token_hex(20), str(uuid.uuid4())) for i in range(1000)],
    )


def check_point(p):
    n = p["n"]
    mode = p["path"]
    hy = p["proto"] == "hy2"
    require(isinstance(n, int) and 1 <= n <= 1000, "unsupported profile count")
    require(mode in ("tun", "socks", "direct", "origin"), "path")
    if mode in ("direct", "origin"):
        return
    require(p["server"] in PAIRS.get(p["proto"], []), "unsupported pair")
    if p.get("rotate"):
        require(
            hy
            and mode == "socks"
            and n == 1000
            and p["server"] == "hopium-core"
            and p["limit"] in (1024, 2048),
            "rotation layout",
        )
    elif hy and p["server"] == "hopium-core":
        require(n <= p["limit"] <= 65535, "insufficient peer limit")
    require(
        n <= 1024 and n * (2 if p["dir"] == "both" else 1) + 16 <= 2048 and n * 2 + 16 <= 4096,
        "target exceeds engine limits",
    )
    require(p.get("mtu", 1500) in (1500, 8910), "MTU")
    require(
        len({ENTRY, COVER, TARGET, IPERF, *range(SOCKS, SOCKS + n + 200)}) == 4 + n + 200
        and SOCKS + n + 200 < 65536,
        "port collision",
    )


def make(root, p, keys, host, prefix, local_origin=False):
    check_point(p)
    require(re.fullmatch("[a-f0-9]{6}", prefix), "run prefix")
    require(ipaddress.ip_address(host).version == 4, "IPv4 transport")
    a = root / "A"
    b = root / "B"
    for x in (a, b):
        x.mkdir(parents=True, mode=0o700, exist_ok=False)
    save(a / "ca.pem", keys["ca"])
    save(b / "server.pem", keys["crt"])
    save(b / "server.key", keys["key"])
    save(b / "ca.pem", keys["ca"])
    if p["path"] in ("direct", "origin"):
        return
    hy = p["proto"] == "hy2"
    proto = "hysteria2" if hy else "vless"
    n = p["n"]
    srv = p["server"]
    creds = keys["accounts"][:n]
    require(
        len({u for u, _, _ in creds})
        == len({pw for _, pw, _ in creds})
        == len({uid for _, _, uid in creds})
        == n,
        "unique identities",
    )
    users = [
        dict(name=u, password=u + ":" + pw) if hy else dict(name=u, uuid=uid, flow=FLOW)
        for u, pw, uid in creds
    ]
    dst = "127.0.0.1/32" if local_origin else TARGET_NET
    ib = dict(type=proto, tag="tunnel", listen=host, listen_port=ENTRY, users=users)
    if hy:
        ib["tls"] = dict(enabled=True, certificate_path="server.pem", key_path="server.key")
        ib["bbr_profile"] = "standard"
    else:
        ib["tls"] = dict(
            enabled=True,
            server_name="localhost",
            reality=dict(
                enabled=True,
                private_key=keys["priv"],
                short_id=[keys["short"]],
                handshake=dict(server="127.0.0.1", server_port=COVER),
            ),
        )
    allow = dict(ip_cidr=[dst], port=TARGET, network="tcp", action="route", outbound="target")
    direct = dict(type="direct", tag="target")
    if srv == "hopium-core":
        if hy:
            ib["quic_peer_limit"] = p["limit"]
        server = dict(
            optimisation="server",
            log={"level": "info" if hy else "debug"},
            inbounds=[ib],
            outbounds=[direct, dict(type="block", tag="deny")],
            route={"rules": [allow], "final": "deny"},
        )
    elif srv == "sing-box":
        server = dict(
            log={"level": "warn"},
            inbounds=[ib],
            outbounds=[direct],
            route=dict(rules=[allow, dict(action="reject")]),
        )
    elif srv == "hysteria":
        server = dict(
            listen=f"{host}:{ENTRY}",
            tls=dict(cert="server.pem", key="server.key"),
            auth=dict(type="userpass", userpass={u: pw for u, pw, _ in creds}),
            congestion=dict(type="bbr", bbrProfile="standard"),
            disableUDP=True,
            acl={"inline": [f"direct({dst},tcp/{TARGET})", "reject(all)"]},
        )
    else:
        server = dict(
            log={"loglevel": "warning"},
            inbounds=[
                dict(
                    listen=host,
                    port=ENTRY,
                    protocol="vless",
                    settings=dict(
                        clients=[dict(id=z["uuid"], flow=FLOW) for z in users], decryption="none"
                    ),
                    streamSettings=dict(
                        network="tcp",
                        security="reality",
                        realitySettings=dict(
                            target=f"127.0.0.1:{COVER}",
                            serverNames=["localhost"],
                            privateKey=keys["priv"],
                            shortIds=[keys["short"]],
                        ),
                    ),
                )
            ],
            outbounds=[
                dict(tag="deny", protocol="blackhole"),
                dict(tag="target", protocol="freedom"),
            ],
            routing=dict(
                rules=[
                    dict(
                        type="field",
                        ip=[dst],
                        port=str(TARGET),
                        network="tcp",
                        outboundTag="target",
                    )
                ]
            ),
        )
    save(b / "server.json", server)

    def batch(group_id, ids, extra=False):
        tun = p["path"] == "tun"
        ins = []
        outs = []
        rules = []
        if tun:
            for k in sorted({tun_group(i) for i in ids}):
                ins.append(
                    dict(
                        type="tun",
                        tag=f"t{group_id}-{k}",
                        interface_name=tname(prefix, group_id, k),
                        address=[tunaddr(group_id, k) + "/30"],
                        mtu=1500,
                        auto_route=False,
                    )
                )
        for i in ids:
            j = i if i < 1000 else i % 100
            name = f"o{i}"
            tag = f"t{group_id}-{tun_group(j)}" if tun else f"i{i}"
            if not tun:
                ins.append(
                    dict(type="socks", tag=tag, listen="127.0.0.1", listen_port=proxy_port(i))
                )
            ob = dict(type=proto, tag=name, server=host, server_port=ENTRY)
            if hy:
                ob.update(
                    password=users[j]["password"],
                    bbr_profile="standard",
                    tls=dict(enabled=True, server_name="localhost", certificate_path="ca.pem"),
                )
            else:
                ob.update(
                    uuid=users[j]["uuid"],
                    flow=FLOW,
                    packet_encoding="xudp",
                    tls=dict(
                        enabled=True,
                        server_name="localhost",
                        utls=dict(enabled=True, fingerprint="chrome"),
                        reality=dict(enabled=True, public_key=keys["pub"], short_id=keys["short"]),
                    ),
                )
            outs.append(ob)
            dest = "127.0.0.1" if local_origin else addr(j)
            rules.append(
                dict(
                    inbound=tag,
                    ip_cidr=dest + "/32",
                    port=TARGET,
                    network="tcp",
                    action="route",
                    outbound=name,
                )
            )
        cfg = dict(
            optimisation="client",
            log={"level": "info" if hy else "debug"},
            inbounds=ins,
            outbounds=outs + [dict(type="block", tag="deny")],
            route={"rules": rules, "final": "deny"},
        )
        require(
            len(ins) <= 128 and len({r["outbound"] for r in rules}) == len(ids), "batch mapping"
        )
        require(len(outs) + 1 <= 1024 and len(rules) <= 4096, "outbound or rule count")
        save(a / (extra if extra else f"client-{group_id}.json"), cfg)

    for g, start in enumerate(range(0, n, 125)):
        batch(g, range(start, min(start + 125, n)))
    if p.get("rotate"):
        batch(8, range(1000, 1100), "extra.json")
        batch(9, range(1100, 1200), "retry.json")
    validate_layout(root, p, host, prefix, local_origin)


def validate_layout(root, p, host, prefix, local_origin=False):
    a = root / "A"
    b = root / "B"
    srv = p["server"]
    hy = p["proto"] == "hy2"
    n = p["n"]
    for f in root.glob("*/*.json"):
        require(
            f.stat().st_size <= 4 * 1024 * 1024 and f.stat().st_mode & 0o077 == 0,
            "bad size or permissions",
        )
    for f in (a / "ca.pem", b / "server.pem", b / "server.key"):
        require(
            f.is_file() and not f.is_symlink() and f.stat().st_mode & 0o077 == 0,
            "missing or public TLS file",
        )
    server = read(b / "server.json")
    if srv == "hysteria":
        require(
            server["tls"] == dict(cert="server.pem", key="server.key")
            and server["auth"]["type"] == "userpass",
            "official TLS/userpass",
        )
        require(
            server["congestion"] == dict(type="bbr", bbrProfile="standard")
            and server["disableUDP"],
            "official HY2 mode",
        )
        require(server["acl"]["inline"][-1] == "reject(all)", "official destination policy")
        require(server["listen"] == f"{host}:{ENTRY}", "server endpoint")
        auth = {f"{u}:{pw}" for u, pw in server["auth"]["userpass"].items()}
    else:
        ib = server["inbounds"][0]
        require(
            ib["listen"] == host and ib.get("listen_port", ib.get("port")) == ENTRY,
            "server endpoint",
        )
        if not hy:
            if srv == "xray":
                x = ib["streamSettings"]["realitySettings"]
                require(
                    x["target"] == f"127.0.0.1:{COVER}" and x["serverNames"] == ["localhost"],
                    "REALITY destination",
                )
                private = x["privateKey"]
                short = x["shortIds"][0]
                clients = ib["settings"]["clients"]
            else:
                x = ib["tls"]["reality"]
                require(
                    x["handshake"] == dict(server="127.0.0.1", server_port=COVER),
                    "REALITY destination",
                )
                private = x["private_key"]
                short = x["short_id"][0]
                clients = ib["users"]
            require(all(v["flow"] == FLOW for v in clients), "server flow")
            public = b64(
                x25519.X25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(private + "="))
                .public_key()
                .public_bytes_raw()
            )
        else:
            require(
                ib["tls"]["certificate_path"] == "server.pem"
                and ib["tls"]["key_path"] == "server.key",
                "server TLS files",
            )
        if srv == "xray":
            auth = {c["id"] for c in ib["settings"]["clients"]}
        else:
            auth = {c["password" if hy else "uuid"] for c in ib["users"]}
    require(len(auth) == n, "server account count")
    if srv == "hopium-core":
        require(
            server["optimisation"] == "server" and (not hy or ib["quic_peer_limit"] == p["limit"]),
            "server profile",
        )
    seen = set()
    ports = set()
    targets = set()
    tags = set()
    ifs = set()
    account_map = {}
    for f in sorted(a.glob("*.json")):
        c = read(f)
        extra = f.name in ("extra.json", "retry.json")
        ins = {x["tag"]: x for x in c["inbounds"]}
        obs = {o["tag"]: o for o in c["outbounds"]}
        require(
            c["optimisation"] == "client"
            and len(ins) == len(c["inbounds"]) <= 128
            and len(obs) == len(c["outbounds"]),
            "tags",
        )
        for r in c["route"]["rules"]:
            name = r["outbound"]
            i = int(name[1:])
            j = i if i < 1000 else i % 100
            require(i not in tags and (i >= 1000) == extra, "route duplicate")
            tags.add(i)
            ob = obs[name]
            identity = ob["password" if hy else "uuid"]
            require(
                identity in auth and ob["server"] == host and ob["server_port"] == ENTRY,
                "wrong account or port",
            )
            require(not {"up_mbps", "down_mbps"}.intersection(ob), "unexpected bandwidth hint")
            if hy:
                require(
                    ob["tls"]
                    == dict(enabled=True, server_name="localhost", certificate_path="ca.pem")
                    and ob["bbr_profile"] == "standard",
                    "client TLS files or BBR",
                )
            else:
                require(
                    ob["tls"]["reality"] == dict(enabled=True, public_key=public, short_id=short)
                    and ob["flow"] == FLOW,
                    "REALITY key or flow mismatch",
                )
            if not extra:
                require(identity not in seen, "shared account")
                seen.add(identity)
                account_map[j] = identity
            else:
                require(identity == account_map[j], "unexpected reused account")
            inbound = ins[r["inbound"]]
            dest = "127.0.0.1" if local_origin else addr(j)
            require(
                r["ip_cidr"] == dest + "/32"
                and r["port"] == TARGET
                and c["route"]["final"] == "deny",
                "route target",
            )
            targets.add(dest)
            if p["path"] == "socks":
                require(
                    inbound["listen_port"] == proxy_port(i) and inbound["listen"] == "127.0.0.1",
                    "SOCKS binding",
                )
                ports.add(inbound["listen_port"])
            else:
                require(
                    inbound["interface_name"] == tname(prefix, group(j), tun_group(j))
                    and inbound["mtu"] == 1500
                    and not inbound["auto_route"],
                    "TUN binding",
                )
                require(
                    ipaddress.ip_address(dest)
                    in ipaddress.ip_network(tsubnet(group(j), tun_group(j))),
                    "TUN route",
                )
                ifs.add(inbound["interface_name"])
    total = n + (200 if p.get("rotate") else 0)
    require(
        len(seen) == n and tags == set(range(total)) and len(targets) == (1 if local_origin else n),
        "incomplete mapping",
    )
    if p["path"] == "socks":
        require(len(ports) == total, "duplicate port")
    elif n == 1000:
        require(len(ifs) == 16, "missing TUN")


def cmd(name, config, check=False):
    prog = str(BIN / name)
    if name == "hysteria":
        if check:
            return None
        return [prog, "server", "--disable-update-check", "-c", config]
    if name == "xray":
        return [prog, "run"] + (["-test"] if check else []) + ["-config", config]
    return [prog, "check" if check else "run", "-c", config] + (
        ["--disable-color"] if name == "hopium-core" else []
    )


def validate_cli(root, p):
    result = []
    for f in sorted(root.glob("*/*.json")):
        name = p["server"] if f.parent.name == "B" else "hopium-core"
        c = cmd(name, f.name, True)
        if c:
            r = subprocess.run(
                c, cwd=f.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=12
            )
            if r.returncode:
                # Do not echo configuration data.
                msg = re.findall(
                    rb'\$/[a-zA-Z0-9_/]+|unknown field "[A-Za-z0-9_]+"|unsupported [a-zA-Z0-9_-]+',
                    r.stdout,
                )
                raise ValueError(f"{name} {f.name} invalid: " + str(msg[:4]))
        result.append((name, f.name, "cli" if c else "static"))
    return result
