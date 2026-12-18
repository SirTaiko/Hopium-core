"""Run under sudo unshare --net. Refuses a namespace with existing network interfaces."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor


def wait_for(predicate):
    for _ in range(150):
        if predicate():
            return
        time.sleep(0.03)
    raise RuntimeError("local service did not become ready")


@contextlib.contextmanager
def run(binary, directory, name, config):
    path = directory / (name + ".json")
    path.write_text(json.dumps(config))
    with subprocess.Popen([binary, "run", "-c", path]) as p:
        try:
            yield p, path
        finally:
            p.terminate()
            p.wait(timeout=10)


def echo(sock, udp):
    while True:
        if udp:
            data, peer = sock.recvfrom(65535)
            sock.sendto(data, peer)
        else:
            c, _ = sock.accept()
            threading.Thread(target=echo_stream, args=(c,), daemon=True).start()


def echo_stream(c):
    with c:
        while data := c.recv(16384):
            c.sendall(data)


def check_port_reuse(port):
    """Reopen identical local TCP tuples after real Linux active closes."""
    start = time.monotonic()

    def wait_until(seconds):
        time.sleep(max(0, start + seconds - time.monotonic()))

    def exchange(local_port, hold, reopen, direct=False):
        source, target = ("127.0.0.1", "127.0.0.1") if direct else ("192.0.2.1", "198.51.100.40")
        for attempt in range(2):
            with socket.socket() as app:
                app.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                app.settimeout(8)
                app.bind((source, local_port))
                app.connect((target, port))
                for t in (range(0, hold, 15) if not attempt else [reopen]):
                    wait_until(t)
                    marker = bytes([t])
                    app.sendall(marker)
                    assert app.recv(1) == marker
                if not attempt:
                    wait_until(hold)
                # The application closes first. The echo service waits for
                # EOF, so the stack on the TUN side closes passively.
                app.shutdown(socket.SHUT_WR)
                assert app.recv(1) == b""
            if not attempt:
                wait_until(reopen)

    # Leave over a minute between close and reuse in every case. The last
    # two have a long first transfer and a new ISN unlike the old FIN.
    cases = [(31870, 73, 152, True), (31871, 10, 152), (31872, 17, 100),
             (31873, 73, 152), (31874, 74, 153)]
    with ThreadPoolExecutor(max_workers=len(cases)) as pool:
        jobs = [pool.submit(exchange, *case) for case in cases]
        for job in jobs:
            job.result(timeout=175)
    print("TCP port reuse passed for all five pairs")


def check_upload_only():
    # The origin sends its first reply only after more than one idle window.
    # Losing the forwarding association mid-upload changes its source endpoint.
    with socket.socket(type=socket.SOCK_DGRAM) as origin, socket.socket(type=socket.SOCK_DGRAM) as app:
        origin.bind(("127.0.0.1", 0))
        origin.settimeout(4)
        app.settimeout(4)
        app.connect(("198.51.100.40", origin.getsockname()[1]))
        start = time.monotonic()
        first_peer = None
        for seq in range(72):
            time.sleep(max(0, start + seq - time.monotonic()))
            payload = bytes([seq])
            app.send(payload)
            received, peer = origin.recvfrom(1024)
            assert received == payload
            if first_peer is None:
                first_peer = peer
            assert peer == first_peer, (seq, "TUN association replaced during active upload")
        origin.sendto(b"complete", first_peer)
        assert app.recv(128) == b"complete"
    print("72 upload-only UDP packets retained one source endpoint through TUN")


def check_backpressure(port):
    """Force both directions through multiple window and ring wraparounds."""
    def exchange(address):
        body = os.urandom(4 * 1024 * 1024 + 19)
        with socket.create_connection((address, port), timeout=15) as app:
            app.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)

            def send():
                app.sendall(body)
                app.shutdown(socket.SHUT_WR)

            with ThreadPoolExecutor(max_workers=1) as writer:
                work = writer.submit(send)
                # The echo cannot fit in the advertised window. Let it fill
                # before reading, and require a clean EOF after the last byte.
                time.sleep(0.25)
                with app.makefile("rb") as reader:
                    assert reader.read(len(body) + 1) == body
                work.result()

    with ThreadPoolExecutor(max_workers=2) as workers:
        jobs = [workers.submit(exchange, ip) for ip in ("198.51.100.40", "2001:db8:2::10")]
        for job in jobs:
            job.result()
    print("Both TCP streams survived a paused reader, wraparound and half-close")


def check_live_mtu(proc, path, config, port, index, initial):
    def current_mtu():
        info = subprocess.check_output(["ip", "-json", "link", "show", "dev", "coretest0"])
        return json.loads(info)[0]["mtu"]

    # Hold both flows open across a decrease and an increase.
    with contextlib.ExitStack() as stack:
        streams = []
        for address in ("198.51.100.40", "2001:db8:2::10"):
            s = stack.enter_context(socket.create_connection((address, port), timeout=5))
            streams.append((s, stack.enter_context(s.makefile("rb"))))
        alternate = 1400 if initial == 1500 else 1500
        for mtu in (initial, alternate, initial):
            if config["inbounds"][0]["mtu"] != mtu:
                config["inbounds"][0]["mtu"] = mtu
                path.write_text(json.dumps(config))
                proc.send_signal(signal.SIGHUP)
                wait_for(lambda: current_mtu() == mtu)
                assert socket.if_nametoindex("coretest0") == index
            for s, reader in streams:
                data = os.urandom(96 * 1024 + 19)
                s.sendall(data)
                assert reader.read(len(data)) == data
    print("IPv4/IPv6 TCP survived live TUN MTU changes")


def hysteria2_pair(tmp, port):
    """Keep the per-run trust anchor and credentials inside the netns fixture."""
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
        "-subj", "/CN=relay.test", "-addext", "subjectAltName=DNS:relay.test",
        "-addext", "basicConstraints=CA:FALSE",
        "-out", str(cert), "-keyout", str(key),
    ], check=True, stderr=subprocess.DEVNULL)
    password = secrets.token_urlsafe(24)
    tls = {"enabled": True, "certificate_path": str(cert)}
    inbound = {
        "type": "hysteria2", "listen": "127.0.0.1", "listen_port": port,
        "users": [{"name": "local", "password": password}],
        "tls": {**tls, "key_path": str(key)},
    }
    outbound = {
        "type": "hysteria2", "tag": "remote", "server": "127.0.0.1", "server_port": port,
        "password": password, "tls": {**tls, "server_name": "relay.test"},
    }
    return inbound, outbound


def test(native, reference, mtu=None, upload_only=False, optimisation=None, backpressure=False,
         protocol="vless", port_reuse=False):
    interfaces = {name for _, name in socket.if_nameindex()}
    if interfaces != {"lo"} or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("requires a fresh network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tmp = Path(tmp)
        udp.bind(("127.0.0.1", 0))
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        for sock, datagram in ((tcp, False), (udp, True)):
            threading.Thread(target=echo, args=(sock, datagram), daemon=True).start()
        user = "23456789-2345-4678-8345-234567890123"
        reference_port = 21081
        server = {"inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": reference_port,
                                "users": [{"uuid": user}]}],
                  "outbounds": [{"type": "direct", "tag": "out"}],
                  "route": {"rules": [{"ip_cidr": "198.51.100.40/32", "action": "route",
                                       "outbound": "out", "override_address": "127.0.0.1"}]}}
        config = {"inbounds": [{"type": "tun", "tag": "test-in", "interface_name": "coretest0",
                                "address": ["192.0.2.1/30"], "auto_route": False}],
                  "outbounds": [{"type": "vless", "tag": "remote", "server": "127.0.0.1", "server_port": reference_port,
                                 "uuid": user, "packet_encoding": ""}]}
        if protocol == "hysteria2":
            server["inbounds"][0], config["outbounds"][0] = hysteria2_pair(tmp, reference_port)
        if optimisation:
            config["optimisation"] = optimisation
        config["inbounds"][0]["address"].append("fd00:ab::1/126")
        server["route"]["rules"][0]["ip_cidr"] = ["198.51.100.40/31", "2001:db8:2::/64"]
        # Only the original application's TCP sockets match. Passing the accepted
        # NAT socket (owned by hopium-core) into process matching would deny the echo.
        config["outbounds"].append({"type": "block", "tag": "deny"})
        config["route"] = {"rules": [
            {"network": "udp", "outbound": "remote"},
            {"process_name": Path(sys.executable).resolve().name, "outbound": "remote"}
        ], "final": "deny"}

        if mtu is not None:
            config["inbounds"][0]["mtu"] = mtu
        with run(reference, tmp, "server", server), run(native, tmp, "client", config) as (proc, path):
            def peer_ready():
                if protocol == "hysteria2":
                    return bool(subprocess.check_output(
                        ["ss", "-H", "-lun", f"sport = :{reference_port}"], text=True
                    ).strip())
                with socket.socket() as check:
                    check.settimeout(.1)
                    return check.connect_ex(("127.0.0.1", reference_port)) == 0
            wait_for(peer_ready)
            def tun_ready():
                if proc.poll() is not None:
                    raise RuntimeError("native TUN startup failed")
                links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"]))
                return any(link.get("ifname") == "coretest0" and "UP" in link.get("flags", ()) for link in links)

            wait_for(tun_ready)
            subprocess.run(["ip", "route", "add", "198.51.100.40/32", "dev", "coretest0"], check=True)
            subprocess.run(["ip","route","add","198.51.100.41/32","dev","coretest0"],check=True)
            subprocess.run(["ip","-6","route","add","2001:db8:2::/64","dev","coretest0"],check=True)
            info = json.loads(subprocess.check_output(["ip", "-json", "link", "show", "dev", "coretest0"]))
            assert info[0]["mtu"] == (mtu or 65535)
            index = socket.if_nametoindex("coretest0")
            def verify():
                for kind, port in ((socket.SOCK_STREAM, tcp.getsockname()[1]), (socket.SOCK_DGRAM, udp.getsockname()[1])):
                    with socket.socket(type=kind) as c:
                        c.settimeout(4)
                        c.connect(("198.51.100.40", port))
                        c.sendall(b"through-real-tun")
                        if kind == socket.SOCK_STREAM:
                            with c.makefile("rb") as reader:
                                assert reader.read(len(b"through-real-tun")) == b"through-real-tun"
                        else:
                            assert c.recv(64) == b"through-real-tun"
                # These TCP flows share the local port but have different destinations.
                # Interleave payload and half-close to exercise independent TCP sequence spaces.
                with contextlib.ExitStack() as sockets:
                    data = os.urandom(96 * 1024 + 19)
                    clients = []
                    origin_port = 0
                    for dest in ["198.51.100.40", "198.51.100.41"]:
                        c = sockets.enter_context(socket.socket())
                        c.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                        c.bind(("192.0.2.1",origin_port))
                        origin_port = c.getsockname()[1]
                        c.settimeout(4)
                        c.connect((dest,tcp.getsockname()[1]))
                        clients.append(c)
                    # The peer-facing connection must not use a synthetic
                    # host TCP listener, even while both streams are live.
                    listeners = subprocess.check_output(["ss","-H","-ltn"], text=True)
                    assert "192.0.2.1:" not in listeners and "192.0.2.1%coretest0:" not in listeners
                    for i,c in enumerate(clients):
                        c.sendall(bytes([i])+data)
                        c.shutdown(socket.SHUT_WR)
                    for i,c in enumerate(clients):
                        with c.makefile("rb") as r:
                            assert r.read() == bytes([i])+data
                with socket.socket(socket.AF_INET6) as c:
                    c.settimeout(4); c.connect(("2001:db8:2::10",tcp.getsockname()[1]))
                    c.sendall(data); c.shutdown(socket.SHUT_WR)
                    with c.makefile("rb") as r: assert r.read() == data
            verify()
            if mtu in (1400, 1500):
                check_live_mtu(proc, path, config, tcp.getsockname()[1], index, mtu)
            if backpressure:
                check_backpressure(tcp.getsockname()[1])
            if port_reuse:
                check_port_reuse(tcp.getsockname()[1])
            if upload_only:
                check_upload_only()
            config.setdefault("route", {"rules": []})["rules"].insert(0, {"port": 1, "action": "reject"})
            path.write_text(json.dumps(config))
            proc.send_signal(signal.SIGHUP)
            time.sleep(.15)
            assert socket.if_nametoindex("coretest0") == index
            verify()
        listeners = subprocess.check_output(["ss","-H","-ltn"],text=True)
        assert "192.0.2.1%coretest0:" not in listeners and "fd00:ab::1%coretest0" not in listeners
        wait_for(lambda: {n for _, n in socket.if_nameindex()} == {"lo"})
    print(f"Linux TUN {protocol} TCP/UDP echo, interface preserved on reload, cleanup passed")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("native", type=Path)
    p.add_argument("sing_box", type=Path)
    p.add_argument("--mtu", type=int, help="Omit to test the sing-box default of 65535")
    p.add_argument("--optimisation", choices=["client", "server"])
    p.add_argument("--protocol", choices=["vless", "hysteria2"], default="vless")
    p.add_argument("--backpressure", action="store_true", help="Pause the IPv4 and IPv6 TCP readers during a simultaneous echo")
    p.add_argument("--upload-only", action="store_true", help="Check an active one-way UDP flow for 72 seconds")
    p.add_argument("--port-reuse", action="store_true", help="Reopen five TCP tuples over 153 seconds")
    a = p.parse_args()
    test(a.native.resolve(), a.sing_box.resolve(), a.mtu, a.upload_only, a.optimisation, a.backpressure,
         a.protocol, a.port_reuse)
