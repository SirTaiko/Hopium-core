"""sudo unshare --net python3 tests/linux_pmtu.py NATIVE SING-BOX

An application and two routers each occupy an additional private namespace.
Both endpoint interfaces and the native TUN stay at 1500 while the intermediate
link lowers its MTU at both ends from 1500 to 1280 on live TCP.
"""
import argparse
import contextlib
import errno
import selectors
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

V4 = "198.51.100.40"
V6 = "2001:db8:40::40"
DIRECT4 = "198.51.100.48"
DIRECT6 = "2001:db8:40::48"
BODY = bytes(range(251)) * 1043


class Tcp(socketserver.StreamRequestHandler):
    def handle(self):
        while op := self.rfile.read(1):
            if op == b"p":
                self.wfile.write(b"p")
            elif op == b"d":
                self.wfile.write(BODY)
            elif op == b"u":
                if self.rfile.read(len(BODY)) == BODY:
                    self.wfile.write(b"u")
            else:
                return


class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def direct_error_and_retry(port):
    for af, host, level, disc, error_opt in [
        (socket.AF_INET, DIRECT4, socket.IPPROTO_IP, 10, 11),
        (socket.AF_INET6, DIRECT6, socket.IPPROTO_IPV6, 23, 25),
    ]:
        with socket.socket(af,socket.SOCK_DGRAM) as d:
            d.connect((host,port))
            d.settimeout(4)
            d.setsockopt(level,disc,2)  # Linux IP_PMTUDISC_DO
            d.setsockopt(level,error_opt,1)
            oversized = os.urandom(1400)
            d.send(oversized)
            quoted, control, _, _ = d.recvmsg(2048, 1024, socket.MSG_ERRQUEUE)
            info = next(value for namespace, option, value in control if namespace == level and option == error_opt)
            err, origin, kind, code, _, limit, _ = struct.unpack_from("=IBBBBII", info)
            expected = (errno.EMSGSIZE,2,3,4,1280) if af == socket.AF_INET else (errno.EMSGSIZE,3,2,0,1280)
            assert (err,origin,kind,code,limit)==expected
            assert quoted and oversized.startswith(quoted)
            d.setsockopt(level,disc,0)
            data = os.urandom(32769)
            d.send(data)
            assert d.recv(65535) == data
            print(f"{host}: Direct UDP PTB 1280 with original data; {len(data)} bytes after source fragmentation",file=sys.stderr,flush=True)


def origin(port):
    with selectors.DefaultSelector() as selector, contextlib.ExitStack() as stack:
        for af,addr,level,disc in [(socket.AF_INET,DIRECT4,socket.IPPROTO_IP,10),(socket.AF_INET6,DIRECT6,socket.IPPROTO_IPV6,23)]:
            sock=stack.enter_context(socket.socket(af,socket.SOCK_DGRAM))
            sock.setsockopt(level,disc,0);sock.bind((addr,port));selector.register(sock,selectors.EVENT_READ)
        print("ready",flush=True)
        while True:
            for key,_ in selector.select():
                data,peer=key.fileobj.recvfrom(65535);key.fileobj.sendto(data,peer)


def client(tcp, udp):
    direct_error_and_retry(udp)
    with contextlib.ExitStack() as stack:
        streams = []
        for af, host in [(socket.AF_INET, V4), (socket.AF_INET6, V6)]:
            s = stack.enter_context(socket.socket(af, socket.SOCK_STREAM))
            s.settimeout(8)
            s.connect((host, tcp))
            s.sendall(b"p")
            r = stack.enter_context(s.makefile("rb"))
            assert r.read(1) == b"p"
            streams.append((s, r))
        print("ready", flush=True)
        assert sys.stdin.readline().strip() == "go"
        for s, r in streams:
            s.sendall(b"d")
            assert r.read(len(BODY)) == BODY
            s.sendall(b"u" + BODY)
            assert r.read(1) == b"u"
        print("streams survived lower MTU", flush=True)
        # Keep these TCP sockets open for the independent ss PMTU observation.
        assert sys.stdin.readline().strip() == "udp"
        for af, host in [(socket.AF_INET, V4), (socket.AF_INET6, V6)]:
            with socket.socket(af, socket.SOCK_DGRAM) as d:
                # Linux source fragmentation is deliberately enabled on this sender.
                level, opt = (socket.IPPROTO_IP, 10) if af == socket.AF_INET else (socket.IPPROTO_IPV6, 23)
                d.setsockopt(level, opt, 0)
                d.connect((host, udp))
                # Simulate application retry; a PTB may discard the first large
                # UDP response before the virtual source learns the smaller PMTU.
                d.settimeout(.75)
                for size in (4097, 15001):
                    payload = os.urandom(size)
                    for attempt in range(5):
                        d.send(payload)
                        try:
                            received = d.recv(65535)
                        except TimeoutError:
                            continue
                        assert received == payload
                        break
                    else:
                        raise AssertionError(f"UDP echo failed for {host}, {size} bytes")
                    print(f"{host}: {size} byte UDP echo, attempts {attempt+1}", flush=True)


def wait(predicate):
    for _ in range(250):
        if predicate():
            return
        time.sleep(.025)
    raise RuntimeError("namespace or listener did not become ready")


def test(native, reference, impaired=False):
    if {n for _, n in socket.if_nameindex()} != {"lo"} or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("requires sudo unshare --net")
    with contextlib.ExitStack() as s:
        def spawn(argv, **kwargs):
            p = subprocess.Popen(argv, **kwargs)
            def stop():
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=10)
            s.callback(stop)
            return p

        def ns():
            p = spawn(["unshare", "--net", "sleep", "180"])
            path = f"/proc/{p.pid}/ns/net"
            wait(lambda: os.path.exists(path) and os.readlink(path) != os.readlink("/proc/self/ns/net"))
            return p.pid, ["nsenter", f"--net={path}", "--"]

        mid_pid, mid = ns()
        far_pid, far = ns()
        app_pid, app = ns()
        origin_pid, physical = ns()
        def cmd(ns_, *args):
            subprocess.run([*ns_, *args], check=True)

        cmd([], "ip", "link", "add", "direct0", "type", "veth", "peer", "name", "origin0", "netns", str(origin_pid))
        cmd([], "ip", "link", "add", "toward-mid", "type", "veth", "peer", "name", "toward-core", "netns", str(mid_pid))
        cmd(mid, "ip", "link", "add", "narrow-a", "type", "veth", "peer", "name", "narrow-b", "netns", str(far_pid))
        cmd(far, "ip", "link", "add", "toward-app", "type", "veth", "peer", "name", "app0", "netns", str(app_pid))
        for ns_, dev, v4, v6 in [([], "direct0", "192.0.2.13/30", "fdc0:4::1/64"),
                                  (physical, "origin0", "192.0.2.14/30", "fdc0:4::2/64"),
                                  ([], "toward-mid", "192.0.2.1/30", "fdc0:1::1/64"),
                                  (mid, "toward-core", "192.0.2.2/30", "fdc0:1::2/64"),
                                  (mid, "narrow-a", "192.0.2.9/30", "fdc0:3::1/64"),
                                  (far, "narrow-b", "192.0.2.10/30", "fdc0:3::2/64"),
                                  (far, "toward-app", "192.0.2.5/30", "fdc0:2::1/64"),
                                  (app, "app0", "192.0.2.6/30", "fdc0:2::2/64")]:
            cmd(ns_, "ip", "link", "set", "lo", "up")
            cmd(ns_, "ip", "link", "set", dev, "up", "mtu", "1500")
            cmd(ns_, "ip", "addr", "add", v4, "dev", dev)
            cmd(ns_, "ip", "-6", "addr", "add", v6, "dev", dev, "nodad")
        for ns_ in [[], mid, far]:
            for key in ["net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv4.icmp_ratelimit=0"]:
                cmd(ns_, "sysctl", "-q", "-w", key)
        for ns_, prefix4, prefix6, via4, via6 in [
            ([], "192.0.2.4/30", "fdc0:2::/64", "192.0.2.2", "fdc0:1::2"),
            ([], "192.0.2.8/30", "fdc0:3::/64", "192.0.2.2", "fdc0:1::2"),
            (mid, "192.0.2.4/30", "fdc0:2::/64", "192.0.2.10", "fdc0:3::2"),
            (far, V4+"/32", V6+"/128", "192.0.2.9", "fdc0:3::1"),
            (mid, V4+"/32", V6+"/128", "192.0.2.1", "fdc0:1::1"),
            (app, V4+"/32", V6+"/128", "192.0.2.5", "fdc0:2::1")]:
            cmd(ns_, "ip", "route", "add", prefix4, "via", via4)
            cmd(ns_, "ip", "-6", "route", "add", prefix6, "via", via6)

        cmd([], "ip", "link", "set", "direct0", "mtu", "1280")
        cmd(physical, "ip", "link", "set", "origin0", "mtu", "1280")
        for family, fake, direct, mask, via in [("-4",V4,DIRECT4,"/32","192.0.2.14"),("-6",V6,DIRECT6,"/128","fdc0:4::2")]:
            cmd(physical, "ip", family, "addr", "add", direct+mask, "dev", "lo", *(["nodad"] if family=="-6" else []))
            cmd([], "ip", family, "route", "add", direct+mask, "via", via)
            # Same kernel route used by ordinary data-plane sockets. Only traffic
            # arriving from the application side is policy-routed into the TUN.
            cmd([], "ip", family, "rule", "add", "iif", "toward-mid", "to", direct+mask, "table", "110")
            for ns_ in (mid,far,app):
                route=subprocess.check_output([*ns_,"ip",family,"-json","route","show",fake+mask],text=True)
                gateway=json.loads(route)[0]["gateway"]
                cmd(ns_, "ip",family,"route","add",direct+mask,"via",gateway)

        for ns_,via4,via6 in [(mid,"192.0.2.1","fdc0:1::1"),(far,"192.0.2.9","fdc0:3::1"),(app,"192.0.2.5","fdc0:2::1")]:
            cmd(ns_, "ip", "route", "add", "198.18.30.0/30", "via", via4)
            cmd(ns_, "ip", "-6", "route", "add", "fd00:30::/126", "via", via6)

        tmp = Path(s.enter_context(tempfile.TemporaryDirectory()))
        tcp = s.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Tcp))
        tcp.daemon_threads = True
        udp = s.enter_context(socketserver.UDPServer(("127.0.0.1", 0), Udp))
        udp.max_packet_size = 65535
        direct = spawn([*physical,sys.executable,"-u",__file__,"--origin",str(udp.server_address[1])],stdout=subprocess.PIPE,text=True)
        assert direct.stdout.readline().strip()=="ready"
        for sock in (tcp, udp):
            threading.Thread(target=sock.serve_forever, daemon=True).start()
            s.callback(sock.shutdown)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            peer_port = reserve.getsockname()[1]
        user = "decafbad-1234-4789-abcd-000000000001"
        server = {"log":{"disabled":True}, "inbounds":[{"type":"vless","listen":"127.0.0.1","listen_port":peer_port,"users":[{"uuid":user}]}],
                  "outbounds":[{"type":"direct","tag":"d"}], "route":{"rules":[{"ip_cidr":[V4+"/32",V6+"/128"],"outbound":"d","override_address":"127.0.0.1"},{"action":"reject"}]}}
        config = {"inbounds":[{"type":"tun","interface_name":"pmtu0","mtu":1500,
                               "address":["198.18.30.1/30","fd00:30::1/126"]}],
                  "outbounds":[{"type":"vless","server":"127.0.0.1","server_port":peer_port,"uuid":user,"packet_encoding":""},{"type":"direct","tag":"physical"}],
                  "route":{"rules":[{"ip_cidr":[DIRECT4+"/32",DIRECT6+"/128"],"outbound":"physical"}]}}

        for bin_, cfg, name in [(reference,server,"peer"),(native,config,"native")]:
            path = tmp / (name+".json")
            path.write_text(json.dumps(cfg))
            p = spawn([bin_, "run", "-c", path])
            if name == "peer":
                def ready():
                    if p.poll() is not None: raise RuntimeError("sing-box startup failed")
                    with socket.socket() as sock: return sock.connect_ex(("127.0.0.1", peer_port)) == 0
                wait(ready)
            else:
                # The device appears before IFF_UP. Linux refuses to add a
                # route to a down nexthop even if its name already exists.
                def tun_ready():
                    if p.poll() is not None:
                        raise RuntimeError("native TUN startup failed")
                    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"]))
                    return any(link.get("ifname") == "pmtu0" and "UP" in link.get("flags", ()) for link in links)

                wait(tun_ready)
        cmd([], "ip", "route", "add", V4+"/32", "dev", "pmtu0")
        cmd([], "ip", "-6", "route", "add", V6+"/128", "dev", "pmtu0")
        cmd([], "ip", "route", "add", DIRECT4+"/32", "dev", "pmtu0", "table", "110")
        cmd([], "ip", "-6", "route", "add", DIRECT6+"/128", "dev", "pmtu0", "table", "110")
        for host in ["198.18.30.2", "fd00:30::2"]:
            subprocess.run([*app, "ping", "-n", "-c", "3", "-i", ".25", "-W", "4", host], stdout=subprocess.DEVNULL, check=True)
        p = spawn([*app, sys.executable, "-u", __file__, "--client", str(tcp.server_address[1]), str(udp.server_address[1])],
                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert p.stdout.readline().strip() == "ready"
        for router,dev in [(mid, "narrow-a"), (far, "narrow-b")]:
            cmd(router, "ip", "link", "set", dev, "mtu", "1280")
            if impaired:
                # Only the two veth links inside this test's private routers.
                cmd(router, "tc", "qdisc", "add", "dev", dev, "root", "netem",
                    "delay", "2ms", "loss", "1%", "duplicate", "0.5%",
                    "reorder", "10%", "25%")
        p.stdin.write("go\n"); p.stdin.flush()
        assert p.stdout.readline().strip() == "streams survived lower MTU"
        # Observe both application sockets in the far namespace. There are no
        # inner kernel listeners on the native side. The downlink could only
        # cross the narrow hop after the native sender repacketized its data.
        for family, destination in [("-4", V4), ("-6", "["+V6+"]")]:
            state = subprocess.check_output([*app,"ss",family,"-tnio","dst",destination],text=True)
            assert "pmtu:1280" in state, (family,state)
        listeners = subprocess.check_output(["ss","-H","-ltn"],text=True)
        assert "198.18.30.1:" not in listeners and "[fd00:30::1]:" not in listeners
        if impaired:
            for router,dev in [(mid, "narrow-a"), (far, "narrow-b")]:
                cmd(router, "tc", "-s", "qdisc", "show", "dev", dev)
                cmd(router, "tc", "qdisc", "del", "dev", dev, "root")
        p.stdin.write("udp\n"); p.stdin.flush()
        print(p.stdout.read(),end="")
        assert p.wait() == 0
        print("IPv4/IPv6: TCP flows survived 1500 -> 1280, both application sockets report PMTU 1280")


if __name__ == "__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--origin":
        origin(int(sys.argv[2]))
    elif len(sys.argv)==4 and sys.argv[1]=="--client":
        client(int(sys.argv[2]),int(sys.argv[3]))
    else:
        ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("native",type=Path);ap.add_argument("sing_box",type=Path)
        ap.add_argument("--impaired", action="store_true",
                        help="Use netem loss, duplication and reordering on the TCP path")
        a=ap.parse_args();test(a.native.resolve(),a.sing_box.resolve(),a.impaired)
