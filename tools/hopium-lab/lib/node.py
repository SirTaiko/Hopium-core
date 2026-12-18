"""One private benchmark point. All privileged resources have an owner and a deadline."""

import collections
import hashlib
import json
import os
import re
import subprocess as sp
import threading
import time
from pathlib import Path

from profiles import (
    BIN,
    COVER,
    ENTRY,
    ORIGIN,
    TARGET_NET,
    VETH,
    addr,
    cmd,
    require,
    save,
    tname,
    tsubnet,
    tunaddr,
)


def output(argv, timeout=3, soft=False):
    r = sp.run(argv, stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=timeout, text=True)
    if r.returncode and not soft:
        raise RuntimeError(f"{Path(str(argv[0])).name} exit {r.returncode}")
    return r.stdout.strip()


def signature(f):
    with open(f, "rb") as h:
        return hashlib.file_digest(h, "sha256").hexdigest()


def tailpid(pid):
    return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()


def masklog(source, counters):
    # Drop arbitrary upstream messages, including addresses, credential and debug data.
    tokens = (
        "Vision server relay",
        "Vision splice active",
        "Vision buffered raw",
        "Vision buffered relay",
        "client connected",
        "client disconnected",
        "authentication failed",
        "proxy ready",
        "proxy request ended",
        "TLS handshake error",
        "invalid config",
        "failed to load",
        "rejected",
        "server up and running",
        "failed to start",
        "unknown field",
        "close_notify",
        "permission denied",
        "address already in use",
        "certificate signed by unknown authority",
        "invalid certificate",
        "no such file",
        "connection refused",
        "config error",
        "no route to host",
        "i/o timeout",
        "does not support",
        "not allowed",
        "handshake failed",
        "refused",
        "unknown authority",
        "bad certificate",
    )
    for raw in source:
        s = re.sub(r"\x1b\[[0-9;]*m", "", raw.decode("utf-8", "replace"))
        for tok in tokens:
            if tok in s:
                counters[tok] += 1
        for key in ("workers", "quic_peer_limit", "dedicated", "profile"):
            m = re.search(r"\b" + key + r'="?([0-9]+|true|false|server|client)\b', s)
            if m:
                counters[key] = m[1]
    source.close()


def route(ip, ns=()):
    r = json.loads(output([*ns, "ip", "-j", "-4", "route", "get", ip]))
    require(len(r) == 1 and "multipath" not in r[0], "ambiguous destination")
    return r[0]


def local_conflicts(net):
    import ipaddress

    for r in json.loads(output(["ip", "-j", "-4", "route", "show", "table", "all"])):
        dst = r.get("dst", "default")
        if dst == "default":
            continue
        if ipaddress.ip_network(dst, strict=False).overlaps(ipaddress.ip_network(net)):
            raise ValueError(f"address range already in use: {net}")


class Side:
    def __init__(self, role, work, p, prefix, ns=(), watch=None):
        self.role = role
        self.work = Path(work)
        self.p = p
        self.prefix = prefix
        self.ns = list(ns)
        self.out = self.work / "data"
        self.out.mkdir(mode=0o700, exist_ok=True)
        self.children = {}
        self.logs = {}
        self.threads = []
        self.links = []
        self.stop_requested = False
        self.proc_info = {}
        self.watch = watch
        self.expected = set()
        self.results = {}
        self.env = {
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C",
            "TZ": "UTC",
            "HOME": str(self.work),
            "GODEBUG": "netdns=go",
            "NO_PROXY": "*",
        }
        self.iperfenv = dict(self.env, LD_LIBRARY_PATH=str(BIN))
        if role == "B":
            self.env["SSL_CERT_FILE"] = str(self.work / "ca.pem")

    def call(self, *args, soft=False):
        return output([*self.ns, *args], soft=soft)

    def ip(self, *args):
        return self.call("ip", *args)

    def spawn(self, name, argv, ns=None, data=False, env=None):
        require(name not in self.children, "duplicate child")
        ns = self.ns if ns is None else list(ns)
        stream = (self.out / (name + ".jsonl")).open("wb") if data else sp.DEVNULL
        try:
            proc = sp.Popen(
                [*ns, *map(str, argv)],
                cwd=self.work,
                stdout=stream,
                stderr=sp.PIPE,
                stdin=sp.DEVNULL,
                env=env or self.env,
                close_fds=True,
            )
        finally:
            if data:
                stream.close()
        self.children[name] = proc
        stats = collections.Counter()
        self.logs[name] = stats
        t = threading.Thread(target=masklog, args=(proc.stderr, stats), daemon=True)
        t.start()
        self.threads.append(t)
        self.proc_info[name] = dict(
            pid=proc.pid, exe=Path(argv[0]).name, start=tailpid(proc.pid)[19]
        )
        return proc

    def watch_children(self):
        for name, proc in self.children.items():
            if proc.poll() is not None and name not in self.expected:
                raise RuntimeError(
                    f"{name} unexpected exit {proc.returncode} {dict(self.logs[name])}"
                )
        if self.stop_requested or (self.watch and not self.watch()):
            raise InterruptedError("stop or lost lease")

    def wait_for(self, fn, seconds=5):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            self.watch_children()
            if fn():
                return
            time.sleep(0.035)
        raise TimeoutError("listener or network not ready")

    def owner(self, ns=None):
        proc = self.spawn(
            "namespace", ["unshare", "--net", "sleep", "65"], ns=[] if ns is None else ns
        )
        self.wait_for(
            lambda: os.stat(f"/proc/{proc.pid}/ns/net").st_ino
            != os.stat("/proc/self/ns/net").st_ino
        )
        return ["nsenter", "-t", str(proc.pid), "-n"]

    def mark_link(self, name):
        self.links.append(name)
        self.ip("link", "set", name, "alias", "hlab-" + self.p["id"])

    def origin(self):
        local_conflicts(TARGET_NET)
        local_conflicts(VETH + "/32")
        name = "hv" + self.prefix
        peer = "ho" + self.prefix
        inner = self.owner()
        self.ip("link", "add", name, "type", "veth", "peer", "name", peer, "netns", inner[2])
        self.mark_link(name)
        self.ip("link", "set", name, "mtu", "65535", "up")
        self.ip("addr", "add", VETH + "/30", "dev", name)

        def inside(*args):
            return output([*inner, "ip", *args])

        inside("link", "set", "lo", "up")
        inside("link", "set", peer, "mtu", "65535", "up")
        inside("addr", "add", ORIGIN + "/30", "dev", peer)
        inside("route", "add", "local", TARGET_NET, "dev", "lo")
        self.ip("route", "add", TARGET_NET, "via", ORIGIN, "dev", name)
        require(
            route(addr(0))["dev"] == name and route(addr(0))["prefsrc"] == VETH,
            "unexpected origin route",
        )
        self.inner = inner

    def listen(self, port, udp=False, ns=None):
        s = output(
            [
                *(self.ns if ns is None else ns),
                "ss",
                "-Hlun" if udp else "-Hltn",
                f"sport = :{port}",
            ]
        )
        return len(s.splitlines())

    def start_server(self):
        p = self.p
        local = p.get("plain_local", False)
        if p["path"] != "direct" and not local:
            self.origin()
        else:
            self.inner = []
        self.spawn("target", [BIN / "hbench", "target"], ns=self.inner, data=True)
        self.wait_for(lambda: self.listen(p["port"], ns=self.inner))
        if p["path"] in ("direct", "origin"):
            return
        if p["proto"] == "vless":
            self.spawn("cover", [BIN / "hbench", "cover"])
            self.wait_for(lambda: self.listen(COVER))
        self.spawn("server", cmd(p["server"], "server.json"))
        self.wait_for(lambda: self.listen(ENTRY, p["proto"] == "hy2"))
        self.results["entry_sockets"] = self.listen(ENTRY, p["proto"] == "hy2")

        # REALITY 9234c772ba8f measures post-handshake records for up to
        # five seconds after trusting the cover certificate. A listening
        # socket alone is not yet a ready proxy during that interval.
        if p["server"] == "xray":
            ready_at = time.monotonic() + 5.4
            self.wait_for(lambda: time.monotonic() >= ready_at, 6)

    def start_client(self):
        p = self.p
        if p["path"] in ("direct", "origin"):
            return
        if p["path"] == "tun" and not self.ns:
            local_conflicts(TARGET_NET)
            local_conflicts("198.18.208.0/23")
            for g, k in self.tun_pairs():
                require(
                    not self.call(
                        "ip", "-j", "link", "show", "dev", tname(self.prefix, g, k), soft=True
                    ),
                    "TUN name in use",
                )
        for f in sorted(self.work.glob("client-*.json")):
            self.spawn(f.stem, cmd("hopium-core", f.name))
        if p.get("rotate"):
            self.spawn("overlap", cmd("hopium-core", "extra.json"))
            self.spawn("recovery", cmd("hopium-core", "retry.json"))
        if p["path"] == "tun":

            def present():
                links = self.ip("-br", "link")
                return all(tname(self.prefix, g, k) in links for g, k in self.tun_pairs())

            self.wait_for(present)
            for g, k in self.tun_pairs():
                dev = tname(self.prefix, g, k)
                self.ip("route", "add", tsubnet(g, k), "dev", dev, "src", tunaddr(g, k))
                require(route(addr(125 * g + 63 * k), self.ns)["dev"] == dev, "wrong TUN path")
            require(
                route(p["host"], self.ns)["dev"]
                not in {tname(self.prefix, g, k) for g, k in self.tun_pairs()},
                "transport recursion",
            )
        else:
            ports = set(range(35000, 35000 + p["n"] + (200 if p.get("rotate") else 0)))

            def ready():
                socks = self.call("ss", "-Hltn")
                found = {int(x) for x in re.findall(r"127\.0\.0\.1:(\d+)\b", socks)}
                return ports <= found

            self.wait_for(ready)

    def tun_pairs(self):
        return sorted({(i // 125, (i % 125) // 63) for i in range(self.p["n"])})

    def data(self, name="generator", mode="client"):
        self.expected.add(name)
        return self.spawn(name, [BIN / "hbench", mode], data=True)

    def end(self, name):
        self.expected.add(name)
        p = self.children[name]
        if p.poll() is None:
            p.terminate()
        try:
            p.wait(timeout=0.8)
        except sp.TimeoutExpired:
            p.kill()
            p.wait(timeout=1)

    def cleanup(self):
        # Popen retains ownership until wait. Never look up processes by name.
        for n in list(reversed(self.children)):
            if n != "namespace" and self.children[n].poll() is None:
                self.children[n].terminate()
        for n in list(reversed(self.children)):
            if n != "namespace":
                self.end(n)
        for name in self.links[::-1]:
            state = self.call("ip", "-j", "link", "show", "dev", name, soft=True)
            if state and json.loads(state)[0].get("ifalias") == "hlab-" + self.p["id"]:
                self.ip("link", "del", name)
        if "namespace" in self.children:
            self.end("namespace")
        for t in self.threads:
            t.join(timeout=0.25)
        self.results.update(
            processes=self.proc_info,
            exit={n: x.returncode for n, x in self.children.items()},
            logs=self.logs,
        )
        save(self.out / "resources.json", self.results)
