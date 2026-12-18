"""One supervised process tree on each host. No SSH or stage selection here."""

import collections
import fcntl
import ipaddress
import json
import os
import re
import resource
import shutil
import signal
import time
from pathlib import Path

from doctor import path
from metrics import cg, snapshot, txt
from node import Side, local_conflicts, route
from plans import ACTIVATION_MS, SPEED_TAIL_S
from profiles import BIN, COVER, ENTRY, IPERF, TARGET, addr, read, require, save


def stamp(f, data):
    temp = f.with_suffix(".tmp")
    save(temp, data)
    os.replace(temp, f)


def bind_link(side):
    p = side.p
    if "delay" not in p:
        return
    dev = "hd" + side.prefix
    ip = p["diag_ip"]
    local_conflicts(str(ipaddress.ip_network(ip + "/" + str(p["diag_prefix"]), strict=False)))
    side.ip("link", "add", dev, "link", p["iface"], "type", "ipvlan", "mode", "l2")
    side.mark_link(dev)
    side.ip("addr", "add", ip + "/" + str(p["diag_prefix"]), "dev", dev)
    side.ip("link", "set", dev, "mtu", "1500", "up")
    if p["delay"] or (p.get("loss") and side.role == "A"):
        args = ["tc", "qdisc", "add", "dev", dev, "root", "netem", "limit", "20000"]
        if p["delay"]:
            args += ["delay", f"{p['delay'] * 500}us"]
        if p.get("loss") and side.role == "A":
            args += ["loss", f"{p['loss']}%"]
        side.call(*args)
    r = route(p["diag_peer"])
    require(
        r["dev"] == dev and r["prefsrc"] == ip and "gateway" not in r, "emulation path mismatch"
    )


def ping_test(s):
    p = s.p
    if s.role != "A" or p["path"] == "origin":
        return
    route_to = route(p["host"])
    require(
        route_to["dev"] == ("hd" + s.prefix if "delay" in p else p["iface"])
        and route_to["prefsrc"] == p.get("diag_ip", p["ip"]),
        "tunnel endpoint recursion",
    )
    s.results["transport_route"] = route_to
    ping = s.call(
        "ping",
        "-n",
        "-c",
        "4",
        "-i",
        "0.2",
        "-W",
        "1",
        "-I",
        p.get("diag_ip", p["ip"]),
        "-M",
        "do",
        "-s",
        str(p.get("mtu", 1500) - 28),
        p["host"],
    )
    require(
        "4 received" in ping or (p.get("loss") and "0 received" not in ping), "path/DF ping failed"
    )
    s.results["rtt"] = ping
    if p.get("mtu") == 8910:
        require("4 received" in ping, "jumbo not verified")
    if p["path"] == "tun":
        require(route(addr(p["n"] - 1))["dev"].startswith("ht" + s.prefix), "target bypass")
    elif p["path"] == "socks":
        check = s.call("ip", "-j", "route", "get", addr(0), soft=True)
        s.results["direct_route_to_reserved_prefix"] = bool(check)
        # SOCKS connects only to a numeric loopback address, no direct dialing.
    if "delay" in p and p["delay"]:
        avg = float(ping.splitlines()[-1].split("=")[1].split("/")[1])
        require(avg >= p["delay"] * 0.85, "RTT did not reflect both qdiscs")


def iperf(s):
    p = s.p
    s.expected.add("iperf")
    args = [BIN / "iperf3", "-J", "-p", str(IPERF), "-B", p["ip"]]
    if s.role == "B":
        args += ["-s", "-1"]
    else:
        args += [
            "-c",
            p["peer"],
            "-P",
            str(p["n"]),
            "-t",
            str(p["warm"] + p["seconds"] + 1),
            "-i",
            "1",
            "--connect-timeout",
            "3000",
        ]
        if p["dir"] == "down":
            args += ["-R"]
        if p["proto"] == "udp":
            args += [
                "-u",
                "--dont-fragment",
                "-l",
                str(p["datagram"]),
                "-b",
                str(int(p["mbps"] * 1e6 / p["n"])),
            ]
    return s.spawn("iperf", args, data=True, env=s.iperfenv)


def observed_packets(s):
    if (
        s.p["proto"] != "hy2"
        or s.role != "B"
        and s.p["dir"] == "up"
        or s.role != "A"
        and s.p["dir"] == "down"
    ):
        return
    if s.p.get("mtu") != 8910:
        return
    host = s.p.get("diag_peer", s.p["peer"])
    # Only lengths of private test datagrams. Aggregation/offload can change this observation.
    s.spawn(
        "packets",
        [
            "/usr/bin/timeout",
            "-s",
            "INT",
            "15",
            "tcpdump",
            "-p",
            "-lnntq",
            "-i",
            s.p["iface"],
            "-Q",
            "in",
            "-s",
            "64",
            "-c",
            "2048",
            "ip",
            "and",
            "udp",
            "and",
            "src",
            "host",
            host,
            "and",
            "port",
            str(ENTRY),
        ],
        data=True,
    )
    s.expected.add("packets")


def launch_optional(s):
    p = s.p
    if p.get("perf") and s.role == "B":
        perf = shutil.which("perf")
        require(perf is not None, "perf missing")
        s.expected.add("perf")
        # perf writes only the counters for this run's server.
        s.spawn(
            "perf",
            [
                perf,
                "stat",
                "-o",
                str(s.out / "perf.txt"),
                "-e",
                "task-clock,context-switches,cpu-migrations",
                "-p",
                str(s.children["server"].pid),
                "--",
                "sleep",
                "8",
            ],
        )
    observed_packets(s)


def worker(directory, local=False):
    point = Path(directory)
    work = point / "private"
    out = point / "data"
    p = read(work / "point.json")
    role = p["role"]
    prefix = p["id"].split("-")[0][-6:]
    begin = time.monotonic()
    now = time.time_ns

    def allowed():
        return (
            not (point / "stop").exists()
            and not (point.parent / "stop").exists()
            and time.time() - (point / "lease").stat().st_mtime < 6.0
            and time.monotonic() - begin < 44
        )

    s = Side(role, work, p, prefix, watch=allowed)
    s.out = out

    def abort(*_):
        s.stop_requested = True

    signal.signal(signal.SIGTERM, abort)
    signal.signal(signal.SIGINT, abort)
    state = "failed"
    error = ""
    stage = "prepare"
    clock = p["start"]
    owner = point.parent.parent / "active.lock"
    lock = owner.open("a+")

    def phase(name):
        row = dict(phase=name, time=now(), point=p["key"], id=p["id"], error=error)
        # A terminal status lets the controller collect immediately.
        if name in ("done", "failed"):
            stamp(out / "result.json", row)
        stamp(point / "state.json", row)

    def guard():
        s.watch_children()
        for name, obj in s.children.items():
            if name in ("generator", "iperf") and obj.poll() not in (0, None):
                raise RuntimeError(f"{name} failed")
        if not local:
            c = cg()
            require(
                c["memory"] and c["tasks"] and "oom_kill" in c["events"],
                "cgroup telemetry unavailable",
            )
            require(
                int(c["events"].get("oom", 0)) == 0 and int(c["events"].get("oom_kill", 0)) == 0,
                "OOM",
            )
            require(int(c["memory"] or "0") < p["memory_mib"] * 1048576, "memory guard")
            require(int(c["tasks"] or "0") < p["tasks_max"], "task guard")

    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        phase("setting-up")
        if p["mode"] == "speed":
            require(p.get("tail_s") == SPEED_TAIL_S, "clock synchronization: missing speed tail")
        resource.setrlimit(resource.RLIMIT_NOFILE, (65536, 65536))
        path(p["ip"], p["peer"], p["iface"], p["management"], p["mtu"], local)
        require(
            not s.listen(ENTRY, True)
            and not s.listen(ENTRY)
            and not s.listen(IPERF)
            and not s.listen(COVER)
            and not s.listen(TARGET),
            "occupied port",
        )
        require(
            not any(
                txt("/proc/" + x + "/comm") in ("cargo", "rustc")
                for x in os.listdir("/proc")
                if x.isdigit()
            ),
            "compiler active",
        )
        if role == "A" and p["path"] == "socks":
            before = {int(x) for x in re.findall(r":(\d+)\s", s.call("ss", "-Hltn"))}
            require(
                not before.intersection(
                    range(35000, 35000 + p["n"] + (200 if p.get("rotate") else 0))
                ),
                "SOCKS port conflict",
            )
        guard()
        save(
            out / "before.json",
            dict(
                links=s.ip("-br", "link").splitlines()
                if local
                else [s.ip("-br", "link", "show", "dev", p["iface"])],
                test_route=route(p["peer"]),
                qdisc=s.call("tc", "qdisc", "show", "dev", p["iface"]),
                pid=os.getpid(),
            ),
        )
        bind_link(s)
        if p["mode"] == "iperf":
            if role == "B":
                iperf(s)
                s.wait_for(lambda: s.listen(IPERF))
        elif role == "B":
            s.start_server()
        else:
            s.start_client()
        if "delay" in p and role == "A":
            s.wait_for(
                lambda: s.call(
                    "ping", "-n", "-i", ".2", "-c", "1", "-W", "1", p["host"], soft=True
                ).find("1 received")
                >= 0,
                4,
            )
        ping_test(s)
        if p["server"] == "hopium-core" and p["proto"] == "hy2" and role == "B":
            s.wait_for(lambda: bool(s.logs["server"]["quic_peer_limit"]), 1)
            require(s.logs["server"]["quic_peer_limit"] == str(p["limit"]), "wrong effective limit")
            require(s.logs["server"]["profile"] == "server", "server profile missing")
        guard()
        snapshot(s, "before")
        require(now() < clock - 50_000_000, "late preparation")
        phase("ready")
        while not (point / "go").exists():
            guard()
            require(now() < clock, "missed start gate")
            time.sleep(0.035)
        while now() < clock:
            guard()
            time.sleep(min(0.08, max(0, (clock - now()) / 1e9)))
        stage = "data"
        phase("active")
        s.results["actual_start_ns"] = now()
        require(
            abs(s.results["actual_start_ns"] - clock) < ACTIVATION_MS * 10**6,
            "activation time missed",
        )
        proc = None
        if p["mode"] == "iperf":
            if role == "A":
                proc = iperf(s)
        elif role == ("B" if p["path"] == "origin" else "A"):
            proc = s.data()
        nextsample = clock
        optional = False
        finished = False
        retired = False
        while True:
            guard()
            elapsed = (now() - clock) / 1e9
            if p.get("rotate") and role == "A" and elapsed >= 14 and not retired:
                # A FIN retires a stream but the client pool retains its QUIC socket.
                # Wait until all base flows have returned their markers, then
                # close exactly their eight processes before the recovery wave.
                lines = txt(out / "generator.jsonl").splitlines()
                complete = [json.loads(line) for line in lines if line.endswith("}")]
                done = {
                    e["id"]
                    for e in complete
                    if e["kind"] == "hold" and e["seq"] == 0 and not e.get("error")
                }
                if len(done) == p["n"]:
                    clients = [n for n in s.children if n.startswith("client-")]
                    for n in clients:
                        s.expected.add(n)
                        s.children[n].terminate()
                    for n in clients:
                        require(s.children[n].wait(timeout=1) == 0, "base client shutdown failed")
                    s.results["retired_ns"] = now()
                    require(now() < clock + 16 * 10**9, "missed recovery gate")
                    retired = True
                elif elapsed >= 15.5:
                    raise RuntimeError("base holds not complete")
            if elapsed >= p["warm"] and not optional:
                launch_optional(s)
                optional = True
            tick = now()
            if tick >= nextsample:
                measured_from = clock + p["warm"] * 10**9
                measured_to = measured_from + p["seconds"] * 10**9
                key = (
                    "warm"
                    if tick < measured_from
                    else "steady"
                    if tick < measured_to
                    else "tail"
                    if tick < measured_to + p.get("tail_s", 0) * 10**9
                    else "drain"
                )
                snapshot(s, key)
                nextsample += 10**9
            if proc and proc.poll() is not None and not finished:
                require(proc.returncode == 0, "generator returned failure")
                if p["mode"] != "iperf":
                    events = [
                        json.loads(line)
                        for line in (out / "generator.jsonl").read_text().splitlines()
                    ]
                    require(events, "no application records")
                    if not p.get("rotate"):
                        require(not any(x.get("error") for x in events), "application error")
                s.results["actual_done_ns"] = now()
                phase("finished")
                finished = True
            if (point / "finish").exists():
                break
            time.sleep(0.08)
        if proc:
            require(finished, "premature finish")
        if role == "B" and p["proto"] == "hy2":
            require(s.results.get("entry_sockets", 0) > 0, "server sockets not observed")
        if role == "A" and p.get("rotate"):
            require(retired, "incomplete rotation")
        if "perf" in s.children:
            require(
                s.children["perf"].poll() == 0 and (out / "perf.txt").exists(), "perf unavailable"
            )
        if "packets" in s.children:
            require("UDP, length" in txt(out / "packets.jsonl"), "missing UDP length observation")
        if p["mode"] == "iperf":
            require(s.children["iperf"].wait(timeout=2) == 0, "iperf incomplete")
        snapshot(s, "after")
        state = "done"
    except BaseException as ex:
        error = type(ex).__name__ + " " + stage
        if isinstance(
            ex, (RuntimeError, ValueError, InterruptedError, TimeoutError)
        ) and not isinstance(ex, json.JSONDecodeError):
            error += " " + str(ex)[:180]
    finally:
        try:
            s.cleanup()
            if (out / "packets.jsonl").exists():
                lengths = collections.Counter(
                    map(int, re.findall(r"UDP, length (\d+)", txt(out / "packets.jsonl")))
                )
                save(out / "udp-lengths.json", lengths)
                (out / "packets.jsonl").unlink()
            # Verify only the objects this point could touch.
            routes = s.ip("route", "show", "table", "all")
            links = s.ip("-br", "link")
            gone = all(
                dev not in links and dev not in routes
                for dev in ["hv" + prefix, "hd" + prefix, "ht" + prefix]
            )
            if (out / "before.json").exists():
                original = read(out / "before.json")
                gone = (
                    gone
                    and route(p["peer"]) == original["test_route"]
                    and original["qdisc"] == s.call("tc", "qdisc", "show", "dev", p["iface"])
                )
            if not gone:
                state = "failed"
                error = "network cleanup mismatch"
            save(out / "clean.json", dict(restored=gone))
        except BaseException as ex:
            error = "cleanup " + type(ex).__name__
            state = "failed"
        if work.is_dir():
            shutil.rmtree(work)
        phase(state)
        lock.close()
    return int(state != "done")
