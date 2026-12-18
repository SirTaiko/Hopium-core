"""Per-run Linux counters. Reuses paired snapshots, per-thread schedstat and socket deltas."""

import json
import os
import re
import time
from pathlib import Path

from node import BIN, output, require, tailpid


def txt(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""


def nums(s):
    return {
        f[0].strip(":"): int(f[1])
        for x in s.splitlines()
        if len(f := x.split()) >= 2 and f[1].isdigit()
    }


def snmp(pid="self"):
    lines = txt(f"/proc/{pid}/net/snmp").splitlines()
    result = {}
    for i in range(0, len(lines) - 1, 2):
        a, b = lines[i].split(), lines[i + 1].split()
        if a[0] in ("Tcp:", "Udp:"):
            result.update(
                {
                    a[0][:-1] + k: int(x)
                    for k, x in zip(a[1:], b[1:])
                    if k
                    in (
                        "InDatagrams",
                        "OutDatagrams",
                        "RcvbufErrors",
                        "SndbufErrors",
                        "InErrors",
                        "NoPorts",
                        "RetransSegs",
                        "OutSegs",
                        "InSegs",
                    )
                }
            )
    return result


def cpu():
    rows = {
        x.split()[0]: list(map(int, x.split()[1:9]))
        for x in txt("/proc/stat").splitlines()
        if x.startswith("cpu")
    }
    soft = {
        x.split(":")[0].strip(): list(map(int, x.split(":")[1].split()))
        for x in txt("/proc/softirqs").splitlines()
        if "NET_" in x
    }
    return rows, soft


def proc(pid, ident):
    folder = Path(f"/proc/{pid}")
    try:
        # starttime survives exec from nsenter, and protects against PID reuse.
        st = tailpid(pid)
        exe = (folder / "exe").resolve()
        if ident["start"] != st[19] or exe != BIN / ident["exe"]:
            return None
        threads = {}
        for path in (folder / "task").iterdir():
            line = txt(path / "schedstat").split()
            if len(line) == 3:
                threads[path.name] = [txt(path / "comm"), *map(int, line)]
        sm = nums(txt(folder / "smaps_rollup"))
        return dict(
            pid=pid,
            ticks=int(st[11]) + int(st[12]),
            rss_kib=sm.get("Rss"),
            pss_kib=sm.get("Pss"),
            fds=sum(1 for _ in (folder / "fd").iterdir()),
            tasks=len(threads),
            threads=threads,
            netns=os.stat(folder / "ns/net").st_ino,
        )
    except (OSError, ValueError, IndexError):
        return None


def sockstat(ids, ns=()):
    lines = output([*ns, "ss", "-Huanemp"], soft=True).splitlines()
    data = {}
    ident = None
    for s in lines:
        if "skmem:" not in s:
            match = re.search(r"pid=(\d+),fd=(\d+)", s)
            inode = re.search(r"ino:(\d+)", s)
            ident = None
            if match and int(match[1]) in ids:
                pid = int(match[1])
                ident = f"{ids[pid]}/{inode[1] if inode else match[2]}"
                data[ident] = {"pid": pid, "port": s.split()[3].rsplit(":", 1)[-1]}
        if ident and "skmem:" in s:
            data[ident].update(
                {k: int(v) for k, v in re.findall(r"([a-z]+)(\d+)", s.split("skmem:")[1])}
            )
    return data


def cg():
    c = txt("/proc/self/cgroup").partition("0::")[2].strip("/")
    path = Path("/sys/fs/cgroup") / c
    return dict(
        events=nums(txt(path / "memory.events")),
        memory=txt(path / "memory.current"),
        tasks=txt(path / "pids.current"),
        cpu=nums(txt(path / "cpu.stat")),
    )


def snapshot(side, phase):
    p = side.p
    ts = time.time_ns()
    core, soft = cpu()
    state = {}
    ids = {}
    other = {}
    for name, obj in list(side.children.items()):
        if name in ("namespace", "packets", "perf"):
            continue
        info = proc(obj.pid, side.proc_info[name])
        if not info:
            continue
        state[name] = info
        if name == "target" and getattr(side, "inner", None):
            other[obj.pid] = name
        else:
            ids[obj.pid] = name
    iface = p.get("iface", "lo")
    args = ["ip", "-s", "-j", "link", "show"]
    links = json.loads(output([*side.ns, *args]))
    net = {}
    for link in links:
        k = link["ifname"]
        if k == iface or k.startswith(("ht" + side.prefix, "hv" + side.prefix, "hd" + side.prefix)):
            net[k] = dict(mtu=link["mtu"], stats=link.get("stats64", link.get("stats", {})))
    nspid = side.ns[2] if side.ns else "self"
    sockets = sockstat(ids, side.ns) if ids else {}
    target = {}
    if other:
        target = snmp(next(iter(other)))
        sockets.update(sockstat(other, side.inner))
    d = dict(
        time=ts,
        phase=phase,
        hz=os.sysconf("SC_CLK_TCK"),
        core=core,
        softirq=soft,
        procs=state,
        udp=sockets,
        links=net,
        snmp=snmp(nspid),
        origin=target,
        cgroup=cg(),
    )
    if "delay" in p:
        d["qdisc"] = side.call("tc", "-s", "qdisc", "show", "dev", "hd" + side.prefix)
    if phase in ("before", "after") and iface != "lo":
        d["driver"] = side.call("ethtool", "-S", iface, soft=True)
    d["sample_us"] = (time.time_ns() - ts) // 1000
    with (side.out / "counters.jsonl").open("a") as f:
        f.write(json.dumps(d, separators=(",", ":")) + "\n")
    return d


def interval(a, b):
    sec = (b["time"] - a["time"]) / 1e9
    require(sec > 0, "non-monotonic samples")

    def delta(x, y):
        return {k: y[k] - x[k] for k in x.keys() & y.keys()}

    cpus = {}
    for k in a["core"].keys() & b["core"].keys():
        v = [j - i for i, j in zip(a["core"][k], b["core"][k])]
        if sum(v) > 0:
            cpus[k] = [
                round(100 * (1 - (v[3] + v[4] + v[7]) / sum(v)), 2),
                round(v[7] * 100 / sum(v), 2),
            ]
    procs = {}
    for k in b["procs"]:
        x = a["procs"].get(k)
        y = b["procs"][k]
        if x and x["pid"] == y["pid"]:
            th = {
                tid: [v[0], *(w - u for u, w in zip(x["threads"][tid][1:], v[1:]))]
                for tid, v in y["threads"].items()
                if tid in x["threads"]
            }
            procs[k] = dict(
                cpu=round((y["ticks"] - x["ticks"]) * 100 / b["hz"] / sec, 3),
                threads=th,
                hy_run_ns=sum(v[1] for v in th.values() if v[0] == "hy2-rx"),
                hy_wait_ns=sum(v[2] for v in th.values() if v[0] == "hy2-rx"),
                **{k1: y[k1] for k1 in ("fds", "tasks", "rss_kib", "pss_kib")},
            )
    net = {}
    for k in b["links"].keys() & a["links"].keys():
        net[k] = {
            direction: delta(a["links"][k]["stats"][direction], b["links"][k]["stats"][direction])
            for direction in ("rx", "tx")
        }
    return dict(
        begin=a["time"],
        end=b["time"],
        seconds=sec,
        phase=b["phase"],
        per_cpu_busy_steal=cpus,
        procs=procs,
        links=net,
        softirq={
            k: [j - i for i, j in zip(a["softirq"][k], b["softirq"][k])] for k in a["softirq"]
        },
        snmp=delta(a["snmp"], b["snmp"]),
        origin=delta(a["origin"], b["origin"]),
        socket_drops={
            k: r.get("d", 0) - a["udp"].get(k, {}).get("d", 0) for k, r in b["udp"].items()
        },
    )
