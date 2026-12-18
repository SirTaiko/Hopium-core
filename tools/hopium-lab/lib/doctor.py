"""Runs on stdin before installation. Read-only hardware and path checks."""

import hashlib
import ipaddress
import json
import os
import platform
import re
import resource
import shutil
import subprocess as sp
import sys
import time
from pathlib import Path


def run(*a, required=True):
    try:
        p = sp.run(a, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=4)
        if p.returncode == 0:
            return p.stdout.strip()
    except (OSError, sp.SubprocessError):
        pass
    if required:
        raise ValueError("failed " + a[0])
    return ""


def rd(p):
    try:
        return Path(p).read_text().strip()
    except OSError:
        return ""


def need(b, msg):
    if not b:
        raise ValueError(msg)


def private(s):
    a = ipaddress.ip_address(s)
    return any(
        a in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    )


def path(src, dst, hint, management, mtu=1500, local=False):
    need(private(src) and private(dst) and src != dst, "two distinct RFC1918 addresses required")
    d = json.loads(run("ip", "-j", "-4", "addr", "show"))
    dev = [e for e in d for a in e["addr_info"] if a["local"] == src]
    need(len(dev) == 1 and "UP" in dev[0]["flags"], "ambiguous or unavailable test address")
    need(not any(a["local"] == dst for e in d for a in e["addr_info"]), "peer is a local IP")
    dev = dev[0]
    name = dev["ifname"]
    need(not hint or hint == name, "test interface mismatch")
    r = json.loads(run("ip", "-j", "-4", "route", "get", dst))
    need(
        len(r) == 1
        and r[0].get("dev") == name
        and r[0].get("prefsrc") == src
        and "gateway" not in r[0]
        and "multipath" not in r[0],
        "private direct L2 path not confirmed",
    )
    if not local:
        m = management.split()
        need(len(m) == 4 and src != m[2], "SSH address missing or overlaps test link")
        mroute = json.loads(run("ip", "-j", "route", "get", m[0]))
        need(len(mroute) == 1 and mroute[0].get("dev") != name, "SSH and test interface overlap")
        for network in ("198.18.0.0/20", "198.18.208.0/23", "198.18.250.0/30"):
            need(
                not any(
                    ipaddress.ip_address(x) in ipaddress.ip_network(network) for x in (m[0], m[2])
                ),
                "management address conflicts with test destinations",
            )
        need(
            not any(
                x.get("dev") == name
                for x in json.loads(run("ip", "-j", "-4", "route", "show", "default"))
            ),
            "test link is the default route",
        )
    need(dev["mtu"] == mtu, "test MTU mismatch, no automatic changes")
    return name, r[0]


def inspect(src, dst, hint, management, mtu=1500, local=False):
    need(platform.machine() == "x86_64" and platform.system() == "Linux", "Linux x86_64 required")
    required = "ss ip tc ethtool sar pidstat openssl unshare nsenter ping tar sha256sum python3 systemd-run systemctl lsblk lscpu nstat sysctl tcpdump".split()
    missing = [k for k in required if not shutil.which(k)]
    need(not missing, "missing " + ",".join(missing))
    import cryptography

    need(sys.version_info >= (3, 12), "Python 3.12 required")
    need(
        tuple(map(int, platform.libc_ver()[1].split(".")[:2])) >= (2, 39), "expected glibc >= 2.39"
    )
    name, r = path(src, dst, hint, management, mtu, local)
    namebase = Path("/sys/class/net") / name
    info = run("ethtool", name)
    if not local:
        need(
            re.search(r"Speed:\s*10000Mb/s", info) and "Link detected: yes" in info,
            "10 Gbit link not confirmed",
        )
        need(
            Path("/run/systemd/system").exists()
            and Path("/sys/fs/cgroup/cgroup.controllers").exists(),
            "systemd/cgroup v2 required",
        )
        need(Path("/dev/net/tun").exists(), "TUN device missing")
        need(int(run("nproc")) >= 2, "insufficient CPU")
        need(shutil.disk_usage("/run").free >= 512 * 1024**2, "insufficient temporary space")
        need(shutil.disk_usage("/opt").free >= 300 * 1024**2, "insufficient disk space")
        need(
            run("timedatectl", "show", "-p", "NTPSynchronized", "--value") == "yes",
            "NTP not synchronized",
        )
        need(int(rd("/proc/sys/fs/nr_open")) >= 65536, "insufficient FD limit")
        need(
            int(re.search(r"MemAvailable:\s*(\d+)", rd("/proc/meminfo"))[1]) >= 8 * 1024**2,
            "less than 8 GiB available",
        )
        run("unshare", "--net", "true")
    ping = run(
        "ping",
        "-n",
        "-c",
        "3",
        "-i",
        "0.2",
        "-W",
        "1",
        "-I",
        src,
        "-M",
        "do",
        "-s",
        str(mtu - 28),
        dst,
    )
    need("3 received" in ping, "DF path not confirmed")
    rss = run("ethtool", "-x", name, required=False).split("RSS hash key")[0]
    queues = run("ethtool", "-l", name, required=False)
    stats = run("ethtool", "-k", name, required=False)
    irq = [x for x in rd("/proc/interrupts").splitlines() if name in x]
    ids = [p.name for p in (namebase / "device/msi_irqs").glob("*") if p.name.isdigit()]
    return dict(
        iface=name,
        route=r,
        mtu=mtu,
        link=info,
        df_ping=ping,
        clock_ns=time.time_ns(),
        cpu=run("lscpu", "-J"),
        topology=run("lscpu", "-p=CPU,CORE,SOCKET,NODE"),
        affinity=sorted(os.sched_getaffinity(0)),
        numa_node=rd(namebase / "device/numa_node"),
        queues=queues,
        rss=rss,
        offload=stats,
        irq=irq,
        irq_affinity={k: rd("/proc/irq/" + k + "/smp_affinity_list") for k in ids},
        rps={q.name: rd(q / "rps_cpus") for q in (namebase / "queues").glob("rx-*")},
        limits={
            k: rd("/sys/fs/cgroup/" + k)
            for k in ["cpu.max", "cpuset.cpus.effective", "memory.max", "pids.max"]
        },
        rlimits=resource.getrlimit(resource.RLIMIT_NOFILE),
        sysctl={
            x: rd("/proc/sys/" + x.replace(".", "/"))
            for x in (
                "fs.nr_open",
                "net.core.rmem_max",
                "net.core.rmem_default",
                "net.core.wmem_max",
                "net.core.wmem_default",
                "net.ipv4.udp_mem",
            )
        },
        kernel=platform.release(),
        glibc=platform.libc_ver(),
        id=hashlib.sha256(rd("/proc/sys/kernel/random/boot_id").encode()).hexdigest(),
        perf=run("perf", "--version", required=False),
        python=sys.version,
        crypto=cryptography.__version__,
        tools={
            t: run(*t.split(), required=False).splitlines()[:2]
            for t in ("ip -V", "ethtool --version", "sar -V", "openssl version")
        },
    )


if __name__ == "__main__":
    try:
        print(
            json.dumps(
                inspect(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[5], int(sys.argv[4]))
            )
        )
    except Exception as e:
        print(
            json.dumps(
                {"error": str(e) if isinstance(e, (ValueError, ImportError)) else type(e).__name__}
            )
        )
        sys.exit(1)
