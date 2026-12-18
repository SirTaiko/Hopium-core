"""Non-traffic checks. Never starts the generated server or client processes."""

import collections
import copy
import os
import resource
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from node import signature
from plans import point, schedules
from profiles import (
    BIN,
    PAIRS,
    ROOT,
    VETH,
    identity,
    make,
    read,
    require,
    save,
    validate_cli,
)
from reporting import app, distribution, iperf_intervals


def verify_files():
    sums = ROOT / "SHA256SUMS"
    count = 0
    names = set()
    for line in sums.read_text().splitlines():
        h, name = line.split("  ", 1)
        p = ROOT / name
        require(
            p.is_file()
            and not p.is_symlink()
            and p.resolve().is_relative_to(ROOT)
            and name not in names
            and signature(p) == h,
            "checksum mismatch: " + name,
        )
        count += 1
        names.add(name)
    for folder in ("bin", "lib", "scenarios", "src", "tools", "licenses"):
        for f in (ROOT / folder).rglob("*"):
            if f.is_file() and f.suffix != ".pyc":
                require(str(f.relative_to(ROOT)) in names, "untracked bundle file")
    require({"manifest.json", "lab", "inventory.example.json"} <= names, "missing controller")
    return count


def binaries():
    m = read(ROOT / "manifest.json")
    require(
        sys.platform == "linux" and os.uname().machine == "x86_64",
        "Linux amd64 controller required",
    )
    env = dict(os.environ)
    env.pop("TOKIO_WORKER_THREADS", None)
    for k, item in m["binaries"].items():
        binary = BIN / k
        require(binary.is_file() and signature(binary) == item["sha256"], "untrusted " + k)
        if k.startswith("lib"):
            continue
        command = [str(binary), "--version" if k == "iperf3" else "version"]
        release = sp.check_output(
            command,
            timeout=6,
            env=dict(env, LD_LIBRARY_PATH=str(BIN)) if k == "iperf3" else env,
            stderr=sp.STDOUT,
            text=True,
        )
        require(
            item["version"].removeprefix("app/").removeprefix("v") in release,
            k + " version mismatch",
        )
        print(k, item["version"], item["sha256"][:16])
    require(
        signature(ROOT / "src/stream.go") == m["binaries"]["hbench"]["source_sha256"],
        "generator source mismatch",
    )
    require(signature(ROOT / "src/Cargo.lock") == m["cargo_lock_sha256"], "lock mismatch")
    require(signature(ROOT / "src/changes.patch") == m["diff_sha256"], "diff mismatch")


def templates():
    inv = read(ROOT / "inventory.example.json")
    require(
        all(
            v["alias"].startswith("REPLACE") and v["ip"].startswith("REPLACE")
            for v in [inv["A"], inv["B"]]
        ),
        "inventory must be empty",
    )
    for k, v in schedules().items():
        path = ROOT / "scenarios" / (k + ".json")
        if not path.exists():
            save(path, v)
        require(read(path) == v, "scenario mismatch: " + k)
        print(k, len(v), "upper bound", 60 + len(v) * 60, "s")
    return inv


def prepare():
    templates()
    print(verify_files(), "checksums OK")
    binaries()


def fixture_tests():
    p = dict(
        id="test",
        n=1,
        dir="up",
        probes=1,
        start=10**9,
        warm=1,
        seconds=2,
        mode="speed",
        path="socks",
    )

    def item(kind, role):
        return dict(
            kind=kind,
            role=role,
            marker="test",
            id=0,
            seq=0,
            dir="up",
            begin=10**9,
            first=10**9 + 1000,
            done=4 * 10**9,
            tls=772,
            bytes=400000,
            warm=100000,
            tail=50000,
            bins=[125000, 125000],
            peer=VETH,
        )

    a = [item("flow", "send"), item("probe", "recv")]
    b = [item("flow", "recv"), item("target-probe", "send")]
    r, _ = app(p, a, b)
    require(
        not r["errors"] and r["directions"]["up"]["mbps"] == 1 and r["probes"]["p99_ms"] == 3000,
        "known answer",
    )
    for tag in (
        "missing",
        "duplicate",
        "late",
        "broken",
        "timeout",
        "digest",
        "marker",
        "omitted",
        "bad-total",
        "cut",
        "absent",
    ):
        left, right, s = copy.deepcopy((a, b, p))
        if tag == "missing":
            right[0]["bins"].pop()
        if tag == "duplicate":
            right.append(right[0])
        if tag == "late":
            right[0]["first"] = 3 * 10**9
        if tag == "broken":
            right[0]["error"] = "io"
        if tag == "timeout":
            left[1]["error"] = "timeout"
        if tag == "digest":
            s["mode"] = "integrity"
            left[0].update(bytes=65536, hash="one")
            right[0].update(bytes=65536, hash="two")
        if tag == "marker":
            right[0]["marker"] = "foreign"
        if tag == "omitted":
            left.pop()
        if tag == "bad-total":
            left[0]["bytes"] += 1
        if tag == "cut":
            right[0]["done"] -= 1
        if tag == "absent":
            right.pop(0)
        require(bool(app(s, left, right)[0]["errors"]), "false success " + tag)

    def frame(i):
        return dict(socket=4, start=i, end=i + 1, bytes=125000)

    x = {
        "intervals": [dict(streams=[frame(i)], sum=frame(i)) for i in [0, 1, 2]],
        "end": {"sum": {"bytes": 375000}},
    }
    records, dup, partial = iperf_intervals(x, 1, 1, 2)
    require(not partial and not dup and sum(records.values()) == 250000, "iperf aggregate")
    x["intervals"].append(x["intervals"][-1])
    records, dup, partial = iperf_intervals(x, 1, 1, 2)
    require(dup == 1 and sum(records.values()) == 250000, "iperf duplicate")
    x["intervals"].pop()
    x["intervals"].pop()
    require(iperf_intervals(x, 1, 1, 2)[2], "iperf gap")
    require(distribution({0: 1, 1: 2, 2: 2, 125: 5})["half"] == 1, "per-group median")
    print(
        "analyzer: expected 1 Mbit/s, SHA mismatch, interrupted and late flows, missing and duplicate intervals, timeouts, iperf totals and group median OK"
    )


def check():
    prepare()
    fixture_tests()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    require(hard >= 65536, "controller hard FD limit below 65536")
    keys = identity()
    cases = []
    for proto, servers in PAIRS.items():
        for srv in servers:
            cases.append(point(proto, srv))
            if srv == "hopium-core":
                cases.append(point(proto, srv, path="tun"))
    cases.extend(point(rotate=True, limit=x) for x in (1024, 2048))
    # Also validate all distinct batch shapes used by scale.
    for n in (1, 10, 100, 500):
        for path in ("socks", "tun"):
            cases.append(point(n=n, path=path))
    checks = collections.Counter()
    for p in cases:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            make(root, p, keys, "127.0.0.1", "a12bc3")
            for name, fn, how in validate_cli(root, p):
                checks[(name, how)] += 1
            for host in ("origin.test", "localhost"):
                require(
                    sp.run(
                        [
                            "openssl",
                            "verify",
                            "-verify_hostname",
                            host,
                            "-CAfile",
                            root / "A/ca.pem",
                            root / "B/server.pem",
                        ],
                        stdout=sp.DEVNULL,
                        stderr=sp.DEVNULL,
                        timeout=3,
                    ).returncode
                    == 0,
                    "SAN or trust",
                )
            print(p["proto"], p["server"], p["path"], p["n"], p["limit"], "validated")
    print("native checks", sorted(checks.items()), "FD", soft, hard)
