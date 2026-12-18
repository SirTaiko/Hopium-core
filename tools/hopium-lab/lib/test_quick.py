"""Offline regression for the packaged quick schedule. Only synthetic files."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import local

import evidence
from control import payload, payload_point, receipt
from profiles import ROOT, VETH, read, save
from reporting import write_report, baseline
from test_reporting import NS, RUN, flows, doctors
from test_telemetry import make_counters


def application(d, p):
    a, b = flows(p)
    unit = (p["mbps"] or 1) * 125000
    duration = p["warm"] + p["seconds"] + p.get("tail_s", 0)
    for e in a + b:
        if p["mode"] == "speed":
            e.update(
                bins=[unit] * p["seconds"],
                warm=unit * p["warm"],
                tail=unit,
                bytes=unit * duration,
                done=p["start"] + duration * NS,
            )
        else:
            del e["bins"]
            e.update(
                op="integrity",
                warm=0,
                tail=0,
                bytes=65536,
                hash=hashlib.sha256(bytes(65536)).hexdigest(),
                done=p["start"] + NS // 2,
            )
    for i in range(p["probes"]):
        at = p["start"] + (p["warm"] * NS + i * p["seconds"] * NS // p["probes"])
        probe = dict(
            id=i * 17 % p["n"],
            seq=i,
            op="probe",
            dir="down",
            tls=772,
            marker=p["id"],
            begin=at,
            done=at + 2_000_000,
        )
        a.append(dict(probe, kind="probe", role="recv"))
        b.append(dict(probe, kind="target-probe", role="send"))
    for item in b:
        item["peer"] = p["source"] if p["path"] == "direct" else VETH
    generator = "B" if p["path"] == "origin" else "A"
    for path, events in ((d / generator / "generator.jsonl", a), (d / "B/target.jsonl", b)):
        save(path, "".join(json.dumps(e) + "\n" for e in events).encode())


def direct_control(p, role):
    n = p["n"]
    count = p["warm"] + p["seconds"] + 1
    unit = (p["mbps"] or 400) * 125000 // n
    intervals = [
        dict(streams=[dict(socket=i + 5, start=t, end=t + 1, bytes=unit) for i in range(n)])
        for t in range(count)
    ]
    total = "sum_sent" if (role == "A") == (p["dir"] == "up") else "sum_received"
    return dict(intervals=intervals, end={total: dict(bytes=unit * n * count, seconds=count)})


def synthesize(root, info, plan, index):
    inv = dict(A=dict(ip="10.0.0.1"), B=dict(ip="10.0.0.2"), memory_mib=6144, tasks_max=8192)
    p = payload_point(info, plan, inv, {}, (index + 1) * 60 * NS)
    d = root / p["key"]
    d.mkdir()
    save(d / "point.json", p)
    build = info["manifest"]
    iperf = p["mode"] == "iperf"
    names = {"iperf3"} if iperf else {"hbench"}
    if p["path"] in ("socks", "tun"):
        names.update(("hopium-core", p["server"]))
    releases = {}
    for role, other in (("A", "B"), ("B", "A")):
        node = d / role
        node.mkdir()
        _, proof, releases[role] = payload(role)
        save(node / "release.sha256", proof)
        save(
            node / "point.json",
            dict(p, role=role, ip=inv[role]["ip"], peer=inv[other]["ip"], iface="eth0"),
        )
        save(node / "result.json", dict(id=p["id"], point=p["key"], phase="done", error=""))
        save(node / "clean.json", dict(restored=True))
        logs = {}
        if role == "B" and p["server"] == "hopium-core" and p["proto"] == "hy2":
            logs["server"] = dict(quic_peer_limit=str(p["limit"]), profile="server")
        exits = {}
        if iperf:
            save(node / "iperf.jsonl", direct_control(p, role))
            exits["iperf"] = 0
        elif role == ("B" if p["path"] == "origin" else "A"):
            exits["generator"] = 0
        save(node / "resources.json", dict(exit=exits, logs=logs, actual_start_ns=p["start"]))
        make_counters(node, p, role)
    if not iperf:
        application(d, p)
    save(
        d / "manifest.json",
        dict(
            run_id=RUN,
            key=p["key"],
            build=build["git_head"],
            diff_sha256=build["diff_sha256"],
            clock={r: dict(offset_ms=0, uncertainty_ms=5) for r in "AB"},
            releases=releases,
            binaries={k: build["binaries"][k] for k in names},
            mode="direct" if iperf else "TLS 1.3",
        ),
    )
    save(d / "controller.json", receipt(d, p, dict(A=True, B=True), 35))


class Quick(unittest.TestCase):
    def test_smoke_without_worker_files(self):
        def fake_launch(work, p, d):
            p["start"] = NS
            for role in "AB":
                node = d / role
                node.mkdir()
                logs = {"server": dict(quic_peer_limit="2048", profile="server")}
                save(node / "resources.json", dict(logs=logs, exit=dict(generator=0, negative=0)))
                make_counters(node, p, role, smoke=True)
            application(d, p)
            save(d / "point.json", p)
            save(
                d / "A/negative.jsonl",
                dict(kind="negative", marker=p["id"], error="timeout", bytes=0),
            )

        with tempfile.TemporaryDirectory() as work, patch.object(local, "launch", fake_launch):
            root = Path(work) / "matrix"
            local.matrix(root)
            self.assertTrue(write_report(root))
            (root / "p001/A/negative.jsonl").unlink()
            self.assertFalse(write_report(root))
            self.assertFalse(read(root / "summary.json")["points"][0]["ok"])

    def test_synthetic_quick(self):
        points = read(ROOT / "scenarios/quick.json")
        info = dict(
            id=RUN, stage="quick", case=None, points=points, manifest=read(ROOT / "manifest.json")
        )
        self.assertIsNone(evidence.plan_error(info))
        self.assertTrue(evidence.plan_error(dict(info, points=points[:-1])))
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            save(root / "run.json", info)
            save(root / "doctor.json", doctors())
            for i, plan in enumerate(points):
                synthesize(root, info, plan, i)
            valid = write_report(root)  # Runs evidence.check on every point.
            result = read(root / "summary.json")
            self.assertTrue(
                valid, [(p["point"]["key"], p["errors"]) for p in result["points"] if not p["ok"]]
            )
            self.assertTrue(result["baseline_eligible"])
            self.assertEqual(len(result["reference_mbps"]), 6)
            for record in result["points"]:
                p = record["point"]
                for stats in record["directions"].values():
                    if p["mode"] == "integrity":
                        self.assertEqual(stats["complete_sha256"], p["n"])
                    else:
                        rate = (
                            (p["mbps"] or 400)
                            if p["mode"] == "iperf"
                            else (p["mbps"] or 1) * p["n"]
                        )
                        self.assertEqual(stats["measured"], p["n"])
                        self.assertAlmostEqual(stats["mbps"], rate)

            # An old successful summary is never enough to serve as a baseline.
            unchanged = root / "p001/B/intervals.jsonl"
            unchanged.write_text("unchanged")
            (root / "p001/B/counters.jsonl").unlink()
            with self.assertRaisesRegex(ValueError, "incomplete quick data"):
                baseline(root, info)
            self.assertEqual(unchanged.read_text(), "unchanged")


if __name__ == "__main__":
    unittest.main()
