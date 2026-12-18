"""Small synthetic worker snapshots. No external binaries or original lab needed."""

import json
import tempfile
import unittest
from pathlib import Path

from telemetry import NS, SNMP, hoststats


def save_rows(folder, rows):
    (folder / "counters.jsonl").write_text("".join(json.dumps(s) + "\n" for s in rows))


def make_counters(folder, p, role, smoke=False):
    iface = "eth0"
    if not smoke:
        point = folder / "point.json"
        if not point.exists():
            point.write_text(json.dumps(dict(p, iface=iface, ip="10.0.0.1", peer="10.0.0.2")))
        node = json.loads(point.read_text())
        iface = node["iface"]
        before = dict(
            pid=10,
            qdisc="noqueue",
            links=[iface + " UP"],
            test_route=dict(dev=iface, dst=node["peer"], prefsrc=node["ip"]),
        )
        (folder / "before.json").write_text(json.dumps(before))
    closing = "tail" if p["mode"] == "speed" and p.get("tail_s") else "drain"
    phases = (
        ["before", "steady", "after"]
        if smoke
        else (["before"] + ["warm"] * p["warm"] + ["steady"] * p["seconds"] + [closing, "after"])
    )
    rows = []
    for i, phase in enumerate(phases):
        names = set()
        if p["mode"] == "iperf":
            if phase != "after" and (phase != "before" or role == "B"):
                names.add("iperf")
        else:
            if role == "B":
                names.add("target")
            if p["path"] in ("socks", "tun"):
                if role == "A":
                    if p.get("rotate"):
                        names.update(("overlap", "recovery"))
                    if not p.get("rotate") or i - 1 <= 14:
                        names.update(f"client-{k}" for k in range((p["n"] + 124) // 125))
                elif not smoke or phase != "after":
                    names.add("server")
                if role == "B" and p["proto"] == "vless":
                    names.add("cover")
            if not smoke and role == ("B" if p["path"] == "origin" else "A"):
                if phase not in ("before", "after"):
                    names.add("generator")
        procs = {}
        for k in sorted(names):
            pid = (
                100 + int(k[7:])
                if k.startswith("client-")
                else (
                    10
                    + [
                        "target",
                        "server",
                        "cover",
                        "generator",
                        "iperf",
                        "overlap",
                        "recovery",
                    ].index(k)
                )
            )
            procs[k] = dict(
                pid=pid,
                ticks=i,
                tasks=1,
                fds=2,
                rss_kib=32,
                pss_kib=20,
                threads={"1": [k, i, 0, 0]},
            )
        udp = {}
        if p["proto"] == "hy2":
            if "server" in procs:
                udp["server/41"] = dict(pid=11, d=0)
            if role == "A" and phase != "before":
                udp = {
                    f"client-{k // 125}/{k}": dict(pid=100 + k // 125, d=0)
                    for k in range(p["n"])
                    if f"client-{k // 125}" in procs
                }
                if p.get("rotate"):
                    for process, total, at in [
                        ("overlap", min(100, p["limit"] - 1000), 8),
                        ("recovery", 100, 16),
                    ]:
                        if i - 1 >= at:
                            udp.update(
                                {
                                    f"{process}/{k}": dict(pid=procs[process]["pid"], d=0)
                                    for k in range(total)
                                }
                            )
        link = dict(bytes=i, packets=i, dropped=0, errors=0)
        rows.append(
            dict(
                time=p["start"] + (i - 1) * NS + 20_000_000,
                phase=phase,
                hz=100,
                sample_us=10,
                core=dict(cpu=[10 * i, 0, 0, 90 * i, 0, 0, 0, 0]),
                softirq=dict(NET_RX=[i], NET_TX=[i]),
                procs=procs,
                udp=udp,
                links={iface: dict(stats=dict(rx=link, tx=link))},
                snmp=dict.fromkeys(SNMP, i),
                origin=dict.fromkeys(SNMP, i) if role == "B" else {},
                cgroup=dict(memory="100", tasks="4", events=dict(oom_kill=0)),
            )
        )
    save_rows(folder, rows)
    return rows


class TestTelemetry(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.p = dict(
            start=10 * NS, proto="hy2", path="socks", mode="speed", n=2, warm=1, seconds=2, tail_s=1
        )

    def check(self, rows, role="A", complete=False, smoke=False):
        save_rows(self.folder, rows)
        result = hoststats(self.folder, self.p, role, smoke)
        self.assertEqual(result["complete"], complete, result["errors"])
        return result

    def test_jitter_and_sockets(self):
        rows = make_counters(self.folder, self.p, "A")
        rows[2]["time"] += 160_000_000
        result = self.check(rows, complete=True)
        self.assertEqual(result["client_udp_socket_min"], 2)
        self.assertIn("tail", result["phases"])
        del rows[3]["udp"]["client-0/1"]
        result = self.check(rows)
        self.assertEqual(result["client_udp_socket_peak"], 2)
        self.assertEqual(result["client_udp_socket_at_steady"], [2, 1])
        self.assertEqual(result["client_udp_socket_min"], 1)

    def test_missing_steady_and_gap(self):
        rows = make_counters(self.folder, self.p, "B")
        full = self.check(rows, "B", True)
        self.assertEqual(full["server_udp_socket_min"], 1)
        del rows[2]
        result = self.check(rows, "B")
        self.assertEqual(result["missing_seconds"], [1])
        self.assertEqual(len(result["gaps_ns"]), 1)
        self.assertEqual(result["server_udp_socket_at_steady"], [None, 1])
        self.assertIsNone(result["server_udp_socket_min"])

    def test_tail_and_original_capture(self):
        rows = make_counters(self.folder, self.p, "A")
        rows[-2]["phase"] = "drain"
        del rows[-2]["procs"]["generator"]
        self.check(rows)
        del self.p["tail_s"]
        result = self.check(rows, complete=True)
        self.assertNotIn("tail", result["phases"])

    def test_changed_route_or_pid(self):
        rows = make_counters(self.folder, self.p, "B")
        file = self.folder / "before.json"
        before = json.loads(file.read_text())
        before["test_route"]["dev"] = "different"
        file.write_text(json.dumps(before))
        self.assertIn("before.json", " ".join(self.check(rows, "B")["errors"]))
        rows = make_counters(self.folder, self.p, "B")
        rows[3]["procs"]["target"]["pid"] += 100
        self.assertIn("restarted", " ".join(self.check(rows, "B")["errors"]))

    def test_gap_without_missing_slot_and_duplicate(self):
        rows = make_counters(self.folder, self.p, "A")
        rows[2]["time"] -= 300_000_000
        rows[3]["time"] += 300_000_000
        self.assertTrue(self.check(rows)["gaps_ns"])
        rows = make_counters(self.folder, self.p, "A")
        rows.insert(3, rows[2])
        self.assertIn("duplicate", " ".join(self.check(rows)["errors"]))

    def test_missing_process(self):
        for role, name, i in [
            ("A", "client-0", 3),
            ("B", "server", 2),
            ("B", "target", 2),
            ("A", "generator", 4),
        ]:
            with self.subTest(role=role, name=name):
                rows = make_counters(self.folder, self.p, role)
                del rows[i]["procs"][name]
                self.assertIn(name, " ".join(self.check(rows, role)["errors"]))

    def test_damaged_and_missing_inputs(self):
        rows = make_counters(self.folder, self.p, "A")
        (self.folder / "before.json").unlink()
        self.assertIn("before.json", " ".join(self.check(rows)["errors"]))
        rows = make_counters(self.folder, self.p, "A")
        del rows[2]["snmp"]["UdpInErrors"]
        self.check(rows)
        f = self.folder / "counters.jsonl"
        f.write_text("{")
        self.assertFalse(hoststats(self.folder, self.p, "A")["complete"])
        f.unlink()
        self.assertFalse(hoststats(self.folder, self.p, "A")["complete"])

    def test_smoke_negative_and_integrity(self):
        self.p.update(mode="integrity", warm=0, probes=4)
        rows = make_counters(self.folder, self.p, "B", smoke=True)
        self.check(rows, "B", True, smoke=True)
        del rows[1]
        self.check(rows, "B", smoke=True)
        rows = make_counters(self.folder, self.p, "A")
        del rows[-2]
        rows[-1]["time"] -= 1_300_000_000
        self.check(rows, complete=True)

    def test_iperf_and_origin(self):
        self.p.update(path="direct", proto="udp", mode="iperf")
        for role in "AB":
            rows = make_counters(self.folder, self.p, role)
            self.check(rows, role, True)
            del rows[-2]["procs"]["iperf"]
            self.check(rows, role)
        self.p.update(path="origin", mode="speed", proto="https")
        for role in "AB":
            rows = make_counters(self.folder, self.p, role)
            self.check(rows, role, True)


if __name__ == "__main__":
    unittest.main()
