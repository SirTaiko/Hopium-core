"""Small deterministic fixtures for hbench v2. Never contact an endpoint."""

import csv
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import evidence
from control import receipt, recollect
from plans import check_clock_budget, point, select, volume
from profiles import ROOT, VETH, read, save
from reporting import app, baseline, rows, write_report
from test_telemetry import make_counters, save_rows
from test_holds import fixture as idle_fixture

NS = 10**9
RUN = "h" + "a" * 16


def flow_plan(direction="both", n=2):
    item = point(n=n, direction=direction, rate=1, seconds=2, warm=1, probes=0, key="p001")
    return dict(
        item,
        start=30 * NS + 123,
        id=RUN + "-p001",
        local=True,
        port=32473,
        host="10.0.0.2",
        listen="0.0.0.0",
        source="10.0.0.1",
        dest="",
        memory_mib=4096,
        tasks_max=4096,
    )


def flows(p, offset=0):
    a, b = [], []
    for way in ("up", "down") if p["dir"] == "both" else (p["dir"],):
        for i in range(1 if p.get("fast") else p["n"]):
            for dest, side in [(a, "A"), (b, "B")]:
                sending = (way == "up") == (side == "A")
                # Only the receiver's two bins belong in the numerator.
                start = p["start"] + (offset * 10**6 if side == "B" else 0)
                data = dict(
                    kind="flow",
                    marker=p["id"],
                    id=i,
                    op="speed",
                    dir=way,
                    role="send" if sending else "recv",
                    seq=0,
                    begin=start,
                    first=start + NS // 4,
                    done=start + 4 * NS,
                    bytes=500000,
                    bins=[100000, 100000] if sending else [120000, 130000],
                    warm=150000 if sending else 125000,
                    tail=150000 if sending else 125000,
                    tls=772,
                )
                if side == "B":
                    data["peer"] = VETH
                dest.append(data)
    return a, b


class Timing(unittest.TestCase):
    def test_signed_skew(self):
        for way in ["up", "down", "both"]:
            p = flow_plan(way)
            for delta in [-90, -25, -2, 0, 2, 25, 90]:
                with self.subTest(direction=way, skew=delta):
                    res, _ = app(p, *flows(p, delta))
                    self.assertFalse(res["errors"])
                    for v in res["directions"].values():
                        self.assertEqual((v["expected"], v["measured"], v["mbps"]), (2, 2, 2))
                        self.assertEqual(v["interval_bytes"], [240000, 260000])
                        self.assertEqual(
                            v["warm_bytes"] + v["tail_bytes"] + v["window_bytes"], v["sent"]
                        )
                        self.assertEqual(v["received"], 1000000)

    def test_early_late_empty_and_bad_tail(self):
        p = flow_plan("up", 1)
        for side in range(2):
            for fault in [
                dict(done=p["start"] + 3 * NS - 1),
                dict(first=p["start"] + NS + 1),
                dict(done=p["start"] + 3 * NS + 1),
                dict(first=0),
                dict(error="io"),
                dict(bytes=0),
                dict(bins=[1]),
                dict(bins=[0, 0], warm=250000, tail=250000),
                dict(tail=0, warm=300000 if side == 0 else 250000),
                dict(tls=0),
                dict(bytes=500001),
                dict(marker="foreign"),
            ]:
                with self.subTest(side=side, fault=fault):
                    events = flows(p)
                    events[side][0].update(fault)
                    res, _ = app(p, *events)
                    self.assertTrue(res["errors"])
                    v = res["directions"]["up"]
                    self.assertEqual(v["measured"], 0)
                    self.assertIsNone(v["mbps"])
                    self.assertIsNone(v["interval_bytes"])

    def test_partial_and_duplicate(self):
        p = flow_plan("both")
        for fault in ("duplicate", "missing", "wrong-side", "op"):
            with self.subTest(fault=fault):
                a, b = flows(p)
                if fault == "duplicate":
                    a.append(a[0])
                if fault == "missing":
                    b.pop(0)
                if fault == "wrong-side":
                    b[0]["role"] = "send"
                if fault == "op":
                    b[0]["op"] = "hold"
                res, _ = app(p, a, b)
                self.assertTrue(res["errors"])
                if fault != "op":
                    self.assertEqual(res["directions"]["up"]["measured"], 1)
                self.assertEqual(res["directions"]["down"]["measured"], 2)

    def test_legacy_is_strict(self):
        p = flow_plan("up", 1)
        del p["tail_s"]
        a, b = flows(p)
        for e in a + b:
            e.update(done=p["start"] + 3 * NS, bytes=375000, warm=375000 - sum(e["bins"]), tail=0)
        self.assertFalse(app(p, a, b)[0]["errors"])
        b[0]["done"] -= 1
        self.assertIsNone(app(p, a, b)[0]["directions"]["up"]["mbps"])

    def test_clock_bound_and_volume(self):
        p = flow_plan()
        clock = {r: dict(offset_ms=0, uncertainty_ms=250) for r in "AB"}
        self.assertEqual(check_clock_budget(p, clock), 900)
        self.assertEqual(volume(p), 0.002)
        for case in [dict(p, tail_s=0.9), dict(p, tail_s=0)]:
            with self.assertRaisesRegex(ValueError, "clock synchronization"):
                check_clock_budget(case, clock)
        for bad in [None, dict(B={}), dict(clock, B=dict(offset_ms=110, uncertainty_ms=1))]:
            with self.assertRaisesRegex(ValueError, "clock synchronization"):
                check_clock_budget(p, bad)
        self.assertTrue(all(("tail_s" in x) == (x["mode"] == "speed") for x in select("quick")))

    def test_fast_counts_only_payload(self):
        p = flow_plan("down", 1000)
        p.update(fast=True)
        _, a, b = idle_fixture(fast=True)
        p["start"] = 100 * NS
        p["id"] = "synthetic"
        p["warm"] = 1
        ga, gb = flows(p)
        res, _ = app(p, a + ga, b + gb)
        self.assertFalse(res["errors"])
        self.assertEqual(res["directions"]["down"]["measured"], 1)
        self.assertEqual(res["holds"]["0"]["successful"], 999)


def doctors():
    return {
        r: dict(
            iface="eth0",
            id=r,
            mtu=1500,
            route=dict(dev="eth0", dst="10.0.0." + str(3 - i), prefsrc="10.0.0." + str(i)),
        )
        for i, r in enumerate("AB", 1)
    }


def miniature(folder):
    p = flow_plan()
    plan = {k: v for k, v in p.items() if k not in evidence.RUNTIME}
    build = read(ROOT / "manifest.json")
    save(
        folder / "run.json",
        dict(id=RUN, stage="local-only", local=True, points=[plan], manifest=build),
    )
    d = folder / "p001"
    d.mkdir()
    save(d / "point.json", p)
    tools = {k: build["binaries"][k] for k in ("hopium-core", "hbench")}
    release = "".join(v["sha256"] + "  bin/" + k + "\n" for k, v in tools.items()).encode()
    releases = {r: hashlib.sha256(release).hexdigest() for r in "AB"}
    save(folder / "deployment.json", {r: dict(checksum=releases[r]) for r in "AB"})
    save(folder / "doctor.json", doctors())
    clock = {r: dict(offset_ms=0, uncertainty_ms=1) for r in "AB"}
    save(
        d / "manifest.json",
        dict(
            run_id=RUN,
            key=p["key"],
            build=build["git_head"],
            clock=clock,
            releases=releases,
            diff_sha256=build["diff_sha256"],
            mode="TLS 1.3",
            binaries=tools,
        ),
    )
    for role, events in zip("AB", flows(p)):
        node = d / role
        node.mkdir()
        ip, peer = (p["source"], p["host"]) if role == "A" else (p["host"], p["source"])
        save(node / "point.json", dict(p, role=role, ip=ip, peer=peer, iface="eth0"))
        save(node / "release.sha256", release)
        save(node / "result.json", dict(id=p["id"], point=p["key"], phase="done", error=""))
        save(node / "clean.json", dict(restored=True))
        logs = dict(server=dict(quic_peer_limit="2048", profile="server")) if role == "B" else {}
        save(
            node / "resources.json",
            dict(
                exit=dict(generator=0),
                logs=logs,
                actual_start_ns=p["start"],
                actual_done_ns=p["start"] + 4 * NS,
            ),
        )
        save(
            node / ("generator.jsonl" if role == "A" else "target.jsonl"),
            "".join(json.dumps(e) + "\n" for e in events).encode(),
        )
        make_counters(node, p, role)
    seal(d)
    return d


def seal(d):
    save(d / "controller.json", receipt(d, read(d / "point.json"), dict(A=True, B=True), 6))


class Evidence(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.d = miniature(self.folder)

    def check(self, expected, app_ok=False):
        self.assertEqual(write_report(self.folder), expected)
        summary = read(self.folder / "summary.json")
        self.assertIs(summary["ok"], expected)
        self.assertFalse(summary["baseline_eligible"])
        self.assertEqual(bool(summary["ranges"]), expected)
        self.assertEqual(summary["points"][0]["application_complete"], expected or app_ok)
        with (self.folder / "runs.csv").open(encoding="utf-8-sig") as f:
            data = list(csv.DictReader(f))
        self.assertTrue(data and all(row["valid"] == str(expected) for row in data))
        self.assertIn(
            "Все выбранные" if expected else "Неполный прогон",
            (self.folder / "report.html").read_text(),
        )
        return summary["points"][0]

    def test_success_and_public_cli(self):
        self.check(True)
        for good in (True, False):
            if not good:
                save(self.folder / "aborted", dict(error="lost lease"))
            run = subprocess.run(
                [ROOT / "lab", "report", "--input", self.folder], capture_output=True, timeout=5
            )
            self.assertEqual(run.returncode, 0 if good else 1)
            self.check(good, app_ok=True)

    def test_plan_and_scenario_fields(self):
        for name, value in [
            ("n", 1000),
            ("n", True),
            ("mode", "hold"),
            ("dir", "down"),
            ("server", "other"),
            ("path", "tun"),
            ("proto", "vless"),
            ("limit", 1024),
            ("mbps", 5),
            ("mtu", 8910),
            ("warm", 4),
            ("seconds", 1),
            ("probes", 1),
            ("delay", 0),
            ("fast", True),
            ("tail_s", 0),
            ("rotate", True),
            ("key", "../outside"),
        ]:
            with self.subTest(name=name):
                f = self.folder / "run.json"
                doc = read(f)
                changed = dict(doc, points=[dict(doc["points"][0], **{name: value})])
                save(f, changed)
                self.check(False)
                save(f, doc)

    def test_manifest_workers_and_foreign_results(self):
        for file, name, value in [
            ("manifest.json", "build", "foreign"),
            ("manifest.json", "key", "p002"),
            ("manifest.json", "binaries", {}),
            ("manifest.json", "run_id", "foreign"),
            ("A/point.json", "role", "B"),
            ("B/point.json", "n", 1),
            ("A/point.json", "mbps", 2),
            ("A/point.json", "start", 1),
            ("B/result.json", "id", "other"),
            ("B/clean.json", "restored", False),
            ("B/result.json", "phase", "failed"),
            ("point.json", "id", "foreign"),
        ]:
            with self.subTest(file=file, name=name):
                f = self.d / file
                doc = read(f)
                save(f, dict(doc, **{name: value}))
                seal(self.d)
                self.check(False)
                save(f, doc)
                seal(self.d)
        save(self.d / "A/release.sha256", b"changed")
        seal(self.d)
        self.check(False)

    def test_missing_files_and_stale_baseline(self):
        self.check(True)
        for name in (
            "manifest.json",
            "controller.json",
            "A/generator.jsonl",
            "B/target.jsonl",
            "B/result.json",
            "A/point.json",
            "B/resources.json",
            "A/clean.json",
        ):
            with self.subTest(name=name):
                f = self.d / name
                old = f.read_bytes()
                f.unlink()
                self.check(False)
                save(f, old)
        doc = read(self.folder / "run.json")
        save(self.folder / "run.json", dict(doc, stage="quick", local=False))
        save(self.folder / "summary.json", dict(ok=True, points=[], run=doc))
        with self.assertRaises(ValueError):
            baseline(self.folder, doc)

    def test_counters_independent(self):
        for label in "AB":
            d = self.d / label
            old = rows(d / "counters.jsonl")
            for seq in (old[:2] + old[3:], []):
                save_rows(d, seq)
                result = self.check(False, True)
                self.assertEqual(result["directions"]["up"]["window_bytes"], 500000)
                self.assertFalse(result["telemetry_complete"])
                self.assertFalse(result["cause_confirmed"])
            save_rows(d, old)
            seal(self.d)
        self.check(True)

    def test_bad_top_level_does_not_retain_success(self):
        for name in ("run.json", "p001/point.json"):
            self.check(True)
            path = self.folder / name
            original = path.read_bytes()
            save(path, b"{")
            self.assertFalse(write_report(self.folder))
            self.assertFalse(read(self.folder / "summary.json")["ok"])
            self.assertNotIn("Все выбранные", (self.folder / "report.html").read_text())
            save(path, original)

    def test_rotation_pair(self):
        info = read(self.folder / "run.json")
        info.update(
            stage="diagnose", case="rotation", local=False, points=select("diagnose", "rotation")
        )
        save(self.folder / "run.json", info)
        for plan in info["points"]:
            key = plan["key"]
            d = self.folder / key
            shutil.copytree(self.d, d)
            source, gen, target = idle_fixture(plan["limit"])
            p = read(d / "point.json")
            del p["tail_s"], p["local"]
            p.update(plan, start=source["start"], id=RUN + "-" + key)
            save(d / "point.json", p)
            save(d / "manifest.json", dict(read(d / "manifest.json"), key=key))
            for role, events, name in [("A", gen, "generator"), ("B", target, "target")]:
                node = d / role
                q = read(node / "point.json")
                save(node / "point.json", dict(p, **{k: q[k] for k in evidence.ROLE}))
                save(node / "result.json", dict(point=key, id=p["id"], phase="done", error=""))
                resources = read(node / "resources.json")
                resources.update(actual_start_ns=p["start"], actual_done_ns=p["start"] + 21 * NS)
                if role == "A":
                    resources["retired_ns"] = p["start"] + 14 * NS + 500000000
                else:
                    resources["logs"]["server"]["quic_peer_limit"] = str(p["limit"])
                save(node / "resources.json", resources)
                make_counters(node, p, role)
                save(
                    node / (name + ".jsonl"),
                    "".join(json.dumps(dict(e, marker=p["id"])) + "\n" for e in events).encode(),
                )
            seal(d)
        self.assertTrue(
            write_report(self.folder),
            [r["errors"] for r in read(self.folder / "summary.json")["points"]],
        )
        data = read(self.folder / "summary.json")
        self.assertEqual(data["rotation_confirmed_delta"], 76)
        self.assertEqual([x["peak"] for x in data["rotation"]], [1024, 1100])
        self.assertTrue(all(x["cause"] == "unconfirmed" for x in data["rotation"]))
        path = d / "A/resources.json"
        save(path, dict(read(path), retired_ns=p["start"] + 17 * NS))
        seal(d)
        self.assertFalse(write_report(self.folder))
        self.assertIsNone(read(self.folder / "summary.json")["rotation_confirmed_delta"])

    def test_authentication(self):
        path = self.d / "B/resources.json"
        doc = read(path)
        doc["logs"]["server"]["authentication failed"] = 1
        save(path, doc)
        seal(self.d)
        self.check(False)

    def test_partial_recollection_and_recovery(self):
        d = self.d
        control = read(d / "controller.json")
        control["error"] = "partial collection"
        control["fetched"]["A"] = False
        save(d / "controller.json", control)
        save(self.folder / "aborted", dict(reason="partial collection"))
        self.check(False)

        class Link:
            def __init__(self, role):
                self.role = role
                self.absent = False

            def collect(self, run, key, folder):
                if not self.absent:
                    shutil.copytree(d / self.role, folder / "p001" / self.role)
                return True

        links = {r: Link(r) for r in "AB"}
        links["A"].absent = True
        self.assertFalse(recollect(links, RUN, self.folder))
        self.check(False)
        links["A"].absent = False
        self.assertTrue(recollect(links, RUN, self.folder))
        self.check(True)
        self.assertEqual(read(d / "controller.json")["initial"], control)
        self.assertEqual(len(rows(d / "collection-history.jsonl")), 2)
        links["B"].absent = True
        self.assertFalse(recollect(links, RUN, self.folder))
        self.check(False)
        links["B"].absent = False
        self.assertTrue(recollect(links, RUN, self.folder))
        self.check(True)
        save(self.folder / "aborted", dict(reason="lost lease"))
        self.check(False, True)


if __name__ == "__main__":
    unittest.main()
