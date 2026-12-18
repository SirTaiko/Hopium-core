"""Generated events only. No clients, endpoints or network namespaces."""

import unittest

from holds import holds, simultaneous
from profiles import VETH
from reporting import app


SECOND = 10**9


def fixture(limit=1024, error="socks", fast=False):
    p = dict(
        id="synthetic",
        mode="speed" if fast else "hold",
        rotate=not fast,
        fast=fast,
        n=1000,
        limit=limit,
        proto="hy2",
        server="hopium-core",
        path="socks",
        probes=0,
        dir="down",
        start=100 * SECOND,
        warm=5,
        seconds=15 if fast else 17,
    )
    a, b = [], []
    waves = (
        [(range(1, 1000), 0, 21)]
        if fast
        else [
            (range(1000), 0, 14),
            (range(100), 8, 12),
            (range(100), 16, 21),
        ]
    )
    for seq, (ids, begin, done) in enumerate(waves):
        for i in ids:
            key = dict(seq=seq, id=i, marker=p["id"])
            event = dict(
                **key,
                op="hold",
                dir="down",
                begin=p["start"] + begin * SECOND,
                done=p["start"] + done * SECOND,
                tls=772,
            )
            client = dict(**event, kind="hold", role="recv")
            if seq == 1 and limit == 1024 and i >= 24:
                client.update(error=error, tls=0)
            else:
                a.append(dict(**key, kind="accepted", time=event["begin"] + SECOND))
                b.append(dict(**event, kind="target-hold", peer=VETH, role="send"))
            a.append(client)
    return p, a, b


def entry(rows, seq, i, kind="hold"):
    return next(e for e in rows if (e["seq"], e["id"], e["kind"]) == (seq, i, kind))


class RotationTests(unittest.TestCase):
    def test_observations_without_attribution(self):
        for limit, error, peak in [
            (1024, "socks", 1024),
            (1024, "timeout", 1024),
            (2048, None, 1100),
        ]:
            with self.subTest(limit=limit, fault=error):
                result, _ = app(*fixture(limit, error))
                self.assertEqual(result["errors"], [])
                h = result["holds"]
                self.assertEqual(h["peak_confirmed"], peak)
                self.assertEqual(h["admission_cause"], "unconfirmed")
                self.assertEqual(h["0"]["successful"], 1000)
                self.assertEqual(h["1"]["attempts"], 100)
                self.assertEqual(h["1"]["successful"], peak - 1000)
                self.assertEqual(h["1"]["cause_unconfirmed"], 1100 - peak)
                self.assertEqual(h["1"]["rejected"], 76 if error == "socks" else 0)
                self.assertEqual(h["1"]["timeouts"], 76 if error == "timeout" else 0)
                self.assertEqual(h["1"]["other_errors"], 0)
                self.assertEqual(h["2"]["successful"], 100)
                self.assertLess(h["last_base_done_ns"], h["first_recovery_ns"])

    def test_arbitrary_failures_are_fatal_even_with_expected_peak(self):
        for fault in ("tls", "hash", "status", "auth", "marker", "integrity", "io"):
            with self.subTest(fault=fault):
                result, _ = app(*fixture(error=fault))
                self.assertTrue(result["errors"])
                h = result["holds"]
                self.assertEqual(h["peak_confirmed"], 1024)
                self.assertEqual(h["1"]["other_errors"], 76)
                self.assertEqual(h["1"]["cause_unconfirmed"], 0)

    def test_timeout_after_admission_is_a_broken_response(self):
        p, a, b = fixture(error="timeout")
        entry(a, 1, 24).update(tls=772)
        result, _ = app(p, a, b)
        self.assertTrue(result["errors"])
        self.assertEqual(result["holds"]["1"]["other_errors"], 1)

    def test_exact_profiles_and_single_matching_evidence(self):
        for seq, i, kind in [
            (0, 999, "hold"),
            (1, 99, "hold"),
            (2, 0, "hold"),
            (0, 1, "accepted"),
            (1, 1, "target-hold"),
        ]:
            with self.subTest(seq=seq, kind=kind):
                p, a, b = fixture()
                rows = b if kind == "target-hold" else a
                row = entry(rows, seq, i, kind)
                rows.append(row.copy())
                self.assertTrue(app(p, a, b)[0]["errors"])
                rows.pop()
                rows.remove(row)
                self.assertTrue(app(p, a, b)[0]["errors"])

    def test_wrong_marker_target_error_or_unplanned_wave(self):
        p, a, b = fixture()
        entry(a, 1, 23, "accepted")["marker"] = "alien"
        self.assertTrue(app(p, a, b)[0]["errors"])
        p, a, b = fixture()
        entry(b, 1, 23, "target-hold")["error"] = "tls"
        self.assertTrue(app(p, a, b)[0]["errors"])
        p, a, b = fixture()
        a.append(dict(entry(a, 1, 24), seq=3))
        self.assertTrue(app(p, a, b)[0]["errors"])

    def test_all_extra_attempts_inside_baseline_and_recovery_after_release(self):
        for seq, i, field, second in [
            (1, 99, "begin", 0),
            (1, 99, "done", 15),
            (2, 0, "begin", 13),
            (0, 999, "done", 9),
        ]:
            with self.subTest(seq=seq, field=field):
                p, a, b = fixture()
                entry(a, seq, i)[field] = p["start"] + second * SECOND
                self.assertTrue(app(p, a, b)[0]["errors"])
        self.assertEqual(simultaneous([(1, 4), (4, 5)]), 1)

    def test_recovery_requires_all_one_hundred(self):
        p, a, b = fixture()
        a.remove(entry(a, 2, 99, "accepted"))
        b.remove(entry(b, 2, 99, "target-hold"))
        entry(a, 2, 99).update(error="timeout", tls=0)
        self.assertTrue(app(p, a, b)[0]["errors"])

    def test_fast_needs_999_idle_profiles_throughout_the_window(self):
        p, a, b = fixture(2048, fast=True)
        errors = []
        self.assertEqual(holds(a, b, p, errors)["peak_confirmed"], 999)
        self.assertEqual(errors, [])
        entry(a, 0, 5, "accepted")["time"] = p["start"] + p["warm"] * SECOND + 1
        self.assertEqual(holds(a, b, p, errors)["peak_confirmed"], 999)
        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
