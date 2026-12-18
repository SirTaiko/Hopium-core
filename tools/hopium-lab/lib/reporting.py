"""Offline fail-closed reporter. No inventory or network needed."""

import collections as co
import csv
import html
import json
import math
import re
import statistics as st
from pathlib import Path

import evidence
from holds import holds, simultaneous as simultaneous
from plans import MAX_NODE_ERROR_MS
from telemetry import hoststats
from profiles import VETH, read, require, save


def rows(path):
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


def table(path, items):
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        keys = list(dict.fromkeys(k for r in items for k in r))
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for r in items:
            w.writerow(
                {
                    k: json.dumps(v, sort_keys=True, ensure_ascii=False)
                    if isinstance(v, (list, dict))
                    else v
                    for k, v in r.items()
                }
            )


# Nearest rank and within-group comparison retained from the previous lab.
def q(seq, p):
    x = sorted(seq)
    if not x:
        return None
    return x[max(0, math.ceil(p * len(x)) - 1)]


def distribution(rates):
    groups = co.defaultdict(list)
    for i, v in rates.items():
        groups[i // 125].append(v)
    med = {g: st.median(v) for g, v in groups.items()}
    half = sum(med[i // 125] > 0 and 0.45 <= v / med[i // 125] <= 0.55 for i, v in rates.items())
    vs = list(rates.values())
    return dict(
        p5=q(vs, 0.05),
        p50=q(vs, 0.5),
        minimum=min(vs, default=None),
        stalled=vs.count(0),
        half=half,
        half_pct=100 * half / len(vs) if vs else None,
        groups=med,
    )


def probes(a, b, p, errors):
    n = p.get("probes", 0)
    actual = [e for e in a if e["kind"] == "probe"]
    started = {e["seq"] for e in actual}
    ok = [e for e in actual if not e.get("error")]
    expected = {
        (e["seq"], e["id"]) for e in b if e["kind"] == "target-probe" and not e.get("error")
    }
    if started != set(range(n)) or len(actual) != n or len(ok) != n:
        errors.append("missed or failed probes")
    if (
        expected != {(e["seq"], e["id"]) for e in ok}
        or len([e for e in b if e["kind"] == "target-probe"]) != n
        or expected != {(i, i * 17 % p["n"]) for i in range(n)}
    ):
        errors.append("unconfirmed probes")
    latency = [(e["done"] - e["begin"]) / 1e6 for e in ok]
    return dict(
        planned=n,
        started=len(actual),
        succeeded=len(ok),
        missed=len(set(range(n)) - started),
        timeouts=sum(e.get("error") == "timeout" for e in actual),
        errors=len(actual) - len(ok),
        p50_ms=q(latency, 0.50),
        p95_ms=q(latency, 0.95),
        p99_ms=q(latency, 0.99),
    )


def app(p, a, b):
    errors = []
    profiles = []
    summary = {}
    if any(x.get("marker") != p["id"] for x in a + b):
        errors.append("marker mismatch")
    if any(x.get("error") == "hash" for x in a + b):
        errors.append("hash mismatch")
    want_peer = (
        "127.0.0.1" if p.get("plain_local") else p["source"] if p["path"] == "direct" else VETH
    )
    if not b or any(x.get("peer") != want_peer for x in b):
        errors.append("target path mismatch")
    if any(
        x.get("tls") != 772
        for x in a + b
        if not x.get("error") and x["kind"] not in ("accepted", "skipped")
    ):
        errors.append("TLS not verified")
    probesummary = probes(a, b, p, errors)
    held = holds(a, b, p, errors)
    dirs = [] if p.get("rotate") else ["up", "down"] if p["dir"] == "both" else [p["dir"]]
    ids = set(range(1 if p.get("fast") else p["n"]))
    misplaced = set()
    for side, events in (("generator", a), ("target", b)):
        allowed = (
            {"flow", "probe", "accepted", "hold"}
            if side == "generator"
            else {"flow", "target-probe", "target-hold"}
        )
        for x in events:
            if x["kind"] not in allowed:
                errors.append("unexpected or skipped event")
            elif x["kind"] == "flow":
                sending = (x["dir"] == "up") == (side == "generator")
                if (
                    x["dir"] not in dirs
                    or x["role"] != ("send" if sending else "recv")
                    or x.get("op", p["mode"]) != p["mode"]
                    or type(x["id"]) is not int
                ):
                    misplaced.add((x["dir"], x["id"]))
                    errors.append("unexpected flow direction, operation or endpoint")
    for way in dirs:
        flow = [x for x in a + b if x["kind"] == "flow" and x["dir"] == way]
        pairs = co.defaultdict(list)
        for x in flow:
            pairs[x["id"], x["role"]].append(x)
        if any(i not in ids or r not in ("send", "recv") for i, r in pairs):
            errors.append("unexpected profile")
        lost = []
        late = []
        wrong = []
        breaks = []
        missing = []
        dups = 0
        rates = {}
        total = 0
        send = 0
        warm_bytes = tail_bytes = 0
        passed = 0
        slices = [0] * p["seconds"]
        start = p["start"] + p["warm"] * 10**9
        end = start + p["seconds"] * 10**9
        for i in sorted(ids):
            tx = pairs[i, "send"]
            rx = pairs[i, "recv"]
            dups += max(0, len(tx) - 1) + max(0, len(rx) - 1)
            if not tx or not rx:
                lost.append(i)
                continue
            u, v = tx[0], rx[0]
            total += v["bytes"]
            send += u["bytes"]
            broken = (
                (way, i) in misplaced
                or len(tx) != 1
                or len(rx) != 1
                or u.get("error")
                or v.get("error")
                or any(
                    x.get("marker") != p["id"]
                    or x.get("tls") != 772
                    or x.get("op", p["mode"]) != p["mode"]
                    for x in (u, v)
                )
            )
            if broken:
                breaks.append(i)
            mismatch = u["bytes"] != v["bytes"] or v["bytes"] <= 0
            if mismatch:
                wrong.append(i)
            info = dict(
                id=i,
                direction=way,
                sent=u["bytes"],
                received=v["bytes"],
                begin=v["begin"],
                done=v["done"],
                error=v.get("error") or u.get("error"),
            )
            if p["mode"] == "integrity":
                if (
                    not broken
                    and not mismatch
                    and re.fullmatch("[0-9a-f]{64}", u.get("hash", ""))
                    and u["hash"] == v.get("hash")
                    and v["bytes"] == 65536
                ):
                    passed += 1
                else:
                    errors.append("digest mismatch")
            else:

                def valid(x):
                    z = x.get("bins", [])
                    return (
                        len(z) == p["seconds"]
                        and all(
                            type(t) is int and t >= 0
                            for t in [*z, x["warm"], x["tail"], x["bytes"]]
                        )
                        and sum(z) + x["warm"] + x["tail"] == x["bytes"]
                    )

                if not valid(v) or not valid(u):
                    missing.append(i)
                # Every endpoint must span the entire window. New data must
                # also carry payload into the tail despite maximum clock skew.
                elif (
                    min(u["done"], v["done"]) < end
                    or any(x["begin"] > x.get("first", 0) for x in (u, v))
                    or (
                        p.get("tail_s")
                        and any(
                            not x["tail"]
                            or x["done"] < end + p["tail_s"] * 10**9 - 2 * MAX_NODE_ERROR_MS * 10**6
                            for x in (u, v)
                        )
                    )
                    or max(u.get("first", 0), v.get("first", 0)) > start
                    or not u.get("first")
                    or not v.get("first")
                ):
                    late.append(i)
                elif not sum(v["bins"]) or not sum(u["bins"]):
                    missing.append(i)
                elif not broken and not mismatch:
                    warm_bytes += v["warm"]
                    tail_bytes += v["tail"]
                    info.update(warm_bytes=v["warm"], tail_bytes=v["tail"])
                    rates[i] = sum(v["bins"]) * 8e-6 / p["seconds"]
                    slices = [x + y for x, y in zip(slices, v["bins"])]
                    info.update(mbps=rates[i], interval_bytes=v["bins"])
            profiles.append(info)
        first = min([x["begin"] for x in flow] + [p["start"]])
        last = max([x["done"] for x in flow] + [first])
        r = dict(
            received=total,
            sent=send,
            full_seconds=max(0, last - first) / 1e9,
            complete_sha256=passed,
            delivery_errors=wrong,
            missing=lost,
            partial_window=late,
            interval_error=missing,
            broken=breaks,
            duplicates=dups,
            reconnects=dups,
            expected=len(ids),
            confirmed=passed if p["mode"] == "integrity" else len(rates),
        )
        if p["mode"] == "speed":
            r.update(
                distribution(rates),
                measured=len(rates),
                mbps=sum(rates.values()) if rates else None,
                interval_bytes=slices if rates else None,
                warm_bytes=warm_bytes if rates else None,
                tail_bytes=tail_bytes if rates else None,
                window_bytes=sum(slices) if rates else None,
                full_mbps=total * 8000 / (last - first)
                if len(rates) == len(ids) and last > first
                else None,
                window_ns=[start, end],
            )
            if len(rates) != len(ids):
                errors.append(
                    f"{way} measured {len(rates)}/{len(ids)}"
                    + ("; no valid speed" if not rates else "")
                )
        if lost or late or wrong or missing or breaks or dups or r.get("stalled"):
            errors.append("incomplete " + way)
        summary[way] = r
    return dict(
        errors=sorted(set(errors)), probes=probesummary, directions=summary, holds=held
    ), profiles


def iperf_intervals(doc, n, warm, seconds):
    # Only complete per-socket one-second records. No aggregate or final lines.
    seen = {}
    duplicates = 0
    for interval_data in doc.get("intervals", []):
        for x in interval_data.get("streams", []):
            if x.get("omitted") or "socket" not in x or x["socket"] < 0:
                continue
            t = round(x["start"])
            if (
                abs(x["start"] - t) > 0.2
                or abs(x["end"] - t - 1) > 0.2
                or not warm <= t < warm + seconds
            ):
                continue
            k = (x["socket"], t)
            if k in seen:
                duplicates += 1
                continue
            seen[k] = int(x["bytes"])
    return seen, duplicates, len(seen) != n * seconds or len({k[0] for k in seen}) != n


def iperf(p, a, b):
    errors = []
    way = p["dir"]
    tx, rx = (a, b) if way == "up" else (b, a)
    data, dups, partial = iperf_intervals(rx, p["n"], p["warm"], p["seconds"])
    senddata, txdups, txpartial = iperf_intervals(tx, p["n"], p["warm"], p["seconds"])
    if dups or partial or txdups or txpartial or "error" in a or "error" in b:
        errors.append("incomplete iperf")
    profiles = []
    rates = {}
    for i, sid in enumerate(sorted(set(x[0] for x in data))):
        vals = [data.get((sid, t)) for t in range(p["warm"], p["warm"] + p["seconds"])]
        if None not in vals:
            rates[i] = sum(vals) * 8e-6 / p["seconds"]
            profiles.append(dict(id=i, direction=way, mbps=rates[i], interval_bytes=vals))

    def total(doc, k):
        e = doc.get("end", {})
        return e.get(k, e.get("sum", {})).get("bytes")

    sent = total(tx, "sum_sent")
    received = total(rx, "sum_received")
    if not received or not sent or not data or not sum(data.values()):
        errors.append("no direct payload")
    # iperf3 stops on a timer; its two end counters can include different
    # parts of the final drain. Never certify equality from this control.
    # Both sides must cover the entire window before the extra guard second.
    if (
        not sent
        or not received
        or min(sent, received) < max(sum(data.values()), sum(senddata.values()))
        and p["proto"] == "tcp"
    ):
        errors.append("direct window exceeds totals")
    if not sum(senddata.values()) or len(rates) != p["n"] or any(v <= 0 for v in rates.values()):
        errors.append("stalled iperf stream")
    received_end = rx.get("end", {}).get("sum_received", rx.get("end", {}).get("sum", {}))
    duration = received_end.get("seconds") or p["warm"] + p["seconds"] + 1
    if duration < p["warm"] + p["seconds"]:
        errors.append("iperf early exit")
    return dict(
        errors=errors,
        probes={},
        directions={
            way: dict(
                distribution(rates),
                full_byte_match=sent == received,
                timing_note="timed endpoint totals differ" if sent != received else "",
                mbps=sum(rates.values()) if rates else None,
                sent=sent,
                received=received,
                full_mbps=(received or 0) * 8e-6 / duration,
                full_seconds=duration,
                window_seconds=[p["warm"], p["warm"] + p["seconds"]],
                sender_missing_intervals=p["n"] * p["seconds"] - len(senddata),
                receiver_missing_intervals=p["n"] * p["seconds"] - len(data),
                byte_delta=(sent - received if received and sent else None),
                expected=p["n"],
                measured=len(rates),
                duplicates=dups + txdups,
                intervals=len(data),
                sender_intervals=len(senddata),
                udp_loss=rx.get("end", {})
                .get("sum_received", rx.get("end", {}).get("sum", {}))
                .get("lost_packets"),
            )
        },
    ), profiles


def summarize(root, p, smoke=False, faults=None, emit=True):
    a = root / "A"
    b = root / "B"
    errors = []
    cores = {}
    generator = b if p["path"] == "origin" else a
    if p["mode"] == "iperf":
        res, f = iperf(p, read(a / "iperf.jsonl"), read(b / "iperf.jsonl"))
    else:
        res, f = app(p, rows(generator / "generator.jsonl"), rows(b / "target.jsonl"))
    errors = res["errors"]
    for label, folder in [("A", a), ("B", b)]:
        resources = read(folder / "resources.json")
        if p["mode"] == "iperf":
            if resources["exit"].get("iperf") != 0:
                errors.append(label + " iperf exit")
        elif folder == generator:
            if resources["exit"].get("generator") != 0:
                errors.append("generator exit")
            if smoke and resources["exit"].get("negative") != 0:
                errors.append("negative control exit")
        cores[label] = h = hoststats(folder, p, label, smoke, emit)
        h["errors"].extend((faults or {}).get(label, []))
        if p.get("perf") and label == "B" and not (folder / "perf.txt").is_file():
            h["errors"].append("missing perf.txt")
        cores[label]["log_counters"] = resources["logs"]
        cores[label]["sockets"] = resources.get("entry_sockets")
        cores[label]["actual_start_ns"] = resources.get("actual_start_ns")
        cores[label]["actual_done_ns"] = resources.get("actual_done_ns")
        cores[label]["rtt"] = resources.get("rtt")
        if (folder / "udp-lengths.json").exists():
            try:
                cores[label]["observed_udp_lengths"] = read(folder / "udp-lengths.json")
            except (OSError, ValueError):
                h["errors"].append("damaged UDP length telemetry")
        if p.get("mtu") == 8910 and label == ("B" if p["dir"] == "up" else "A"):
            if not cores[label].get("observed_udp_lengths"):
                h["errors"].append("no datagram size samples")
        h["complete"] = not h["errors"]
    if p["path"] in ("socks", "tun") and p["proto"] == "vless":
        res["vision"] = dict(
            inner_tls="1.3",
            flow="xtls-rprx-vision",
            client_splice=sum(
                x.get("Vision splice active", 0) for x in cores["A"]["log_counters"].values()
            ),
            server_splice=cores["B"]["log_counters"].get("server", {}).get("Vision splice active"),
        )
    if p["proto"] == "hy2":
        server = cores["B"]["log_counters"].get("server", {})
        if p["server"] == "hopium-core" and (
            str(server.get("quic_peer_limit")) != str(p["limit"])
            or server.get("profile") != "server"
        ):
            errors.append("peer override missing")
        res["hy2"] = dict(
            configured_up="BBR Standard",
            configured_down="BBR Standard",
            negotiated_up="not exported",
            negotiated_down="not exported",
            authenticated_logged=server.get("client connected"),
            observed_udp_sockets=cores["A"].get("client_udp_socket_peak"),
            steady_socket_min=cores["A"]["client_udp_socket_min"],
            steady_sockets=cores["A"]["client_udp_socket_at_steady"],
            attempted_profiles=p["n"] + (200 if p.get("rotate") else 0),
            peak_confirmed=res["holds"].get("peak_confirmed"),
            successful_profiles=min(
                (v.get("confirmed", 0) for v in res["directions"].values()), default=None
            ),
            estimate="Independent client outbounds, endpoint sockets and target responses. Not a handshake counter.",
            up_evidence="Hopium request without TX or RX hint; inferred BBR Standard",
            down_evidence="server BBR Standard with zero rate request; inferred, no QUIC trace",
            observed_by_phase=res["holds"] or None,
        )
        for pattern in (
            "authentication failed",
            "TLS handshake error",
            "invalid certificate",
            "certificate signed by unknown authority",
        ):
            if server.get(pattern, 0):
                errors.append("server " + pattern)
        if p.get("rotate"):
            if any(
                log.get("authentication failed") or log.get("TLS handshake error")
                for log in cores["A"]["log_counters"].values()
            ):
                errors.append("client authentication or TLS failure")
            h = res["holds"]
            retired = read(a / "resources.json").get("retired_ns")
            if not retired or not h["last_base_done_ns"] <= retired < h["first_recovery_ns"]:
                errors.append("missing or mistimed old-session retirement")
    if p["path"] in ("socks", "tun") and p["proto"] == "hy2":
        r = res["hy2"]
        if p.get("rotate"):
            r["successful_profiles"] = sum(res["holds"][str(i)]["successful"] for i in range(3))
        elif p.get("fast"):
            r["successful_profiles"] = (r["successful_profiles"] or 0) + res["holds"]["0"][
                "successful"
            ]
        r["unconfirmed_attempts"] = r["attempted_profiles"] - r["successful_profiles"]
        r["server_egress_mode"] = "profile BBR Standard inferred; no bandwidth settings"
        r["authentication_failures_logged"] = server.get("authentication failed")
    telemetry_errors = [k + " " + e for k, h in cores.items() for e in h["errors"]]
    res.update(
        metrics=cores,
        application_complete=not errors,
        telemetry_complete=not telemetry_errors,
        cause_confirmed=False,
        point=p,
    )
    errors.extend(telemetry_errors)
    res["ok"] = not errors
    return res, f


def invalid(p, error):
    return dict(
        point=p,
        ok=False,
        errors=[error],
        directions={},
        probes={},
        application_complete=False,
        telemetry_complete=False,
        cause_confirmed=False,
    ), []


def analyze(root, smoke=False, info=None, planned=None, emit=True):
    p = planned or {}
    try:
        if info is None:
            info = read(root.parent / "run.json")
            issue = evidence.plan_error(info)
            require(not issue, issue)
            planned = next(x for x in info["points"] if x["key"] == root.name)
        p = read(root / "point.json")
        faults, bound, recovered = evidence.check(root, info, planned, p)
        res, f = summarize(root, p, info.get("smoke", False), faults, emit)
        res.update(clock_budget_ms=bound, recovered_collection=recovered)
        return res, f
    except Exception as e:
        msg = type(e).__name__
        if isinstance(e, (ValueError, KeyError)):
            msg = str(e)
        if isinstance(e, FileNotFoundError) and e.filename:
            msg = "missing " + Path(e.filename).name
        return invalid(p, "incomplete: " + str(msg))


def evaluate(folder, info, emit=True):
    try:
        issue = evidence.plan_error(info)
    except (ValueError, KeyError, TypeError) as e:
        issue = "invalid plan " + str(e)
    results = []
    for p in info["points"]:
        if issue:
            results.append(invalid(p, issue))
        else:
            d = folder / p["key"]
            results.append(
                analyze(d, info=info, planned=p, emit=emit)
                if (d / "point.json").is_file()
                else invalid(p, "not started")
            )
    if (folder / "aborted").exists():
        aborted = read(folder / "aborted")
        recovered = aborted.get("reason") == "partial collection" and any(
            r.get("recovered_collection") for r, _ in results
        )
        if not recovered:
            for r, _ in results:
                r["ok"] = False
                r["errors"].append("run aborted")
    return results


def baseline(folder, info):
    # Re-check all raw data even if an old summary advertised success.
    ref = read(folder / "run.json")
    require(
        ref["stage"] == "quick" and not ref.get("local") and not ref.get("smoke"),
        "a complete quick run is required",
    )
    require(
        all(
            evidence.same(ref["manifest"][k], info["manifest"][k])
            for k in ("binaries", "git_head", "diff_sha256")
        ),
        "different builds",
    )
    points = [r for r, _ in evaluate(folder, ref, emit=False)]
    require(points and all(r["ok"] for r in points), "incomplete quick data")
    return points


def write_report(folder, reference=None):
    """Invalid top-level data must never leave a successful report behind."""
    folder = Path(folder)
    try:
        return _write_report(folder, reference)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, FileNotFoundError) as exc:
        error = "invalid report input: " + (
            str(exc) if isinstance(exc, (ValueError, KeyError)) else type(exc).__name__
        )
        save(
            folder / "summary.json",
            dict(
                ok=False,
                errors=[error],
                baseline_eligible=False,
                points=[],
                ranges=[],
                reference_mbps={},
            ),
        )
        table(
            folder / "runs.csv",
            [dict(valid=False, reason=error, application_complete=False, telemetry_complete=False)],
        )
        table(folder / "profiles.csv", [])
        (folder / "report.html").write_text(
            '<!doctype html><meta charset="utf-8"><h1>Неполный прогон или ошибка</h1><p>'
            + html.escape(error)
            + "</p>"
        )
        return False


def _write_report(folder, reference=None):
    folder = Path(folder)
    info = read(folder / "run.json")
    evaluated = evaluate(folder, info)
    require(evaluated, "no planned points")
    res = [r for r, _ in evaluated]
    flat = []
    flows = []
    buckets = co.defaultdict(list)
    for p, (r, f) in zip(info["points"], evaluated):
        key = p.get("key")
        for profile in f:
            flows.append(
                dict(
                    key=key,
                    valid=r["ok"],
                    application_complete=r["application_complete"],
                    telemetry_complete=r["telemetry_complete"],
                    **profile,
                )
            )
        for way, v in (r["directions"] or {"—": {}}).items():
            meta = r.get("metrics", {})
            client = meta.get("A", {}).get("peaks", {})
            server = meta.get("B", {}).get("peaks", {})
            row = dict(
                key=key,
                protocol=p.get("proto"),
                server=p.get("server"),
                path=p.get("path"),
                direction=way,
                mode=p.get("mode"),
                n=p.get("n"),
                rate=p.get("mbps"),
                valid=r["ok"],
                application_complete=r["application_complete"],
                telemetry_complete=r["telemetry_complete"],
                cause_confirmed=False,
                recovered_collection=r.get("recovered_collection", False),
                reason=" · ".join(r["errors"]),
                **v,
                **{"probe_" + k: x for k, x in r["probes"].items()},
                cpu_client=sum(x["cpu"] for k, x in client.items() if k.startswith("client-"))
                if any(k.startswith("client-") for k in client)
                else None,
                cpu_iperf_A=client.get("iperf", {}).get("cpu"),
                cpu_iperf_B=server.get("iperf", {}).get("cpu"),
                cpu_server=server.get("server", {}).get("cpu"),
                cpu_target=server.get("target", {}).get("cpu"),
                udp_socket_min=meta.get("A", {}).get("client_udp_socket_min"),
                udp_socket_series=meta.get("A", {}).get("client_udp_socket_at_steady"),
                server_socket_series=meta.get("B", {}).get("server_udp_socket_at_steady"),
                server_socket_min=meta.get("B", {}).get("server_udp_socket_min"),
                extra_confirmed=r.get("holds", {}).get("1", {}).get("successful"),
                extra_unknown=r.get("holds", {}).get("1", {}).get("cause_unconfirmed"),
                extra_timeouts=r.get("holds", {}).get("1", {}).get("timeouts"),
                extra_rejected=r.get("holds", {}).get("1", {}).get("rejected"),
                extra_errors=r.get("holds", {}).get("1", {}).get("other_errors"),
                recovery_confirmed=r.get("holds", {}).get("2", {}).get("successful"),
                admission_cause=r.get("holds", {}).get("admission_cause"),
                udp_socket_peak=meta.get("A", {}).get("client_udp_socket_peak"),
                sessions_estimate=r.get("hy2", {}).get("successful_profiles"),
                peer_limit=p.get("limit")
                if p.get("proto") == "hy2" and p.get("server") == "hopium-core"
                else None,
                sess_peak_held=r.get("holds", {}).get("peak_confirmed"),
                cpu_generator=(server if p.get("path") == "origin" else client)
                .get("generator", {})
                .get("cpu"),
            )
            flat.append(row)
            if r["ok"] and v.get("mbps") is not None:
                buckets[
                    (p["proto"], p["server"], p["path"], way, p["n"], p["mbps"], p.get("case"))
                ].append(v["mbps"])
    valid = bool(res) and all(x["ok"] for x in res)
    compare = res
    if reference:
        reference = Path(reference)
        ah = read(reference / "doctor.json")
        bh = read(folder / "doctor.json")
        require(
            all(
                ah[r]["id"] == bh[r]["id"]
                and ah[r]["iface"] == bh[r]["iface"]
                and ah[r]["mtu"] == bh[r]["mtu"]
                and ah[r]["route"] == bh[r]["route"]
                for r in "AB"
            ),
            "different host, boot or network",
        )
        compare = baseline(reference, info)
    direct = {}
    for x in compare:
        p = x["point"]
        if x["ok"] and p["mode"] != "integrity" and p["proto"] in ("tcp", "https"):
            direct[p["proto"], p["path"], p["dir"]] = x["directions"][p["dir"]]["mbps"]
    for row in flat:
        for proto, path in [("tcp", "direct"), ("https", "direct"), ("https", "origin")]:
            ref = direct.get((proto, path, row["direction"]))
            if row["valid"] and ref and row.get("mbps"):
                row[f"pct_{path}_{proto}"] = round(100 * row["mbps"] / ref, 3)
    if reference:
        info["reference"] = reference.name
    ranges = [
        dict(scenario=list(k), low=min(v), median=st.median(v), high=max(v), samples=len(v))
        for k, v in buckets.items()
    ]
    rotation = [
        dict(
            limit=x["peer_limit"],
            confirmed=x["extra_confirmed"],
            unknown=x["extra_unknown"],
            peak=x["sess_peak_held"],
            valid=x["valid"],
            cause="unconfirmed",
        )
        for x in flat
        if x["extra_confirmed"] is not None
    ]
    delta = None
    if valid and len(rotation) == 2 and [x["limit"] for x in rotation] == [1024, 2048]:
        delta = rotation[1]["confirmed"] - rotation[0]["confirmed"]
    save(
        folder / "summary.json",
        json.dumps(
            dict(
                ok=valid,
                run=info,
                points=res,
                ranges=ranges,
                baseline_eligible=bool(
                    valid
                    and info["stage"] == "quick"
                    and not info.get("local")
                    and not info.get("smoke")
                ),
                rotation=rotation,
                rotation_confirmed_delta=delta,
                reference_mbps={"/".join(k): v for k, v in direct.items()},
            ),
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode(),
    )
    table(folder / "profiles.csv", flows)
    table(folder / "runs.csv", flat)

    def value(x):
        return "—" if x is None else str(round(x, 2)) if isinstance(x, float) else str(x)

    def esc(x):
        return html.escape(value(x))

    lines = [
        '<!doctype html><html lang="ru"><meta charset="UTF-8"><title>Hopium · отчёт</title>',
        "<style>body{font:16px system-ui;color:#17283b;max-width:1450px;margin:3%}table{border-collapse:collapse;font-size:14px}td,th{padding:.45em;border-bottom:1px solid #d5dfe6}th{background:#193648;color:white}tr:nth-child(even){background:#f0f7f8}meter{width:120px;accent-color:#147d76}code{color:#175963}div{overflow:auto}</style>",
        "<h1>"
        + esc(info["id"])
        + " · "
        + ("Локальная репетиция" if info.get("smoke") or info.get("local") else esc(info["stage"]))
        + "</h1>",
        "<p>"
        + ("Все выбранные точки завершены" if valid else "Неполный прогон или ошибка")
        + "</p>",
        "<p>Скорость получателя в Мбит/с. CPU каждого компонента в процентах одного ядра. Контрольные GET/PUT проверяют целостность. Короткая серия не подтверждает длительную стабильность.</p>",
        "<div><table><tr>"
        + "".join(
            "<th>" + v + "</th>"
            for v in "Код Протокол Сервер Путь Напр. N План Измерено Передачи Счётчики UDP-мин Мбит/с %TCP p5 p50 p99мс Начато SHA Ген. Клиент Сервер Цель Состояние".split()
        )
        + "</tr>",
    ]
    for x in flat:
        cells = [
            "key",
            "protocol",
            "server",
            "path",
            "direction",
            "n",
            "expected",
            "measured",
            "application_complete",
            "telemetry_complete",
            "udp_socket_min",
            "mbps",
            "pct_direct_tcp",
            "p5",
            "p50",
            "probe_p99_ms",
            "probe_started",
            "complete_sha256",
            "cpu_generator",
            "cpu_client",
            "cpu_server",
            "cpu_target",
        ]
        lines.append(
            "<tr>"
            + "".join(
                "<td>"
                + esc(x.get(k))
                + (
                    f'<br><meter min="0" max="10000" value="{x[k]}"></meter>'
                    if k == "mbps" and x.get(k)
                    else ""
                )
                + "</td>"
                for k in cells
            )
            + "<td>"
            + esc(x["reason"] or x.get("timing_note") or "OK")
            + "</td></tr>"
        )
    lines.append("</table></div>")
    if rotation:
        lines.append(
            "<h2>Ротация</h2><p>Причина отказов не подтверждена. Прямой счётчик допуска недоступен.</p>"
        )
        if delta is not None:
            lines.append(
                f"<p>Разность подтверждённых дополнительных соединений при 2048 и 1024 местах равна {delta}.</p>"
            )
        for v in rotation:
            lines.append(
                f"<p>Лимит {esc(v['limit'])} · пик {esc(v['peak'])} · подтверждено {esc(v['confirmed'])}/100 · неизвестная причина {esc(v['unknown'])} · {esc(v['valid'])}</p>"
            )
    lines.append("<h2>Разброс по повторам</h2>")
    for item in ranges:
        if item["samples"] > 1:
            lines.append(
                "<p>"
                + esc(item["scenario"])
                + " · "
                + esc(item["low"])
                + " / "
                + esc(item["median"])
                + " / "
                + esc(item["high"])
                + "</p>"
            )
    lines += [
        "<p>Причина ограничения без дополнительных контролей не установлена. Сопоставьте прямую передачу, генератор, клиент, TUN, сервер и цель в CSV и summary.json. Отказы UDP и дропы сокетов не складываются.</p></html>"
    ]
    (folder / "report.html").write_text("\n".join(lines))
    return valid
