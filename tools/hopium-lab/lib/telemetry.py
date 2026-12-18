"""Audit the worker's one-second schedule independently from application bytes."""

import collections as co
import json

from metrics import interval
from plans import ACTIVATION_MS

NS = 10**9
# Match worker.py's start tolerance. Never round a late sample into two slots.
JITTER_NS = ACTIVATION_MS * 10**6
MAX_GAP_NS = 1_500_000_000
CLIENTS = ("client-", "overlap/", "recovery/")
SNMP = {
    "UdpInDatagrams",
    "UdpOutDatagrams",
    "UdpInErrors",
    "UdpNoPorts",
    "UdpRcvbufErrors",
    "UdpSndbufErrors",
    "TcpInSegs",
    "TcpOutSegs",
    "TcpRetransSegs",
}


def _required(p, role, sample, smoke, retired):
    phase = sample["phase"]
    elapsed = sample["time"] - p["start"]
    end = p["warm"] + p["seconds"]
    closing = phase in ("tail", "drain") and abs(elapsed - end * NS) <= JITTER_NS
    if p["mode"] == "iperf":
        # The listener starts before the gate. The client can still be in nsenter
        # at the first tick. Both leave before the final snapshot.
        if (role == "B" and phase == "before") or (
            (phase in ("warm", "steady") or closing) and (role == "B" or elapsed > JITTER_NS)
        ):
            return {"iperf"}
        return set()

    names = set()
    proxy = p["path"] in ("socks", "tun")
    if role == "B":
        names.add("target")
        if proxy:
            if not (smoke and phase == "after"):  # negative control
                names.add("server")
            if p["proto"] == "vless":
                names.add("cover")
    elif proxy:
        if p.get("rotate"):
            names.update(("overlap", "recovery"))
        if not retired or sample["time"] < retired:
            names.update(f"client-{i}" for i in range((p["n"] + 124) // 125))
    if not smoke and role == ("B" if p["path"] == "origin" else "A"):
        # The last rotation hold ends one second before the plan's endpoint.
        end -= int(bool(p.get("rotate")))
        active = phase in ("warm", "steady") and JITTER_NS < elapsed < end * NS - JITTER_NS
        if active or (closing and p["mode"] == "speed" and p.get("tail_s")):
            names.add("generator")
    return names


def _check_before(folder, stats):
    p = json.loads((folder / "point.json").read_text())
    before = json.loads((folder / "before.json").read_text())
    route = before["test_route"]
    return (
        before["pid"] > 0
        and isinstance(before["qdisc"], str)
        and route["dev"] == p["iface"]
        and route["prefsrc"] == p["ip"]
        and route["dst"] == p["peer"]
        and p["iface"] in {line.split()[0].split("@")[0] for line in before["links"]}
        and all(p["iface"] in s["links"] for s in stats)
    )


def _check_counters(row, p, role):
    if not (
        row["hz"] > 0
        and row["sample_us"] >= 0
        and "cpu" in row["core"]
        and all(len(times) == 8 for times in row["core"].values())
        and all(row["softirq"].get(k) for k in ("NET_RX", "NET_TX"))
        and SNMP <= row["snmp"].keys()
        and row["links"]
        and all(
            {"bytes", "packets", "dropped", "errors"} <= link["stats"][d].keys()
            for link in row["links"].values()
            for d in ("rx", "tx")
        )
        and isinstance(row["udp"], dict)
        and all(
            "d" in socket and row["procs"].get(k.partition("/")[0], {}).get("pid") == socket["pid"]
            for k, socket in row["udp"].items()
        )
    ):
        return False
    if role == "B" and p["path"] != "direct" and not p.get("plain_local"):
        if not SNMP <= row["origin"].keys():
            return False
    if not p.get("local"):
        c = row["cgroup"]
        if not (c["memory"] and c["tasks"] and "oom_kill" in c["events"]):
            return False
    return True


def _audit(stats, p, role, smoke, retired, out):
    errors = out["errors"]
    phases = [s["phase"] for s in stats]
    if smoke:
        if phases != ["before", "steady", "after"]:
            errors.append("smoke requires before, steady and after")
    elif (
        phases.count("before") != 1
        or phases.count("after") != 1
        or (phases[0] != "before" or phases[-1] != "after")
    ):
        errors.append("missing or misplaced boundary counters")

    end = p["warm"] + p["seconds"]
    # The first tail (speed) or drain (iperf) snapshot closes the last steady interval.
    boundary = p["mode"] == "iperf" or (p["mode"] == "speed" and p.get("tail_s", 0) > 0)
    expected = end + int(boundary)
    if p["mode"] == "integrity" and not smoke:
        # Integrity exits after its last scheduled probe, without a speed tail.
        probes = p.get("probes", 0)
        expected = 1 + p["warm"] + (p["seconds"] * (probes - 1) // probes if probes else 0)
    seen = set()
    pids = {}
    counts = []
    observed = {}
    previous = None
    for i, row in enumerate(stats):
        t = row["time"]
        phase = row["phase"]
        elapsed = t - p["start"]
        slot = (elapsed + NS // 2) // NS
        if not _check_counters(row, p, role):
            errors.append(f"incomplete counters at sample {i}")
        if i and stats[i - 1]["time"] >= t:
            errors.append(f"non-monotonic counters at sample {i}")
        if i and (
            row["links"].keys() != stats[0]["links"].keys()
            or row["core"].keys() != stats[0]["core"].keys()
        ):
            errors.append(f"missing or changed interface/CPU counters at sample {i}")

        for name in sorted(_required(p, role, row, smoke, retired)):
            proc = row["procs"].get(name)
            if not proc:
                errors.append(f"missing process {name} at sample {i}")
            elif pids.setdefault(name, proc["pid"]) != proc["pid"]:
                errors.append(f"process {name} restarted at sample {i}")
            elif not proc["threads"] or proc["rss_kib"] is None or proc["pss_kib"] is None:
                errors.append(f"incomplete process {name} at sample {i}")
        count = (
            sum(k.startswith(CLIENTS) for k in row["udp"]),
            sum(k.startswith("server/") for k in row["udp"]),
        )
        counts.append(count)
        if p["proto"] == "hy2" and phase == "steady" and role == "B":
            if not count[1]:
                errors.append(f"missing server UDP sockets at sample {i}")
        if smoke:
            if phase == "steady":
                observed[0] = count
            continue
        if phase == "before":
            if elapsed >= 0:
                errors.append("late before counters")
            continue
        if phase == "after":
            if p["mode"] in ("speed", "iperf") and elapsed < end * NS:
                errors.append("counters stop before measurement end")
            # The final iperf wait is bounded by two seconds, outside the sampling loop.
            if previous is not None and t - previous > MAX_GAP_NS + (
                2 * NS if p["mode"] == "iperf" else 0
            ):
                out["gaps_ns"].append([previous, t])
            continue

        # The before snapshot precedes the controller's start gate by design.
        if previous is not None and t - previous > MAX_GAP_NS:
            out["gaps_ns"].append([previous, t])
        previous = t
        if slot < p["warm"]:
            label = "warm"
        elif slot < end:
            label = "steady"
        elif p["mode"] == "speed" and slot < end + p.get("tail_s", 0):
            label = "tail"
        else:
            label = "drain"
        if slot < 0 or phase != label or abs(elapsed - slot * NS) > JITTER_NS:
            errors.append(f"off-schedule {phase} sample {i}")
            continue
        if slot in seen:
            errors.append(f"duplicate sample at second {slot}")
            continue
        seen.add(slot)
        if phase == "steady":
            observed[slot - p["warm"]] = count

    if not smoke:
        out["missing_seconds"] = sorted(set(range(expected)) - seen)
        if out["missing_seconds"]:
            errors.append(f"missing counters at seconds {out['missing_seconds']}")
        if out["gaps_ns"]:
            errors.append("counter gap over 1.5 s")
    slots = 1 if smoke else min(p["seconds"], expected - p["warm"])
    for index, name in enumerate(("client", "server")):
        steady = [observed[i][index] if i in observed else None for i in range(slots)]
        out[name + "_udp_socket_at_steady"] = steady
        out[name + "_udp_socket_min"] = min(steady) if steady and None not in steady else None
        out[name + "_udp_socket_peak"] = max((x[index] for x in counts), default=None)
    minimum = out["client_udp_socket_min"]
    if role == "A" and p["proto"] == "hy2" and p["mode"] == "speed":
        if minimum is not None and minimum < p["n"]:
            errors.append(f"steady client UDP sockets {minimum} below {p['n']}")


def hoststats(folder, p, role, smoke=False, emit=True):
    """Fail closed on damaged telemetry without losing the application report."""
    out = dict(
        errors=[],
        complete=False,
        missing_seconds=[],
        gaps_ns=[],
        samples=0,
        peaks={},
        phases={},
        idle_mean=None,
        steal_mean=None,
        sample_cost_us_max=None,
        client_udp_socket_peak=None,
        client_udp_socket_at_steady=[],
        client_udp_socket_min=None,
        server_udp_socket_peak=None,
        server_udp_socket_at_steady=[],
        server_udp_socket_min=None,
    )
    try:
        if emit:
            (folder / "intervals.jsonl").unlink(missing_ok=True)
        with (folder / "counters.jsonl").open() as f:
            stats = [json.loads(line) for line in f if line.strip()]
        out["samples"] = len(stats)
        if not smoke:
            try:
                before_ok = _check_before(folder, stats)
            except (OSError, ValueError, KeyError, TypeError, IndexError):
                before_ok = False
            if not before_ok:
                out["errors"].append("missing or inconsistent before.json")
        retired = None
        if role == "A" and p.get("rotate"):
            retired = json.loads((folder / "resources.json").read_text()).get("retired_ns")
            if not retired or not 14 * NS <= retired - p["start"] < 16 * NS:
                out["errors"].append("invalid retirement timestamp")
        _audit(stats, p, role, smoke, retired, out)
        if len(stats) >= 2:
            out.update(_aggregate(folder if emit else None, p, stats))
        out["complete"] = not out["errors"]
    except Exception as exc:
        out["errors"].append(f"unusable counters ({type(exc).__name__})")
    return out


def _aggregate(folder, p, stats):
    # intervals.jsonl is derived by the reporter. Never use a previous report
    # as a substitute for the worker's raw samples.
    intervals = []
    for a, b in zip(stats, stats[1:]):
        if b["time"] > a["time"]:
            item = interval(a, b)
            item["client_udp_sockets_at_begin"] = sum(k.startswith(CLIENTS) for k in a["udp"])
            item["client_udp_sockets_at_end"] = sum(k.startswith(CLIENTS) for k in b["udp"])
            item["server_udp_sockets_at_begin"] = sum(k.startswith("server/") for k in a["udp"])
            item["server_udp_sockets_at_end"] = sum(k.startswith("server/") for k in b["udp"])
            intervals.append(item)
    if folder is not None:
        with (folder / "intervals.jsonl").open("w") as f:
            for i in intervals:
                f.write(json.dumps(i, sort_keys=True, separators=(",", ":")) + "\n")
    procs = co.defaultdict(list)
    idle = []
    steal = []
    left = p["start"] + p["warm"] * 10**9
    right = left + p["seconds"] * 10**9
    for j in intervals:
        # Attribute samples by overlap, avoiding an overweight final partial sample.
        weight = (min(right, j["end"]) - max(left, j["begin"])) / 1e9
        if weight <= 0:
            continue
        if "cpu" in j["per_cpu_busy_steal"]:
            busy, stolen = j["per_cpu_busy_steal"]["cpu"]
            idle.append((100 - busy - stolen, weight))
            steal.append((stolen, weight))
        for name, x in j["procs"].items():
            procs[name].append(dict(x, weight=weight))

    def weighted(pairs):
        return sum(x * w for x, w in pairs) / sum(w for _, w in pairs)

    agg = {}
    for name, parts in procs.items():
        agg[name] = dict(
            cpu=round(weighted([(z["cpu"], z["weight"]) for z in parts]), 2),
            rss_kib=max(z.get("rss_kib") or 0 for z in parts),
            pss_kib=max(z.get("pss_kib") or 0 for z in parts),
            fd=max(z["fds"] for z in parts),
            tasks=max(z["tasks"] for z in parts),
            hy_run_ms=sum(z["hy_run_ns"] for z in parts) / 1e6,
            hy_wait_ms=sum(z["hy_wait_ns"] for z in parts) / 1e6,
        )

    def phases():
        data = {}
        start = p["start"] + p["warm"] * 10**9
        end = start + p["seconds"] * 10**9
        t1 = min(stats, key=lambda x: abs(x["time"] - start))
        t2 = min(stats, key=lambda x: abs(x["time"] - end))
        tail_end = end + (p.get("tail_s", 0) * NS if p["mode"] == "speed" else 0)
        t3 = min(stats, key=lambda x: abs(x["time"] - tail_end))
        for phase, x, y in [
            ("warm", stats[0], t1),
            ("common", t1, t2),
            ("tail", t2, t3),
            ("all", stats[0], stats[-1]),
        ]:
            if y["time"] <= x["time"]:
                continue
            j = interval(x, y)
            data[phase] = {
                k: j[k]
                for k in ("begin", "end", "snmp", "origin", "socket_drops", "links", "softirq")
            }
        return data

    return dict(
        peaks=agg,
        sample_cost_us_max=max(j["sample_us"] for j in stats),
        samples=len(stats),
        idle_mean=weighted(idle) if idle else None,
        steal_mean=weighted(steal) if steal else None,
        phases=phases(),
    )
