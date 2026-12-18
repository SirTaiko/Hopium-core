"""Reconcile hbench session holds using intervals on the generator clock."""

from collections import Counter, defaultdict


def simultaneous(intervals):
    # Half-open intervals. At equal timestamps, retire before accepting.
    events = [(t, change) for a, b in intervals for t, change in ((a, 1), (b, -1))]
    count = maximum = 0
    for _, delta in sorted(events):
        count += delta
        maximum = max(maximum, count)
    return maximum


def _timed(row):
    return (
        type(row.get("begin")) is int
        and type(row.get("done")) is int
        and 0 < row["begin"] < row["done"]
    )


def holds(a, b, p, errors):
    rotate = p.get("rotate")
    fast = p.get("fast")
    required = {}
    if rotate:
        if fast or p["n"] != 1000 or p["limit"] not in (1024, 2048):
            errors.append("invalid rotation plan")
        required = {0: range(1000), 1: range(100), 2: range(100)}
    elif fast:
        # Profile zero is the speed flow, never a hold.
        required = {0: range(1, p["n"])}

    groups = defaultdict(list)
    kinds = {"hold", "accepted", "target-hold"}
    for rows, allowed in ((a, {"hold", "accepted"}), (b, {"target-hold"})):
        for row in rows:
            kind = row.get("kind")
            if kind not in kinds:
                if row.get("op") == "hold" or rotate:
                    errors.append("unexpected event during hold")
                continue
            phase, i = row.get("seq"), row.get("id")
            if (
                kind not in allowed
                or type(phase) is not int
                or type(i) is not int
                or i not in required.get(phase, ())
            ):
                errors.append("unexpected hold phase, side or profile")
                continue
            groups[phase, i, kind].append(row)
    if not required:
        return {}

    stats = {}
    intervals = defaultdict(list)
    target_intervals = defaultdict(list)
    attempts = defaultdict(list)
    for phase, ids in required.items():
        outcomes = Counter()
        ambiguous = Counter()
        for i in ids:
            clients = groups[phase, i, "hold"]
            headers = groups[phase, i, "accepted"]
            targets = groups[phase, i, "target-hold"]
            outcomes.update(row.get("error") or "ok" for row in clients)
            if len(clients) != 1:
                errors.append("missing or duplicate hold attempt")
                continue
            client = clients[0]
            if (
                not _timed(client)
                or any(row.get("marker") != p["id"] for row in clients + headers + targets)
                or client.get("op") != "hold"
                or client.get("role") != "recv"
                or client.get("dir") != "down"
            ):
                errors.append("invalid hold marker, operation or timing")
                continue
            attempts[phase].append((client["begin"], client["done"]))
            fault = client.get("error")
            if fault:
                # A header or target record means this was already admitted.
                # A failed response is never evidence of a refused connection.
                if fault in ("socks", "timeout") and not (headers or targets or client.get("tls")):
                    ambiguous[fault] += 1
                else:
                    errors.append("hold application or transport error")
                continue
            if len(headers) != 1 or len(targets) != 1:
                errors.append("missing or duplicate hold confirmation")
                continue
            header, target = headers[0], targets[0]
            accepted = header.get("time")
            if (
                header.get("error")
                or target.get("error")
                or target.get("op") != "hold"
                or target.get("role") != "send"
                or target.get("dir") != "down"
                or client.get("tls") != 772
                or target.get("tls") != 772
                or not _timed(target)
                or type(accepted) is not int
                or not client["begin"] <= accepted < client["done"]
            ):
                errors.append("invalid hold confirmation")
                continue
            intervals[phase].append((accepted, client["done"]))
            target_intervals[phase].append((target["begin"], target["done"]))

        ok = len(intervals[phase])
        count = sum(outcomes.values())
        unknown = sum(ambiguous.values())
        stats[str(phase)] = dict(
            attempts=count,
            successful=ok,
            failed=count - ok,
            outcomes=dict(outcomes),
            rejected=ambiguous["socks"],
            timeouts=ambiguous["timeout"],
            cause_unconfirmed=unknown,
            other_errors=count - ok - unknown,
        )
        expected = 24 if phase == 1 and p["limit"] == 1024 else len(ids)
        if ok != expected or unknown != len(ids) - expected:
            errors.append(f"unexpected confirmed holds or failures in phase {phase}")

    stats["peak_confirmed"] = simultaneous(t for group in intervals.values() for t in group)
    stats["target_peak_confirmed"] = simultaneous(
        t for group in target_intervals.values() for t in group
    )
    base = intervals[0]
    if fast and not rotate:
        start = p["start"] + p["warm"] * 10**9
        end = start + p["seconds"] * 10**9
        if any(begin > start or done < end for begin, done in base):
            errors.append("idle profiles missing during speed window")
        return stats

    # All attempts, including refusals, must fall inside the common hold.
    # Client process retirement is recorded separately in A/resources.json.
    last_done = max((done for _, done in base), default=0)
    recovery = min((begin for begin, _ in attempts[2]), default=0)
    stats.update(
        limit=p["limit"],
        admission_cause="unconfirmed",
        last_base_done_ns=last_done,
        first_recovery_ns=recovery,
    )
    if base:
        start = max(begin for begin, _ in base)
        end = min(done for _, done in base)
        if any(begin < start or done > end for begin, done in attempts[1]):
            errors.append("extra attempts outside common baseline hold")
    if last_done >= recovery:
        errors.append("recovery before baseline release")
    if (
        stats["peak_confirmed"] != min(p["limit"], 1100)
        or stats["target_peak_confirmed"] != stats["peak_confirmed"]
        or simultaneous(intervals[2]) != 100
        or simultaneous(target_intervals[2]) != 100
    ):
        errors.append("rotation overlap not demonstrated")
    return stats
