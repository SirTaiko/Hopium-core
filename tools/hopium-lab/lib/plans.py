"""Finite schedules. No stage can launch a following stage."""

import math

from profiles import PAIRS, check_point, require

CAP = {"quick": 2700, "compare": 3600, "scale": 2700, "diagnose": 1800}
DIRECTIONS = ("down", "up")
SPEED_TAIL_S = 1
ACTIVATION_MS = 400
MAX_NODE_ERROR_MS = 250


def check_clock_budget(point, clocks):
    """Bound relative clock error plus the worker's allowed activation delay."""
    if point["mode"] != "speed" or "tail_s" not in point:
        return None  # The old event format never promised a tail.
    try:
        offsets = [clocks[k]["offset_ms"] for k in "AB"]
        errors = [clocks[k]["uncertainty_ms"] for k in "AB"]
    except (TypeError, KeyError) as exc:
        raise ValueError("clock synchronization: missing estimates") from exc
    tail = point["tail_s"]
    require(
        all(type(v) in (float, int) and math.isfinite(v) for v in [*offsets, *errors, tail])
        and min(errors) >= 0,
        "clock synchronization: invalid estimates or tail",
    )
    skew = abs(offsets[0] - offsets[1])
    bound = skew + sum(errors) + ACTIVATION_MS
    require(
        bound < tail * 1000,
        f"clock synchronization: {bound:.3f} ms required, tail {tail * 1000:.3f} ms",
    )
    require(
        skew < 100 and all(abs(o) + e <= MAX_NODE_ERROR_MS for o, e in zip(offsets, errors)),
        "clock synchronization: node offset or uncertainty outside doctor limits",
    )
    return bound


def point(
    proto="hy2",
    server="hopium-core",
    direction="down",
    n=1000,
    rate=5,
    path="socks",
    mode="speed",
    **extra,
):
    x = dict(
        proto=proto,
        server=server,
        dir=direction,
        n=n,
        mbps=rate,
        path=path,
        mode=mode,
        limit=2048,
        warm=5,
        seconds=15,
        probes=120,
        mtu=1500,
        hard_s=60,
    )
    if mode == "speed":
        x.update(tail_s=SPEED_TAIL_S)
    if mode == "integrity":
        x.update(warm=0, seconds=2, probes=4)
    if mode == "iperf":
        x.update(probes=0)
    x.update(extra)
    check_point(x)
    return x


def schedules():
    quick = [
        point("https", "hbench", "both", 2, 0, path, "integrity") for path in ("direct", "origin")
    ]
    compare = []
    scale = []
    diag = []
    for d in DIRECTIONS:
        quick.append(point("tcp", "iperf3", d, 4, 0, "direct", "iperf"))
    for rate in [1000, 5000, 9000]:
        for d in DIRECTIONS:
            quick.append(point("udp", "iperf3", d, 4, rate, "direct", "iperf", datagram=1200))
    for path in ("direct", "origin"):
        for d in DIRECTIONS:
            quick.append(point("https", "hbench", d, 1000, 0, path))
    checks = [
        point(proto, server, "both", 2, 0, "socks", "integrity")
        for proto, servers in PAIRS.items()
        for server in servers
    ]
    checks.append(point(path="tun", n=2, direction="both", rate=0, mode="integrity"))
    quick[2:2] = checks
    for proto, servers in PAIRS.items():
        for server in servers:
            for d in DIRECTIONS:
                quick.append(point(proto, server, d))
        for d in DIRECTIONS:
            for rate in [5, 10]:
                for order in ["forward", "reverse"]:
                    for server in servers if order == "forward" else reversed(servers):
                        compare.append(point(proto, server, d, rate=rate, order=order))
    for d in DIRECTIONS:
        quick.extend(
            [
                point(direction=d, path="tun"),
                point(direction=d, rate=10),
                point(direction=d, rate=0),
            ]
        )
    for n in [1, 10, 100, 500, 1000]:
        for d in DIRECTIONS:
            for r in [5, 10, 0] if n == 1000 else [5, 0]:
                for path in ("socks", "tun"):
                    scale.append(point(direction=d, n=n, rate=r, path=path))

    def add(case, **kw):
        diag.append(point(case=case, **kw))

    add("mixed", direction="both", rate=5)
    for d in DIRECTIONS:
        add("solo", direction=d, n=1, rate=1000)
        add("fast", direction=d, rate=1000, fast=True)
        for t in (0, 10, 50, 100):
            add("delay" + str(t), direction=d, n=1, rate=1000, delay=t)
        add("loss", direction=d, n=1, rate=1000, delay=0, loss=0.1)
        add("profile", direction=d, perf=True)
        add("jumbo", direction=d, rate=10, mtu=8910)
    for lim in (1024, 2048):
        add(
            "rotation",
            n=1000,
            rate=0,
            mode="hold",
            rotate=True,
            limit=lim,
            warm=5,
            seconds=17,
            probes=0,
        )
    plans = dict(quick=quick, compare=compare, scale=scale, diagnose=diag)
    for k, v in plans.items():
        require(len(v) * 60 + 60 <= CAP[k], f"{k} duration")
        for i, p in enumerate(v):
            p["key"] = f"p{i + 1:03}"
    require(sum(CAP.values()) <= 10800, "3 hour ceiling")
    return plans


def select(stage, case=None, executing=False):
    arr = schedules()[stage]
    if stage == "diagnose":
        if executing:
            require(case, "select one --case for diagnose")
        if case:
            arr = [p for p in arr if p["case"] == case]
    else:
        require(not case, "--case is for diagnose only")
    require(arr, "unknown case")
    return arr


def volume(p):
    if p["mode"] == "integrity":
        return 65536 * p["n"] * 2 / 1e9
    if p.get("rotate"):
        return 0
    m = p["mbps"]
    if p["mode"] != "iperf" and not p.get("fast"):
        m *= p["n"]
    return (
        min(m or 10000, 10000)
        * (p["warm"] + p["seconds"] + p.get("tail_s", 0) + int(p["mode"] == "iperf"))
        * (2 if p["dir"] == "both" else 1)
        / 8000
    )


def plan(stage, case=None):
    points = select(stage, case)
    all_plans = schedules()
    total = sum(map(len, all_plans.values()))
    print(f"Всего {total} точек с повторами и всеми вариантами diagnose. Общий предел 180 минут.")
    print(
        f"{stage} · запусков {len(points)}, до {60 + len(points) * 60} с с подготовкой и очисткой, потолок этапа {CAP[stage]} с."
    )
    print(
        "Оценка полезного трафика по цели, для свободного темпа ориентир 10 Гбит/с на направление. Служебные байты и повторы добавляются."
    )
    for x in points:
        r = x["mbps"] or ("свободно" if x["mode"] in ("iperf", "speed") else "—")
        print(
            x["key"],
            x.get("case", x.get("order", "")),
            x["proto"],
            x["server"],
            x["path"],
            x["dir"],
            x["mode"],
            f"n={x['n']} rate={r} warm={x['warm']}s measure={x['seconds']}s",
            f"tail={x.get('tail_s', int(x['mode'] == 'iperf'))}s MTU={x['mtu']} ~{volume(x):.5f} GB",
            f"peers={x['limit']}" if x["proto"] == "hy2" and x["server"] == "hopium-core" else "",
        )
    print(
        f"Всего ориентировочно {sum(map(volume, points)):.1f} GB. Две выделенные Ubuntu 24.04 x86-64, private L2 10G, отдельное управление, sudo -n, systemd, cgroup v2, /dev/net/tun, ≥8 GiB свободной RAM, 65536 FD."
    )
    print(
        "Остановка при нарушении маршрута, времени, лимитов, целостности, потере управления, отказе процесса или неполных результатах. Другие этапы не запускаются."
    )
    if stage == "diagnose" and not case:
        print(
            "Это меню. Для исполнения обязателен один --case. Для delay/loss требуется отдельная пара приватных IP."
        )
