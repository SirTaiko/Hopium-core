"""Offline agreement between the selected plan, the controller and both workers."""

import hashlib
import json
import re

from plans import check_clock_budget, select
from profiles import PAIRS, check_point, read, require

RUNTIME = {
    "id",
    "start",
    "memory_mib",
    "tasks_max",
    "port",
    "host",
    "listen",
    "source",
    "dest",
    "local",
}
ROLE = {"role", "ip", "iface", "peer"}
TELEMETRY = {"counters.jsonl", "before.json", "udp-lengths.json", "perf.txt"}


def same(x, y):
    # JSON booleans must not compare equal to integer profile counts.
    return json.dumps(x, sort_keys=True, allow_nan=False) == json.dumps(
        y, sort_keys=True, allow_nan=False
    )


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def files(folder):
    return {
        f.name: digest(f) for f in folder.iterdir() if f.is_file() and f.name != "intervals.jsonl"
    }


def required(p, role, modern=True):
    names = {"point.json", "resources.json", "result.json", "clean.json"}
    if modern:
        names.add("release.sha256")
    if p["mode"] == "iperf":
        names.add("iperf.jsonl")
    else:
        if role == "B":
            names.add("target.jsonl")
        if role == ("B" if p["path"] == "origin" else "A"):
            names.add("generator.jsonl")
    return names


def plan_error(info):
    points = info["points"]
    keys = [x.get("key") for x in points]
    if (
        not keys
        or any(not isinstance(k, str) or not re.fullmatch("p[0-9]{3}", k) for k in keys)
        or len(set(keys)) != len(keys)
    ):
        return "missing, duplicate or unsafe point key"
    if info.get("smoke"):
        if info["stage"] != "smoke" or len({x["id"] for x in points}) != len(points):
            return "invalid smoke identity"
        expected = [
            (proto, server, "socks") for proto, servers in PAIRS.items() for server in servers
        ]
        if not points[0].get("plain_local"):
            expected.append(("hy2", "hopium-core", "tun"))
        if [(x["proto"], x["server"], x["path"]) for x in points] != expected:
            return "incomplete smoke matrix"
    elif info.get("local"):
        if info["stage"] != "local-only" or len(points) != 1 or keys != ["p001"]:
            return "invalid miniature plan"
    else:
        expected = select(info["stage"], info.get("case"), True)
        if not info["manifest"].get("evidence_schema"):
            for p in expected:
                p.pop("tail_s", None)
        if not same(points, expected):
            return "plan mismatch with stage schedule"
    return None


def check_release(folder, role, m):
    proof = folder / "release.sha256"
    require(digest(proof) == m["releases"][role], role + " release mismatch")
    lines = [line.split("  ", 1) for line in proof.read_text().splitlines()]
    sums = {name: h for h, name in lines}
    require(len(sums) == len(lines), role + " duplicate release entry")
    for k, item in m["binaries"].items():
        if role == "B" or k in ("hopium-core", "hbench", "iperf3"):
            require(sums.get("bin/" + k) == item["sha256"], role + " binary mismatch " + k)


def check(root, info, planned, p):
    key = root.name
    smoke = info.get("smoke", False)
    build = info["manifest"]
    modern = build.get("evidence_schema") == 2
    require(
        build.get("evidence_schema", 1) in (1, 2)
        and build["binaries"]["hbench"]["version"] == ("2" if modern else "1"),
        "generator or evidence schema mismatch",
    )
    require(p["key"] == key == planned["key"], "point key mismatch")
    if not p.get("start") and (root / "controller.json").exists():
        why = read(root / "controller.json").get("error") or ""
        if "clock" in why.lower():
            raise ValueError("clock synchronization failed before start")
    require(type(p["start"]) is int and p["start"] > 0, "missing start")
    if smoke:
        # Legacy matrix wrote its last plan before the launch timestamp existed.
        common = dict(p)
        if not modern and "start" not in planned:
            common.pop("start")
        require(
            same(common, planned) and p["mode"] == "integrity" and p["local"] is True,
            "smoke plan mismatch",
        )
        if modern:
            require(p["run_id"] == info["id"], "smoke run mismatch")
            require(
                same(read(root / "manifest.json"), dict(run_id=info["id"], key=key, build=build)),
                "smoke build mismatch",
            )
        negative = [json.loads(x) for x in (root / "A/negative.jsonl").read_text().splitlines()]
        require(
            len(negative) == 1
            and negative[0]["marker"] == p["id"]
            and negative[0]["kind"] == "negative"
            and negative[0].get("error")
            and not negative[0]["bytes"],
            "negative control missing",
        )
        check_point(p)
        return {}, None, False
    common = {k: v for k, v in p.items() if k not in RUNTIME}
    require(
        same(common, planned),
        "plan mismatch: "
        + ", ".join(
            sorted(
                k
                for k in set(common) | set(planned)
                if k not in common or k not in planned or not same(common[k], planned[k])
            )
        ),
    )
    check_point(p)
    require(
        p["id"] == info["id"] + "-" + key and p.get("local", False) is info.get("local", False),
        "run identity mismatch",
    )
    require(RUNTIME - {"local"} <= p.keys(), "incomplete runtime plan")
    m = read(root / "manifest.json")
    require(m["run_id"] == info["id"] and m["key"] == key, "manifest identity mismatch")
    require(
        m["build"] == build["git_head"] and m["diff_sha256"] == build["diff_sha256"],
        "source build mismatch",
    )
    names = {"iperf3"} if p["mode"] == "iperf" else {"hbench"}
    if p["path"] in ("socks", "tun"):
        names.update({"hopium-core", p["server"]})
    require(
        same(m["binaries"], {k: build["binaries"][k] for k in names}), "binary manifest mismatch"
    )
    require(
        m["mode"] == ("direct" if p["mode"] == "iperf" else "TLS 1.3"), "manifest mode mismatch"
    )
    bound = check_clock_budget(p, m["clock"])
    if modern and p["mode"] == "speed":
        require(bound is not None, "clock synchronization: missing tail")
    c = read(root / "controller.json")
    require(
        c["error"] is None and all(c["fetched"][r] is True for r in "AB"),
        "incomplete controller collection",
    )
    history = root / "collection-history.jsonl"
    if history.exists():
        last = json.loads(history.read_text().splitlines()[-1])
        require(
            last["run"] == info["id"]
            and last["key"] == key
            and not last["error"]
            and all(last["fetched"][r] is True for r in "AB"),
            "incomplete repeat collection",
        )
    require(0 < c["elapsed"] <= p["hard_s"], "invalid controller duration")
    if c.get("recovered"):
        require(
            c["initial"]["error"] in (None, "partial collection")
            and c["initial"]["id"] == p["id"]
            and c["collected_ns"] > p["start"],
            "inconsistent collection history",
        )
    if modern:
        require(
            c["id"] == p["id"] and c["manifest_sha256"] == digest(root / "manifest.json"),
            "controller manifest mismatch",
        )
    hosts = read(root.parent / "doctor.json")
    data = {r: read(root / r / "point.json") for r in "AB"}
    telemetry = {r: [] for r in "AB"}
    for role, other in [("A", "B"), ("B", "A")]:
        d = root / role
        q = data[role]
        extra = ROLE | ({"diag_ip", "diag_peer", "diag_prefix"} if "delay" in p else set())
        require(
            extra <= q.keys() and same({k: v for k, v in q.items() if k not in extra}, p),
            role + " plan mismatch",
        )
        require(
            q["role"] == role
            and q["peer"] == data[other]["ip"]
            and q["ip"] != q["peer"]
            and q["iface"] == hosts[role]["iface"],
            role + " role/peer/interface mismatch",
        )
        if not info.get("local"):
            host = hosts[role]
            path = host["route"]
            require(
                host["id"]
                and host["id"] != hosts[other]["id"]
                and host["mtu"] == p["mtu"]
                and path["dev"] == q["iface"]
                and path["dst"] == q["peer"]
                and path["prefsrc"] == q["ip"],
                role + " doctor mismatch",
            )
        if "delay" in p:
            require(
                q["diag_peer"] == data[other]["diag_ip"]
                and q["diag_prefix"] == data[other]["diag_prefix"],
                role + " diagnostic path mismatch",
            )
        require(re.fullmatch("[a-f0-9]{64}", m["releases"][role]), role + " invalid release")
        if info.get("local"):
            require(
                read(root.parent / "deployment.json")[role]["checksum"] == m["releases"][role],
                role + " deployment mismatch",
            )
        needed = required(p, role, modern)
        require(
            all((d / k).is_file() for k in needed), role + " missing application or lifecycle file"
        )
        if modern or "files" in c:
            receipt = c["files"][role]
            require(needed <= receipt.keys(), role + " missing receipt")
            for name in set(receipt) | {"before.json", "counters.jsonl"}:
                require(
                    re.fullmatch("[a-zA-Z0-9_.-]+", name) and ".." not in name, "unsafe receipt"
                )
                if not (d / name).is_file() or digest(d / name) != receipt.get(name):
                    if name in TELEMETRY:
                        telemetry[role].append("receipt mismatch " + name)
                    else:
                        raise ValueError(role + " receipt mismatch " + name)
        if modern:
            check_release(d, role, m)
        end = read(d / "result.json")
        require(
            end["id"] == p["id"]
            and end["point"] == key
            and end["phase"] == "done"
            and not end.get("error"),
            role + " incomplete or foreign result",
        )
        require(read(d / "clean.json")["restored"] is True, role + " cleanup unconfirmed")
    require(p["host"] == data["B"].get("diag_ip", data["B"]["ip"]), "destination mismatch")
    if p["path"] != "origin":
        require(p["source"] == data["A"]["ip"], "source mismatch")
    return telemetry, bound, bool(c.get("recovered"))
