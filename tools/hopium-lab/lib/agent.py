"""Internal node RPC. Called via the gated controller or inside a disposable test namespace."""

import json
import os
import re
import shutil
import signal
import subprocess as sp
import sys
import tarfile
import time
from pathlib import Path

from install import validate
from node import output, tailpid
from profiles import ROOT, read, require, save
from worker import stamp, worker

os.umask(0o077)
LOCAL = os.environ.get("HLAB_ISOLATED")
BASE = (Path(LOCAL) / "runs") if LOCAL else Path("/run/hopium-lab")


def trusted(p):
    require(
        p.is_dir()
        and not p.is_symlink()
        and p.stat().st_uid == os.geteuid()
        and not p.stat().st_mode & 0o077,
        "unsafe work directory",
    )


def result(x):
    print(json.dumps(x, separators=(",", ":")), flush=True)


def unit(point):
    return "hlab-" + point.parent.name + "-" + point.name + ".service"


def state(p):
    if not (p / "state.json").is_file():
        return dict(phase="absent")
    return read(p / "state.json")


def marker(point, kind):
    (point / kind).touch(mode=0o600)


def live(point):
    if LOCAL:
        f = point / "pid.json"
        if not f.exists():
            return False
        ident = read(f)
        try:
            st = tailpid(ident["pid"])
            return st[19] == ident["start"] and st[0] != "Z"
        except (FileNotFoundError, ProcessLookupError):
            return False
    return output(["systemctl", "is-active", unit(point)], soft=True) in (
        "active",
        "activating",
        "deactivating",
    )


def sweep(point):
    # Fallback after a killed worker. Only interfaces with our exact owner alias.
    if not (point / "owner.json").exists():
        return
    ident = read(point / "owner.json")
    require(
        ident["release"] == ROOT.name and ident["id"] == point.parent.name + "-" + point.name,
        "owner mismatch",
    )
    for dev in ("hv" + point.parent.name[-6:], "hd" + point.parent.name[-6:]):
        raw = output(["ip", "-j", "link", "show", "dev", dev], soft=True)
        if raw and json.loads(raw)[0].get("ifalias") == "hlab-" + ident["id"]:
            output(["ip", "link", "del", dev])
    if (point / "private").exists():
        shutil.rmtree(point / "private")
    if state(point)["phase"] not in ("done", "failed"):
        fail = dict(
            id=ident["id"], phase="failed", error="watchdog termination", time=time.time_ns()
        )
        stamp(point / "state.json", fail)
        save(point / "data/result.json", fail)


def admit(point, role):
    point.mkdir(mode=0o700)
    priv = point / "private"
    priv.mkdir(mode=0o700)
    data = point / "data"
    data.mkdir(mode=0o700)
    save(
        point / "owner.json",
        dict(id=point.parent.name + "-" + point.name, release=ROOT.name, role=role),
    )
    try:
        size = 0
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as stream:
            for m in stream:
                size += m.size
                require(
                    m.isfile()
                    and size <= 16 * 1024**2
                    and re.fullmatch(
                        r"(?:client-[0-7]|extra|retry|server|point)\.json|(?:ca|server)\.pem|server\.key",
                        m.name,
                    ),
                    "invalid inputs",
                )
                require(not (priv / m.name).exists(), "duplicate input")
                save(priv / m.name, stream.extractfile(m).read())
        p = read(priv / "point.json")
        p["management"] = "" if LOCAL else sys.argv[5]
        save(priv / "point.json", p)
        require(
            p["id"] == point.parent.name + "-" + point.name
            and p["role"] == role
            and p["key"] == point.name,
            "invalid point",
        )
        require(
            512 <= p["memory_mib"] <= 65536 and 512 <= p["tasks_max"] <= 16384, "resource limits"
        )
        require(0 < p["start"] / 1e9 - time.time() < 18, "clock or activation deadline")
        if role == "A":
            require(not (priv / "server.key").exists(), "wrong role material")
        save(data / "point.json", {k: v for k, v in p.items() if k not in ("management",)})
        save(data / "release.sha256", (ROOT / "ROLE.SHA256").read_bytes())
        marker(point, "lease")
        stamp(point / "state.json", dict(phase="launch", time=time.time_ns()))
        args = [
            "/usr/bin/python3",
            "-B",
            str(ROOT / "lib/agent.py"),
            "worker",
            point.parent.name,
            point.name,
            role,
        ]
        if LOCAL:
            require(p.get("local") and p["n"] <= 8 and p["seconds"] <= 3, "local-only trial")
            proc = sp.Popen(
                ["/usr/bin/timeout", "-k", "1", "15", *args],
                stdin=sp.DEVNULL,
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
                start_new_session=True,
            )
            save(point / "pid.json", dict(pid=proc.pid, start=tailpid(proc.pid)[19]))
        else:
            require(not p.get("local"), "no local test in remote agent")
            cleanup = " ".join([*args[:3], "sweep", *args[4:]])
            argv = [
                "systemd-run",
                "--quiet",
                "--collect",
                "--unit=" + unit(point),
                "--service-type=exec",
                "-p",
                "RuntimeMaxSec=46",
                "-p",
                "TimeoutStopSec=3",
                "-p",
                "KillMode=mixed",
                "-p",
                "OOMPolicy=stop",
                "-p",
                "LimitNOFILE=65536",
                "-p",
                f"TasksMax={p['tasks_max']}",
                "-p",
                f"MemoryMax={p['memory_mib']}M",
                "-p",
                "ExecStopPost=" + cleanup,
                "-p",
                "StandardOutput=null",
                "-p",
                "StandardError=null",
                *args,
            ]
            output(argv, timeout=5)
        return state(point)
    except BaseException:
        if not live(point):
            sweep(point)
        raise


def stop(point):
    marker(point, "stop")
    until = time.monotonic() + 2
    while live(point) and time.monotonic() < until:
        time.sleep(0.07)
    if live(point):
        if LOCAL:
            ident = read(point / "pid.json")
            if live(point):
                os.kill(ident["pid"], signal.SIGTERM)
        else:
            output(["systemctl", "stop", unit(point)], timeout=6, soft=True)
    for _ in range(30):
        if not live(point):
            break
        time.sleep(0.05)
    require(not live(point), "worker still active")
    sweep(point)


def send_results(dirs):
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz", compresslevel=2) as t:
        for folder in dirs:
            for f in (folder / "data").glob("*"):
                if f.is_file() and not f.is_symlink() and f.name != "packets.jsonl":
                    t.add(f, arcname=folder.name + "/" + f.name, recursive=False)


def main():
    op, run, key, role = sys.argv[1:5]
    require(
        re.fullmatch("h[0-9a-f]{16}", run)
        and re.fullmatch("p[0-9]{3}|all", key)
        and role in ("A", "B"),
        "bad id",
    )
    if LOCAL:
        require(
            ROOT.is_relative_to(Path(LOCAL)) and Path(LOCAL, ".isolated").is_file(), "local guard"
        )
    else:
        require(ROOT.parent == Path("/opt/hopium-lab") and os.geteuid() == 0, "not installed")
    BASE.mkdir(mode=0o700, exist_ok=True)
    trusted(BASE)
    session = BASE / run
    point = session / key
    if op == "start":
        require(key != "all", "invalid key")
        session.mkdir(mode=0o700, exist_ok=True)
        trusted(session)
        if not (session / "release").exists():
            save(session / "release", ROOT.name.encode())
    if not session.exists():
        if op == "collect":
            return send_results([])
        if op in ("stop", "cleanup", "status"):
            return result({"phase": "absent"})
        raise ValueError("unknown run")
    trusted(session)
    require((session / "release").read_text() == ROOT.name, "version mismatch")
    if op == "start":
        require(
            not point.exists() and not (session / "stop").exists(), "point collision or stopped run"
        )
        validate(ROOT, ROOT.name)
        return result(admit(point, role))
    points = (
        sorted(session.glob("p[0-9][0-9][0-9]"))
        if key == "all"
        else [point]
        if point.exists()
        else []
    )
    for p in points:
        trusted(p)
        owner = read(p / "owner.json")
        require(
            owner["role"] == role
            and owner["release"] == ROOT.name
            and owner["id"] == run + "-" + p.name,
            "unexpected owner",
        )
    if op in ("stop", "cleanup"):
        if key == "all":
            marker(session, "stop")
        for p in points:
            if state(p)["phase"] not in ("done", "failed") or live(p):
                stop(p)
            else:
                sweep(p)
        if op == "cleanup":
            for p in points:
                shutil.rmtree(p)
            if key == "all":
                for f in ("release", "stop"):
                    (session / f).unlink(missing_ok=True)
                session.rmdir()
        return result({"phase": "cleaned" if op == "cleanup" else "stopped"})
    if op == "collect":
        return send_results(points)
    if op == "status":
        return result({p.name: state(p) for p in points})
    require(len(points) == 1 and point in points, "one point required")
    if op == "worker":
        return sys.exit(worker(point, bool(LOCAL)))
    if op == "sweep":
        return sweep(point)
    require(op in ("go", "pulse", "finish"), "bad operation")
    marker(point, "lease")
    if op != "pulse":
        marker(point, op)
    result(state(point))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        result(
            {
                "error": str(e)[:160]
                if isinstance(e, (ValueError, RuntimeError))
                and not isinstance(e, json.JSONDecodeError)
                else type(e).__name__
            }
        )
        sys.exit(1)
