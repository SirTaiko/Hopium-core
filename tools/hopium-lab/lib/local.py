"""Explicit local-only miniatures. No stage is accepted by this entry point."""

import json
import os
import shutil
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from profiles import PAIRS, ROOT, read, require, save
from reporting import write_report
from smoke import launch, mini


def matrix(dest, plain=False):
    folder = Path(dest)
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    pp = [(proto, srv, "socks") for proto, servers in PAIRS.items() for srv in servers]
    if not plain:
        pp.append(("hy2", "hopium-core", "tun"))
    info = dict(
        id=folder.name, stage="smoke", smoke=True, points=[], manifest=read(ROOT / "manifest.json")
    )
    for i, (proto, srv, path) in enumerate(pp, 1):
        p = mini(proto, srv, path, plain=plain)
        p["key"] = f"p{i:03}"
        p["run_id"] = info["id"]
        info["points"].append(p)
        save(folder / "run.json", info)
        d = folder / p["key"]
        d.mkdir(mode=0o700)
        save(d / "point.json", p)
        save(d / "manifest.json", dict(run_id=info["id"], key=p["key"], build=info["manifest"]))
        with tempfile.TemporaryDirectory() as tmp:
            try:
                launch(Path(tmp), p, d)
            except Exception:
                save(folder / "aborted", dict(key=p["key"]))
                write_report(folder)
                raise
    save(folder / "run.json", info)
    require(write_report(folder), "local report rejected")


def isolated(kind, out):
    base = ["sudo", "-n"] if os.getuid() else []
    argv = base + [
        "unshare",
        "-n",
        "--pid",
        "--fork",
        "--mount-proc",
        "--kill-child",
        "sh",
        "-ec",
        'ip link set lo up; exec python3 -B "$@"',
        "sh",
        str(ROOT / "lib/local.py"),
        kind,
        str(out),
        str(os.getuid()),
        str(os.getgid()),
    ]
    require(not out.exists(), "use an empty results directory")
    sp.run(["timeout", "-k", "1", "18", *argv], check=True, timeout=20)


def smoke(dest, case):
    dest = Path(dest).resolve()
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    if case == "all":
        sudo = ["sudo", "-n"] if os.getuid() else []
        if (
            not shutil.which("unshare")
            or (sudo and not shutil.which("sudo"))
            or sp.run([*sudo, "unshare", "-n", "true"], stderr=sp.DEVNULL).returncode
        ):
            print("SKIP: no namespace capability. Running six loopback pairs only.")
            case = "plain"
    if case == "plain":
        print("Only loopback SOCKS. TUN and namespace rehearsal skipped")
        matrix(dest / "matrix", True)
        return
    for kind in ["matrix", "mini", "interrupt"] if case == "all" else [case]:
        isolated(kind, dest / kind)
    print("local data", dest)


if __name__ == "__main__":
    os.umask(0o077)
    kind, arg, uid, gid = sys.argv[1:]
    dest = Path(arg)
    require(
        not dest.exists() and len(json.loads(sp.check_output(["ip", "-j", "link"]))) == 1,
        "fresh namespace required",
    )
    try:
        if kind == "matrix":
            matrix(dest)
        else:
            from rehearse import rehearse

            rehearse(dest, interrupt=kind in ("interrupt", "watchdog"), watchdog=kind == "watchdog")
    finally:
        if dest.exists():
            for f in [*dest.rglob("*"), dest]:
                if not f.is_symlink():
                    os.chown(f, int(uid), int(gid), follow_symlinks=False)
