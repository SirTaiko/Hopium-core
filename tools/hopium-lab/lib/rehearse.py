"""Small, non-stage local transport. Only accessible inside unshare -n --pid."""

import json
import os
import subprocess as sp
import sys
import tempfile
import time
import uuid
from pathlib import Path

from control import Link, pair_doctor, parallel, recollect, run_point
from node import output
from plans import point
from profiles import ROOT, identity, read, require, save
from reporting import write_report


def net(work):
    require(
        len(json.loads(output(["ip", "-j", "link"]))) == 1,
        "requires a disposable network namespace",
    )
    require(
        Path("/proc/1/comm").read_text().strip() in ("python3", "python", "sh", "timeout", "lab"),
        "requires private PID namespace",
    )
    handles = {}
    links = {}
    inv = dict(
        A={"ip": "10.212.38.1", "iface": "ha0"},
        B={"ip": "10.212.38.2", "iface": "hb0"},
        memory_mib=4096,
        tasks_max=4096,
    )
    for k in "AB":
        proc = sp.Popen(["unshare", "--net", "sleep", "19"])
        handles[k] = proc
        for _ in range(100):
            if os.stat(f"/proc/{proc.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                break
            time.sleep(0.005)
        require(
            os.stat(f"/proc/{proc.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino,
            "unshare failed",
        )
        base = work / k
        base.mkdir(mode=0o700)
        links[k] = Link(k, inv, (["nsenter", "-t", str(proc.pid), "-n"], base))

    def run(x, *args):
        output([*links[x].prefix, "ip", *args])

    run(
        "A",
        "link",
        "add",
        "ha0",
        "type",
        "veth",
        "peer",
        "name",
        "hb0",
        "netns",
        str(handles["B"].pid),
    )
    for k in "AB":
        run(k, "link", "set", "lo", "up")
        run(k, "addr", "add", inv[k]["ip"] + "/30", "dev", inv[k]["iface"])
        run(k, "link", "set", inv[k]["iface"], "up")
    return inv, links, handles


def rehearse(result, interrupt=False, watchdog=False):
    with tempfile.TemporaryDirectory(prefix="hlab-local-") as tmp:
        base = Path(tmp)
        inv, links, processes = net(base)
        run = "h" + uuid.uuid4().hex[:16]
        result.mkdir(mode=0o700, parents=True, exist_ok=False)
        unrelated = sp.Popen(["sleep", "18"])
        try:
            hosts = pair_doctor(links, 1500)
            save(result / "doctor.json", hosts)
            save(result / "deployment.json", parallel(links, lambda n: n.deploy()))
            p = point(
                n=2, direction="both", rate=1, mode="speed", seconds=2, warm=1, probes=4, key="p001"
            )
            info = dict(
                id=run,
                stage="local-only",
                local=True,
                points=[p],
                manifest=read(ROOT / "manifest.json"),
            )
            save(result / "run.json", info)
            ok = run_point(links, inv, hosts, info, p, identity(), result, interrupt, watchdog)
            require(ok != interrupt, "unexpected outcome")
            save(result / "status.json", parallel(links, lambda n: n.rpc("status", run)))
            require(recollect(links, run, result) or interrupt, "recollection failed")
            if interrupt:
                save(result / "aborted", dict(error="intentional interruption"))
                parallel(links, lambda n: n.rpc("stop", run))
            require(write_report(result) == ok, "offline report state")
            for _ in range(2):
                parallel(links, lambda n: n.rpc("cleanup", run))
            for k, n in links.items():
                require(not (n.base / "runs" / run).exists(), "residual directory")
                require(
                    len(json.loads(output([*n.prefix, "ip", "-j", "link"]))) == 2,
                    "residual interface",
                )
                require(unrelated.poll() is None, "unrelated child stopped")
            print(
                "interrupted" if interrupt else "miniature",
                run,
                "report, stop and cleanup verified",
            )
        finally:
            for proc in [*processes.values(), unrelated]:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=1)


if __name__ == "__main__":
    rehearse(Path(sys.argv[1]), sys.argv[2] == "interrupt")
