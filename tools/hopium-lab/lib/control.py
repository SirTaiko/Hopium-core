"""Deployment, lease handling, collection. The public CLI gates all SSH operations."""

import concurrent.futures as cf
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import subprocess as sp
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

import evidence
from doctor import private
from install import install
from plans import CAP, MAX_NODE_ERROR_MS, SPEED_TAIL_S, check_clock_budget, select
from profiles import (
    ROOT,
    TARGET,
    VETH,
    identity,
    make,
    read,
    require,
    save,
    validate_cli,
)
from reporting import analyze, write_report


def inventory(path):
    d = read(path)
    for k in ("A", "B"):
        x = d[k]
        require(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", x["alias"])
            and "REPLACE" not in x["alias"],
            "existing SSH alias required",
        )
        require(
            not re.fullmatch("[0-9.]+", x["alias"]) and private(x["ip"]),
            "private IPv4 and SSH alias required",
        )
        require(
            re.fullmatch(r"[a-zA-Z0-9_.-]{0,15}", x.setdefault("iface", "")),
            "invalid interface name",
        )
    require(
        d["A"]["alias"] != d["B"]["alias"] and d["A"]["ip"] != d["B"]["ip"],
        "different machines required",
    )
    for key, default, lo, hi in [("memory_mib", 6144, 512, 65536), ("tasks_max", 8192, 512, 16384)]:
        v = d.setdefault(key, default)
        require(type(v) is int and lo <= v <= hi, "resource limit")
    for x in ("A", "B"):
        require(
            d[x]["alias"].lower() not in ("localhost", "localhost.localdomain"),
            "local SSH alias not allowed",
        )
    return d


def payload(role):
    wanted = [
        "bin/hopium-core",
        "bin/hbench",
        "bin/iperf3",
        "bin/libiperf.so.0",
        "bin/libsctp.so.1",
    ]
    if role == "B":
        wanted += ["bin/hysteria", "bin/sing-box", "bin/xray"]
    wanted += [
        "lib/" + x + ".py"
        for x in ("agent", "worker", "metrics", "doctor", "node", "plans", "profiles", "install")
    ]
    hashes = {
        line.split("  ", 1)[1]: line.split("  ", 1)[0]
        for line in (ROOT / "SHA256SUMS").read_text().splitlines()
    }
    data = "".join(f"{hashes[x]}  {x}\n" for x in sorted(wanted)).encode()
    return wanted, data, hashlib.sha256(data).hexdigest()


def archive(paths, base, extra=None):
    f = tempfile.TemporaryFile()
    with tarfile.open(fileobj=f, mode="w") as t:
        for name in paths:
            path = base / name
            require(path.is_file() and not path.is_symlink(), "bad archive input")
            t.add(path, arcname=str(name), recursive=False)
        if extra:
            entry = tarfile.TarInfo("ROLE.SHA256")
            entry.size = len(extra)
            t.addfile(entry, io.BytesIO(extra))
    f.seek(0)
    return f


def unpack(content, result):
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as f:
        for m in f:
            require(
                m.isfile()
                and re.fullmatch(r"p[0-9]{3}/[a-zA-Z0-9_.-]+", m.name)
                and ".." not in m.name
                and m.size < 150 * 1024**2,
                "unsafe result file",
            )
            dest = result / m.name
            require(dest.resolve().is_relative_to(result.resolve()), "unsafe result path")
            require(not dest.exists(), "duplicate result file")
            dest.parent.mkdir(parents=True, exist_ok=True)
            save(dest, f.extractfile(m).read())


def run_cmd(command, timeout=5, source=None, env=None):
    child = sp.Popen(
        command,
        stdin=source or sp.DEVNULL,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        env=env,
        start_new_session=True,
    )
    try:
        try:
            out, err = child.communicate(timeout=timeout)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                child.wait(timeout=0.3)
            except sp.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
            raise
        if child.returncode:
            try:
                msg = json.loads(out).get("error", "node failed")
            except Exception:
                msg = "transport or remote command failed"
            raise RuntimeError(msg)
        return out
    finally:
        child.stdout.close()
        child.stderr.close()


class Link:
    def __init__(self, role, inv, local=None):
        self.role = role
        self.inv = inv
        self.cfg = inv[role]
        self.other = inv["B" if role == "A" else "A"]
        self.files, self.sums, self.sha = payload(role)
        self.fake = local
        self.deadline = None
        if local:
            self.prefix, self.base = local
            self.release = self.base / "deploy" / self.sha
            self.env = dict(os.environ, HLAB_ISOLATED=str(self.base))
        else:
            self.prefix = ["ssh", "-T"]
            self.prefix += [
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "ServerAliveInterval=3",
                "-o",
                "ServerAliveCountMax=2",
                self.cfg["alias"],
            ]
            self.release = Path("/opt/hopium-lab") / self.sha
            self.env = None

    def exec(self, argv, source=None, timeout=5, admin=False, mgmt=False):
        if self.deadline:
            timeout = min(timeout, max(0.05, self.deadline - time.monotonic()))
        if self.fake:
            args = [*self.prefix, *argv]
        else:
            command = shlex.join((["sudo", "-n"] if admin else []) + list(map(str, argv))) + (
                ' "$SSH_CONNECTION"' if mgmt else ""
            )
            args = [*self.prefix, command]
        return run_cmd(args, timeout, source, self.env)

    def clock(self):
        measurements = []
        for _ in range(3):
            tick = time.monotonic_ns()
            start = time.time_ns()
            remote = int(self.exec(["date", "+%s%N"], timeout=4))
            finish = time.time_ns()
            elapsed = time.monotonic_ns() - tick
            require(
                0 <= finish - start and abs(finish - start - elapsed) < 5_000_000,
                "clock synchronization: controller wall clock changed during sample",
            )
            # Bound an asymmetric trip by half the full round-trip duration.
            measurements.append(
                (max(elapsed, finish - start) / 2e6, (2 * remote - start - finish) / 2e6)
            )
        jitter, offset = min(measurements)
        require(
            abs(offset) + jitter <= MAX_NODE_ERROR_MS,
            "clock drift or SSH timing uncertainty >250 ms",
        )
        return dict(offset_ms=offset, uncertainty_ms=jitter, samples=measurements)

    def doctor(self, mtu=1500):
        c = self.cfg
        args = [c["ip"], self.other["ip"], c["iface"], str(mtu)]
        if self.fake:
            prog = (
                "__name__ = 'local_doctor'\n"
                + (ROOT / "lib/doctor.py").read_text()
                + """
print(json.dumps(inspect(sys.argv[1],sys.argv[2],sys.argv[3],'',int(sys.argv[4]),local=True)))"""
            )
            info = json.loads(self.exec(["/usr/bin/python3", "-B", "-c", prog, *args], timeout=9))
        else:
            with (ROOT / "lib/doctor.py").open("rb") as f:
                info = json.loads(
                    self.exec(["/usr/bin/python3", "-B", "-", *args], f, 16, True, True)
                )
        info["clock"] = self.clock()
        return info

    def deploy(self):
        with archive(self.files, ROOT, self.sums) as data:
            if self.fake:
                self.base.mkdir(mode=0o700, parents=True, exist_ok=True)
                (self.base / ".isolated").touch(mode=0o600)
                got = install(self.base / "deploy", self.sha, data)
            else:
                got = (
                    self.exec(
                        [
                            "/usr/bin/python3",
                            "-B",
                            "-c",
                            (ROOT / "lib/install.py").read_text(),
                            self.sha,
                        ],
                        data,
                        100,
                        True,
                    )
                    .decode()
                    .strip()
                )
        require(got == self.sha, "installation checksum failure")
        probe = """import sys,os,subprocess as s,json
from pathlib import Path
root=Path(sys.argv[1])
os.chdir(root)
v={}
for b in ['hopium-core','hbench','iperf3','sing-box','hysteria','xray']:
 p=root/'bin'/b
 if not p.exists():continue
 env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME=str(root))
 if b=='iperf3':env['LD_LIBRARY_PATH']=str(root/'bin')
 v[b]=s.check_output([p,'--version' if b=='iperf3' else 'version'],env=env,stderr=s.DEVNULL,text=True,timeout=4)[:1550]
print(json.dumps(v))
"""
        versions = json.loads(
            self.exec(
                ["/usr/bin/python3", "-B", "-c", probe, str(self.release)], timeout=16, admin=True
            )
        )
        return dict(checksum=got, versions=versions)

    def rpc(self, op, run, key="all", source=None):
        try:
            out = self.exec(
                [
                    "/usr/bin/python3",
                    "-B",
                    str(self.release / "lib/agent.py"),
                    op,
                    run,
                    key,
                    self.role,
                ],
                source,
                timeout={
                    "collect": 45 if key == "all" else 6,
                    "stop": 12,
                    "cleanup": 16,
                    "start": 7,
                }.get(op, 4),
                admin=True,
                mgmt=op == "start",
            )
            return out if op == "collect" else json.loads(out)
        except Exception as e:
            raise RuntimeError(self.role + " " + op + ": " + str(e)[:150]) from None

    def start(self, run, key, folder):
        with archive([p.name for p in folder.iterdir()], folder) as blob:
            return self.rpc("start", run, key, blob)

    def collect(self, run, key, folder):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            unpack(self.rpc("collect", run, key), d)
            require(
                key == "all" or [p.name for p in d.iterdir()] == [key], "missing or foreign point"
            )
            for x in d.iterdir():
                t = folder / x.name / self.role
                require(t.resolve().is_relative_to(folder.resolve()), "invalid collection path")
                t.mkdir(parents=True, exist_ok=True)
                for f in x.iterdir():
                    require(not (t / f.name).is_symlink(), "invalid result")
                    shutil.copyfile(f, t / f.name)
        return True


def receipt(d, p, fetched, elapsed, error=None):
    records = {
        r: evidence.files(d / r) if fetched.get(r) is True and (d / r).is_dir() else {}
        for r in "AB"
    }
    complete = {r: evidence.required(p, r) <= records[r].keys() for r in "AB"}
    if not all(complete.values()):
        error = error or "partial collection"
    manifest = d / "manifest.json"
    return dict(
        id=p["id"],
        elapsed=elapsed,
        error=error,
        fetched=complete,
        files=records,
        manifest_sha256=evidence.digest(manifest) if manifest.is_file() else None,
    )


def _restore(d, trial, info, plan, got):
    """Only collection failures are recoverable. Preserve the first receipt."""
    previous = read(d / "controller.json")
    p = read(d / "point.json")
    trial.mkdir(exist_ok=True)
    for name in ("point.json", "manifest.json"):
        shutil.copyfile(d / name, trial / name)
    attempt = receipt(trial, p, got, previous["elapsed"])
    require(
        not attempt["error"] and previous["error"] in (None, "partial collection"),
        "incomplete collection or execution failure",
    )
    require(
        previous["manifest_sha256"] == attempt["manifest_sha256"] and previous["id"] == p["id"],
        "controller identity mismatch",
    )
    for role, records in attempt["files"].items():
        require({"before.json", "counters.jsonl"} <= records.keys(), role + " missing telemetry")
        # A retry cannot replace previously confirmed bytes with different ones.
        require(
            all(records.get(k) == v for k, v in previous["files"][role].items()),
            role + " inconsistent retry",
        )
    if previous["error"] or attempt["files"] != previous["files"]:
        attempt.update(recovered=True, initial=previous, collected_ns=time.time_ns())
    else:
        attempt = previous
    save(trial / "controller.json", attempt)
    faults, _, _ = evidence.check(trial, info, plan, p)
    require(not any(faults.values()), "incomplete telemetry receipt")
    for role in "AB":
        (d / role).mkdir(exist_ok=True)
        for name in attempt["files"][role]:
            os.replace(trial / role / name, d / role / name)
    # Atomic publication last. An interruption leaves the previous receipt in force.
    os.replace(trial / "controller.json", d / "controller.json")


def recollect(links, run, folder, cleanup=False):
    """Both roles must arrive together. Isolate retries from stale files."""
    info = read(folder / "run.json")
    require(info["id"] == run and not evidence.plan_error(info), "wrong run for collection")
    failed = []
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        stage = Path(temp)
        got = parallel(links, lambda n: n.collect(run, "all", stage), soft=not cleanup)
        if cleanup and not any(stage.iterdir()):
            return True  # already cleaned
        for name in ("deployment.json", "doctor.json"):
            if (folder / name).exists():
                shutil.copyfile(folder / name, stage / name)
        for plan in info["points"]:
            key = plan["key"]
            d = folder / key
            if not d.exists():
                continue
            trial = stage / key
            audit = dict(
                run=run,
                key=key,
                time_ns=time.time_ns(),
                error=None,
                fetched={k: got.get(k) is True and (trial / k).is_dir() for k in "AB"},
            )
            try:
                _restore(d, trial, info, plan, got)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                audit["error"] = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
                failed.append(key)
            with (d / "collection-history.jsonl").open("a") as out:
                out.write(json.dumps(audit) + "\n")
        if failed:
            # Keep raw partial downloads, including evidence from interrupted workers.
            os.rename(stage, folder / ("partial-" + uuid.uuid4().hex[:12]))
    return not failed and all(got.get(k) is True for k in "AB")


def parallel(links, action, soft=False):
    with cf.ThreadPoolExecutor(max_workers=2) as pool:
        futures = {r: pool.submit(action, n) for r, n in links.items()}
        answers = {}
        for k, f in futures.items():
            try:
                answers[k] = f.result()
            except Exception as e:
                if not soft:
                    raise
                answers[k] = {"error": str(e)}
        return answers


def pair_doctor(links, mtu):
    reports = parallel(links, lambda n: n.doctor(mtu))
    if not links["A"].fake:
        require(reports["A"]["id"] != reports["B"]["id"], "same physical or virtual host")
    require(
        abs(reports["A"]["clock"]["offset_ms"] - reports["B"]["clock"]["offset_ms"]) < 100,
        "clock offset between nodes exceeds 100 ms",
    )
    return reports


def payload_point(info, point, inventory, hosts, start):
    p = dict(
        point,
        id=info["id"] + "-" + point["key"],
        start=start,
        memory_mib=inventory["memory_mib"],
        tasks_max=inventory["tasks_max"],
        port=TARGET,
        host=inventory["B"]["ip"],
        listen="0.0.0.0",
        source=inventory["A"]["ip"],
        dest="",
    )
    if "delay" in p:
        ai, bi = (ipaddress.ip_interface(inventory[k].get("diag", "")) for k in "AB")
        require(
            ai.network == bi.network
            and ai.ip != bi.ip
            and ai.network.prefixlen in (30, 31)
            and all(private(str(a.ip)) and a.ip in ai.network.hosts() for a in (ai, bi))
            and all(ipaddress.ip_address(inventory[k]["ip"]) not in ai.network for k in "AB"),
            "dedicated private /30 or /31 required",
        )
        p["host"] = str(bi.ip)
    if p["path"] == "direct":
        p.update(listen=p["host"], dest=p["host"])
    if p["path"] == "origin":
        p.update(source=VETH)
    return p


def run_point(links, inventory, hosts, info, point, keys, folder, interrupt=False, watchdog=False):
    run = info["id"]
    key = point["key"]
    d = folder / key
    d.mkdir(mode=0o700)
    local = bool(links["A"].fake)
    begun = time.monotonic()
    hard = begun + (17 if watchdog and local else 15 if local else 59)
    poll_until = min(hard - (3 if local else 5), begun + 45)
    for k in links.values():
        k.deadline = hard
    p = payload_point(info, point, inventory, hosts, 0)
    if local:
        p["local"] = True
    save(d / "point.json", p)
    names = ["iperf3"] if p["mode"] == "iperf" else ["hbench"]
    if p["path"] in ("socks", "tun"):
        names.extend(["hopium-core", p["server"]])
    manifest = info["manifest"]
    error = None
    try:
        # A long stage can outlive the original doctor estimates. Sample each
        # speed point before arming either worker, within the same time budget.
        clocks = (
            parallel(links, lambda n: n.clock())
            if p["mode"] == "speed"
            else {k: hosts[k]["clock"] for k in "AB"}
        )
        save(
            d / "manifest.json",
            dict(
                run_id=run,
                key=key,
                build=manifest["git_head"],
                diff_sha256=manifest["diff_sha256"],
                clock=clocks,
                releases={k: node.sha for k, node in links.items()},
                binaries={k: manifest["binaries"][k] for k in names},
                mode="TLS 1.3" if p["mode"] != "iperf" else "direct",
            ),
        )
        if p["mode"] == "speed":
            check_clock_budget(p, clocks)
            require(p.get("tail_s") == SPEED_TAIL_S, "clock synchronization: missing speed tail")
        with tempfile.TemporaryDirectory(prefix="hc-") as tmp:
            base = Path(tmp)
            make(base, p, keys, p["host"], run[-6:])
            validate_cli(base, p)
            lead = 3 if local else 9
            if p["mode"] == "speed":
                # Include the target deadline and one final controller poll.
                wait_s = lead + p["warm"] + p["seconds"] + p["tail_s"] + (3 if local else 7)
                require(
                    time.monotonic() + wait_s + 0.5 < poll_until, "insufficient time for speed tail"
                )
            p["start"] = time.time_ns() + lead * 10**9
            save(d / "point.json", p)
            for role, n in links.items():
                other = "A" if role == "B" else "B"
                packet = dict(
                    p, role=role, ip=n.cfg["ip"], peer=n.other["ip"], iface=hosts[role]["iface"]
                )
                if "delay" in p:
                    ip, peer = (ipaddress.ip_interface(inventory[x]["diag"]) for x in (role, other))
                    packet.update(
                        diag_ip=str(ip.ip), diag_prefix=ip.network.prefixlen, diag_peer=str(peer.ip)
                    )
                save(base / role / "point.json", packet)
            parallel(links, lambda n: n.start(run, key, base / n.role))
        gate = False
        finish = False
        while time.monotonic() < poll_until:
            states = parallel(links, lambda n: n.rpc("pulse", run, key))
            phases = {k: v["phase"] for k, v in states.items()}
            with (d / "journal.jsonl").open("a") as f:
                f.write(json.dumps(dict(time=time.time_ns(), state=states)) + "\n")
            if "failed" in phases.values():
                raise RuntimeError(str(states))
            if all(x == "done" for x in phases.values()):
                break
            if not gate and all(x == "ready" for x in phases.values()):
                parallel(links, lambda n: n.rpc("go", run, key))
                gate = True
            if interrupt and "active" in phases.values():
                if watchdog and local:
                    # Stop renewing both leases. A status read never extends them.
                    time.sleep(6.7)
                    lost = parallel(links, lambda n: n.rpc("status", run))
                    require(
                        all(
                            x[key]["phase"] == "failed" and "lost lease" in x[key]["error"]
                            for x in lost.values()
                        ),
                        "lease test failed",
                    )
                    save(folder / "watchdog.json", lost)
                raise InterruptedError("intentional rehearsal interruption")
            if not finish and "finished" in phases.values():
                parallel(links, lambda n: n.rpc("finish", run, key))
                finish = True
            time.sleep(0.10 if local else 0.32)
        else:
            raise TimeoutError("point deadline")
    except BaseException as e:
        error = type(e).__name__ + ": " + str(e)[:420]
        save(d / "stop.json", parallel(links, lambda n: n.rpc("stop", run, key), soft=True))
    finally:
        fetched = parallel(links, lambda n: n.collect(run, key, folder), soft=True)
        for n in links.values():
            n.deadline = None
        collected = receipt(d, p, fetched, time.monotonic() - begun, error)
        error = collected["error"]
        save(d / "controller.json", collected)
    if error:
        if interrupt and "intentional rehearsal" in error:
            return False
        raise RuntimeError(error)
    require(not interrupt, "missed interruption")
    result, _ = analyze(d)
    require(result["ok"], f"{key} analysis: " + str(result["errors"]))
    require(time.monotonic() - begun < 60, "point deadline exceeded")
    return True


def run_stage(links, inv, stage, case, root):
    points = select(stage, case, True)
    start = time.monotonic()
    run = "h" + uuid.uuid4().hex[:16]
    print("run_id", run, flush=True)
    folder = root / run
    folder.mkdir(mode=0o700, parents=True)
    info = dict(
        id=run,
        stage=stage,
        case=case,
        points=points,
        started=time.time_ns(),
        manifest=read(ROOT / "manifest.json"),
    )
    save(folder / "run.json", info)
    try:
        hosts = pair_doctor(links, points[0]["mtu"])
        save(folder / "doctor.json", hosts)
        require(time.monotonic() - start < 60, "doctor exceeded stage startup budget")
        keys = identity()
        for p in points:
            require(time.monotonic() - start < CAP[stage] - 60, "stage deadline")
            print(run, p["key"], p["proto"], p["server"], p["dir"], flush=True)
            run_point(links, inv, hosts, info, p, keys, folder)
    except BaseException as exc:
        save(folder / "aborted", dict(error=type(exc).__name__, reason=str(exc)[:300]))
        parallel(links, lambda n: n.rpc("stop", run), soft=True)
        raise
    finally:
        valid = write_report(folder)
    require(valid, "incomplete stage report")
    return run
