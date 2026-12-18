import json
import shutil
import sys
import tempfile
import time
import uuid
from pathlib import Path

from metrics import snapshot
from node import Side
from profiles import SERVER, TARGET, VETH, identity, make, require, save, validate_cli


def mini(proto, srv, mode="socks", n=1, kind="integrity", plain=False):
    return dict(
        proto=proto,
        server=srv,
        path=mode,
        n=n,
        mode=kind,
        dir="both",
        mbps=1,
        limit=2048,
        id="smoke-" + uuid.uuid4().hex[:12],
        warm=0,
        seconds=1,
        probes=1,
        local=True,
        plain_local=plain,
        port=TARGET,
        host="198.19.205.2" if mode == "tun" else SERVER,
        listen=SERVER if plain else "0.0.0.0",
        dest=SERVER if plain else "",
        source=SERVER,
    )


def events(f):
    return [json.loads(x) for x in f.read_text().splitlines() if x.strip()]


def launch(root, p, result):
    prefix = p["id"][-6:]
    make(root, p, identity(), p["host"], prefix, p.get("plain_local", False))
    validate_cli(root, p)
    a = Side("A", root / "A", p, prefix)
    b = Side("B", root / "B", p, prefix)
    for x in [a, b]:
        save(x.work / "point.json", p)
    try:
        if p["path"] == "tun":
            a.ns = a.owner()
            a.ip("link", "set", "lo", "up")
            name = "hl" + prefix
            b.ip("link", "add", name, "type", "veth", "peer", "name", "priv0", "netns", a.ns[2])
            b.mark_link(name)
            b.ip("addr", "add", p["host"] + "/30", "dev", name)
            b.ip("link", "set", name, "up")
            a.ip("addr", "add", "198.19.205.1/30", "dev", "priv0")
            a.ip("link", "set", "priv0", "up")
        b.start_server()
        a.start_client()
        for s in (a, b):
            snapshot(s, "before")
        p["start"] = time.time_ns() + 90_000_000
        save(a.work / "point.json", p)
        proc = a.data()
        a.wait_for(lambda: proc.poll() is not None, 5)
        b.watch_children()
        aevents = events(a.out / "generator.jsonl")
        bevents = events(b.out / "target.jsonl")
        require(
            proc.returncode == 0
            and len(aevents) == 2 * p["n"] + 1
            and len(aevents) == len(bevents),
            "incomplete smoke, client: "
            + str([x.get("error", "ok") for x in aevents])
            + ", target events: "
            + str(len(bevents)),
        )
        require(
            all(
                e.get("error") is None and e["tls"] == 772 and e["marker"] == p["id"]
                for e in aevents + bevents
            ),
            "TLS or marker",
        )
        for e in aevents:
            if e["kind"] == "flow":
                other = next(
                    x
                    for x in bevents
                    if x["kind"] == "flow" and x["id"] == e["id"] and e["dir"] == x["dir"]
                )
                require(
                    e["bytes"] == other["bytes"] == 65536 and e["hash"] == other["hash"],
                    "payload mismatch",
                )
        if not p["plain_local"]:
            require(all(e["peer"] == VETH for e in bevents), "target bypass")
        for s in (a, b):
            snapshot(s, "steady")
        b.end("server")
        j = a.data("negative", "negative")
        a.wait_for(lambda: j.poll() is not None, 4)
        require(
            j.returncode == 0 and len(events(b.out / "target.jsonl")) == len(bevents),
            "negative control failed",
        )
        b.watch_children()
        for s in (a, b):
            snapshot(s, "after")
        print(
            p["proto"],
            p["server"],
            p["path"],
            "GET PUT probe TLS1.3 OK, bypass blocked",
            flush=True,
        )
    finally:
        try:
            a.cleanup()
        finally:
            b.cleanup()
        for x in [a, b]:
            shutil.copytree(x.out, result / x.role)
            print(x.role, x.results.get("logs"), flush=True)
        a.cleanup()
        b.cleanup()
    save(result / "point.json", p)


if __name__ == "__main__":
    proto, name, path, folder = sys.argv[1:]
    p = mini(proto, name, path)
    out = Path(folder)
    out.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory() as work:
        launch(Path(work), p, out)
