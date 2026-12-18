"""Automatic routing, protected Direct egress, isolated resolved, reload and rollback.
Run with: sudo unshare --net --mount --propagation private python3 tests/linux_policy.py CORE SING_BOX
"""
import argparse
import contextlib
import copy
import json
import os
import re
from pathlib import Path
import shutil
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

from linux_tun import run, wait_for


def command(*args, **kwargs):
    return sp.run(args, check=True, text=True, capture_output=True, timeout=15, **kwargs).stdout


def snapshot():
    return [json.loads(command("ip", "-j", family, "rule")) for family in ("-4", "-6")]


def test(native, peer, file_caps):
    for ns in ("net", "mnt"):
        if os.readlink(f"/proc/self/ns/{ns}") == os.readlink(f"/proc/1/ns/{ns}"):
            raise RuntimeError(f"requires a private {ns} namespace")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("requires a fresh network namespace")
    # Keep D-Bus, resolver sockets and runtime files separate from the host.
    command("mount", "--make-rprivate", "/")
    command("mount", "-t", "tmpfs", "tmpfs", "/run")
    # The host can have global DNS= and Domains=~. drop-ins for its live VPN.
    # This resolver must see only the synthetic links in this mount namespace.
    command("mount", "-t", "tmpfs", "tmpfs", "/etc/systemd")
    Path("/etc/systemd/resolved.conf").write_text("[Resolve]\nDNS=\nDomains=\nFallbackDNS=\nLLMNR=no\nMulticastDNS=no\n")
    Path("/run/dbus").mkdir()
    Path("/run/systemd").mkdir()
    runner = []
    if file_caps:
        # Match the installer's mode: file capabilities on the isolated CLI,
        # no capabilities on its caller, and explicit resolver authorization.
        copied = Path("/run/test-hopium-core")
        shutil.copyfile(native, copied)
        copied.chmod(0o755)
        command("setcap", "cap_net_admin,cap_net_raw=ep", copied)
        command("mount", "-t", "tmpfs", "tmpfs", "/etc/polkit-1")
        rules = Path("/etc/polkit-1/rules.d")
        rules.mkdir()
        (rules / "01-hopium-core-lab.rules").write_text("""
polkit.addRule(function(action, subject) {
    if (subject.user == "nobody" && [
        "org.freedesktop.resolve1.set-dns-servers",
        "org.freedesktop.resolve1.set-domains",
        "org.freedesktop.resolve1.set-default-route",
        "org.freedesktop.resolve1.revert"
    ].indexOf(action.id) >= 0) return polkit.Result.YES;
});
""")
        runner = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--ambient-caps=-all"]
        native = copied
    command("ip", "link", "set", "lo", "up")
    with contextlib.ExitStack() as stack:
        def process(*args):
            p = sp.Popen(args, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            def stop():
                p.terminate()
                p.wait(timeout=8)
            stack.callback(stop)
            return p
        process("dbus-daemon", "--system", "--nofork", "--nopidfile")
        wait_for(lambda: Path("/run/dbus/system_bus_socket").exists())
        if file_caps:
            process("/usr/lib/polkit-1/polkitd", "--no-debug")
        process("/usr/lib/systemd/systemd-resolved")
        def resolver_ready():
            return sp.run(["busctl", "--system", "status", "org.freedesktop.resolve1"],
                          stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0
        wait_for(resolver_ready)
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        work.chmod(0o755)
        # Only the test's private mount namespace sees this hosts entry.
        hosts = work / "hosts"
        hosts.write_text(Path("/etc/hosts").read_text() + "\n192.0.2.78 inhosts.example.test\n")
        command("mount", "--bind", str(hosts), "/etc/hosts")
        child = process("unshare", "--net", "sleep", "180")
        wait_for(lambda: os.readlink(f"/proc/{child.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        remote = ["nsenter", "-n", "-t", str(child.pid)]
        command("ip", "link", "add", "underlay", "type", "veth", "peer", "name", "origin", "netns", str(child.pid))
        command("ip", "addr", "add", "203.0.113.1/30", "dev", "underlay")
        command("ip", "link", "set", "underlay", "up")
        command(*remote,"ip","link","set","lo","up")
        command(*remote,"ip","addr","add","203.0.113.2/30","dev","origin")
        command(*remote,"ip","link","set","origin","up")
        command(*remote,"ip","addr","add","198.51.100.40/32","dev","lo")
        command("ip","route","add","198.51.100.0/24","via","203.0.113.2")
        command("ip","-6","route","add","2001:db8:20::/64","dev","underlay")
        command("ip","-6","route","get","2001:db8:20::3")
        (work/"payload").write_text("protected-direct")
        process(*remote,sys.executable,"-m","http.server","19080","--bind","198.51.100.40","--directory",str(work))
        process(*remote, sys.executable, "-c", """
import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)
with socketserver.ThreadingTCPServer(("198.51.100.40", 19082), Echo) as server:
    server.serve_forever()
""")
        curl=["curl","--noproxy","*","-fsS","--max-time","3","http://198.51.100.40:19080/payload"]
        wait_for(lambda: sp.run(curl,capture_output=True).stdout==b"protected-direct")
        fixture={"inbounds":[{"type":"direct","tag":"queries","listen":"127.0.0.1","listen_port":19553}],
                 "route":{"rules":[{"inbound":"queries","action":"hijack-dns"}]},
                 "dns":{"servers":[{"type":"local","tag":"unused"}],"rules":[{"domain":"policy.example.test","action":"predefined",
                     "answer":["policy.example.test. 1 IN A 192.0.2.77"]}]}}
        stack.enter_context(run(peer,work,"dns-peer",fixture))
        ns_procs=[]
        for suffix in (53,54):
            upstream=f"203.0.113.{suffix}"
            command(*remote,"ip","addr","add",upstream+"/32","dev","lo")
            command("ip","route","add",upstream+"/32","via","203.0.113.2")
            cfg={"log":{"disabled":True},"inbounds":[{"type":"direct","tag":"queries","listen":upstream,"listen_port":53}],
                 "route":{"rules":[{"inbound":"queries","action":"hijack-dns"}]},
                 "dns":{"servers":[{"type":"local","tag":"unused"}],"rules":[{"domain":"physical.example.test","action":"predefined",
                     "answer":[f"physical.example.test. 1 IN A 192.0.2.{suffix}"]}]}}
            cfg["dns"]["rules"].append({"domain":"host.split.example.test","action":"predefined",
                                        "answer":[f"host.split.example.test. 1 IN A 192.0.2.{suffix}"]})
            flip = {"domain": "flip.example.test", "action": "predefined"}
            if suffix == 53:
                flip.update(rcode="NXDOMAIN", ns=["example.test. 300 IN SOA ns.example.test. admin.example.test. 1 300 60 3600 300"])
            else:
                flip["answer"] = ["flip.example.test. 300 IN A 192.0.2.54"]
            cfg["dns"]["rules"].extend([flip, {"domain": "inhosts.example.test", "action": "predefined", "query_type": "TXT",
                                             "answer": ['inhosts.example.test. 60 IN TXT "physical-text"']}])
            fname=work/f"dns{suffix}.json";fname.write_text(json.dumps(cfg))
            ns_procs.append(process(*remote,str(peer),"run","-c",str(fname)))
        command("resolvectl","dns","underlay","203.0.113.53")
        command("resolvectl","default-route","underlay","yes")
        # Both remote namespaces own the same DNS IPv4. The plain host route
        # prefers underlay; the DNS domain on scope0 requires the other server.
        scoped = process("unshare", "--net", "sleep", "180")
        wait_for(lambda: os.readlink(f"/proc/{scoped.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        link_peer = ["nsenter", "-n", "-t", str(scoped.pid)]
        command("ip", "link", "add", "scope0", "type", "veth", "peer", "name", "scopepeer", "netns", str(scoped.pid))
        command("ip", "link", "set", "scope0", "up")
        command(*link_peer, "ip", "link", "set", "lo", "up")
        command(*link_peer, "ip", "link", "set", "scopepeer", "up")
        command("ip", "addr", "add", "192.0.2.81/30", "dev", "scope0")
        command(*link_peer, "ip", "addr", "add", "192.0.2.82/30", "dev", "scopepeer")
        command(*link_peer, "ip", "addr", "add", "203.0.113.53/32", "dev", "lo")
        command("ip", "route", "add", "203.0.113.53/32", "via", "192.0.2.82", "dev", "scope0", "metric", "500")
        assert json.loads(command("ip", "-j", "route", "get", "203.0.113.53"))[0]["dev"] == "underlay"
        command("ip", "-6", "addr", "add", "fe80::81/64", "dev", "scope0", "nodad")
        command(*link_peer, "ip", "-6", "addr", "add", "fe80::53/64", "dev", "scopepeer", "nodad")
        scoped_dns = {
            "log": {"disabled": True},
            "inbounds": [{"type": "direct", "tag": tag, "listen": addr, "listen_port": 53}
                         for tag, addr in [("v4", "203.0.113.53"), ("v6", "fe80::53%scopepeer")]],
            "route": {"rules": [{"inbound": ["v4", "v6"], "action": "hijack-dns"}]},
            "dns": {"servers": [{"type": "local"}], "rules": [{"domain": "host.split.example.test", "action": "predefined",
                      "answer": ["host.split.example.test. 300 IN A 192.0.2.88"]}]},
        }
        scoped_file = work / "scoped.json"
        scoped_file.write_text(json.dumps(scoped_dns))
        process(*link_peer, str(peer), "run", "-c", str(scoped_file))
        command("resolvectl", "dns", "scope0", "203.0.113.53")
        command("resolvectl", "domain", "scope0", "~split.example.test")
        command("resolvectl", "default-route", "scope0", "no")
        before=snapshot()
        original_dns=command("resolvectl","dns")
        config={"inbounds":[{"type":"tun","tag":"capture","interface_name":"managed0","mtu":1400,"address":"192.0.2.1/30","auto_route":True,
                              "auto_redirect":True,"strict_route":True,"route_address":"198.51.100.0/24","route_exclude_address":"198.51.100.99/32",
                              "iproute2_table_index":21022,"iproute2_rule_index":9100}],
                "outbounds":[{"type":"direct","tag":"direct"}],
                "dns":{"servers":[{"type":"udp","tag":"local-fixture","server":"127.0.0.1","server_port":19553},{"type":"local","tag":"physical"}],
                       "rules":[{"domain":["physical.example.test","host.split.example.test","flip.example.test","inhosts.example.test"],"server":"physical"}],"strategy":"ipv4_only"}}
        def verify():
            assert json.loads(command("ip","-j","route","get","198.51.100.40"))[0]["dev"]=="managed0"
            assert json.loads(command("ip","-j","route","get","198.51.100.99"))[0]["dev"]=="underlay"
            assert sp.run(["ip","-6","route","get","2001:db8:20::3"],capture_output=True).returncode!=0
            assert command(*curl)=="protected-direct"
            assert "192.0.2.77" in command("resolvectl","-4","query","policy.example.test")
            rules=json.loads(command("nft","-j","list","table","inet","hopium_tun_"+str(socket.if_nametoindex("managed0"))))["nftables"]
            assert any(expr.get("counter",{}).get("packets",0)>0 for r in rules for expr in r.get("rule",{}).get("expr",[]))
        @contextlib.contextmanager
        def core(config):
            path = work / "managed.json"
            path.write_text(json.dumps(config))
            log = work / "core.log"
            with log.open("w") as stream, sp.Popen(
                [*runner, native, "--disable-color", "run", "-c", path], stdout=stream, stderr=stream
            ) as proc:
                try:
                    yield proc, path
                except Exception:
                    print(log.read_text(), file=sys.stderr)
                    raise
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                    proc.wait(timeout=8)
        core_log = work / "core.log"

        def uplink(ip):
            return json.loads(command("ip", "-j", "route", "get", ip))[0]["dev"]

        def link():
            return json.loads(command("ip", "-j", "link", "show", "managed0"))[0]

        # Check both what the OS was told to use and where packets actually go.
        # Leave automatic routes disabled so the on-link TUN prefix alone has
        # to carry both UDP and TCP DNS queries.
        for prefix, dns_peer in [
            ("192.0.2.1/30", "192.0.2.2"),
            ("192.0.2.2/30", "192.0.2.1"),
            ("192.0.2.0/31", "192.0.2.1"),
            ("192.0.2.1/31", "192.0.2.0"),
            ("2001:db8:40::2/126", "2001:db8:40::3"),
            ("2001:db8:40::1/127", "2001:db8:40::"),
        ]:
            tun = {"type": "tun", "interface_name": "managed0", "address": prefix,
                   "dns_mode": "hijack", "auto_route": False}
            with core({"inbounds": [tun], "dns": config["dns"]}):
                wait_for(lambda: any(line.partition("(managed0):")[2].strip()
                                     for line in command("resolvectl", "dns").splitlines()))
                actual = command("resolvectl", "dns", "managed0").split()[-1]
                assert actual == dns_peer, (prefix, dns_peer, actual)
                wait_for(lambda: "tentative" not in command("ip", "addr", "show", "dev", "managed0"))
                assert uplink(dns_peer) == "managed0"
                for transport in ("+notcp", "+tcp"):
                    answer = command("dig", "+tries=1", "+time=3", "+noedns", transport,
                                     "@" + dns_peer, "policy.example.test", "A", "+short")
                    assert answer.strip() == "192.0.2.77", (prefix, dns_peer, transport, answer)
            wait_for(lambda: command("resolvectl", "dns") == original_dns)
            assert snapshot() == before
            print(f"TUN {prefix} auto DNS {dns_peer} UDP and TCP passed")

        for crash in (False, True):
            with core(config) as (proc, path):
                wait_for(lambda:"managed0" in {n for _,n in socket.if_nameindex()} and
                         "hopium_tun_" in command("nft","list","tables"))
                verify()
                # Bypass the outer resolved cache and send identical questions
                # to the engine on both sides of the physical DNS change.
                dig = ["dig", "+tries=1", "+time=3", "+noedns", "@192.0.2.2"]
                assert "192.0.2.78" in command(*dig, "inhosts.example.test", "A", "+short")
                assert '"physical-text"' in command(*dig, "inhosts.example.test", "TXT", "+short")
                negative = command(*dig, "flip.example.test", "A", "+noall", "+comments", "+authority")
                assert "status: NXDOMAIN" in negative and re.search(r"example\.test\.\s+0\s+IN\s+SOA", negative), negative
                command("resolvectl", "dns", "underlay", "203.0.113.54")
                assert command(*dig, "flip.example.test", "A", "+short").strip() == "192.0.2.54"
                for suffix in (53,54,53):
                    command("resolvectl","dns","underlay",f"203.0.113.{suffix}")
                    command("resolvectl","flush-caches")
                    assert f"192.0.2.{suffix}" in command("resolvectl","-4","query","physical.example.test")
                    # Force the outer query onto TUN; the core must pick the longer physical DNS scope.
                    assert "192.0.2.88" in command("resolvectl","-4","-i","managed0","query","host.split.example.test")
                command("resolvectl", "dns", "scope0", "fe80::53")
                assert command(*dig, "host.split.example.test", "A", "+short").strip() == "192.0.2.88"
                command("resolvectl", "dns", "scope0", "203.0.113.53")
                index=socket.if_nametoindex("managed0")
                path.write_text(json.dumps({**config,"route":{"rules":[{"port":1,"action":"reject"}]}}))
                proc.send_signal(signal.SIGHUP)
                time.sleep(.15)
                assert socket.if_nametoindex("managed0")==index
                verify()
                table = f"hopium_tun_{index}"
                with socket.create_connection(("198.51.100.40", 19082), timeout=3) as live:
                    def exchange(s, seq):
                        data = bytes([seq]) * 32769
                        s.sendall(data)
                        chunks = bytearray()
                        while len(chunks) < len(data):
                            chunk = s.recv(len(data) - len(chunks))
                            assert chunk, "existing TCP flow closed"
                            chunks.extend(chunk)
                        assert chunks == data
                    exchange(live, 1)
                    next_config = copy.deepcopy(config)
                    next_in = next_config["inbounds"][0]
                    next_in.update(mtu=1500, auto_redirect=False, route_exclude_address="198.51.100.98/32")
                    path.write_text(json.dumps(next_config))
                    proc.send_signal(signal.SIGHUP)
                    def redirect_enabled():
                        return "elements = { tcp }" in command(
                            "nft", "list", "set", "inet", table, "redirect_protocols"
                        )
                    wait_for(lambda: link()["mtu"] == 1500 and uplink("198.51.100.98") == "underlay"
                             and not redirect_enabled())
                    assert uplink("198.51.100.99") == "managed0" and link()["ifindex"] == index
                    exchange(live, 2)
                    with socket.create_connection(("198.51.100.40", 19082), timeout=3) as in_tun:
                        exchange(in_tun, 3)
                        # Force the last step (nft enable) to fail after the route
                        # delta and MTU changes, without disrupting conntrack.
                        command("nft", "create", "element", "inet", table, "redirect_protocols", "{ tcp }")
                        failed = core_log.read_text().count("reload failed")
                        path.write_text(json.dumps(config))
                        proc.send_signal(signal.SIGHUP)
                        wait_for(lambda: core_log.read_text().count("reload failed") > failed)
                        assert redirect_enabled()
                        assert link()["mtu"] == 1500 and uplink("198.51.100.98") == "underlay"
                        assert uplink("198.51.100.99") == "managed0" and link()["ifindex"] == index
                        exchange(live, 4)
                        command("nft", "delete", "element", "inet", table, "redirect_protocols", "{ tcp }")
                        proc.send_signal(signal.SIGHUP)
                        wait_for(lambda: link()["mtu"] == 1400 and uplink("198.51.100.99") == "underlay"
                                 and redirect_enabled())
                        assert uplink("198.51.100.98") == "managed0" and link()["ifindex"] == index
                        exchange(live, 5)
                        exchange(in_tun, 6)
                verify()
                if crash:proc.kill()
            wait_for(lambda:snapshot()==before and "hopium_tun_" not in command("nft","list","tables"))
            wait_for(lambda:command("resolvectl","dns")==original_dns)
            assert {n for _,n in socket.if_nameindex()}=={"lo","underlay","scope0"}
            command("ip","-6","route","get","2001:db8:20::3")
        # A foreign rule at the requested priority must survive a failed start.
        command("ip","rule","add","pref","9100","to","192.0.2.190","lookup","main")
        conflict=snapshot()
        path=work/"conflict.json";path.write_text(json.dumps(config))
        p=sp.run([*runner,native,"--disable-color","run","-c",path],capture_output=True,timeout=10)
        assert p.returncode!=0 and snapshot()==conflict
        assert {n for _,n in socket.if_nameindex()}=={"lo","underlay","scope0"}
        if file_caps:
            p = sp.run(["unshare", "--net", *runner, native, "--disable-color", "run", "-c", path],
                       text=True, capture_output=True, timeout=10)
            assert p.returncode != 0 and "systemd-resolved belongs to a different network namespace" in p.stderr, p.stderr
            assert command("resolvectl", "dns") == original_dns
        print(f"Linux native policy ({'file caps' if file_caps else 'root'}): managed DNS, "
              "nft toggle, route exclusions, live MTU 1400/1500 and TCP, SIGTERM/SIGKILL and conflict rollback passed")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("native",type=Path);p.add_argument("sing_box",type=Path)
    p.add_argument("--file-caps",action="store_true")
    a=p.parse_args();test(a.native.resolve(),a.sing_box.resolve(),a.file_caps)
