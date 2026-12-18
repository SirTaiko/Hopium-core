"""Exercise live cached addresses across sing-box -> native -> native rotation -> sing-box."""
import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

from process_route import core as unix_core, free_port, inbound, receive


@contextlib.contextmanager
def core(binary, directory, name, config):
    if os.name != "nt":
        with unix_core(binary, directory, name, config) as port:
            yield port
        return
    from windows_tun import process
    port = config["inbounds"][0]["listen_port"]
    with process(binary, config, name, directory, control=0) as child:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise RuntimeError("reference or native process exited during startup")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                time.sleep(.025)
        else:
            raise TimeoutError("listener not ready")
        yield port


def verify_acl(directory):
    if os.name != "nt":
        assert directory.stat().st_mode & 0o777 == 0o700
        assert all((directory / f).stat().st_mode & 0o777 == 0o600 for f in ("native.json", "rollback.json"))
        return
    # Independently inspect both the protected directory and its inherited file ACLs.
    check = r"""
$ErrorActionPreference='Stop'
$me=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($name in @('', 'native.json', 'rollback.json')) {
    $p=$env:HOPIUM_TEST_ACL_DIR
    if ($name) { $p=Join-Path $p $name }
    $acl=Get-Acl -LiteralPath $p
    if (-not $name -and (-not $acl.AreAccessRulesProtected)) {throw 'unprotected directory DACL'}
    $rules=$acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])
    if (-not $rules.Count) { throw 'missing access rules' }
    $owners=@($rules | ForEach-Object {$_.IdentityReference.Value})
    if (($owners -notcontains $me) -or ($owners -notcontains 'S-1-5-18')) { throw 'missing owner/SYSTEM access' }
    foreach ($r in $rules) {
        if (($r.IdentityReference.Value -notin @($me,'S-1-5-18')) -or ($r.AccessControlType -ne 'Allow')) {throw 'unexpected access rule'}
    }
}
"""
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", check],
                   env={**os.environ, "HOPIUM_TEST_ACL_DIR": str(directory)}, check=True, timeout=20)


def start(server, stack):
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
    thread.start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return server.server_address[1]


class Sink(socketserver.StreamRequestHandler):
    def handle(self):
        c = self.connection
        c.settimeout(4)
        greeting = receive(c, 2)
        assert greeting[0] == 5
        receive(c, greeting[1])
        c.sendall(b"\x05\x00")
        req = receive(c, 4)
        if req[3] == 3:
            target = receive(c, receive(c, 1)[0]).decode()
        else:
            target = str(ipaddress.ip_address(receive(c, 4 if req[3] == 1 else 16)))
        receive(c, 2)
        c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        if receive(c, 1) == b"?":
            c.sendall(target.encode() + b"\n")


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        # All fixture queries are A questions with one label sequence.
        pos = 12
        while data[pos]:
            pos += 1 + data[pos]
        question = data[12:pos + 5]
        reply = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question
        reply += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("192.0.2.42")
        sock.sendto(reply, self.client_address)


def connect(proxy, target, port):
    s = socket.create_connection(("127.0.0.1", proxy), timeout=3)
    try:
        s.sendall(b"\x05\x01\x00")
        assert receive(s, 2) == b"\x05\x00"
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            raw = target.encode("ascii")
            address_wire = b"\x03" + bytes([len(raw)]) + raw
        else:
            address_wire = bytes([1 if address.version == 4 else 4]) + address.packed
        s.sendall(b"\x05\x01\x00" + address_wire + struct.pack("!H", port))
        status = receive(s, 4)
        if status[1]:
            raise ConnectionRefusedError("fixture request rejected")
        receive(s, (4 if status[3] == 1 else 16) + 2)
        return s
    except BaseException:
        s.close()
        raise


def target_seen(proxy, ip):
    with connect(proxy, ip, 7777) as c:
        c.sendall(b"?")
        result = c.makefile("rb").readline(256).decode().strip()
        if not result:
            raise EOFError("destination not reached")
        return result


def denied(proxy, ip):
    try:
        target_seen(proxy, ip)
    except (OSError, EOFError):
        return
    raise AssertionError("stale FakeIP reached an outbound")


def query(proxy, name, rcode=0):
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    packet = struct.pack("!6H", 123, 0x100, 1, 0, 0, 0) + qname + struct.pack("!2H", 1, 1)
    with connect(proxy, "192.0.2.53", 53) as c:
        c.sendall(struct.pack("!H", len(packet)) + packet)
        size = struct.unpack("!H", receive(c, 2))[0]
        reply = receive(c, size)
    fields = struct.unpack("!6H", reply[:12])
    assert fields[0] == 123 and (fields[1] & 15) == rcode, fields
    if rcode == 0:
        assert fields[3] == 1 and fields[5] == 0
        return str(ipaddress.ip_address(reply[-4:]))
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--sing-box", type=Path, required=True)
    args = parser.parse_args()
    native, reference = args.core.resolve(), args.sing_box.resolve()
    tool = Path(__file__).resolve().parents[1] / "tools/fakeip_transition.py"
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        dns = start(socketserver.UDPServer(("127.0.0.1", 0), Dns), stack)
        endpoint = start(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Sink), stack)
        bolt = root / "sing-cache.db"
        old = {"log": {"disabled": True}, "inbounds": [inbound(free_port())],
               "experimental": {"cache_file": {"enabled": True, "store_fakeip": True, "path": str(bolt)}},
               "outbounds": [{"type": "socks", "tag": "sink", "network": "tcp", "server": "127.0.0.1", "server_port": endpoint}],
               "dns": {"servers": [{"type": "udp", "tag": "real", "server": "127.0.0.1", "server_port": dns},
                                    {"type": "fakeip", "tag": "synthetic", "inet4_range": "198.18.0.0/30"}],
                       "rules": [{"query_type": "A", "server": "synthetic"}], "final": "real", "strategy": "ipv4_only"},
               "route": {"rules": [{"port": 53, "action": "hijack-dns"}], "final": "sink"}}
        source = root / "legacy.json"
        source.write_text(json.dumps(old))
        checksum = lambda p: hashlib.sha256(p.read_bytes()).digest()
        source_sum = checksum(source)
        with core(reference, root, "legacy-run", old) as proxy:
            first = query(proxy, "old-a.test")
            assert first == "198.18.0.2"
            assert query(proxy, "old-b.test") == first  # Actual ring reuse inside the /30.
            live = subprocess.run([sys.executable, tool, "--legacy", source, "--native", source, "--pool", "198.18.0.4/30",
                                   "--output-dir", root / "live"], capture_output=True, timeout=5)
            assert live.returncode and b"stopped legacy cache" in live.stderr and not (root / "live").exists()
        assert len(bolt.read_bytes()) > 4096 and struct.unpack_from("<I", bolt.read_bytes(), 16)[0] == 0xED0CDAED
        bolt_sum = checksum(bolt)
        # Reusing a legacy cache with no declared history must fail before listening.
        result = subprocess.run([native, "run", "-c", source], capture_output=True, timeout=4)
        assert result.returncode and not Path(str(bolt) + ".hopium-fakeip.sqlite3").exists()

        # A stale config file can name a different range than the saved bbolt.
        # The actual recorded pool must still be rejected as a new authority.
        stale = json.loads(source.read_text())
        stale["dns"]["servers"][1]["inet4_range"] = "198.19.0.0/30"
        mismatched = root / "stale.json"
        mismatched.write_text(json.dumps(stale))
        failed = subprocess.run([sys.executable, tool, "--legacy", mismatched, "--native", source,
                                 "--pool", "198.18.0.0/30", "--output-dir", root / "unsafe"], capture_output=True)
        assert failed.returncode and not (root / "unsafe").exists()
        def prepare(directory, pool, reserve=None):
            subprocess.run([sys.executable, tool, "--legacy", source, "--native", source, "--pool", pool,
                            "--workdir", root, "--output-dir", directory] + (["--reserve-pool", reserve] if reserve else []), check=True, stdout=subprocess.DEVNULL)
            verify_acl(directory)
            n = json.loads((directory / "native.json").read_bytes())
            r = json.loads((directory / "rollback.json").read_bytes())
            for binary, file in [(native, "native.json"), (reference, "rollback.json")]:
                subprocess.run([binary, "check", "-c", directory / file], check=True, stdout=subprocess.DEVNULL)
            return n, r

        n1, _ = prepare(root / "first", "198.18.0.4/30", "198.18.0.8/30")
        for _ in range(2):
            with core(native, root, "native-run", n1) as proxy:
                current = query(proxy, "native-a.test")
                assert current == "198.18.0.6" and target_seen(proxy, current) == "native-a.test"
                spill = query(proxy, "spill.test")
                assert spill == "198.18.0.10" and target_seen(proxy, spill) == "spill.test"
                query(proxy, "refused.test", rcode=2)
                assert query(proxy, "native-a.test") == current
                denied(proxy, first)
                denied(proxy, "::ffff:" + first)
        n2, rollback = prepare(root / "second", "198.18.0.12/30")
        with core(native, root, "rotation", n2) as proxy:
            later = query(proxy, "native-b.test")
            assert later == "198.18.0.14" and target_seen(proxy, later) == "native-b.test"
            assert target_seen(proxy, current) == "native-a.test"
            assert target_seen(proxy, spill) == "spill.test"
            denied(proxy, first)
        with core(reference, root, "rollback-run", rollback) as proxy:
            for cached in (first, current, spill, later):
                denied(proxy, cached)
                denied(proxy, "::ffff:" + cached)
            actual = query(proxy, "native-a.test")
            assert actual == "192.0.2.42" and target_seen(proxy, actual) == actual
        assert checksum(bolt) == bolt_sum and checksum(source) == source_sum
    print("reference bbolt wrap, migration, exhaustion, restart, rotation and rollback passed")


if __name__ == "__main__":
    main()
