"""Verify a real Wintun adapter, one temporary test route, and teardown on Windows.

Run as Administrator with a trusted wintun.dll next to the native executable.
Requires Python 3.11+ and the Windows NetTCPIP / DnsClient PowerShell modules.
"""
import argparse
import contextlib
import ctypes
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid


DEST = "198.51.100.40"
TUN_IP = "192.0.2.1"
DEST6 = "2001:db8:40::40"
TUN_IP6 = "2001:db8:23::1"


def powershell(command):
    prelude = "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
    return subprocess.check_output(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", prelude + command],
        encoding="utf-8", timeout=45,
    ).strip()


def snapshot():
    return json.loads(powershell(r"""
$routes = @(Get-NetRoute -PolicyStore ActiveStore | ForEach-Object {
  '{0}|{1}|{2}|{3}|{4}' -f $_.AddressFamily,$_.InterfaceIndex,$_.DestinationPrefix,$_.NextHop,$_.RouteMetric
} | Sort-Object)
$dns = @(Get-DnsClientServerAddress | ForEach-Object {
  '{0}|{1}|{2}' -f $_.InterfaceIndex,$_.AddressFamily,($_.ServerAddresses -join ',')
} | Sort-Object)
$adapters = @(Get-NetAdapter -IncludeHidden | ForEach-Object {
  '{0}|{1}' -f $_.ifIndex,$_.InterfaceGuid
} | Sort-Object)
@{routes=$routes;dns=$dns;adapters=$adapters} | ConvertTo-Json -Compress
"""))


def send_control(pid, event):
    # This helper attaches to the child's private console. Its ignored Ctrl+C
    # handler is process-local; the core receives a normal console event.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.FreeConsole()
    if not kernel.AttachConsole(pid):
        raise ctypes.WinError(ctypes.get_last_error())
    from ctypes import wintypes
    handler_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
    # SetConsoleCtrlHandler(NULL, TRUE) covers Ctrl+C only; Ctrl+Break
    # requires a real handler in the process generating the broadcast.
    ignore = handler_type(lambda signal: signal in (0, 1))
    if not kernel.SetConsoleCtrlHandler(ignore, True) or not kernel.GenerateConsoleCtrlEvent(event, 0):
        raise ctypes.WinError(ctypes.get_last_error())
    time.sleep(.15)
    kernel.FreeConsole()


@contextlib.contextmanager
def process(binary, config, name, directory, control=0):
    # OpenSSH can start a process tree with Ctrl+C ignored. The flag is
    # inheritable even across CREATE_NEW_CONSOLE. Reset it before spawning.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    if not kernel.SetConsoleCtrlHandler(None, False):
        if not kernel.AllocConsole() or not kernel.SetConsoleCtrlHandler(None, False):
            raise ctypes.WinError(ctypes.get_last_error())
    path = directory / (name + ".json")
    path.write_text(json.dumps(config), encoding="utf-8")
    with (directory / (name + ".log")).open("wb") as log:
        proc = subprocess.Popen(
            [binary, "run", "-c", path], stdout=log, stderr=log,
            creationflags=subprocess.CREATE_NEW_CONSOLE,
        )
        try:
            yield proc
        finally:
            already_exited = proc.poll() is not None
            try:
                if not already_exited:
                    if control == -1:
                        proc.kill()  # Exercise cleanup after abrupt process termination.
                    else:
                        subprocess.run([sys.executable, __file__, "--signal", str(proc.pid), str(control)], check=True)
                    proc.wait(20)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            if already_exited or (proc.returncode != 0 and control != -1):
                raise RuntimeError(f"{name} exited with status {proc.returncode} (expected orderly stop)")


def echo(sock, udp):
    while True:
        try:
            if udp:
                data, peer = sock.recvfrom(65535)
                sock.sendto(data, peer)
            else:
                conn, _ = sock.accept()
                with conn:
                    while data := conn.recv(65535):
                        conn.sendall(data)
        except OSError:
            return


def wait_ready(predicate, proc=None, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if proc and proc.poll() is not None:
            raise RuntimeError(f"peer exited during setup with {proc.returncode}")
        value = predicate()
        if value:
            return value
        time.sleep(.15)
    raise RuntimeError("expected Windows network state did not appear before timeout")


def tun_index():
    return powershell(f"(Get-NetIPAddress -IPAddress '{TUN_IP}' -ErrorAction SilentlyContinue).InterfaceIndex")


def helper_rules():
    return powershell("(Get-NetFirewallRule -PolicyStore ActiveStore -Group 'Hopium-core Wintun internal TCP' -ErrorAction SilentlyContinue).Name | Sort-Object")


def curl_baseline(pid, root, samples):
    # curl supplies byte counts and timings. PowerShell supplies counters from
    # the OS; the origin is the unmodified Python standard HTTP file server.
    files = root / "files"
    files.mkdir()
    size = 16 * 1024 * 1024
    (files / "payload.bin").write_bytes(b"\0" * size)
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    with subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1",
                           "--directory", str(files)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as http:
        def ready():
            with socket.socket() as sock:
                sock.settimeout(.2)
                return sock.connect_ex(("127.0.0.1", port)) == 0
        def counters():
            # Account separately for the data plane and any resident OS helper.
            result = powershell(f"""
$p = Get-Process -Id {pid}
$first = @(Get-CimInstance Win32_Process -Filter 'ParentProcessId={pid}' |
    Where-Object Name -in 'cmd.exe','powershell.exe')
$children = @(foreach ($proc in $first) {{
    Get-Process -Id $proc.ProcessId
    Get-CimInstance Win32_Process -Filter ("ParentProcessId=" + $proc.ProcessId) |
        Where-Object Name -eq powershell.exe | ForEach-Object {{Get-Process -Id $_.ProcessId}}
}})
@{{cpu=$p.TotalProcessorTime.TotalSeconds;rss=$p.WorkingSet64;peak=$p.PeakWorkingSet64;
  helpers=$children.Count;helperrss=($children | Measure-Object WorkingSet64 -Sum).Sum}} | ConvertTo-Json -Compress
""")
            return json.loads(result)
        def download():
            values = subprocess.check_output(
                ["curl.exe", "--noproxy", "*", "--silent", "--show-error", "--fail", "--max-time", "40",
                 "-o", "NUL", "-w", "%{size_download} %{time_starttransfer} %{time_total}",
                 f"http://{DEST}:{port}/payload.bin"], text=True).split()
            assert int(values[0]) == size
            seconds = float(values[2])
            return dict(bytes=size, ttfb_ms=round(1000*float(values[1]),2), seconds=seconds,
                        mib_s=round(size/1024**2/seconds,2))
        try:
            wait_ready(ready, http)
            download()
            before = counters()
            runs = [download() for _ in range(samples)]
            after = counters()
            print(json.dumps({"curl": runs, "native_cpu_seconds": round(after["cpu"]-before["cpu"],3),
                              "native_rss_mib":round(after["rss"]/1024**2,2),
                              "native_peak_rss_mib":round(after["peak"]/1024**2,2),
                              "helper_count":after["helpers"],
                              "helper_rss_mib":round((after["helperrss"] or 0)/1024**2,2)}),flush=True)
        finally:
            http.terminate()


def fail_after_tun_start(native, config, directory, baseline, rules):
    # A busy non-TUN port fails only after the preceding TUN, firewall and
    # DNS resources have been prepared. Check rollback of that whole prefix.
    with socket.socket() as busy:
        busy.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        candidate = dict(config)
        candidate["inbounds"] = config["inbounds"] + [
            {"type": "socks", "tag": "busy", "listen": "127.0.0.1", "listen_port": busy.getsockname()[1]}]
        path = directory / "rollback.json"
        path.write_text(json.dumps(candidate), encoding="utf-8")
        subprocess.run([native, "check", "-c", path], check=True, stdout=subprocess.DEVNULL)
        result = subprocess.run([native, "run", "-c", path], timeout=45, capture_output=True)
        assert result.returncode != 0 and b"10048" in result.stderr, result.returncode
    wait_ready(lambda: not tun_index() and helper_rules() == rules and snapshot() == baseline, seconds=30)


def test(native, reference, mode=None, named=False, control=0, dual=False, measure=False, rollback=False, samples=3, udp_bytes=256):
    if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("run in an elevated Windows process")
    if tun_index() or powershell(f"(Get-NetRoute -DestinationPrefix '{DEST}/32' -ErrorAction SilentlyContinue).InterfaceIndex"):
        raise RuntimeError("test prefix or test interface address already exists")
    if dual and powershell(f"(Get-NetIPAddress -IPAddress '{TUN_IP6}' -ErrorAction SilentlyContinue).InterfaceIndex"):
        raise RuntimeError("test IPv6 interface address already exists")
    before = snapshot()
    initial_rules = helper_rules()
    with contextlib.ExitStack() as fixtures, tempfile.TemporaryDirectory() as work, socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        # The embeddable Python ZIP does not add the script directory to sys.path.
        if mode:
            sys.path.insert(0, str(Path(__file__).parent))
            import windows_tun_policy as policy
            physical = powershell("(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1).IPv4Address.IPAddress")
            socket.inet_pton(socket.AF_INET, physical)
            fixtures.enter_context(policy.local_dns(physical))
        work = Path(work)
        for sock, datagram in ((tcp, False), (udp, True)):
            sock.bind(("127.0.0.1", 0))
            if not datagram:
                sock.listen()
            threading.Thread(target=echo, args=(sock, datagram), daemon=True).start()
        uuid_ = str(uuid.uuid4())
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            peer_port = unused.getsockname()[1]
        server = {"inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": peer_port,
                                "users": [{"uuid": uuid_}]}], "outbounds": [{"type": "direct", "tag": "out"}],
                  "route": {"rules": [{"ip_cidr": DEST + "/32", "action": "route",
                                       "outbound": "out", "override_address": "127.0.0.1"}, {"action": "reject"}]}}
        client = {"inbounds": [{"type": "tun", "address": TUN_IP + "/30", "mtu": 1400, "auto_route": False}],
                  "outbounds": [{"type": "vless", "tag": "peer", "server": "127.0.0.1", "server_port": peer_port,
                                 "uuid": uuid_, "packet_encoding": ""}],
                  "route": {"rules": [{"ip_cidr": DEST + "/32", "outbound": "peer"}, {"action": "reject"}]}}
        inbound = client["inbounds"][0]
        if dual:
            inbound["address"] = [TUN_IP + "/30", TUN_IP6 + "/126"]
            for config in (client, server):
                config["route"]["rules"][0]["ip_cidr"] = [DEST + "/32", DEST6 + "/128"]
        if mode:
            client["dns"] = {"servers": [{"tag": "local-test", "type": "udp", "server": physical}]}
            inbound["dns_mode"] = "hijack" if mode == "strict" else mode
            if mode == "native":
                inbound["dns_address"] = [physical]
            else:
                inbound.update(auto_route=True, route_address=["198.51.100.40/31"],
                               route_exclude_address=["198.51.100.41/32"], strict_route=(mode == "strict"))
                if dual:
                    inbound["route_address"].append(DEST6 + "/127")
                    inbound["route_exclude_address"].append("2001:db8:40::41/128")
        if named:
            inbound["interface_name"] = "hopium-wintest"
        if rollback:
            fail_after_tun_start(native, client, work, before, helper_rules())
            print("Startup rollback restored TUN, firewall rules, routes and DNS", flush=True)
        with process(reference, server, "sing-box", work) as peer:
            def listening():
                with socket.socket() as s:
                    s.settimeout(.2)
                    return s.connect_ex(("127.0.0.1", peer_port)) == 0
            wait_ready(listening, peer)
            with process(native, client, "native", work, control) as core:
                index = int(wait_ready(tun_index, core))
                addr = powershell(f"Get-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 | Select-Object -ExpandProperty NlMtu")
                assert int(addr) == 1400
                if dual:
                    assert int(powershell(f"(Get-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv6).NlMtu")) == 1400
                if named:
                    assert powershell(f"(Get-NetAdapter -InterfaceIndex {index}).Name") == inbound["interface_name"]
                    # A second core asking for the same alias must leave the active handle untouched.
                    contender = dict(client)
                    contender["inbounds"] = [{"type":"tun","address":"192.0.2.9/30","interface_name":inbound["interface_name"]}]
                    col = work / "duplicate.json"
                    col.write_text(json.dumps(contender))
                    with subprocess.Popen([native,"run","-c",col],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as rejected:
                        try:
                            assert rejected.wait(12) != 0
                        except subprocess.TimeoutExpired:
                            rejected.kill()
                            raise AssertionError("second core unexpectedly started with an existing adapter alias")
                    assert int(tun_index()) == index
                assert helper_rules() == initial_rules
                assert not powershell(f"(Get-NetTCPConnection -OwningProcess {core.pid} -LocalAddress '{TUN_IP}' -State Listen -ErrorAction SilentlyContinue).LocalPort")
                if mode:
                    expected_dns = physical if mode == "native" else "192.0.2.2"
                    wait_ready(lambda: powershell(f"(Get-DnsClientServerAddress -InterfaceIndex {index} -AddressFamily IPv4).ServerAddresses") == expected_dns, core)
                    policy.verify_dns(powershell, index, mode, physical)
                    if dual and mode != "native":
                        assert powershell(f"(Get-DnsClientServerAddress -InterfaceIndex {index} -AddressFamily IPv6).ServerAddresses") == "2001:db8:23::2"
                        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                            policy.exchange("2001:db8:23::2", kind)
                if mode in ("hijack", "strict"):
                    actual = powershell(f"(Get-NetRoute -InterfaceIndex {index} -DestinationPrefix '{DEST}/32').NextHop")
                    assert actual == "192.0.2.2"
                    assert not powershell(f"(Get-NetRoute -InterfaceIndex {index} -DestinationPrefix '198.51.100.41/32' -ErrorAction SilentlyContinue).NextHop")
                else:
                    powershell(f"New-NetRoute -PolicyStore ActiveStore -DestinationPrefix '{DEST}/32' "
                           f"-NextHop 0.0.0.0 -InterfaceIndex {index} | Out-Null")
                if dual:
                    if mode in ("hijack", "strict"):
                        assert powershell(f"(Get-NetRoute -InterfaceIndex {index} -DestinationPrefix '{DEST6}/128').NextHop") == "::"
                    else:
                        powershell(f"New-NetRoute -PolicyStore ActiveStore -DestinationPrefix '{DEST6}/128' -NextHop '::' -InterfaceIndex {index} | Out-Null")
                for dest in ([DEST, DEST6] if dual else [DEST]):
                    for kind, port in ((socket.SOCK_STREAM, tcp.getsockname()[1]), (socket.SOCK_DGRAM, udp.getsockname()[1])):
                        with socket.socket(socket.AF_INET6 if ":" in dest else socket.AF_INET, kind) as s:
                            s.settimeout(8)
                            s.connect((dest, port))
                            sizes = (256, udp_bytes) if kind == socket.SOCK_DGRAM and udp_bytes != 256 else (256,)
                            for size in sizes:
                                message = os.urandom(size)
                                s.sendall(message)
                                if kind == socket.SOCK_STREAM:
                                    with s.makefile("rb") as reader:
                                        assert reader.read(len(message)) == message
                                else:
                                    assert s.recv(65535) == message, (dest, size)
                if measure:
                    curl_baseline(core.pid, work, samples)
                print(f"Wintun ifIndex {index}, MTU 1400, TCP and UDP echo up to {max(256, udp_bytes)} bytes through sing-box OK", flush=True)
            wait_ready(lambda: not tun_index())
            assert helper_rules() == initial_rules
            if mode:
                for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    policy.exchange(physical, kind)
                print(f"{mode}: interface DNS, route policy and teardown OK", flush=True)
    after = wait_ready(lambda: (current if (current := snapshot()) == before else None), seconds=20)
    stop = "TerminateProcess" if control == -1 else "Console shutdown"
    print(f"{stop}, adapter removed, firewall rules/routes/DNS restored "
          f"({len(after['adapters'])} adapters, {len(after['routes'])} routes, {len(after['dns'])} DNS rows)")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--signal":
        send_control(int(sys.argv[2]), int(sys.argv[3]))
    else:
        p = argparse.ArgumentParser(description=__doc__)
        p.add_argument("native", type=Path)
        p.add_argument("sing_box", type=Path)
        p.add_argument("--policy", choices=("native","hijack","strict"), help="Test interface DNS and managed routes (needs free port 53 on the local LAN address)")
        p.add_argument("--named", action="store_true", help="Check exclusive ownership and an alias collision")
        shutdown = p.add_mutually_exclusive_group()
        shutdown.add_argument("--ctrl-break", action="store_true")
        shutdown.add_argument("--kill-parent", action="store_true", help="Verify crash cleanup by killing only the native parent")
        p.add_argument("--startup-rollback", action="store_true", help="Fail a second listener after TUN setup and verify cleanup")
        p.add_argument("--udp-bytes", type=int, default=256, help="UDP payload size; 8191 exercises real IP fragments at MTU 1400")
        p.add_argument("--downloads", type=int, default=3, help="Number of measured 16-MiB downloads after warmup")
        p.add_argument("--measure", action="store_true", help="Collect a short warmed curl/Get-Process diagnostic")
        p.add_argument("--dual", action="store_true", help="Exercise IPv4 and IPv6 on the same real adapter")
        a = p.parse_args()
        if not 0 <= a.udp_bytes <= 65507:
            p.error("--udp-bytes must be between 0 and 65507")
        if a.downloads < 1:
            p.error("--downloads must be positive")
        test(a.native.resolve(), a.sing_box.resolve(), a.policy, a.named, -1 if a.kill_parent else int(a.ctrl_break), a.dual, a.measure, a.startup_rollback, a.downloads, a.udp_bytes)
