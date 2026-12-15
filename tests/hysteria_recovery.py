"""Hysteria2 DNS rotation and peer restart; Linux netns adds route changes and loss.
Use --loopback for a portable run without changing host networking.
"""

import argparse
import asyncio
import contextlib
import json
import os
from pathlib import Path
import socket
import struct
import sys
import subprocess
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vless_vision_interop import free_port, socks

LOCAL = "203.0.113.1"
GW1, GW2 = "203.0.113.2", "203.0.113.3"
A, B, DEAD = "198.51.100.40", "198.51.100.41", "198.51.100.42"


def cmd(*args):
    return subprocess.check_output(args, timeout=5, text=True)


class Bootstrap(asyncio.DatagramProtocol):
    def __init__(self, initial):
        self.addresses = [initial]

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        name_end = data.index(0, 12) + 1
        question = data[12 : name_end + 4]
        assert question.startswith(b"\x05relay\x04test\0")
        kind = int.from_bytes(question[-4:-2], "big")
        family = {1: socket.AF_INET, 28: socket.AF_INET6}.get(kind)
        packed = []
        for address in self.addresses:
            if family == (socket.AF_INET6 if ":" in address else socket.AF_INET):
                packed.append(socket.inet_pton(family, address))
        header = data[:2] + struct.pack("!5H", 0x8180, 1, len(packed), 0, 0)
        answers = b"".join(struct.pack("!HHHIH", 0xc00c, kind, 1, 0, len(ip)) + ip for ip in packed)
        self.transport.sendto(header + question + answers, peer)


class Echo(asyncio.DatagramProtocol):
    def __init__(self, label):
        self.label = label

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        self.transport.sendto(self.label + data, peer)


async def echo_tcp(reader, writer, prefix):
    try:
        while line := await reader.readline():
            writer.write(prefix + line)
            await writer.drain()
    except ConnectionError:
        # Killing the independent QUIC peer can reset its established TCP socket.
        pass
    finally:
        writer.close()


async def wait_for(check, seconds=4):
    async with asyncio.timeout(seconds):
        while not check():
            await asyncio.sleep(0.025)


def quic_sockets(pid, *, wildcard_only=True):
    if os.name == "nt":
        rows = subprocess.check_output(
            ["netstat", "-ano"], encoding="ascii", errors="replace", timeout=5
        ).splitlines()
        return {
            parts[1] for row in rows
            if len(parts := row.split()) == 4 and parts[0] == "UDP" and parts[-1] == str(pid)
            and (not wildcard_only or parts[1].startswith(("0.0.0.0:", "[::]:")))
        }
    fds = Path(f"/proc/{pid}/fd")
    inodes = set()
    for fd in fds.iterdir():
        try:
            inodes.add(fd.readlink().as_posix())
        except FileNotFoundError:
            pass
    result = set()
    for family, wildcard in [("udp", "00000000:"), ("udp6", "0"*32 + ":")]:
        table = Path(f"/proc/{pid}/net/{family}")
        if table.exists():
            for row in table.read_text().splitlines()[1:]:
                entry = row.split()
                if wildcard_only and not entry[1].startswith(wildcard):
                    continue
                if f"socket:[{entry[9]}]" in inodes:
                    result.add(entry[9])
    return result


@contextlib.asynccontextmanager
async def daemon(args, work):
    process = await asyncio.create_subprocess_exec(
        *args, cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    try:
        yield process
    finally:
        if process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), 3)
            except TimeoutError:
                process.kill()
                await process.wait()


class Channels:
    @classmethod
    async def open(cls, port, target):
        self = cls()
        self.reader, self.tcp, _ = await socks(port, 1, target)
        try:
            _, self.control, self.relay = await socks(port, 3, 0)
        except BaseException:
            self.tcp.close()
            raise
        self.socket = socket.socket(type=socket.SOCK_DGRAM)
        self.socket.setblocking(False)
        self.header = b"\0\0\0\1\x7f\0\0\1" + struct.pack("!H", target)
        return self

    async def tcp_echo(self, marker):
        self.tcp.write(marker + b"\n")
        await self.tcp.drain()
        return (await self.reader.readline()).rstrip(b"\n")

    async def check(self, label):
        async with asyncio.timeout(3):
            assert await self.tcp_echo(b"tcp") == label + b"tcp"
            assert await self.udp_echo(b"udp") == label + b"udp"

    async def udp_echo(self, marker):
        loop = asyncio.get_running_loop()
        await loop.sock_sendto(self.socket, self.header + marker, self.relay)
        packet, _ = await loop.sock_recvfrom(self.socket, 65535)
        assert packet[:4] == b"\0\0\0\1"
        return packet[10:]

    def close(self):
        self.tcp.close()
        self.control.close()
        self.socket.close()


async def ready(proc, port):
    async with asyncio.timeout(6):
        while proc.returncode is None:
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
            except OSError:
                await asyncio.sleep(.035)
                continue
            writer.close()
            await writer.wait_closed()
            return
        raise RuntimeError(f"peer exited during startup ({proc.returncode})")


async def isolated_links(stack, work):
    if not __debug__:
        raise RuntimeError("Run these checks without Python optimization")
    if (socket.if_nameindex() != [(1, "lo")]
            or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net")):
        raise RuntimeError("Run in a new network namespace with only loopback")
    cmd("ip", "link", "set", "lo", "up")
    remote_ns = await stack.enter_async_context(
        daemon(["unshare", "--net", "sleep", "80"], work)
    )
    await wait_for(
        lambda: os.readlink(f"/proc/{remote_ns.pid}/ns/net") != os.readlink("/proc/self/ns/net")
    )
    remote = ["nsenter", "-n", "-t", str(remote_ns.pid)]
    cmd("ip", "link", "add", "client0", "type", "veth", "peer", "name", "peer0", "netns", str(remote_ns.pid))
    cmd("ip", "addr", "add", LOCAL + "/29", "dev", "client0")
    cmd("ip", "link", "set", "client0", "up")
    cmd(*remote, "ip", "link", "set", "lo", "up")
    cmd(*remote, "ip", "link", "set", "peer0", "up")
    for ip in [GW1, GW2]:
        cmd(*remote, "ip", "addr", "add", ip + "/29", "dev", "peer0")
    for ip in [A, B]:
        cmd(*remote, "ip", "addr", "add", ip + "/32", "dev", "lo")
    cmd("ip", "route", "add", "198.51.100.0/24", "via", GW1)
    return remote


def loopback_peers():
    # Some Windows hosts restrict secondary IPv4 loopback binds. IPv4 + IPv6
    # loopback also distinguish the authenticated peers without installing any address.
    try:
        for host in ("127.0.0.2", "127.0.0.3"):
            with socket.socket(type=socket.SOCK_DGRAM) as probe:
                probe.bind((host, 0))
        return "127.0.0.2", "127.0.0.3"
    except OSError:
        return "127.0.0.1", "::1"


class SilentPeer(asyncio.DatagramProtocol):
    def __init__(self):
        self.initial = asyncio.Event()

    def datagram_received(self, data, source):
        if len(data) >= 1200 and data[0] & 0x80:
            self.initial.set()


async def overlapping_dials(stack, dns, client, socks_port, ip_a, ip_b, endpoint, start_peer, channels):
    # Confirm the old request has already entered QUIC, not just DNS resolution.
    gate = SilentPeer()
    silent, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda:gate, local_addr=(ip_a,endpoint))
    stack.callback(silent.close)

    async def delayed():
        reader, writer, _ = await socks(socks_port,1,19000)
        try:
            writer.write(b"delayed\n")
            await writer.drain()
            assert await reader.readline()==b"Adelayed\n"
        finally:
            writer.close()
            await writer.wait_closed()

    old=asyncio.create_task(delayed())
    try:
        await asyncio.wait_for(gate.initial.wait(),3)
        pending_sockets=quic_sockets(client.pid)
        assert len(pending_sockets)==1, pending_sockets
        dns.addresses=[ip_b]
        started=time.monotonic()
        cohort=await asyncio.wait_for(asyncio.gather(*(channels(b"B") for _ in range(4))),3)
        elapsed=time.monotonic()-started
        assert not old.done(), "old handshake was not still pending"
        healthy=quic_sockets(client.pid)-pending_sockets
        assert len(healthy)==1, "same route established redundant QUIC sessions"
        silent.close()
        await asyncio.sleep(.035)
        await start_peer(ip_a)
        await asyncio.wait_for(old,5)
        await wait_for(lambda: quic_sockets(client.pid)==healthy)
        fresh=await channels(b"B")
        assert quic_sockets(client.pid)==healthy, "late A replaced healthy B"
        fresh.close()
        for flow in cohort:
            flow.close()
        print(f"pending A: four B callers shared one QUIC socket in {elapsed:.2f}s; late A closed without replacing B",flush=True)
    finally:
        if not old.done():
            old.cancel()
            await asyncio.gather(old,return_exceptions=True)


async def test(native, reference, loopback):
    async with contextlib.AsyncExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        remote = [] if loopback else await isolated_links(stack, work)
        peer_a_ip, peer_b_ip = loopback_peers() if loopback else (A, B)
        dead = "127.0.0.4" if loopback else DEAD
        local = "127.0.0.1" if loopback else LOCAL
        cmd(
            "openssl",
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=relay.test",
            "-addext",
            "subjectAltName=DNS:relay.test",
            "-addext",
            "basicConstraints=CA:FALSE",
            "-keyout",
            str(work / "key.pem"),
            "-out",
            str(work / "cert.pem"),
        )
        dns = Bootstrap(peer_a_ip)
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(lambda: dns, local_addr=("127.0.0.1", 0))
        stack.callback(transport.close)
        targets = {}
        for ip, label in ((peer_a_ip, b"A"), (peer_b_ip, b"B")):
            echo = await stack.enter_async_context(await asyncio.start_server(
                lambda r, w, label=label: echo_tcp(r, w, label), local, 0))
            target = echo.sockets[0].getsockname()[1]
            udp, _ = await loop.create_datagram_endpoint(lambda label=label: Echo(label), local_addr=(local, target))
            stack.callback(udp.close)
            targets[ip] = target
        port = free_port()
        with socket.socket(type=socket.SOCK_DGRAM) as available:
            available.bind(("127.0.0.1", 0))
            endpoint = available.getsockname()[1]

        async def start_peer(ip):
            readiness = free_port()
            cfg = {
                "log": {"level": "warn"},
                "inbounds": [
                    {
                        "type": "hysteria2",
                        "listen": ip,
                        "listen_port": endpoint,
                        "users": [{"name": "test", "password": "loopback-secret"}],
                        "tls": {
                            "enabled": True,
                            "key_path": "key.pem",
                            "certificate_path": "cert.pem",
                        },
                    }
                ],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {
                    "rules": [
                        {
                            "ip_cidr": "127.0.0.1/32",
                            "action": "route",
                            "outbound": "direct",
                            "override_address": local,
                            "override_port": targets[ip],
                        }
                    ]
                },
            }
            if loopback:
                cfg["inbounds"].append({"type":"socks","tag":"ready","listen":"127.0.0.1","listen_port":readiness})
            file = work / (ip.replace(":","-") + ".json")
            file.write_text(json.dumps(cfg))
            proc = await stack.enter_async_context(
                daemon([*remote, reference, "run", "-c", file], work)
            )
            if loopback:
                await ready(proc, readiness)
            else:
                await wait_for(lambda: f"{ip}:{endpoint}" in cmd(*remote, "ss", "-Huln"))
            return proc

        if not loopback:
            await start_peer(peer_a_ip)
        peer_b = await start_peer(peer_b_ip)
        strategy = "prefer_ipv4" if ":" in peer_b_ip else "ipv4_only"
        cfg = {
            "log": {"level": "warn"},
            "inbounds": [{"type": "socks", "tag": "s", "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": [
                {
                    "type": "hysteria2",
                    "tag": "h",
                    "server": "relay.test",
                    "server_port": endpoint,
                    "password": "loopback-secret",
                    "domain_resolver": {"server": "boot", "strategy": strategy},
                    "tls": {
                        "enabled": True,
                        "server_name": "relay.test",
                        "certificate_path": "cert.pem",
                    },
                }
            ],
            "dns": {
                "servers": [
                    {
                        "type": "udp",
                        "tag": "boot",
                        "server": "127.0.0.1",
                        "server_port": transport.get_extra_info("sockname")[1],
                    }
                ],
                "strategy": strategy,
            },
        }
        file = work / "client.json"
        file.write_text(json.dumps(cfg))
        client = await stack.enter_async_context(daemon([native, "run", "-c", file], work))
        await ready(client, port)

        async def channels(label):
            flows = await Channels.open(port, 19000)
            stack.callback(flows.close)
            await flows.check(label)
            return flows

        if loopback:
            await overlapping_dials(stack,dns,client,port,peer_a_ip,peer_b_ip,endpoint,start_peer,channels)
            dns.addresses=[peer_a_ip]
        old = await channels(b"A")
        original = set() if loopback else quic_sockets(client.pid)
        if not loopback:
            assert len(original) == 1, original
        dns.addresses = [peer_b_ip]
        current = await channels(b"B")
        await old.check(b"A")
        if not loopback:
            assert len(quic_sockets(client.pid)) == 2
        old.close()
        if loopback:
            moved = current
            print("DNS rotation: new TCP/UDP use B; independent old TCP/UDP still use A", flush=True)
        else:
            await wait_for(lambda: len(quic_sockets(client.pid)) == 1 and not (quic_sockets(client.pid) & original))
            original = quic_sockets(client.pid)
            # Same IP, interface and source, different selected next hop.
            cmd("ip", "route", "replace", peer_b_ip + "/32", "via", GW2)
            moved = await channels(b"B")
            await current.check(b"B")
            assert len(quic_sockets(client.pid)) == 2
            current.close()
            await wait_for(lambda:len(quic_sockets(client.pid)) == 1 and not (quic_sockets(client.pid) & original))
            print("DNS and gateway change: new and existing TCP/UDP correct; previous QUIC sockets released",flush=True)
            cmd("tc", "qdisc", "replace", "dev", "client0", "root", "netem", "loss", "100%")
            pending = asyncio.create_task(moved.tcp_echo(b"during-outage"))
            await asyncio.sleep(0.35)
            assert not pending.done()
            cmd("tc", "qdisc", "del", "dev", "client0", "root")
            assert await asyncio.wait_for(pending,4) == b"Bduring-outage"
            await moved.check(b"B")
            original=quic_sockets(client.pid)
            print("350ms packet loss: existing TCP and UDP continued",flush=True)
        peer_b.kill()
        await peer_b.wait()
        await start_peer(peer_b_ip)
        start = time.monotonic()
        restarted = await asyncio.wait_for(channels(b"B"), 11)
        if not loopback:
            assert quic_sockets(client.pid) != original
        print(
            f"fresh TCP/UDP after abrupt peer restart in {time.monotonic() - start:.2f}s",
            flush=True,
        )
        async with asyncio.timeout(3):
            assert await moved.udp_echo(b"same-control") == b"Bsame-control"
            try:
                assert await moved.reader.read(1) == b""
            except ConnectionResetError:
                pass
        moved.close()
        restarted.close()
        print("previous SOCKS UDP_ASSOCIATE resumed; previous TCP terminated",flush=True)
        if not loopback:
            await wait_for(lambda: not (quic_sockets(client.pid) & original))
        dns.addresses = [dead, peer_a_ip]
        start = time.monotonic()
        final = await asyncio.wait_for(channels(b"A"), 3)
        print(
            f"silent first DNS address: independent peer transferred TCP and UDP in {time.monotonic() - start:.2f}s",
            flush=True,
        )
        final.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("sing_box", type=Path)
    parser.add_argument("--loopback",action="store_true",help="no network namespaces or route changes")
    args = parser.parse_args()
    asyncio.run(test(args.native.resolve(), args.sing_box.resolve(),args.loopback))
