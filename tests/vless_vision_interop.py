"""Loopback REALITY/Vision client interoperability. Requires openssl, Python 3.11+."""
import argparse
import asyncio
import contextlib
import copy
import json
import pathlib
import socket
import ssl
import struct
import subprocess
import tempfile


def hello_shape(record):
    """Compare the negotiated offer, excluding key material and randomized values."""
    def array(b, width=2):
        return list(int.from_bytes(b[i:i + width], "big") for i in range(0, len(b), width))

    def grease(i):
        return "GREASE" if (i & 0x0f0f) == 0x0a0a and i >> 8 == i & 255 else i

    assert record[0] == 1
    pos = 38  # handshake header, version, random
    sid_len = record[pos]
    pos += 1 + sid_len
    length = int.from_bytes(record[pos:pos + 2], "big")
    ciphers = list(map(grease, array(record[pos + 2: pos + 2 + length])))
    pos += 2 + length
    comp = record[pos]
    pos += 1 + comp
    end = pos + 2 + int.from_bytes(record[pos:pos + 2], "big")
    pos += 2
    exts = []
    fields = {}
    while pos < end:
        kind, length = struct.unpack_from("!HH", record, pos)
        pos += 4
        value = record[pos:pos + length]
        pos += length
        exts.append(grease(kind))
        if kind in (10, 13, 50):
            fields[kind] = list(map(grease, array(value[2:])))
        elif kind in (27, 43):
            fields[kind] = list(map(grease, array(value[1:])))
        elif kind in (11, 45):
            fields[kind] = list(value[1:])
        elif kind == 16:
            fields[kind] = value[2:]
        elif kind == 51:
            groups = []
            j = 2
            while j < len(value):
                group, size = struct.unpack_from("!HH", value, j)
                groups.append((grease(group), size))
                j += 4 + size
            fields[kind] = groups
        elif kind == 41:
            # Ticket identities, ages and binders are opaque and session-specific.
            # Only record counts and lengths; keep their contents out of diagnostics.
            identities_end = 2 + int.from_bytes(value[:2], "big")
            off = 2
            sizes = []
            while off < identities_end:
                size = int.from_bytes(value[off:off+2], "big")
                sizes.append(size)
                off += 2 + size + 4
            assert off == identities_end and off + 2 <= len(value)
            binders_end = off + 2 + int.from_bytes(value[off:off+2], "big")
            off += 2
            binders = []
            while off < binders_end:
                size = value[off]
                binders.append(size)
                off += 1 + size
            assert off == binders_end == len(value) and len(binders) == len(sizes)
            fields[kind] = (sizes, binders)
        elif kind == 35:
            fields[kind] = len(value) # legacy session_ticket; preserve privacy of identity
        elif kind == 65037:
            # ECH GREASE advertises an outer hello with changing nonces, config ID
            # and ciphertext. Validate framing without equating individual draws.
            assert len(value) >= 10 and value[0] == 0
            keylen = int.from_bytes(value[6:8], "big")
            off = 8 + keylen
            plen = int.from_bytes(value[off:off + 2], "big")
            assert keylen == 32 and plen > 0 and off + 2 + plen == len(value)
            fields[kind] = (value[0], keylen)
        elif kind == 21:
            assert not any(value)
        elif grease(kind) == "GREASE":
            assert value in (b"", b"\0")
        else:
            fields[kind] = value
    assert pos == end == len(record)
    return (sid_len, ciphers, exts, fields)


HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def server_hello(record):
    pos = 39 + record[38] + 3  # legacy_session_id, cipher suite, compression
    end = pos + 2 + int.from_bytes(record[pos:pos+2], "big")
    pos += 2
    group = None
    psk = False
    while pos < end:
        kind, size = struct.unpack_from("!HH", record, pos)
        pos += 4
        value = record[pos:pos+size]
        assert len(value) == size
        if kind == 51:
            group = int.from_bytes(value[:2], "big")
        if kind == 41:
            assert size == 2
            psk = True
        pos += size
    assert pos == end == len(record)
    return (record[6:38] == HRR_RANDOM, group, psk)


class HelloTrace:
    def __init__(self):
        self.clients = []
        self.first_session_id = None
        self.retry_identity_matches = True
        self.servers = []
        self.parse_error = None

    def records(self, client):
        # Observation is passive. Never wait for TLS framing to forward data.
        # Support TCP segmentation, handshake fragmentation, and compatibility CCS.
        buffered = bytearray()
        handshake = bytearray()
        def feed(chunk):
            if self.servers and not self.servers[-1][0]:
                return # the rest of the handshake is encrypted
            buffered.extend(chunk)
            while len(buffered) >= 5:
                kind, version, size = struct.unpack_from("!BHH", buffered)
                assert kind in (20, 21, 22, 23) and version in (0x0301, 0x0302, 0x0303)
                assert size <= 18432
                if len(buffered) < 5 + size:
                    return
                if kind == 22:
                    handshake.extend(buffered[5:5+size])
                    while len(handshake) >= 4:
                        length = 4 + int.from_bytes(handshake[1:4], "big")
                        assert length <= 131072
                        if len(handshake) < length:
                            break
                        message = bytes(handshake[:length])
                        del handshake[:length]
                        if client and message[0] == 1:
                            # Check the first and retry session IDs in memory; never print them.
                            session_id = message[39:39 + message[38]]
                            if self.first_session_id is None:
                                self.first_session_id = session_id
                            else:
                                self.retry_identity_matches &= session_id == self.first_session_id
                            self.clients.append(hello_shape(message))
                        if not client and message[0] == 2:
                            reply = server_hello(message)
                            self.servers.append(reply)
                            if not reply[0]:
                                return
                del buffered[:5+size]
        return feed


async def capture_tls(reader, writer, port, captures):
    trace = HelloTrace()
    captures.append(trace)
    remote = None
    try:
        upstream, remote = await asyncio.open_connection("127.0.0.1", port)
        async def forward(source, destination, feed):
            while chunk := await source.read(65536):
                if trace.parse_error is None:
                    try:
                        feed(chunk)
                    except (AssertionError, IndexError, struct.error) as error:
                        trace.parse_error = type(error).__name__
                destination.write(chunk)
                await destination.drain()
            with contextlib.suppress(OSError):
                destination.write_eof()
        async with asyncio.TaskGroup() as group:
            group.create_task(forward(reader, remote, trace.records(True)))
            group.create_task(forward(upstream, writer, trace.records(False)))
    except* (EOFError, ConnectionError):
        pass
    finally:
        writer.close()
        if remote:
            remote.close()


def ordinary_tls(context, port, session=None):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname="localhost", session=session) as s:
            s.sendall(b"ticket-control")
            with s.makefile("rb") as f:
                assert f.read(14) == b"ticket-control" and s.version() == "TLSv1.3"
            return s.session_reused, s.session


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def relay(reader, writer):
    while chunk := await reader.read(65536):
        writer.write(chunk)
        await writer.drain()


async def echo(reader, writer):
    try:
        await relay(reader, writer)
    except (ConnectionResetError, BrokenPipeError):
        # The REALITY peers deliberately disconnect the cover on auth and negative trials.
        pass
    finally:
        writer.close()


class EchoUDP(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, packet, sender):
        self.transport.sendto(packet, sender)


@contextlib.asynccontextmanager
async def run_core(exe, cfg, directory, port):
    path = directory / f"{port}.json"
    path.write_text(json.dumps(cfg))
    process = await asyncio.create_subprocess_exec(
        exe, "run", "-c", path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    try:
        async with asyncio.timeout(10):
            while True:
                if process.returncode is not None:
                    raise RuntimeError(f"{exe.name} exited during startup ({process.returncode})")
                try:
                    _, writer = await asyncio.open_connection("127.0.0.1", port)
                except OSError:
                    await asyncio.sleep(.025)
                    continue
                writer.close()
                await writer.wait_closed()
                break
        yield
    finally:
        if process.returncode is None:
            process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 3)
        except TimeoutError:
            process.kill()
            await process.wait()


async def socks(local_port, command, port):
    r, w = await asyncio.open_connection("127.0.0.1", local_port)
    try:
        w.write(b"\x05\x01\x00")
        assert await r.readexactly(2) == b"\x05\x00"
        w.write(b"\x05" + bytes([command]) + b"\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", port))
        header = await r.readexactly(4)
        assert header[:3] == b"\x05\x00\x00", header
        addr = socket.inet_ntop(socket.AF_INET if header[3] == 1 else socket.AF_INET6,
                               await r.readexactly(4 if header[3] == 1 else 16))
        relay_port = int.from_bytes(await r.readexactly(2), "big")
        return r, w, (addr, relay_port)
    except BaseException:
        w.close()
        raise


async def denied(local_port, sink):
    reader, writer = await asyncio.open_connection("127.0.0.1", local_port)
    try:
        writer.write(b"\x05\x01\x00")
        assert await reader.readexactly(2) == b"\x05\x00"
        writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", sink))
        header = await reader.readexactly(4)
        assert header[0] == 5
        if header[1] == 0:
            await reader.readexactly(6 if header[3] == 1 else 18)
            writer.write(b"credentials should be rejected")
            await writer.drain()
            assert not await reader.read(1)
    except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def traffic(local_port, clear, encrypted, udp, tls_client, tls12_client):
    # A short first TLS write fits in a single record and can trigger Vision
    # Direct earlier than a multi-record bulk transfer. Exercise both on fresh TCP.
    bulk = bytes(range(251)) * 623
    for dst, context, data in (
        (clear, None, bulk),
        (encrypted, tls_client, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        (encrypted, tls_client, bulk),
        (encrypted, tls12_client, bulk),
    ):
        r, w, _ = await socks(local_port, 1, dst)
        try:
            if context:
                await w.start_tls(context, server_hostname="localhost")
                version = "TLSv1.2" if context is tls12_client else "TLSv1.3"
                assert w.get_extra_info("ssl_object").version() == version
            # Reach the transition to unpadded traffic even on small writes.
            # A TLS 1.2 connection and plain TCP must retain outer encryption.
            for i in range(10 if context is not tls_client else 0):
                w.write(bytes([i]))
                await w.drain()
                assert await r.readexactly(1) == bytes([i])
            w.write(data)
            await w.drain()
            assert await r.readexactly(len(data)) == data
        finally:
            w.close()
    r, w, bind_addr = await socks(local_port, 3, 0)
    try:
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            for msg in (b"native-xudp", bytes(range(255)) * 5):
                header = b"\0\0\0\x01\x7f\0\0\x01" + struct.pack("!H", udp)
                await loop.sock_sendto(sock, header + msg, bind_addr)
                response, _ = await loop.sock_recvfrom(sock, 65535)
                assert response == header + msg
    finally:
        w.close()


async def run(native, reference, retry_curve="P-384"):
    curve_name, group, key_len = {"P-384": ("secp384r1", 24, 97), "P-256": ("prime256v1", 23, 65)}[retry_curve]
    with tempfile.TemporaryDirectory() as work:
        work = pathlib.Path(work)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", work / "key", "-out", work / "cert"], check=True, capture_output=True)
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(work / "cert", work / "key")
        server_tls.set_alpn_protocols(["h2", "http/1.1"])
        client_tls = ssl.create_default_context(cafile=str(work / "cert"))
        client_tls.minimum_version = client_tls.maximum_version = ssl.TLSVersion.TLSv1_3
        client_tls12 = ssl.create_default_context(cafile=str(work / "cert"))
        client_tls12.minimum_version = client_tls12.maximum_version = ssl.TLSVersion.TLSv1_2
        udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(EchoUDP, local_addr=("127.0.0.1", 0))
        try:
            async with contextlib.AsyncExitStack() as stack:
                connections = set()

                async def stop_connections():
                    pending = list(connections)
                    for task in pending:
                        task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)

                stack.push_async_callback(stop_connections)

                async def listener(cb, tls=None):
                    def connected(reader, writer):
                        task = asyncio.create_task(cb(reader, writer))
                        connections.add(task)
                        task.add_done_callback(connections.discard)

                    srv = await stack.enter_async_context(await asyncio.start_server(connected, "127.0.0.1", 0, ssl=tls))
                    return srv.sockets[0].getsockname()[1]

                port, cover, clear = free_port(), await listener(echo, server_tls), await listener(echo)
                denied_calls = []
                async def denied_sink(reader, writer):
                    denied_calls.append(True)
                    writer.close()
                sink = await listener(denied_sink)
                async def after_eof(reader, writer):
                    received = await reader.read()
                    writer.write(received[::-1])
                    await writer.drain()
                    writer.close()
                half = await listener(after_eof)
                captures = []
                tap = await listener(lambda r, w:  capture_tls(r, w, port, captures))

                retry_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                retry_tls.load_cert_chain(work / "cert", work / "key")
                retry_tls.minimum_version = retry_tls.maximum_version = ssl.TLSVersion.TLSv1_3
                retry_tls.set_ecdh_curve(curve_name)
                retry_tls.set_alpn_protocols(["h2", "http/1.1"])
                retry_origin = await listener(echo, retry_tls)
                cover_captures = []
                retry_cover = await listener(lambda r, w:  capture_tls(r, w, retry_origin, cover_captures))
                keys = subprocess.check_output([reference, "generate", "reality-keypair"], text=True).splitlines()
                private, public = [line.split()[-1] for line in keys]
                user = "11111111-1111-1111-1111-111111111111"
                cfg = {"inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": port,
                        "users": [{"uuid": user, "flow": "xtls-rprx-vision"}], "tls": {"enabled": True,
                        "server_name": "localhost", "reality": {"enabled": True, "private_key": private,
                        "short_id": ["ab"], "handshake": {"server": "127.0.0.1", "server_port": cover}}}}],
                       "outbounds": [{"type": "direct", "tag": "direct"}]}
                server_cfg = cfg
                for server in (reference, native):
                    async with run_core(server, server_cfg, work, port):
                        # Positive TLS 1.3 resumption control on the same fallback and capture path.
                        first = len(captures)
                        reused, ticket = await asyncio.to_thread(ordinary_tls, client_tls, tap)
                        assert not reused and ticket.has_ticket
                        reused, _ = await asyncio.to_thread(ordinary_tls, client_tls, tap, ticket)
                        assert reused
                        fresh, resumed = captures[first:]
                        assert 41 not in fresh.clients[0][2] and not fresh.servers[-1][2]
                        assert 41 in resumed.clients[0][2] and resumed.servers[-1][2]
                        for browser in ["chrome", "firefox"]:
                            runs = []
                            for exe in (reference, native):
                                local_port = free_port()
                                cfg = {"inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": local_port}],
                                       "outbounds": [{"type": "vless", "tag": "v", "uuid": user, "flow": "xtls-rprx-vision",
                                       "server": "127.0.0.1", "server_port": tap, "packet_encoding": "xudp",
                                       "tls": {"enabled": True, "server_name": "localhost", "utls": {"enabled": True, "fingerprint": browser},
                                               "reality": {"enabled": True, "public_key": public, "short_id": "ab"}}}],
                                       "route": {"final": "v"}}
                                idx = len(captures)
                                async with run_core(exe, cfg, work, local_port), asyncio.timeout(20):
                                    await traffic(local_port, clear, cover, udp.get_extra_info("sockname")[1],
                                                  client_tls, client_tls12)
                                    # Open the same destination twice more via the same running client.
                                    for _ in range(2):
                                        r, w, _ = await socks(local_port, 1, clear)
                                        w.write(b"same peer")
                                        await w.drain()
                                        assert await r.readexactly(9) == b"same peer"
                                        w.close()
                                        await w.wait_closed()
                                    if exe == native:
                                        r, w, _ = await socks(local_port, 1, half)
                                        w.write(b"half-close")
                                        await w.drain()
                                        w.write_eof()
                                        assert await r.readexactly(10) == b"esolc-flah"
                                        w.close()

                                run_captures = captures[idx:]
                                assert len(run_captures) >= 5
                                assert all(t.parse_error is None for t in run_captures)
                                assert all(len(t.clients) == 1 and 41 not in t.clients[0][2] for t in run_captures)
                                assert all(len(t.servers) == 1 and not t.servers[0][0] and not t.servers[0][2] for t in run_captures)
                                runs.append([t.clients[0] for t in run_captures])
                            ref = runs[0][0]
                            for sid, ciphers, exts, fields in runs[1]:
                                assert (sid, ciphers) == ref[:2], (browser, "cipher suites or session ID length")
                                assert fields == ref[3], (browser, "extension values", fields, ref[3])
                                if browser == "firefox":
                                    assert exts == ref[2], (browser, "extension order", exts, ref[2])
                                else:
                                    assert sorted(map(str, exts)) == sorted(map(str, ref[2])), (browser, "extensions", exts, ref[2])
                            if browser == "chrome":
                                assert len({tuple(c[2]) for c in runs[1]}) > 1, "Chrome extension order is fixed"
                            print(f"{server.name} server, {browser}: fresh ClientHello on repeated connections, TCP/TLS 1.2+1.3/XUDP echo passed")
                        # Bad authentication must never cause a connection to the nominated destination.
                        client = reference if server == native else native
                        for kind in ("short_id", "uuid"):
                            bad = copy.deepcopy(cfg)
                            outbound = bad["outbounds"][0]
                            if kind == "short_id":
                                outbound["tls"]["reality"][kind] = "ac"
                            else:
                                outbound[kind] = "22222222-2222-2222-2222-222222222222"
                            lp = free_port()
                            bad["inbounds"][0]["listen_port"] = lp
                            async with run_core(client, bad, work, lp), asyncio.timeout(10):
                                await denied(lp, sink)
                            assert not denied_calls
                        print(f"{server.name} server: rejected bad short ID and UUID; fallback resumed with PSK")

                    retry_config = copy.deepcopy(server_cfg)
                    retry_config["inbounds"][0]["tls"]["reality"]["handshake"]["server_port"] = retry_cover
                    async with run_core(server, retry_config, work, port):
                        pos = len(captures)
                        await asyncio.to_thread(ordinary_tls, client_tls, tap)
                        ordinary = captures[pos]
                        assert ordinary.parse_error is None
                        if group in [g for g, _ in ordinary.clients[0][3][51]]:
                            assert ordinary.servers == [(False, group, False)]
                        else:
                            assert ordinary.servers == [(True, group, False), (False, group, False)]
                            assert len(ordinary.clients) == 2 and ordinary.clients[1][3][51] == [(group, key_len)]
                        for browser in ["chrome", "firefox"]:
                            expected_retry = None
                            for client in (reference, native):
                                trial = copy.deepcopy(cfg)
                                trial["outbounds"][0]["tls"]["utls"]["fingerprint"] = browser
                                lp = free_port()
                                trial["inbounds"][0]["listen_port"] = lp
                                external, internal = len(captures), len(cover_captures)
                                async with run_core(client, trial, work, lp), asyncio.timeout(12):
                                    await denied(lp, sink)
                                outside = captures[external:]
                                inside = cover_captures[internal:]
                                assert all(t.parse_error is None for t in outside + inside)
                                assert outside and any(reply[1] == group for t in inside for reply in t.servers)
                                for t in outside:
                                    fields = t.clients[0][3]
                                    assert group in fields[10]
                                    if group in [g for g, _ in fields[51]]:
                                        assert len(t.clients) == 1 and t.servers == [(False, group, False)]
                                        continue
                                    assert t.servers == [(True, group, False), (False, group, False)], t.servers
                                    assert len(t.clients) == 2 and t.clients[1][3][51] == [(group, key_len)]
                                    assert t.retry_identity_matches and t.clients[0][1] == t.clients[1][1]
                                    sid, ciphers, exts, fields = t.clients[1]
                                    order = sorted(map(str, exts)) if browser == "chrome" else exts
                                    normalized = (sid, ciphers, order, fields)
                                    if client == reference:
                                        expected_retry = normalized
                                    else:
                                        assert normalized == expected_retry, (browser, "retry hello shape")
                                assert not denied_calls, "unsupported cover opened a VLESS destination"
                                print(f"{server.name} server/{client.name}/{browser}: "
                                      f"{retry_curve} cover, {len(outside[0].clients)} ClientHello, no VLESS payload")
        finally:
            udp.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("sing_box", type=pathlib.Path)
    parser.add_argument("--retry-curve", choices=("P-256", "P-384"), default="P-384")
    args = parser.parse_args()
    asyncio.run(run(args.native.resolve(), args.sing_box.resolve(), args.retry_curve))
