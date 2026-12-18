"""Linux only. Run in a new network namespace as in tests/hysteria_recovery.py.

Keep the same eight SOCKS streams alive while both directions of the QUIC link
acquire 85 ms delay. Verify application data and an acknowledgement on every
stream. Alternatively, --busy-server checks that new replies can start while
a bulk download occupies the same QUIC connection. Both checks are bounded.
"""

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hysteria_recovery import A, cmd, daemon, isolated_links, quic_sockets, ready, wait_for
from vless_vision_interop import free_port, socks

STREAMS = 8
BLOCK = 64 * 1024
SIZE = 16 * 1024 * 1024


async def transfer(reader, writer, blob, upload):
    if upload:
        for i in range(0, len(blob), BLOCK):
            writer.write(blob[i : i + BLOCK])
            await writer.drain()
        return await reader.readexactly(32)
    digest = hashlib.sha256()
    for _ in range(SIZE // BLOCK):
        digest.update(await reader.readexactly(BLOCK))
    writer.write(digest.digest())
    await writer.drain()
    return digest.digest()


async def origin():
    blob = memoryview(Path("data.bin").read_bytes())
    expected = hashlib.sha256(blob).digest()

    async def serve(reader, writer):
        try:
            while True:
                op = await reader.readexactly(1)
                if op in (b"U", b"D"):
                    marker = await reader.readexactly(8)
                    actual = await transfer(reader, writer, blob, op == b"D")
                    assert actual == expected
                    writer.write(marker)
                elif op != b"?":
                    break
                writer.write(op)
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", 19080) as server:
        await server.serve_forever()


async def ping(reader, writer):
    writer.write(b"?")
    await writer.drain()
    assert await reader.readexactly(1) == b"?"


async def busy_server(stack, remote, client_pid, port, expected):
    # Occupy the server's send window. Measure progress in bytes to avoid
    # comparing clocks on different machines or prescribing a scheduler.
    cmd(*remote, "tc", "qdisc", "add", "dev", "peer0", "root", "netem",
        "delay", "1ms", "rate", "160mbit", "limit", "16000")
    reader, writer, _ = await socks(port, 1, 19080)
    stack.callback(writer.close)
    await ping(reader, writer)
    before = quic_sockets(client_pid, wildcard_only=False)
    assert before
    started = asyncio.Event()
    delivered = 0

    async def download():
        nonlocal delivered
        marker = os.urandom(8)
        writer.write(b"D" + marker)
        await writer.drain()
        digest = hashlib.sha256()
        while delivered < SIZE:
            digest.update(await reader.readexactly(BLOCK))
            delivered += BLOCK
            if delivered == SIZE // 8:
                started.set()
        assert digest.digest() == expected
        writer.write(digest.digest())
        await writer.drain()
        assert await reader.readexactly(9) == marker + b"D"

    async def new_request():
        await started.wait()
        rx, tx, _ = await socks(port, 1, 19080)
        stack.callback(tx.close)
        await ping(rx, tx)
        return delivered

    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(download())
        requests = [tasks.create_task(new_request()) for _ in range(STREAMS)]
    positions = [request.result() for request in requests]
    assert quic_sockets(client_pid, wildcard_only=False) == before
    assert max(positions) < 3 * SIZE // 4, positions
    await ping(reader, writer)
    print(f"Busy Hysteria2 server, {STREAMS} echoes by {max(positions)} of {SIZE} bytes, SHA-256 passed")


async def test(native, other, sender, *, fast_open=False, receive_thread=False):
    upload = sender == "client"
    client, server = (native, other) if upload else (other, native)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        async with contextlib.AsyncExitStack() as stack:
            remote = await isolated_links(stack, work)
            data = memoryview(os.urandom(SIZE))
            expected = hashlib.sha256(data).digest()
            (work / "data.bin").write_bytes(data)
            cmd(
                "openssl", "req", "-new", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                "-subj", "/CN=relay.test", "-addext", "subjectAltName=DNS:relay.test",
                "-addext", "basicConstraints=CA:FALSE", "-keyout", str(work / "key.pem"),
                "-out", str(work / "cert.pem"),
            )
            password = os.urandom(16).hex()
            port = free_port()
            listener = {
                "type": "hysteria2", "listen": A, "listen_port": 19443,
                "users": [{"name": "local", "password": password}],
                "tls": {"enabled": True, "key_path": "key.pem", "certificate_path": "cert.pem"},
            }
            outbound = {
                "type": "hysteria2", "server": A, "server_port": 19443,
                "password": password,
                "tls": {"enabled": True, "server_name": "relay.test", "certificate_path": "cert.pem"},
            }
            if fast_open:
                outbound["fast_open"] = True
            server_config = {"inbounds": [listener], "outbounds": [{"type": "direct"}]}
            if server == native:
                server_config["optimisation"] = "server"
                if receive_thread:
                    listener["udp_receive_thread"] = True
            socks_in = {"type": "socks", "listen": "127.0.0.1", "listen_port": port}
            (work / "server.json").write_text(json.dumps(server_config))
            client_config = {"inbounds": [socks_in], "outbounds": [outbound]}
            (work / "client.json").write_text(json.dumps(client_config))
            await stack.enter_async_context(
                daemon([*remote, sys.executable, "-B", str(Path(__file__).resolve()), "--origin"], work)
            )
            await wait_for(lambda: "127.0.0.1:19080" in cmd(*remote, "ss", "-Hltn"))
            await stack.enter_async_context(daemon([*remote, server, "run", "-c", "server.json"], work))
            await wait_for(lambda: f"{A}:19443" in cmd(*remote, "ss", "-Huln"))
            app = await stack.enter_async_context(daemon([client, "run", "-c", "client.json"], work))
            await ready(app, port)
            if sender == "busy":
                async with asyncio.timeout(15):
                    await busy_server(stack, remote, app.pid, port, expected)
                return
            streams = []

            async def exchange(reader, writer, op):
                # The marker catches cross-stream mixups even with the same file.
                marker = os.urandom(8)
                writer.write(op + marker)
                actual = await transfer(reader, writer, data, op == b"U")
                assert actual == expected
                response = await reader.readexactly(9)
                assert response == marker + op

            async with asyncio.timeout(10):
                for _ in range(STREAMS):
                    reader, writer, _ = await socks(port, 1, 19080)
                    stack.callback(writer.close)
                    await ping(reader, writer)
                    streams.append((reader, writer))
                # Warm the sender on a short path before adding delay.
                reader, writer = streams[0]
                await exchange(reader, writer, b"D")
            # This client has no UDP services besides the QUIC connection.
            # sing-box may bind a specific local address instead of a wildcard.
            before = quic_sockets(app.pid, wildcard_only=False)
            assert before
            links = (([], "client0"), (remote, "peer0"))
            for prefix, dev in links:
                cmd(
                    *prefix, "tc", "qdisc", "replace", "dev", dev, "root", "netem",
                    "delay", "85ms", "rate", "300mbit", "limit", "16000",
                )

            async def carried(reader, writer):
                op = b"U" if upload else b"D"
                await exchange(reader, writer, op)
                await ping(reader, writer)

            async with asyncio.timeout(25), asyncio.TaskGroup() as tasks:
                for reader, writer in streams:
                    tasks.create_task(carried(reader, writer))
            assert quic_sockets(app.pid, wildcard_only=False) == before
            # Reuse the same streams once more after restoring the short path.
            for prefix, dev in links:
                cmd(*prefix, "tc", "qdisc", "del", "dev", dev, "root")
            async with asyncio.timeout(10):
                await exchange(*streams[-1], b"U" if upload else b"D")
                await asyncio.gather(*(ping(*stream) for stream in streams))
            assert quic_sockets(app.pid, wildcard_only=False) == before
            print(
                f"Hysteria2 {sender} sender, {STREAMS} existing streams, fast_open={fast_open}, "
                "SHA-256 and final echo passed after both delay changes"
            )


if __name__ == "__main__":
    if sys.argv[1:] == ["--origin"]:
        asyncio.run(origin())
    else:
        p = argparse.ArgumentParser(description=__doc__)
        p.add_argument("native", type=Path)
        p.add_argument("other", type=Path, help="sing-box or the same native binary")
        scenario = p.add_mutually_exclusive_group(required=True)
        scenario.add_argument("--sender", choices=["client", "server"])
        scenario.add_argument("--busy-server", dest="sender", action="store_const", const="busy")
        p.add_argument(
            "--fast-open", action="store_true", help="enable Hysteria2 fast_open on a Hopium-core client"
        )
        p.add_argument(
            "--receive-thread", action="store_true", help="use a dedicated UDP receiver on a Hopium-core server"
        )
        args = p.parse_args()
        native, other = args.native.resolve(), args.other.resolve()
        if args.fast_open and args.sender != "client" and native != other:
            p.error("--fast-open needs Hopium-core as the client")
        if args.receive_thread and args.sender == "client" and native != other:
            p.error("--receive-thread needs Hopium-core as the server")
        asyncio.run(test(native, other, args.sender, fast_open=args.fast_open, receive_thread=args.receive_thread))
