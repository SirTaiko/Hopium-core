"""Loopback-only raw VLESS TCP interop, including a reply after client FIN."""

import argparse
import asyncio
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vless_vision_interop import free_port, run_core, socks


async def exercise(client, server, streams, half_close):
    identity = str(uuid.uuid4())
    body = os.urandom(2 * 1024 * 1024 + 19)
    expected = hashlib.sha256(body).digest()
    wire = free_port()
    loopback = "127.0.0.1"
    inbound = {
        "type": "vless", "listen": loopback, "listen_port": wire,
        "users": [{"uuid": identity}],
    }
    outbound = {
        "type": "vless", "server": loopback, "server_port": wire,
        "uuid": identity, "network": "tcp",
    }
    accepted = set()

    async def origin(reader, writer):
        try:
            token = await reader.readexactly(16)
            digest = hashlib.sha256()
            left = len(body)
            while left:
                chunk = await reader.readexactly(min(left, 65536))
                digest.update(chunk)
                left -= len(chunk)
            if half_close and await reader.read(1) != b"":
                return
            accepted.add(token)
            writer.write(token + digest.digest() + body)
            await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        async with run_core(server, {"inbounds": [inbound]}, directory, wire):
            proxy = free_port()
            config = {
                "inbounds": [{"type": "socks", "listen": loopback, "listen_port": proxy}],
                "outbounds": [outbound],
            }
            async with run_core(client, config, directory, proxy):
                async with await asyncio.start_server(origin, loopback, 0) as listener:
                    target = listener.sockets[0].getsockname()[1]
                    tokens = [os.urandom(16) for _ in range(streams)]

                    async def transfer(token):
                        reader, writer, _ = await socks(proxy, 1, target)
                        try:
                            writer.write(token + body)
                            await writer.drain()
                            if half_close:
                                writer.write_eof()
                            assert await reader.readexactly(48) == token + expected
                            data = await reader.readexactly(len(body))
                            assert hashlib.sha256(data).digest() == expected
                            assert await reader.read(1) == b""
                        finally:
                            writer.close()
                            await writer.wait_closed()

                    async with asyncio.TaskGroup() as group:
                        for token in tokens:
                            group.create_task(transfer(token))
                    assert accepted == set(tokens)


async def main(native, reference):
    if not __debug__:
        raise RuntimeError("Run these checks without Python optimization")
    for role, client, server in [
        ("client", native, reference),
        ("server", reference, native),
    ]:
        for streams, half_close in ((8, False), (1, True)):
            async with asyncio.timeout(25):
                await exercise(client, server, streams, half_close)
            print(f"VLESS {role}, streams={streams}, FIN first={half_close}, SHA-256 passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    asyncio.run(main(args.native.resolve(), args.reference.resolve()))
