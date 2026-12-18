"""Linux loopback test of the checked-in examples. Pass the built CLI as argv[1]."""

import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def run(binary):
    server = EXAMPLES / "server.json"
    client = EXAMPLES / "client.json"
    cfg = json.loads(server.read_text())
    assert cfg["optimisation"] == "server"
    assert "quic_peer_limit" not in cfg["inbounds"][0]
    assert json.loads(client.read_text()).get("optimisation", "client") == "client"
    env = os.environ.copy()
    env.pop("TOKIO_WORKER_THREADS", None)
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        work = Path(tmp)

        def command(*args):
            return subprocess.run(
                args,
                cwd=work,
                env=env,
                check=True,
                timeout=4,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

        def start(*args):
            log = stack.enter_context(tempfile.TemporaryFile())
            proc = subprocess.Popen(args, cwd=work, env=env, stdout=log, stderr=log)

            def stop():
                if proc.poll() is None:
                    proc.send_signal(signal.SIGINT)
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()

            stack.callback(stop)
            return proc, log

        command(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Example CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        )
        command(
            "openssl",
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            "server.key",
            "-out",
            "leaf.csr",
        )
        (work / "leaf.ext").write_text(
            "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n"
        )
        command(
            "openssl",
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "leaf.ext",
            "-out",
            "server.pem",
        )

        import http.server
        import threading

        public = work / "public"
        public.mkdir()
        expected = secrets.token_bytes(16384)
        (public / "payload").write_bytes(expected)

        def handler(*args):
            return http.server.SimpleHTTPRequestHandler(*args, directory=public)

        target = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 0), handler))
        thread = threading.Thread(target=target.serve_forever, args=(0.05,))
        thread.start()
        stack.callback(thread.join)
        stack.callback(target.shutdown)
        for path in (server, client):
            command(binary, "check", "-c", path)
            proc, log = start(binary, "run", "--disable-color", "-c", path)
            for _ in range(150):
                assert proc.poll() is None, path.name
                match = re.search(rb"proxy ready.*workers=(\d+)", os.pread(log.fileno(), 65536, 0))
                if match:
                    break
                time.sleep(0.01)
            assert match, path.name
            workers = int(match[1])
            print(path.name, "workers", workers)
            if path == client:
                assert workers <= 2
        command(
            "curl",
            "--noproxy",
            "",
            "-fsS",
            "--max-time",
            "3",
            "--proxy",
            "socks5h://127.0.0.1:1080",
            f"http://127.0.0.1:{target.server_port}/payload",
            "-o",
            "received",
        )
        assert (work / "received").read_bytes() == expected
        print("loopback payload verified")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
