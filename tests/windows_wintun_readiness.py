"""Verify native Wintun routing without an inbound host TCP listener or helper rules.

Run on an isolated Windows test machine as administrator. Pass the test CLI path
with its trusted wintun.dll alongside. No proxy server or external traffic is used.
"""
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import windows_tun as wt


def has_route():
    return wt.powershell(
        f"(Get-NetRoute -DestinationPrefix '{wt.DEST}/32' -ErrorAction SilentlyContinue).InterfaceIndex"
    )


def check(native):
    if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("run in an elevated Windows process")
    if wt.tun_index() or has_route():
        raise RuntimeError("reserved address or test route in use")
    before = wt.snapshot()
    helpers = wt.helper_rules()
    config = {
        "inbounds": [{
            "type": "tun",
            "address": [wt.TUN_IP + "/30"],
            "auto_route": True,
            "route_address": [wt.DEST + "/32"],
            "dns_mode": "disabled",
        }],
        "outbounds": [{"type": "direct"}],
    }
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "local.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        subprocess.run([native, "check", "-c", path], check=True, stdout=subprocess.DEVNULL)
        with wt.process(native, config, "native", Path(work), control=1) as proc:
            wt.wait_ready(has_route, proc, seconds=35)
            assert wt.tun_index()
            assert wt.helper_rules() == helpers
            assert not wt.powershell(
                f"(Get-NetTCPConnection -OwningProcess {proc.pid} -LocalAddress '{wt.TUN_IP}' "
                "-State Listen -ErrorAction SilentlyContinue).LocalPort"
            )
        wt.wait_ready(
            lambda: not wt.tun_index() and not has_route() and
            wt.helper_rules() == helpers and wt.snapshot() == before,
            seconds=30,
        )
    print("Native Wintun ready without a listener. Routes, DNS, interfaces and rules restored.")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
