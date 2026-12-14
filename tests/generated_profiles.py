"""Validate complete anonymized generator shapes. This script only executes `check`."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


FIXTURES = Path(__file__).resolve().parent / "fixtures"


def expand_ipv6(value):
    if isinstance(value, dict):
        if value.get("strategy") == "ipv4_only":
            value["strategy"] = "prefer_ipv4"
        if value.get("invert") and value.get("ip_cidr") == ["0.0.0.0/0"]:
            value["ip_cidr"].append("::/0")
        for item in value.values():
            expand_ipv6(item)
    elif isinstance(value, list):
        for item in value:
            expand_ipv6(item)


def captures(family, dns_mode, strategy):
    files = FIXTURES / "profiles"
    base = "legacy-hy2" if dns_mode == "legacy" and family == "hy2" else dns_mode
    config = json.loads((files / (base + ".json")).read_bytes())
    if family == "hy2" and dns_mode == "role":
        tunnels = {o["tag"]: o for o in json.loads((files / "hysteria2.json").read_bytes())}
        config["outbounds"] = [tunnels.get(o["tag"], o) for o in config["outbounds"]]
    if strategy == "prefer_ipv4":
        expand_ipv6(config)
    encoded = json.dumps(config, separators=(",", ":"), sort_keys=True).encode()
    hashes = json.loads((files / "captures.sha256.json").read_bytes())
    assert hashlib.sha256(encoded).hexdigest() == hashes[f"{family}-{dns_mode}-{strategy}"], "capture changed"
    # Preserve the original capture and its hash. The current native format
    # no longer selects a TUN stack, so migrate only the copy sent to check.
    inbound = next(i for i in config["inbounds"] if i["type"] == "tun")
    assert inbound.pop("stack") == "system"
    return config


def windows_shape(config):
    # Differences in get_default_config_for_dns / configure_tun and fakeip_a_rule.
    tun = next(i for i in config["inbounds"] if i["type"] == "tun")
    for key in ("auto_redirect", "iproute2_rule_index", "iproute2_table_index"):
        del tun[key]
    tun["dns_address"] = "192.0.2.2"
    fake = next((s for s in config["dns"]["servers"] if s["type"] == "fakeip"), None)
    if fake:
        rule = next(r for r in config["dns"]["rules"] if r.get("server") == fake["tag"])
        q = rule.pop("query_type")
        rule.update(type="logical", mode="and", rules=[{"query_type": q}, {"domain": ["dns.msftncsi.com"], "invert": True}])


def variants(cfg, family):
    yield "default", cfg
    native = copy.deepcopy(cfg)
    other = next(i for i in native["inbounds"] if i["type"] == "tun")
    assert "stack" not in other
    other["mtu"] = 1400
    yield "native-1400", native
    if family == "vless":
        stable = copy.deepcopy(cfg)
        for out in stable["outbounds"]:
            if out["type"] == "vless":
                out.update(multiplex={"enabled": False}, connect_timeout="15s", tcp_fast_open=False, tcp_multi_path=False, tcp_keep_alive="10m", tcp_keep_alive_interval="90s")
        yield "stable-firefox", stable
        chrome = copy.deepcopy(stable)
        for out in chrome["outbounds"]:
            if out["type"] == "vless":
                out["tls"]["utls"]["fingerprint"] = "chrome"
        yield "stable-chrome", chrome
    else:
        for up, down, profile in [(0, 0, "conservative"), (0, 0, "aggressive"), (25, 0, "aggressive"), (0, 50, "conservative"), (25, 50, None)]:
            changed = copy.deepcopy(cfg)
            for out in changed["outbounds"]:
                if out["type"] == "hysteria2":
                    if up:
                        out["up_mbps"] = up
                    if down:
                        out["down_mbps"] = down
                    if profile is None:
                        del out["bbr_profile"]
                    else:
                        out["bbr_profile"] = profile
            yield f"bandwidth-{up}-{down}-{profile}", changed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--platform", choices=("linux", "windows"), default="windows" if sys.platform == "win32" else "linux")
    args = parser.parse_args()
    total = 0
    program = args.core.resolve()
    with tempfile.TemporaryDirectory() as work:
        wd = Path(work)
        shutil.copyfile(FIXTURES / "geoip-test.srs", wd / "geoip-test.srs")
        for family in ("vless", "hy2"):
            for dns_mode in ("role", "legacy"):
                for strategy in ("ipv4_only", "prefer_ipv4"):
                    profile = captures(family, dns_mode, strategy)
                    if args.platform == "windows":
                        windows_shape(profile)
                    for label, config in variants(profile, family):
                        path = wd / "profile.json"
                        path.write_text(json.dumps(config), encoding="utf-8")
                        run = subprocess.run([program, "check", "-c", path], cwd=wd, capture_output=True, timeout=10)
                        if run.returncode:
                            raise AssertionError(f"{args.platform}/{family}/{dns_mode}/{strategy}/{label}: {run.stderr.decode().strip()}")
                        total += 1
    print(f"{args.platform}: {total} complete profiles passed, 8 capture hashes matched")


if __name__ == "__main__":
    main()
