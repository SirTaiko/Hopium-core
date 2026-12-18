#!/usr/bin/env python3
"""Prepare private, fail-closed native and sing-box rollback profiles offline."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import sys

from fakeip_bbolt import recorded_prefixes, Unsupported


class Invalid(ValueError):
    pass


def loads_profile(path):
    def unique(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            raise Invalid("duplicate JSON field in input")
        return data

    if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        raise Invalid("input must be a regular JSON file of at most 4 MiB")
    try:
        profile = json.loads(path.read_bytes(), object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError):
        raise Invalid("invalid JSON profile") from None
    if not isinstance(profile, dict):
        raise Invalid("profile must be an object")
    return profile


def prefix(value):
    try:
        net = ipaddress.IPv4Network(value, strict=True)
    except (TypeError, ValueError):
        raise Invalid("expected an aligned IPv4 prefix") from None
    return net


def fake_server(profile):
    dns = profile.get("dns", {})
    servers = dns.get("servers", [])
    matches = [s for s in servers if isinstance(s, dict) and s.get("type") == "fakeip"]
    if len(matches) != 1 or "inet4_range" not in matches[0] or matches[0].get("inet6_range"):
        raise Invalid("expected one modern IPv4-only FakeIP server in each input")
    return matches[0]


def native_history(cache):
    """Only a stopped store is eligible. No creation, checkpointing or journal replay."""
    db = Path(str(cache) + ".hopium-fakeip.sqlite3")
    marker = Path(str(db) + ".owner")
    if not db.exists():
        if marker.exists():
            raise Invalid("missing native database; quarantine every historical range and use a fresh cache path")
        for entry in cache.parent.iterdir():
            name = entry.name.removesuffix(".owner")
            if name.startswith(cache.name + ".") and name.endswith("-fakeip.sqlite3"):
                label = name[len(cache.name) + 1:-len("-fakeip.sqlite3")]
                if label != "hopium" and "." not in label:
                    raise Invalid("migrate the previous FakeIP database and its .owner file together first")
        return None, set(), set(), []
    if db.is_symlink() or not db.is_file() or any(Path(str(db) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        raise Invalid("native store must be a stopped, clean regular SQLite database")
    try:
        connection = sqlite3.connect(db.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            app = connection.execute("PRAGMA application_id").fetchone()[0]
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if (app, version) == (0, 0) and not marker.exists():
                tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
                if tables != {"mapping", "pool"}:
                    raise Invalid("unrecognized v1 FakeIP store")
                value = connection.execute("SELECT network FROM pool WHERE slot=1").fetchone()
                if not value:
                    raise Invalid("missing v1 pool metadata")
                known = prefix(value[0])
                return known, {known}, set(), []
            if (app, version) != (0x46504950, 2):
                raise Invalid("unrecognized native FakeIP database")
            row = connection.execute("SELECT active,owner,seq FROM state WHERE slot=1").fetchone()
            if not row or not marker.is_file() or marker.is_symlink() or marker.stat().st_size>128 or marker.read_text() != f"native-fakeip-v2 {row[1]} {row[2]}\n":
                raise Invalid("native checkpoint disagrees with database; quarantine all prior ranges and use fresh storage")

            def ranges(table):
                results = set()
                for first, last in connection.execute(f"SELECT first,last FROM {table}"):
                    nets = list(ipaddress.summarize_address_range(ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)))
                    if len(nets) != 1:
                        raise Invalid("invalid stored range")
                    results.add(nets[0])
                return results

            known, foreign = ranges("native_pool"), ranges("quarantine")
            active = next((net for net in known if int(net.network_address) == row[0]), None)
            if active is None:
                raise Invalid("missing active native pool")
            reserved = connection.execute(
                "SELECT n.first,n.last FROM issue_chain c JOIN native_pool n ON n.first=c.pool WHERE c.root=? AND c.ordinal>0 ORDER BY c.ordinal", (row[0],)
            )
            chain = [next(ipaddress.summarize_address_range(ipaddress.IPv4Address(first), ipaddress.IPv4Address(last))) for first, last in reserved]
            return active, known, foreign, chain
        finally:
            connection.close()
    except (sqlite3.Error, OSError):
        raise Invalid("cannot verify native FakeIP store and checkpoint") from None


def verify_capture(profile, protected):
    for inbound in profile.get("inbounds", []):
        if inbound.get("sniff_override_destination"):
            raise Invalid("pre-routing destination override is incompatible with quarantine")
        if inbound.get("type") != "tun":
            continue
        for key in ("route_address_set", "route_exclude_address_set"):
            if inbound.get(key):
                raise Invalid("dynamic TUN prefix sets require a separately verified OS quarantine")
        for key in ("route_address", "route_exclude_address"):
            values = inbound.get(key, [])
            if isinstance(values, str):
                values = [values]
            try:
                prefixes = [ipaddress.ip_network(v, strict=False) for v in values]
            except (TypeError, ValueError):
                raise Invalid("invalid TUN route prefix") from None
            v4 = [p for p in prefixes if p.version == 4]
            if key == "route_address" and values and any(not any(n.subnet_of(p) for p in v4) for n in protected):
                raise Invalid("TUN include list must cover every historical and active FakeIP range")
            if key == "route_exclude_address" and any(p.overlaps(n) for n in protected for p in v4):
                raise Invalid("TUN route exclusion intersects FakeIP quarantine")


def protect_rollback(profile, protected, fallback, directory):
    dns = profile["dns"]
    fake = fake_server(profile)
    tag = fake.get("tag") or str(dns["servers"].index(fake))
    # Removing a positional server also changes implicit numeric tags. Require
    # explicit surviving tags instead of guessing how a deployment names them.
    remaining = [s for s in dns["servers"] if s is not fake]
    if not remaining or any(not isinstance(s, dict) or not s.get("tag") for s in remaining):
        raise Invalid("rollback requires explicitly tagged real DNS servers in the legacy profile")
    known = {s["tag"] for s in remaining}
    if fallback is not None and fallback not in known:
        raise Invalid("rollback DNS tag must identify an existing real resolver")
    if tag in known:
        raise Invalid("ambiguous DNS tag")
    for key in ("final", "direct_mode_server"):
        if dns.get(key) == tag or (key == "final" and not dns.get(key) and dns["servers"][0] is fake):
            if fallback is None:
                raise Invalid("specify --rollback-dns for the former default FakeIP resolver")
            dns[key] = fallback
    dns["servers"] = remaining
    dns["rules"] = [r for r in dns.get("rules", []) if not (r.get("action", "route") == "route" and r.get("server") == tag)]

    def reject_remaining_ref(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("domain_resolver", "default_domain_resolver") and (v.get("server") if isinstance(v, dict) else v) == tag:
                    raise Invalid("replace the explicit FakeIP bootstrap resolver with a real DNS resolver first")
                if k == "probe_domain_resolvers" and isinstance(v, dict) and any((r.get("server") if isinstance(r, dict) else r) == tag for r in v.values()):
                    raise Invalid("replace the explicit FakeIP probe resolver first")
                if node.get("action") == "resolve" and k == "server" and v == tag:
                    raise Invalid("replace the explicit FakeIP route resolver first")
                reject_remaining_ref(v)
        elif isinstance(node, list):
            for item in node:
                reject_remaining_ref(item)

    reject_remaining_ref(profile)
    route = profile.setdefault("route", {})
    blocked = [str(n) for n in sorted(protected)]
    blocked.extend(str(ipaddress.IPv6Network((int(ipaddress.IPv6Address("::ffff:0:0")) + int(n.network_address), 96 + n.prefixlen))) for n in sorted(protected))
    route.setdefault("rules", []).insert(0, {"action": "reject", "ip_cidr": blocked})
    cache = profile.setdefault("experimental", {}).setdefault("cache_file", {})
    cache.update(path=str(directory / "rollback-cache.db"), store_fakeip=False)


def private_json(path, value):
    # No existing source, configuration or database may be replaced.
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8") as file:
        json.dump(value, file, ensure_ascii=False, indent=2)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())


def prepare(args):
    old = loads_profile(args.legacy)
    native = loads_profile(args.native)
    old_pool = prefix(fake_server(old)["inet4_range"])
    server = fake_server(native)
    desired = prefix(args.pool)
    if not 8 <= desired.prefixlen <= 30:
        raise Invalid("native issuing pool must be /8 through /30")
    cache = native.get("experimental", {}).get("cache_file", {})
    if cache.get("enabled") is not True or cache.get("store_fakeip") is not True:
        raise Invalid("native template requires enabled persistent FakeIP storage")
    path = (args.workdir / cache.get("path", "cache.db")).resolve()
    previous, recorded, quarantine, previous_reserves = native_history(path)
    current = server.get("migration", {})
    foreign = {old_pool, *map(prefix, args.historical_pool), *map(prefix, current.get("legacy_inet4_ranges", [])), *quarantine}
    legacy_cache = old.get("experimental", {}).get("cache_file", {})
    if legacy_cache.get("enabled"):
        try:
            observed = recorded_prefixes((args.workdir / legacy_cache.get("path", "cache.db")).resolve())
        except (Unsupported, OSError, ValueError):
            raise Invalid("cannot verify the stopped legacy cache; recover a valid read-only copy or quarantine its complete known history using fresh storage") from None
        if observed:
            foreign.update(observed)
    if any(n.overlaps(desired) for n in foreign):
        raise Invalid("a new native pool must be disjoint from all legacy ranges")
    if desired != previous and any(n.overlaps(desired) for n in recorded):
        raise Invalid("a former native range cannot be reissued")
    reserves = previous_reserves.copy() if previous == desired else []
    proposed = list(map(prefix, args.reserve_pool))
    if prefix(server["inet4_range"]) == desired:
        proposed = list(map(prefix, current.get("reserve_inet4_ranges", []))) + proposed
    for net in proposed:
        if net in reserves:
            continue
        if not 8 <= net.prefixlen <= 30 or any(net.overlaps(x) for x in {desired, *recorded, *foreign, *reserves}):
            raise Invalid("new reserves must be fresh, aligned /8 through /30 and disjoint from all other known ranges")
        reserves.append(net)
    if len(reserves) > 64 or len(foreign) > 256 or any(n.overlaps(x) for n in reserves for x in foreign):
        raise Invalid("too many ranges or a previously registered reserve overlaps legacy quarantine")
    server["inet4_range"] = str(desired)
    server["migration"] = {"legacy_inet4_ranges": [str(n) for n in sorted(foreign)]}
    if reserves:
        server["migration"]["reserve_inet4_ranges"] = [str(n) for n in reserves]
    if previous is not None and desired != previous:
        server["migration"]["rotate_from"] = str(previous)
    protected = {desired, *foreign, *recorded, *reserves}
    verify_capture(native, protected)
    verify_capture(old, protected)
    destination = args.output_dir.resolve()
    protect_rollback(old, protected, args.rollback_dns, destination)
    if os.name == "nt":
        from fakeip_windows import private_directory
        try:
            private_directory(destination)
        except OSError:
            raise Invalid("cannot create a new private NT directory on a local fixed volume with persistent ACLs") from None
    else:
        destination.mkdir(mode=0o700, exist_ok=False)
    try:
        private_json(destination / "native.json", native)
        private_json(destination / "rollback.json", old)
    except BaseException:
        for name in ("native.json", "rollback.json"):
            (destination / name).unlink(missing_ok=True)
        destination.rmdir()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--legacy", type=Path, required=True, help="last known sing-box config (read only)")
    parser.add_argument("--native", type=Path, required=True, help="otherwise supported native config template")
    parser.add_argument("--pool", required=True, help="fresh IPv4 range reserved for this client population")
    parser.add_argument("--reserve-pool", action="append", default=[], help="additional fresh range for automatic overflow, in order (repeatable)")
    parser.add_argument("--historical-pool", action="append", default=[], help="every additional historical or uncertain IPv4 range (repeatable)")
    parser.add_argument("--rollback-dns", help="explicit real DNS tag when replacing a default FakeIP resolver")
    parser.add_argument("--workdir", type=Path, default=Path.cwd(), help="unchanged runtime working directory for relative paths")
    parser.add_argument("--output-dir", type=Path, required=True, help="new private directory for both profiles")
    try:
        prepare(parser.parse_args())
    except Invalid as error:
        parser.exit(1, f"FakeIP transition: {error}\n")
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        parser.exit(1, "FakeIP transition: cannot prepare private profiles from these inputs\n")
    print("Prepared native.json and rollback.json. Use the same runtime working directory for both profiles.")


if __name__ == "__main__":
    main()
