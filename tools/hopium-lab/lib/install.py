"""Install immutable per-role binary sets from a bounded stdin archive."""

import hashlib
import os
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path


def validate(root, sha):
    manifest = root / "ROLE.SHA256"
    if hashlib.sha256(manifest.read_bytes()).hexdigest() != sha:
        raise ValueError("bad role manifest")
    for line in manifest.read_text().splitlines():
        expected, name = line.split("  ", 1)
        p = root / name
        if not p.resolve().is_relative_to(root) or p.is_symlink():
            raise ValueError("unsafe payload")
        with p.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != expected:
                raise ValueError("checksum mismatch")
    return sha


def install(base, sha, stream):
    if len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha):
        raise ValueError("bad hash")
    base.mkdir(exist_ok=True, mode=0o700, parents=True)
    if base.is_symlink() or base.stat().st_uid != os.geteuid() or base.stat().st_mode & 0o022:
        raise ValueError("unsafe base")
    root = base / sha
    if root.is_symlink():
        raise ValueError("unsafe root")
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        folder = Path(tmp) / "release"
        folder.mkdir(mode=0o700)
        size = 0
        with tarfile.open(fileobj=stream, mode="r|*") as tar:
            for m in tar:
                size += m.size
                if (
                    size > 300 * 1024**2
                    or not m.isfile()
                    or not (folder / m.name).resolve().is_relative_to(folder)
                ):
                    raise ValueError("unsafe member")
                p = folder / m.name
                p.parent.mkdir(exist_ok=True, parents=True, mode=0o700)
                with p.open("xb") as f:
                    shutil.copyfileobj(tar.extractfile(m), f)
                p.chmod(0o700 if m.name.startswith("bin/") else 0o600)
        validate(folder, sha)
        if not root.exists():
            folder.rename(root)
    return validate(root, sha)


if __name__ == "__main__":
    os.umask(0o077)
    print(install(Path("/opt/hopium-lab"), sys.argv[1], sys.stdin.buffer))
