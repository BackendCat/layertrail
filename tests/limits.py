"""Exercise both limits with small compressed fixtures and bounded memory."""
import hashlib
import subprocess
import sys
import tarfile
import zlib

from check import PROGRAM
from images import digest, encode, tar


def scan(chunk, count, tail, reason):
    checksum = hashlib.sha256()
    packed = zlib.compressobj(level=1, wbits=31)
    parts = []
    for _ in range(count):
        checksum.update(chunk)
        parts.append(packed.compress(chunk))
    checksum.update(tail)
    parts.extend([packed.compress(tail), packed.flush()])
    config = encode({"os": "linux", "rootfs": {"type": "layers", "diff_ids": ["sha256:" + checksum.hexdigest()]}})
    name = digest(config, bare=True) + ".json"
    manifest = encode([{"Config": name, "Layers": ["layer.tar"]}])
    source = tar([(name, config), ("layer.tar", b"".join(parts)), ("manifest.json", manifest)])
    result = subprocess.run([PROGRAM], input=source, capture_output=True, timeout=600)
    if reason:
        assert result.returncode == 2 and not result.stdout and reason in result.stderr, result.stderr[:100]
    else:
        assert result.returncode == 0 and b"0 hidden file versions" in result.stdout, result.stderr[:100]
    print(count * len(chunk) + len(tail), "decoded bytes,", reason.decode() or "accepted")


if __name__ == "__main__":
    scan(bytes(1 << 20), 513, b"", b"")
    member = tarfile.TarInfo("metadata")
    member.type = tarfile.XGLTYPE
    scan(member.tobuf() * 1000, 2001, bytes(1024), b"tar header limit")
    if "--large" in sys.argv:
        scan(bytes(1 << 20), 16384, bytes(512), b"expanded image limit")
