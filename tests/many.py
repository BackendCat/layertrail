"""Measure how much the inventory adds when a layer holds many files."""
import hashlib
import json
import subprocess
import sys
import threading
import time
import zlib

from check import PROGRAM
from images import digest, encode, tar
from speed import header, monitor


def measure(count, changes=False):
    body = bytes(81920)
    payload = digest(body, bare=True)
    z = zlib.compressobj(1, wbits=31)
    checksum = hashlib.sha256()
    data = bytearray()
    for i in range(count):
        block = header(f"item-{i}", len(body)) + body
        checksum.update(block)
        data.extend(z.compress(block))
    checksum.update(bytes(1024))
    data.extend(z.compress(bytes(1024)))
    data.extend(z.flush())
    ids = ["sha256:" + checksum.hexdigest()]
    files = [("layer.tar", bytes(data))]
    additions = []
    if changes:
        # Change names on both sides of the 32-bit offset boundary.
        for i in range(count):
            if i % 4 == 0:
                additions.append((f".wh.item-{i}", b""))
            if i % 4 == 1:
                additions.append((f"item-{i}", b"new"))
        upper = tar(additions)
        files.append(("upper.tar", upper))
        ids.append(digest(upper))
    config = encode({"os": "linux", "rootfs": {"type": "layers", "diff_ids": ids}})
    key = digest(config, bare=True) + ".json"
    manifest = encode([{"Config": key, "Layers": [name for name, _ in files]}])
    source = tar(files + [(key, config), ("manifest.json", manifest)])
    peak = [0]
    stop = threading.Event()
    start = time.monotonic()
    with subprocess.Popen([PROGRAM, "--json"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        thread = threading.Thread(target=monitor, args=(p.pid, peak, stop), daemon=True)
        thread.start()
        out, _ = p.communicate(source, timeout=900)
        stop.set()
        thread.join()
        assert p.returncode == 0
    elapsed = time.monotonic() - start
    report = json.loads(out)
    for group in ("visible", "hidden"):
        assert all(row["visible"] == (group == "visible") for row in report[group])
    rows = sorted(report["visible"] + report["hidden"], key=lambda row: row["id"])
    assert len(rows) == count + len(additions)
    for i, row in enumerate(rows[:count]):
        assert row["path"] == f"item-{i}" and row["sha256"] == payload
        assert row["header"] == (512 + len(body)) * i and row["id"] == i
        reason = {0: "deleted", 1: "replaced"}.get(i % 4) if changes else None
        assert row["reason"] == reason and row["visible"] == (reason is None)
        assert row["hidden_by"] == (2 if reason else None)
    for i, (name, value) in enumerate(additions):
        row = rows[count + i]
        assert row["path"] == name and row["id"] == count + i and row["layer"] == 2
        assert row["reason"] == (None if value else "marker")
        assert row["sha256"] == (digest(value, bare=True) if value else None)
    print(len(rows), "rows", sum(layer["bytes"] for layer in report["layers"]), "bytes",
          round(elapsed, 3), "s", peak[0], "KiB sampled peak RSS")


if __name__ == "__main__":
    measure(int(sys.argv[1]) if len(sys.argv) > 1 else 65536, "--changes" in sys.argv[2:])
