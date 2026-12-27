"""One large regular file, a late manifest, independent SHA-256 and Linux RSS samples.
Usage: python3 tests/speed.py [MiB] [folder file pipe plain ...]
The plain case needs the full input size free in TMPDIR.
"""
import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
import time
import threading
import zlib
from pathlib import Path

from check import PROGRAM
from images import digest, encode, tar


def header(name, size):
    member = tarfile.TarInfo(name)
    member.size = size
    return member.tobuf()


def monitor(pid, peak, stop):
    while not stop.is_set():
        try:
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                if line.startswith(("VmHWM:", "VmRSS:")):
                    peak[0] = max(peak[0], int(line.split()[1]))
        except OSError:
            break
        stop.wait(0.02)


def main(count, modes):
    chunk = bytes(1 << 20)
    size = count * len(chunk)
    start = header("sample", size)
    tail = bytes(1024)
    length = len(start) + size + len(tail)
    packed = zlib.compressobj(level=1, wbits=31)
    blocks = [packed.compress(start)]
    payload = hashlib.sha256()
    expected = hashlib.sha256(start)
    for _ in range(count):
        payload.update(chunk)
        expected.update(chunk)
        blocks.append(packed.compress(chunk))
    expected.update(tail)
    blocks.extend([packed.compress(tail), packed.flush()])
    config = encode({"os": "linux", "architecture": "amd64",
                     "rootfs": {"type": "layers", "diff_ids": ["sha256:" + expected.hexdigest()]}})
    name = digest(config, bare=True) + ".json"
    manifest = encode([{"Config": name, "Layers": ["layer.tar"]}])
    meta = [(name, config), ("manifest.json", manifest)]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        layout = root / "layout"
        layout.mkdir()
        entries = [("layer.tar", b"".join(blocks))] + meta
        for key, body in entries:
            (layout / key).write_bytes(body)
        archive = root / "image.tar"
        archive.write_bytes(tar(entries))
        for mode in modes:
            path = {"folder": [layout], "file": [archive], "pipe": [], "plain": []}[mode]
            cmd = [PROGRAM, "--json", *path]
            stop = threading.Event()
            peak = [0]
            before = time.monotonic()
            with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
                watch = threading.Thread(target=monitor, args=(p.pid, peak, stop), daemon=True)
                watch.start()
                if mode == "plain":
                    p.stdin.write(header("layer.tar", length))
                    p.stdin.write(start)
                    for _ in range(count):
                        p.stdin.write(chunk)
                    p.stdin.write(tail)
                    p.stdin.write(tar(meta))
                out, _ = p.communicate(archive.read_bytes() if mode == "pipe" else None, timeout=900)
                assert p.returncode == 0
            seconds = time.monotonic() - before
            stop.set()
            watch.join()
            data = json.loads(out)
            row, = data["visible"]
            assert not data["hidden"] and row["size"] == size and row["offset"] == 512
            assert row["sha256"] == payload.hexdigest() and data["layers"][0]["bytes"] == length
            print(mode, length, "bytes", round(seconds, 3), "s", round(length / 1e6 / seconds, 2),
                  "MB/s", peak[0], "KiB sampled peak RSS", flush=True)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 5120, sys.argv[2:] or ["folder", "file", "pipe", "plain"])
