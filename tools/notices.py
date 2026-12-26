"""Collect dependency notices for the linked scanner from local sources."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache"
PARTS = """
bumpalo crossbeam fdlibm flume rustix
lean-zip fdeflate image-webp libdeflate miniz_oxide zlib zlib-ng zlib-rs zstd
sha2
""".split()


def texts(directory):
    for path in sorted(directory.rglob("*")):
        name = path.name.lower()
        if name.startswith(("license", "notice", "copying", "copyright")) or name.endswith("license"):
            if path.is_file() and path.suffix != ".rt":
                yield path


def collect():
    upstream = CACHE / "upstream"
    rattle = upstream / "rattle"
    yield upstream / "LICENSE"
    yield upstream / "NOTICE"
    yield rattle / "NOTICE"
    yield from texts(rattle / "library")
    yield from texts(rattle / "examples/zlib")
    for part in PARTS:
        folder = rattle / "third_party" / part
        notices = list(texts(folder))
        if not notices:
            raise FileNotFoundError(folder)
        yield from notices
    yield ROOT / "third_party/zstd_decoder/LICENSE"
    yield ROOT / "third_party/zstd_decoder/LICENSE-LIBZSTD"


if __name__ == "__main__":
    out = sys.stdout.buffer
    out.write((ROOT / "THIRD-PARTY.md").read_bytes())
    out.write(b"\n===== BackendCat/attested v0.1.0 and BackendCat/passhash v0.2.0 =====\n\n")
    out.write((ROOT / "LICENSE").read_bytes())
    for notice in collect():
        name = notice.relative_to(ROOT).as_posix().removeprefix(".cache/")
        out.write(b"\n===== " + name.encode() + b" =====\n\n")
        out.write(notice.read_bytes())
        out.write(b"\n")
