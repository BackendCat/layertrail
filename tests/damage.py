"""Break one two-layer OCI image at each boundary. Reseal enclosing
checksums and sizes when testing a fault inside a record."""
import gzip
import io
import json
import random
import tarfile
import unittest
import zlib

from check import entries, report, run
from images import digest, encode, image, tar


def changed(body, at, data):
    return body[:at] + data + body[at + len(data):]


def flip(body, at):
    return changed(body, at, bytes([body[at] ^ 1]))


def field(body, start, at, value):
    body = changed(body, start + at, value)
    body = changed(body, start + 148, b" " * 8)
    check = sum(body[start:start+512])
    return changed(body, start + 148, ("%06o" % check).encode() + b"\0 ")


class Damage(unittest.TestCase):
    def test_regions(self):
        path = "dir/" + "a" * 120
        payload = random.Random(912).randbytes(600123)
        base = tar([(path, payload), ("old", b"initial")])
        upper = tar([("dir/.wh." + path[4:], b""), ("old", b"later")])

        def make(one=base, two=upper):
            return image([one, two], oci=True, compressed=True)

        source = make()
        self.assertEqual(sorted(r["reason"] for r in report(source)["hidden"] if not r["synthetic"]),
                         ["deleted", "marker", "replaced"])
        with tarfile.open(fileobj=io.BytesIO(source)) as outer:
            meta, first, second, manifest, index, layout = list(outer)
        with tarfile.open(fileobj=io.BytesIO(base)) as archive:
            item, old = list(archive)
        h = item.offset_data - 512
        end = old.offset_data + 512
        cases = {
            "outer checksum": flip(source, 148),
            "outer type": field(source, 0, 156, b"6"),
            "outer size": field(source, 0, 124, b"7" * 11),
            "outer padding": flip(source, meta.offset_data + meta.size),
            "outer end": flip(source, len(source) - 1),
            "outer truncation": source[:layout.offset_data + 1024],
            "layout version": flip(source, layout.offset_data),
            "index": flip(source, index.offset_data),
            "manifest": flip(source, manifest.offset_data),
            "config": flip(source, meta.offset_data),
            "second blob": flip(source, second.offset_data),
            "stored digest": flip(source, first.offset_data + 4),
            "PAX length": make(flip(base, 512)),
            "PAX padding": make(flip(base, h - 1)),
            "member checksum": make(flip(base, h + 148)),
            "member type": make(field(base, h, 156, b"6")),
            "mode": make(field(base, h, 100, b"8")),
            "member size": make(field(base, h, 124, b"7" * 11)),
            "magic": make(field(base, h, 257, b"bad")),
            "payload padding": make(flip(base, item.offset_data + item.size)),
            "after chunk": make(flip(base, old.offset)),
            "end block": make(flip(base, end)),
            "extra tail": make(flip(base, len(base) - 1)),
            "one end block": make(base[:end + 512]),
            "partial end": make(base[:-1]),
            "whiteout payload": make(base, tar([("dir/.wh." + path[4:], b"x"), ("old", b"later")])),
        }
        # Python tarfile checks header sums, but accepts nonzero padding
        # and additional data after end blocks. We require both to be zero.
        with self.assertRaises(tarfile.ReadError):
            entries(cases["outer checksum"])
        for name in ("outer padding", "outer end"):
            self.assertEqual(entries(cases[name]), entries(source))
        with self.assertRaises(tarfile.HeaderError):
            tarfile.TarInfo.frombuf(flip(base[h:h+512], 148), "utf8", "strict")
        self.assertEqual(entries(flip(base, item.offset_data + item.size)), entries(base))
        pairs = entries(source)
        key, raw = pairs[1]
        for label, packed in {
            "gzip header": flip(raw, 0), "gzip flags": changed(raw, 3, b"\x80"),
            "gzip crc": flip(raw, len(raw) - 8), "gzip size": flip(raw, len(raw) - 4),
            "short gzip": raw[:-1], "trailing data": raw + b"x",
            "deflate block": changed(raw, 10, b"\x07"),
            "decoded digest": gzip.compress(flip(base, item.offset_data + 262144), mtime=0),
        }.items():
            if label == "decoded digest":
                self.assertNotEqual(digest(gzip.decompress(packed)), digest(base))
            elif label == "gzip flags":
                # The gzip reader in Python can ignore reserved flags.
                with self.assertRaises(zlib.error):
                    zlib.decompress(packed, wbits=31)
            else:
                with self.assertRaises((gzip.BadGzipFile, EOFError, zlib.error)):
                    gzip.decompress(packed)
            items = list(pairs)
            doc = json.loads(items[3][1])
            doc["layers"][0].update(size=len(packed), digest=digest(packed))
            items[1] = ("blobs/sha256/" + digest(packed, bare=True), packed)
            data = encode(doc)
            top = json.loads(items[4][1])
            top["manifests"][0].update(size=len(data), digest=digest(data))
            items[3] = ("blobs/sha256/" + digest(data, bare=True), data)
            items[4] = ("index.json", encode(top))
            cases[label] = tar(items)
        for name, bad in cases.items():
            with self.subTest(region=name):
                error = run(bad, "--json", code=2)
                if name == "decoded digest":
                    self.assertIn("diff_id", error)
                if name == "stored digest":
                    self.assertIn("descriptor digest", error)
        print(len(cases), "damaged variants")


if __name__ == "__main__":
    unittest.main()
