"""Member boundaries need not coincide with tar or decoder boundaries."""
import gzip
import random
import shutil
import struct
import subprocess
import unittest
import zlib

from check import entries, report, run
from images import digest, image, tar


def saved(block, packed):
    return tar([(name, packed if name.endswith("layer.tar") else body)
                for name, body in entries(image([block]))])


class Stream(unittest.TestCase):
    def test_gzip(self):
        rng = random.Random(8192)
        payload = rng.randbytes(320001) + (b"example" * 150000) + rng.randbytes(500000)
        block = tar([("item", payload), ("after", b"ok")])
        for strategy in (0, zlib.Z_FIXED, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE):
            encoder = zlib.compressobj(6, zlib.DEFLATED, 31, 8, strategy)
            first = encoder.compress(block[:500100]) + encoder.flush()
            header = first[:3] + bytes([30]) + first[4:10] + b"\x02\0abname\0test\0"
            first = header + struct.pack("<H", zlib.crc32(header) & 65535) + first[10:]
            data = first + gzip.compress(b"") + gzip.compress(block[500100:])
            self.assertEqual(gzip.decompress(data), block)
            rows = report(saved(block, data))["visible"]
            self.assertEqual(rows[0]["sha256"], digest(payload, bare=True))
            self.assertEqual(rows[1]["header"], 512 + (len(payload) + 511) // 512 * 512)
            for i in [3, len(header), len(first) - 8, len(data) - 1]:
                bad = data[:i] + bytes([data[i] ^ 128]) + data[i+1:]
                run(saved(block, bad), code=2)
            run(saved(block, data[:-1]), code=2)
            run(saved(block, data + b"x"), code=2)

    def test_short_periods(self):
        """A copy from a few bytes back reads what it has just written. Layers of up to 4 MiB go to Rattle's own inflate."""
        payload = b"".join(bytes(range(period)) * (700 // period) for period in range(1, 40))
        block = tar([("item", payload), ("rest", bytes(5 << 20))])
        self.assertEqual(report(saved(block, gzip.compress(block)))["visible"][0]["sha256"], digest(payload, bare=True))

    def test_expansion(self):
        block = tar([("file", bytes(5 << 20))])
        self.assertEqual(report(image([block], oci=True, compressed=True))["visible"][0]["size"], 5 << 20)

    @unittest.skipUnless(shutil.which("zstd"), "needs zstd")
    def test_window(self):
        payload = random.Random(543).randbytes(800000) * 17
        block = tar([("item", payload)])
        frame = subprocess.check_output(["zstd", "-q", "-c", "-T1", "-3"], input=block, timeout=10)
        skip = struct.pack("<II", 0x184d2a50, 400000) + bytes(400000)
        self.assertEqual(report(saved(block, skip + frame))["visible"][0]["sha256"], digest(payload, bare=True))
        for bad in (frame[:-1], frame + skip[:-1], frame[:-1] + bytes([frame[-1] ^ 1])):
            self.assertIn("zstd", run(saved(block, bad), code=2))


if __name__ == "__main__":
    unittest.main()
