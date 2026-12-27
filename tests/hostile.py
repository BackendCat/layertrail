"""Synthetic archives. No network or engine."""
import base64
import gzip
import io
import json
import os
import struct
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from check import PROGRAM, entries, report, run
from images import OCI, image, tar, digest, encode


def edit_manifest(source, change):
    files = dict(entries(source))
    index = json.loads(files["index.json"])
    desc, = index["manifests"]
    manifest = json.loads(files.pop("blobs/sha256/" + desc["digest"][7:]))
    change(manifest)
    raw = encode(manifest)
    desc.update(size=len(raw), digest=digest(raw))
    files["blobs/sha256/" + desc["digest"][7:]] = raw
    files["index.json"] = encode(index)
    return tar(files.items())


def extended(attributes):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", pax_headers=attributes) as archive:
        archive.addfile(tarfile.TarInfo("entry"))
    return out.getvalue()


class Hostile(unittest.TestCase):
    def test_types(self):
        block = tar([("entry", b"dummy")])
        source = image([block], oci=True)
        for kind, error in [("layer.v1.tar+fiction", "media type"), ("layer.v1.tar+encrypted", "encrypted")]:
            edited = edit_manifest(source, lambda m: m["layers"][0].update(mediaType=OCI + kind))
            self.assertIn(error, run(edited, code=2))
        # Public images name a compression that isn't the one of the bytes. Engines read them.
        frame = b"\x28\xb5\x2f\xfd\xa0" + struct.pack("<I", len(block)) + (8 * len(block) + 1).to_bytes(3, "little") + block
        for stored in (block, gzip.compress(block), frame):
            source = image([block], oci=True, compressed=lambda _: stored)
            for kind in ("tar", "tar+gzip", "tar+zstd"):
                edited = edit_manifest(source, lambda m: m["layers"][0].update(mediaType=OCI + "layer.v1." + kind))
                self.assertEqual(report(edited)["layers"][0]["sha256"], digest(stored, bare=True))
        repeated = image([block, block], oci=True)
        self.assertIn(b"1 repeated layer", run(repeated))
        self.assertEqual(report(repeated)["repeated_layers"], 1)

    def test_sources(self):
        layer = tar([("entry", b"dummy")])
        files = dict(entries(image([layer])))
        record, = json.loads(files["manifest.json"])
        descriptor = dict(digest=digest(layer), size=len(layer), mediaType=OCI + "layer.v1.tar")
        record["LayerSources"] = {digest(layer): descriptor}

        def source():
            files["manifest.json"] = encode([record])
            return tar(files.items())

        self.assertEqual(report(source())["layers"][0]["sha256"], digest(layer, bare=True))
        descriptor["digest"] = digest(b"wrong")
        self.assertIn("descriptor digest", run(source(), code=2))
        descriptor["mediaType"] += "+encrypted"
        self.assertIn("encrypted", run(source(), code=2))

    def test_inline(self):
        block = tar([("x", b"sample")])
        source = image([block], oci=True)
        data = base64.b64encode(block).decode()
        for encoded in (data, data[:-1], "A" + data[1:], data + " "):
            revised = edit_manifest(source, lambda m: m["layers"][0].update(data=encoded))
            if encoded == data:
                self.assertEqual(report(revised)["visible"][0]["path"], "x")
            else:
                self.assertIn("inline descriptor", run(revised, code=2))

    def test_growth(self):
        """Few stored bytes may not keep the program busy for minutes."""
        def zeros(mib):
            head = tarfile.TarInfo("zeros")
            head.size = mib << 20
            return head.tobuf() + bytes(head.size + 1024)

        def frame(mib):
            """Zstandard of zeros: 4 bytes for each 128 KiB."""
            head = tarfile.TarInfo("zeros")
            head.size = mib << 20
            head = head.tobuf()
            packed = b"\x28\xb5\x2f\xfd\x00\x58" + (len(head) << 3).to_bytes(3, "little") + head
            packed += (((131072 << 3) | 2).to_bytes(3, "little") + b"\0") * (8 * mib)
            return packed + ((1024 << 3) | 3).to_bytes(3, "little") + b"\0"

        # One layer of Zstandard, and one of gzip that is named many times.
        self.assertIn("expanded image limit", run(image([b"x"], oci=True, compressed=lambda _: frame(700)), code=2))
        block = zeros(60)
        self.assertIn("expanded image limit", run(image([block] * 11, oci=True, compressed=True), code=2))
        self.assertIn(b"in 8 layers", run(image([block] * 8, oci=True, compressed=True)))
        # What is stored in full may be larger than that.
        block = zeros(300)
        self.assertIn(b"in 2 layers", run(image([block] * 2, oci=True)))

    def test_controls_and_privacy(self):
        def config(c):
            c["config"]["Env"] = ["COLOR=privatevalue", "bad name=privatevalue"]
            c["history"][0]["created_by"] = "/bin/sh -c #(nop)  ARG NAME=privatevalue"
            c["history"][2]["created_by"] = "RUN |2 A=privatevalue B=privatevalue echo privatevalue"

        odd = "d/\x1b[31m\n\u202e\U0001f321.key"
        base = tar([(odd, b"privatevalue"), ("normal", b"x"), ("old", b"y"), ("id_rsa", b"s")])
        upper = tar([("d/.wh." + odd[2:], b""), (".wh.old", b""), ("normal", b"z"), ("id_rsa", b"new")])
        archive = image([base, upper], adjust=config)
        for args in [(), ("--history",), ("--json", "--history"), ("--history", "--list")]:
            raw = run(archive, *args)
            self.assertNotIn(b"privatevalue", raw)
            self.assertNotIn(b"\x1b", raw)
            self.assertTrue(raw.isascii())
        result = report(archive, "--history")
        self.assertIn(odd, [r["path"] for r in result["hidden"]])
        self.assertEqual(result["env"], ["COLOR", "?"])
        self.assertEqual(result["history"][0]["args"], ["NAME"])
        self.assertEqual(result["history"][2]["args"], ["A", "B"])
        lines = run(archive).splitlines()
        self.assertRegex(lines[0], rb'^deleted "d/.* - look here$')
        self.assertRegex(lines[1], rb'^replaced "id_rsa" .* - look here$')
        self.assertEqual(lines[2:4], [b'deleted "old" from layer 1 step 2 unknown by layer 2 step 3 RUN',
                                      b'replaced "normal" from layer 1 step 2 unknown by layer 2 step 3 RUN'])
        self.assertEqual(report(archive, "--fail-if-hidden", "*.key", "--fail-if-hidden", "d/*",
                                code=1)["matches"], 1)

    def test_components(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, data in entries(image([tar([("x", b"v")])])):
                dest = root / name
                dest.parent.mkdir(exist_ok=True)
                dest.write_bytes(data)
            self.assertEqual(len(report(b"", directory)["visible"]), 1)
            path = root / "0/layer.tar"
            path.rename(root / "blob")
            path.symlink_to("../blob")
            run(b"", directory, code=2)
            path.unlink()
            os.mkfifo(path)
            run(b"", directory, code=2)

    def test_stdout_error(self):
        with open("/dev/full", "wb") as sink:
            result = subprocess.run([PROGRAM], input=image([]), stdout=sink,
                                    stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"stdout", result.stderr)

    def test_closed_reader(self):
        """head has read enough. That is no trouble to report, but the answer isn't complete."""
        reader, writer = os.pipe()
        os.close(reader)
        result = subprocess.run([PROGRAM], input=image([]), stdout=writer, stderr=subprocess.PIPE, timeout=10)
        os.close(writer)
        self.assertEqual((result.returncode, result.stderr), (2, b""))

    def test_global(self):
        self.assertEqual(report(image([extended({"uid": "22", "mtime": "1.5"})]))
                         ["visible"][0]["path"], "entry")
        for key in ("size", "path", "linkpath", "GNU.sparse.name"):
            self.assertIn("global PAX", run(image([extended({key: "99"})]), code=2))

    def test_limits(self):
        # Counts valid empty members before reaching any checks on inner tar.
        source = entries(image([tar([])]))
        name, layer = source[1]
        source[1] = name, gzip.compress(b"") * 4096 + gzip.compress(layer)
        self.assertIn("member limit", run(tar(source), code=2))
        name, _ = source[-1]
        source[-1] = name, b"[" * 10000 + b"]" * 10000
        self.assertIn("JSON", run(tar(source), code=2))

    def test_size_override(self):
        # The header says zero. Local PAX says three. A comment that looks
        # like an assignment has no effect on the following member.
        ext = tarfile.TarInfo("PaxHeader")
        ext.type = tarfile.XHDTYPE
        plain = tarfile.TarInfo("file").tobuf()
        other = tarfile.TarInfo("next").tobuf()

        def make(body):
            ext.size = len(body)
            return ext.tobuf() + body.ljust(512, b"\0") + plain + b"abc".ljust(512, b"\0") + other + bytes(1024)

        source = image([make(b"18 comment=size=9\n9 size=3\n")])
        rows = report(source)["visible"]
        self.assertEqual([(r["header"], r["size"]) for r in rows], [(1024, 3), (2048, 0)])
        self.assertEqual(rows[0]["sha256"], digest(b"abc", bare=True))
        padded = report(image([make(b"9 size=4\n")]))
        self.assertEqual(padded["visible"][0]["sha256"], digest(b"abc\0", bare=True))
        for bad in [b"9 size=3\n9 size=3\n", b"9 size=0\n", b"18 comment=size=9\n"]:
            run(image([make(bad)]), code=2)

    def test_sparse(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "holes"
            with path.open("wb") as out:
                for i in range(9):
                    out.seek(i * 32768)
                    out.write(b"spread")
                out.truncate(1 << 20)
            expected = digest(path.read_bytes(), bare=True)
            for version in ("gnu", "0.0", "0.1", "1.0"):
                fmt = ["--format=gnu"] if version == "gnu" else ["--format=pax", "--sparse-version=" + version]
                block = subprocess.check_output(["tar", *fmt, "--sparse", "-cf", "-", "holes"],
                                                cwd=folder, timeout=10)
                with self.subTest(version=version):
                    row, = report(image([block]))["visible"]
                    self.assertEqual((row["path"], row["size"], row["sha256"]), ("holes", 1 << 20, expected))
                    if version == "gnu":
                        self.assertEqual(block[482], 1)
                        self.assertGreater(row["offset"], 512)
                        run(image([block[:1016] + b"!" + block[1017:]]), code=2)
                    if version == "1.0":
                        start = row["offset"] - 512
                        changed = block[:start] + b"9" * 8 + block[start + 8:]
                        self.assertIn("sparse", run(image([changed]), code=2))


if __name__ == "__main__":
    unittest.main()
