"""Black-box CLI tests. No daemon or network needed."""

import gzip
import io
import json
import os
import random
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from images import digest, image, tar

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = os.environ.get("LAYERTRAIL_BIN", ROOT / "layertrail")
HARD = tarfile.LNKTYPE
SYM = tarfile.SYMTYPE


def run(block, *args, code=0):
    call = subprocess.run([PROGRAM, *args], input=block, capture_output=True, timeout=20)
    if call.returncode != code:
        raise AssertionError((args, call.returncode, call.stderr[:400]))
    if code == 2:
        assert not call.stdout
        return call.stderr.decode()
    assert not call.stderr, call.stderr[:400]  # Progress is for a terminal only.
    return call.stdout


def report(block, *args, code=0):
    return json.loads(run(block, "--json", *args, code=code))


def entries(block):
    with tarfile.open(fileobj=io.BytesIO(block)) as reader:
        return [(item.name, reader.extractfile(item).read()) for item in reader]


class ImageTests(unittest.TestCase):
    def test_help_shows_how_to_read_the_example(self):
        self.assertIn("layertrail --example | layertrail\n", run(b"", "--help").decode())

    def test_example(self):
        demo = run(b"", "--example")
        self.assertEqual(demo, run(b"", "--example"))
        first, second, config, manifest = entries(demo)
        self.assertEqual([name for name, _ in entries(first[1])], ["app/.env", "app/config.json"])
        self.assertEqual(entries(second[1]), [("app/.wh..env", b""), ("app/config.json", b"{}\n")])
        self.assertEqual(json.loads(manifest[1])[0]["Config"], config[0])
        self.assertEqual(config[0], digest(config[1], bare=True) + ".json")
        summary = run(demo).decode()
        self.assertIn("2 hidden file versions (1 deleted, 1 replaced) in 2 layers", summary)
        page = (ROOT / "README.md").read_text()
        example, = re.findall(r"```text\n\$ \./layertrail --example \| \./layertrail\n(.*?)```", page, re.S)
        self.assertEqual(example, summary)
        run(demo, "--fail-if-hidden", ".env", code=1)
        # Optional cross-check with the versions named on the page.
        for tool, status in (("DIVE", 1), ("GITLEAKS", 0)):
            (args, output), = re.findall("`" + tool.lower() + r" ([^`]+)`.*?```text\n(.*?)```", page, re.S)
            if tool not in os.environ:
                continue
            with tempfile.TemporaryDirectory() as folder:
                Path(folder, "image.tar").write_bytes(demo)
                got = subprocess.run([os.environ[tool], *args.split()], cwd=folder, timeout=20,
                                     capture_output=True, text=True)
            self.assertEqual(got.returncode, status, got.stderr)
            if tool == "DIVE":
                self.assertIn(output, got.stdout)
            else:
                self.assertEqual(output, got.stdout)
        run(b"", "--example", "--json", code=2)
        self.assertIn("stdin is empty", run(b"", code=2))
        for size in range(0, len(demo) - 1024, 256):
            run(demo[:size], code=2)
        self.assertIn("compressed archive", run(gzip.compress(demo), code=2))

    def test_spool(self):
        data = image([tar([("sample", b"body")])])
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ, TMPDIR=directory)
            proc = subprocess.run([PROGRAM], env=env, input=data, capture_output=True, timeout=10)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(list(Path(directory).iterdir()), [])
            with subprocess.Popen([PROGRAM], env=env, stdin=subprocess.PIPE) as scan:
                try:
                    # Leave the pipe open. Wait until bytes reach an unlinked file.
                    scan.stdin.write(data[:1024])
                    scan.stdin.flush()
                    deadline = time.monotonic() + 5
                    while True:
                        files = []
                        for fd in Path(f"/proc/{scan.pid}/fd").iterdir():
                            if int(fd.name) > 2:
                                try:
                                    files.append(fd.stat())
                                except FileNotFoundError:
                                    pass
                        if any(f.st_size >= 1024 and f.st_nlink == 0 for f in files):
                            break
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(0.01)
                    self.assertEqual(list(Path(directory).iterdir()), [])
                finally:
                    scan.kill()
                    scan.wait(timeout=5)
            self.assertEqual(list(Path(directory).iterdir()), [])
            env["TMPDIR"] = str(Path(directory) / "missing")
            proc = subprocess.run([PROGRAM], env=env, input=data, capture_output=True, timeout=10)
            self.assertEqual((proc.returncode, proc.stdout), (2, b""))
            self.assertIn(b"TMPDIR", proc.stderr)

    def test_save_alias(self):
        layer = tar([("thing", b"body")])
        config, _, (name, manifest) = entries(image([layer]))
        target = digest(layer, bare=True) + ".tar"
        alias = "a" * 64 + "/layer.tar"
        def saved(link, selected):
            return tar([config, (target, layer), (alias, (SYM, link)),
                        (name, manifest.replace(b"0/layer.tar", selected.encode()))])
        self.assertEqual(report(saved("../" + target, target))["visible"][0]["path"], "thing")
        for bad in ["../../" + target, "/" + target, "../" + "b" * 64 + ".tar"]:
            run(saved(bad, target), code=2)
        run(saved("../" + target, alias), code=2)

    def test_hints_are_separate_from_policy(self):
        quiet = ["etc/ssl/certs/Root.pem", "usr/share/ca-certificates/company.pem",
                 "etc/pki/ca-trust/main.pem", "lib/certifi/cacert.pem", "lib/tokenize.py", "xdocker/config.json",
                 "pkg/tests/.env", "pkg/__tests__/test.key", "doc/id_rsa", "docs/api.token",
                 "src/testdata/secret", ".env.example", "usr/bin/passwd", "password.py", "etc/shadow", "var/lib/pam/password"]
        loud = ["app/private.pem", "srv/id_ed25519", "app/.env.production", ".npmrc",
                "etc/ssl/private/server.key", "config/credentials.json", ".env",
                "app/.git/config", "root/.docker/config.json", ".git-credentials"]
        archive = image([tar([(p, b"old") for p in quiet + loud]), tar([(p, b"new") for p in quiet + loud])])
        result = report(archive, "--fail-if-hidden", "pkg/tests/*", code=1)
        self.assertEqual({r["path"] for r in result["hidden"] if r["look_here"]}, set(loud))
        self.assertEqual(run(archive).count(b"look here"), len(loud))

    def test_history_origins_and_privacy(self):
        source = image([tar([("key", b"original"), ("alias", (HARD, "./key")),
                             ("other", (HARD, "alias"))]),
                        tar([(".wh.key", b""), ("alias", b"replaced")])], oci=True, compressed=True)
        answer = report(source, "--fail-if-hidden", "k*", code=1)
        self.assertEqual(answer["matches"], 1)
        live = {row["path"]: row for row in answer["visible"]}
        gone = {row["path"]: row for row in answer["hidden"]}
        self.assertEqual(set(live), {"alias", "other"})
        self.assertEqual(set(gone), {"alias", "key", ".wh.key"})
        self.assertEqual(gone["key"]["reason"], "deleted")
        self.assertEqual(gone["alias"]["reason"], "replaced")
        self.assertEqual(gone["alias"]["step"], 2)
        self.assertEqual(live["alias"]["step"], 3)
        self.assertEqual(live["other"]["origin"], gone["key"]["id"])
        self.assertEqual(live["other"]["sha256"], digest(b"original", bare=True))
        run(source, "--extract", "0", code=2)
        self.assertNotIn(b"original", run(source, "--list"))
        self.assertNotIn("history", answer)
        self.assertEqual(len(report(source, "--history")["history"]), 3)
        self.assertFalse(answer["secret_detection"])

    def test_witness_identity(self):
        raw = tar([("x", b"original")])
        legacy = report(image([raw]))
        self.assertIsNone(legacy["manifest_sha256"])
        archive = image([raw], oci=True)
        result = report(archive)
        parts = entries(archive)
        self.assertEqual(result["manifest_sha256"], digest(parts[2][1], bare=True))
        self.assertEqual(legacy["config_sha256"], result["config_sha256"])
        self.assertEqual(result["config_sha256"], digest(parts[0][1], bare=True))
        self.assertEqual(result["visible"][0]["sha256"], digest(b"original", bare=True))
        self.assertNotIn(b"original", run(archive, "--json"))

    def test_masking_and_component_boundaries(self):
        for flip in (False, True):
            extras = [("a/.wh..wh..opq", b""), ("a/new", b"new")]
            base = tar([("a", 0o755), ("a/b/lower", b"bytes"), ("ab/keep", b"k"),
                        ("q", 0o755), ("q/key", b"a"), ("p", b"file"), ("x/child", b"k")])
            upper = tar([("a", 0o700), ("q", 0o711), ("p", 0o755), ("p/new", b"n"),
                         ("x", b"now-file"), *extras[::(-1 if flip else 1)]])
            answer = report(image([base, upper]))
            visible = {row["path"]: row for row in answer["visible"]}
            self.assertEqual(set(visible), {"a", "a/new", "ab", "ab/keep", "q", "q/key", "p", "p/new", "x"})
            self.assertEqual(visible["q"]["mode"], 0o711)
            self.assertEqual(visible["q/key"]["layer"], 1)
            self.assertEqual(visible["x"]["kind"], "file")
            self.assertEqual(visible["p"]["kind"], "directory")
            self.assertTrue(visible["ab"]["synthetic"])
            rows = answer["visible"] + answer["hidden"]
            self.assertEqual(sum(not row["synthetic"] for row in rows), 14)
            self.assertEqual(sorted(row["id"] for row in rows), list(range(len(rows))))

    def test_same_path_and_duplicate_blob(self):
        layer = tar([("d/x", b"a")])
        answer = report(image([layer, layer, tar([("d/.wh.x", b""), ("d/x", b"b")])], oci=True))
        self.assertEqual([r["layer"] for r in answer["hidden"] if r["kind"] == "file"], [1, 2])
        self.assertEqual([r["layer"] for r in answer["visible"] if r["kind"] == "file"], [3])
        self.assertEqual(report(image([layer]), "--fail-if-hidden", "*")["matches"], 0)

    def test_long_names_and_links(self):
        name = "x" * 180
        for fmt in (tarfile.PAX_FORMAT, tarfile.GNU_FORMAT):
            layer = tar([("./a//", 0o755), ("./a/" + name, b"bytes"),
                         ("alias", (HARD, "a/" + name)), ("symlink", (SYM, "/a/" + name))], fmt)
            answer = report(image([layer]))
            self.assertEqual(answer["visible"][1]["path"], "a/" + name)
            self.assertEqual(answer["visible"][2]["origin"], 1)
            self.assertEqual(answer["visible"][3]["sha256"], digest(("/a/" + name).encode(), bare=True))
            self.assertNotIn("target", answer["visible"][3])

    def test_missing_input_is_not_called_a_part_of_a_layout(self):
        with tempfile.TemporaryDirectory() as folder:
            reason = run(b"", str(Path(folder, "private.tar")), code=2)

        self.assertIn("check the path", reason)
        self.assertNotIn("layout", reason)
        self.assertNotIn("private", reason)

    def test_layout_directory(self):
        source = image([tar([("x", b"x")])], oci=True, compressed=True)
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as folder:
            for name, payload in entries(source):
                path = Path(folder) / name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(payload)
            direct = report(b"", folder)
            packed = report(source)
            self.assertIsNone(direct.pop("outside_image"))
            self.assertEqual(packed.pop("outside_image"), {"files": 0, "bytes": 0})
            self.assertEqual(direct, packed)
            original = Path(folder) / "blobs"
            original.rename(Path(folder) / "moved")
            original.symlink_to("moved")
            self.assertIn("part of the OCI layout", run(b"", folder, code=2))

    def test_refusals(self):
        for bad, reason in [
            ([("a", b""), ("./a", b"")], "duplicate"),
            ([("x/../y", b"")], "parent component"),
            ([("/y", b""), ("y", b"")], "duplicate"),
            ([("y/", b"")], "directory suffix"),
            ([("a", (SYM, "/")), ("a/b", b"")], "non-directory"),
            ([("a", (HARD, "b")), ("b", b"")], "hard link"),
            ([("a", b""), (".wh.a", b"")], "late explicit"),
            ([("x/y", b""), (".wh.x", b"")], "late explicit"),
            ([(".wh.", b"")], "whiteout name"),
            ([(".wh.a", b"x")], "invalid whiteout"),
            ([(".wh... ", b"bad")], "invalid whiteout"),
            ([(".wh.../oops", b"")], "marker ancestor"),
        ]:
            with self.subTest(bad=bad):
                error = run(image([tar(bad)]), code=2)
                self.assertIn(reason, error)

    def test_framing(self):
        block = tar([("one", b"original")])
        for changed in (block[:-1], block[:1536], block + b"\0" * 511, block + b"x" * 512,
                        b"z" + block[1:], block[:530] + b"x" + block[531:]):
            with self.subTest(length=len(changed)):
                run(image([changed]), code=2)
        run(image([block]) + block, code=2)

    def test_descriptor_and_diff_id(self):
        layer = tar([("one", b"original")])
        source = image([layer], oci=True, compressed=True)
        parts = entries(source)
        name, payload = parts[1]
        parts[1] = (name, payload[:4] + bytes([payload[4] ^ 1]) + payload[5:])
        self.assertIn("descriptor digest", run(tar(parts), code=2))
        parts[1] = (name, payload[:-1])
        self.assertIn("descriptor size", run(tar(parts), code=2))

        def replace_id(config):
            config["rootfs"]["diff_ids"][0] = digest(b"different")

        self.assertIn("diff_id", run(image([layer], oci=True, adjust=replace_id), code=2))
        self.assertIn("history", run(image([layer], adjust=lambda c: c["history"].pop()), code=2))
        no_history = report(image([layer], adjust=lambda c: c.pop("history")))
        self.assertIsNone(no_history["visible"][0]["step"])

    def test_outside_and_ambiguous_archives(self):
        layer = tar([("key", b"v")])
        source = image([layer])
        items = entries(source)
        extra = tar(items + [("extra", b"bytes")])
        self.assertEqual(report(extra)["outside_image"], {"files": 1, "bytes": 5})
        self.assertIn(b"not scanned: 1 file of the archive outside this image, 5 bytes", run(extra))
        self.assertIn("duplicate path", run(tar(items + [items[0]]), code=2))
        name, payload = items[-1]
        duplicate = payload.replace(b'{"Config"', b'{"Layers": [],"Config"')
        self.assertIn("duplicate JSON", run(tar(items[:-1] + [(name, duplicate)]), code=2))
        two = json.dumps(2 * json.loads(payload)).encode()
        self.assertIn("one image", run(tar(items[:-1] + [(name, two)]), code=2))
        both = tar(items + entries(image([layer], oci=True)))
        self.assertIn("manifests disagree", run(both, code=2))

    def test_corrupt_extensions(self):
        name = "abc" * 55
        pax = tar([(name, b"abc")])
        gnu = tar([(name, b"abc")], tarfile.GNU_FORMAT)
        bad = [
            (pax[:512] + b"99999" + pax[517:], "PAX"),
            (pax[:1024] + bytes(1024), "orphan tar"),
            (gnu[:512 + len(name)] + b"x" + gnu[513 + len(name):], "unterminated GNU"),
            (gnu[:1024] + pax, "conflicting"),
            (pax[:512] + pax[512:].replace(b"path=", b"junk="), "unsupported PAX"),
        ]
        for data, reason in bad:
            with self.subTest(reason=reason):
                self.assertIn(reason, run(image([data]), code=2))

    def test_compression(self):
        import zlib
        block = tar([("x", b"ok")])
        source = entries(image([block]))

        def compressed(data):
            return tar([source[0], (source[1][0], data), source[2]])

        stream = gzip.compress(block, mtime=0)
        header = stream[:3] + b"\x1e" + stream[4:10] + b"\x03\x00abcname\x00note\x00"
        valid = header + struct.pack("<H", zlib.crc32(header) & 65535) + stream[10:]
        multi = gzip.compress(block[:3000]) + gzip.compress(block[3000:])
        for example in (stream, valid, multi):
            self.assertEqual(report(compressed(example))["visible"][0]["sha256"], digest(b"ok", bare=True))
        for bad in (valid[:10] + b"!", stream[:-1], stream + b"extra", stream + gzip.compress(b"x"),
                    multi[:-2], stream[:-8] + bytes(4) + stream[-4:], stream[:3] + b"\x80" + stream[4:]):
            run(compressed(bad), code=2)
        self.assertIn("zstd", run(compressed(b"\x28\xb5\x2f\xfd"), code=2))

    def test_zstd(self):
        # RFC 8878 single segment with one raw block.
        block = tar([("test", b"payload")])
        magic = b"\x28\xb5\x2f\xfd"

        def frame(raw):
            return magic + b"\xa0" + struct.pack("<I", len(raw)) + (8 * len(raw) + 1).to_bytes(3, "little") + raw

        archive = image([block], oci=True, compressed=frame)
        self.assertEqual(report(archive)["visible"][0]["sha256"], digest(b"payload", bare=True))
        for data in (frame(block)[:-1], frame(block) + b"extra", magic + b"\x00\x70" + bytes(3),
                     magic + b"\xa4" + frame(block)[5:] + bytes(4)):
            self.assertIn("zstd", run(image([block], oci=True, compressed=lambda _: data), code=2))
        split = frame(block[:50]) + frame(block[50:])
        skip = struct.pack("<II", 0x184D2A50, 3) + b"xyz"
        self.assertEqual(report(image([block], oci=True, compressed=lambda _: skip + split))
                         ["visible"][0]["sha256"], digest(b"payload", bare=True))
        other = tar([("test", b"changed")])
        self.assertIn("diff_id", run(image([block], oci=True, compressed=lambda _: frame(other)), code=2))

    @unittest.skipUnless(shutil.which("zstd"), "needs zstd to generate compressed blocks")
    def test_compressed_blocks(self):
        rng = random.Random(18768)
        data = b"".join(rng.randbytes(450) + b"synthetic" * 215 for _ in range(875))
        block = tar([("made-up", data)])
        for level in (1, 3, 19):
            def encode(raw):
                return subprocess.check_output(["zstd", "-q", "-c", "-T1", "-" + str(level)],
                                               input=raw, timeout=12)

            with self.subTest(level=level):
                answer = report(image([block], oci=True, compressed=encode))
                self.assertEqual(answer["visible"][0]["sha256"], digest(data, bare=True))

    def test_budget_and_special_members(self):
        for bad, reason in [
            ([("tree", (tarfile.CONTTYPE, ""))], "unsupported tar type"),
            ([("tree", (tarfile.CHRTYPE, ""))], "overlay whiteout"),
            ([("x" * 256, b"")], "path limit"),
            ([("x/" * 128 + "y", b"")], "path limit"),
            ([("a/.", b"")], "directory suffix"),
            ([("a", (SYM, "../x")), ("b", (HARD, "a"))], "non-file"),
        ]:
            self.assertIn(reason, run(image([tar(bad)]), code=2))
        self.assertIn("nonlocal", run(image([tar([("a", b"v")]), tar([("b", (HARD, "a"))])]), code=2))
        base = tar([("tree", (SYM, "/"))])
        self.assertIn("traversal", run(image([base, tar([("tree/x", b"v")])]), code=2))
        self.assertIn("layer", run(image([tar([])] * 513, oci=True), code=2))
        self.assertIn("unknown option", run(image([base]), "--extract", "-1", code=2))
        self.assertIn("patterns", run(image([base]), "--fail-if-hidden", "a" * 513, code=2))

    def test_path_version_not_storage(self):
        layer = tar([("d", 0o755), ("d/a\nb", b"same"), ("d/x", b"")])
        source = image([layer, layer])
        answer = report(source, "--fail-if-hidden", "a?b", code=1)
        self.assertEqual(answer["matches"], 1)
        self.assertEqual(len(answer["hidden"]), 3)
        self.assertIn(b"2 hidden file versions", run(source))
        self.assertIn(br"d/a\nb", run(source, "--list"))
        self.assertIn(br'replaced "d/a\nb" from layer 1 step 2 unknown by layer 2', run(source))
        self.assertEqual(answer["hidden"][2]["sha256"], digest(b"", bare=True))

    def test_engine_habits(self):
        # A leading slash, and a link name left on an ordinary file.
        plain = tarfile.TarInfo("/opt/tool")
        plain.linkname = "somewhere"
        source = image([plain.tobuf() + tar([("/opt/other", (HARD, "/opt/tool"))]), tar([("opt/.wh.tool", b"")])])
        answer = report(source, "--fail-if-hidden", "/opt/tool", code=1)
        self.assertEqual([row["path"] for row in answer["visible"]], ["opt/other", "opt"])
        self.assertEqual([row["path"] for row in answer["hidden"]], ["opt/tool", "opt/.wh.tool"])

    def test_devices(self):
        def node(name, kind):
            header = tarfile.TarInfo(name)
            header.type, header.devmajor, header.devminor = kind, 1, 5
            return header.tobuf()

        nodes = node("dev/zero", tarfile.CHRTYPE) + node("dev/disk", tarfile.BLKTYPE) + node("run/pipe", tarfile.FIFOTYPE)
        source = image([nodes + tar([("dev/key", b"v")]), tar([("dev/.wh.zero", b""), ("run", b"file")])])
        answer = report(source)
        rows = {row["path"]: row for row in answer["visible"] + answer["hidden"]}
        self.assertEqual([rows[name]["kind"] for name in ("dev/zero", "dev/disk", "run/pipe")], ["device", "device", "fifo"])
        self.assertEqual([rows[name]["reason"] for name in ("dev/zero", "dev/disk", "run/pipe")], ["deleted", None, "deleted"])
        self.assertIsNone(rows["dev/zero"]["sha256"])
        self.assertIn(b"0 hidden file versions", run(source))

    def test_index_of_platforms(self):
        # The containerd exporter keeps the whole index and only one platform.
        saved = dict(entries(image([tar([("mine", b"v")])], oci=True)))
        other = dict(entries(image([tar([("other", b"w")])], oci=True, adjust=lambda c: c.update(architecture="arm64"))))
        mine, = json.loads(saved["index.json"])["manifests"]
        theirs, = json.loads(other["index.json"])["manifests"]
        proof = dict(theirs, digest=digest(b"absent"), annotations={"vnd.docker.reference.type": "attestation-manifest"})
        picked = json.loads(saved["blobs/sha256/" + mine["digest"][7:]])
        choice = json.dumps([{"Config": "blobs/sha256/" + picked["config"]["digest"][7:],
                              "Layers": ["blobs/sha256/" + layer["digest"][7:] for layer in picked["layers"]]}]).encode()

        def nested(manifests, **more):
            inner = json.dumps({"schemaVersion": 2, "manifests": manifests}).encode()
            top = {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": digest(inner), "size": len(inner)}
            files = dict(saved, **{"index.json": json.dumps({"schemaVersion": 2, "manifests": [top, top]}).encode(),
                                   "blobs/sha256/" + digest(inner, bare=True): inner}, **more)
            return tar(files.items())

        chosen = {"manifest.json": choice}
        for source in (nested([mine, proof]), nested([theirs, proof, mine], **chosen),
                       nested([theirs, mine], **chosen, **{k: v for k, v in other.items() if k.startswith("blobs/")})):
            answer = report(source)
            self.assertEqual([row["path"] for row in answer["visible"]], ["mine"])
            self.assertEqual(answer["manifest_sha256"], mine["digest"][7:])
        self.assertIn("missing archive member", run(nested([theirs, mine]), code=2))
        self.assertIn("one image", run(nested([theirs, mine], **{k: v for k, v in other.items() if k.startswith("blobs/")}), code=2))
        self.assertIn("one image", run(nested([proof]), code=2))
        self.assertIn("disagree", run(nested([theirs], **chosen), code=2))
        gone = json.dumps(json.loads(choice) * 2).encode()
        self.assertIn("one image", run(nested([mine], **{"manifest.json": gone}), code=2))

    def test_summary(self):
        names = [f"usr/lib/gcc/part/{i}" for i in range(40)]
        base = [(name, b"tool") for name in names + ["usr/lib/token", "srv/app/config.json", "one", "two"]]
        source = image([tar(base + [("var/lib/dpkg/status", b"1")]),
                        tar([("usr/lib/.wh.gcc", b""), ("usr/lib/.wh.token", b""), ("var/lib/dpkg/status", b"2"),
                             ("srv/app/config.json", b"clean"), (".wh.one", b""), (".wh.two", b"")])])
        self.assertEqual(run(source).decode().splitlines(), [
            'deleted "usr/lib/token" from layer 1 step 2 unknown by layer 2 step 3 unknown - look here',
            'deleted "one" from layer 1 step 2 unknown by layer 2 step 3 unknown',
            'deleted "two" from layer 1 step 2 unknown by layer 2 step 3 unknown',
            'deleted 40 files under "usr/lib" from layer 1 step 2 unknown by layer 2 step 3 unknown',
            'replaced 1 package manager file from layer 1 step 2 unknown by layer 2 step 3 unknown',
            'replaced "srv/app/config.json" from layer 1 step 2 unknown by layer 2 step 3 unknown',
            '--list names every file',
            'hidden file data: 177 bytes before compression, largest "usr/lib/gcc/part/0" (4 bytes) from layer 1',
            '45 hidden file versions (43 deleted, 2 replaced) in 2 layers'])
        picked = run(source, "--fail-if-hidden", "usr/lib/gcc/part/7", "--fail-if-hidden", "token", code=1)
        self.assertIn(b'deleted "usr/lib/gcc/part/7" from layer 1 step 2 unknown by layer 2 step 3 unknown - matches\n', picked)
        self.assertIn(b"- look here, matches\n", picked)
        self.assertIn(b"deleted 39 files", picked)
        self.assertIn(b"2 matching hidden versions", picked)

    def test_hidden_bytes(self):
        # Hide two names of a single file. Another file still has a live name.
        # The symlink has a length but no regular file data.
        base = tar([("tool", b"12345"), ("alias", (HARD, "tool")),
                    ("old", b"still here"), ("keep", (HARD, "old")),
                    ("sym", (SYM, "/long/path")), ("cfg", b"abc")])
        top = tar([(".wh." + name, b"") for name in ["tool", "alias", "old", "sym"]] + [("cfg", b"d")])
        source = image([base, top])
        self.assertIn(b'hidden file data: 8 bytes before compression, largest "tool" (5 bytes) from layer 1', run(source))
        self.assertNotIn(b"hidden file data", run(source, "--list"))
        self.assertNotIn(b"hidden file data", run(image([base, tar([(".wh.old", b"")])])))
        # A repeated write is another version even if the content is identical.
        repeated = image([tar([("a", b"xx")]), tar([("a", b"xx")]), tar([("a", b"")])])
        self.assertIn(b'hidden file data: 4 bytes before compression, largest "a" (2 bytes) from layer 1', run(repeated))

    def test_hidden_amounts(self):
        for size, said in ((1, b"1 byte"), (999, b"999 bytes"), (1000, b"1.0 kB"), (999999, b"999.9 kB"), (12345678, b"12.3 MB")):
            with self.subTest(size=size):
                answer = run(image([tar([("a", bytes(size))]), tar([(".wh.a", b"")])]))
                self.assertIn(b"hidden file data: " + said + b" before compression, largest \"a\" (" + said + b") from layer 1\n", answer)

    def test_group_sizes(self):
        # Three losses keep their names, four share a line. A symlink is a loss like a file.
        base = tar([(f"{folder}/{i}", (SYM, "/x")) for folder in ("a/b", "c/d/e") for i in range(3)] + [("c/d/last", b"")])
        lines = run(image([base, tar([(".wh.a", b""), (".wh.c", b"")])])).decode().splitlines()
        self.assertEqual([line.split(" from ")[0] for line in lines[:4]],
                         ['deleted "a/b/0"', 'deleted "a/b/1"', 'deleted "a/b/2"', 'deleted 4 files under "c/d"'])
        self.assertEqual(lines[4:], ["--list names every file", "7 hidden file versions (7 deleted, 0 replaced) in 2 layers"])

    def test_patterns(self):
        source = image([tar([("app/.env", b""), ("app/a.key", b"")]), tar([(".wh.app", b"")])])
        for pattern, count in [("/app/.env", 1), ("/.env", 0), (".env", 1), ("app/.env", 1), ("/app/*", 2), ("app", 1), ("/*", 3)]:
            with self.subTest(pattern=pattern):
                self.assertEqual(report(source, "--fail-if-hidden", pattern, code=min(count, 1))["matches"], count)
        for pattern in ("app/", "./app/.env", "/", "app//.env", "app/./.env",
                        "..", "../app", "/app/build/../.env", "app/..", "*/../*",
                        "app/.wh.*", ".wh.old/name", "a/" * 128 + "b",
                        "a" * 256, "x*" + "a" * 256, "\u00e9" * 128,
                        "d/" * 127 + "x?" + "a" * 255, "*.wh." + "a" * 251):
            with self.subTest(pattern=pattern):
                self.assertIn("pattern", run(source, "--fail-if-hidden", pattern, code=2))

        # Dots within a name are ordinary. Either wildcard can match a slash.
        long = "x" * 255
        deep = "d/" * 127 + "end"
        names = ["v..2", ".what", long, "d/" + long, deep]
        layer = tar([(name, b"") for name in names])
        source = image([layer, layer])
        for pattern in ("v..2", ".wh?t", "d?" + long, "d*" + long, long + "*", deep):
            with self.subTest(pattern=pattern):
                run(source, "--fail-if-hidden", pattern, code=1)

    def test_ambiguous_run_arguments(self):
        def sample(words):
            def config(c):
                c["history"][1]["created_by"] = "RUN |2 " + words + " /bin/sh -c echo demo # buildkit"
            return image([tar([]), tar([])], adjust=config)

        # The same bytes can mean A="blue Plum=pear" or Plum="pear DEMO_TOKEN=red".
        for words in ("A=blue Plum=pear DEMO_TOKEN=red", "A=blue Plum=pear more DEMO_TOKEN=red",
                      "A=blue PLUM_TOKEN=pear B=red", "A=blue extra Plum=pear", "A=blue"):
            with self.subTest(words=words):
                data = sample(words)
                self.assertIn(b"unclear build arguments", run(data))
                for flags in [(), ("--history",), ("--list", "--history"), ("--history", "--json")]:
                    self.assertNotIn(b"plum", run(data, *flags).lower())
                self.assertEqual(report(data, "--history")["history"][1]["args"], ["A", "?"])
        plain = sample("A=blue DEMO_TOKEN=red")
        self.assertIn(b'DEMO_TOKEN', run(plain))
        self.assertEqual(report(plain, "--history")["history"][1]["args"], ["A", "DEMO_TOKEN"])

    def test_variables(self):
        def config(c):
            c["config"]["Env"] = ["API_KEY=made-up", "DB_PASSWORD=", "DB_PASSWORD_FILE=/run/x", "TOKENIZERS=1"]
            c["history"][1]["created_by"] = "|2 DEPLOY_TOKEN=made-up COLOR=blue /bin/sh -c make"
            c["history"][2]["created_by"] = "RUN |1 DEPLOY_TOKEN=made-up /bin/sh -c make # buildkit"
            c["history"][0]["created_by"] = "ARG NPM_TOKEN"

        source = image([tar([("a", b"")]), tar([("b", b"")])], adjust=config)
        self.assertEqual(run(source).decode().splitlines(), [
            'environment variable "API_KEY" has a value in the image configuration - look here',
            'build argument "DEPLOY_TOKEN" has a value in the image history, step 2 - look here',
            '0 hidden file versions (0 deleted, 0 replaced) in 2 layers'])
        steps = report(source, "--history")["history"]
        self.assertEqual(steps[1], {"step": 2, "command": "RUN", "args": ["DEPLOY_TOKEN", "COLOR"]})


if __name__ == "__main__":
    unittest.main()
