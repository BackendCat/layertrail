"""Compare generated Linux roots with fresh stopped Docker exports."""

import hashlib
import io
import json
import random
import subprocess
import sys
import tarfile
import uuid

from images import image, tar
from check import PROGRAM


class Refused(Exception):
    pass


def docker(*args, payload=None):
    return subprocess.run(["docker", *args], input=payload, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True, timeout=30).stdout


def judge(layers, late=False):
    name = "layertrail-" + uuid.uuid4().hex
    tag = name + ":latest"
    source = image(layers, name)
    docker("load", payload=source)
    try:
        docker("create", "--pull=never", "--network=none", "--name", name, tag)
        try:
            exported = docker("export", name)
            try:
                saved = docker("save", tag)
            except subprocess.CalledProcessError as error:
                if not late or b"merged/old: no such file" not in error.stderr:
                    raise
                print("Docker save failed on old, checking original archive", flush=True)
                saved = None
        finally:
            docker("container", "rm", name)
    finally:
        docker("image", "rm", tag)

    actual = {}
    with tarfile.open(fileobj=io.BytesIO(exported)) as archive:
        for entry in archive:
            if entry.isdir():
                item = ("directory", entry.mode)
            elif entry.issym():
                item = ("symlink", hashlib.sha256(entry.linkname.encode()).hexdigest())
            elif entry.isfile() or entry.islnk():
                item = ("file", hashlib.sha256(archive.extractfile(entry).read()).hexdigest())
            else:
                raise ValueError(entry.name)
            actual[entry.name] = item
    try:
        expected = predict(source)
    except Refused as error:
        if not late or "late explicit whiteout" not in str(error) or "old" in actual:
            raise
        print("export omitted old, scanner refused", error)
        return
    assert not late, "late marker accepted"
    if saved is not None and expected != predict(saved):
        raise ValueError("Docker save changed the predicted root")
    return actual, expected


def predict(saved):
    result = subprocess.run([PROGRAM, "--json"], input=saved, capture_output=True, timeout=30)
    if result.returncode:
        raise Refused(result.stderr.decode())
    expected = {}
    for row in json.loads(result.stdout)["visible"]:
        if row["kind"] == "directory":
            item = ("directory", row["mode"] if not row["synthetic"] else 0o755)
        elif row["kind"] == "symlink":
            item = ("symlink", row["sha256"])
        else:
            item = ("file", row["sha256"])
        if row["path"] in expected:
            raise ValueError("repeated visible path")
        expected[row["path"]] = item
    return expected


def sample(rng, trial):
    layers = []
    for depth in range(rng.randint(2, 8)):
        entries = []
        for branch in "abcde":
            path = "work/" + branch
            value = rng.randbytes(rng.randrange(1, 800))
            action = rng.randrange(9)
            if action == 0:
                entries.append(("work/.wh." + branch, b""))
            elif action == 1:
                entries.append((path, (tarfile.SYMTYPE, "../elsewhere")))
            elif action == 2:
                entries.append((path, value))
            elif action in (3, 4, 5, 6, 7):
                entries.append((path, rng.choice([0o700, 0o755, 0o711])))
                if action == 3:
                    entries.append((path + "/.wh.key", b""))
                if action in (4, 5, 6):
                    entries.append((path + "/key", value))
                if action == 5:
                    entries.append((path + "/alias", (tarfile.LNKTYPE, path + "/key")))
                if action == 6:
                    entries.insert(len(entries) - rng.randrange(2), (path + "/.wh..wh..opq", b""))
        entries.insert(0, ("work", 0o755))
        if depth == 0:
            entries.append(("sample", str(trial).encode()))
        layers.append(tar(entries))
    return layers


def compare(layers, additions):
    actual, expected = judge(layers)
    for path, item in additions.items():
        if path not in expected and actual.get(path) == item:
            del actual[path]
    return sorted(actual.items() ^ expected.items())


if __name__ == "__main__":
    actual, expected = judge([tar([("sample", b"baseline")])])
    additions = {path: value for path, value in actual.items() if path not in expected}
    print("engine additions", sorted(additions), flush=True)
    assert not compare([tar([("sample", b"check")])], additions)
    old = tar([("old", b"old")])
    assert not compare([old, tar([(".wh.old", b""), ("old", b"new")])], additions)
    judge([old, tar([("old", b"new"), (".wh.old", b"")])], late=True)
    long_name = "x" * 160
    for case, layers in [
        ("link survives", [tar([("old", b"payload"), ("alias", (tarfile.LNKTYPE, "old"))]),
                           tar([(".wh.old", b"")])]),
        ("merge", [tar([("d", 0o755), ("d/x", b"x")]), tar([("d", 0o700)])]),
        ("replace tree", [tar([("d", 0o755), ("d/x", b"x")]), tar([("d", b"bytes")]),
                          tar([("d", 0o755), ("d/y", b"y")])]),
        ("opaque early", [tar([("d/x", b"x")]), tar([("d/.wh..wh..opq", b""), ("d/new", b"n")])]),
        ("opaque late", [tar([("d/x", b"x")]), tar([("d/new", b"n"), ("d/.wh..wh..opq", b"")])]),
        ("implicit", [tar([("d/x", b"v")]), tar([("d/.wh.x", b"")])]),
        ("long GNU", [tar([("./" + long_name, b"gnu")], tarfile.GNU_FORMAT)]),
        ("long PAX", [tar([("./" + long_name, b"pax")])]),
    ]:
        differences = compare(layers, additions)
        print(case, differences, flush=True)
        assert not differences
    rng = random.Random(2612)
    count = int(sys.argv[1])
    failed = 0
    for trial in range(count):
        layers = sample(rng, trial)
        try:
            differences = compare(layers, additions)
            if differences:
                print("difference", trial, differences[:6], flush=True)
                failed += 1
        except subprocess.CalledProcessError as error:
            print("Docker failure", trial, error.stderr[:250], flush=True)
            failed += 1
        if (trial + 1) % 25 == 0:
            print("checked", trial + 1, "failed", failed, flush=True)
    print("total", count, "failed", failed)
    sys.exit(bool(failed))
