"""Compare all triples of small changes against an independent bottom-up map."""

import hashlib
import tarfile
from itertools import product

from check import report
from images import image, tar

D = 0o755
O = ("d/.wh..wh..opq", b"")
CHANGES = [
    [],
    [("d", D)],
    [("d", 0o700)],
    [("d", b"x")],
    [("d", (tarfile.SYMTYPE, "dest"))],
    [("d", D), ("d/x", b"same")],
    [("d", D), ("d/x", b"other"), ("d/y", b"y")],
    [("d", D), ("d/x", D), ("d/x/z", b"nested")],
    [("d", D), ("d/.wh.x", b"")],
    [("d", D), O, ("d/x", b"same")],
    [("d", D), ("d/x", b"same"), O],
    [(".wh.d", b"")],
    [(".wh.d", b""), ("d", D), ("d/y", b"y")],
    [(".wh.d", b""), ("d", b"again")],
    [("dd", b"unrelated")],
]


def sha(value):
    return hashlib.sha256(value).hexdigest()


def expected(layers):
    live = {}
    rows = {}
    for index, layer in enumerate(layers, 1):
        add = {}
        erased = set()
        for path, value in layer:
            parent, _, name = path.rpartition("/")
            if name.startswith(".wh."):
                rows[index, path] = ("marker", None, None)
                if name == ".wh..wh..opq":
                    erased.update(key for key in live if key.startswith(parent + "/"))
                else:
                    victim = parent + "/" + name[4:]
                    erased.update(key for key in live if key == victim or key.startswith(victim + "/"))
            else:
                if isinstance(value, int):
                    add[path] = None
                else:
                    erased.update(key for key in live if key.startswith(path + "/"))
                    add[path] = sha(value if isinstance(value, bytes) else value[1].encode())

        for path in erased | set(add):
            old = live.pop(path, None)
            if old:
                rows[old, path] = ("replaced" if path in add else "deleted", index, rows[old, path][2])
        for path, digest in add.items():
            rows[index, path] = (None, None, digest)
            live[path] = index
    return rows


def test():
    layers = [[], [], []]
    wanted = {}
    for n, sample in enumerate(product(CHANGES, repeat=3)):
        root = str(n)
        wanted.update(expected([[(root, D)] * (depth == 0) + [(root + "/" + p, v) for p, v in change]
                                for depth, change in enumerate(sample)]))
        layers[0].append((root, D))
        for layer, change in zip(layers, sample):
            layer.extend((root + "/" + path, value) for path, value in change)
    # The roots are disjoint. One invocation exercises the path resets too.
    result = report(image([tar(layer) for layer in layers], oci=True))
    answer = {}
    for visible, group in [(True, "visible"), (False, "hidden")]:
        for row in result[group]:
            key = row["layer"], row["path"]
            assert key not in answer and row["visible"] == visible
            assert visible == (row["reason"] is None)
            answer[key] = row["reason"], row["hidden_by"], row["sha256"]
    if answer != wanted:
        raise AssertionError(next(iter(answer.items() ^ wanted.items())))
    print(len(CHANGES) ** 3, "stacks,", len(answer), "occurrences")


if __name__ == "__main__":
    test()
