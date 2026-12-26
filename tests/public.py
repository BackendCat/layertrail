"""Independent read of an OCI layout. Keep all names and contents in memory."""
import gzip
import hashlib
import json
import re
import tarfile


def verify(folder, report):
    def blob(desc):
        key = desc["digest"]
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", key)
        path = folder / "blobs" / "sha256" / key[7:]
        assert path.stat().st_size == desc["size"]
        with path.open("rb") as src:
            assert hashlib.file_digest(src, "sha256").hexdigest() == key[7:]
        return path

    top, = json.loads((folder / "index.json").read_bytes())["manifests"]
    manifest = json.loads(blob(top).read_bytes())
    config_path = blob(manifest["config"])
    config = json.loads(config_path.read_bytes())
    layers = []
    ids = config["rootfs"]["diff_ids"]
    assert len(manifest["layers"]) == len(ids) == len(report["layers"])
    explicit = sorted((r for r in report["visible"] + report["hidden"] if not r["synthetic"]),
                      key=lambda r: r["id"])
    it = iter(explicit)
    stored = decoded = 0
    for i, desc in enumerate(manifest["layers"]):
        path = blob(desc)
        stored += desc["size"]
        with gzip.open(path, "rb") as data:
            assert "sha256:" + hashlib.file_digest(data, "sha256").hexdigest() == ids[i]
            assert data.tell() == report["layers"][i]["bytes"]
            decoded += data.tell()
            layers.append((path, data.tell()))
        with tarfile.open(path, "r|gz", bufsize=262144) as archive:
            for member in archive:
                row = next(it)
                name = "/".join(p for p in member.name.split("/") if p not in ("", ".")) or "."
                assert (row["layer"], row["path"], row["offset"]) == (i + 1, name, member.offset_data)
                if member.isfile() and row["kind"] == "file":
                    assert row["size"] == member.size
                    with archive.extractfile(member) as src:
                        h = hashlib.sha256()
                        for part in iter(lambda: src.read(262144), b""):
                            h.update(part)
                        assert h.hexdigest() == row["sha256"]
    assert next(it, None) is None
    return stored, decoded, len(explicit), config_path, layers
