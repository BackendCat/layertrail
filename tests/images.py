"""Small, self-contained Linux image fixtures."""

import gzip
import hashlib
import io
import json
import tarfile

OCI = "application/vnd.oci.image."


def digest(block, *, bare=False):
    return ("" if bare else "sha256:") + hashlib.sha256(block).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def tar(entries, fmt=tarfile.PAX_FORMAT):
    stream = io.BytesIO()
    with tarfile.open(mode="w", fileobj=stream, format=fmt) as writer:
        for name, value in entries:
            header = tarfile.TarInfo(name)
            if isinstance(value, bytes):
                header.size = len(value)
                writer.addfile(header, io.BytesIO(value))
            elif isinstance(value, int):
                header.type = tarfile.DIRTYPE
                header.mode = value
                writer.addfile(header)
            else:
                header.type, header.linkname = value
                writer.addfile(header)
    return stream.getvalue()


def image(layers, name="layertrail-test", oci=False, compressed=False, adjust=None):
    members = {}

    def blob(content, kind):
        key = digest(content)
        members["blobs/sha256/" + key[7:]] = content
        return {"mediaType": OCI + kind, "size": len(content), "digest": key}

    history = [{"created_by": "ENV sample=value", "empty_layer": True}]
    history.extend({"created_by": f"make layer {i}"} for i in range(len(layers)))
    config = {"architecture": "amd64", "os": "linux", "config": {"Cmd": ["/absent"]},
              "rootfs": {"type": "layers", "diff_ids": list(map(digest, layers))},
              "history": history}
    if adjust:
        adjust(config)
    if oci:
        manifest = {"schemaVersion": 2, "mediaType": OCI + "manifest.v1+json",
                    "config": blob(encode(config), "config.v1+json"), "layers": []}
        for block in layers:
            if callable(compressed):
                entry = blob(compressed(block), "layer.v1.tar+zstd")
            elif compressed:
                entry = blob(gzip.compress(block, mtime=0), "layer.v1.tar+gzip")
            else:
                entry = blob(block, "layer.v1.tar")
            manifest["layers"].append(entry)
        descriptor = blob(encode(manifest), "manifest.v1+json")
        members["index.json"] = encode({"schemaVersion": 2, "manifests": [descriptor]})
        members["oci-layout"] = encode({"imageLayoutVersion": "1.0.0"})
    else:
        raw = encode(config)
        key = digest(raw, bare=True) + ".json"
        members[key] = raw
        paths = []
        for i, block in enumerate(layers):
            path = f"{i}/layer.tar"
            paths.append(path)
            members[path] = block
        members["manifest.json"] = encode([{"Config": key, "Layers": paths, "RepoTags": [name + ":latest"]}])
    return tar(members.items())
