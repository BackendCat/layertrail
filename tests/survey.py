"""Compare the report on public images of your choice with independent readers. Prints totals only."""
import collections
import gzip
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

from public import verify


def docker_save(program, config, layers):
    # Skopeo can require a full temporary file per decoded layer even
    # with a pipe as destination. Stream the independently measured
    # layer bytes and put the Docker manifest last.
    key = config.name + ".json"
    names = [f"{i:064x}/layer.tar" for i in range(len(layers))]
    manifest = json.dumps([{"Config": key, "Layers": names}]).encode()

    with subprocess.Popen([program, "--json"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as scan:
        try:
            with tarfile.open(fileobj=scan.stdin, mode="w|", bufsize=262144) as archive:
                for name, (path, length) in zip(names, layers):
                    member = tarfile.TarInfo(name)
                    member.size = length
                    with gzip.open(path, "rb") as src:
                        archive.addfile(member, src)
                        assert not src.read(1)
                for name, data in [(key, config.read_bytes()), ("manifest.json", manifest)]:
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            output, _ = scan.communicate(timeout=600)
            if scan.returncode:
                raise RuntimeError("refusal")
            return json.loads(output)
        finally:
            if scan.poll() is None:
                scan.kill()


def measure(program, folder):
    def scan(*args):
        call = subprocess.run([program, *args, folder], capture_output=True, timeout=120)
        if call.returncode:
            raise RuntimeError("refusal")
        return call.stdout

    start = time.monotonic()
    lines = scan().splitlines()
    elapsed = time.monotonic() - start
    report = json.loads(scan("--json"))
    gone = [r for r in report["hidden"] if r["origin"] is not None or r["kind"] == "symlink"]
    deleted = sum(r["reason"] == "deleted" for r in gone)
    replaced = len(gone) - deleted
    hints = sum(r["look_here"] for r in gone)
    named = [line for line in lines if line.startswith((b'deleted "', b'replaced "'))]
    grouped = sum(int(m[1]) for line in lines if (m := re.match(rb"(?:deleted|replaced) ([0-9]+) (?:package manager )?files? ", line)))
    summaries = [line for line in lines if re.match(rb"[0-9]+ hidden file version", line)]
    layers = len(report["layers"])
    expected = (f"{len(gone)} hidden file version{'' if len(gone) == 1 else 's'} "
                f"({deleted} deleted, {replaced} replaced) in {layers} layer{'' if layers == 1 else 's'}")
    if (summaries != [expected.encode()] or len(named) + grouped != len(gone)
            or sum(line.endswith(b" - look here") for line in named) != hints):
        raise RuntimeError("text and JSON disagree")
    stored, decoded, records, config, blobs = verify(Path(folder), report)
    start = time.monotonic()
    streamed = docker_save(program, config, blobs)
    streamed_time = time.monotonic() - start
    for key in ("hidden", "visible", "config_sha256"):
        assert streamed[key] == report[key]
    return dict(accepted=1, seconds=elapsed, conversion_and_pipe_seconds=streamed_time, stored=stored, decoded=decoded, layers=len(report["layers"]),
                records=records, deleted=deleted, replaced=replaced, hints=hints)


def survey(program, samples):
    totals = collections.Counter(requested=len(samples))
    for sample in samples:
        stage = "fetch_errors"
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            root = Path(tmp)
            auth = root / "empty.json"
            auth.write_text("{}")
            dest = root / "layout"
            try:
                subprocess.run(["skopeo", "--insecure-policy", "--override-os", "linux", "--override-arch",
                                "amd64", "copy", "--quiet", "--src-authfile", str(auth),
                                "docker://" + sample, "oci:" + str(dest) + ":latest"],
                               check=True, capture_output=True, timeout=480)
                stage = "comparison_errors"
                totals.update(measure(program, dest))
            except RuntimeError as error:
                totals["refused" if str(error) == "refusal" else stage] += 1
            except Exception:
                totals[stage] += 1
    print(json.dumps(totals, sort_keys=True))
    return totals["accepted"] != len(samples)


if __name__ == "__main__":
    sys.exit(survey(sys.argv[1], sys.argv[2:]))
