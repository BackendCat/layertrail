"""Summarize CLI JSON by occurrence, without printing image paths or commands."""

import json
import sys

report = json.load(sys.stdin)
hidden = report["hidden"]
visible = report["visible"]
all_rows = hidden + visible
files = [row for row in hidden if row["origin"] is not None]
assert all(row["visible"] for row in visible)
assert not any(row["visible"] for row in hidden)
assert len({row["path"] for row in visible}) == len(visible)
assert sorted(row["id"] for row in all_rows) == list(range(len(all_rows)))
assert report["outside_image"] == {"files": 0, "bytes": 0}
assert not report["secret_detection"]

print(json.dumps(dict(
    decoded=sum(layer["bytes"] for layer in report["layers"]),
    rows=len(all_rows),
    implicit=sum(row["synthetic"] for row in all_rows),
    visible=len(visible),
    deleted=sum(row["reason"] == "deleted" for row in files),
    replaced=sum(row["reason"] == "replaced" for row in files),
    hidden_bytes=sum(row["size"] for row in files),
    links=sum(row["kind"] == "hardlink" for row in files),
    symlinks=sum(row["kind"] == "symlink" for row in hidden),
    directories=sum(row["kind"] == "directory" for row in hidden),
    controls=sum(row["reason"] == "marker" for row in hidden),
)))
