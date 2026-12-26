#!/bin/bash
# Assemble a local candidate from the proved build. Nothing is published.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
version=$1
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
if [[ -n $(git status --porcelain) ]]; then
  echo "Build the archive from a clean checkout." >&2
  exit 1
fi
if [[ $# -lt 2 ]]; then
  bazel build //cli:layertrail
fi
program=${2:-bazel-bin/cli/layertrail}
[[ $(file -bL "$program") == *static* ]]
[[ $("$program" --version) == "layertrail $version" ]]
name=layertrail-$version-linux-x86_64
out=.scratch/release
mkdir -p "$out"
stage=$(mktemp -d .scratch/stage.XXXXXXXX)
mkdir "$stage/$name"
install -m 755 "$program" "$stage/$name/layertrail"
python3 tools/notices.py > "$stage/$name/LICENSES-OF-OTHERS.txt"
install -m 644 LICENSE "$stage/$name/"
committed=$(git log -1 --format=%ct)
tar --remove-files --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$committed" -C "$stage" -c "$name" |
  gzip -n9 > "$stage/$name.tar.gz"
mv "$stage/$name.tar.gz" "$out/"
rmdir "$stage"
cd "$out"
sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256"
