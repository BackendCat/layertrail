# Contributing to layertrail

Please use made-up images in tests and reports. Names of files, commands and
digests from a real image don't belong in an issue or a pull request, and
neither do secrets. Report a security problem [privately](SECURITY.md).

## Build

You need x86-64 Linux, Git, [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`
and Python 3.11 or later. You also need Rattle at commit
`3237c1496bb7566637d2bacf51c67d8c984d4e56`, with its checkout at `.cache/upstream`.
[rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt#on-your-computer)
has it built. The [workflow](.github/workflows/proved.yml) shows the exact archive.

```sh
bazel build //...
bazel test //...
export LAYERTRAIL_BIN="$PWD/bazel-bin/cli/layertrail"
"$LAYERTRAIL_BIN" --example | "$LAYERTRAIL_BIN"
```

The build checks all proofs.

## Test

GNU tar and zstd have to be installed. In the same shell:

```sh
for suite in check hostile stream damage projections limits; do
  python3 -B "tests/$suite.py" || exit 1
done
python3 -B tests/faults.py
```

`faults.py` plants twenty-eight faults, one after the other, in a copy of the source. The
first six have to be refused by a proof, the others found by a test that
it names. If you move code that it changes, adapt the list.

These need up to 6 GiB in `$TMPDIR` and some minutes:

```sh
python3 -B tests/speed.py 5120            # a large layer from a file, a folder and a pipe
python3 -B tests/many.py 65536            # many files
python3 -B tests/many.py 65536 --changes  # many files, half of them deleted or replaced
python3 -B tests/limits.py --large        # one block more than a layer may have
```

`python3 -B tests/survey.py "$LAYERTRAIL_BIN" docker.io/library/nginx:latest` compares the
report on real images with Python's own readers. It needs Skopeo and the network,
runs nothing from the images and prints totals only.

`python3 -B tests/docker.py 100` compares random made-up images with what a local Docker
makes of them. It creates images and containers named `layertrail-...` and removes them.

## Change

Add a test that fails without your change. Keep the [promises](docs/guarantees.md), the
[limits](checks.md) and the [changelog](CHANGELOG.md) in step with it.
`tools/release.sh 0.2.4 "$LAYERTRAIL_BIN"` makes the archive of a release in
`.scratch/release` from a clean checkout.
