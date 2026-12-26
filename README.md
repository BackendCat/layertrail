# layertrail

A file that a later build step deletes stays in the image. Whoever can pull the image can still read it. layertrail reads a saved image and names each such file, the step that added it and the step that hid it.

[![proved build](https://github.com/BackendCat/layertrail/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/layertrail/actions/workflows/proved.yml)
[![Linux and macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

## Example

This Dockerfile copies a folder with a `.env` and a password in `config.json`. Then it cleans both up, one step too late:

```dockerfile
COPY . /app
RUN rm /app/.env && echo {} > /app/config.json
```

The program has a small made-up image like this inside:

<!-- output of the next script -->
```text
$ layertrail --example | layertrail
deleted "app/.env" from layer 1 step 1 COPY by layer 2 step 2 RUN - look here
replaced "app/config.json" from layer 1 step 1 COPY by layer 2 step 2 RUN
hidden file data: 33 bytes before compression, largest "app/config.json" (23 bytes) from layer 1
2 hidden file versions (1 deleted, 1 replaced) in 2 layers
```

If a real secret turns up, replace it at the place that issued it. A new image doesn't take back the copies of the old one. Then keep the secret out of the build: use `RUN --mount=type=secret`, list the file in `.dockerignore`, or copy only the finished files out of an earlier stage. A file that one `RUN` both writes and deletes never reaches a layer.

## Install

The proved build is for x86-64 Linux with AVX2.
[Mac, ARM Linux and older PCs](docs/portable.md) have optional `-unproved` downloads.
Unproved means this build lacks Rattle's compiler proof.

### Proved build

One static file for x86-64 Linux. The last line is the example above:

<!-- script -->
```sh
curl -fLO "https://github.com/BackendCat/layertrail/releases/download/v0.2.1/layertrail-0.2.1-linux-x86_64.tar.gz{,.sha256}" &&
  sha256sum -c layertrail-0.2.1-linux-x86_64.tar.gz.sha256 &&
  tar -xf layertrail-0.2.1-linux-x86_64.tar.gz &&
  cd layertrail-0.2.1-linux-x86_64 &&
  ./layertrail --example | ./layertrail
```

The `.sha256` shows only that the archive arrived whole. With [gh](https://cli.github.com), `gh attestation verify layertrail-0.2.1-linux-x86_64.tar.gz --repo BackendCat/layertrail` shows that GitHub built it from this repository.

Move `layertrail` into a folder on your `PATH`. Choose one Linux image.
In Bash, use `set -o pipefail` so an export error also fails the pipeline.

- For Docker, pipe `docker save IMAGE | layertrail`.
- For Podman, use `podman save IMAGE | layertrail` or `podman save --format oci-archive IMAGE | layertrail`.
- For a registry without Docker, use [Skopeo](https://github.com/containers/skopeo). Run `skopeo copy docker://REGISTRY/IMAGE:TAG oci-archive:image.tar && layertrail image.tar` on Linux.
- For an OCI directory, run `layertrail ./layout` on the folder containing `oci-layout` and `index.json`.
- For Buildx, use `docker buildx build --output type=oci,dest=image.tar . && layertrail image.tar` with an OCI exporter. With `--load`, use Docker above.

A pipe needs room for a copy of the image in `$TMPDIR` or `/tmp`.
A saved file or OCI folder needs no extra copy.

## What it shows

- First come the lines that end in `look here`: names such as `.env`, `id_ed25519` or `.git/config`, and variables such as `NPM_TOKEN` whose value stays in the image as a build argument or `ENV`.
- Then come all other hidden files. More than three under one folder share a line, and so do the files that each package installation rewrites. `--list` names every file, `--json` gives [all details](docs/output.md).
- `hidden file data` adds up the files that no name leads to any more. In the registry they take less, since layers are compressed. For a multi-stage build, check the image that you ship: files left in another stage aren't in it.
- It never prints the contents of a file or the value of a variable. Paths can still tell something, so mind who reads the log.

## In GitHub Actions

After building and before pushing, stop if a layer hides a file named `.env`.
The job summary names the paths. Anyone who can see the run can read them.
The Action runs layertrail 0.1.0, whose report has no line for `hidden file data`.

```yaml
name: layertrail
on: push
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - run: docker build -t local:check .
      - uses: BackendCat/layertrail@843467f0fea2ea6187d6cb992f5595b7590a2400
        with:
          image: local:check
```

For a saved archive or OCI folder, start the path with `./` or `/`.
Set `fail-if-hidden` to one [pattern](docs/output.md#patterns) such as `'*.key'` to replace the default `.env`.
For several patterns use the CLI, for example `layertrail --fail-if-hidden .env --fail-if-hidden '*.key' image.tar`.
A visible version alone cannot trigger this check.

| Exit status | Meaning |
| --- | --- |
| 0 | The image was read to the end. There can still be hidden files, also with `look here` |
| 1 | The same, and a hidden file or folder matches a pattern |
| 2 | No result: the input is damaged, not supported or not there |

## Compared to

- [Trivy](https://trivy.dev/docs/latest/guide/scanner/secret/), [TruffleHog](https://github.com/trufflesecurity/trufflehog) and [gitleaks](https://github.com/gitleaks/gitleaks) read what is in the files, deleted ones too, and say which kind of key they found. TruffleHog can ask the service whether it still works. If you run only one tool, take one of these. They know a secret by its form. In the example above they find nothing: the password in `config.json` looks like any other word.
- [dive](https://github.com/wagoodman/dive) and [Dredge](https://github.com/mthalman/dredge) let you walk through the layers and show wasted space. For looking around in an image they are the better choice.
- `docker history --no-trunc` shows build steps with the values of build arguments, but no files.

layertrail doesn't judge contents. It gives the whole list of what was left behind, offline and with a status for scripts, so it also finds what has no known form.

## Guarantees

Rattle is a language whose compiler checks proofs about the code. It is a research preview. Here it checks that every byte of a layer is accounted for, that no entry is dropped, and that hidden and visible are told apart by the rules for layers. Reading files, unpacking and the output are tested, not proved. [Each promise and what holds it](docs/guarantees.md).

## Limits

- On one Linux builder a test image with 60 layers and 10 GB of mostly zero bytes took 42 seconds and 5 MiB of memory with gzip. Here 10 GB is the file data after unpacking.
- With 60 layers of hard-to-compress data the archive itself reached 10 GB. It took 51 seconds with gzip or 42 seconds with zstd, both under 5 MiB.
- It looks at hidden files only. A secret in a file that is still visible isn't reported.
- `look here` goes by names. A file with an ordinary name gets none, and a harmless file can get one.
- Labels, commands and the attestations of BuildKit aren't searched. An attestation with `mode=max` contains build arguments.
- One Linux image at a time. Several images in one archive, eStargz and encrypted layers, and layers that the archive only links to are refused.
- 16 GiB for the archive and for each unpacked layer. Zstandard layers that hold little but gigabytes of zeros are refused too. [All limits](checks.md).

## More

[Rules for paths and links](definition.md), [building and testing](CONTRIBUTING.md), [reporting a security problem](SECURITY.md), [changes](CHANGELOG.md).

[MIT](LICENSE), with [notices of others](THIRD-PARTY.md).

AI agents (Claude and Codex) wrote the code, the proofs and the texts. [docs/guarantees.md](docs/guarantees.md) says what is proved, what is tested and what is trusted.
