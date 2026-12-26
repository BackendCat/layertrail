# layertrail

Deleting `.env` in a Dockerfile can leave it readable by anyone who pulls the image.
Before pushing, use layertrail to find the layer that still holds it.
A clean path report says nothing about file contents. Use a content scanner to check them.

[![proved build](https://github.com/BackendCat/layertrail/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/layertrail/actions/workflows/proved.yml)
[![Linux and macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

## Example

`COPY . /app` picked up `.env`. The next `RUN` removed it and replaced `config.json`.
Try the [download](#install) on its [built-in image](cli/src/example.rs) without Docker.

<!-- output of the next script -->
```text
$ ./layertrail --example | ./layertrail
deleted "app/.env" from layer 1 step 1 COPY by layer 2 step 2 RUN - look here
replaced "app/config.json" from layer 1 step 1 COPY by layer 2 step 2 RUN
hidden file data: 33 bytes before compression, largest "app/config.json" (23 bytes) from layer 1
2 hidden file versions (1 deleted, 1 replaced) in 2 layers
```

Stop the push. The report alone exits 0. For a script, use `./layertrail --example | ./layertrail --fail-if-hidden .env` (exit 1). Exclude `.env` in `.dockerignore` and rebuild. Rotate any exposed credentials.
Rebuilding cannot recall old copies.

From the unpacked folder, save the same image with `./layertrail --example > image.tar`.
[Dive](https://github.com/wagoodman/dive) 0.13.1 lets you browse layers and measure waste.
`dive --ci docker-archive://image.tar` fails two efficiency checks and lists both paths.

```text
Count  Wasted Space  File Path
    2          26 B  /app/config.json
    2          10 B  /app/.env
```

[Gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 looks for credentials regardless of filename.
`gitleaks dir --max-archive-depth=3 --report-format=json --report-path=- image.tar`
reports no matches. The sample `.env` contains only `MODE=demo`.

```text
[]
```

## Install

The proved build is for x86-64 Linux with AVX2.
[Mac, ARM Linux and older PCs](docs/portable.md) have optional `-unproved` downloads.
Unproved means this build lacks Rattle's compiler proof.

### Proved build

Start in an empty folder. The archive contains one static program. The last line runs the example above. To verify the build before running it, stop after the checksum and use the command below.

<!-- script -->
```sh
curl -fLO "https://github.com/BackendCat/layertrail/releases/download/v0.2.3/layertrail-0.2.3-linux-x86_64.tar.gz{,.sha256}" &&
  sha256sum -c layertrail-0.2.3-linux-x86_64.tar.gz.sha256 &&
  tar -xf layertrail-0.2.3-linux-x86_64.tar.gz &&
  cd layertrail-0.2.3-linux-x86_64 &&
  ./layertrail --example | ./layertrail
```

The checksum detects a damaged download. To check the origin, use a current [GitHub CLI](https://cli.github.com) signed in to GitHub. Run this in the download folder before unpacking. Stop if verification fails.

```sh
gh attestation verify layertrail-0.2.3-linux-x86_64.tar.gz --repo BackendCat/layertrail \
  --source-ref refs/tags/v0.2.3 \
  --signer-workflow BackendCat/layertrail/.github/workflows/release.yml
```

For an optional download, set `file` to its archive name as in the [Mac and Linux instructions](docs/portable.md). A different workflow builds these files.

```sh
gh attestation verify "$file" --repo BackendCat/layertrail \
  --source-ref refs/tags/v0.2.3 \
  --signer-workflow BackendCat/layertrail/.github/workflows/unproved.yml
```

Move `layertrail` into a folder on your `PATH`. Replace `IMAGE` with the name and tag of one local Linux image. Use a fresh filename for `image.tar`.
In Bash, use `set -o pipefail` so an export error also fails the pipeline.

- For Docker, use `docker save IMAGE | layertrail`. In a mixed archive, only the image selected by `manifest.json` is scanned.
  Scan each platform separately, for example `docker save --platform=linux/arm64 IMAGE | layertrail`.
- For Podman, use `podman save IMAGE | layertrail` or `podman save --format oci-archive IMAGE | layertrail`.
- For a registry without Docker, use [Skopeo](https://github.com/containers/skopeo). Run `skopeo copy docker://REGISTRY/IMAGE:TAG oci-archive:image.tar && layertrail image.tar` on Linux.
- For an OCI directory, run `layertrail ./layout` on the folder containing `oci-layout` and `index.json`. The proved build needs `/proc` for this.
- For Buildx, use `docker buildx build --output type=oci,dest=image.tar . && layertrail image.tar` with an OCI exporter. With `--load`, use Docker above.

A pipe needs room for a copy of the image in `$TMPDIR` or `/tmp`.
If that folder is in memory, the copy takes memory. A saved file or OCI folder needs no extra copy.

## What it shows

- The report marks some names with `look here`, including `.env`, `id_ed25519` or `.git/config`, and variables such as `NPM_TOKEN` whose value stays in the image as a build argument or `ENV`.
- The report groups large sets of hidden files under one folder and files that package managers rewrite. Pattern matches have their own lines. `--list` names every file, `--json` gives [all details](docs/output.md).
- `hidden file data` counts each regular file version once, before compression. A visible hard link keeps that version out of the sum. The number says little about how much registry space a rebuild would save. For a multi-stage build, check the image that you ship: files left in another stage aren't in it.
- It never prints the contents of a file or the value of a variable. Paths can reveal names and JSON includes file hashes. Check who can read the log.

## In GitHub Actions

This job checks a local image before it goes to a registry. It fails if a layer hides a file or folder named `.env`.
Anyone who can see the run can read paths in the job summary. Long reports are truncated there.
The Action runs layertrail 0.2.3. Use a path such as `/app/.env`. A `..` step gives status 2.
If your workflow still uses the 0.1.0 Action, update the revision after `@`. That version can silently miss such a path and lacks the limit on how much a small image can expand.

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
      - uses: BackendCat/layertrail@b51b9980df5a8a22d3e72b9d74965fe942912df6
        with:
          image: local:check
```

For a saved archive or OCI folder, start the path with `./` or `/`.
Set `fail-if-hidden` to one [pattern](docs/output.md#patterns) such as `'*.key'` (including subfolders) to replace the default `.env`.
For several patterns use the CLI, for example `layertrail --fail-if-hidden .env --fail-if-hidden '*.key' image.tar`.
A visible version alone cannot trigger this check.

| Exit status | Meaning |
| --- | --- |
| 0 | The scan finished and no pattern matched. Without a pattern even a `look here` warning gives 0 |
| 1 | The scan finished and a hidden file or folder matched a pattern |
| 2 | No result. Check the arguments, image and output destination |

## Compared to

[Trivy](https://trivy.dev/docs/latest/guide/scanner/secret/) and [TruffleHog](https://github.com/trufflesecurity/trufflehog) also scan contents. Check which layers your settings cover. TruffleHog can verify credentials with their issuer. [Dredge](https://github.com/mthalman/dredge) explores layers. `docker history --no-trunc` shows recorded build steps and arguments.

## Guarantees

Rattle is a language whose compiler checks proofs about the code. It is a research preview. For an accepted archive the proofs account for the bytes supplied to the checker and every entry it receives. They show that the decisions for each path agree with applying the layers in order. Tests cover reading and unpacking the image, interpreting names and links, matching patterns and writing the report. [Each promise and what holds it](docs/guarantees.md).

## Limits

- Memory grows with the number and length of paths and the size of sparse files. Set time and memory limits when others choose the image.
- On one Linux builder a test image with 60 layers and 10 GB of mostly zero bytes took 42 seconds and 5 MiB of memory with gzip. Here 10 GB is the file data after unpacking.
- With 60 layers of hard-to-compress data the archive itself reached 10 GB. It took 51 seconds with gzip or 42 seconds with zstd, both under 5 MiB.
- `look here` goes by names. A file with an ordinary name gets none, and a harmless file can get one.
- Labels, commands and the attestations of BuildKit aren't searched. An attestation with `mode=max` can contain build arguments.
- Without `manifest.json`, archives with several images are refused. Encrypted layers and layers available only by URL are refused.
- An eStargz layer can pass as ordinary gzip. The scan lists its index as a file and can differ from the mounted image.
- 16 GiB for the archive and for each unpacked layer. All layers together may take at most 32 GiB stored and 32 GiB unpacked. Highly compressed or repeated layers can hit a lower limit. [All limits](checks.md).

## The Rattle library

In a Rattle project, add `"@layertrail//:layercheck"` to the target's `deps`.
Only the command needs passhash. Add these lines to your root `MODULE.bazel`.

```python
bazel_dep(name = "layertrail")
git_override(module_name = "layertrail", remote = "https://github.com/BackendCat/layertrail.git", tag = "v0.2.3")
```

## More

[Rules for paths and links](definition.md), [building and testing](CONTRIBUTING.md), [reporting a security problem](SECURITY.md), [changes](CHANGELOG.md).

[MIT](LICENSE), with [notices of others](THIRD-PARTY.md).

AI agents (Claude and Codex) wrote the code, the proofs and the texts. [docs/guarantees.md](docs/guarantees.md) says what is proved, what is tested and what is trusted.
