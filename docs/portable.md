# Install on macOS, ARM Linux or an older PC

Unproved means this build lacks Rattle's compiler proof.
The release checks sample inputs against the proved program.
A release may have only the proved archive.

| System | File |
| --- | --- |
| Linux x86-64 with AVX2 (proved) | `layertrail-0.2.1-linux-x86_64.tar.gz` |
| Apple silicon | `layertrail-0.2.1-macos-arm64-unproved.tar.gz` |
| Intel Mac | `layertrail-0.2.1-macos-x86_64-unproved.tar.gz` |
| Linux ARM64 | `layertrail-0.2.1-linux-arm64-unproved.tar.gz` |
| Linux x86-64 without AVX2 | `layertrail-0.2.1-linux-x86_64-old-unproved.tar.gz` |

## Download and check

The first example works without Docker.

Start in an empty folder. The command that checks who built the archive
needs a current [GitHub CLI](https://cli.github.com/) signed in to GitHub. On a Mac, `uname -m` prints `arm64` on Apple silicon
or `x86_64` on Intel or under Rosetta. On Linux set `platform` to
`linux-arm64` or `linux-x86_64-old` instead and use `sha256sum -c`.

```sh
platform=macos-$(uname -m)
name=layertrail-0.2.1-$platform-unproved
file=$name.tar.gz
url=https://github.com/BackendCat/layertrail/releases/download/v0.2.1
curl -fLO "$url/$file" &&
  curl -fLO "$url/$file.sha256" &&
  shasum -a 256 -c "$file.sha256" &&
  gh attestation verify "$file" --repo BackendCat/layertrail \
    --source-ref refs/tags/v0.2.1 \
    --signer-workflow BackendCat/layertrail/.github/workflows/unproved.yml &&
  tar -xzf "$file" &&
  cd "$name" &&
  ./layertrail --version
```

Look for `OK` and a successful verification. Stop if either check fails.
The version line ends with "Unproved means this build lacks Rattle's compiler proof."

## If macOS blocks the first command

There is no Apple Developer ID signature or notarization. If macOS
cannot verify the developer, check the file and its origin as above.
Only if you trust it, follow [Apple's instructions](https://support.apple.com/en-us/102445)
under System Settings > Privacy & Security > Open Anyway for the named
program. Retry the command. Leave Gatekeeper on. If macOS reports damage
or malware, stop.

## First example

From the extracted folder run

```sh
./layertrail --example | ./layertrail
```

You see `deleted "app/.env"` and `replaced "app/config.json"`.
There are two hidden file versions and 33 hidden bytes. Exit 0 means
the inspection finished.

## Docker Desktop

Start Docker Desktop. Replace IMAGE with a local, single-platform Linux
image name and tag. Stay in the extracted folder. Allow room for a copy of the image.

```sh
mkdir check && docker image save -o check/image.tar IMAGE && ./layertrail check/image.tar
```

The [image export](https://docs.docker.com/reference/cli/docker/image/save/)
keeps earlier layers. A container export loses that history. The report
names files hidden by later steps. No container has to run.
