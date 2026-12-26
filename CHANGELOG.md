# Changelog

## 0.1.1 - 2026-12-26

Checking an image now needs only passhash 0.3.0 for SHA-256. Building Layertrail no longer pulls in
Attested, Treelog or Ratchet. The reports and exit statuses stay the same.

The repository is a GitHub Action too: it fails a job if a layer hides a file such as `.env`. The
[README](README.md#in-github-actions) has a workflow to copy.

## 0.1.0

First release, for x86-64 Linux.

- Reads one image from `docker save`, `podman save` or BuildKit, or an OCI folder. Layers can be plain, gzip or
  Zstandard. If the archive names several platforms, the one that was saved is read.
- Names each file that a later layer deleted or replaced, with the step that added it and the step that hid it.
  Telling names come first. Many losses under one folder share a line, and `--list` names all.
- Names build arguments and `ENV` variables that look like a secret and have a value in the image.
- `--fail-if-hidden` gives status 1 for a name or a path. `--json` gives everything, `--history` the build steps.
- `--example` makes a small image to try it on.
- The compiler checks that the bytes of each layer are accounted for, that no entry is dropped, and which entries
  are hidden. The rest is tested. See [the promises](docs/guarantees.md).
