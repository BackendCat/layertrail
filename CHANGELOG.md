# Changelog

## 0.2.4 - Unreleased

- Withhold uncertain build argument names. A value with spaces could
  appear in part as a name and hide another argument. The summary
  warns about unclear arguments. `--history` shows `?` for names
  that could be part of a value, including in JSON.

## 0.2.3 - 2026-12-26

- A Rattle project can now depend on `layercheck` without adding
  passhash to its root module. Only the command needs those sources.
  The library interface and command behaviour are unchanged.

## 0.2.2 - 2026-12-26

- Refuse `--fail-if-hidden` patterns that contain a `..` step, name a
  deletion marker or cannot fit an image path. These could give status 0
  without checking the intended file. Use `/app/.env` in place of
  `/app/build/../.env`. An impossible pattern now gives status 2.

## 0.2.1 - 2026-12-26

- Add optional unproved archives for Apple silicon, Intel Macs, ARM64 Linux
  and older x86-64 Linux processors. See [installation](docs/portable.md).
- The proved x86-64 Linux archive ships independently.

## 0.2.0 - 2026-12-26

The default report has one more line: how many bytes of file data no name leads to any more, and the largest such file. A hard
link that is still visible keeps its data out of the sum. JSON, `--list`, `--history` and exit statuses are as before.

An image whose layers unpack to more than 512 MiB and 1032 times their stored size is refused with status 2. Before, a made-up file
of 63 KB could keep the program busy for over a minute.

If you use the library: `receipt`, `admit` and `extend`, which wanted the whole layer in memory, are gone. `stream`, `append_frame`,
`trailer` and `seal` promise the same for a layer in parts.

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
