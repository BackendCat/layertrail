# Reading the output

## The default report

The report can name individual files.

```text
deleted "app/.env" from layer 3 step 7 COPY by layer 4 step 8 RUN - look here
```

- `deleted` means that a later layer removed the path. `replaced` means that a
  later layer has a newer version of it. The old bytes are in the image either way.
- Layers and history steps count from 1 at the base. Steps can leave files unchanged.
  `docker history IMAGE` shows steps newest first.
- The word after the step is the instruction. It is `unknown` if the history
  has none that the program knows.
- Paths have no leading slash. Unusual characters are escaped as in JSON.
- `look here` marks a telling name. `matches` marks a hit of `--fail-if-hidden`.

Marked files come first, one per line. The rest group by hiding layer and reason.
Package manager files get a count even for one file. Other files group by the
first two folders in the path. Four or more share a line. A group can give a range
of source layers. Use `--json` for the layers that added and hid each file.

`hidden file data` adds up the regular files that no name leads to any more,
and names the largest, the first one on a tie. It is missing if there are none.
A hard link that is still visible keeps its file out of the sum. A file that was
written twice counts twice, also with the same contents, and holes in sparse
files count too. A kB is 1000 bytes, and `--json` has the exact sizes. The sum
doesn't tell what a rebuild saves, since layers are compressed.

The number in the last line counts regular files, hard links and symlinks.
Directories, devices and markers aren't counted. `not scanned` counts files that
lie in the archive but don't belong to the image. `docker save` always writes
some, with data for old Docker versions.

`--list` prints one row for each entry, hidden or visible: number, state, type,
path, size, layer, step and SHA-256.

## Variables

The image configuration stores `ENV` values. Build arguments can appear in its history. The report names such a variable if its name
contains a word such as `TOKEN`, `PASSWORD` or `API_KEY`, and if it has a value.
This never changes the exit status. `--history` names all variables and steps.
`docker history --no-trunc IMAGE` shows recorded values.

## Patterns

Use `--fail-if-hidden GLOB` up to 32 times. Each pattern allows up to 512 bytes,
including slashes and wildcards. Quote patterns containing `*` (any number of
characters) or `?` (one). Both match slashes. Case matters. Brackets are refused.

| Pattern | Matches |
| --- | --- |
| `.env` | a file or folder with this name anywhere |
| `*.key` | every name that ends in `.key` |
| `/app/.env` | only this path, counted from the root of the image |

A pattern that begins with `/` is compared with the whole path. Any other
pattern is compared with the whole path and with the last part of it. Marks and
hints play no part. A pattern that could never match, such as `app/`, is refused.
Use the path as it appears in the image. For example, use `/app/.env`.
A part equal to `.` or `..`, an empty part or a name beginning with `.wh.`
gives status 2. Names beginning with `.wh.` are deletion markers.
A pattern must fit a path of at most 128 parts of 255 bytes each.
In 0.2.1 and earlier, `/app/build/../.env` could give 0 even when the
image contained a hidden `/app/.env`.

## JSON

`--json` writes one object with `"schema": 2`. Read it only if the status is 0
or 1. After a failed write there can be a part of it.

- `config_sha256` names the configuration of the image. `manifest_sha256` is null
  if the archive has no OCI manifest.
- `matches` counts each hidden entry matching any pattern once. Folders count.
  Deletion markers are excluded.
- `layers` runs from the base up. Each entry has `layer`, counted from 1, its
  history `step` or null, the unpacked size in `bytes`, the checked `diff_id`
  and the `sha256` of the stored layer or null. Each reference adds a layer.
  `repeated_layers` counts references after the first to each stored layer.
- `outside_image` counts the files of an archive that don't belong to the image,
  and their bytes. It is null for a folder.
- `visible` and `hidden` contain all entries. In `id` order, layer entries come
  first in archive order, then inferred parent folders.
- `path` counts from the root, without a leading slash. `kind` is `file`,
  `directory`, `hardlink`, `symlink`, `device`, `fifo`, `whiteout` or `opaque`.
  The last two are the markers with which a layer deletes.
- `reason` is `deleted`, `replaced` or `marker`, and null for a visible entry.
  `hidden_by` is the first later layer that hid the entry.
  See [the rules](../definition.md).
- `synthetic` marks a parent inferred when no directory was available. Its `header`,
  `offset` and `mode` are null. Otherwise `header` and `offset` are positions in
  the unpacked layer. A sparse file can have several pieces after `offset`.
- `origin` is the `id` of the regular file that holds the bytes. A hard link can
  stay when that file is deleted.
- `size` and `sha256` describe the contents, holes included. For a symlink they
  describe its target. A digest can confirm a guess about a short secret, so
  treat the report as confidential.
- `look_here` marks telling names even on visible files. The default report
  marks only hidden files. `secret_detection` is always false.
- `--history` adds `env` and `history` with the names of variables. A name that
  isn't a plain identifier becomes `?`.
