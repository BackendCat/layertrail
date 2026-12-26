# Reading the output

## The default report

Each hidden file has a line like this:

```text
deleted "app/.env" from layer 3 step 7 COPY by layer 4 step 8 RUN - look here
```

- `deleted` means that a later layer removed the path. `replaced` means that a
  later layer has a newer version of it. The old bytes are in the image either way.
- Layers count from the base image up, starting at 1. A step is a line of the
  image's history, also counted from the base. `docker history` shows the same
  steps in the opposite order. Steps that change no files count too.
- The word after the step is the instruction. It is `unknown` if the history
  has none that the program knows.
- Paths have no leading slash. Unusual characters are escaped as in JSON.
- `look here` marks a telling name. `matches` marks a hit of `--fail-if-hidden`.

Lines with a mark come first. The others follow by the layer that hid the file.
If a layer hides more than three files under one folder, they share a line with
their number. Files that a package manager rewrites with each installation share
a line per layer. `--list` names every file.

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

A value of `ENV` stays in the configuration of the image. A value that is given with
`--build-arg` stays in its history. The report names such a variable if its name
contains a word such as `TOKEN`, `PASSWORD` or `API_KEY`, and if it has a value.
This never changes the exit status. `--history` names all variables and steps.
No option prints values. `docker history --no-trunc` does.

## Patterns

`--fail-if-hidden GLOB` can be given up to 32 times. Put quotes around a pattern
with `*` or `?`. `*` stands for any number of characters, slashes too, and `?`
for one. Upper and lower case differ. Brackets are refused.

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
- `matches` is the number of hidden entries that a pattern names, folders
  included. An entry counts once.
- `layers` runs from the base up. Each entry has `layer`, counted from 1, its
  history `step` or null, the unpacked size in `bytes`, the checked `diff_id`
  and the `sha256` of the stored layer or null. `repeated_layers` counts layers
  that appear more than once. Each appearance is a layer of its own.
- `outside_image` counts the files of an archive that don't belong to the image,
  and their bytes. It is null for a folder.
- `visible` and `hidden` together hold every entry of every layer. Sorted by `id`
  they are in the order in which they were read.
- `path` counts from the root, without a leading slash. `kind` is `file`,
  `directory`, `hardlink`, `symlink`, `device`, `fifo`, `whiteout` or `opaque`.
  The last two are the markers with which a layer deletes.
- `reason` is `deleted`, `replaced` or `marker`, and null for a visible entry.
  `hidden_by` is the first later layer that hid the entry.
  See [the rules](../definition.md).
- `synthetic` marks a parent folder that no layer lists. It has no `header`,
  `offset` or `mode`. For other entries, `header` and `offset` are positions in
  the unpacked layer. A sparse file can have several pieces after `offset`.
- `origin` is the `id` of the regular file that holds the bytes. A hard link can
  stay when that file is deleted.
- `size` and `sha256` describe the contents, holes included. For a symlink they
  describe its target. A digest can confirm a guess about a short secret, so
  treat the report as confidential.
- `look_here` is the hint of the default report. `secret_detection` is always
  false, since the program doesn't read what the files mean.
- `--history` adds `env` and `history` with the names of variables. A name that
  isn't a plain identifier becomes `?`.
