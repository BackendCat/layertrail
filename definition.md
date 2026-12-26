# Which files are hidden

The report describes the files of one Linux image as a new container would see
them, before mounts and before the engine adds files of its own. Each entry
of each layer is a version of a path. If a layer appears twice, so do its entries.

The rules are those of the [OCI layer format](https://github.com/opencontainers/image-spec/blob/main/layer.md).
Layers are applied from the base up, and each layer acts on a path like this:

1. If the layer has an entry for the path, that entry is the new version. Two
   directories merge: what is inside stays, and the newer one gives the mode.
   Anything else than a directory also removes what was below the path.
2. If not, a whiteout for the path or for a folder above it deletes the older
   version. So does an opaque marker in a folder above it, or an entry that
   turns a folder above it into a file. Else the older version stays.
3. A marker acts only on older layers, wherever it stands in its own layer.
   It is never a file of the image itself.

An older version is hidden also if the newer one has the same bytes.

A hard link has to point to an earlier file of the same layer. It keeps the
contents of that file, also if the first name is deleted later. The target of a
symlink is text and is never followed.

## What is refused

Engines don't agree about every odd archive. Where the answer could be wrong,
the program stops with status 2:

- a path that contains `..`, or appears twice in one layer. A leading slash is dropped
- an entry below something that isn't a directory
- a whiteout behind an entry of its own layer that it would delete. OCI and some
  engines treat this differently, and Docker can fail to save such an image
- a device with the numbers 0 and 0, which is a whiteout for OverlayFS
- a hard link to a file of another layer, to one that comes later, or to a symlink
- tar extensions that change the meaning of an entry in a way the program
  doesn't know, and entries of unknown type

Long names in PAX and GNU form are read, and so are GNU sparse files in the old
format and in the PAX formats 0.0, 0.1 and 1.0. A sparse file is hashed with its holes.
