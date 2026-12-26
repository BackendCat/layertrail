# What is proved, and all limits

The program is one static file. It calls the proved library in `src/lib.rt`
directly. The [promises](docs/guarantees.md) say what a user gets. This page
says how far the proofs reach.

## Proved: the bytes of a tar archive

The library sees each archive as a row of pieces: a header, its contents and
zero padding. These calls check it while the bytes pass by. See the
[contracts](src/lib.rt) and the [definitions](specs/Lib.antt).

- `feed` counts the bytes of a file's contents. They needn't stay in memory.
- `append_frame` takes a header of 512 bytes and checks that the size it names
  is the size that was counted. It reads the PAX size and the extra blocks of the
  old GNU sparse format too. The padding is zero and ends at the next block.
- `trailer` checks that everything after the last file is zero.
- `seal` succeeds only if the pieces follow each other without a gap from the first byte
  to at least two empty blocks at the end, and if there is exactly one row for
  each header that isn't an extension, in the same order. It adds these rows to
  the earlier ones and changes none.

`Archive.account` in `proofs/` shows that the bytes of an archive then split into
headers, contents, padding and end. `Stream.delivered` shows that checking the
bytes in parts gives the same as checking them in one piece.

## Proved: hidden or visible

A path has at most one entry per layer. A layer can also delete it, or
leave it alone. The specification `image` applies the layers from the base up and says
which entry wins. The program goes the other way, from the top down, and stops
at the first layer that decides.

- `Paths.root` shows that both ways agree, for each path and any number of layers.
- `Occurrences.correct` says the same for a single entry, wherever it stands in its layer.
- `Occurrences.complete` shows that hidden and visible entries together are all
  entries, each once.
- `decide` checks the table that connects the rows of the report with these
  decisions, in both directions. Each row has one decision, and no decision is
  used twice. It gives back the rows unchanged.

## Proved: hashes, and small gzip layers

SHA-256 comes from [passhash](https://github.com/BackendCat/passhash) and is
proved for the bytes that it is given. Gzip layers of up to 256 KiB that unpack to at
most 4 MiB go through the DEFLATE decoder of Rattle, which is proved too.

## Not proved

Tests hold the rest:

- reading files and pipes, and giving the same bytes to the hash, the unpacker and
  the checks above
- the [decoder for larger gzip layers](cli/src/deflate.rs), the frame of gzip, and
  [Zstandard](third_party/zstd_decoder) except for its Huffman codes
- the JSON of the image, the choice of the image, and which digest belongs to which layer
- the names in a tar header, sparse files, links, and folders that no layer lists
- turning names, links and markers into the entries and deletions that the proof talks about
- `deleted` or `replaced`, hints, patterns, the text of the report and the exit status

## How the image is chosen

- `manifest.json`, as Docker and Podman write it, has to name exactly one image.
  If the archive has an `index.json` too, the image is looked up there, and both
  have to agree on the configuration and all layers. Docker keeps the index of
  all platforms even if only one was pulled, so the others may be missing.
- Without `manifest.json` the index has to lead to exactly one image. One image
  under several tags counts once.
- Attestations of BuildKit are skipped. They count as `not scanned`.
- The first bytes of a layer decide how it is unpacked, not the type that the manifest
  names. Some public images name the wrong one, and engines read them.
- A layer that is missing, or that is only a link to a server, is refused. Nothing is
  ever fetched.

## Limits

An input beyond a limit is refused with status 2.

| What | At most |
| --- | --- |
| Archive, or one stored layer in a folder | 16 GiB |
| One unpacked layer | 16 GiB |
| All stored layers, all unpacked layers | 32 GiB each |
| All unpacked layers, compared with the stored ones | 512 MiB and 1032 times their size, a repeated layer counted once |
| Layers | 512 |
| Files in the archive | 8192 |
| Headers of all layers, extensions included | 2 million |
| Different paths, folders included | 1 million |
| Rows of the report, folders that no layer lists included | 2 million |
| Text of all paths in the headers, and of all different paths | 256 MiB each |
| One path or link | 4096 bytes, 128 parts, 255 bytes per part |
| Steps to parent folders, and work on hidden or visible | 20 million and 100 million |
| Steps for matching patterns | 100 million |
| One JSON document | 8 MiB, 48 levels, 262144 values |
| Index | 512 images, 5 levels |
| One tar extension | 1 MiB |
| Sparse files with their holes | 64 MiB together, 65536 pieces per file |
| Members of a gzip layer | 4096 |
| Window of a Zstandard layer | 8 MiB, no dictionary |

## Disk and memory

A saved file is read in place. A pipe is first copied to `$TMPDIR`, or to `/tmp`,
since the list of layers can come last. The copy takes as much room as the archive, in up to
128 open files of 128 MiB. If `/tmp` lies in memory, it takes memory. The
files lose their names before the first byte is written, so nothing is left
behind when the program is stopped.

Memory grows with the number and length of the names, about 1 KiB for each
entry, and with the size of sparse files. The size of ordinary files doesn't
matter. The program reserves over 260 MiB of address space at the start without
using it, so a low `ulimit -v` stops it.

Give the job a limit for time and memory of its own if strangers choose the image.
In a folder, no part of a path may be a symlink.
