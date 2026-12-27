# Guarantees

A proof shows that the code does what is written down. The compiler checks it.
Most proofs here say what holds **if** the program accepts an image. A program
that refuses everything would keep them. That good images are accepted, and how
files are read and lines are written, is held by tests.

## Promises

### Read the whole image

| Promise | Held by | Where |
| --- | --- | --- |
| An image from `docker save`, `podman save` or BuildKit is read from a file, a folder or a pipe | tests with made-up archives of these forms | `ImageTests.test_index_of_platforms`, `ImageTests.test_save_alias`, `ImageTests.test_layout_directory`, `speed.main` |
| No byte of an accepted tar archive is passed over: headers, contents, padding and end blocks cover it from the first byte to the last | proof, and tests for handing over the bytes that were read | `seal`, `Covers`, `Archive.account` |
| No entry of a layer is dropped or moved between reading and the report | proof, and tests for reading the names | `seal`, `Stream.delivered`, `decide`, `many.measure` |
| A layer that differs from the digest, size or DiffID in the image is refused | tests; the SHA-256 is proved | `ImageTests.test_descriptor_and_diff_id`, `Hostile.test_sources`, `Damage.test_regions` |
| Damaged gzip and Zstandard data is refused | tests | `Stream.test_gzip`, `Stream.test_window`, `ImageTests.test_zstd` |
| A tar archive needs complete members and two zero end blocks. Extra zero blocks can go missing undetected | tests | `ImageTests.test_example`, `Damage.test_regions` |
| The copy of a pipe has no name on the disk while it holds data | tests | `ImageTests.test_spool` |

### Find what is hidden

| Promise | Held by | Where |
| --- | --- | --- |
| Whether an entry is hidden follows from applying the layers from the base up | proof, and tests for turning names, links and markers into the input of the proof | `Paths.root`, `Occurrences.correct`, `projections.test` |
| Each entry is either hidden or visible, never both and never neither | proof | `Occurrences.complete`, `decide` |
| A replaced file is reported also if the new bytes are the same | tests | `ImageTests.test_path_version_not_storage` |
| JSON names each file's source layer and the first layer that hid it | tests | `projections.test`, `ImageTests.test_summary` |
| The default byte count includes each regular version once if all its names were hidden | tests | `ImageTests.test_hidden_bytes` |
| Each hidden file appears by name or in a folder or package count | tests | `ImageTests.test_summary`, `survey.measure` |

### Use it in a script

| Promise | Held by | Where |
| --- | --- | --- |
| A completed scan and report give status 1 exactly when a pattern matches | tests | `ImageTests.test_patterns`, `ImageTests.test_history_origins_and_privacy` |
| Read or write errors give status 2, even on a match | tests | `Hostile.test_stdout_error`, `Damage.test_regions` |
| A pattern that could never match is refused | tests for `.`, `..`, empty parts, marker names, path limits and wildcards | `ImageTests.test_patterns` |
| Contents of files, values of variables and raw build commands are never printed | tests | `Hostile.test_controls_and_privacy`, `ImageTests.test_variables`, `ImageTests.test_ambiguous_run_arguments` |

## Together

| Promise | Held by | Where |
| --- | --- | --- |
| Markers hide only older files. Opaque markers may come last. Explicit whiteouts must precede their targets and descendants | proof of visibility, tests of order | `Paths.root`, `ImageTests.test_masking_and_component_boundaries`, `ImageTests.test_refusals` |
| A pattern also finds files that share a line, and names them | tests | `ImageTests.test_summary` |
| A pattern also finds files whose name gives no hint | tests | `ImageTests.test_hints_are_separate_from_policy` |
| Multiple platforms require `manifest.json` to select one | tests | `ImageTests.test_index_of_platforms` |
| Damage in a late layer gives no report for the earlier ones | tests | `Damage.test_regions` |

## What we rely on

- Rattle and its proof checker, a research preview. A fault there can make a proof worthless.
- An input that stays as it is while it is read. A changed file is noticed by its
  size and time, a changed folder may not be.
- Linux with `/proc`, for reading a folder.
- Enough memory, and enough disk for the copy of a pipe. If the system ends
  the program, there is no message, and the status is neither 0 nor 1.
- The digests inside the image. They show that its parts belong together, not who made it.

## What we do not promise

- That an image without `look here` holds no secret. Use a program that reads
  contents as well.
- That a secret is gone. The program changes nothing. Replace the secret, then
  build the image again.
- What a running container shows. Mounts and files of the engine come on top.
- That others can't read the report or the copy of a pipe. Paths and digests can
  tell something. An unlinked file can still be on the disk.
- That the text for people stays the same. Scripts should use the status and
  the [JSON](output.md).
