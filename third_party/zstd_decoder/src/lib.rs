// Copyright 2026 olivetty (https://github.com/olivetty)
// SPDX-License-Identifier: MIT

//! A Zstandard decoder (RFC 8878) with the XXH64 content checksum, for bodies that are sent as `Content-Encoding: zstd`
//! and for any other Zstandard data that fits in memory.
//!
//! [`decompress`] decodes one or more frames into one buffer. It skips skippable frames, checks each frame's checksum
//! and declared content size when it has them, and refuses: a window over 8 MiB (RFC 9659 caps the windows of HTTP's
//! `zstd` content coding at 8 MB; a single-segment frame's window is its content size), a frame that needs a
//! dictionary, output over the caller's limit, and any malformed input. An empty input decodes to nothing.
//!
//! ```
//! // A frame that holds the four bytes "zstd" and their XXH64 checksum, as libzstd 1.5.7 writes it.
//! let frame = [
//!     0x28, 0xb5, 0x2f, 0xfd, 0x24, 0x04, 0x21, 0x00, 0x00, 0x7a, 0x73, 0x74, 0x64, 0x45, 0x2f, 0xa4, 0x1d,
//! ];
//! assert_eq!(zstd_decoder::decompress(&frame, 1 << 20).unwrap(), b"zstd");
//!
//! // Cut short, it is an error; so is output over the limit that the caller sets.
//! assert!(zstd_decoder::decompress(&frame[..10], 1 << 20).is_err());
//! assert!(zstd_decoder::decompress(&frame, 3).is_err());
//! ```
//!
//! There is no `unsafe` in the crate and it has no dependencies. It is also built by [Rattle](https://github.com/anthropics/rattle),
//! whose compiler proves memory safety for any input; the Huffman fast loop (`huf4.rt`) is written in Rattle's plain
//! dialect with contracts, and is proved never to abort and to end (see the README).
//!
//! Sources followed:
//! - RFC 8878, "Zstandard Compression and the 'application/zstd' Media Type" (<https://www.rfc-editor.org/rfc/rfc8878>):
//!   frames, blocks, literals, sequences, FSE and Huffman coding, repeat offsets, default distributions.
//! - RFC 9659, "Window Sizing for Zstandard Content Encoding" (<https://www.rfc-editor.org/rfc/rfc9659>): the 8 MB
//!   window that HTTP's `zstd` content coding allows.
//! - facebook/zstd's doc/zstd_compression_format.md (<https://github.com/facebook/zstd>), the living version of the
//!   format, for its later clarifications: Block_Maximum_Size bounds a block's decompressed size too, 4-stream literals
//!   need at least 6 bytes, Huffman codes are at most 11 bits, every Huffman and sequence bitstream must be consumed
//!   exactly, and the rules for when FSE-coded Huffman weights end and when a Huffman tree is corrupt.
//! - facebook/zstd's doc/educational_decoder/zstd_decompress.c, the compact reference decoder: how FSE and Huffman
//!   decoding tables are built, the order in which sequence fields and states are read, and how a bitstream that is
//!   read past its start behaves.
//! - facebook/zstd's lib/decompress/zstd_decompress_block.c and lib/common/huf.h, for libzstd's own limits where the
//!   documents leave them to the decoder: offset codes up to 31, and no bytes after an empty sequences section.
//! - Cyan4973/xxHash's doc/xxhash_spec.md (<https://github.com/Cyan4973/xxHash>), for XXH64.
//!
//! What makes it fast comes from libzstd v1.5.7 (<https://github.com/facebook/zstd>), which was read for it:
//! - lib/decompress/huf_decompress.c, HUF_decompress4X1_usingDTable_internal_fast_c_loop: the four literal streams
//!   decoded side by side, five symbols each between loads, from words held from the top down above a marker bit.
//! - lib/common/bitstream.h, BIT_DStream_t and BIT_reloadDStream: sequence bits taken from a word loaded 8 bytes at a
//!   time.
//! - lib/decompress/zstd_decompress_block.c: ZSTD_buildFSETable's ZSTD_seqSymbol (all a state gives, in one word),
//!   ZSTD_decodeSequence, ZSTD_decompressSequences_body (each sequence carried out as soon as it is decoded, with no
//!   list of them), ZSTD_execSequence, ZSTD_wildcopy and ZSTD_overlapCopy8 (copies of 16 and 8 bytes that may write
//!   past the sequence, into room kept for that, and spread a match of distance under 8).
//! - facebook/zstd commit c7269ad ("Improve fast huffman decoding speed in linux kernel"): shift counts masked so
//!   that the compiler drops its checks on them.

#![forbid(unsafe_code)]
// The hot functions take their state as arguments, so that it stays in registers.
#![allow(clippy::too_many_arguments)]
// Sums such as `(size + 3) / 4` stay as they were written when the code was moved here: it is moved, not rewritten.
#![allow(clippy::manual_div_ceil)]

mod bits;
mod checksum;
mod decoder;
mod exec;
mod fse;
mod tables;

pub use checksum::xxh64;

/// The Huffman fast loop, in plain Rattle (`src/huf4.rt`). Public only so that the tests can hold it against a plain
/// decoder; it is not part of the API.
///
/// Cargo's build reads the file without its contract lines (`build.rs` writes it and sets the cfg `stripped`); Rattle's
/// build reads it as it is.
#[cfg(stripped)]
#[doc(hidden)]
// The loop's label names its invariant for Rattle's proof; rustc has no use for it.
#[allow(unused_labels)]
pub mod huf4 {
    include!(concat!(env!("OUT_DIR"), "/huf4.rs"));
}
#[cfg(not(stripped))]
#[doc(hidden)]
pub mod huf4;

/// The largest window that [`decompress`] accepts: 8 MiB, the cap that RFC 9659 puts on the windows of HTTP's `zstd`
/// content coding. A frame that asks for more is refused.
pub const MAX_WINDOW: u64 = tables::MAX_WINDOW;

/// Why a stream was refused: a short message that names what was wrong with it (for example "a wrong checksum", or
/// "a window over 8 MiB"), prefixed with "zstd: ". The text is for people; it may change between versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    message: String,
}

impl Error {
    /// The message, as [`Display`](core::fmt::Display) writes it.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// Decodes `input`: one or more Zstandard frames and skippable frames, back to back.
///
/// Fails on malformed input, on a frame that needs a dictionary, on a window over [`MAX_WINDOW`], on a checksum or a
/// declared content size that the data does not match, and when the output would be longer than `limit` bytes. An
/// empty `input` gives an empty output. Any `limit` is allowed, `usize::MAX` included. A frame that declares a content
/// size over what is left of the limit is refused before any of it is decoded.
pub fn decompress(input: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    match decoder::decompress(input, limit) {
        Ok(out) => Ok(out),
        Err(message) => Err(Error { message }),
    }
}
pub use decoder::Stream;
