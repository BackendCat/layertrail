// Copyright 2026 olivetty (https://github.com/olivetty)
// SPDX-License-Identifier: MIT

//! Frames and blocks (RFC 8878, 3.1.1): the headers, the raw, RLE and compressed blocks, and the checksum.

use super::*;

// layertrail: resume on block boundaries, keeping the last window of history.
pub struct Stream {
    decoder: Decoder,
    history: Vec<u8>,
    window: Option<u64>,
    skip: usize,
    expected: Option<u64>,
    count: usize,
    checksum: Option<Checksum>,
}

impl Stream {
    pub fn new() -> Self {
        Self { decoder: Decoder::new(), history: Vec::new(), window: None,
            skip: 0, expected: None, count: 0, checksum: None }
    }

    fn begin(&mut self, input: &[u8], limit: usize) -> Result<usize, String> {
        if input.len() < 4 { return Err(bad("short magic")); }
        let magic = le32(input, 0);
        if magic & 0xfffffff0 == 0x184d2a50 && input.len() >= 8 {
            self.skip = le32(input, 4) as usize;
            return Ok(8);
        }
        if magic != FRAME_MAGIC { return Err(bad("invalid frame")); }
        let len = input.len();
        let mut pos = 4;
        if pos >= len {
            return Err(bad("a frame header cut short"));
        }
        let descriptor = input[pos];
        pos += 1;
        let size_flag = descriptor >> 6;
        let single = (descriptor >> 5) & 1 == 1;
        if descriptor & 8 != 0 {
            return Err(bad("a frame header with its reserved bit set"));
        }
        let checksum = (descriptor >> 2) & 1 == 1;
        let dict_flag = descriptor & 3;
        let mut window: u64 = 0;
        if !single {
            if pos >= len {
                return Err(bad("a frame header cut short"));
            }
            let wd = input[pos];
            pos += 1;
            let base = 1u64 << (10 + (wd >> 3) as u32);
            window = base + (base / 8) * (wd & 7) as u64;
        }
        let dict_size = [0usize, 1, 2, 4][(dict_flag & 3) as usize];
        let size_size = if size_flag == 0 && single { 1 } else { [0usize, 2, 4, 8][(size_flag & 3) as usize] };
        if len - pos < dict_size + size_size {
            return Err(bad("a frame header cut short"));
        }
        if le_n(input, pos, dict_size) != 0 {
            return Err(bad("a frame that needs a dictionary"));
        }
        pos += dict_size;
        let mut content = le_n(input, pos, size_size);
        pos += size_size;
        if size_size == 2 {
            content += 256;
        }
        if single {
            window = content;
        }
        if window > MAX_WINDOW {
            return Err(bad("a window over 8 MiB"));
        }
        if size_size > 0 && content > limit as u64 { return Err(bad("output over the limit")); }
        self.decoder.huf_bits = 0;
        self.decoder.have = [false; 3];
        self.decoder.reps = [1, 4, 8];
        self.history.clear();
        self.window = Some(window);
        self.expected = if size_size > 0 { Some(content) } else { None };
        self.count = 0;
        self.checksum = if checksum { Some(Checksum::new()) } else { None };
        Ok(pos)
    }

    /// Supply at least MAX_BLOCK + 7 bytes unless at EOF. Returns bytes consumed.
    pub fn step(&mut self, input: &[u8], dest: &mut Vec<u8>, room: usize) -> Result<usize, String> {
        if self.skip != 0 {
            let n = self.skip.min(input.len());
            self.skip -= n;
            return Ok(n);
        }
        let Some(window) = self.window else { return self.begin(input, room); };
        let block_max = MAX_BLOCK.min(window as usize);
        let out = &mut self.history;
        if out.len() > window as usize + 1048576 {
            let cut = out.len() - window as usize;
            out.copy_within(cut.., 0);
            out.truncate(window as usize);
        }
        let start = out.len();
        let limit = start + room.min(block_max);
        let frame_start = 0;
        let mut pos = 0;
        let len = input.len();
        if len - pos < 3 {
            return Err(bad("a block header cut short"));
        }
        let header = (input[pos] as u32) | ((input[pos + 1] as u32) << 8) | ((input[pos + 2] as u32) << 16);
        pos += 3;
        let last = header & 1 == 1;
        let kind = (header >> 1) & 3;
        let size = (header >> 3) as usize;
        if size > block_max {
            return Err(bad("a block over its maximum size"));
        }
        if kind == 0 {
            if len - pos < size {
                return Err(bad("a raw block cut short"));
            }
            if size > limit - out.len() {
                return Err(bad("output over the limit"));
            }
            out.extend_from_slice(&input[pos..pos + size]);
            pos += size;
        } else if kind == 1 {
            if pos >= len {
                return Err(bad("an RLE block cut short"));
            }
            if size > limit - out.len() {
                return Err(bad("output over the limit"));
            }
            let byte = input[pos];
            pos += 1;
            let new_len = out.len() + size;
            out.resize(new_len, byte);
        } else if kind == 2 {
            if len - pos < size {
                return Err(bad("a compressed block cut short"));
            }
            self.decoder.block(&input[pos..pos + size], out, frame_start, block_max, window, limit)?;
            pos += size;
        } else {
            return Err(bad("a block of the reserved type"));
        }
        let part = &out[start..];
        self.count += part.len();
        if let Some(sum) = &mut self.checksum { sum.update(part); }
        if last {
            if self.expected.is_some_and(|n| n != self.count as u64) { return Err(bad("frame size")); }
            if let Some(sum) = &self.checksum {
                if len - pos < 4 || le32(input, pos) != sum.finish() as u32 {
                    return Err(bad("frame checksum"));
                }
                pos += 4;
            }
            self.window = None;
        }
        dest.extend_from_slice(part);
        Ok(pos)
    }

    pub fn complete(&self) -> bool { self.window.is_none() && self.skip == 0 }
}

impl Decoder {
    /// Decodes one compressed block (RFC 8878, 3.1.1.3) and appends what it gives to `out`.
    fn block(
        &mut self,
        b: &[u8],
        out: &mut Vec<u8>,
        frame_start: usize,
        block_max: usize,
        window: u64,
        limit: usize,
    ) -> Result<(), String> {
        // 32 bytes to spare, for literals copied 16 at a time.
        if self.lits.len() < MAX_BLOCK + 32 {
            self.lits.resize(MAX_BLOCK + 32, 0);
        }
        let (lit_len, used) = self.literals(b, block_max)?;
        let (nseq, p) = self.sequences(&b[used..], block_max)?;
        // Each sequence is checked against what the block may still write before it is carried out, as libzstd's
        // ZSTD_execSequence does, and copies move 16 bytes at a time: the output gets the room the block may use and
        // 32 bytes to spare, and is cut back to what was written.
        let w0 = out.len();
        let room = limit - w0;
        let block_cap = block_max <= room;
        let cap = if block_cap { block_max } else { room };
        out.resize(w0 + cap + 32, 0);
        let mut reps = self.reps;
        let (w, lp) = if nseq == 0 {
            (w0, 0)
        } else {
            self.run(&b[used + p..], nseq, &mut out[..], w0, w0 + cap, lit_len, frame_start, window, block_cap, &mut reps)?
        };
        self.reps = reps;
        let rest = lit_len - lp;
        if rest > w0 + cap - w {
            return Err(over_cap(block_cap));
        }
        out[w..w + rest].copy_from_slice(&self.lits[lp..lit_len]);
        out.truncate(w + rest);
        Ok(())
    }
}

pub(crate) fn decompress(mut input: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut decoder = Stream::new();
    let mut out = Vec::new();
    while !input.is_empty() {
        let room = limit - out.len();
        let n = decoder.step(input, &mut out, room)?;
        input = &input[n..];
    }
    if !decoder.complete() { return Err(bad("short frame")); }
    Ok(out)
}
