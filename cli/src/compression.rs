// RFC 1952. Check every wrapper, including concatenated members.
use crate::Check;

pub fn table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for i in 0..256 {
        let mut n = i as u32;
        for _ in 0..8 {
            n = (n >> 1) ^ if n & 1 != 0 { 0xedb88320 } else { 0 };
        }
        table[i] = n;
    }
    table
}

fn crc(bytes: &[u8]) -> u32 {
    let table = table();
    let mut sum = 0xffffffffu32;
    for &b in bytes {
        sum = (sum >> 8) ^ table[((sum as u8) ^ b) as usize];
    }
    !sum
}

fn word(raw: &[u8]) -> usize {
    u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize
}

fn header(raw: &[u8]) -> Check<usize> {
    if raw.len() < 18 || !raw.starts_with(&[31, 139, 8]) || raw[3] & 224 != 0 {
        return Err("gzip header");
    }
    let flags = raw[3];
    let mut at = 10;
    if flags & 4 != 0 {
        at += 2 + u16::from_le_bytes([raw[10], raw[11]]) as usize;
    }
    for bit in [8, 16] {
        if flags & bit != 0 {
            while at < raw.len() && raw[at] != 0 { at += 1; }
            at += 1;
        }
    }
    if at + 10 > raw.len() { return Err("short gzip header"); }
    if flags & 2 != 0 {
        if crc(&raw[..at]) as u16 != u16::from_le_bytes([raw[at], raw[at + 1]]) {
            return Err("gzip header CRC");
        }
        at += 2;
    }
    Ok(at)
}

pub fn gzip(mut raw: &[u8], cap: usize) -> Check<Vec<u8>> {
    let mut out = Vec::new();
    let mut members = 0;
    loop {
        members += 1;
        if members > 4096 { return Err("gzip member limit"); }
        raw = &raw[header(raw)?..];
        let start = out.len();
        let mut room = (cap - start).min(16384);
        loop {
            out.resize(start + room, 0);
            match inflate::inflate(raw, &mut out[start..]) {
                Ok((written, used)) => {
                    if used + 8 > raw.len() || written > room { return Err("short gzip trailer"); }
                    out.truncate(start + written);
                    if word(&raw[used..]) != crc(&out[start..]) as usize || word(&raw[used + 4..]) != written {
                        return Err("gzip trailer mismatch");
                    }
                    raw = &raw[used + 8..];
                    break;
                }
                Err(common::Error::Invalid) => return Err("invalid DEFLATE"),
                Err(common::Error::TooSmall) => {
                    if room == cap - start { return Err("gzip expansion limit"); }
                    room = (cap - start).min(room * 2);
                }
            }
        }
        if raw.is_empty() { return Ok(out); }
    }
}

pub fn format(raw: &[u8]) -> &'static str {
    if raw.starts_with(&[31, 139]) { return "gzip"; }
    if raw.len() >= 4 && (word(raw) == 0xfd2fb528 || word(raw) & 0xfffffff0 == 0x184d2a50) {
        return "zstd";
    }
    "tar"
}

use crate::reader::{CHUNK, Packed};

pub enum Decoder {
    Plain,
    Gzip(Box<crate::deflate::Gzip>),
    Zstd(Box<zstd_decoder::Stream>),
    Small(Vec<u8>),
}

impl Decoder {
    pub fn new(kind: &str, size: usize, raw: &mut Packed) -> Check<Self> {
        if kind == "tar" { return Ok(Self::Plain); }
        if kind == "zstd" { return Ok(Self::Zstd(Box::new(zstd_decoder::Stream::new()))); }
        if size <= CHUNK {
            match gzip(raw.fill()?, 4 * crate::MIB) {
                Ok(bytes) => {
                    raw.advance(size);
                    return Ok(Self::Small(bytes));
                }
                Err("gzip expansion limit") => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Self::Gzip(Box::new(crate::deflate::Gzip::new()?)))
    }

    pub fn read(&mut self, raw: &mut Packed, out: &mut Vec<u8>) -> Check<()> {
        match self {
            Self::Gzip(gzip) => gzip.read(raw, out)?,
            Self::Plain => {
                out.extend_from_slice(raw.fill()?);
                raw.advance(out.len());
            }
            Self::Zstd(stream) => {
                while out.is_empty() {
                    let bytes = raw.fill()?;
                    if bytes.is_empty() {
                        if !stream.complete() { return Err("short zstd frame"); }
                        break;
                    }
                    let n = stream.step(bytes, out, crate::DECODED)
                        .map_err(|_| "zstd frame, checksum or window limit")?;
                    raw.advance(n);
                }
            }
            Self::Small(data) => *out = std::mem::take(data),
        }
        Ok(())
    }
}
