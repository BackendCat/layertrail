// Exactly one consumer of the stored stream, and one of its decoded bytes.
use crate::{Check, compression, image::{self, Blob}, store::Source};

pub const CHUNK: usize = 262144;

pub struct Packed {
    source: Source,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    hash: Option<hashing::Parts>,
    inline: Option<Vec<u8>>,
}

impl Packed {
    pub fn fill(&mut self) -> Check<&[u8]> {
        if self.end - self.pos < CHUNK / 2 + 32 && self.source.len() > 0 {
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
            let n = self.source.read(&mut self.buf[self.end..])?;
            let part = &self.buf[self.end..self.end + n];
            if let Some(h) = self.hash.take() {
                self.hash = Some(hashing::add(h, part).ok_or("stored hash length")?);
            }
            if let Some(data) = &mut self.inline { data.extend_from_slice(part); }
            self.end += n;
        }
        Ok(&self.buf[self.pos..self.end])
    }

    pub fn byte(&mut self) -> Check<u8> {
        if self.pos == self.end && self.fill()?.is_empty() { return Err("short gzip stream"); }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    pub fn advance(&mut self, n: usize) { self.pos += n; }
}

pub struct Reader {
    raw: Packed,
    decoder: compression::Decoder,
    buf: Vec<u8>,
    pos: usize,
    total: usize,
    limit: usize,
    hash: Option<hashing::Parts>,
}

impl Reader {
    pub fn new(source: Source, blob: Option<&Blob>, limit: usize) -> Check<Self> {
        let size = source.len();
        if blob.and_then(|b| b.size).is_some_and(|n| n != size) { return Err("descriptor size mismatch"); }
        let inline = blob.and_then(|b| b.inline.as_ref());
        if inline.is_some_and(|s| size > s.len()) { return Err("inline descriptor mismatch"); }
        let mut raw = Packed { source, buf: vec![0; CHUNK], pos: 0, end: 0,
            hash: None, inline: inline.map(|_| Vec::with_capacity(size)) };
        let mut kind = "tar";
        if let Some(b) = blob {
            if b.digest.is_some() { raw.hash = Some(hashing::start()); }
            kind = compression::format(raw.fill()?);
            // The hash of the unpacked bytes is the same one.
            if kind == "tar" { raw.hash = None; }
        }
        let decoder = compression::Decoder::new(kind, size, &mut raw)?;
        Ok(Self { raw, decoder, buf: Vec::new(), pos: 0, total: 0, limit, hash: blob.map(|_| hashing::start()) })
    }

    fn refill(&mut self) -> Check<()> {
        self.pos = 0;
        self.buf.clear();
        self.decoder.read(&mut self.raw, &mut self.buf)?;
        self.total += self.buf.len();
        if self.total > self.limit { return Err("expanded image limit"); }
        if let Some(h) = self.hash.take() {
            self.hash = Some(hashing::add(h, &self.buf).ok_or("decoded hash length")?);
        }
        Ok(())
    }

    pub fn available(&mut self) -> Check<&[u8]> {
        if self.pos == self.buf.len() { self.refill()?; }
        Ok(&self.buf[self.pos..])
    }

    pub fn consume(&mut self, n: usize) { self.pos += n; }

    pub fn exact(&mut self, mut target: &mut [u8]) -> Check<()> {
        while !target.is_empty() {
            let part = self.available()?;
            if part.is_empty() { return Err("short tar record"); }
            let n = target.len().min(part.len());
            target[..n].copy_from_slice(&part[..n]);
            self.consume(n);
            target = &mut target[n..];
        }
        Ok(())
    }

    pub fn position(&self) -> usize { self.total - (self.buf.len() - self.pos) }

    pub fn verify(&self, blob: &Blob, id: &str) -> Check<()> {
        let decoded = image::hex_digest(hashing::finish(self.hash.as_ref().ok_or("missing hash")?));
        if let Some(expected) = &blob.digest {
            let actual = match &self.raw.hash {
                Some(h) => image::hex_digest(hashing::finish(h)),
                None => decoded.clone(),
            };
            if actual != *expected { return Err("descriptor digest mismatch"); }
        }
        if let Some(data) = &blob.inline {
            if !image::same_data(self.raw.inline.as_deref().ok_or("missing inline")?, data) {
                return Err("inline descriptor mismatch");
            }
        }
        if decoded != id { return Err("diff_id mismatch"); }
        Ok(())
    }
}
