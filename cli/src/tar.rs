use crate::{Check, MIB};
use std::collections::{BTreeMap, BTreeSet};

pub const FILE: &str = "file";
pub const DIR: &str = "directory";
pub const HARD: &str = "hardlink";
pub const SYM: &str = "symlink";
pub const DEVICE: &str = "device";
pub const FIFO: &str = "fifo";
pub const MAX_PARTS: usize = 128;
pub const MAX_PART: usize = 255;
const BLOCK: usize = 512;
const MAX_MAP: usize = 65536;

pub struct Member {
    pub path: String,
    pub target: String,
    pub kind: &'static str,
    pub header: usize,
    pub offset: usize,
    pub size: usize,
    pub mode: usize,
    pub sparse: bool,
    pub digest: Option<String>,
}

pub struct Budget {
    pub headers: usize,
    pub names: usize,
    pub sparse: usize,
}

pub struct Tar {
    pub input: crate::reader::Reader,
    receipt: layercheck::Stream,
    seen: BTreeSet<String>,
}

impl Tar {
    pub fn new(input: crate::reader::Reader) -> Self {
        Self { input, receipt: layercheck::stream(), seen: BTreeSet::new() }
    }

    pub fn extend<T>(self, prior: Vec<T>, rows: Vec<(u64, T)>) -> Check<Vec<T>> {
        layercheck::seal(self.receipt, self.input.position() as u64, prior, rows)
            .ok_or("tar padding, end records or member order")
    }

    pub fn next(&mut self, budget: &mut Budget, outer: bool) -> Check<Option<Member>> {
        let mut extra = Extra::new();
        let mut local = false;
        loop {
            let at = self.input.position();
            let mut header = [0; BLOCK];
            self.input.exact(&mut header)?;
            let h = &header[..];
            if h.iter().all(|&b| b == 0) {
                if local || !extra.fields.is_empty() { return Err("orphan tar extension"); }
                if !layercheck::trailer(&mut self.receipt, h) { return Err("end blocks"); }
                loop {
                    let bytes = self.input.available()?;
                    if bytes.is_empty() { return Ok(None); }
                    if !layercheck::trailer(&mut self.receipt, bytes) { return Err("nonzero tar tail"); }
                    let n = bytes.len();
                    self.input.consume(n);
                }
            }
            budget.headers = budget.headers.checked_sub(1).ok_or("tar header limit")?;
            validate(h)?;
            let tag = h[156];
            let mut size = number(&h[124..136])?;
            let start = at + BLOCK;
            if matches!(tag, b'x' | b'g' | b'L' | b'K') {
                if size > MIB { return Err("tar extension limit"); }
                let mut bytes = vec![0; size];
                self.input.exact(&mut bytes)?;
                let body = &bytes[..];
                match tag {
                    b'g' => {
                        if local || !extra.fields.is_empty() { return Err("interleaved global header"); }
                        // Global identity and time fields cannot affect the inventory.
                        Extra::new().pax(body, true)?;
                    }
                    b'x' => {
                        if local { return Err("conflicting PAX headers"); }
                        extra.pax(body, false)?;
                        local = true;
                    }
                    _ => {
                        if body.last() != Some(&0) { return Err("unterminated GNU extension"); }
                        let key = if tag == b'L' { "path" } else { "linkpath" };
                        extra.set(key, field(body)?)?;
                    }
                }
                self.record(at, h, body, layercheck::empty_body())?;
                continue;
            }

            let kind = match tag {
                0 | b'0' | b'S' => FILE,
                b'1' => HARD,
                b'2' => SYM,
                b'5' => DIR,
                // On an overlay filesystem this device would delete a file.
                b'3' if number(&h[329..337])? == 0 && number(&h[337..345])? == 0 => return Err("overlay whiteout device"),
                b'3' | b'4' => DEVICE,
                b'6' => FIFO,
                _ => return Err("unsupported tar type"),
            };
            let mut name = field(&h[..100])?.to_string();
            if &h[257..265] == b"ustar\x0000" {
                let prefix = field(&h[345..500])?;
                if !prefix.is_empty() { name = format!("{}/{}", prefix, name); }
            }
            if let Some(value) = extra.fields.get("size") {
                size = decimal(value)?;
            }
            if kind != FILE && size != 0 { return Err("non-file payload"); }
            let mut offset = start;
            let sparse = tag == b'S' || extra.sparse;
            let mut kept = Vec::new();
            let mut body = layercheck::empty_body();
            let digest = if sparse {
                if outer || kind != FILE { return Err("sparse outer or non-file"); }
                if size > budget.sparse + 2 * MIB { return Err("sparse body limit"); }
                let mut more = if tag == b'S' { h[482] } else { 0 };
                while more != 0 {
                    let n = kept.len();
                    if more != 1 || n >= 2 * MIB { return Err("sparse page limit"); }
                    kept.resize(n + BLOCK, 0);
                    self.input.exact(&mut kept[n..])?;
                    more = kept[n + 504];
                }
                let pages = kept.len();
                kept.resize(pages + size, 0);
                self.input.exact(&mut kept[pages..])?;
                let mut skip = 0;
                let bytes = extra.expand(&kept, h, &mut skip, &mut size, budget)?;
                offset += skip;
                size = bytes.len();
                Some(crate::image::hash(&bytes))
            } else {
                self.payload(size, &mut body, !outer && kind == FILE)?
            };
            let raw = extra.fields.get("path").unwrap_or(&name);
            let path = canonical(raw, kind == DIR)?;
            if !self.seen.insert(path.clone()) { return Err("duplicate path"); }
            let mut target = field(&h[157..257])?.to_string();
            if let Some(link) = extra.fields.get("linkpath") { target = link.clone(); }
            if target.len() > 4096 || target.contains('\0') { return Err("link limit"); }
            // Engines go by the type. Some archives keep an old link name on a plain file.
            if kind != SYM && kind != HARD { target.clear(); } else if target.is_empty() { return Err("link target"); }
            if kind == HARD { target = canonical(&target, false)?; }
            budget.names = budget.names.checked_sub(path.len() + target.len()).ok_or("name budget")?;
            let mode = number(&h[100..108])?;
            self.record(at, h, &kept, body)?;
            return Ok(Some(Member { path, target, kind, header: at, offset, size, mode, sparse, digest }));
        }
    }

    fn payload(&mut self, mut left: usize, body: &mut layercheck::Body, hash: bool) -> Check<Option<String>> {
        let mut parts = sha256::start();
        while left > 0 {
            let bytes = self.input.available()?;
            let n = left.min(bytes.len());
            if n == 0 || !layercheck::feed(body, &bytes[..n]) { return Err("short tar payload"); }
            if hash { parts = sha256::add(parts, &bytes[..n]).ok_or("file hash length")?; }
            self.input.consume(n);
            left -= n;
        }
        Ok(if hash { Some(crate::image::hex_digest(sha256::finish(&parts))) } else { None })
    }

    fn record(&mut self, at: usize, h: &[u8], kept: &[u8], body: layercheck::Body) -> Check<()> {
        let mut pad = [0; BLOCK];
        let n = (BLOCK - self.input.position() % BLOCK) % BLOCK;
        self.input.exact(&mut pad[..n])?;
        if !layercheck::append_frame(&mut self.receipt, at as u64, h, kept, body, &pad[..n]) {
            return Err("tar extent or padding");
        }
        Ok(())
    }
}

fn validate(h: &[u8]) -> Check<()> {
    let mut sum = 256;
    for i in 0..512 {
        if i < 148 || i >= 156 { sum += h[i] as usize; }
    }
    if number(&h[148..156])? != sum { return Err("tar checksum"); }
    let magic = &h[257..265];
    if magic != b"ustar\x0000" && magic != b"ustar  \0" && magic != &[0; 8] {
        return Err("tar magic");
    }
    Ok(())
}

fn field(bytes: &[u8]) -> Check<&str> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if bytes[end..].iter().any(|&b| b != 0) { return Err("tar field after NUL"); }
    std::str::from_utf8(&bytes[..end]).map_err(|_| "tar UTF-8")
}

fn number(raw: &[u8]) -> Check<usize> {
    let mut n = 0usize;
    if raw[0] == 128 {
        for &b in &raw[1..] {
            n = n * 256 + b as usize;
            if n > 1 << 36 { return Err("tar number limit"); }
        }
        return Ok(n);
    }
    let mut digits = false;
    let mut ended = false;
    for &b in raw {
        if b == 32 && !digits && !ended { continue; }
        if b == 0 || b == 32 {
            ended = true;
        } else {
            if ended || b < 48 || b > 55 { return Err("tar octal"); }
            digits = true;
            n = n * 8 + (b - 48) as usize;
        }
    }
    if !digits { return Err("missing tar number"); }
    Ok(n)
}

fn decimal(s: &str) -> Check<usize> {
    if s.len() > 12 || !s.bytes().all(|b| b.is_ascii_digit()) { return Err("PAX number"); }
    s.parse().map_err(|_| "PAX number")
}

// From the root of the image. Engines ignore a leading slash.
pub fn canonical(raw: &str, dir: bool) -> Check<String> {
    if raw.is_empty() || raw.len() > 4096 || raw.contains('\0') { return Err("path limit"); }
    if !dir && (raw.ends_with('/') || raw.ends_with("/.")) { return Err("directory suffix"); }
    let mut parts = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." { continue; }
        if part == ".." { return Err("parent component"); }
        if parts.len() == MAX_PARTS || part.len() > MAX_PART { return Err("path limit"); }
        parts.push(part);
    }
    if parts.is_empty() {
        if dir { return Ok(".".to_string()); }
        return Err("empty path");
    }
    Ok(parts.join("/"))
}

struct Extra {
    fields: BTreeMap<String, String>,
    sparse: bool,
    pairs: Vec<usize>,
}

impl Extra {
    fn new() -> Self {
        Self { fields: BTreeMap::new(), sparse: false, pairs: Vec::new() }
    }

    fn set(&mut self, key: &str, value: &str) -> Check<()> {
        if self.fields.insert(key.to_string(), value.to_string()).is_some() {
            return Err("conflicting tar extension");
        }
        Ok(())
    }

    fn pax(&mut self, mut raw: &[u8], global: bool) -> Check<()> {
        let mut seen = BTreeSet::new();
        while !raw.is_empty() {
            let space = raw.iter().position(|&b| b == 32).ok_or("PAX length")?;
            let len = decimal(std::str::from_utf8(&raw[..space]).map_err(|_| "PAX length")?)?;
            if len < space + 4 || len > raw.len() || raw[len - 1] != 10 { return Err("PAX extent"); }
            let pair = &raw[space + 1..len - 1];
            raw = &raw[len..];
            let eq = pair.iter().position(|&b| b == 61).ok_or("PAX field")?;
            let key = std::str::from_utf8(&pair[..eq]).map_err(|_| "PAX key")?;
            let repeats = key == "GNU.sparse.offset" || key == "GNU.sparse.numbytes";
            if !repeats && !seen.insert(key.to_string()) { return Err("duplicate PAX key"); }
            match key {
                "uid" | "gid" | "gname" | "uname" | "mtime" | "atime" | "ctime" | "comment" => continue,
                _ if key.starts_with("SCHILY.xattr.") && !key.contains("overlay") => continue,
                _ => {}
            }
            if global { return Err("global PAX changes member semantics"); }
            let value = std::str::from_utf8(&pair[eq + 1..]).map_err(|_| "PAX UTF-8")?;
            if value.contains('\0') { return Err("PAX NUL"); }
            if key.starts_with("GNU.sparse.") { self.sparse = true; }
            match key {
                "path" | "linkpath" | "size" | "GNU.sparse.major" | "GNU.sparse.minor" |
                "GNU.sparse.realsize" | "GNU.sparse.size" | "GNU.sparse.numblocks" |
                "GNU.sparse.map" => self.set(key, value)?,
                "GNU.sparse.name" => self.set("path", value)?,
                "GNU.sparse.offset" | "GNU.sparse.numbytes" => {
                    if (self.pairs.len() % 2 == 0) != (key == "GNU.sparse.offset") {
                        return Err("sparse pair order");
                    }
                    self.pairs.push(decimal(value)?);
                }
                _ => return Err("unsupported PAX field"),
            }
        }
        Ok(())
    }
}

// GNU tar manual, sparse archive formats. Extension blocks in the old
// format belong to this span. The 1.0 map counts towards the stored size.
impl Extra {
    fn expand(&mut self, raw: &[u8], h: &[u8], offset: &mut usize,
              size: &mut usize, budget: &mut Budget) -> Check<Vec<u8>> {
        let logical;
        if h[156] == b'S' {
            if self.sparse || self.fields.contains_key("size") || &h[257..265] != b"ustar  \0" {
                return Err("conflicting GNU sparse header");
            }
            logical = number(&h[483..495])?;
            self.old_pairs(&h[386..482])?;
            let mut more = h[482];
            while more != 0 {
                if more != 1 { return Err("GNU sparse continuation"); }
                budget.headers = budget.headers.checked_sub(1).ok_or("sparse block limit")?;
                let page = raw.get(*offset..*offset + BLOCK).ok_or("short sparse map")?;
                self.old_pairs(&page[..504])?;
                if page[505..].iter().any(|&b| b != 0) { return Err("sparse map padding"); }
                more = page[504];
                *offset += BLOCK;
            }
        } else if self.fields.contains_key("GNU.sparse.major") {
            if self.fields.get("GNU.sparse.major").map(|s| s.as_str()) != Some("1")
                || self.fields.get("GNU.sparse.minor").map(|s| s.as_str()) != Some("0")
                || self.fields.contains_key("GNU.sparse.size") || self.fields.contains_key("GNU.sparse.map")
                || self.fields.contains_key("GNU.sparse.numblocks") || !self.pairs.is_empty() {
                return Err("unsupported sparse version");
            }
            logical = decimal(self.fields.get("GNU.sparse.realsize").ok_or("sparse length")?)?;
            let body = raw.get(*offset..*offset + *size).ok_or("short sparse body")?;
            let mut at = 0;
            let count = line(body, &mut at)?;
            if count > MAX_MAP { return Err("sparse map limit"); }
            for _ in 0..count * 2 {
                self.pairs.push(line(body, &mut at)?);
            }
            let skip = (at + 511) / BLOCK * BLOCK;
            if skip > body.len() || body[at..skip].iter().any(|&b| b != 0) {
                return Err("sparse map padding");
            }
            *offset += skip;
            *size -= skip;
        } else {
            if self.fields.contains_key("GNU.sparse.minor") || self.fields.contains_key("GNU.sparse.realsize") {
                return Err("incomplete sparse version");
            }
            logical = decimal(self.fields.get("GNU.sparse.size").ok_or("sparse size")?)?;
            let count = decimal(self.fields.get("GNU.sparse.numblocks").ok_or("sparse count")?)?;
            if let Some(map) = self.fields.get("GNU.sparse.map") {
                if !self.pairs.is_empty() { return Err("duplicate sparse map"); }
                if !map.is_empty() {
                    for field in map.split(',') {
                        self.pairs.push(decimal(field)?);
                    }
                }
            }
            if self.pairs.len() != count * 2 { return Err("sparse count mismatch"); }
        }

        if self.pairs.len() > 2 * MAX_MAP { return Err("sparse map limit"); }
        budget.sparse = budget.sparse.checked_sub(logical).ok_or("sparse expansion limit")?;
        let mut stored = raw.get(*offset..*offset + *size).ok_or("short sparse data")?;
        let mut end = 0;
        let mut out = vec![0; logical];
        for pair in self.pairs.chunks_exact(2) {
            let (at, len) = (pair[0], pair[1]);
            end = if at < end { return Err("overlapping sparse map"); } else { at + len };
            if end > logical || len > stored.len() { return Err("sparse extent"); }
            out[at..end].copy_from_slice(&stored[..len]);
            stored = &stored[len..];
        }
        if !stored.is_empty() { return Err("unused sparse payload"); }
        Ok(out)
    }

    fn old_pairs(&mut self, fields: &[u8]) -> Check<()> {
        let mut blank = false;
        for pair in fields.chunks_exact(24) {
            if pair.iter().all(|&b| b == 0) {
                blank = true;
                continue;
            }
            if blank || self.pairs.len() >= 2 * MAX_MAP { return Err("invalid GNU sparse map"); }
            self.pairs.push(number(&pair[..12])?);
            self.pairs.push(number(&pair[12..])?);
        }
        Ok(())
    }
}

fn line(raw: &[u8], at: &mut usize) -> Check<usize> {
    let start = *at;
    while *at < raw.len() && raw[*at] != 10 {
        *at += 1;
    }
    if *at == raw.len() { return Err("short sparse line"); }
    let value = decimal(std::str::from_utf8(&raw[start..*at]).map_err(|_| "sparse line")?)?;
    *at += 1;
    Ok(value)
}
