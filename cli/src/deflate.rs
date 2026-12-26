// RFC 1951 sections 3.1 and 3.2. Keep the bit reservoir across reads,
// even at block boundaries. A table lookup may see into the gzip trailer.
use crate::{Check, reader::{CHUNK, Packed}};

#[derive(Default)]
struct Bits {
    word: u64,
    count: usize,
}

impl Bits {
    fn peek(&mut self, raw: &mut Packed, n: usize) -> Check<usize> {
        while self.count < n {
            self.word |= (raw.byte()? as u64) << self.count;
            self.count += 8;
        }
        Ok(self.word as usize & ((1usize << n) - 1))
    }

    fn skip(&mut self, n: usize) {
        self.word >>= n;
        self.count -= n;
    }

    fn take(&mut self, raw: &mut Packed, n: usize) -> Check<usize> {
        let value = self.peek(raw, n)?;
        self.skip(n);
        Ok(value)
    }
}

// Entries hold the symbol and the number of bits to discard. Unassigned
// slots can occur for an empty distance alphabet or a lone one-bit code.
struct Codes {
    width: usize,
    slots: Vec<u16>,
}

impl Codes {
    fn new(lengths: &[u8], alphabet: bool) -> Check<Self> {
        let mut counts = [0usize; 16];
        let mut width = 0;
        for &n in lengths {
            if n > 15 { return Err("code width"); }
            if n != 0 {
                counts[n as usize] += 1;
                width = width.max(n as usize);
            }
        }
        let mut next = [0usize; 16];
        let mut end = 0;
        for i in 1..=width {
            next[i] = end * 2;
            end = next[i] + counts[i];
            if end > 1 << i { return Err("oversubscribed codes"); }
        }
        if end != 1 << width && (alphabet || width > 1) { return Err("incomplete codes"); }
        let mut slots = vec![0; 1 << width];
        for (symbol, &n) in lengths.iter().enumerate() {
            let n = n as usize;
            if n == 0 { continue; }
            let mut code = next[n];
            next[n] += 1;
            let mut index = 0;
            for _ in 0..n {
                index = 2 * index + (code & 1);
                code >>= 1;
            }
            while index < slots.len() {
                slots[index] = (symbol * 16 + n) as u16;
                index += 1 << n;
            }
        }
        Ok(Self { width, slots })
    }

    fn read(&self, raw: &mut Packed, bits: &mut Bits) -> Check<usize> {
        let slot = self.slots[bits.peek(raw, self.width)?] as usize;
        if slot == 0 { return Err("unused DEFLATE code"); }
        bits.skip(slot & 15);
        Ok(slot >> 4)
    }
}

struct Tables {
    lit: Codes,
    dist: Codes,
}

impl Tables {
    fn fixed() -> Check<Self> {
        let mut lengths = [8; 288];
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        Ok(Self { lit: Codes::new(&lengths, false)?, dist: Codes::new(&[5; 32], false)? })
    }

    fn dynamic(raw: &mut Packed, bits: &mut Bits) -> Check<Self> {
        let nl = 257 + bits.take(raw, 5)?;
        let nd = 1 + bits.take(raw, 5)?;
        let nc = 4 + bits.take(raw, 4)?;
        if nl > 286 || nd > 30 { return Err("DEFLATE table size"); }
        let mut sizes = [0; 19];
        let order = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
        for i in 0..nc { sizes[order[i]] = bits.take(raw, 3)? as u8; }
        let code = Codes::new(&sizes, true)?;
        let mut lengths = Vec::new();
        while lengths.len() < nl + nd {
            let (n, value) = match code.read(raw, bits)? {
                16 => (3 + bits.take(raw, 2)?, *lengths.last().ok_or("first code repeats")?),
                17 => (3 + bits.take(raw, 3)?, 0),
                18 => (11 + bits.take(raw, 7)?, 0),
                k => (1, k as u8),
            };
            if lengths.len() + n > nl + nd { return Err("code repeat overrun"); }
            lengths.resize(lengths.len() + n, value);
        }
        if lengths[256] == 0 { return Err("missing end code"); }
        Ok(Self { lit: Codes::new(&lengths[..nl], false)?, dist: Codes::new(&lengths[nl..], false)? })
    }

    fn symbol(&self, raw: &mut Packed, bits: &mut Bits, buf: &mut Vec<u8>) -> Check<bool> {
        let symbol = self.lit.read(raw, bits)?;
        if symbol < 256 {
            buf.push(symbol as u8);
            return Ok(false);
        }
        if symbol == 256 { return Ok(true); }
        if symbol > 285 { return Err("reserved DEFLATE length"); }
        let i = symbol - 257;
        let base = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
        let extra = if i < 8 || i == 28 { 0 } else { i / 4 - 1 };
        let n = base[i] + bits.take(raw, extra)?;
        let d = self.dist.read(raw, bits)?;
        if d >= 30 { return Err("reserved DEFLATE distance"); }
        let distance = if d < 4 { d + 1 } else {
            let k = d / 2 - 1;
            1 + ((2 + d % 2) << k) + bits.take(raw, k)?
        };
        let start = buf.len().checked_sub(distance).ok_or("DEFLATE distance")?;
        // The copy can overlap its source. Each pass doubles the available
        // prefix. A run of one byte needs no intermediate copies.
        if distance == 1 {
            buf.resize(buf.len() + n, buf[start]);
        } else {
            let mut left = n;
            while left != 0 {
                let take = left.min(buf.len() - start);
                buf.extend_from_within(start..start + take);
                left -= take;
            }
        }
        Ok(false)
    }
}

enum Block { Header, Fixed, Dynamic(Tables) }

// RFC 1952 sections 2.2 and 2.3. History and length reset at each member.
pub struct Gzip {
    bits: Bits,
    fixed: Tables,
    block: Block,
    last: bool,
    members: usize,
    active: bool,
    buf: Vec<u8>,
    table: Box<[[u32; 256]; 8]>,
    crc: u32,
    size: usize,
}

// Table k holds the contribution of a byte followed by k zero bytes.
// Use the ordinary one-byte update for headers and the final 0..7 bytes.
fn crc_tables() -> Box<[[u32; 256]; 8]> {
    let mut table = Box::new([[0u32; 256]; 8]);
    table[0] = crate::compression::table();
    for k in 1..8 {
        for b in 0..256 {
            let v = table[k - 1][b];
            table[k][b] = (v >> 8) ^ table[0][v as u8 as usize];
        }
    }
    table
}

impl Gzip {
    pub fn new() -> Check<Self> {
        Ok(Self { bits: Bits::default(), fixed: Tables::fixed()?, block: Block::Header,
            last: false, members: 0, active: false, buf: Vec::new(),
            table: crc_tables(), crc: !0, size: 0 })
    }

    fn header_byte(&mut self, raw: &mut Packed) -> Check<u8> {
        let b = raw.byte()?;
        self.crc = (self.crc >> 8) ^ self.table[0][(self.crc as u8 ^ b) as usize];
        Ok(b)
    }

    fn begin(&mut self, raw: &mut Packed) -> Check<()> {
        self.members += 1;
        if self.members > 4096 { return Err("gzip member limit"); }
        self.crc = !0;
        for expected in [31, 139, 8] {
            if self.header_byte(raw)? != expected { return Err("gzip header"); }
        }
        let flags = self.header_byte(raw)?;
        if flags & 224 != 0 { return Err("gzip flags"); }
        for _ in 0..6 { self.header_byte(raw)?; }
        if flags & 4 != 0 {
            let n = self.header_byte(raw)? as usize + 256 * self.header_byte(raw)? as usize;
            for _ in 0..n { self.header_byte(raw)?; }
        }
        for flag in [8, 16] {
            if flags & flag != 0 { while self.header_byte(raw)? != 0 {} }
        }
        if flags & 2 != 0 && !self.crc as u16 != u16::from_le_bytes([raw.byte()?, raw.byte()?]) {
            return Err("gzip header CRC");
        }
        self.active = true;
        self.crc = !0;
        self.size = 0;
        self.last = false;
        self.buf.clear();
        Ok(())
    }

    fn block(&mut self, raw: &mut Packed) -> Check<()> {
        let bits = &mut self.bits;
        self.last = bits.take(raw, 1)? != 0;
        match bits.take(raw, 2)? {
            0 => {
                bits.skip(bits.count % 8);
                let n = bits.take(raw, 16)?;
                if n + bits.take(raw, 16)? != 65535 { return Err("stored DEFLATE length"); }
                for _ in 0..n { self.buf.push(raw.byte()?); }
            }
            1 => self.block = Block::Fixed,
            2 => self.block = Block::Dynamic(Tables::dynamic(raw, bits)?),
            _ => return Err("reserved DEFLATE block"),
        }
        Ok(())
    }

    pub fn read(&mut self, raw: &mut Packed, out: &mut Vec<u8>) -> Check<()> {
        while out.is_empty() {
            if !self.active {
                if self.members > 0 && raw.fill()?.is_empty() { return Ok(()); }
                self.begin(raw)?;
            }
            let start = self.buf.len();
            while self.buf.len() - start < CHUNK {
                let tables = match &self.block {
                    Block::Header => {
                        if self.last { break; }
                        self.block(raw)?;
                        continue;
                    }
                    Block::Fixed => &self.fixed,
                    Block::Dynamic(t) => t,
                };
                if tables.symbol(raw, &mut self.bits, &mut self.buf)? { self.block = Block::Header; }
            }
            out.extend_from_slice(&self.buf[start..]);
            self.size += out.len();
            let t = &self.table;
            let mut groups = out.chunks_exact(8);
            for g in &mut groups {
                let a = self.crc ^ u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
                let b = a.to_le_bytes();
                self.crc = t[7][b[0] as usize] ^ t[6][b[1] as usize]
                    ^ t[5][b[2] as usize] ^ t[4][b[3] as usize]
                    ^ t[3][g[4] as usize] ^ t[2][g[5] as usize]
                    ^ t[1][g[6] as usize] ^ t[0][g[7] as usize];
            }
            for &b in groups.remainder() {
                self.crc = (self.crc >> 8) ^ self.table[0][(self.crc as u8 ^ b) as usize];
            }
            if self.buf.len() > 32768 {
                let cut = self.buf.len() - 32768;
                self.buf.copy_within(cut.., 0);
                self.buf.truncate(32768);
            }
            if self.last && matches!(self.block, Block::Header) {
                self.bits.skip(self.bits.count % 8);
                if self.bits.take(raw, 32)? as u32 != !self.crc
                    || self.bits.take(raw, 32)? as u32 != self.size as u32 {
                    return Err("gzip trailer mismatch");
                }
                self.active = false;
            }
        }
        Ok(())
    }
}
