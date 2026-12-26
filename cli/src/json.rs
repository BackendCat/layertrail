// RFC 8259. Keep object keys after unescaping, including those we do not use.
use crate::Check;
use std::collections::BTreeMap;

pub enum Json {
    Object(BTreeMap<String, Json>),
    Array(Vec<Json>),
    Text(String),
    Number(String),
    Bool(bool),
    Null,
}

impl Json {
    pub fn field(&self, key: &str) -> Check<Option<&Json>> {
        match self {
            Self::Object(fields) => Ok(fields.get(key)),
            _ => Err("expected JSON object"),
        }
    }

    pub fn get(&self, key: &str) -> Check<&Json> {
        self.field(key)?.ok_or("missing JSON field")
    }

    pub fn list(&self) -> Check<&[Json]> {
        match self {
            Self::Array(items) => Ok(items),
            _ => Err("expected JSON array"),
        }
    }

    pub fn text(&self) -> Check<&str> {
        match self {
            Self::Text(value) => Ok(value),
            _ => Err("expected JSON string"),
        }
    }

    pub fn number(&self) -> Check<usize> {
        match self {
            Self::Number(value) => value.parse().map_err(|_| "JSON integer range"),
            _ => Err("expected JSON integer"),
        }
    }
}

struct Parser<'a> {
    raw: &'a [u8],
    at: usize,
    left: usize,
}

pub fn parse(raw: &[u8]) -> Check<Json> {
    if raw.len() > 8 * crate::MIB { return Err("JSON size limit"); }
    let mut parser = Parser { raw, at: 0, left: 262144 };
    let value = parser.value(0)?;
    parser.space();
    if parser.at != raw.len() { return Err("trailing JSON"); }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> u8 {
        self.raw.get(self.at).copied().unwrap_or(0)
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.peek() != b { return false; }
        self.at += 1;
        true
    }

    fn space(&mut self) {
        while matches!(self.peek(), 9 | 10 | 13 | 32) {
            self.at += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Check<Json> {
        if depth > 48 || self.left == 0 { return Err("JSON complexity limit"); }
        self.left -= 1;
        self.space();
        if self.eat(b'{') {
            let mut fields = BTreeMap::new();
            self.space();
            if !self.eat(b'}') {
                loop {
                    self.space();
                    let key = self.string()?;
                    self.space();
                    if !self.eat(b':') { return Err("missing JSON colon"); }
                    if fields.insert(key, self.value(depth + 1)?).is_some() {
                        return Err("duplicate JSON field");
                    }
                    self.space();
                    if self.eat(b'}') { break; }
                    if !self.eat(b',') { return Err("JSON object separator"); }
                }
            }
            return Ok(Json::Object(fields));
        }
        if self.eat(b'[') {
            let mut items = Vec::new();
            self.space();
            if !self.eat(b']') {
                loop {
                    items.push(self.value(depth + 1)?);
                    self.space();
                    if self.eat(b']') { break; }
                    if !self.eat(b',') { return Err("JSON array separator"); }
                }
            }
            return Ok(Json::Array(items));
        }
        if self.peek() == b'"' { return Ok(Json::Text(self.string()?)); }
        for (token, value) in [("true", Json::Bool(true)), ("false", Json::Bool(false)), ("null", Json::Null)] {
            if self.raw[self.at..].starts_with(token.as_bytes()) {
                self.at += token.len();
                return Ok(value);
            }
        }
        let start = self.at;
        self.eat(b'-');
        if !self.eat(b'0') { self.digits()?; }
        if self.eat(b'.') { self.digits()?; }
        if self.eat(b'e') || self.eat(b'E') {
            if !self.eat(b'-') { self.eat(b'+'); }
            self.digits()?;
        }
        if self.at - start > 128 { return Err("JSON number limit"); }
        Ok(Json::Number(std::str::from_utf8(&self.raw[start..self.at]).map_err(|_| "number")?.to_string()))
    }

    fn digits(&mut self) -> Check<()> {
        if !self.peek().is_ascii_digit() { return Err("invalid JSON number"); }
        while self.peek().is_ascii_digit() { self.at += 1; }
        Ok(())
    }

    fn hex(&mut self) -> Check<u32> {
        let mut value = 0;
        for _ in 0..4 {
            value = value * 16 + (self.peek() as char).to_digit(16).ok_or("JSON escape")?;
            self.at += 1;
        }
        Ok(value)
    }

    fn string(&mut self) -> Check<String> {
        if !self.eat(b'"') { return Err("expected JSON string"); }
        let mut out = Vec::new();
        while !self.eat(b'"') {
            if self.peek() < 32 { return Err("control or short JSON string"); }
            if !self.eat(b'\\') {
                out.push(self.peek());
                self.at += 1;
                continue;
            }
            let escape = self.peek();
            self.at += 1;
            match escape {
                b'"' | b'/' | b'\\' => out.push(escape),
                b'b' => out.push(8),
                b'f' => out.push(12),
                b'n' => out.push(10),
                b'r' => out.push(13),
                b't' => out.push(9),
                b'u' => {
                    let mut code = self.hex()?;
                    if code >= 0xd800 && code < 0xdc00 {
                        if !self.eat(b'\\') || !self.eat(b'u') { return Err("JSON surrogate pair"); }
                        let low = self.hex()?;
                        if low < 0xdc00 || low >= 0xe000 { return Err("JSON low surrogate"); }
                        code = 65536 + (code - 0xd800) * 1024 + low - 0xdc00;
                    }
                    let scalar = char::from_u32(code).ok_or("JSON scalar")?;
                    out.extend_from_slice(scalar.encode_utf8(&mut [0; 4]).as_bytes());
                }
                _ => return Err("invalid JSON escape"),
            }
        }
        String::from_utf8(out).map_err(|_| "JSON UTF-8")
    }
}
