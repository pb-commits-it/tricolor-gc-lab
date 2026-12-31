use std::collections::BTreeMap;
use std::fmt;

pub const MAX_JSON_BYTES: usize = 262_144;
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_TRACE_BASE64URL_CHARS: usize = 16_384;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonError {
    ByteBudgetExceeded { actual: usize, max: usize },
    DepthExceeded { max: usize },
    DuplicateKey(String),
    UnknownField(String),
    MissingField(String),
    FloatNotAllowed { offset: usize },
    Syntax { offset: usize, detail: String },
    TypeMismatch { expected: &'static str },
    RangeError { field: String, detail: String },
    Base64UrlCapExceeded { actual: usize, max: usize },
    InvalidBase64Url { detail: String },
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ByteBudgetExceeded { actual, max } => {
                write!(f, "JSON input length {actual} exceeds {max}-byte cap")
            }
            Self::DepthExceeded { max } => {
                write!(f, "JSON nesting depth exceeds maximum depth {max}")
            }
            Self::DuplicateKey(k) => write!(f, "duplicate JSON object key `{k}`"),
            Self::UnknownField(k) => write!(f, "unknown JSON field `{k}`"),
            Self::MissingField(k) => write!(f, "missing required JSON field `{k}`"),
            Self::FloatNotAllowed { offset } => {
                write!(
                    f,
                    "floating-point JSON numbers are forbidden (offset {offset})"
                )
            }
            Self::Syntax { offset, detail } => {
                write!(f, "JSON syntax error at byte {offset}: {detail}")
            }
            Self::TypeMismatch { expected } => write!(f, "JSON type mismatch: expected {expected}"),
            Self::RangeError { field, detail } => {
                write!(f, "out-of-range value for `{field}`: {detail}")
            }
            Self::Base64UrlCapExceeded { actual, max } => {
                write!(f, "base64url trace length {actual} exceeds {max}-char cap")
            }
            Self::InvalidBase64Url { detail } => write!(f, "invalid base64url payload: {detail}"),
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(JsonError::Syntax {
                offset: self.pos,
                detail: "unexpected end of input".to_string(),
            });
        };
        match b {
            b'n' => self.parse_null(),
            b't' | b'f' => self.parse_bool(),
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_int(),
            _ => Err(JsonError::Syntax {
                offset: self.pos,
                detail: format!("unexpected byte 0x{b:02x}"),
            }),
        }
    }

    fn parse_null(&mut self) -> Result<JsonValue, JsonError> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(JsonValue::Null)
        } else {
            Err(JsonError::Syntax {
                offset: self.pos,
                detail: "invalid literal (expected `null`)".to_string(),
            })
        }
    }

    fn parse_bool(&mut self) -> Result<JsonValue, JsonError> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(JsonValue::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(JsonValue::Bool(false))
        } else {
            Err(JsonError::Syntax {
                offset: self.pos,
                detail: "invalid boolean literal".to_string(),
            })
        }
    }

    fn parse_int(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::Syntax {
                        offset: start,
                        detail: "leading zeros are not allowed".to_string(),
                    });
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(JsonError::Syntax {
                    offset: start,
                    detail: "expected digit".to_string(),
                });
            }
        }
        if self.pos == digit_start {
            return Err(JsonError::Syntax {
                offset: start,
                detail: "missing digits".to_string(),
            });
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(JsonError::FloatNotAllowed { offset: self.pos });
        }
        let slice =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| JsonError::Syntax {
                offset: start,
                detail: "invalid UTF-8 in integer".to_string(),
            })?;
        let val = slice.parse::<i64>().map_err(|_| JsonError::Syntax {
            offset: start,
            detail: "integer overflow".to_string(),
        })?;
        Ok(JsonValue::Int(val))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::Syntax {
                offset: self.pos,
                detail: "truncated \\u escape".to_string(),
            });
        }
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(JsonError::Syntax {
                        offset: self.pos - 1,
                        detail: "invalid hex digit in \\u escape".to_string(),
                    });
                }
            };
            acc = (acc << 4) | nibble;
        }
        Ok(acc)
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(JsonError::Syntax {
                offset: start,
                detail: "expected `\"`".to_string(),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(JsonError::Syntax {
                    offset: self.pos,
                    detail: "unescaped control character in string".to_string(),
                });
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(JsonError::Syntax {
                        offset: self.pos,
                        detail: "unterminated string escape".to_string(),
                    });
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || &self.bytes[self.pos..self.pos + 2] != b"\\u"
                            {
                                return Err(JsonError::Syntax {
                                    offset: self.pos,
                                    detail: "unpaired UTF-16 high surrogate".to_string(),
                                });
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JsonError::Syntax {
                                    offset: self.pos,
                                    detail: "invalid UTF-16 low surrogate".to_string(),
                                });
                            }
                            let combined = 0x1_0000
                                + (((code - 0xD800) as u32) << 10)
                                + ((low - 0xDC00) as u32);
                            let ch = char::from_u32(combined).ok_or_else(|| JsonError::Syntax {
                                offset: self.pos,
                                detail: "invalid Unicode scalar".to_string(),
                            })?;
                            out.push(ch);
                        } else {
                            let ch =
                                char::from_u32(code as u32).ok_or_else(|| JsonError::Syntax {
                                    offset: self.pos,
                                    detail: "unpaired UTF-16 surrogate".to_string(),
                                })?;
                            out.push(ch);
                        }
                    }
                    _ => {
                        return Err(JsonError::Syntax {
                            offset: self.pos - 1,
                            detail: "unknown escape sequence".to_string(),
                        });
                    }
                }
            } else {
                if b < 0x80 {
                    out.push(b as char);
                    self.pos += 1;
                } else {
                    let seq_len = if (b & 0xE0) == 0xC0 {
                        2
                    } else if (b & 0xF0) == 0xE0 {
                        3
                    } else if (b & 0xF8) == 0xF0 {
                        4
                    } else {
                        return Err(JsonError::Syntax {
                            offset: self.pos,
                            detail: "invalid UTF-8 lead byte in string".to_string(),
                        });
                    };
                    let end = (self.pos + seq_len).min(self.bytes.len());
                    let seq = std::str::from_utf8(&self.bytes[self.pos..end]).map_err(|_| {
                        JsonError::Syntax {
                            offset: self.pos,
                            detail: "invalid UTF-8 sequence in string".to_string(),
                        }
                    })?;
                    let ch = seq.chars().next().ok_or_else(|| JsonError::Syntax {
                        offset: self.pos,
                        detail: "empty UTF-8 sequence".to_string(),
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(JsonError::Syntax {
            offset: start,
            detail: "unterminated string".to_string(),
        })
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthExceeded {
                max: MAX_JSON_DEPTH,
            });
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(next_depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(JsonError::Syntax {
                        offset: self.pos,
                        detail: "expected `,` or `]` in array".to_string(),
                    });
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthExceeded {
                max: MAX_JSON_DEPTH,
            });
        }
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(JsonError::DuplicateKey(key));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::Syntax {
                    offset: self.pos,
                    detail: "expected `:` after object key".to_string(),
                });
            }
            self.pos += 1;
            let val = self.parse_value(next_depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(JsonError::Syntax {
                        offset: self.pos,
                        detail: "expected `,` or `}` in object".to_string(),
                    });
                }
            }
        }
    }
}

/// Parses bounded, strict JSON (`<= max_bytes`, `depth <= 16`, duplicate keys and floats rejected).
pub fn parse_strict_json_with_max_bytes(
    raw: &str,
    max_bytes: usize,
) -> Result<JsonValue, JsonError> {
    if raw.len() > max_bytes {
        return Err(JsonError::ByteBudgetExceeded {
            actual: raw.len(),
            max: max_bytes,
        });
    }
    let mut parser = Parser::new(raw);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::Syntax {
            offset: parser.pos,
            detail: "trailing characters after top-level JSON value".to_string(),
        });
    }
    Ok(val)
}

/// Parses bounded, strict JSON (`<= 256 KiB`, `depth <= 16`, duplicate keys and floats rejected).
pub fn parse_strict_json(raw: &str) -> Result<JsonValue, JsonError> {
    parse_strict_json_with_max_bytes(raw, MAX_JSON_BYTES)
}

pub fn write_escaped_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn serialize_json(val: &JsonValue) -> String {
    let mut out = String::new();
    write_json_value(&mut out, val);
    out
}

fn write_json_value(out: &mut String, val: &JsonValue) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => out.push_str(&n.to_string()),
        JsonValue::Str(s) => write_escaped_json_str(out, s),
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_value(out, item);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_escaped_json_str(out, k);
                out.push(':');
                write_json_value(out, v);
            }
            out.push('}');
        }
    }
}

impl JsonValue {
    pub fn as_object(&self) -> Result<&BTreeMap<String, JsonValue>, JsonError> {
        match self {
            Self::Object(m) => Ok(m),
            _ => Err(JsonError::TypeMismatch { expected: "object" }),
        }
    }

    pub fn as_array(&self) -> Result<&[JsonValue], JsonError> {
        match self {
            Self::Array(a) => Ok(a),
            _ => Err(JsonError::TypeMismatch { expected: "array" }),
        }
    }

    pub fn as_str(&self) -> Result<&str, JsonError> {
        match self {
            Self::Str(s) => Ok(s),
            _ => Err(JsonError::TypeMismatch { expected: "string" }),
        }
    }

    pub fn as_bool(&self) -> Result<bool, JsonError> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(JsonError::TypeMismatch {
                expected: "boolean",
            }),
        }
    }

    pub fn as_i64(&self) -> Result<i64, JsonError> {
        match self {
            Self::Int(n) => Ok(*n),
            _ => Err(JsonError::TypeMismatch {
                expected: "integer",
            }),
        }
    }
}

pub fn check_allowed_fields(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
) -> Result<(), JsonError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(JsonError::UnknownField(key.clone()));
        }
    }
    Ok(())
}

pub fn req_field<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    name: &str,
) -> Result<&'a JsonValue, JsonError> {
    obj.get(name)
        .ok_or_else(|| JsonError::MissingField(name.to_string()))
}

pub fn req_u8(obj: &BTreeMap<String, JsonValue>, name: &str) -> Result<u8, JsonError> {
    let raw = req_field(obj, name)?.as_i64()?;
    u8::try_from(raw).map_err(|_| JsonError::RangeError {
        field: name.to_string(),
        detail: format!("expected u8, got {raw}"),
    })
}

pub fn req_u16(obj: &BTreeMap<String, JsonValue>, name: &str) -> Result<u16, JsonError> {
    let raw = req_field(obj, name)?.as_i64()?;
    u16::try_from(raw).map_err(|_| JsonError::RangeError {
        field: name.to_string(),
        detail: format!("expected u16, got {raw}"),
    })
}

pub fn req_u32(obj: &BTreeMap<String, JsonValue>, name: &str) -> Result<u32, JsonError> {
    let raw = req_field(obj, name)?.as_i64()?;
    u32::try_from(raw).map_err(|_| JsonError::RangeError {
        field: name.to_string(),
        detail: format!("expected u32, got {raw}"),
    })
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes raw bytes as unpadded RFC 4648 base64url, failing closed if the output
/// would exceed `MAX_TRACE_BASE64URL_CHARS` (suggesting JSON download fallback).
pub fn encode_base64url_bounded(bytes: &[u8]) -> Result<String, JsonError> {
    let full_groups = bytes.len() / 3;
    let rem = bytes.len() % 3;
    let encoded_len = full_groups * 4 + if rem == 0 { 0 } else { rem + 1 };
    if encoded_len > MAX_TRACE_BASE64URL_CHARS {
        return Err(JsonError::Base64UrlCapExceeded {
            actual: encoded_len,
            max: MAX_TRACE_BASE64URL_CHARS,
        });
    }
    let mut out = String::with_capacity(encoded_len);
    let (chunks, tail) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3F) as usize] as char);
    }
    if tail.len() == 1 {
        let n = (tail[0] as u32) << 16;
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
    } else if tail.len() == 2 {
        let n = ((tail[0] as u32) << 16) | ((tail[1] as u32) << 8);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
    }
    Ok(out)
}

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodes unpadded RFC 4648 base64url after enforcing the `<= 16,384`-char pre-decode cap.
pub fn decode_base64url_bounded(encoded: &str) -> Result<Vec<u8>, JsonError> {
    let trimmed = encoded.strip_prefix("#trace=").unwrap_or(encoded);
    if trimmed.len() > MAX_TRACE_BASE64URL_CHARS {
        return Err(JsonError::Base64UrlCapExceeded {
            actual: trimmed.len(),
            max: MAX_TRACE_BASE64URL_CHARS,
        });
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(JsonError::InvalidBase64Url {
            detail: "invalid base64url length mod 4 == 1".to_string(),
        });
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, &ch) in chunk.iter().enumerate() {
            vals[i] = b64url_val(ch).ok_or_else(|| JsonError::InvalidBase64Url {
                detail: format!("invalid base64url character 0x{ch:02x}"),
            })?;
        }
        match chunk.len() {
            4 => {
                let n = ((vals[0] as u32) << 18)
                    | ((vals[1] as u32) << 12)
                    | ((vals[2] as u32) << 6)
                    | (vals[3] as u32);
                out.push(((n >> 16) & 0xFF) as u8);
                out.push(((n >> 8) & 0xFF) as u8);
                out.push((n & 0xFF) as u8);
            }
            3 => {
                if (vals[2] & 0x03) != 0 {
                    return Err(JsonError::InvalidBase64Url {
                        detail: "non-zero trailing bits in 3-char quantum".to_string(),
                    });
                }
                let n =
                    ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12) | ((vals[2] as u32) << 6);
                out.push(((n >> 16) & 0xFF) as u8);
                out.push(((n >> 8) & 0xFF) as u8);
            }
            2 => {
                if (vals[1] & 0x0F) != 0 {
                    return Err(JsonError::InvalidBase64Url {
                        detail: "non-zero trailing bits in 2-char quantum".to_string(),
                    });
                }
                let n = ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12);
                out.push(((n >> 16) & 0xFF) as u8);
            }
            _ => unreachable!(),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys_floats_and_excess_depth() {
        assert!(matches!(
            parse_strict_json(r#"{"a": 1, "a": 2}"#),
            Err(JsonError::DuplicateKey(_))
        ));
        assert!(matches!(
            parse_strict_json(r#"{"a": 1.5}"#),
            Err(JsonError::FloatNotAllowed { .. })
        ));
        assert!(matches!(
            parse_strict_json(r#"{"a": 1e3}"#),
            Err(JsonError::FloatNotAllowed { .. })
        ));

        let deep = format!("{}0{}", "[".repeat(17), "]".repeat(17));
        assert!(matches!(
            parse_strict_json(&deep),
            Err(JsonError::DepthExceeded { max: 16 })
        ));

        let ok_depth = format!("{}0{}", "[".repeat(16), "]".repeat(16));
        assert!(parse_strict_json(&ok_depth).is_ok());
    }

    #[test]
    fn base64url_roundtrips_and_enforces_cap() {
        for len in [0usize, 1, 2, 3, 4, 31, 64] {
            let sample: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let enc = encode_base64url_bounded(&sample).expect("encode");
            let dec = decode_base64url_bounded(&enc).expect("decode");
            assert_eq!(dec, sample);
        }
        let oversized = "A".repeat(MAX_TRACE_BASE64URL_CHARS + 1);
        assert!(matches!(
            decode_base64url_bounded(&oversized),
            Err(JsonError::Base64UrlCapExceeded { .. })
        ));
    }
}
