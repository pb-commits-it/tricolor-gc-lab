//! Zero-allocation, non-recursive bounded JSON & base64url decoder and streaming JSON writer
//! residing strictly inside `W_DECODE` (4 MiB).
//! Pure `#![forbid(unsafe_code)]`, `#![no_std]`-clean.

use core::fmt::{self, Write};

use crate::arena::{
    AllocMarkColor, GenerationalConfig, InitialSlotSpec, ObjRef, MAX_ACTIVE_FIBERS, MAX_CLI_SLOTS,
    MAX_SAFE_INITIAL_SEQ_OR_EPOCH, MAX_VISUAL_SLOTS, NUM_FIBER_REGS, NUM_GLOBALS,
    NUM_OBJECT_FIELDS,
};
use crate::counterfactual::{ActorSlot, MAX_ADAPTED_STEPS};
use crate::fixed::bank::{
    bank_actor_len, bank_frame_count, bank_prog_len, decode_actor_2, decode_initial_state_16k,
    decode_mutator_op_16, encode_actor_2, encode_initial_state_16k, encode_mutator_op_16,
    pack_policy, InitialTapeHeader, BHDR_OFF_ACTOR_LEN, BHDR_OFF_POLICY_PACKED, BHDR_OFF_PROG0_LEN,
    BHDR_OFF_PROG1_LEN, BHDR_OFF_TOTAL_SLOTS, BHDR_OFF_UNLOCKED0, BHDR_OFF_UNLOCKED1,
};
use crate::fixed::layout::*;
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::vm::LegalMutatorOp;

pub const MAX_JSON_BYTES: usize = 262_144;
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_TRACE_BASE64URL_CHARS: usize = 16_384;

// ---------- W_DECODE Fixed Partitioning (4 MiB = 4,194,304 B) ----------
// 0..2,097,152       : Flat token array (262,144 × 8 B)
// 2,097,152..2,359,296 : Decoded UTF-8 string pool (262,144 B)
// 2,359,296..3,407,872 : Duplicate-key / index workspace (1,048,576 B)
// 3,407,872..3,473,408 : 16-level cursor stack + validation scratch (65,536 B)
// 3,473,408..4,194,304 : Base64url decode buffer & extra validation tables (720,896 B)
const OFF_TOKENS: usize = 0;
const MAX_TOKENS: usize = 262_144;
const OFF_STR_POOL: usize = 2_097_152;
const STR_POOL_CAP: usize = 262_144;
const OFF_DUP_WS: usize = 2_359_296;
const DUP_WS_BYTES: usize = 1_048_576;
const OFF_VAL_SCRATCH: usize = OFF_DUP_WS + DUP_WS_BYTES; // 3,407,872 (65,536 B before OFF_B64_OUT)
const VAL_SEEN_SEQ_VALS_OFF: usize = 0; // 4,096 × 4 B = 16,384 B
const VAL_SEEN_SEQ_HT_OFF: usize = 16_384; // 8,192 × 2 B = 16,384 B (load factor <= 50%)
const VAL_SEEN_SEQ_HT_BUCKETS: usize = 8_192;
const OFF_B64_OUT: usize = 3_473_408;
const B64_OUT_CAP: usize = 262_144;
// Inside DUP_WS (1 MiB):
// - When hash table is not used (<= 32 keys in an object): linear key-token stack at DUP_WS[0..262,144] (65,536 u32s)
// - When any object exceeds 32 keys: hash table of 131,072 × 8 B = 1,048,576 B storing (obj_uid: u32, tok_idx: u32)
const DUP_HASH_BUCKETS: usize = 131_072; // 131,072 * 8 = 1,048,576 B exact!
const LINEAR_DUP_THRESHOLD: usize = 32;

const TOK_NULL: u8 = 0;
const TOK_FALSE: u8 = 1;
const TOK_TRUE: u8 = 2;
const TOK_INT: u8 = 3;
const TOK_STR: u8 = 4;
const TOK_ARRAY: u8 = 5;
const TOK_OBJECT: u8 = 6;

#[inline]
fn tok_write(ws: &mut [u8], idx: usize, kind: u8, a: u32, b: u32) -> Result<(), FixedError> {
    if idx >= MAX_TOKENS {
        return Err(FixedError::bounds("JSON token count exceeds 262144 cap"));
    }
    let off = OFF_TOKENS + idx * 8;
    let w0 = (u32::from(kind) & 0x0F) | (a << 4);
    write_u32(ws, off, w0)?;
    write_u32(ws, off + 4, b)
}

#[inline]
fn tok_kind(ws: &[u8], idx: usize) -> u8 {
    (read_u32(ws, OFF_TOKENS + idx * 8) & 0x0F) as u8
}

#[inline]
fn tok_a(ws: &[u8], idx: usize) -> u32 {
    read_u32(ws, OFF_TOKENS + idx * 8) >> 4
}

#[inline]
fn tok_b(ws: &[u8], idx: usize) -> u32 {
    read_u32(ws, OFF_TOKENS + idx * 8 + 4)
}

#[inline]
fn tok_next(ws: &[u8], idx: usize) -> usize {
    match tok_kind(ws, idx) {
        TOK_ARRAY | TOK_OBJECT => tok_b(ws, idx) as usize,
        _ => idx + 1,
    }
}

#[inline]
fn tok_str(ws: &[u8], idx: usize) -> Result<&str, FixedError> {
    if tok_kind(ws, idx) != TOK_STR {
        return Err(FixedError::schema("JSON type mismatch: expected string"));
    }
    let off = OFF_STR_POOL + (tok_a(ws, idx) as usize);
    let len = tok_b(ws, idx) as usize;
    let bytes = ws
        .get(off..off + len)
        .ok_or_else(|| FixedError::schema("decoded string out of bounds"))?;
    core::str::from_utf8(bytes).map_err(|_| FixedError::schema("invalid UTF-8 in decoded string"))
}

#[inline]
fn tok_bool(ws: &[u8], idx: usize) -> Result<bool, FixedError> {
    match tok_kind(ws, idx) {
        TOK_TRUE => Ok(true),
        TOK_FALSE => Ok(false),
        _ => Err(FixedError::schema("JSON type mismatch: expected boolean")),
    }
}

#[inline]
fn tok_i64(ws: &[u8], raw: &[u8], idx: usize) -> Result<i64, FixedError> {
    if tok_kind(ws, idx) != TOK_INT {
        return Err(FixedError::schema("JSON type mismatch: expected integer"));
    }
    let off = tok_a(ws, idx) as usize;
    let len = tok_b(ws, idx) as usize;
    let slice = raw
        .get(off..off + len)
        .ok_or_else(|| FixedError::schema("integer slice out of bounds"))?;
    let s = core::str::from_utf8(slice).map_err(|_| FixedError::schema("invalid UTF-8 integer"))?;
    s.parse::<i64>()
        .map_err(|_| FixedError::schema("integer overflow"))
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

#[derive(Clone, Copy)]
struct StackFrame {
    is_object: bool,
    tok_idx: usize,
    count: u32,
    obj_uid: u32,
    dup_base: usize,
    expect_colon_then_val: bool,
    expect_key: bool,
    expect_comma_or_close: bool,
}

impl StackFrame {
    const EMPTY: Self = Self {
        is_object: false,
        tok_idx: 0,
        count: 0,
        obj_uid: 0,
        dup_base: 0,
        expect_colon_then_val: false,
        expect_key: false,
        expect_comma_or_close: false,
    };
}

/// Non-recursive strict JSON parser into `W_DECODE`.
/// Preserves exact baseline limits (`<= 262,144 B`, `depth <= 16`) and exact error taxonomy:
/// - `ByteBudgetExceeded`, `DepthExceeded` -> `BoundsExceeded`
/// - `DuplicateKey`, `FloatNotAllowed`, `Syntax` -> `InvalidReplaySchema`
pub struct FlatJsonDoc<'a> {
    raw: &'a [u8],
    ws: &'a [u8],
    pub token_count: usize,
    pub high_water_bytes: usize,
}

fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, FixedError> {
    if *pos + 4 > bytes.len() {
        return Err(FixedError::schema(
            "JSON syntax error: truncated \\u escape",
        ));
    }
    let mut acc = 0u16;
    for _ in 0..4 {
        let b = bytes[*pos];
        *pos += 1;
        let nibble = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => {
                return Err(FixedError::schema(
                    "JSON syntax error: invalid hex digit in \\u escape",
                ));
            }
        };
        acc = (acc << 4) | nibble;
    }
    Ok(acc)
}

fn parse_string_into_pool(
    bytes: &[u8],
    pos: &mut usize,
    ws: &mut [u8],
    str_len: &mut usize,
) -> Result<(u32, u32), FixedError> {
    if bytes.get(*pos).copied() != Some(b'"') {
        return Err(FixedError::schema("JSON syntax error: expected `\"`"));
    }
    *pos += 1;
    let out_start = *str_len;
    let mut utf8_tmp = [0u8; 4];

    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            *pos += 1;
            let len = *str_len - out_start;
            return Ok((out_start as u32, len as u32));
        }
        if b < 0x20 {
            return Err(FixedError::schema(
                "JSON syntax error: unescaped control character in string",
            ));
        }
        if b == b'\\' {
            *pos += 1;
            let Some(&esc) = bytes.get(*pos) else {
                return Err(FixedError::schema(
                    "JSON syntax error: unterminated string escape",
                ));
            };
            *pos += 1;
            let ch_opt: Option<char> = match esc {
                b'"' => Some('"'),
                b'\\' => Some('\\'),
                b'/' => Some('/'),
                b'b' => Some('\u{0008}'),
                b'f' => Some('\u{000C}'),
                b'n' => Some('\n'),
                b'r' => Some('\r'),
                b't' => Some('\t'),
                b'u' => {
                    let code = parse_hex4(bytes, pos)?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        if *pos + 2 > bytes.len() || &bytes[*pos..*pos + 2] != b"\\u" {
                            return Err(FixedError::schema(
                                "JSON syntax error: unpaired UTF-16 high surrogate",
                            ));
                        }
                        *pos += 2;
                        let low = parse_hex4(bytes, pos)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(FixedError::schema(
                                "JSON syntax error: invalid UTF-16 low surrogate",
                            ));
                        }
                        let combined =
                            0x1_0000 + ((u32::from(code - 0xD800)) << 10) + u32::from(low - 0xDC00);
                        let ch = char::from_u32(combined).ok_or_else(|| {
                            FixedError::schema("JSON syntax error: invalid Unicode scalar")
                        })?;
                        Some(ch)
                    } else {
                        let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                            FixedError::schema("JSON syntax error: unpaired UTF-16 surrogate")
                        })?;
                        Some(ch)
                    }
                }
                _ => {
                    return Err(FixedError::schema(
                        "JSON syntax error: unknown escape sequence",
                    ));
                }
            };
            if let Some(ch) = ch_opt {
                let encoded = ch.encode_utf8(&mut utf8_tmp).as_bytes();
                if *str_len + encoded.len() > STR_POOL_CAP {
                    return Err(FixedError::bounds("decoded string pool exceeded 256 KiB"));
                }
                ws[OFF_STR_POOL + *str_len..OFF_STR_POOL + *str_len + encoded.len()]
                    .copy_from_slice(encoded);
                *str_len += encoded.len();
            }
        } else if b < 0x80 {
            if *str_len + 1 > STR_POOL_CAP {
                return Err(FixedError::bounds("decoded string pool exceeded 256 KiB"));
            }
            ws[OFF_STR_POOL + *str_len] = b;
            *str_len += 1;
            *pos += 1;
        } else {
            let seq_len = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                return Err(FixedError::schema(
                    "JSON syntax error: invalid UTF-8 lead byte in string",
                ));
            };
            let end = (*pos + seq_len).min(bytes.len());
            let seq = core::str::from_utf8(&bytes[*pos..end]).map_err(|_| {
                FixedError::schema("JSON syntax error: invalid UTF-8 sequence in string")
            })?;
            let ch = seq
                .chars()
                .next()
                .ok_or_else(|| FixedError::schema("JSON syntax error: empty UTF-8 sequence"))?;
            let clen = ch.len_utf8();
            if *str_len + clen > STR_POOL_CAP {
                return Err(FixedError::bounds("decoded string pool exceeded 256 KiB"));
            }
            ws[OFF_STR_POOL + *str_len..OFF_STR_POOL + *str_len + clen]
                .copy_from_slice(&bytes[*pos..*pos + clen]);
            *str_len += clen;
            *pos += clen;
        }
    }
    Err(FixedError::schema("JSON syntax error: unterminated string"))
}

fn parse_int_span(bytes: &[u8], pos: &mut usize) -> Result<(u32, u32), FixedError> {
    let start = *pos;
    if bytes.get(*pos).copied() == Some(b'-') {
        *pos += 1;
    }
    let digit_start = *pos;
    match bytes.get(*pos).copied() {
        Some(b'0') => {
            *pos += 1;
            if matches!(bytes.get(*pos).copied(), Some(b'0'..=b'9')) {
                return Err(FixedError::schema(
                    "JSON syntax error: leading zeros are not allowed",
                ));
            }
        }
        Some(b'1'..=b'9') => {
            while matches!(bytes.get(*pos).copied(), Some(b'0'..=b'9')) {
                *pos += 1;
            }
        }
        _ => {
            return Err(FixedError::schema("JSON syntax error: expected digit"));
        }
    }
    if *pos == digit_start {
        return Err(FixedError::schema("JSON syntax error: missing digits"));
    }
    if matches!(bytes.get(*pos).copied(), Some(b'.' | b'e' | b'E')) {
        return Err(FixedError::schema(
            "floating-point JSON numbers are forbidden",
        ));
    }
    let slice = core::str::from_utf8(&bytes[start..*pos])
        .map_err(|_| FixedError::schema("invalid UTF-8 in integer"))?;
    let _ = slice
        .parse::<i64>()
        .map_err(|_| FixedError::schema("JSON syntax error: integer overflow"))?;
    Ok((start as u32, (*pos - start) as u32))
}

fn dup_hash_insert(ws: &mut [u8], obj_uid: u32, key_tok: usize) -> Result<(), FixedError> {
    let key_off = OFF_STR_POOL + (tok_a(ws, key_tok) as usize);
    let key_len = tok_b(ws, key_tok) as usize;
    let h = fnv1a_32(&ws[key_off..key_off + key_len]) ^ obj_uid.wrapping_mul(0x9E37_79B1);
    let mut slot = (h as usize) & (DUP_HASH_BUCKETS - 1);
    for _ in 0..DUP_HASH_BUCKETS {
        let entry_off = OFF_DUP_WS + slot * 8;
        let existing_uid = read_u32(ws, entry_off);
        if existing_uid == 0 {
            write_u32(ws, entry_off, obj_uid)?;
            write_u32(ws, entry_off + 4, key_tok as u32)?;
            return Ok(());
        }
        if existing_uid == obj_uid {
            let ex_tok = read_u32(ws, entry_off + 4) as usize;
            let ex_off = OFF_STR_POOL + (tok_a(ws, ex_tok) as usize);
            let ex_len = tok_b(ws, ex_tok) as usize;
            if ex_len == key_len && ws[ex_off..ex_off + ex_len] == ws[key_off..key_off + key_len] {
                return Err(FixedError::schema("duplicate JSON object key"));
            }
        }
        slot = (slot + 1) & (DUP_HASH_BUCKETS - 1);
    }
    Err(FixedError::bounds("duplicate-key hash table full"))
}

pub fn parse_strict_json_flat<'a>(
    raw: &'a [u8],
    ws: &'a mut [u8],
) -> Result<FlatJsonDoc<'a>, FixedError> {
    if ws.len() < OFF_VAL_SCRATCH {
        return Err(FixedError::exec("W_DECODE parse span too small"));
    }
    if raw.len() > MAX_JSON_BYTES {
        return Err(FixedError::bounds(
            "JSON input length exceeds 262144-byte cap",
        ));
    }

    let mut pos = 0usize;
    let mut tok_len = 0usize;
    let mut str_len = 0usize;
    let mut stack = [StackFrame::EMPTY; MAX_JSON_DEPTH];
    let mut depth = 0usize;
    let mut next_obj_uid = 1u32;
    let mut dup_stack_len = 0usize;
    let mut dup_hash_active = false;
    let mut parsed_root = false;

    let skip_ws = |p: &mut usize| {
        while *p < raw.len() {
            match raw[*p] {
                b' ' | b'\t' | b'\r' | b'\n' => *p += 1,
                _ => break,
            }
        }
    };

    loop {
        skip_ws(&mut pos);
        if depth == 0 && parsed_root {
            if pos != raw.len() {
                return Err(FixedError::schema(
                    "JSON syntax error: trailing characters after top-level JSON value",
                ));
            }
            break;
        }

        // If inside a container, check whether we expect separator / close or key!
        if depth > 0 {
            let top = &mut stack[depth - 1];
            if top.expect_comma_or_close {
                let close_byte = if top.is_object { b'}' } else { b']' };
                match raw.get(pos).copied() {
                    Some(b',') => {
                        pos += 1;
                        top.expect_comma_or_close = false;
                        if top.is_object {
                            top.expect_key = true;
                        }
                        continue;
                    }
                    Some(b) if b == close_byte => {
                        pos += 1;
                        let finished = stack[depth - 1];
                        depth -= 1;
                        let kind = if finished.is_object {
                            TOK_OBJECT
                        } else {
                            TOK_ARRAY
                        };
                        tok_write(ws, finished.tok_idx, kind, finished.count, tok_len as u32)?;
                        if finished.is_object && !dup_hash_active {
                            dup_stack_len = finished.dup_base;
                        }
                        if depth > 0 {
                            stack[depth - 1].expect_comma_or_close = true;
                        } else {
                            parsed_root = true;
                        }
                        continue;
                    }
                    _ => {
                        return Err(FixedError::schema(if top.is_object {
                            "JSON syntax error: expected `,` or `}` in object"
                        } else {
                            "JSON syntax error: expected `,` or `]` in array"
                        }));
                    }
                }
            }

            if top.is_object && top.expect_key {
                if top.count == 0 && raw.get(pos).copied() == Some(b'}') {
                    pos += 1;
                    let finished = stack[depth - 1];
                    depth -= 1;
                    tok_write(ws, finished.tok_idx, TOK_OBJECT, 0, tok_len as u32)?;
                    if !dup_hash_active {
                        dup_stack_len = finished.dup_base;
                    }
                    if depth > 0 {
                        stack[depth - 1].expect_comma_or_close = true;
                    } else {
                        parsed_root = true;
                    }
                    continue;
                }
                let (so, sl) = parse_string_into_pool(raw, &mut pos, ws, &mut str_len)?;
                let key_tok = tok_len;
                tok_write(ws, key_tok, TOK_STR, so, sl)?;
                tok_len += 1;

                // Duplicate key check BEFORE parsing colon/value (exact baseline order!)
                let cur_uid = top.obj_uid;
                let cur_dup_base = top.dup_base;
                let cur_count = top.count as usize;
                if !dup_hash_active {
                    if cur_count < LINEAR_DUP_THRESHOLD {
                        let k_start = OFF_STR_POOL + (so as usize);
                        let k_end = k_start + (sl as usize);
                        for i in cur_dup_base..dup_stack_len {
                            let prev_tok = read_u32(ws, OFF_DUP_WS + i * 4) as usize;
                            let p_start = OFF_STR_POOL + (tok_a(ws, prev_tok) as usize);
                            let p_len = tok_b(ws, prev_tok) as usize;
                            if p_len == (sl as usize)
                                && ws[p_start..p_start + p_len] == ws[k_start..k_end]
                            {
                                return Err(FixedError::schema("duplicate JSON object key"));
                            }
                        }
                        if dup_stack_len * 4 + 4 <= 262_144 {
                            write_u32(ws, OFF_DUP_WS + dup_stack_len * 4, key_tok as u32)?;
                            dup_stack_len += 1;
                        }
                    } else {
                        // Promote lazily to O(1) hash table for all open objects!
                        // Save all active linear key tokens into temporary stack buffer (<= 16 * 32 = 512 entries).
                        let mut saved = [(0u32, 0usize); MAX_JSON_DEPTH * LINEAR_DUP_THRESHOLD];
                        let mut saved_n = 0usize;
                        for lvl in 0..depth {
                            if stack[lvl].is_object {
                                let b = stack[lvl].dup_base;
                                let cnt = stack[lvl].count as usize;
                                for j in 0..cnt {
                                    if saved_n < saved.len() {
                                        let t = read_u32(ws, OFF_DUP_WS + (b + j) * 4) as usize;
                                        saved[saved_n] = (stack[lvl].obj_uid, t);
                                        saved_n += 1;
                                    }
                                }
                            }
                        }
                        ws[OFF_DUP_WS..OFF_DUP_WS + DUP_WS_BYTES].fill(0);
                        dup_hash_active = true;
                        for &(uid, t) in &saved[..saved_n] {
                            dup_hash_insert(ws, uid, t)?;
                        }
                        dup_hash_insert(ws, cur_uid, key_tok)?;
                    }
                } else {
                    dup_hash_insert(ws, cur_uid, key_tok)?;
                }

                skip_ws(&mut pos);
                if raw.get(pos).copied() != Some(b':') {
                    return Err(FixedError::schema(
                        "JSON syntax error: expected `:` after object key",
                    ));
                }
                pos += 1;
                stack[depth - 1].expect_key = false;
                stack[depth - 1].expect_colon_then_val = true;
                continue;
            }

            if !top.is_object && top.count == 0 && raw.get(pos).copied() == Some(b']') {
                pos += 1;
                let finished = stack[depth - 1];
                depth -= 1;
                tok_write(ws, finished.tok_idx, TOK_ARRAY, 0, tok_len as u32)?;
                if depth > 0 {
                    stack[depth - 1].expect_comma_or_close = true;
                } else {
                    parsed_root = true;
                }
                continue;
            }
        }

        // Parse a JSON value at `pos`
        let Some(&b) = raw.get(pos) else {
            return Err(FixedError::schema(
                "JSON syntax error: unexpected end of input",
            ));
        };
        if depth > 0 {
            stack[depth - 1].count += 1;
            stack[depth - 1].expect_colon_then_val = false;
        }
        match b {
            b'{' | b'[' => {
                if depth + 1 > MAX_JSON_DEPTH {
                    return Err(FixedError::bounds(
                        "JSON nesting depth exceeds maximum depth 16",
                    ));
                }
                let is_object = b == b'{';
                let t_idx = tok_len;
                tok_write(
                    ws,
                    t_idx,
                    if is_object { TOK_OBJECT } else { TOK_ARRAY },
                    0,
                    0,
                )?;
                tok_len += 1;
                pos += 1;
                let uid = if is_object {
                    let u = next_obj_uid;
                    next_obj_uid = next_obj_uid.wrapping_add(1).max(1);
                    u
                } else {
                    0
                };
                stack[depth] = StackFrame {
                    is_object,
                    tok_idx: t_idx,
                    count: 0,
                    obj_uid: uid,
                    dup_base: dup_stack_len,
                    expect_colon_then_val: false,
                    expect_key: is_object,
                    expect_comma_or_close: false,
                };
                depth += 1;
            }
            b'"' => {
                let (so, sl) = parse_string_into_pool(raw, &mut pos, ws, &mut str_len)?;
                tok_write(ws, tok_len, TOK_STR, so, sl)?;
                tok_len += 1;
                if depth > 0 {
                    stack[depth - 1].expect_comma_or_close = true;
                } else {
                    parsed_root = true;
                }
            }
            b'n' => {
                if raw[pos..].starts_with(b"null") {
                    pos += 4;
                    tok_write(ws, tok_len, TOK_NULL, 0, 0)?;
                    tok_len += 1;
                    if depth > 0 {
                        stack[depth - 1].expect_comma_or_close = true;
                    } else {
                        parsed_root = true;
                    }
                } else {
                    return Err(FixedError::schema(
                        "JSON syntax error: invalid literal (expected `null`)",
                    ));
                }
            }
            b't' => {
                if raw[pos..].starts_with(b"true") {
                    pos += 4;
                    tok_write(ws, tok_len, TOK_TRUE, 0, 0)?;
                    tok_len += 1;
                    if depth > 0 {
                        stack[depth - 1].expect_comma_or_close = true;
                    } else {
                        parsed_root = true;
                    }
                } else {
                    return Err(FixedError::schema(
                        "JSON syntax error: invalid boolean literal",
                    ));
                }
            }
            b'f' => {
                if raw[pos..].starts_with(b"false") {
                    pos += 5;
                    tok_write(ws, tok_len, TOK_FALSE, 0, 0)?;
                    tok_len += 1;
                    if depth > 0 {
                        stack[depth - 1].expect_comma_or_close = true;
                    } else {
                        parsed_root = true;
                    }
                } else {
                    return Err(FixedError::schema(
                        "JSON syntax error: invalid boolean literal",
                    ));
                }
            }
            b'-' | b'0'..=b'9' => {
                let (io, il) = parse_int_span(raw, &mut pos)?;
                tok_write(ws, tok_len, TOK_INT, io, il)?;
                tok_len += 1;
                if depth > 0 {
                    stack[depth - 1].expect_comma_or_close = true;
                } else {
                    parsed_root = true;
                }
            }
            _ => {
                return Err(FixedError::schema("JSON syntax error: unexpected byte"));
            }
        }
    }

    let hw = tok_len * 8
        + str_len
        + if dup_hash_active {
            DUP_WS_BYTES
        } else {
            dup_stack_len * 4
        };
    Ok(FlatJsonDoc {
        raw,
        ws,
        token_count: tok_len,
        high_water_bytes: hw,
    })
}

impl<'a> FlatJsonDoc<'a> {
    fn check_object(&self, tok: usize) -> Result<usize, FixedError> {
        if tok >= self.token_count || tok_kind(self.ws, tok) != TOK_OBJECT {
            return Err(FixedError::schema("JSON type mismatch: expected object"));
        }
        Ok(tok_a(self.ws, tok) as usize)
    }

    fn check_array(&self, tok: usize) -> Result<usize, FixedError> {
        if tok >= self.token_count || tok_kind(self.ws, tok) != TOK_ARRAY {
            return Err(FixedError::schema("JSON type mismatch: expected array"));
        }
        Ok(tok_a(self.ws, tok) as usize)
    }

    fn obj_check_allowed(&self, obj_tok: usize, allowed: &[&str]) -> Result<(), FixedError> {
        let pairs = self.check_object(obj_tok)?;
        let mut cur = obj_tok + 1;
        for _ in 0..pairs {
            let k = tok_str(self.ws, cur)?;
            if !allowed.contains(&k) {
                return Err(FixedError::schema("unknown JSON field"));
            }
            cur = tok_next(self.ws, cur + 1);
        }
        Ok(())
    }

    fn obj_get(&self, obj_tok: usize, key: &str) -> Result<Option<usize>, FixedError> {
        let pairs = self.check_object(obj_tok)?;
        let mut cur = obj_tok + 1;
        for _ in 0..pairs {
            let k = tok_str(self.ws, cur)?;
            let val_tok = cur + 1;
            if k == key {
                return Ok(Some(val_tok));
            }
            cur = tok_next(self.ws, val_tok);
        }
        Ok(None)
    }

    fn obj_req(&self, obj_tok: usize, key: &str) -> Result<usize, FixedError> {
        self.obj_get(obj_tok, key)?
            .ok_or_else(|| FixedError::schema("missing required JSON field"))
    }

    fn req_u8(&self, obj_tok: usize, key: &str) -> Result<u8, FixedError> {
        let vt = self.obj_req(obj_tok, key)?;
        let n = tok_i64(self.ws, self.raw, vt)?;
        u8::try_from(n).map_err(|_| FixedError::bounds("expected u8 integer"))
    }

    fn req_u16(&self, obj_tok: usize, key: &str) -> Result<u16, FixedError> {
        let vt = self.obj_req(obj_tok, key)?;
        let n = tok_i64(self.ws, self.raw, vt)?;
        u16::try_from(n).map_err(|_| FixedError::bounds("expected u16 integer"))
    }

    fn req_u32(&self, obj_tok: usize, key: &str) -> Result<u32, FixedError> {
        let vt = self.obj_req(obj_tok, key)?;
        let n = tok_i64(self.ws, self.raw, vt)?;
        u32::try_from(n).map_err(|_| FixedError::bounds("expected u32 integer"))
    }

    fn decode_obj_ref(&self, tok: usize, max_slots: u16) -> Result<ObjRef, FixedError> {
        self.obj_check_allowed(tok, &["slot", "epoch"])?;
        let slot = self.req_u16(tok, "slot")?;
        let epoch = self.req_u32(tok, "epoch")?;
        if slot >= max_slots {
            return Err(FixedError::bounds("slot >= total_slots"));
        }
        if epoch == 0 {
            return Err(FixedError::bounds("epoch must be >= 1"));
        }
        Ok(ObjRef { slot, epoch })
    }

    fn decode_opt_obj_ref(&self, tok: usize, max_slots: u16) -> Result<Option<ObjRef>, FixedError> {
        if tok_kind(self.ws, tok) == TOK_NULL {
            Ok(None)
        } else {
            Ok(Some(self.decode_obj_ref(tok, max_slots)?))
        }
    }

    pub fn decode_policy(&self, tok: usize) -> Result<CollectorPolicy, FixedError> {
        self.obj_check_allowed(
            tok,
            &["barrier", "root_scan", "rescan", "alloc_color_during_mark"],
        )?;
        let barrier = match tok_str(self.ws, self.obj_req(tok, "barrier")?)? {
            "None" => HeapBarrierKind::None,
            "DijkstraInsert" => HeapBarrierKind::DijkstraInsert,
            "YuasaDelete" => HeapBarrierKind::YuasaDelete,
            "HybridUnconditional" => HeapBarrierKind::HybridUnconditional,
            "Go18HybridConditional" => HeapBarrierKind::Go18HybridConditional,
            _ => return Err(FixedError::bounds("unknown barrier policy")),
        };
        let root_scan = match tok_str(self.ws, self.obj_req(tok, "root_scan")?)? {
            "AtomicAllStacksStw" => RootScanMode::AtomicAllStacksStw,
            "IncrementalPerFiberSafepoint" => RootScanMode::IncrementalPerFiberSafepoint,
            _ => return Err(FixedError::bounds("unknown root_scan policy")),
        };
        let rescan = tok_bool(self.ws, self.obj_req(tok, "rescan")?)?;
        let alloc_color_during_mark =
            match tok_str(self.ws, self.obj_req(tok, "alloc_color_during_mark")?)? {
                "White" => AllocMarkColor::White,
                "Black" => AllocMarkColor::Black,
                _ => return Err(FixedError::bounds("unknown alloc_color_during_mark")),
            };
        Ok(CollectorPolicy {
            barrier,
            root_scan,
            mark_term_rescan_stacks: rescan,
            alloc_color_during_mark,
        })
    }

    pub fn decode_mutator_op(
        &self,
        tok: usize,
        active_fibers: u8,
    ) -> Result<LegalMutatorOp, FixedError> {
        let kind = tok_str(self.ws, self.obj_req(tok, "op")?)?;
        let op = match kind {
            "Alloc" => {
                self.obj_check_allowed(tok, &["op", "fiber", "dst_reg", "label_id"])?;
                LegalMutatorOp::Alloc {
                    fiber: self.req_u8(tok, "fiber")?,
                    dst_reg: self.req_u8(tok, "dst_reg")?,
                    label_id: self.req_u16(tok, "label_id")?,
                }
            }
            "LoadGlobal" => {
                self.obj_check_allowed(tok, &["op", "fiber", "dst_reg", "global_idx"])?;
                LegalMutatorOp::LoadGlobal {
                    fiber: self.req_u8(tok, "fiber")?,
                    dst_reg: self.req_u8(tok, "dst_reg")?,
                    global_idx: self.req_u8(tok, "global_idx")?,
                }
            }
            "StoreGlobal" => {
                self.obj_check_allowed(tok, &["op", "fiber", "global_idx", "src_reg"])?;
                let sv = self.obj_req(tok, "src_reg")?;
                let src_reg = if tok_kind(self.ws, sv) == TOK_NULL {
                    None
                } else {
                    Some(
                        u8::try_from(tok_i64(self.ws, self.raw, sv)?)
                            .map_err(|_| FixedError::bounds("src_reg expected u8"))?,
                    )
                };
                LegalMutatorOp::StoreGlobal {
                    fiber: self.req_u8(tok, "fiber")?,
                    global_idx: self.req_u8(tok, "global_idx")?,
                    src_reg,
                }
            }
            "LoadField" => {
                self.obj_check_allowed(tok, &["op", "fiber", "dst_reg", "obj_reg", "field_idx"])?;
                LegalMutatorOp::LoadField {
                    fiber: self.req_u8(tok, "fiber")?,
                    dst_reg: self.req_u8(tok, "dst_reg")?,
                    obj_reg: self.req_u8(tok, "obj_reg")?,
                    field_idx: self.req_u8(tok, "field_idx")?,
                }
            }
            "StoreField" => {
                self.obj_check_allowed(tok, &["op", "fiber", "obj_reg", "field_idx", "val_reg"])?;
                let vv = self.obj_req(tok, "val_reg")?;
                let val_reg = if tok_kind(self.ws, vv) == TOK_NULL {
                    None
                } else {
                    Some(
                        u8::try_from(tok_i64(self.ws, self.raw, vv)?)
                            .map_err(|_| FixedError::bounds("val_reg expected u8"))?,
                    )
                };
                LegalMutatorOp::StoreField {
                    fiber: self.req_u8(tok, "fiber")?,
                    obj_reg: self.req_u8(tok, "obj_reg")?,
                    field_idx: self.req_u8(tok, "field_idx")?,
                    val_reg,
                }
            }
            "ClearReg" => {
                self.obj_check_allowed(tok, &["op", "fiber", "dst_reg"])?;
                LegalMutatorOp::ClearReg {
                    fiber: self.req_u8(tok, "fiber")?,
                    dst_reg: self.req_u8(tok, "dst_reg")?,
                }
            }
            "ComputeStep" => {
                self.obj_check_allowed(tok, &["op", "fiber"])?;
                LegalMutatorOp::ComputeStep {
                    fiber: self.req_u8(tok, "fiber")?,
                }
            }
            "PollSafepoint" => {
                self.obj_check_allowed(tok, &["op", "fiber"])?;
                LegalMutatorOp::PollSafepoint {
                    fiber: self.req_u8(tok, "fiber")?,
                }
            }
            _ => return Err(FixedError::bounds("unknown mutator op")),
        };
        validate_mutator_op_bounds_no_alloc(op, active_fibers)?;
        Ok(op)
    }
}

pub fn validate_mutator_op_bounds_no_alloc(
    op: LegalMutatorOp,
    active_fibers: u8,
) -> Result<(), FixedError> {
    if op.fiber() >= active_fibers {
        return Err(FixedError::bounds("fiber index >= active_fibers"));
    }
    let reg_limit = NUM_FIBER_REGS as u8;
    let global_limit = NUM_GLOBALS as u8;
    let field_limit = NUM_OBJECT_FIELDS as u8;
    match op {
        LegalMutatorOp::Alloc { dst_reg, .. } | LegalMutatorOp::ClearReg { dst_reg, .. } => {
            if dst_reg >= reg_limit {
                return Err(FixedError::bounds("register index out of bounds"));
            }
        }
        LegalMutatorOp::LoadGlobal {
            dst_reg,
            global_idx,
            ..
        } => {
            if dst_reg >= reg_limit || global_idx >= global_limit {
                return Err(FixedError::bounds("register or global index out of bounds"));
            }
        }
        LegalMutatorOp::StoreGlobal {
            global_idx,
            src_reg,
            ..
        } => {
            if global_idx >= global_limit || src_reg.is_some_and(|r| r >= reg_limit) {
                return Err(FixedError::bounds("global or register index out of bounds"));
            }
        }
        LegalMutatorOp::LoadField {
            dst_reg,
            obj_reg,
            field_idx,
            ..
        } => {
            if dst_reg >= reg_limit || obj_reg >= reg_limit || field_idx >= field_limit {
                return Err(FixedError::bounds("register or field index out of bounds"));
            }
        }
        LegalMutatorOp::StoreField {
            obj_reg,
            field_idx,
            val_reg,
            ..
        } => {
            if obj_reg >= reg_limit
                || field_idx >= field_limit
                || val_reg.is_some_and(|r| r >= reg_limit)
            {
                return Err(FixedError::bounds("register or field index out of bounds"));
            }
        }
        LegalMutatorOp::ComputeStep { .. } | LegalMutatorOp::PollSafepoint { .. } => {}
    }
    Ok(())
}

/// Decodes an optional policy JSON string in `W_DECODE`.
pub fn decode_optional_policy_flat(
    raw: &[u8],
    ws: &mut [u8],
    hw: &mut SpanHighWater,
) -> Result<Option<CollectorPolicy>, FixedError> {
    let s = core::str::from_utf8(raw)
        .map_err(|_| FixedError::schema("invalid UTF-8 in policy JSON"))?;
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(None);
    }
    let doc = parse_strict_json_flat(trimmed.as_bytes(), ws)?;
    hw.record_decode(doc.high_water_bytes);
    Ok(Some(doc.decode_policy(0)?))
}

/// Decodes a single `LegalMutatorOp` JSON payload in `W_DECODE`.
pub fn decode_legal_edit_flat(
    raw: &[u8],
    active_fibers: u8,
    ws: &mut [u8],
    hw: &mut SpanHighWater,
) -> Result<LegalMutatorOp, FixedError> {
    let doc = parse_strict_json_flat(raw, ws)?;
    hw.record_decode(doc.high_water_bytes);
    doc.decode_mutator_op(0, active_fibers)
}

/// Decodes a complete public replay JSON bundle directly into `target_bank`'s tape pages,
/// enforcing exact baseline error precedence (`schema -> decode bounds -> visual cap -> build_vm checks`).
pub fn decode_replay_json_into_bank(
    raw_json: &[u8],
    visual_slot_cap: bool,
    target_bank: &mut [u8],
    ws: &mut [u8],
    hw: &mut SpanHighWater,
) -> Result<CollectorPolicy, FixedError> {
    if ws.len() < W_DECODE_BYTES {
        return Err(FixedError::exec("W_DECODE span < 4 MiB"));
    }
    let (parse_ws, val_ws) = ws.split_at_mut(OFF_VAL_SCRATCH);
    let doc = parse_strict_json_flat(raw_json, parse_ws)?;
    hw.record_decode(doc.high_water_bytes);

    doc.obj_check_allowed(
        0,
        &[
            "schema_version",
            "policy",
            "arena",
            "fiber_programs",
            "actor_slots",
        ],
    )?;
    let ver = doc.req_u8(0, "schema_version")?;
    if ver != 1 {
        return Err(FixedError::bounds("unsupported schema_version"));
    }
    let policy = doc.decode_policy(doc.obj_req(0, "policy")?)?;
    let arena_tok = doc.obj_req(0, "arena")?;
    let progs_tok = doc.obj_req(0, "fiber_programs")?;
    let actors_tok = doc.obj_req(0, "actor_slots")?;

    doc.obj_check_allowed(
        arena_tok,
        &[
            "total_slots",
            "active_fibers",
            "generational",
            "initial_slots",
            "initial_globals",
            "initial_fiber_regs",
        ],
    )?;
    let total_slots = doc.req_u16(arena_tok, "total_slots")?;
    if total_slots == 0 || total_slots > MAX_CLI_SLOTS {
        return Err(FixedError::bounds("total_slots outside 1..=4096"));
    }
    let active_fibers = doc.req_u8(arena_tok, "active_fibers")?;
    if active_fibers == 0 || active_fibers > MAX_ACTIVE_FIBERS {
        return Err(FixedError::bounds("active_fibers outside 1..=2"));
    }

    let generational = match doc.obj_get(arena_tok, "generational")? {
        None => None,
        Some(gt) if tok_kind(doc.ws, gt) == TOK_NULL => None,
        Some(gt) => {
            doc.obj_check_allowed(
                gt,
                &[
                    "nursery_slots",
                    "card_shift",
                    "promotion_age",
                    "card_barrier_enabled",
                ],
            )?;
            let gen_cfg = GenerationalConfig {
                nursery_slots: doc.req_u16(gt, "nursery_slots")?,
                card_shift: doc.req_u8(gt, "card_shift")?,
                promotion_age: doc.req_u8(gt, "promotion_age")?,
                card_barrier_enabled: tok_bool(doc.ws, doc.obj_req(gt, "card_barrier_enabled")?)?,
            };
            gen_cfg
                .validate_no_alloc(total_slots)
                .map_err(FixedError::bounds)?;
            Some(gen_cfg)
        }
    };

    let mut init = InitialTapeHeader {
        total_slots,
        active_fibers,
        policy,
        generational,
        ..InitialTapeHeader::default()
    };

    // Validate initial_slots (including duplicate slot / alloc_seq checks -> InvalidReplaySchema!)
    // Track ALL initial alloc_seq values (up to 4,096 × 4 B in `W_DECODE` validation scratch)
    // so duplicates at slot 65+ map to `InvalidReplaySchema` (exact baseline parity!).
    let slots_tok = doc.obj_req(arena_tok, "initial_slots")?;
    let n_init_slots = doc.check_array(slots_tok)?;
    let mut seen_slot_bits = [0u64; 64]; // 4096 bits
    let mut seen_seqs_small = [0u32; MAX_SLOTS];
    let mut seen_seqs_n = 0usize;
    let use_large_seq_table = n_init_slots > MAX_SLOTS;
    if use_large_seq_table {
        val_ws[VAL_SEEN_SEQ_HT_OFF..VAL_SEEN_SEQ_HT_OFF + VAL_SEEN_SEQ_HT_BUCKETS * 2].fill(0);
    }
    let mut s_cur = slots_tok + 1;
    let mut has_oob_field_epoch = false;

    for idx in 0..n_init_slots {
        doc.obj_check_allowed(s_cur, &["slot", "epoch", "alloc_seq", "label_id", "fields"])?;
        let slot = doc.req_u16(s_cur, "slot")?;
        if slot >= total_slots {
            return Err(FixedError::bounds("initial slot >= total_slots"));
        }
        let bw = usize::from(slot) / 64;
        let bb = 1u64 << (usize::from(slot) % 64);
        if (seen_slot_bits[bw] & bb) != 0 {
            return Err(FixedError::schema("duplicate initial slot"));
        }
        seen_slot_bits[bw] |= bb;

        let epoch = doc.req_u32(s_cur, "epoch")?;
        if epoch == 0 || epoch > MAX_SAFE_INITIAL_SEQ_OR_EPOCH {
            return Err(FixedError::bounds("initial slot epoch outside valid range"));
        }
        let alloc_seq = doc.req_u32(s_cur, "alloc_seq")?;
        if alloc_seq > MAX_SAFE_INITIAL_SEQ_OR_EPOCH {
            return Err(FixedError::bounds(
                "initial slot alloc_seq exceeds safe maximum",
            ));
        }
        if !use_large_seq_table {
            for &prev_s in &seen_seqs_small[..seen_seqs_n] {
                if prev_s == alloc_seq {
                    return Err(FixedError::schema("duplicate initial alloc_seq"));
                }
            }
            seen_seqs_small[seen_seqs_n] = alloc_seq;
            seen_seqs_n += 1;
        } else {
            let mut bucket =
                ((alloc_seq.wrapping_mul(0x9E37_79B9)) as usize) & (VAL_SEEN_SEQ_HT_BUCKETS - 1);
            let mut inserted = false;
            for _ in 0..VAL_SEEN_SEQ_HT_BUCKETS {
                let entry = read_u16(val_ws, VAL_SEEN_SEQ_HT_OFF + bucket * 2);
                if entry == 0 {
                    write_u32(val_ws, VAL_SEEN_SEQ_VALS_OFF + seen_seqs_n * 4, alloc_seq)?;
                    write_u16(
                        val_ws,
                        VAL_SEEN_SEQ_HT_OFF + bucket * 2,
                        (seen_seqs_n + 1) as u16,
                    )?;
                    seen_seqs_n += 1;
                    inserted = true;
                    break;
                }
                let prev_idx = usize::from(entry - 1);
                if read_u32(val_ws, VAL_SEEN_SEQ_VALS_OFF + prev_idx * 4) == alloc_seq {
                    return Err(FixedError::schema("duplicate initial alloc_seq"));
                }
                bucket = (bucket + 1) & (VAL_SEEN_SEQ_HT_BUCKETS - 1);
            }
            if !inserted {
                return Err(FixedError::bounds("initial alloc_seq scratch table full"));
            }
        }
        let label_id = doc.req_u16(s_cur, "label_id")?;
        let fields_tok = doc.obj_req(s_cur, "fields")?;
        let nf = doc.check_array(fields_tok)?;
        if nf != NUM_OBJECT_FIELDS {
            return Err(FixedError::bounds("expected 4 fields per initial slot"));
        }
        let mut fields = [None; NUM_OBJECT_FIELDS];
        let mut f_cur = fields_tok + 1;
        for f_slot in &mut fields {
            let r = doc.decode_opt_obj_ref(f_cur, total_slots)?;
            if let Some(or) = r {
                if or.epoch > MAX_SAFE_INITIAL_SEQ_OR_EPOCH {
                    has_oob_field_epoch = true;
                }
            }
            *f_slot = r;
            f_cur = tok_next(doc.ws, f_cur);
        }
        if idx < MAX_SLOTS {
            init.initial_slots[idx] = InitialSlotSpec {
                slot,
                epoch,
                alloc_seq,
                label_id,
                fields,
            };
            init.initial_slot_count = (idx + 1) as u16;
        }
        s_cur = tok_next(doc.ws, s_cur);
    }
    if use_large_seq_table {
        hw.record_decode(doc.high_water_bytes + seen_seqs_n * 4 + VAL_SEEN_SEQ_HT_BUCKETS * 2);
    }

    // initial_globals
    let globs_tok = doc.obj_req(arena_tok, "initial_globals")?;
    let n_globs = doc.check_array(globs_tok)?;
    let mut g_cur = globs_tok + 1;
    for _ in 0..n_globs {
        doc.obj_check_allowed(g_cur, &["index", "target"])?;
        let g_idx = doc.req_u8(g_cur, "index")?;
        if usize::from(g_idx) >= NUM_GLOBALS {
            return Err(FixedError::bounds("global index out of bounds"));
        }
        let target = doc.decode_obj_ref(doc.obj_req(g_cur, "target")?, total_slots)?;
        init.initial_globals[usize::from(g_idx)] = Some(target);
        g_cur = tok_next(doc.ws, g_cur);
    }

    // initial_fiber_regs
    let fregs_tok = doc.obj_req(arena_tok, "initial_fiber_regs")?;
    let n_fregs = doc.check_array(fregs_tok)?;
    let mut fr_cur = fregs_tok + 1;
    for _ in 0..n_fregs {
        doc.obj_check_allowed(fr_cur, &["fiber", "reg", "target"])?;
        let fiber = doc.req_u8(fr_cur, "fiber")?;
        let reg = doc.req_u8(fr_cur, "reg")?;
        if fiber >= active_fibers || usize::from(reg) >= NUM_FIBER_REGS {
            return Err(FixedError::bounds("initial_fiber_regs out of bounds"));
        }
        let target = doc.decode_obj_ref(doc.obj_req(fr_cur, "target")?, total_slots)?;
        init.initial_fiber_regs[usize::from(fiber)][usize::from(reg)] = Some(target);
        fr_cur = tok_next(doc.ws, fr_cur);
    }

    // fiber_programs
    let n_progs = doc.check_array(progs_tok)?;
    if n_progs != usize::from(active_fibers) {
        return Err(FixedError::bounds("fiber_programs count != active_fibers"));
    }
    let mut prog_lens = [0usize; 2];
    let mut wrong_fiber_op = false;
    let mut p_cur = progs_tok + 1;
    for (f_idx, pl_slot) in prog_lens.iter_mut().enumerate().take(n_progs) {
        let n_ops = doc.check_array(p_cur)?;
        if n_ops > MAX_ADAPTED_STEPS as usize {
            return Err(FixedError::bounds(
                "fiber program length exceeds MAX_ADAPTED_STEPS",
            ));
        }
        let bank_prog_base = if f_idx == 0 {
            BANK_OFF_PROG0
        } else {
            BANK_OFF_PROG1
        };
        let mut o_cur = p_cur + 1;
        for oi in 0..n_ops {
            let op = doc.decode_mutator_op(o_cur, active_fibers)?;
            if op.fiber() != f_idx as u8 {
                wrong_fiber_op = true;
            }
            encode_mutator_op_16(target_bank, bank_prog_base + oi * PROG_OP_STRIDE, op)?;
            o_cur = tok_next(doc.ws, o_cur);
        }
        *pl_slot = n_ops;
        p_cur = tok_next(doc.ws, p_cur);
    }

    // actor_slots
    let n_actors = doc.check_array(actors_tok)?;
    if n_actors > MAX_ADAPTED_STEPS as usize {
        return Err(FixedError::bounds(
            "actor_slots length exceeds MAX_ADAPTED_STEPS",
        ));
    }
    let mut edit_counts = [0usize; 2];
    let mut a_cur = actors_tok + 1;
    for ai in 0..n_actors {
        let tag = tok_str(doc.ws, a_cur)?;
        let actor = match tag {
            "C" => ActorSlot::Collector,
            "C:MinorScavenge" => {
                if generational.is_none() {
                    return Err(FixedError::bounds(
                        "C:MinorScavenge requires generational config",
                    ));
                }
                ActorSlot::CollectorRequestMinor
            }
            "M0" => ActorSlot::Mutator { fiber: 0 },
            "M1" if active_fibers >= 2 => ActorSlot::Mutator { fiber: 1 },
            "E0" => {
                edit_counts[0] += 1;
                ActorSlot::EditMutator { fiber: 0 }
            }
            "E1" if active_fibers >= 2 => {
                edit_counts[1] += 1;
                ActorSlot::EditMutator { fiber: 1 }
            }
            _ => return Err(FixedError::bounds("invalid actor slot for active_fibers")),
        };
        encode_actor_2(target_bank, BANK_OFF_ACTORS + ai * 2, actor)?;
        a_cur = tok_next(doc.ws, a_cur);
    }
    for f_idx in 0..usize::from(active_fibers) {
        if edit_counts[f_idx] > prog_lens[f_idx] {
            return Err(FixedError::bounds("edit slot count exceeds program length"));
        }
    }

    // Post-decode visual slot cap check (exact baseline order: after JSON schema decode, before build_vm!)
    if visual_slot_cap && total_slots > MAX_VISUAL_SLOTS {
        return Err(FixedError::bounds("total_slots exceeds 64 visual cap"));
    }
    if has_oob_field_epoch {
        return Err(FixedError::schema(
            "initial field target epoch exceeds safe maximum",
        ));
    }
    if wrong_fiber_op {
        return Err(FixedError::schema(
            "fiber program contains instruction targeting wrong fiber",
        ));
    }

    let u0 = (prog_lens[0] - edit_counts[0]) as u16;
    let u1 = (prog_lens[1] - edit_counts[1]) as u16;
    write_u16(target_bank, BHDR_OFF_TOTAL_SLOTS, total_slots)?;
    write_u32(target_bank, BHDR_OFF_POLICY_PACKED, pack_policy(policy))?;
    write_u16(target_bank, BHDR_OFF_PROG0_LEN, prog_lens[0] as u16)?;
    write_u16(target_bank, BHDR_OFF_PROG1_LEN, prog_lens[1] as u16)?;
    write_u16(target_bank, BHDR_OFF_UNLOCKED0, u0)?;
    write_u16(target_bank, BHDR_OFF_UNLOCKED1, u1)?;
    write_u16(target_bank, BHDR_OFF_ACTOR_LEN, n_actors as u16)?;
    encode_initial_state_16k(
        &mut target_bank[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
        &init,
        prog_lens[0] as u32,
        prog_lens[1] as u32,
        n_actors as u32,
        (n_actors + 1) as u32,
        PRESET_ID_CUSTOM,
        n_actors as u32,
        u32::from(visual_slot_cap),
    )?;
    Ok(policy)
}

// ---------- Base64url Bounded Decoder / Encoder (Zero Allocation) ----------

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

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

/// Decodes unpadded RFC 4648 base64url into `W_DECODE[OFF_B64_OUT..]` enforcing `<= 16,384` chars FIRST.
pub fn decode_base64url_into_scratch(encoded: &[u8], ws: &mut [u8]) -> Result<usize, FixedError> {
    let trimmed = if encoded.starts_with(b"#trace=") {
        &encoded[7..]
    } else {
        encoded
    };
    if trimmed.len() > MAX_TRACE_BASE64URL_CHARS {
        return Err(FixedError::bounds(
            "base64url trace length exceeds 16384-char cap",
        ));
    }
    if trimmed.len() % 4 == 1 {
        return Err(FixedError::schema(
            "invalid base64url payload: length mod 4 == 1",
        ));
    }
    let mut out_len = 0usize;
    for chunk in trimmed.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, &ch) in chunk.iter().enumerate() {
            vals[i] =
                b64url_val(ch).ok_or_else(|| FixedError::schema("invalid base64url character"))?;
        }
        if out_len + 3 > B64_OUT_CAP {
            return Err(FixedError::bounds("base64url decoded output overflow"));
        }
        match chunk.len() {
            4 => {
                let n = ((vals[0] as u32) << 18)
                    | ((vals[1] as u32) << 12)
                    | ((vals[2] as u32) << 6)
                    | (vals[3] as u32);
                ws[OFF_B64_OUT + out_len] = ((n >> 16) & 0xFF) as u8;
                ws[OFF_B64_OUT + out_len + 1] = ((n >> 8) & 0xFF) as u8;
                ws[OFF_B64_OUT + out_len + 2] = (n & 0xFF) as u8;
                out_len += 3;
            }
            3 => {
                if (vals[2] & 0x03) != 0 {
                    return Err(FixedError::schema(
                        "invalid base64url payload: non-zero trailing bits",
                    ));
                }
                let n =
                    ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12) | ((vals[2] as u32) << 6);
                ws[OFF_B64_OUT + out_len] = ((n >> 16) & 0xFF) as u8;
                ws[OFF_B64_OUT + out_len + 1] = ((n >> 8) & 0xFF) as u8;
                out_len += 2;
            }
            2 => {
                if (vals[1] & 0x0F) != 0 {
                    return Err(FixedError::schema(
                        "invalid base64url payload: non-zero trailing bits",
                    ));
                }
                let n = ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12);
                ws[OFF_B64_OUT + out_len] = ((n >> 16) & 0xFF) as u8;
                out_len += 1;
            }
            _ => unreachable!(),
        }
    }
    // Validate UTF-8 here (exact baseline behavior)
    core::str::from_utf8(&ws[OFF_B64_OUT..OFF_B64_OUT + out_len])
        .map_err(|_| FixedError::schema("invalid UTF-8 in base64url trace"))?;
    Ok(out_len)
}

pub fn decode_replay_b64_into_bank(
    raw_b64: &[u8],
    visual_slot_cap: bool,
    target_bank: &mut [u8],
    ws: &mut [u8],
    stream_scratch: &mut [u8],
    hw: &mut SpanHighWater,
) -> Result<CollectorPolicy, FixedError> {
    let dec_len = decode_base64url_into_scratch(raw_b64, ws)?;
    if dec_len > stream_scratch.len() {
        return Err(FixedError::bounds("decoded base64url exceeds scratch"));
    }
    stream_scratch[..dec_len].copy_from_slice(&ws[OFF_B64_OUT..OFF_B64_OUT + dec_len]);
    hw.record_stream(dec_len);
    decode_replay_json_into_bank(
        &stream_scratch[..dec_len],
        visual_slot_cap,
        target_bank,
        ws,
        hw,
    )
}

pub fn encode_base64url_into(src: &[u8], dst: &mut [u8]) -> Result<usize, FixedError> {
    let full_groups = src.len() / 3;
    let rem = src.len() % 3;
    let encoded_len = full_groups * 4 + if rem == 0 { 0 } else { rem + 1 };
    if encoded_len > MAX_TRACE_BASE64URL_CHARS {
        return Err(FixedError::bounds(
            "base64url trace length exceeds 16384-char cap",
        ));
    }
    if encoded_len > dst.len() {
        return Err(FixedError::exec("base64url output buffer too small"));
    }
    let mut pos = 0usize;
    let (chunks, tail) = src.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        dst[pos] = B64URL_ALPHABET[((n >> 18) & 0x3F) as usize];
        dst[pos + 1] = B64URL_ALPHABET[((n >> 12) & 0x3F) as usize];
        dst[pos + 2] = B64URL_ALPHABET[((n >> 6) & 0x3F) as usize];
        dst[pos + 3] = B64URL_ALPHABET[(n & 0x3F) as usize];
        pos += 4;
    }
    if tail.len() == 1 {
        let n = (tail[0] as u32) << 16;
        dst[pos] = B64URL_ALPHABET[((n >> 18) & 0x3F) as usize];
        dst[pos + 1] = B64URL_ALPHABET[((n >> 12) & 0x3F) as usize];
        pos += 2;
    } else if tail.len() == 2 {
        let n = ((tail[0] as u32) << 16) | ((tail[1] as u32) << 8);
        dst[pos] = B64URL_ALPHABET[((n >> 18) & 0x3F) as usize];
        dst[pos + 1] = B64URL_ALPHABET[((n >> 12) & 0x3F) as usize];
        dst[pos + 2] = B64URL_ALPHABET[((n >> 6) & 0x3F) as usize];
        pos += 3;
    }
    Ok(pos)
}

// ---------- Zero-Allocation Windowed / Bounded JSON Writer ----------

/// Writes into a bounded byte slice `[win_start .. win_start + out.len())` while tracking total
/// serialized byte length — enabling exact-byte segmented streaming for arbitrarily large exports!
pub struct WindowWriter<'a> {
    out: &'a mut [u8],
    win_start: usize,
    written: usize,
    total: usize,
}

impl<'a> WindowWriter<'a> {
    pub fn new(out: &'a mut [u8], win_start: usize) -> Self {
        Self {
            out,
            win_start,
            written: 0,
            total: 0,
        }
    }

    pub fn written(&self) -> usize {
        self.written
    }

    pub fn total_bytes(&self) -> usize {
        self.total
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        let seg_start = self.total;
        let seg_end = seg_start + bytes.len();
        self.total = seg_end;

        let win_end = self.win_start.saturating_add(self.out.len());
        let ov_start = seg_start.max(self.win_start);
        let ov_end = seg_end.min(win_end);
        if ov_start < ov_end {
            let src_off = ov_start - seg_start;
            let dst_off = ov_start - self.win_start;
            let len = ov_end - ov_start;
            self.out[dst_off..dst_off + len].copy_from_slice(&bytes[src_off..src_off + len]);
            let end_written = dst_off + len;
            if end_written > self.written {
                self.written = end_written;
            }
        }
    }

    pub fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    pub fn push_escaped_str(&mut self, s: &str) {
        self.push_bytes(b"\"");
        for ch in s.chars() {
            match ch {
                '"' => self.push_bytes(b"\\\""),
                '\\' => self.push_bytes(b"\\\\"),
                '\n' => self.push_bytes(b"\\n"),
                '\r' => self.push_bytes(b"\\r"),
                '\t' => self.push_bytes(b"\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self, "\\u{:04x}", c as u32);
                }
                c => {
                    let mut tmp = [0u8; 4];
                    self.push_bytes(c.encode_utf8(&mut tmp).as_bytes());
                }
            }
        }
        self.push_bytes(b"\"");
    }
}

impl Write for WindowWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

fn write_obj_ref_sorted(w: &mut WindowWriter<'_>, r: ObjRef) {
    let _ = write!(w, "{{\"epoch\":{},\"slot\":{}}}", r.epoch, r.slot);
}

fn write_mutator_op_sorted(w: &mut WindowWriter<'_>, op: LegalMutatorOp) {
    match op {
        LegalMutatorOp::Alloc {
            fiber,
            dst_reg,
            label_id,
        } => {
            let _ = write!(
                w,
                "{{\"dst_reg\":{dst_reg},\"fiber\":{fiber},\"label_id\":{label_id},\"op\":\"Alloc\"}}"
            );
        }
        LegalMutatorOp::ClearReg { fiber, dst_reg } => {
            let _ = write!(
                w,
                "{{\"dst_reg\":{dst_reg},\"fiber\":{fiber},\"op\":\"ClearReg\"}}"
            );
        }
        LegalMutatorOp::ComputeStep { fiber } => {
            let _ = write!(w, "{{\"fiber\":{fiber},\"op\":\"ComputeStep\"}}");
        }
        LegalMutatorOp::LoadField {
            fiber,
            dst_reg,
            obj_reg,
            field_idx,
        } => {
            let _ = write!(
                w,
                "{{\"dst_reg\":{dst_reg},\"fiber\":{fiber},\"field_idx\":{field_idx},\"obj_reg\":{obj_reg},\"op\":\"LoadField\"}}"
            );
        }
        LegalMutatorOp::LoadGlobal {
            fiber,
            dst_reg,
            global_idx,
        } => {
            let _ = write!(
                w,
                "{{\"dst_reg\":{dst_reg},\"fiber\":{fiber},\"global_idx\":{global_idx},\"op\":\"LoadGlobal\"}}"
            );
        }
        LegalMutatorOp::PollSafepoint { fiber } => {
            let _ = write!(w, "{{\"fiber\":{fiber},\"op\":\"PollSafepoint\"}}");
        }
        LegalMutatorOp::StoreField {
            fiber,
            obj_reg,
            field_idx,
            val_reg,
        } => {
            let _ = write!(
                w,
                "{{\"fiber\":{fiber},\"field_idx\":{field_idx},\"obj_reg\":{obj_reg},\"op\":\"StoreField\",\"val_reg\":"
            );
            match val_reg {
                Some(vr) => {
                    let _ = write!(w, "{vr}");
                }
                None => w.push_str("null"),
            }
            w.push_str("}");
        }
        LegalMutatorOp::StoreGlobal {
            fiber,
            global_idx,
            src_reg,
        } => {
            let _ = write!(
                w,
                "{{\"fiber\":{fiber},\"global_idx\":{global_idx},\"op\":\"StoreGlobal\",\"src_reg\":"
            );
            match src_reg {
                Some(sr) => {
                    let _ = write!(w, "{sr}");
                }
                None => w.push_str("null"),
            }
            w.push_str("}");
        }
    }
}

/// Streams canonical public replay JSON (byte-identical to `encode_replay_bundle_json`!)
/// for byte window `[win_start .. win_start + out.len())`, returning `(written, total_bytes)`.
pub fn stream_bank_replay_json_window(
    bank: &[u8],
    win_start: usize,
    out: &mut [u8],
) -> Result<(usize, usize), FixedError> {
    if bank_frame_count(bank) == 0 {
        return Err(FixedError::exec("cannot export empty bank"));
    }
    let decoded = decode_initial_state_16k(
        &bank[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
        false,
    )?;
    let init = decoded.init;
    let policy = crate::fixed::bank::bank_policy(bank);
    let actor_len = bank_actor_len(bank);
    let p0_len = bank_prog_len(bank, 0);
    let p1_len = bank_prog_len(bank, 1);

    let mut w = WindowWriter::new(out, win_start);
    w.push_str("{\"actor_slots\":[");
    for i in 0..actor_len {
        if i > 0 {
            w.push_str(",");
        }
        match decode_actor_2(bank, BANK_OFF_ACTORS + i * 2)? {
            ActorSlot::Collector => w.push_str("\"C\""),
            ActorSlot::CollectorRequestMinor => w.push_str("\"C:MinorScavenge\""),
            ActorSlot::Mutator { fiber } => {
                let _ = write!(w, "\"M{fiber}\"");
            }
            ActorSlot::EditMutator { fiber } => {
                let _ = write!(w, "\"E{fiber}\"");
            }
        }
    }
    w.push_str("],\"arena\":{\"active_fibers\":");
    let _ = write!(w, "{}", init.active_fibers);
    if let Some(g) = init.generational {
        let _ = write!(
            w,
            ",\"generational\":{{\"card_barrier_enabled\":{},\"card_shift\":{},\"nursery_slots\":{},\"promotion_age\":{}}}",
            g.card_barrier_enabled, g.card_shift, g.nursery_slots, g.promotion_age
        );
    }
    w.push_str(",\"initial_fiber_regs\":[");
    let mut first_fr = true;
    for f_idx in 0..usize::from(init.active_fibers) {
        for r_idx in 0..NUM_FIBER_REGS {
            if let Some(target) = init.initial_fiber_regs[f_idx][r_idx] {
                if !first_fr {
                    w.push_str(",");
                }
                first_fr = false;
                let _ = write!(w, "{{\"fiber\":{f_idx},\"reg\":{r_idx},\"target\":");
                write_obj_ref_sorted(&mut w, target);
                w.push_str("}");
            }
        }
    }
    w.push_str("],\"initial_globals\":[");
    let mut first_g = true;
    for g_idx in 0..NUM_GLOBALS {
        if let Some(target) = init.initial_globals[g_idx] {
            if !first_g {
                w.push_str(",");
            }
            first_g = false;
            let _ = write!(w, "{{\"index\":{g_idx},\"target\":");
            write_obj_ref_sorted(&mut w, target);
            w.push_str("}");
        }
    }
    w.push_str("],\"initial_slots\":[");
    for si in 0..usize::from(init.initial_slot_count).min(MAX_SLOTS) {
        if si > 0 {
            w.push_str(",");
        }
        let sl = init.initial_slots[si];
        let _ = write!(
            w,
            "{{\"alloc_seq\":{},\"epoch\":{},\"fields\":[",
            sl.alloc_seq, sl.epoch
        );
        for fi in 0..NUM_OBJECT_FIELDS {
            if fi > 0 {
                w.push_str(",");
            }
            match sl.fields[fi] {
                None => w.push_str("null"),
                Some(t) => write_obj_ref_sorted(&mut w, t),
            }
        }
        let _ = write!(w, "],\"label_id\":{},\"slot\":{}}}", sl.label_id, sl.slot);
    }
    let _ = write!(
        w,
        "],\"total_slots\":{}}},\"fiber_programs\":[",
        init.total_slots
    );
    for f_idx in 0..usize::from(init.active_fibers) {
        if f_idx > 0 {
            w.push_str(",");
        }
        w.push_str("[");
        let plen = if f_idx == 0 { p0_len } else { p1_len };
        let base = if f_idx == 0 {
            BANK_OFF_PROG0
        } else {
            BANK_OFF_PROG1
        };
        for oi in 0..plen {
            if oi > 0 {
                w.push_str(",");
            }
            let op = decode_mutator_op_16(bank, base + oi * PROG_OP_STRIDE)?;
            write_mutator_op_sorted(&mut w, op);
        }
        w.push_str("]");
    }
    let ac = match policy.alloc_color_during_mark {
        AllocMarkColor::White => "White",
        AllocMarkColor::Black => "Black",
    };
    let _ = write!(
        w,
        "],\"policy\":{{\"alloc_color_during_mark\":\"{ac}\",\"barrier\":\"{}\",\"rescan\":{},\"root_scan\":\"{}\"}},\"schema_version\":1}}",
        policy.barrier.as_str(),
        policy.mark_term_rescan_stacks,
        policy.root_scan.as_str()
    );
    Ok((w.written(), w.total_bytes()))
}
