const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let prev = *m;
    for (dst, &src_idx) in m.iter_mut().zip(MSG_PERMUTATION.iter()) {
        *dst = prev[src_idx];
    }
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

fn first_8_words(compression_output: [u32; 16]) -> [u32; 8] {
    [
        compression_output[0],
        compression_output[1],
        compression_output[2],
        compression_output[3],
        compression_output[4],
        compression_output[5],
        compression_output[6],
        compression_output[7],
    ]
}

fn words_from_little_endian_bytes(bytes: &[u8], words: &mut [u32; 16]) {
    let mut padded = [0u8; BLOCK_LEN];
    padded[..bytes.len()].copy_from_slice(bytes);
    for (i, chunk) in padded.as_chunks::<4>().0.iter().enumerate() {
        words[i] = u32::from_le_bytes(*chunk);
    }
}

#[derive(Clone, Copy)]
struct Output {
    input_chaining_value: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_bytes(&self) -> [u8; 32] {
        let words = compress(
            &self.input_chaining_value,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        );
        let mut out = [0u8; 32];
        for (i, word) in words[..8].iter().enumerate() {
            let le = word.to_le_bytes();
            out[i * 4..(i + 1) * 4].copy_from_slice(&le);
        }
        out
    }
}

fn chunk_output(chunk_bytes: &[u8], chunk_counter: u64) -> Output {
    let mut cv = IV;
    if chunk_bytes.is_empty() {
        return Output {
            input_chaining_value: cv,
            block_words: [0u32; 16],
            counter: chunk_counter,
            block_len: 0,
            flags: CHUNK_START | CHUNK_END,
        };
    }

    let num_blocks = chunk_bytes.len().div_ceil(BLOCK_LEN);
    let last_idx = num_blocks - 1;
    for (idx, block) in chunk_bytes.chunks(BLOCK_LEN).enumerate() {
        let mut words = [0u32; 16];
        words_from_little_endian_bytes(block, &mut words);
        let mut flags = 0u32;
        if idx == 0 {
            flags |= CHUNK_START;
        }
        if idx == last_idx {
            flags |= CHUNK_END;
            return Output {
                input_chaining_value: cv,
                block_words: words,
                counter: chunk_counter,
                block_len: block.len() as u32,
                flags,
            };
        }
        cv = first_8_words(compress(
            &cv,
            &words,
            chunk_counter,
            block.len() as u32,
            flags,
        ));
    }
    unreachable!("non-empty chunk always returns on last_idx")
}

fn parent_output(left_cv: [u32; 8], right_cv: [u32; 8]) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Output {
        input_chaining_value: IV,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT,
    }
}

/// Zero-allocation streaming BLAKE3-256 hasher (fixed stack Merkle state, safe in `no_std`).
pub struct Blake3Hasher {
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: usize,
    chunk_buf: [u8; CHUNK_LEN],
    chunk_len: usize,
    chunk_counter: u64,
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3Hasher {
    pub const fn new() -> Self {
        Self {
            cv_stack: [[0u32; 8]; 54],
            cv_stack_len: 0,
            chunk_buf: [0u8; CHUNK_LEN],
            chunk_len: 0,
            chunk_counter: 0,
        }
    }

    pub fn reset(&mut self) {
        self.cv_stack_len = 0;
        self.chunk_len = 0;
        self.chunk_counter = 0;
    }

    fn push_cv(&mut self, mut new_cv: [u32; 8], total_chunks: u64) {
        let mut tc = total_chunks;
        while (tc & 1) == 0 {
            self.cv_stack_len -= 1;
            let left = self.cv_stack[self.cv_stack_len];
            new_cv = parent_output(left, new_cv).chaining_value();
            tc >>= 1;
        }
        self.cv_stack[self.cv_stack_len] = new_cv;
        self.cv_stack_len += 1;
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_len == CHUNK_LEN {
                let cv = chunk_output(&self.chunk_buf, self.chunk_counter).chaining_value();
                self.chunk_counter += 1;
                self.push_cv(cv, self.chunk_counter);
                self.chunk_len = 0;
            }
            let take = (CHUNK_LEN - self.chunk_len).min(input.len());
            self.chunk_buf[self.chunk_len..self.chunk_len + take].copy_from_slice(&input[..take]);
            self.chunk_len += take;
            input = &input[take..];
        }
    }

    pub fn update_u8(&mut self, v: u8) {
        self.update(&[v]);
    }

    pub fn update_u16_le(&mut self, v: u16) {
        self.update(&v.to_le_bytes());
    }

    pub fn update_u32_le(&mut self, v: u32) {
        self.update(&v.to_le_bytes());
    }

    pub fn finalize(&self) -> [u8; 32] {
        let mut out = chunk_output(&self.chunk_buf[..self.chunk_len], self.chunk_counter);
        let mut stack_pos = self.cv_stack_len;
        while stack_pos > 0 {
            stack_pos -= 1;
            let left = self.cv_stack[stack_pos];
            out = parent_output(left, out.chaining_value());
        }
        out.root_bytes()
    }
}

/// Computes the canonical unkeyed 256-bit BLAKE3 digest of `input` with zero heap allocation.
pub fn blake3_256(input: &[u8]) -> [u8; 32] {
    let mut cv_stack = [[0u32; 8]; 54];
    let mut cv_stack_len = 0usize;
    let mut chunk_counter: u64 = 0;
    let mut offset: usize = 0;

    while offset + CHUNK_LEN < input.len() {
        let chunk = &input[offset..offset + CHUNK_LEN];
        let mut new_cv = chunk_output(chunk, chunk_counter).chaining_value();
        let mut total_chunks = chunk_counter + 1;
        while (total_chunks & 1) == 0 {
            cv_stack_len -= 1;
            let left = cv_stack[cv_stack_len];
            new_cv = parent_output(left, new_cv).chaining_value();
            total_chunks >>= 1;
        }
        cv_stack[cv_stack_len] = new_cv;
        cv_stack_len += 1;
        chunk_counter += 1;
        offset += CHUNK_LEN;
    }

    let mut out = chunk_output(&input[offset..], chunk_counter);
    while cv_stack_len > 0 {
        cv_stack_len -= 1;
        let left = cv_stack[cv_stack_len];
        out = parent_output(left, out.chaining_value());
    }
    out.root_bytes()
}

/// Encodes a 32-byte digest into 64 lowercase ASCII hex bytes with zero heap allocation.
pub fn blake3_digest_to_hex_bytes(digest: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &byte) in digest.iter().enumerate() {
        out[i * 2] = HEX[(byte >> 4) as usize];
        out[i * 2 + 1] = HEX[(byte & 0x0F) as usize];
    }
    out
}

/// Formats the canonical unkeyed 256-bit BLAKE3 digest of `input` as lowercase hex.
#[cfg(not(target_arch = "wasm32"))]
pub fn blake3_256_hex(input: &[u8]) -> String {
    let hex_bytes = blake3_digest_to_hex_bytes(&blake3_256(input));
    String::from_utf8(hex_bytes.to_vec()).expect("ASCII hex is valid UTF-8")
}

#[cfg(test)]
mod tests {
    use super::{blake3_256, blake3_256_hex, Blake3Hasher};

    #[test]
    fn matches_official_blake3_test_vectors() {
        assert_eq!(
            blake3_256_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            blake3_256_hex(b"abc"),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );

        let pattern: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3_256_hex(&pattern[..1]),
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"
        );
        assert_eq!(
            blake3_256_hex(&pattern[..64]),
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"
        );
        assert_eq!(
            blake3_256_hex(&pattern[..65]),
            "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"
        );
        assert_eq!(
            blake3_256_hex(&pattern[..1024]),
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        );
        assert_eq!(
            blake3_256_hex(&pattern[..1025]),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
        assert_eq!(
            blake3_256_hex(&pattern[..2048]),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );

        // Verify streaming Blake3Hasher matches one-shot across every chunk boundary & split!
        for &len in &[
            0usize, 1, 3, 63, 64, 65, 1023, 1024, 1025, 2047, 2048, 3073, 4096,
        ] {
            let expected = blake3_256(&pattern[..len]);
            for &step in &[1usize, 7, 64, 257, 1024] {
                let mut h = Blake3Hasher::new();
                for chunk in pattern[..len].chunks(step) {
                    h.update(chunk);
                }
                assert_eq!(
                    h.finalize(),
                    expected,
                    "streaming mismatch at len={len}, step={step}"
                );
            }
        }
    }
}
