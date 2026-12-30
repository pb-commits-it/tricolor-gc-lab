/// Deterministic SplitMix64 pseudo-random number generator used across
/// native 64-bit CLI and 32-bit WebAssembly targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub const fn state(&self) -> u64 {
        self.state
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    pub fn next_bounded(&mut self, upper_exclusive: u32) -> u32 {
        assert!(upper_exclusive > 0, "upper_exclusive must be non-zero");
        let threshold = upper_exclusive.wrapping_neg() % upper_exclusive;
        loop {
            let candidate = self.next_u32();
            if candidate >= threshold {
                return candidate % upper_exclusive;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SplitMix64;

    #[test]
    fn splitmix64_reference_vectors_are_pinned() {
        let mut rng0 = SplitMix64::new(0);
        assert_eq!(rng0.next_u64(), 0xE220_A839_7B1D_CDAF);
        assert_eq!(rng0.next_u64(), 0x6E78_9E6A_A1B9_65F4);
        assert_eq!(rng0.next_u64(), 0x06C4_5D18_8009_454F);

        let mut rng_seed = SplitMix64::new(0x5EED_2026);
        assert_eq!(rng_seed.next_u64(), 0x2CB0_F011_63F3_5AAF);
        assert_eq!(rng_seed.next_u64(), 0xFED5_520E_F296_891C);
        assert_eq!(rng_seed.next_u64(), 0x71B0_A4EA_8E5B_C648);
    }
}
