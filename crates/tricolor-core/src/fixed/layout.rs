//! Frozen binary page map, byte offsets, cardinalities, and checked slice codecs
//! for the 960-usable / 1,024-max page fixed-span WebAssembly linear memory layout.

// ---------- Page Geometry (64 MiB max = 1,024 pages, 60 MiB usable = 960 pages) ----------

pub const PAGE_SIZE: usize = 65_536;
pub const TOTAL_MAX_PAGES: usize = 1_024;
pub const USABLE_PAGES: usize = 960;
pub const MAX_LINEAR_MEMORY_BYTES: usize = TOTAL_MAX_PAGES * PAGE_SIZE; // 67,108,864 B
pub const USABLE_LINEAR_MEMORY_BYTES: usize = USABLE_PAGES * PAGE_SIZE; // 62,914,560 B

// Top-level disjoint inclusive page ranges [start, start + count)
pub const S_START_PAGE: usize = 0;
pub const S_PAGES: usize = 128; // pages 0..=127 (8 MiB: 4 MiB stack + 4 MiB static)
pub const S_STACK_PAGES: usize = 64;
pub const S_STATIC_PAGES: usize = 64;

pub const H_START_PAGE: usize = 128;
pub const H_PAGES: usize = 512; // pages 128..=639 (32 MiB = 4 × 8 MiB banks)
pub const NUM_BANKS: usize = 4;
pub const BANK_PAGES: usize = 128;
pub const BANK_BYTES: usize = BANK_PAGES * PAGE_SIZE; // 8,388,608 B

pub const W_START_PAGE: usize = 640;
pub const W_PAGES: usize = 256; // pages 640..=895 (16 MiB)
pub const W_BYTES: usize = W_PAGES * PAGE_SIZE;

pub const I_START_PAGE: usize = 896;
pub const I_PAGES: usize = 64; // pages 896..=959 (4 MiB)
pub const I_BYTES: usize = I_PAGES * PAGE_SIZE;

pub const G_START_PAGE: usize = 960;
pub const G_PAGES: usize = 64; // pages 960..=1023 (4 MiB inaccessible guard)

// Managed arena slice covers H || W || I = pages 128..960 = 832 pages = 54,525,952 B
pub const MANAGED_START_PAGE: usize = H_START_PAGE;
pub const MANAGED_PAGES: usize = H_PAGES + W_PAGES + I_PAGES;
pub const MANAGED_BYTES: usize = MANAGED_PAGES * PAGE_SIZE;

// ---------- W Subregions (256 pages = 16 MiB) ----------
pub const W_DECODE_PAGES: usize = 64; // 4 MiB (pages 640..=703)
pub const W_VM_A_PAGES: usize = 32; // 2 MiB (pages 704..=735)
pub const W_VM_B_PAGES: usize = 32; // 2 MiB (pages 736..=767)
pub const W_ORACLE_MON_PAGES: usize = 32; // 2 MiB (pages 768..=799)
pub const W_ALIGN_CMP_PAGES: usize = 32; // 2 MiB (pages 800..=831)
pub const W_VIEWS_EXPORT_PAGES: usize = 32; // 2 MiB (pages 832..=863)
pub const W_RECOVERY_PAGES: usize = 24; // 1.5 MiB (pages 864..=887)
pub const W_TX_CTRL_PAGES: usize = 8; // 512 KiB (pages 888..=895)

pub const W_DECODE_BYTES: usize = W_DECODE_PAGES * PAGE_SIZE;
pub const W_VM_LANE_BYTES: usize = W_VM_A_PAGES * PAGE_SIZE;
pub const W_ORACLE_MON_BYTES: usize = W_ORACLE_MON_PAGES * PAGE_SIZE;
pub const W_ALIGN_CMP_BYTES: usize = W_ALIGN_CMP_PAGES * PAGE_SIZE;
pub const W_VIEWS_EXPORT_BYTES: usize = W_VIEWS_EXPORT_PAGES * PAGE_SIZE;
pub const W_RECOVERY_BYTES: usize = W_RECOVERY_PAGES * PAGE_SIZE;
pub const W_TX_CTRL_BYTES: usize = W_TX_CTRL_PAGES * PAGE_SIZE;

// ---------- I Subregions (64 pages = 4 MiB) ----------
pub const I_INGRESS_PAGES: usize = 16; // 1 MiB (pages 896..=911)
pub const I_COMMITTED_RESP_PAGES: usize = 16; // 1 MiB (pages 912..=927)
pub const I_PENDING_RESP_PAGES: usize = 16; // 1 MiB (pages 928..=943)
pub const I_STREAM_SCRATCH_PAGES: usize = 15; // 960 KiB (pages 944..=958)
pub const I_ERROR_PAGES: usize = 1; // 64 KiB (page 959)

pub const I_INGRESS_BYTES: usize = I_INGRESS_PAGES * PAGE_SIZE; // 1,048,576 B
pub const I_RESP_BYTES: usize = I_COMMITTED_RESP_PAGES * PAGE_SIZE; // 1,048,576 B
pub const I_STREAM_SCRATCH_BYTES: usize = I_STREAM_SCRATCH_PAGES * PAGE_SIZE; // 983,040 B
pub const I_ERROR_BYTES: usize = I_ERROR_PAGES * PAGE_SIZE; // 65,536 B

pub const I_INGRESS_LINEAR_OFFSET: usize = I_START_PAGE * PAGE_SIZE;
pub const I_COMMITTED_RESP_LINEAR_OFFSET: usize = (I_START_PAGE + I_INGRESS_PAGES) * PAGE_SIZE;
pub const I_PENDING_RESP_LINEAR_OFFSET: usize =
    (I_START_PAGE + I_INGRESS_PAGES + I_COMMITTED_RESP_PAGES) * PAGE_SIZE;
pub const I_STREAM_SCRATCH_LINEAR_OFFSET: usize =
    (I_START_PAGE + I_INGRESS_PAGES + I_COMMITTED_RESP_PAGES + I_PENDING_RESP_PAGES) * PAGE_SIZE;
pub const I_ERROR_LINEAR_OFFSET: usize = (I_START_PAGE + I_PAGES - I_ERROR_PAGES) * PAGE_SIZE;

// ---------- Cardinality Ceilings ----------
pub const MAX_STEPS: usize = 4_096;
pub const MAX_FRAMES: usize = 4_097; // t0..=t4096
pub const MAX_SLOTS: usize = 64;
pub const MAX_GLOBALS: usize = 8;
pub const MAX_FIBERS: usize = 2;
pub const MAX_REGS_PER_FIBER: usize = 4;
pub const MAX_FIELDS_PER_OBJ: usize = 4;
pub const MAX_SOURCE_EDGES: usize =
    MAX_GLOBALS + MAX_FIBERS * MAX_REGS_PER_FIBER + MAX_SLOTS * MAX_FIELDS_PER_OBJ; // 272
pub const MAX_LOGICAL_OBJECTS: usize = 4_160; // 64 initial + 4,096 allocs
pub const MAX_SLOT_LIFETIMES: usize = 8_320; // 2 * 4,160
pub const MAX_DISTINCT_REFS: usize = 8_592; // 272 + 8,320
pub const MAX_CARDS: usize = 16; // 64 / 4
pub const MAX_PRECISION_REASONS: usize = 192; // 64 * 3
pub const MAX_WORKLIST: usize = 64;
pub const MAX_BADGE_ALTS: usize = 3;
pub const MAX_DELTAS_PER_ALT: usize = 128;

pub const STEP_SENTINEL_NONE: u16 = 0xFFFF;
pub const ID_SENTINEL_NONE: u16 = 0;
pub const AUDIT_SENTINEL_NONE: u16 = 0xFFFF;
pub const PRESET_ID_CUSTOM: u32 = 0xFFFF;

// ---------- Frame Layout: 1,664 B exact ----------
pub const FRAME_BYTES: usize = 1_664;
pub const FRAME_OFF_SLOTS: usize = 0; // 0..768 (64 × 12 B)
pub const FRAME_SLOT_STRIDE: usize = 12;
pub const FRAME_OFF_ROOTS: usize = 768; // 768..800 (16 × 2 B: 8 globals + 4 f0 + 4 f1)
pub const FRAME_OFF_WORKLIST: usize = 800; // 800..928 (64 × 2 B)
pub const FRAME_OFF_CARDS: usize = 928; // 928..944 (16 × 1 B)
pub const FRAME_OFF_CTRL_GLOBAL: usize = 944; // 944..976 (32 B, 8-byte aligned)
pub const FRAME_OFF_CTRL_FIBER0: usize = 976; // 976..1008 (32 B)
pub const FRAME_OFF_CTRL_FIBER1: usize = 1_008; // 1008..1040 (32 B)
pub const FRAME_OFF_COUNTERS: usize = 1_040; // 1040..1168 (32 × 4 B, 8-byte aligned)
pub const FRAME_OFF_EXECUTED_OP: usize = 1_168; // 1168..1232 (64 B)
pub const FRAME_OFF_EXEC_FAULT: usize = 1_232; // 1232..1256 (24 B)
pub const FRAME_OFF_WARNING: usize = 1_256; // 1256..1272 (16 B)
pub const FRAME_OFF_SWEEP_HIT: usize = 1_272; // 1272..1296 (24 B)
pub const FRAME_OFF_DIGEST: usize = 1_296; // 1296..1328 (32 B binary BLAKE3-256)
pub const FRAME_OFF_MASKS: usize = 1_328; // 1328..1408 (10 × 8 B, 8-byte aligned)
pub const FRAME_OFF_RETAINED_IDS: usize = 1_408; // 1408..1536 (64 × 2 B)
pub const FRAME_OFF_RESERVE: usize = 1_536; // 1536..1664 (128 B explicit reserve)

// Explicit Offsets inside Reserve (`1536..=1663`):
pub const FRAME_OFF_TRANSITION_FLAGS: usize = 1_536; // u32 (4 B: 1536..1540)
pub const FRAME_OFF_RETAINED_COUNT: usize = 1_540; // u16 (2 B: 1540..1542)
pub const FRAME_OFF_FLOATING_COUNT: usize = 1_542; // u16 (2 B: 1542..1544)
pub const FRAME_OFF_PRECISION_COUNT: usize = 1_544; // u16 (2 B: 1544..1546)
pub const FRAME_OFF_NEWLY_CLASSIFIED_COUNT: usize = 1_546; // u16 (2 B: 1546..1548)
pub const FRAME_OFF_CYCLE_END_CYCLE: usize = 1_548; // u32 (4 B: 1548..1552)
pub const FRAME_OFF_CYCLE_END_PRE_SWEEP_OCC: usize = 1_552; // u16 (2 B: 1552..1554)
pub const FRAME_OFF_CYCLE_MUTATOR_OPS: usize = 1_556; // u32 (4 B: 1556..1560)
                                                      // 1560..1664 (104 B) zero-reserved alignment slack

// Transition Flag bits (`FRAME_OFF_TRANSITION_FLAGS`)
pub const TFLAG_CYCLE_END_PRESENT: u32 = 1 << 0;
pub const TFLAG_HAS_NEWLY_CLASSIFIED: u32 = 1 << 1;
pub const TFLAG_HAS_PRE_SWEEP_HIT: u32 = 1 << 2;
pub const TFLAG_HAS_WARNING: u32 = 1 << 3;
pub const TFLAG_HAS_EXEC_FAULT: u32 = 1 << 4;
pub const TFLAG_HAS_PRECISION_FAULT: u32 = 1 << 5;
pub const TFLAG_CARD_COVERAGE_BREACH: u32 = 1 << 6;
pub const TFLAG_WEAK_FATAL: u32 = 1 << 7;
pub const TFLAG_STRONG_BREACH: u32 = 1 << 8;
pub const TFLAG_MINOR_DEFERRED: u32 = 1 << 9;
pub const TFLAG_NOTABLE_MILESTONE: u32 = 1 << 10;

// ---------- Bank Internal Page Offsets (128 pages = 8,388,608 B per bank) ----------
pub const BANK_OFF_FRAMES: usize = 0; // pages 0..=104 (105 pages = 6,881,280 B; uses 6,817,408 B)
pub const BANK_OFF_PHYS_TABLE: usize = 105 * PAGE_SIZE; // pages 105..=112 (8 pages = 16,384 × 32 B)
pub const BANK_PHYS_CAPACITY: usize = 16_384;
pub const BANK_PHYS_STRIDE: usize = 32;

pub const BANK_OFF_LOGICAL_TABLE: usize = 113 * PAGE_SIZE; // pages 113..=116 (4 pages = 8,192 × 32 B)
pub const BANK_LOGICAL_CAPACITY: usize = 8_192;
pub const BANK_LOGICAL_STRIDE: usize = 32;

pub const BANK_OFF_PROG0: usize = 117 * PAGE_SIZE; // page 117 (4,096 × 16 B)
pub const BANK_OFF_PROG1: usize = 118 * PAGE_SIZE; // page 118 (4,096 × 16 B)
pub const PROG_OP_STRIDE: usize = 16;

pub const BANK_OFF_TAPE_PAGE: usize = 119 * PAGE_SIZE; // page 119 (65,536 B exact)
pub const BANK_OFF_ACTORS: usize = BANK_OFF_TAPE_PAGE; // 4,096 × 2 B = 8,192 B
pub const BANK_OFF_INITIAL_STATE: usize = BANK_OFF_TAPE_PAGE + 8_192; // 16,384 B
pub const BANK_OFF_TAPE_DESC: usize = BANK_OFF_TAPE_PAGE + 24_576; // 8,192 B
pub const BANK_OFF_MILESTONES: usize = BANK_OFF_TAPE_PAGE + 32_768; // 4,096 × 8 B = 32,768 B

pub const BANK_OFF_INDEX_PAGE: usize = 120 * PAGE_SIZE; // page 120 (59,076 B used)
pub const BANK_OFF_FRAME_DIR: usize = BANK_OFF_INDEX_PAGE; // 4,097 × 4 B = 16,388 B
pub const BANK_OFF_PHYS_INDEX: usize = BANK_OFF_INDEX_PAGE + 16_388; // 8,592 × 4 B = 34,368 B
pub const BANK_OFF_LOGICAL_INDEX: usize = BANK_OFF_INDEX_PAGE + 50_756; // 4,160 × 2 B = 8,320 B

pub const BANK_OFF_BADGE_PAGE: usize = 121 * PAGE_SIZE; // page 121 (44,032 B used)
pub const BANK_OFF_BADGE_DELTAS: usize = BANK_OFF_BADGE_PAGE; // 3 × 128 × 64 B = 24,576 B
pub const BANK_OFF_BADGE_SUMMARIES: usize = BANK_OFF_BADGE_PAGE + 24_576; // 3 × 1,024 B = 3,072 B
pub const BANK_OFF_UI_META: usize = BANK_OFF_BADGE_PAGE + 27_648; // 16,384 B

pub const BANK_OFF_AUDIT_TABLE: usize = 122 * PAGE_SIZE; // pages 122..=125 (4 pages = 262,144 B; 8,320 × 24 B = 199,680 B)
pub const BANK_AUDIT_CAPACITY: usize = 8_320;
pub const BANK_AUDIT_STRIDE: usize = 24;

pub const BANK_OFF_HEADER_RESERVE: usize = 126 * PAGE_SIZE; // pages 126..=127 (131,072 B)

// ---------- TC-CP2 Binary Checkpoint Constants ----------
pub const CP2_SLOT_BYTES: usize = 1_048_576; // 1 MiB exact
pub const CP2_HEADER_BYTES: usize = 8_192;
pub const CP2_SIDE_INIT_BYTES: usize = 16_384;
pub const CP2_SIDE_PROGS_BYTES: usize = 2 * MAX_STEPS * PROG_OP_STRIDE; // 131,072 B
pub const CP2_SIDE_ACTORS_BYTES: usize = MAX_STEPS * 2; // 8,192 B
pub const CP2_SIDE_DIGESTS_BYTES: usize = MAX_FRAMES * 32; // 131,104 B
pub const CP2_SIDE_BYTES: usize =
    CP2_SIDE_INIT_BYTES + CP2_SIDE_PROGS_BYTES + CP2_SIDE_ACTORS_BYTES + CP2_SIDE_DIGESTS_BYTES; // 286,752 B
pub const CP2_DUAL_RECORD_BYTES: usize = CP2_HEADER_BYTES + 2 * CP2_SIDE_BYTES; // 581,696 B
pub const CP2_VIEW_FALLBACK_PER_SIDE: usize = 131_072; // 128 KiB
pub const CP2_ENCODING_WINDOW_BYTES: usize = 131_072; // 128 KiB

// ---------- Compile-time Structural Proof Assertions ----------
const _: () = {
    assert!(S_START_PAGE + S_PAGES == H_START_PAGE);
    assert!(H_START_PAGE + H_PAGES == W_START_PAGE);
    assert!(W_START_PAGE + W_PAGES == I_START_PAGE);
    assert!(I_START_PAGE + I_PAGES == G_START_PAGE);
    assert!(G_START_PAGE + G_PAGES == TOTAL_MAX_PAGES);
    assert!(H_PAGES == NUM_BANKS * BANK_PAGES);
    assert!(
        W_DECODE_PAGES
            + W_VM_A_PAGES
            + W_VM_B_PAGES
            + W_ORACLE_MON_PAGES
            + W_ALIGN_CMP_PAGES
            + W_VIEWS_EXPORT_PAGES
            + W_RECOVERY_PAGES
            + W_TX_CTRL_PAGES
            == W_PAGES
    );
    assert!(
        I_INGRESS_PAGES
            + I_COMMITTED_RESP_PAGES
            + I_PENDING_RESP_PAGES
            + I_STREAM_SCRATCH_PAGES
            + I_ERROR_PAGES
            == I_PAGES
    );
    assert!(FRAME_BYTES == 1_664);
    assert!(FRAME_BYTES.is_multiple_of(64));
    assert!(FRAME_OFF_CTRL_GLOBAL.is_multiple_of(8));
    assert!(FRAME_OFF_COUNTERS.is_multiple_of(8));
    assert!(FRAME_OFF_MASKS.is_multiple_of(8));
    assert!(FRAME_OFF_RESERVE + 128 == FRAME_BYTES);
    assert!(FRAME_OFF_CYCLE_MUTATOR_OPS + 4 <= FRAME_BYTES);
    assert!(MAX_FRAMES * FRAME_BYTES <= 105 * PAGE_SIZE);
    assert!(BANK_PHYS_CAPACITY * BANK_PHYS_STRIDE == 8 * PAGE_SIZE);
    assert!(BANK_LOGICAL_CAPACITY * BANK_LOGICAL_STRIDE == 4 * PAGE_SIZE);
    assert!(BANK_OFF_MILESTONES + 32_768 == 120 * PAGE_SIZE);
    assert!(BANK_OFF_LOGICAL_INDEX + 8_320 <= 121 * PAGE_SIZE);
    assert!(BANK_OFF_UI_META + 16_384 <= 122 * PAGE_SIZE);
    assert!(BANK_AUDIT_CAPACITY * BANK_AUDIT_STRIDE <= 4 * PAGE_SIZE);
    assert!(BANK_OFF_HEADER_RESERVE + 2 * PAGE_SIZE == BANK_BYTES);
    assert!(CP2_SIDE_BYTES == 286_752);
    assert!(CP2_DUAL_RECORD_BYTES == 581_696);
    assert!(
        CP2_DUAL_RECORD_BYTES + 2 * CP2_VIEW_FALLBACK_PER_SIDE + CP2_ENCODING_WINDOW_BYTES
            <= CP2_SLOT_BYTES
    );
};

// ---------- Error Taxonomy (Exact Parity with `SimError`, Zero Heap Allocation!) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixedErrorKind {
    BoundsExceeded,
    HistoryByteBudgetExceeded,
    InvalidReplaySchema,
    Execution,
}

impl FixedErrorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BoundsExceeded => "BoundsExceeded",
            Self::HistoryByteBudgetExceeded => "HistoryByteBudgetExceeded",
            Self::InvalidReplaySchema => "InvalidReplaySchema",
            Self::Execution => "Execution",
        }
    }
}

#[derive(Clone, Copy)]
pub struct FixedError {
    pub kind: FixedErrorKind,
    pub message: &'static str,
    pub required_bytes: u64,
    pub budget_bytes: u64,
}

impl FixedError {
    pub const fn new(kind: FixedErrorKind, message: &'static str) -> Self {
        Self {
            kind,
            message,
            required_bytes: 0,
            budget_bytes: 0,
        }
    }

    pub const fn bounds(msg: &'static str) -> Self {
        Self::new(FixedErrorKind::BoundsExceeded, msg)
    }

    pub const fn schema(msg: &'static str) -> Self {
        Self::new(FixedErrorKind::InvalidReplaySchema, msg)
    }

    pub const fn exec(msg: &'static str) -> Self {
        Self::new(FixedErrorKind::Execution, msg)
    }

    pub const fn history_budget(required: u64, budget: u64) -> Self {
        Self {
            kind: FixedErrorKind::HistoryByteBudgetExceeded,
            message: "compact step history exceeds byte cap",
            required_bytes: required,
            budget_bytes: budget,
        }
    }
}

impl core::fmt::Debug for FixedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}({})", self.kind, self.message)
    }
}

// ---------- Disjoint Linear Memory Partitioning (`H || W || I`) ----------

pub struct WorkSpans<'a> {
    pub decode: &'a mut [u8],
    pub vm_a: &'a mut [u8],
    pub vm_b: &'a mut [u8],
    pub oracle_mon: &'a mut [u8],
    pub align_cmp: &'a mut [u8],
    pub views_export: &'a mut [u8],
    pub recovery: &'a mut [u8],
    pub tx_ctrl: &'a mut [u8],
}

pub struct IoSpans<'a> {
    pub committed_resp: &'a mut [u8],
    pub pending_resp: &'a mut [u8],
    pub stream_scratch: &'a mut [u8],
    pub error_page: &'a mut [u8],
}

pub struct LinearSpans<'a> {
    pub banks: [&'a mut [u8]; NUM_BANKS],
    pub work: WorkSpans<'a>,
    pub io: IoSpans<'a>,
}

impl<'a> LinearSpans<'a> {
    /// Splits a single `832 * 65536 = 54,525,952 B` slice (pages `128..960`) into strictly
    /// disjoint, page-aligned `(LinearSpans, ingress)` across pages `128..960`.
    pub fn split_managed(buf: &'a mut [u8]) -> Result<(Self, &'a mut [u8]), FixedError> {
        if buf.len() < MANAGED_BYTES {
            return Err(FixedError::exec("managed linear memory slice too small"));
        }
        let (h_slice, rest) = buf.split_at_mut(H_PAGES * PAGE_SIZE);
        let (w_slice, i_slice) = rest.split_at_mut(W_BYTES);
        let i_slice = &mut i_slice[..I_BYTES];

        let (b0, h_rest) = h_slice.split_at_mut(BANK_BYTES);
        let (b1, h_rest) = h_rest.split_at_mut(BANK_BYTES);
        let (b2, b3) = h_rest.split_at_mut(BANK_BYTES);

        let (w_decode, w_rest) = w_slice.split_at_mut(W_DECODE_BYTES);
        let (w_vm_a, w_rest) = w_rest.split_at_mut(W_VM_LANE_BYTES);
        let (w_vm_b, w_rest) = w_rest.split_at_mut(W_VM_LANE_BYTES);
        let (w_oracle_mon, w_rest) = w_rest.split_at_mut(W_ORACLE_MON_BYTES);
        let (w_align_cmp, w_rest) = w_rest.split_at_mut(W_ALIGN_CMP_BYTES);
        let (w_views_export, w_rest) = w_rest.split_at_mut(W_VIEWS_EXPORT_BYTES);
        let (w_recovery, w_tx_ctrl) = w_rest.split_at_mut(W_RECOVERY_BYTES);

        let (i_ingress, i_rest) = i_slice.split_at_mut(I_INGRESS_BYTES);
        let (i_committed_resp, i_rest) = i_rest.split_at_mut(I_RESP_BYTES);
        let (i_pending_resp, i_rest) = i_rest.split_at_mut(I_RESP_BYTES);
        let (i_stream_scratch, i_error_page) = i_rest.split_at_mut(I_STREAM_SCRATCH_BYTES);

        Ok((
            Self {
                banks: [b0, b1, b2, b3],
                work: WorkSpans {
                    decode: w_decode,
                    vm_a: w_vm_a,
                    vm_b: w_vm_b,
                    oracle_mon: w_oracle_mon,
                    align_cmp: w_align_cmp,
                    views_export: w_views_export,
                    recovery: w_recovery,
                    tx_ctrl: w_tx_ctrl,
                },
                io: IoSpans {
                    committed_resp: i_committed_resp,
                    pending_resp: i_pending_resp,
                    stream_scratch: i_stream_scratch,
                    error_page: i_error_page,
                },
            },
            i_ingress,
        ))
    }
}

// ---------- Checked Little-Endian Byte Accessors (Never Wrap, Never OOB!) ----------

#[inline]
pub fn read_u8(buf: &[u8], off: usize) -> u8 {
    buf.get(off).copied().unwrap_or(0)
}

#[inline]
pub fn write_u8(buf: &mut [u8], off: usize, v: u8) -> Result<(), FixedError> {
    let slot = buf
        .get_mut(off)
        .ok_or_else(|| FixedError::exec("fixed span write_u8 out of bounds"))?;
    *slot = v;
    Ok(())
}

#[inline]
pub fn read_u16(buf: &[u8], off: usize) -> u16 {
    if let Some(s) = buf.get(off..off + 2) {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        0
    }
}

#[inline]
pub fn write_u16(buf: &mut [u8], off: usize, v: u16) -> Result<(), FixedError> {
    let s = buf
        .get_mut(off..off + 2)
        .ok_or_else(|| FixedError::exec("fixed span write_u16 out of bounds"))?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

#[inline]
pub fn read_u32(buf: &[u8], off: usize) -> u32 {
    if let Some(s) = buf.get(off..off + 4) {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        0
    }
}

#[inline]
pub fn write_u32(buf: &mut [u8], off: usize, v: u32) -> Result<(), FixedError> {
    let s = buf
        .get_mut(off..off + 4)
        .ok_or_else(|| FixedError::exec("fixed span write_u32 out of bounds"))?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

#[inline]
pub fn read_u64(buf: &[u8], off: usize) -> u64 {
    if let Some(s) = buf.get(off..off + 8) {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        0
    }
}

#[inline]
pub fn write_u64(buf: &mut [u8], off: usize, v: u64) -> Result<(), FixedError> {
    let s = buf
        .get_mut(off..off + 8)
        .ok_or_else(|| FixedError::exec("fixed span write_u64 out of bounds"))?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Recorded high-water marks across every W and I subregion (strictly numeric, zero user content).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpanHighWater {
    pub decode_peak: u32,
    pub vm_a_peak: u32,
    pub vm_b_peak: u32,
    pub oracle_mon_peak: u32,
    pub align_cmp_peak: u32,
    pub views_export_peak: u32,
    pub recovery_peak: u32,
    pub tx_ctrl_peak: u32,
    pub ingress_peak: u32,
    pub resp_peak: u32,
    pub stream_peak: u32,
    pub error_peak: u32,
}

impl SpanHighWater {
    pub fn record_decode(&mut self, bytes: usize) {
        self.decode_peak = self.decode_peak.max(bytes as u32);
    }
    pub fn record_vm_a(&mut self, bytes: usize) {
        self.vm_a_peak = self.vm_a_peak.max(bytes as u32);
    }
    pub fn record_vm_b(&mut self, bytes: usize) {
        self.vm_b_peak = self.vm_b_peak.max(bytes as u32);
    }
    pub fn record_oracle_mon(&mut self, bytes: usize) {
        self.oracle_mon_peak = self.oracle_mon_peak.max(bytes as u32);
    }
    pub fn record_align_cmp(&mut self, bytes: usize) {
        self.align_cmp_peak = self.align_cmp_peak.max(bytes as u32);
    }
    pub fn record_views_export(&mut self, bytes: usize) {
        self.views_export_peak = self.views_export_peak.max(bytes as u32);
    }
    pub fn record_recovery(&mut self, bytes: usize) {
        self.recovery_peak = self.recovery_peak.max(bytes as u32);
    }
    pub fn record_tx_ctrl(&mut self, bytes: usize) {
        self.tx_ctrl_peak = self.tx_ctrl_peak.max(bytes as u32);
    }
    pub fn record_ingress(&mut self, bytes: usize) {
        self.ingress_peak = self.ingress_peak.max(bytes as u32);
    }
    pub fn record_resp(&mut self, bytes: usize) {
        self.resp_peak = self.resp_peak.max(bytes as u32);
    }
    pub fn record_stream(&mut self, bytes: usize) {
        self.stream_peak = self.stream_peak.max(bytes as u32);
    }
    pub fn record_error(&mut self, bytes: usize) {
        self.error_peak = self.error_peak.max(bytes as u32);
    }
}
