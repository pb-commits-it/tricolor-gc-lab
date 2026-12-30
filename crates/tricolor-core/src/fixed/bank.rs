//! Fixed 128-page (8 MiB) Bank byte-layout reader/writer.
//! Pure `#![forbid(unsafe_code)]`, `#![no_std]`, zero heap allocation.

use crate::arena::{
    AllocMarkColor, CardState, EdgeSrc, GenerationalConfig, InitialSlotSpec, ObjRef, TriColor,
    MAX_FIBERS_CAPACITY, NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use crate::counterfactual::{ActorSlot, DeltaOutcome, FirstDivergence, ObjectSurvivalDelta};
use crate::fixed::layout::*;
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::presets::PresetId;
use crate::vm::{
    CollectorOp, CollectorPhase, CollectorWarning, ExecutedOp, FiberScanState, FiberState,
    LegalMutatorOp, ModeledCounters, RootColor, SafepointReason, SafepointTarget, ShadeCause,
    VmFault,
};

// ---------- Bank Role & Header Offsets (Pages 126..=127) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BankRole {
    Free = 0,
    Primary = 1,
    Comparison = 2,
    PendingPrimary = 3,
    PendingComparison = 4,
}

impl BankRole {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Primary,
            2 => Self::Comparison,
            3 => Self::PendingPrimary,
            4 => Self::PendingComparison,
            _ => Self::Free,
        }
    }
}

pub const BHDR_MAGIC: u32 = 0x5443_4232; // "TCB2"
pub const BHDR_OFF_MAGIC: usize = BANK_OFF_HEADER_RESERVE;
pub const BHDR_OFF_VERSION: usize = BANK_OFF_HEADER_RESERVE + 4;
pub const BHDR_OFF_ROLE: usize = BANK_OFF_HEADER_RESERVE + 8;
pub const BHDR_OFF_VALID: usize = BANK_OFF_HEADER_RESERVE + 9;
pub const BHDR_OFF_PRESET_ID: usize = BANK_OFF_HEADER_RESERVE + 12; // u32 (0..18 or PRESET_ID_CUSTOM)
pub const BHDR_OFF_BANK_GEN: usize = BANK_OFF_HEADER_RESERVE + 16; // u32
pub const BHDR_OFF_HOST_GEN: usize = BANK_OFF_HEADER_RESERVE + 20; // u32
pub const BHDR_OFF_FRAME_COUNT: usize = BANK_OFF_HEADER_RESERVE + 24; // u16 (published frames 1..=4097)
pub const BHDR_OFF_CURSOR: usize = BANK_OFF_HEADER_RESERVE + 26; // u16 (0..frame_count-1)
pub const BHDR_OFF_PHYS_COUNT: usize = BANK_OFF_HEADER_RESERVE + 28; // u16 (0..=8592)
pub const BHDR_OFF_LOGICAL_COUNT: usize = BANK_OFF_HEADER_RESERVE + 30; // u16 (0..=4160)
pub const BHDR_OFF_AUDIT_COUNT: usize = BANK_OFF_HEADER_RESERVE + 32; // u16 (0..=8320)
pub const BHDR_OFF_ACTOR_LEN: usize = BANK_OFF_HEADER_RESERVE + 34; // u16 (0..=4096)
pub const BHDR_OFF_PROG0_LEN: usize = BANK_OFF_HEADER_RESERVE + 36; // u16 (0..=4096)
pub const BHDR_OFF_PROG1_LEN: usize = BANK_OFF_HEADER_RESERVE + 38; // u16 (0..=4096)
pub const BHDR_OFF_UNLOCKED0: usize = BANK_OFF_HEADER_RESERVE + 40; // u16
pub const BHDR_OFF_UNLOCKED1: usize = BANK_OFF_HEADER_RESERVE + 42; // u16
pub const BHDR_OFF_POLICY_PACKED: usize = BANK_OFF_HEADER_RESERVE + 44; // u32
pub const BHDR_OFF_TOTAL_SLOTS: usize = BANK_OFF_HEADER_RESERVE + 48; // u16
pub const BHDR_OFF_ACTIVE_FIBERS: usize = BANK_OFF_HEADER_RESERVE + 50; // u8
pub const BHDR_OFF_UI_MODE: usize = BANK_OFF_HEADER_RESERVE + 51; // u8
pub const BHDR_OFF_BADGES_VALID_GEN: usize = BANK_OFF_HEADER_RESERVE + 52; // u32
pub const BHDR_OFF_BADGES_VALID_STEPS: usize = BANK_OFF_HEADER_RESERVE + 56; // u32
pub const BHDR_OFF_BADGE_ALT_COUNT: usize = BANK_OFF_HEADER_RESERVE + 60; // u8
pub const BHDR_OFF_PHYS_INDEX_SORTED: usize = BANK_OFF_HEADER_RESERVE + 61; // u8
pub const BHDR_OFF_LOGICAL_INDEX_SORTED: usize = BANK_OFF_HEADER_RESERVE + 62; // u8
pub const BANK_OFF_TAIL_VM_STATE: usize = BANK_OFF_HEADER_RESERVE + 1_024; // 24 KiB live-tail cycle state for O(1) tail append
pub const BANK_TAIL_VM_STATE_BYTES: usize = 24_576;

// ---------- Physical / Logical / Audit Record Flags ----------

pub const PFLAG_EVER_OCCUPIED: u16 = 1 << 0;
pub const PFLAG_INITIAL_REF_ONLY: u16 = 1 << 1;
pub const PFLAG_PROMOTED_SRC: u16 = 1 << 2;
pub const PFLAG_PROMOTED_DST: u16 = 1 << 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysRecord {
    pub slot: u16,
    pub epoch: u32,
    pub logical_id: u16,
    pub birth_step: u16,
    pub retired_step: u16,
    pub audit_index: u16,
    pub first_fault_step: u16,
    pub first_offending_src_ord: u16,
    pub flags: u16,
    pub first_bad_src_kind: u8, // 0=None, 1=Global, 2=FiberReg, 3=HeapField
    pub first_bad_src_a: u8,    // global_idx | fiber | field
    pub first_bad_src_b: u8,    // reg
    pub first_bad_src_phys_id: u16,
    pub first_seen_step: u16,
}

impl PhysRecord {
    pub fn obj_ref(self) -> ObjRef {
        ObjRef {
            slot: self.slot,
            epoch: self.epoch,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogicalRecord {
    pub alloc_seq: u32,
    pub label_id: u16,
    pub first_shade: Option<ShadeCause>,
    pub first_shade_cycle: u16,
    pub promotion_step: u16,
    pub nepotism_start_step: u16,
    pub nepotism_end_step: u16,
    pub flags: u16,
    pub birth_step: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub target_phys_id: u16,
    pub promoted_phys_id: u16,
    pub alloc_seq: u32,
    pub step: u32,
    pub cycle: u32,
    pub tag: u8, // 1=SweptByMajor, 2=ReclaimedNursery, 3=PromotedNursery
}

pub const AUDIT_TAG_SWEPT_MAJOR: u8 = 1;
pub const AUDIT_TAG_RECLAIMED_NURSERY: u8 = 2;
pub const AUDIT_TAG_PROMOTED_NURSERY: u8 = 3;

// ---------- Packed Policy & Enum Encoders ----------

pub const fn pack_policy(p: CollectorPolicy) -> u32 {
    let b = match p.barrier {
        HeapBarrierKind::None => 0u32,
        HeapBarrierKind::DijkstraInsert => 1,
        HeapBarrierKind::YuasaDelete => 2,
        HeapBarrierKind::HybridUnconditional => 3,
        HeapBarrierKind::Go18HybridConditional => 4,
    };
    let rs = match p.root_scan {
        RootScanMode::AtomicAllStacksStw => 0u32,
        RootScanMode::IncrementalPerFiberSafepoint => 1,
    };
    let rescan = if p.mark_term_rescan_stacks { 1u32 } else { 0 };
    let ac = match p.alloc_color_during_mark {
        AllocMarkColor::White => 0u32,
        AllocMarkColor::Black => 1,
    };
    b | (rs << 8) | (rescan << 16) | (ac << 24)
}

pub const fn unpack_policy(packed: u32) -> CollectorPolicy {
    let barrier = match packed & 0xFF {
        1 => HeapBarrierKind::DijkstraInsert,
        2 => HeapBarrierKind::YuasaDelete,
        3 => HeapBarrierKind::HybridUnconditional,
        4 => HeapBarrierKind::Go18HybridConditional,
        _ => HeapBarrierKind::None,
    };
    let root_scan = if ((packed >> 8) & 0xFF) == 1 {
        RootScanMode::IncrementalPerFiberSafepoint
    } else {
        RootScanMode::AtomicAllStacksStw
    };
    let mark_term_rescan_stacks = ((packed >> 16) & 0xFF) != 0;
    let alloc_color_during_mark = if ((packed >> 24) & 0xFF) == 1 {
        AllocMarkColor::Black
    } else {
        AllocMarkColor::White
    };
    CollectorPolicy {
        barrier,
        root_scan,
        mark_term_rescan_stacks,
        alloc_color_during_mark,
    }
}

pub const fn reason_to_u8(r: SafepointReason) -> u8 {
    match r {
        SafepointReason::MarkStart => 0,
        SafepointReason::FiberScan => 1,
        SafepointReason::MarkTerm => 2,
        SafepointReason::MinorScavenge => 3,
    }
}

pub const fn reason_from_u8(v: u8) -> SafepointReason {
    match v {
        1 => SafepointReason::FiberScan,
        2 => SafepointReason::MarkTerm,
        3 => SafepointReason::MinorScavenge,
        _ => SafepointReason::MarkStart,
    }
}

pub const fn phase_to_tag_cursor(p: CollectorPhase) -> (u8, u16) {
    match p {
        CollectorPhase::Idle => (0, 0),
        CollectorPhase::WaitingForMarkStart => (1, 0),
        CollectorPhase::MarkStartStw => (2, 0),
        CollectorPhase::Marking => (3, 0),
        CollectorPhase::WaitingForMarkTerm => (4, 0),
        CollectorPhase::MarkTermStw => (5, 0),
        CollectorPhase::Sweep { cursor } => (6, cursor),
        CollectorPhase::WaitingForMinorScavenge => (7, 0),
        CollectorPhase::MinorScavengeStw => (8, 0),
    }
}

pub const fn phase_from_tag_cursor(tag: u8, cursor: u16) -> CollectorPhase {
    match tag {
        1 => CollectorPhase::WaitingForMarkStart,
        2 => CollectorPhase::MarkStartStw,
        3 => CollectorPhase::Marking,
        4 => CollectorPhase::WaitingForMarkTerm,
        5 => CollectorPhase::MarkTermStw,
        6 => CollectorPhase::Sweep { cursor },
        7 => CollectorPhase::WaitingForMinorScavenge,
        8 => CollectorPhase::MinorScavengeStw,
        _ => CollectorPhase::Idle,
    }
}

// ---------- 16-Byte LegalMutatorOp Codec ----------

pub fn encode_mutator_op_16(
    buf: &mut [u8],
    off: usize,
    op: LegalMutatorOp,
) -> Result<(), FixedError> {
    let dst = buf
        .get_mut(off..off + PROG_OP_STRIDE)
        .ok_or_else(|| FixedError::exec("prog op write OOB"))?;
    dst.fill(0);
    match op {
        LegalMutatorOp::Alloc {
            fiber,
            dst_reg,
            label_id,
        } => {
            dst[0] = 0;
            dst[1] = fiber;
            dst[2] = dst_reg;
            dst[6..8].copy_from_slice(&label_id.to_le_bytes());
        }
        LegalMutatorOp::LoadGlobal {
            fiber,
            dst_reg,
            global_idx,
        } => {
            dst[0] = 1;
            dst[1] = fiber;
            dst[2] = dst_reg;
            dst[3] = global_idx;
        }
        LegalMutatorOp::StoreGlobal {
            fiber,
            global_idx,
            src_reg,
        } => {
            dst[0] = 2;
            dst[1] = fiber;
            dst[2] = global_idx;
            if let Some(r) = src_reg {
                dst[4] = r;
                dst[5] = 1;
            }
        }
        LegalMutatorOp::LoadField {
            fiber,
            dst_reg,
            obj_reg,
            field_idx,
        } => {
            dst[0] = 3;
            dst[1] = fiber;
            dst[2] = dst_reg;
            dst[3] = field_idx;
            dst[4] = obj_reg;
        }
        LegalMutatorOp::StoreField {
            fiber,
            obj_reg,
            field_idx,
            val_reg,
        } => {
            dst[0] = 4;
            dst[1] = fiber;
            dst[2] = obj_reg;
            dst[3] = field_idx;
            if let Some(vr) = val_reg {
                dst[4] = vr;
                dst[5] = 1;
            }
        }
        LegalMutatorOp::ClearReg { fiber, dst_reg } => {
            dst[0] = 5;
            dst[1] = fiber;
            dst[2] = dst_reg;
        }
        LegalMutatorOp::ComputeStep { fiber } => {
            dst[0] = 6;
            dst[1] = fiber;
        }
        LegalMutatorOp::PollSafepoint { fiber } => {
            dst[0] = 7;
            dst[1] = fiber;
        }
    }
    Ok(())
}

pub fn decode_mutator_op_16(buf: &[u8], off: usize) -> Result<LegalMutatorOp, FixedError> {
    let s = buf
        .get(off..off + PROG_OP_STRIDE)
        .ok_or_else(|| FixedError::exec("prog op read OOB"))?;
    let fiber = s[1];
    match s[0] {
        0 => Ok(LegalMutatorOp::Alloc {
            fiber,
            dst_reg: s[2],
            label_id: u16::from_le_bytes([s[6], s[7]]),
        }),
        1 => Ok(LegalMutatorOp::LoadGlobal {
            fiber,
            dst_reg: s[2],
            global_idx: s[3],
        }),
        2 => Ok(LegalMutatorOp::StoreGlobal {
            fiber,
            global_idx: s[2],
            src_reg: if s[5] != 0 { Some(s[4]) } else { None },
        }),
        3 => Ok(LegalMutatorOp::LoadField {
            fiber,
            dst_reg: s[2],
            obj_reg: s[4],
            field_idx: s[3],
        }),
        4 => Ok(LegalMutatorOp::StoreField {
            fiber,
            obj_reg: s[2],
            field_idx: s[3],
            val_reg: if s[5] != 0 { Some(s[4]) } else { None },
        }),
        5 => Ok(LegalMutatorOp::ClearReg {
            fiber,
            dst_reg: s[2],
        }),
        6 => Ok(LegalMutatorOp::ComputeStep { fiber }),
        7 => Ok(LegalMutatorOp::PollSafepoint { fiber }),
        _ => Err(FixedError::schema("corrupt encoded mutator op tag")),
    }
}

// ---------- 2-Byte ActorSlot Codec ----------

pub fn encode_actor_2(buf: &mut [u8], off: usize, actor: ActorSlot) -> Result<(), FixedError> {
    let (k, f) = match actor {
        ActorSlot::Collector => (0u8, 0u8),
        ActorSlot::CollectorRequestMinor => (1, 0),
        ActorSlot::Mutator { fiber } => (2, fiber),
        ActorSlot::EditMutator { fiber } => (3, fiber),
    };
    write_u8(buf, off, k)?;
    write_u8(buf, off + 1, f)
}

pub fn decode_actor_2(buf: &[u8], off: usize) -> Result<ActorSlot, FixedError> {
    let k = read_u8(buf, off);
    let f = read_u8(buf, off + 1);
    match k {
        0 => Ok(ActorSlot::Collector),
        1 => Ok(ActorSlot::CollectorRequestMinor),
        2 => Ok(ActorSlot::Mutator { fiber: f }),
        3 => Ok(ActorSlot::EditMutator { fiber: f }),
        _ => Err(FixedError::schema("corrupt encoded actor slot")),
    }
}

// ---------- Initial Tape State (16,384 B canonical layout shared by Bank Page 119 & TC-CP2) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialTapeHeader {
    pub total_slots: u16,
    pub active_fibers: u8,
    pub policy: CollectorPolicy,
    pub generational: Option<GenerationalConfig>,
    pub initial_slot_count: u16,
    pub initial_slots: [InitialSlotSpec; MAX_SLOTS],
    pub initial_globals: [Option<ObjRef>; NUM_GLOBALS],
    pub initial_fiber_regs: [[Option<ObjRef>; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
}

impl Default for InitialTapeHeader {
    fn default() -> Self {
        Self {
            total_slots: 1,
            active_fibers: 1,
            policy: CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            generational: None,
            initial_slot_count: 0,
            initial_slots: [InitialSlotSpec {
                slot: 0,
                epoch: 1,
                alloc_seq: 0,
                label_id: 0,
                fields: [None; NUM_OBJECT_FIELDS],
            }; MAX_SLOTS],
            initial_globals: [None; NUM_GLOBALS],
            initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        }
    }
}

fn write_opt_ref_8(buf: &mut [u8], off: usize, r: Option<ObjRef>) -> Result<(), FixedError> {
    let s = buf
        .get_mut(off..off + 8)
        .ok_or_else(|| FixedError::exec("opt_ref_8 write OOB"))?;
    s.fill(0);
    if let Some(or) = r {
        s[0] = 1;
        s[2..4].copy_from_slice(&or.slot.to_le_bytes());
        s[4..8].copy_from_slice(&or.epoch.to_le_bytes());
    }
    Ok(())
}

fn read_opt_ref_8(buf: &[u8], off: usize) -> Result<Option<ObjRef>, FixedError> {
    let s = buf
        .get(off..off + 8)
        .ok_or_else(|| FixedError::schema("opt_ref_8 read OOB"))?;
    match s[0] {
        0 => {
            if s[1] != 0
                || s[2] != 0
                || s[3] != 0
                || s[4] != 0
                || s[5] != 0
                || s[6] != 0
                || s[7] != 0
            {
                return Err(FixedError::schema("non-zero reserved bytes in null ref"));
            }
            Ok(None)
        }
        1 => {
            if s[1] != 0 {
                return Err(FixedError::schema("non-zero padding byte in ref"));
            }
            Ok(Some(ObjRef {
                slot: u16::from_le_bytes([s[2], s[3]]),
                epoch: u32::from_le_bytes([s[4], s[5], s[6], s[7]]),
            }))
        }
        _ => Err(FixedError::schema("invalid ref presence tag")),
    }
}

/// Encodes `InitialTapeHeader` + tape counts into an exact 16,384-byte block (zero reserved bytes).
#[allow(clippy::too_many_arguments)]
pub fn encode_initial_state_16k(
    out: &mut [u8],
    init: &InitialTapeHeader,
    prog0_len: u32,
    prog1_len: u32,
    actor_len: u32,
    digest_count: u32,
    preset_id: u32,
    cursor: u32,
    ui_mode: u32,
) -> Result<(), FixedError> {
    if out.len() < CP2_SIDE_INIT_BYTES {
        return Err(FixedError::exec("initial state buffer < 16384 B"));
    }
    out[..CP2_SIDE_INIT_BYTES].fill(0);
    write_u8(out, 0, 1)?; // present
    write_u8(out, 1, init.active_fibers)?;
    write_u16(out, 2, init.total_slots)?;
    write_u32(out, 4, pack_policy(init.policy))?;
    if let Some(g) = init.generational {
        write_u8(out, 8, 1)?;
        write_u8(out, 9, g.card_shift)?;
        write_u8(out, 10, g.promotion_age)?;
        write_u8(out, 11, u8::from(g.card_barrier_enabled))?;
        write_u16(out, 12, g.nursery_slots)?;
    }
    write_u32(out, 16, u32::from(init.initial_slot_count))?;
    write_u32(out, 20, prog0_len)?;
    write_u32(out, 24, prog1_len)?;
    write_u32(out, 28, actor_len)?;
    write_u32(out, 32, digest_count)?;
    write_u32(out, 36, preset_id)?;
    write_u32(out, 40, cursor)?;
    write_u32(out, 44, ui_mode)?;

    // 64 × 48 B explicit initial slots at offset 64..3136
    let count = usize::from(init.initial_slot_count).min(MAX_SLOTS);
    for i in 0..count {
        let spec = init.initial_slots[i];
        let base = 64 + i * 48;
        write_u16(out, base, spec.slot)?;
        write_u16(out, base + 2, spec.label_id)?;
        write_u32(out, base + 4, spec.epoch)?;
        write_u32(out, base + 8, spec.alloc_seq)?;
        write_u32(out, base + 12, 1)?; // present
        for f in 0..NUM_OBJECT_FIELDS {
            write_opt_ref_8(out, base + 16 + f * 8, spec.fields[f])?;
        }
    }

    // 16 × 8 B roots at offset 3136..3264 (8 globals + 4 f0 + 4 f1)
    for g in 0..NUM_GLOBALS {
        write_opt_ref_8(out, 3_136 + g * 8, init.initial_globals[g])?;
    }
    for f in 0..MAX_FIBERS_CAPACITY {
        for r in 0..NUM_FIBER_REGS {
            write_opt_ref_8(
                out,
                3_136 + (NUM_GLOBALS + f * NUM_FIBER_REGS + r) * 8,
                init.initial_fiber_regs[f][r],
            )?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct DecodedInitialBlock {
    pub init: InitialTapeHeader,
    pub prog0_len: u32,
    pub prog1_len: u32,
    pub actor_len: u32,
    pub digest_count: u32,
    pub preset_id: u32,
    pub cursor: u32,
    pub ui_mode: u32,
}

pub fn decode_initial_state_16k(
    src: &[u8],
    strict_reserved_zeros: bool,
) -> Result<DecodedInitialBlock, FixedError> {
    if src.len() < CP2_SIDE_INIT_BYTES {
        return Err(FixedError::schema("initial state block truncated"));
    }
    if read_u8(src, 0) != 1 {
        return Err(FixedError::schema("side record not marked present"));
    }
    let active_fibers = read_u8(src, 1);
    let total_slots = read_u16(src, 2);
    if total_slots == 0 || usize::from(total_slots) > MAX_SLOTS {
        return Err(FixedError::bounds(
            "checkpoint total_slots out of visual bounds",
        ));
    }
    if active_fibers == 0 || usize::from(active_fibers) > MAX_FIBERS {
        return Err(FixedError::bounds("checkpoint active_fibers out of bounds"));
    }
    let policy = unpack_policy(read_u32(src, 4));
    let generational = match read_u8(src, 8) {
        0 => None,
        1 => {
            let g = GenerationalConfig {
                nursery_slots: read_u16(src, 12),
                card_shift: read_u8(src, 9),
                promotion_age: read_u8(src, 10),
                card_barrier_enabled: read_u8(src, 11) != 0,
            };
            g.validate_no_alloc(total_slots)
                .map_err(FixedError::bounds)?;
            Some(g)
        }
        _ => return Err(FixedError::schema("invalid generational presence flag")),
    };
    let slot_count = read_u32(src, 16);
    let prog0_len = read_u32(src, 20);
    let prog1_len = read_u32(src, 24);
    let actor_len = read_u32(src, 28);
    let digest_count = read_u32(src, 32);
    let preset_id = read_u32(src, 36);
    let cursor = read_u32(src, 40);
    let ui_mode = read_u32(src, 44);

    if slot_count as usize > MAX_SLOTS
        || prog0_len as usize > MAX_STEPS
        || prog1_len as usize > MAX_STEPS
        || actor_len as usize > MAX_STEPS
        || digest_count != actor_len + 1
    {
        return Err(FixedError::bounds("checkpoint counts out of range"));
    }
    if strict_reserved_zeros {
        for &b in &src[48..64] {
            if b != 0 {
                return Err(FixedError::schema(
                    "non-zero reserved bytes in CP2 side header",
                ));
            }
        }
        for &b in &src[3_264..CP2_SIDE_INIT_BYTES] {
            if b != 0 {
                return Err(FixedError::schema(
                    "non-zero reserved bytes in CP2 side tail",
                ));
            }
        }
    }

    let mut init = InitialTapeHeader {
        total_slots,
        active_fibers,
        policy,
        generational,
        initial_slot_count: slot_count as u16,
        ..InitialTapeHeader::default()
    };

    for i in 0..(slot_count as usize) {
        let base = 64 + i * 48;
        if read_u32(src, base + 12) != 1 {
            return Err(FixedError::schema("missing initial slot presence flag"));
        }
        let mut fields = [None; NUM_OBJECT_FIELDS];
        for (f, field_slot) in fields.iter_mut().enumerate() {
            *field_slot = read_opt_ref_8(src, base + 16 + f * 8)?;
        }
        init.initial_slots[i] = InitialSlotSpec {
            slot: read_u16(src, base),
            label_id: read_u16(src, base + 2),
            epoch: read_u32(src, base + 4),
            alloc_seq: read_u32(src, base + 8),
            fields,
        };
    }
    for g in 0..NUM_GLOBALS {
        init.initial_globals[g] = read_opt_ref_8(src, 3_136 + g * 8)?;
    }
    for f in 0..MAX_FIBERS_CAPACITY {
        for r in 0..NUM_FIBER_REGS {
            init.initial_fiber_regs[f][r] =
                read_opt_ref_8(src, 3_136 + (NUM_GLOBALS + f * NUM_FIBER_REGS + r) * 8)?;
        }
    }

    Ok(DecodedInitialBlock {
        init,
        prog0_len,
        prog1_len,
        actor_len,
        digest_count,
        preset_id,
        cursor,
        ui_mode,
    })
}

// ---------- Bank Header Operations ----------

#[allow(clippy::too_many_arguments)]
pub fn bank_init_header(
    bank: &mut [u8],
    role: BankRole,
    host_gen: u32,
    bank_gen: u32,
    preset_id: Option<PresetId>,
    policy: CollectorPolicy,
    total_slots: u16,
    active_fibers: u8,
    ui_mode: bool,
) -> Result<(), FixedError> {
    // Clear header & tail control pages (119..128) cleanly; frame/phys/logical/audit/prog slabs are written sequentially by count.
    bank[BANK_OFF_TAPE_PAGE..BANK_BYTES].fill(0);
    // Sentinel record 0 in phys and logical tables
    bank[BANK_OFF_PHYS_TABLE..BANK_OFF_PHYS_TABLE + BANK_PHYS_STRIDE].fill(0);
    bank[BANK_OFF_LOGICAL_TABLE..BANK_OFF_LOGICAL_TABLE + BANK_LOGICAL_STRIDE].fill(0);

    write_u32(bank, BHDR_OFF_MAGIC, BHDR_MAGIC)?;
    write_u32(bank, BHDR_OFF_VERSION, 2)?;
    write_u8(bank, BHDR_OFF_ROLE, role as u8)?;
    write_u8(bank, BHDR_OFF_VALID, 0)?;
    write_u32(
        bank,
        BHDR_OFF_PRESET_ID,
        preset_id.map_or(PRESET_ID_CUSTOM, |p| u32::from(p.to_u16())),
    )?;
    write_u32(bank, BHDR_OFF_BANK_GEN, bank_gen)?;
    write_u32(bank, BHDR_OFF_HOST_GEN, host_gen)?;
    write_u16(bank, BHDR_OFF_FRAME_COUNT, 0)?;
    write_u16(bank, BHDR_OFF_CURSOR, 0)?;
    write_u16(bank, BHDR_OFF_PHYS_COUNT, 0)?;
    write_u16(bank, BHDR_OFF_LOGICAL_COUNT, 0)?;
    write_u16(bank, BHDR_OFF_AUDIT_COUNT, 0)?;
    write_u16(bank, BHDR_OFF_ACTOR_LEN, 0)?;
    write_u16(bank, BHDR_OFF_PROG0_LEN, 0)?;
    write_u16(bank, BHDR_OFF_PROG1_LEN, 0)?;
    write_u16(bank, BHDR_OFF_UNLOCKED0, 0)?;
    write_u16(bank, BHDR_OFF_UNLOCKED1, 0)?;
    write_u32(bank, BHDR_OFF_POLICY_PACKED, pack_policy(policy))?;
    write_u16(bank, BHDR_OFF_TOTAL_SLOTS, total_slots)?;
    write_u8(bank, BHDR_OFF_ACTIVE_FIBERS, active_fibers)?;
    write_u8(bank, BHDR_OFF_UI_MODE, u8::from(ui_mode))?;
    Ok(())
}

pub fn bank_role(bank: &[u8]) -> BankRole {
    if read_u32(bank, BHDR_OFF_MAGIC) != BHDR_MAGIC {
        return BankRole::Free;
    }
    BankRole::from_u8(read_u8(bank, BHDR_OFF_ROLE))
}

pub fn bank_set_role(bank: &mut [u8], role: BankRole) -> Result<(), FixedError> {
    write_u8(bank, BHDR_OFF_ROLE, role as u8)
}

pub fn bank_is_valid(bank: &[u8]) -> bool {
    read_u32(bank, BHDR_OFF_MAGIC) == BHDR_MAGIC && read_u8(bank, BHDR_OFF_VALID) == 1
}

pub fn bank_set_valid(bank: &mut [u8], valid: bool) -> Result<(), FixedError> {
    write_u8(bank, BHDR_OFF_VALID, u8::from(valid))
}

pub fn bank_gen(bank: &[u8]) -> u32 {
    read_u32(bank, BHDR_OFF_BANK_GEN)
}

pub fn bank_frame_count(bank: &[u8]) -> usize {
    usize::from(read_u16(bank, BHDR_OFF_FRAME_COUNT))
}

pub fn bank_cursor(bank: &[u8]) -> usize {
    usize::from(read_u16(bank, BHDR_OFF_CURSOR))
}

pub fn bank_set_cursor(bank: &mut [u8], cursor: usize) -> Result<(), FixedError> {
    let fc = bank_frame_count(bank);
    let clamped = if fc == 0 { 0 } else { cursor.min(fc - 1) };
    write_u16(bank, BHDR_OFF_CURSOR, clamped as u16)
}

pub fn bank_preset_id(bank: &[u8]) -> Option<PresetId> {
    let raw = read_u32(bank, BHDR_OFF_PRESET_ID);
    if raw == PRESET_ID_CUSTOM {
        None
    } else {
        PresetId::from_u16(raw as u16)
    }
}

pub fn bank_policy(bank: &[u8]) -> CollectorPolicy {
    unpack_policy(read_u32(bank, BHDR_OFF_POLICY_PACKED))
}

pub fn bank_phys_count(bank: &[u8]) -> u16 {
    read_u16(bank, BHDR_OFF_PHYS_COUNT)
}

pub fn bank_logical_count(bank: &[u8]) -> u16 {
    read_u16(bank, BHDR_OFF_LOGICAL_COUNT)
}

pub fn bank_audit_count(bank: &[u8]) -> u16 {
    read_u16(bank, BHDR_OFF_AUDIT_COUNT)
}

pub fn bank_actor_len(bank: &[u8]) -> usize {
    usize::from(read_u16(bank, BHDR_OFF_ACTOR_LEN))
}

pub fn bank_prog_len(bank: &[u8], fiber: usize) -> usize {
    if fiber == 0 {
        usize::from(read_u16(bank, BHDR_OFF_PROG0_LEN))
    } else {
        usize::from(read_u16(bank, BHDR_OFF_PROG1_LEN))
    }
}

// ---------- Physical Identity Table (Pages 105..=112) ----------

pub fn bank_write_phys(bank: &mut [u8], phys_id: u16, rec: PhysRecord) -> Result<(), FixedError> {
    let idx = usize::from(phys_id);
    if idx == 0 || idx >= BANK_PHYS_CAPACITY {
        return Err(FixedError::exec("phys_id out of range"));
    }
    let off = BANK_OFF_PHYS_TABLE + idx * BANK_PHYS_STRIDE;
    write_u16(bank, off, rec.slot)?;
    write_u32(bank, off + 2, rec.epoch)?;
    write_u16(bank, off + 6, rec.logical_id)?;
    write_u16(bank, off + 8, rec.birth_step)?;
    write_u16(bank, off + 10, rec.retired_step)?;
    write_u16(bank, off + 12, rec.audit_index)?;
    write_u16(bank, off + 14, rec.first_fault_step)?;
    write_u16(bank, off + 16, rec.first_offending_src_ord)?;
    write_u16(bank, off + 18, rec.flags)?;
    write_u8(bank, off + 20, rec.first_bad_src_kind)?;
    write_u8(bank, off + 21, rec.first_bad_src_a)?;
    write_u8(bank, off + 22, rec.first_bad_src_b)?;
    write_u8(bank, off + 23, 0)?;
    write_u16(bank, off + 24, rec.first_bad_src_phys_id)?;
    write_u16(bank, off + 26, rec.first_seen_step)?;
    write_u32(bank, off + 28, 0)?;
    Ok(())
}

pub fn bank_read_phys(bank: &[u8], phys_id: u16) -> PhysRecord {
    let idx = usize::from(phys_id);
    if idx == 0 || idx >= BANK_PHYS_CAPACITY {
        return PhysRecord {
            slot: 0,
            epoch: 0,
            logical_id: 0,
            birth_step: STEP_SENTINEL_NONE,
            retired_step: STEP_SENTINEL_NONE,
            audit_index: AUDIT_SENTINEL_NONE,
            first_fault_step: STEP_SENTINEL_NONE,
            first_offending_src_ord: STEP_SENTINEL_NONE,
            flags: 0,
            first_bad_src_kind: 0,
            first_bad_src_a: 0,
            first_bad_src_b: 0,
            first_bad_src_phys_id: 0,
            first_seen_step: STEP_SENTINEL_NONE,
        };
    }
    let off = BANK_OFF_PHYS_TABLE + idx * BANK_PHYS_STRIDE;
    PhysRecord {
        slot: read_u16(bank, off),
        epoch: read_u32(bank, off + 2),
        logical_id: read_u16(bank, off + 6),
        birth_step: read_u16(bank, off + 8),
        retired_step: read_u16(bank, off + 10),
        audit_index: read_u16(bank, off + 12),
        first_fault_step: read_u16(bank, off + 14),
        first_offending_src_ord: read_u16(bank, off + 16),
        flags: read_u16(bank, off + 18),
        first_bad_src_kind: read_u8(bank, off + 20),
        first_bad_src_a: read_u8(bank, off + 21),
        first_bad_src_b: read_u8(bank, off + 22),
        first_bad_src_phys_id: read_u16(bank, off + 24),
        first_seen_step: read_u16(bank, off + 26),
    }
}

pub fn bank_decode_first_bad_src(bank: &[u8], rec: PhysRecord) -> Option<EdgeSrc> {
    match rec.first_bad_src_kind {
        1 => Some(EdgeSrc::Global(rec.first_bad_src_a)),
        2 => Some(EdgeSrc::FiberReg {
            fiber: rec.first_bad_src_a,
            reg: rec.first_bad_src_b,
        }),
        3 => {
            let holder = bank_read_phys(bank, rec.first_bad_src_phys_id);
            Some(EdgeSrc::HeapField {
                obj: holder.obj_ref(),
                field: rec.first_bad_src_a,
            })
        }
        _ => None,
    }
}

// ---------- Logical Object Table (Pages 113..=116, Per-Object First-Shade & Nepotism) ----------

pub fn bank_write_logical(
    bank: &mut [u8],
    logical_id: u16,
    rec: LogicalRecord,
) -> Result<(), FixedError> {
    let idx = usize::from(logical_id);
    if idx == 0 || idx >= BANK_LOGICAL_CAPACITY {
        return Err(FixedError::exec("logical_id out of range"));
    }
    let off = BANK_OFF_LOGICAL_TABLE + idx * BANK_LOGICAL_STRIDE;
    write_u32(bank, off, rec.alloc_seq)?;
    write_u16(bank, off + 4, rec.label_id)?;
    match rec.first_shade {
        None => {
            write_u8(bank, off + 6, 0)?;
            write_u8(bank, off + 7, 0)?;
            write_u16(bank, off + 8, STEP_SENTINEL_NONE)?;
            write_u16(bank, off + 10, 0)?;
            write_u32(bank, off + 12, 0)?;
            write_u32(bank, off + 16, 0)?;
            write_u16(bank, off + 20, 0)?;
        }
        Some(ShadeCause::RootScan { step }) => {
            write_u8(bank, off + 6, 1)?;
            write_u8(bank, off + 7, 0)?;
            write_u16(bank, off + 8, step as u16)?;
            write_u16(bank, off + 10, 0)?;
            write_u32(bank, off + 12, 0)?;
            write_u32(bank, off + 16, step)?;
            write_u16(bank, off + 20, rec.first_shade_cycle)?;
        }
        Some(ShadeCause::GraphTraverse {
            parent_alloc_seq,
            step,
        }) => {
            write_u8(bank, off + 6, 2)?;
            write_u8(bank, off + 7, 0)?;
            write_u16(bank, off + 8, step as u16)?;
            write_u16(bank, off + 10, 0)?;
            write_u32(bank, off + 12, parent_alloc_seq)?;
            write_u32(bank, off + 16, step)?;
            write_u16(bank, off + 20, rec.first_shade_cycle)?;
        }
        Some(ShadeCause::DijkstraHalf {
            fiber,
            op_idx,
            step,
        }) => {
            write_u8(bank, off + 6, 3)?;
            write_u8(bank, off + 7, fiber)?;
            write_u16(bank, off + 8, step as u16)?;
            write_u16(bank, off + 10, 0)?;
            write_u32(bank, off + 12, op_idx)?;
            write_u32(bank, off + 16, step)?;
            write_u16(bank, off + 20, rec.first_shade_cycle)?;
        }
        Some(ShadeCause::YuasaHalf {
            fiber,
            op_idx,
            step,
        }) => {
            write_u8(bank, off + 6, 4)?;
            write_u8(bank, off + 7, fiber)?;
            write_u16(bank, off + 8, step as u16)?;
            write_u16(bank, off + 10, 0)?;
            write_u32(bank, off + 12, op_idx)?;
            write_u32(bank, off + 16, step)?;
            write_u16(bank, off + 20, rec.first_shade_cycle)?;
        }
    }
    write_u16(bank, off + 22, rec.promotion_step)?;
    write_u16(bank, off + 24, rec.nepotism_start_step)?;
    write_u16(bank, off + 26, rec.nepotism_end_step)?;
    write_u16(bank, off + 28, rec.flags)?;
    write_u16(bank, off + 30, rec.birth_step)?;
    Ok(())
}

pub fn bank_read_logical(bank: &[u8], logical_id: u16) -> LogicalRecord {
    let idx = usize::from(logical_id);
    if idx == 0 || idx >= BANK_LOGICAL_CAPACITY {
        return LogicalRecord {
            alloc_seq: 0,
            label_id: 0,
            first_shade: None,
            first_shade_cycle: 0,
            promotion_step: STEP_SENTINEL_NONE,
            nepotism_start_step: STEP_SENTINEL_NONE,
            nepotism_end_step: STEP_SENTINEL_NONE,
            flags: 0,
            birth_step: STEP_SENTINEL_NONE,
        };
    }
    let off = BANK_OFF_LOGICAL_TABLE + idx * BANK_LOGICAL_STRIDE;
    let shade_kind = read_u8(bank, off + 6);
    let shade_fiber = read_u8(bank, off + 7);
    let shade_arg = read_u32(bank, off + 12);
    let shade_step = read_u32(bank, off + 16);
    let first_shade = match shade_kind {
        1 => Some(ShadeCause::RootScan { step: shade_step }),
        2 => Some(ShadeCause::GraphTraverse {
            parent_alloc_seq: shade_arg,
            step: shade_step,
        }),
        3 => Some(ShadeCause::DijkstraHalf {
            fiber: shade_fiber,
            op_idx: shade_arg,
            step: shade_step,
        }),
        4 => Some(ShadeCause::YuasaHalf {
            fiber: shade_fiber,
            op_idx: shade_arg,
            step: shade_step,
        }),
        _ => None,
    };
    LogicalRecord {
        alloc_seq: read_u32(bank, off),
        label_id: read_u16(bank, off + 4),
        first_shade,
        first_shade_cycle: read_u16(bank, off + 20),
        promotion_step: read_u16(bank, off + 22),
        nepotism_start_step: read_u16(bank, off + 24),
        nepotism_end_step: read_u16(bank, off + 26),
        flags: read_u16(bank, off + 28),
        birth_step: read_u16(bank, off + 30),
    }
}

/// Filters timed `first_shade` at the requested `cursor` step (no future leak).
pub fn logical_shade_at_step(rec: LogicalRecord, step: u16) -> Option<ShadeCause> {
    let cause = rec.first_shade?;
    let c_step = match cause {
        ShadeCause::RootScan { step: s }
        | ShadeCause::GraphTraverse { step: s, .. }
        | ShadeCause::DijkstraHalf { step: s, .. }
        | ShadeCause::YuasaHalf { step: s, .. } => s,
    };
    if c_step <= u32::from(step) {
        Some(cause)
    } else {
        None
    }
}

/// Filters timed nepotism visibility at `step` (`nepotism_start <= step < nepotism_end`).
pub fn logical_is_nepotism_at_step(rec: LogicalRecord, step: u16) -> bool {
    rec.nepotism_start_step != STEP_SENTINEL_NONE
        && rec.nepotism_start_step <= step
        && (rec.nepotism_end_step == STEP_SENTINEL_NONE || step < rec.nepotism_end_step)
}

// ---------- Retirement Audit Table (Pages 122..=125) ----------

pub fn bank_write_audit(bank: &mut [u8], idx: u16, rec: AuditRecord) -> Result<(), FixedError> {
    let i = usize::from(idx);
    if i >= BANK_AUDIT_CAPACITY {
        return Err(FixedError::exec("audit index out of range"));
    }
    let off = BANK_OFF_AUDIT_TABLE + i * BANK_AUDIT_STRIDE;
    write_u16(bank, off, rec.target_phys_id)?;
    write_u16(bank, off + 2, rec.promoted_phys_id)?;
    write_u32(bank, off + 4, rec.alloc_seq)?;
    write_u32(bank, off + 8, rec.step)?;
    write_u32(bank, off + 12, rec.cycle)?;
    write_u8(bank, off + 16, rec.tag)?;
    bank[off + 17..off + 24].fill(0);
    Ok(())
}

pub fn bank_read_audit(bank: &[u8], idx: u16) -> AuditRecord {
    let i = usize::from(idx);
    if i >= BANK_AUDIT_CAPACITY {
        return AuditRecord {
            target_phys_id: 0,
            promoted_phys_id: 0,
            alloc_seq: 0,
            step: 0,
            cycle: 0,
            tag: 0,
        };
    }
    let off = BANK_OFF_AUDIT_TABLE + i * BANK_AUDIT_STRIDE;
    AuditRecord {
        target_phys_id: read_u16(bank, off),
        promoted_phys_id: read_u16(bank, off + 2),
        alloc_seq: read_u32(bank, off + 4),
        step: read_u32(bank, off + 8),
        cycle: read_u32(bank, off + 12),
        tag: read_u8(bank, off + 16),
    }
}

// ---------- Sorted Dense Lookup Indexes (Page 120, Zero Hash Buckets!) ----------

fn cmp_phys_key(bank: &[u8], id_a: u16, id_b: u16) -> core::cmp::Ordering {
    let a = bank_read_phys(bank, id_a);
    let b = bank_read_phys(bank, id_b);
    (a.slot, a.epoch).cmp(&(b.slot, b.epoch))
}

fn cmp_logical_key(bank: &[u8], id_a: u16, id_b: u16) -> core::cmp::Ordering {
    let a = bank_read_logical(bank, id_a).alloc_seq;
    let b = bank_read_logical(bank, id_b).alloc_seq;
    a.cmp(&b)
}

/// Rebuilds sorted `BANK_OFF_PHYS_INDEX` and `BANK_OFF_LOGICAL_INDEX` using in-place iterative heapsort (O(N log N), zero recursion, zero allocation!).
pub fn bank_rebuild_sorted_indexes(bank: &mut [u8]) -> Result<(), FixedError> {
    let phys_n = usize::from(bank_phys_count(bank)).min(MAX_DISTINCT_REFS);
    for i in 0..phys_n {
        write_u32(bank, BANK_OFF_PHYS_INDEX + i * 4, (i + 1) as u32)?;
    }
    // Iterative heapsort on phys_index[0..phys_n]
    if phys_n > 1 {
        let mut start = phys_n / 2;
        while start > 0 {
            start -= 1;
            sift_down_phys(bank, start, phys_n)?;
        }
        let mut end = phys_n;
        while end > 1 {
            end -= 1;
            let a = read_u32(bank, BANK_OFF_PHYS_INDEX);
            let b = read_u32(bank, BANK_OFF_PHYS_INDEX + end * 4);
            write_u32(bank, BANK_OFF_PHYS_INDEX, b)?;
            write_u32(bank, BANK_OFF_PHYS_INDEX + end * 4, a)?;
            sift_down_phys(bank, 0, end)?;
        }
    }
    write_u8(bank, BHDR_OFF_PHYS_INDEX_SORTED, 1)?;

    let log_n = usize::from(bank_logical_count(bank)).min(MAX_LOGICAL_OBJECTS);
    for i in 0..log_n {
        write_u16(bank, BANK_OFF_LOGICAL_INDEX + i * 2, (i + 1) as u16)?;
    }
    if log_n > 1 {
        let mut start = log_n / 2;
        while start > 0 {
            start -= 1;
            sift_down_logical(bank, start, log_n)?;
        }
        let mut end = log_n;
        while end > 1 {
            end -= 1;
            let a = read_u16(bank, BANK_OFF_LOGICAL_INDEX);
            let b = read_u16(bank, BANK_OFF_LOGICAL_INDEX + end * 2);
            write_u16(bank, BANK_OFF_LOGICAL_INDEX, b)?;
            write_u16(bank, BANK_OFF_LOGICAL_INDEX + end * 2, a)?;
            sift_down_logical(bank, 0, end)?;
        }
    }
    write_u8(bank, BHDR_OFF_LOGICAL_INDEX_SORTED, 1)?;
    Ok(())
}

fn sift_down_phys(bank: &mut [u8], mut root: usize, end: usize) -> Result<(), FixedError> {
    loop {
        let left = root * 2 + 1;
        if left >= end {
            break;
        }
        let mut swap_idx = root;
        let id_swap = read_u32(bank, BANK_OFF_PHYS_INDEX + swap_idx * 4) as u16;
        let id_left = read_u32(bank, BANK_OFF_PHYS_INDEX + left * 4) as u16;
        if cmp_phys_key(bank, id_swap, id_left) == core::cmp::Ordering::Less {
            swap_idx = left;
        }
        let right = left + 1;
        if right < end {
            let id_swap2 = read_u32(bank, BANK_OFF_PHYS_INDEX + swap_idx * 4) as u16;
            let id_right = read_u32(bank, BANK_OFF_PHYS_INDEX + right * 4) as u16;
            if cmp_phys_key(bank, id_swap2, id_right) == core::cmp::Ordering::Less {
                swap_idx = right;
            }
        }
        if swap_idx == root {
            break;
        }
        let a = read_u32(bank, BANK_OFF_PHYS_INDEX + root * 4);
        let b = read_u32(bank, BANK_OFF_PHYS_INDEX + swap_idx * 4);
        write_u32(bank, BANK_OFF_PHYS_INDEX + root * 4, b)?;
        write_u32(bank, BANK_OFF_PHYS_INDEX + swap_idx * 4, a)?;
        root = swap_idx;
    }
    Ok(())
}

fn sift_down_logical(bank: &mut [u8], mut root: usize, end: usize) -> Result<(), FixedError> {
    loop {
        let left = root * 2 + 1;
        if left >= end {
            break;
        }
        let mut swap_idx = root;
        let id_swap = read_u16(bank, BANK_OFF_LOGICAL_INDEX + swap_idx * 2);
        let id_left = read_u16(bank, BANK_OFF_LOGICAL_INDEX + left * 2);
        if cmp_logical_key(bank, id_swap, id_left) == core::cmp::Ordering::Less {
            swap_idx = left;
        }
        let right = left + 1;
        if right < end {
            let id_swap2 = read_u16(bank, BANK_OFF_LOGICAL_INDEX + swap_idx * 2);
            let id_right = read_u16(bank, BANK_OFF_LOGICAL_INDEX + right * 2);
            if cmp_logical_key(bank, id_swap2, id_right) == core::cmp::Ordering::Less {
                swap_idx = right;
            }
        }
        if swap_idx == root {
            break;
        }
        let a = read_u16(bank, BANK_OFF_LOGICAL_INDEX + root * 2);
        let b = read_u16(bank, BANK_OFF_LOGICAL_INDEX + swap_idx * 2);
        write_u16(bank, BANK_OFF_LOGICAL_INDEX + root * 2, b)?;
        write_u16(bank, BANK_OFF_LOGICAL_INDEX + swap_idx * 2, a)?;
        root = swap_idx;
    }
    Ok(())
}

pub fn bank_lookup_phys_id(bank: &[u8], target: ObjRef) -> Option<u16> {
    let n = usize::from(bank_phys_count(bank)).min(MAX_DISTINCT_REFS);
    let mut lo = 0usize;
    let mut hi = n;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let pid = read_u32(bank, BANK_OFF_PHYS_INDEX + mid * 4) as u16;
        let rec = bank_read_phys(bank, pid);
        match (rec.slot, rec.epoch).cmp(&(target.slot, target.epoch)) {
            core::cmp::Ordering::Equal => return Some(pid),
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
        }
    }
    None
}

pub fn bank_lookup_logical_id(bank: &[u8], alloc_seq: u32) -> Option<u16> {
    let n = usize::from(bank_logical_count(bank)).min(MAX_LOGICAL_OBJECTS);
    let mut lo = 0usize;
    let mut hi = n;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let lid = read_u16(bank, BANK_OFF_LOGICAL_INDEX + mid * 2);
        let seq = bank_read_logical(bank, lid).alloc_seq;
        match seq.cmp(&alloc_seq) {
            core::cmp::Ordering::Equal => return Some(lid),
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
        }
    }
    None
}

// ---------- Frame Codec (1,664 B Exact + Extended Reserve Offsets) ----------

#[derive(Clone, Copy, Debug)]
pub struct DecodedFiberCtrl {
    pub pc: u32,
    pub prog_len: u32,
    pub unlocked_len: u32,
    pub wait_ops: u32,
    pub state: FiberState,
    pub barrier_scan_state: FiberScanState,
    pub root_color: RootColor,
    pub pending_parked_retry: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct DecodedFrameSlot {
    pub occupied: bool,
    pub own_phys_id: u16,
    pub field_phys_ids: [u16; NUM_OBJECT_FIELDS],
    pub color: TriColor,
    pub next_epoch: u32,
}

#[derive(Clone, Debug)]
pub struct DecodedFrame {
    pub slots: [DecodedFrameSlot; MAX_SLOTS],
    pub global_ids: [u16; NUM_GLOBALS],
    pub fiber_reg_ids: [[u16; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
    pub worklist_ids: [u16; MAX_WORKLIST],
    pub worklist_len: u8,
    pub cards: [CardState; MAX_CARDS],
    pub num_cards: u8,
    pub step_index: u32,
    pub cycle_index: u32,
    pub next_alloc_seq: u32,
    pub total_slots: u16,
    pub phase: CollectorPhase,
    pub active_fibers: u8,
    pub safepoint_requested: Option<SafepointTarget>,
    pub global_root_color: RootColor,
    pub generational: Option<GenerationalConfig>,
    pub minor_scavenge_deferred: bool,
    pub halted_scavenge: bool,
    pub pre_sweep_occupied_count: u16,
    pub policy: CollectorPolicy,
    pub fibers: [DecodedFiberCtrl; MAX_FIBERS_CAPACITY],
    pub counters: ModeledCounters,
    pub executed_op: ExecutedOp,
    pub fiber_fault: Option<VmFault>,
    pub warning: Option<CollectorWarning>,
    pub pre_sweep_live_hit: Option<ObjRef>,
    pub digest: [u8; 32],
    pub masks: [u64; 10],
    pub retained_phys_ids: [u16; MAX_SLOTS],
    // Explicit reserve fields:
    pub transition_flags: u32,
    pub retained_count: u16,
    pub floating_count: u16,
    pub precision_count: u16,
    pub newly_classified_count: u16,
    pub cycle_end_cycle: u32,
    pub cycle_end_pre_sweep_occ: u16,
    pub cycle_mutator_ops: u32,
}

pub fn bank_frame_slice(bank: &[u8], step: usize) -> Option<&[u8]> {
    let fc = bank_frame_count(bank).min(MAX_FRAMES);
    if step >= fc {
        return None;
    }
    let off = BANK_OFF_FRAMES + step * FRAME_BYTES;
    bank.get(off..off + FRAME_BYTES)
}

pub fn bank_frame_slice_mut(bank: &mut [u8], step: usize) -> Option<&mut [u8]> {
    if step >= MAX_FRAMES {
        return None;
    }
    let off = BANK_OFF_FRAMES + step * FRAME_BYTES;
    bank.get_mut(off..off + FRAME_BYTES)
}

fn encode_vm_fault_24(f: &mut [u8], off: usize, fault: Option<VmFault>) -> Result<(), FixedError> {
    f[off..off + 24].fill(0);
    if let Some(vf) = fault {
        match vf {
            VmFault::UseAfterFree(r) => {
                write_u8(f, off, 1)?;
                write_u16(f, off + 4, r.slot)?;
                write_u32(f, off + 8, r.epoch)?;
            }
            VmFault::OutOfMemory => {
                write_u8(f, off, 2)?;
            }
            VmFault::OldGenPromotionExhausted { needed, available } => {
                write_u8(f, off, 3)?;
                write_u16(f, off + 4, needed)?;
                write_u16(f, off + 6, available)?;
            }
            VmFault::InvalidRegisterRef { fiber, reg } => {
                write_u8(f, off, 4)?;
                write_u8(f, off + 1, fiber)?;
                write_u8(f, off + 2, reg)?;
            }
        }
    }
    Ok(())
}

fn decode_vm_fault_24(f: &[u8], off: usize) -> Option<VmFault> {
    match read_u8(f, off) {
        1 => Some(VmFault::UseAfterFree(ObjRef {
            slot: read_u16(f, off + 4),
            epoch: read_u32(f, off + 8),
        })),
        2 => Some(VmFault::OutOfMemory),
        3 => Some(VmFault::OldGenPromotionExhausted {
            needed: read_u16(f, off + 4),
            available: read_u16(f, off + 6),
        }),
        4 => Some(VmFault::InvalidRegisterRef {
            fiber: read_u8(f, off + 1),
            reg: read_u8(f, off + 2),
        }),
        _ => None,
    }
}

fn encode_executed_op_64(f: &mut [u8], off: usize, op: ExecutedOp) -> Result<(), FixedError> {
    f[off..off + 64].fill(0);
    match op {
        ExecutedOp::Initial => {
            write_u8(f, off, 0)?;
        }
        ExecutedOp::Mutator {
            fiber,
            op_idx,
            op: mop,
            parked_without_advancing,
        } => {
            write_u8(f, off, 1)?;
            write_u8(f, off + 2, fiber)?;
            write_u8(f, off + 3, u8::from(parked_without_advancing))?;
            write_u32(f, off + 4, op_idx)?;
            encode_mutator_op_16(f, off + 8, mop)?;
        }
        ExecutedOp::Collector(cop) => {
            write_u8(f, off, 2)?;
            match cop {
                CollectorOp::RequestSafepoint(SafepointTarget::AllFibers(r)) => {
                    write_u8(f, off + 1, 0)?;
                    write_u8(f, off + 8, 1)?;
                    write_u8(f, off + 9, reason_to_u8(r))?;
                }
                CollectorOp::RequestSafepoint(SafepointTarget::Fiber(fb)) => {
                    write_u8(f, off + 1, 0)?;
                    write_u8(f, off + 8, 2)?;
                    write_u8(f, off + 9, fb)?;
                }
                CollectorOp::ScanGlobalsStw => write_u8(f, off + 1, 1)?,
                CollectorOp::ScanAllStacksStw => write_u8(f, off + 1, 2)?,
                CollectorOp::ScanFiber { fiber } => {
                    write_u8(f, off + 1, 3)?;
                    write_u8(f, off + 2, fiber)?;
                }
                CollectorOp::PopMarkGray { popped } => {
                    write_u8(f, off + 1, 4)?;
                    write_u16(f, off + 12, popped.slot)?;
                    write_u32(f, off + 16, popped.epoch)?;
                }
                CollectorOp::RescanFiberStw { fiber } => {
                    write_u8(f, off + 1, 5)?;
                    write_u8(f, off + 2, fiber)?;
                }
                CollectorOp::MarkTermDrainPop { popped } => {
                    write_u8(f, off + 1, 6)?;
                    write_u16(f, off + 12, popped.slot)?;
                    write_u32(f, off + 16, popped.epoch)?;
                }
                CollectorOp::MarkTermAbortStw => write_u8(f, off + 1, 7)?,
                CollectorOp::MarkTermFinishStw => write_u8(f, off + 1, 8)?,
                CollectorOp::SweepSlot { slot } => {
                    write_u8(f, off + 1, 9)?;
                    write_u16(f, off + 12, slot)?;
                }
                CollectorOp::MinorScavenge {
                    promoted_count,
                    slots_scanned,
                } => {
                    write_u8(f, off + 1, 10)?;
                    write_u16(f, off + 12, promoted_count)?;
                    write_u16(f, off + 14, slots_scanned)?;
                }
            }
        }
    }
    Ok(())
}

fn decode_executed_op_64(f: &[u8], off: usize) -> ExecutedOp {
    match read_u8(f, off) {
        1 => {
            let fiber = read_u8(f, off + 2);
            let parked = read_u8(f, off + 3) != 0;
            let op_idx = read_u32(f, off + 4);
            let mop =
                decode_mutator_op_16(f, off + 8).unwrap_or(LegalMutatorOp::ComputeStep { fiber });
            ExecutedOp::Mutator {
                fiber,
                op_idx,
                op: mop,
                parked_without_advancing: parked,
            }
        }
        2 => {
            let cop = match read_u8(f, off + 1) {
                0 => {
                    if read_u8(f, off + 8) == 2 {
                        CollectorOp::RequestSafepoint(SafepointTarget::Fiber(read_u8(f, off + 9)))
                    } else {
                        CollectorOp::RequestSafepoint(SafepointTarget::AllFibers(reason_from_u8(
                            read_u8(f, off + 9),
                        )))
                    }
                }
                1 => CollectorOp::ScanGlobalsStw,
                2 => CollectorOp::ScanAllStacksStw,
                3 => CollectorOp::ScanFiber {
                    fiber: read_u8(f, off + 2),
                },
                4 => CollectorOp::PopMarkGray {
                    popped: ObjRef {
                        slot: read_u16(f, off + 12),
                        epoch: read_u32(f, off + 16),
                    },
                },
                5 => CollectorOp::RescanFiberStw {
                    fiber: read_u8(f, off + 2),
                },
                6 => CollectorOp::MarkTermDrainPop {
                    popped: ObjRef {
                        slot: read_u16(f, off + 12),
                        epoch: read_u32(f, off + 16),
                    },
                },
                7 => CollectorOp::MarkTermAbortStw,
                8 => CollectorOp::MarkTermFinishStw,
                9 => CollectorOp::SweepSlot {
                    slot: read_u16(f, off + 12),
                },
                10 => CollectorOp::MinorScavenge {
                    promoted_count: read_u16(f, off + 12),
                    slots_scanned: read_u16(f, off + 14),
                },
                _ => CollectorOp::MarkTermFinishStw,
            };
            ExecutedOp::Collector(cop)
        }
        _ => ExecutedOp::Initial,
    }
}

pub fn bank_write_frame(bank: &mut [u8], step: usize, df: &DecodedFrame) -> Result<(), FixedError> {
    let f = bank_frame_slice_mut(bank, step)
        .ok_or_else(|| FixedError::bounds("frame step exceeds MAX_FRAMES"))?;
    f.fill(0);

    // 0..768: 64 × 12 B slots
    for i in 0..MAX_SLOTS {
        let base = FRAME_OFF_SLOTS + i * FRAME_SLOT_STRIDE;
        let sl = df.slots[i];
        if sl.occupied {
            write_u16(f, base, sl.own_phys_id)?;
            for k in 0..NUM_OBJECT_FIELDS {
                write_u16(f, base + 2 + k * 2, sl.field_phys_ids[k])?;
            }
            write_u8(f, base + 10, 0x80 | (sl.color as u8))?;
            write_u8(f, base + 11, 0)?;
        } else {
            write_u32(f, base, sl.next_epoch)?;
            write_u8(f, base + 10, 0)?;
        }
    }

    // 768..800: 16 root IDs
    for g in 0..NUM_GLOBALS {
        write_u16(f, FRAME_OFF_ROOTS + g * 2, df.global_ids[g])?;
    }
    for fi in 0..MAX_FIBERS_CAPACITY {
        for r in 0..NUM_FIBER_REGS {
            write_u16(
                f,
                FRAME_OFF_ROOTS + (NUM_GLOBALS + fi * NUM_FIBER_REGS + r) * 2,
                df.fiber_reg_ids[fi][r],
            )?;
        }
    }

    // 800..928: worklist IDs
    let wl_len = usize::from(df.worklist_len).min(MAX_WORKLIST);
    for i in 0..wl_len {
        write_u16(f, FRAME_OFF_WORKLIST + i * 2, df.worklist_ids[i])?;
    }

    // 928..944: cards
    let nc = usize::from(df.num_cards).min(MAX_CARDS);
    for i in 0..nc {
        write_u8(f, FRAME_OFF_CARDS + i, df.cards[i] as u8)?;
    }

    // 944..976: global control
    let (phase_tag, sweep_cursor) = phase_to_tag_cursor(df.phase);
    write_u32(f, FRAME_OFF_CTRL_GLOBAL, df.step_index)?;
    write_u32(f, FRAME_OFF_CTRL_GLOBAL + 4, df.cycle_index)?;
    write_u32(f, FRAME_OFF_CTRL_GLOBAL + 8, df.next_alloc_seq)?;
    write_u16(f, FRAME_OFF_CTRL_GLOBAL + 12, df.total_slots)?;
    write_u16(f, FRAME_OFF_CTRL_GLOBAL + 14, sweep_cursor)?;
    let (nursery_slots, gen_flags) = match df.generational {
        None => (
            0u16,
            (u8::from(df.minor_scavenge_deferred) << 2) | (u8::from(df.halted_scavenge) << 3),
        ),
        Some(gc) => (
            gc.nursery_slots,
            1u8 | (u8::from(gc.card_barrier_enabled) << 1)
                | (u8::from(df.minor_scavenge_deferred) << 2)
                | (u8::from(df.halted_scavenge) << 3)
                | ((gc.card_shift & 0x03) << 4)
                | ((gc.promotion_age & 0x03) << 6),
        ),
    };
    write_u16(f, FRAME_OFF_CTRL_GLOBAL + 16, nursery_slots)?;
    write_u8(f, FRAME_OFF_CTRL_GLOBAL + 18, phase_tag)?;
    write_u8(f, FRAME_OFF_CTRL_GLOBAL + 19, df.active_fibers)?;
    let (sp_k, sp_a) = match df.safepoint_requested {
        None => (0u8, 0u8),
        Some(SafepointTarget::AllFibers(r)) => (1, reason_to_u8(r)),
        Some(SafepointTarget::Fiber(fb)) => (2, fb),
    };
    write_u8(f, FRAME_OFF_CTRL_GLOBAL + 20, sp_k)?;
    write_u8(f, FRAME_OFF_CTRL_GLOBAL + 21, sp_a)?;
    write_u8(
        f,
        FRAME_OFF_CTRL_GLOBAL + 22,
        match df.global_root_color {
            RootColor::GrayRoot => 0,
            RootColor::BlackRoot => 1,
        },
    )?;
    write_u8(f, FRAME_OFF_CTRL_GLOBAL + 23, df.worklist_len)?;
    write_u8(f, FRAME_OFF_CTRL_GLOBAL + 24, gen_flags)?;
    write_u8(f, FRAME_OFF_CTRL_GLOBAL + 25, df.num_cards)?;
    write_u16(f, FRAME_OFF_CTRL_GLOBAL + 26, df.pre_sweep_occupied_count)?;
    write_u32(f, FRAME_OFF_CTRL_GLOBAL + 28, pack_policy(df.policy))?;

    // 976..1040: two 32 B fiber controls
    for fi in 0..MAX_FIBERS_CAPACITY {
        let base = if fi == 0 {
            FRAME_OFF_CTRL_FIBER0
        } else {
            FRAME_OFF_CTRL_FIBER1
        };
        let fc = df.fibers[fi];
        write_u32(f, base, fc.pc)?;
        write_u32(f, base + 4, fc.prog_len)?;
        write_u32(f, base + 8, fc.unlocked_len)?;
        write_u32(f, base + 12, fc.wait_ops)?;
        match fc.state {
            FiberState::Running => write_u8(f, base + 16, 0)?,
            FiberState::Parked { reason } => {
                write_u8(f, base + 16, 1)?;
                write_u8(f, base + 17, reason_to_u8(reason))?;
            }
            FiberState::Idle => write_u8(f, base + 16, 2)?,
            FiberState::Faulted(vf) => {
                write_u8(f, base + 16, 3)?;
                match vf {
                    VmFault::UseAfterFree(r) => {
                        write_u8(f, base + 17, 0)?;
                        write_u16(f, base + 24, r.slot)?;
                        write_u32(f, base + 28, r.epoch)?;
                    }
                    VmFault::OutOfMemory => write_u8(f, base + 17, 1)?,
                    VmFault::InvalidRegisterRef { fiber, reg } => {
                        write_u8(f, base + 17, 2)?;
                        write_u8(f, base + 21, fiber)?;
                        write_u8(f, base + 22, reg)?;
                    }
                    VmFault::OldGenPromotionExhausted { needed, available } => {
                        write_u8(f, base + 17, 3)?;
                        write_u16(f, base + 24, needed)?;
                        write_u16(f, base + 26, available)?;
                    }
                }
            }
        }
        write_u8(
            f,
            base + 18,
            match fc.barrier_scan_state {
                FiberScanState::Unscanned => 0,
                FiberScanState::ScannedOnce => 1,
            },
        )?;
        write_u8(
            f,
            base + 19,
            match fc.root_color {
                RootColor::GrayRoot => 0,
                RootColor::BlackRoot => 1,
            },
        )?;
        write_u8(f, base + 20, u8::from(fc.pending_parked_retry))?;
    }

    // 1040..1168: 32 × u32 counters
    let c = &df.counters;
    let c_arr: [u32; 32] = [
        c.mutator_ops[0],
        c.mutator_ops[1],
        c.parked_steps[0],
        c.parked_steps[1],
        c.active_steps[0],
        c.active_steps[1],
        c.mutator_heap_global_stores,
        c.tricolor_barrier_checks,
        c.tricolor_barrier_shades,
        c.poll_safepoint_ops,
        c.safepoint_requests,
        c.stw_collector_ops,
        c.current_cycle_stw_ops,
        c.last_completed_cycle_stw_ops,
        c.mark_term_stw_ops,
        c.mark_term_aborts,
        c.current_contiguous_stw_ops,
        c.max_contiguous_stw_ops,
        c.collector_concurrent_ops,
        c.collector_mark_pops,
        c.ttsp_last_fiber_mutator_ops,
        c.max_ttsp_mutator_ops,
        c.safepoint_warnings,
        c.mutator_oldgen_field_stores,
        c.card_barrier_writes,
        c.cards_dirtied_transitions,
        c.minor_scavenges,
        c.total_promoted_objects,
        u32::from(c.last_scavenge_promoted_count),
        c.old_slots_scanned_in_dirty_cards,
        c.dirty_card_slots_with_young_ref,
        u32::from(c.total_old_gen_slots),
    ];
    for (i, &val) in c_arr.iter().enumerate() {
        write_u32(f, FRAME_OFF_COUNTERS + i * 4, val)?;
    }

    // 1168..1232: executed_op (64 B)
    encode_executed_op_64(f, FRAME_OFF_EXECUTED_OP, df.executed_op)?;

    // 1232..1296: exec_fault (24 B) + warning (16 B) + sweep_hit (24 B)
    encode_vm_fault_24(f, FRAME_OFF_EXEC_FAULT, df.fiber_fault)?;
    if let Some(CollectorWarning::SafepointStarvation { fiber, wait_ops }) = df.warning {
        write_u8(f, FRAME_OFF_WARNING, 1)?;
        write_u8(f, FRAME_OFF_WARNING + 1, fiber)?;
        write_u32(f, FRAME_OFF_WARNING + 4, wait_ops)?;
    }
    if let Some(hit) = df.pre_sweep_live_hit {
        write_u8(f, FRAME_OFF_SWEEP_HIT, 1)?;
        write_u16(f, FRAME_OFF_SWEEP_HIT + 4, hit.slot)?;
        write_u32(f, FRAME_OFF_SWEEP_HIT + 8, hit.epoch)?;
    }

    // 1296..1328: 32 B binary BLAKE3-256 digest
    f[FRAME_OFF_DIGEST..FRAME_OFF_DIGEST + 32].copy_from_slice(&df.digest);

    // 1328..1408: 10 × u64 masks
    for i in 0..10 {
        write_u64(f, FRAME_OFF_MASKS + i * 8, df.masks[i])?;
    }

    // 1408..1536: 64 × u16 retained phys IDs
    let rc = usize::from(df.retained_count).min(MAX_SLOTS);
    for i in 0..rc {
        write_u16(f, FRAME_OFF_RETAINED_IDS + i * 2, df.retained_phys_ids[i])?;
    }

    // 1536..1664: explicit reserve offsets
    write_u32(f, FRAME_OFF_TRANSITION_FLAGS, df.transition_flags)?;
    write_u16(f, FRAME_OFF_RETAINED_COUNT, df.retained_count)?;
    write_u16(f, FRAME_OFF_FLOATING_COUNT, df.floating_count)?;
    write_u16(f, FRAME_OFF_PRECISION_COUNT, df.precision_count)?;
    write_u16(
        f,
        FRAME_OFF_NEWLY_CLASSIFIED_COUNT,
        df.newly_classified_count,
    )?;
    write_u32(f, FRAME_OFF_CYCLE_END_CYCLE, df.cycle_end_cycle)?;
    write_u16(
        f,
        FRAME_OFF_CYCLE_END_PRE_SWEEP_OCC,
        df.cycle_end_pre_sweep_occ,
    )?;
    write_u32(f, FRAME_OFF_CYCLE_MUTATOR_OPS, df.cycle_mutator_ops)?;

    // Frame directory entry in page 120
    write_u32(
        bank,
        BANK_OFF_FRAME_DIR + step * 4,
        (step * FRAME_BYTES) as u32,
    )?;
    Ok(())
}

pub fn bank_read_frame(bank: &[u8], step: usize) -> Result<DecodedFrame, FixedError> {
    let f = bank_frame_slice(bank, step)
        .ok_or_else(|| FixedError::bounds("frame step out of range"))?;

    let mut slots = [DecodedFrameSlot {
        occupied: false,
        own_phys_id: 0,
        field_phys_ids: [0; NUM_OBJECT_FIELDS],
        color: TriColor::White,
        next_epoch: 1,
    }; MAX_SLOTS];
    for (i, slot_out) in slots.iter_mut().enumerate() {
        let base = FRAME_OFF_SLOTS + i * FRAME_SLOT_STRIDE;
        let tc = read_u8(f, base + 10);
        if (tc & 0x80) != 0 {
            let color = match tc & 0x03 {
                1 => TriColor::Gray,
                2 => TriColor::Black,
                _ => TriColor::White,
            };
            *slot_out = DecodedFrameSlot {
                occupied: true,
                own_phys_id: read_u16(f, base),
                field_phys_ids: [
                    read_u16(f, base + 2),
                    read_u16(f, base + 4),
                    read_u16(f, base + 6),
                    read_u16(f, base + 8),
                ],
                color,
                next_epoch: 0,
            };
        } else {
            slot_out.next_epoch = read_u32(f, base);
        }
    }

    let mut global_ids = [0u16; NUM_GLOBALS];
    for (g, g_out) in global_ids.iter_mut().enumerate() {
        *g_out = read_u16(f, FRAME_OFF_ROOTS + g * 2);
    }
    let mut fiber_reg_ids = [[0u16; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
    for (fi, regs_out) in fiber_reg_ids.iter_mut().enumerate() {
        for (r, r_out) in regs_out.iter_mut().enumerate() {
            *r_out = read_u16(
                f,
                FRAME_OFF_ROOTS + (NUM_GLOBALS + fi * NUM_FIBER_REGS + r) * 2,
            );
        }
    }

    let worklist_len = read_u8(f, FRAME_OFF_CTRL_GLOBAL + 23);
    let mut worklist_ids = [0u16; MAX_WORKLIST];
    for (i, wl_out) in worklist_ids
        .iter_mut()
        .enumerate()
        .take(usize::from(worklist_len).min(MAX_WORKLIST))
    {
        *wl_out = read_u16(f, FRAME_OFF_WORKLIST + i * 2);
    }

    let num_cards = read_u8(f, FRAME_OFF_CTRL_GLOBAL + 25);
    let mut cards = [CardState::Clean; MAX_CARDS];
    for (i, c_out) in cards
        .iter_mut()
        .enumerate()
        .take(usize::from(num_cards).min(MAX_CARDS))
    {
        *c_out = if read_u8(f, FRAME_OFF_CARDS + i) == 1 {
            CardState::Dirty
        } else {
            CardState::Clean
        };
    }

    let step_index = read_u32(f, FRAME_OFF_CTRL_GLOBAL);
    let cycle_index = read_u32(f, FRAME_OFF_CTRL_GLOBAL + 4);
    let next_alloc_seq = read_u32(f, FRAME_OFF_CTRL_GLOBAL + 8);
    let total_slots = read_u16(f, FRAME_OFF_CTRL_GLOBAL + 12);
    let sweep_cursor = read_u16(f, FRAME_OFF_CTRL_GLOBAL + 14);
    let nursery_slots = read_u16(f, FRAME_OFF_CTRL_GLOBAL + 16);
    let phase = phase_from_tag_cursor(read_u8(f, FRAME_OFF_CTRL_GLOBAL + 18), sweep_cursor);
    let active_fibers = read_u8(f, FRAME_OFF_CTRL_GLOBAL + 19);
    let safepoint_requested = match read_u8(f, FRAME_OFF_CTRL_GLOBAL + 20) {
        1 => Some(SafepointTarget::AllFibers(reason_from_u8(read_u8(
            f,
            FRAME_OFF_CTRL_GLOBAL + 21,
        )))),
        2 => Some(SafepointTarget::Fiber(read_u8(
            f,
            FRAME_OFF_CTRL_GLOBAL + 21,
        ))),
        _ => None,
    };
    let global_root_color = if read_u8(f, FRAME_OFF_CTRL_GLOBAL + 22) == 1 {
        RootColor::BlackRoot
    } else {
        RootColor::GrayRoot
    };
    let gen_flags = read_u8(f, FRAME_OFF_CTRL_GLOBAL + 24);
    let generational = if (gen_flags & 1) != 0 {
        Some(GenerationalConfig {
            nursery_slots,
            card_shift: (gen_flags >> 4) & 0x03,
            promotion_age: (gen_flags >> 6) & 0x03,
            card_barrier_enabled: (gen_flags & (1 << 1)) != 0,
        })
    } else {
        None
    };
    let minor_scavenge_deferred = (gen_flags & (1 << 2)) != 0;
    let halted_scavenge = (gen_flags & (1 << 3)) != 0;
    let pre_sweep_occupied_count = read_u16(f, FRAME_OFF_CTRL_GLOBAL + 26);
    let policy = unpack_policy(read_u32(f, FRAME_OFF_CTRL_GLOBAL + 28));

    let decode_fiber = |base: usize| -> DecodedFiberCtrl {
        let state = match read_u8(f, base + 16) {
            1 => FiberState::Parked {
                reason: reason_from_u8(read_u8(f, base + 17)),
            },
            2 => FiberState::Idle,
            3 => {
                let vf = match read_u8(f, base + 17) {
                    0 => VmFault::UseAfterFree(ObjRef {
                        slot: read_u16(f, base + 24),
                        epoch: read_u32(f, base + 28),
                    }),
                    1 => VmFault::OutOfMemory,
                    2 => VmFault::InvalidRegisterRef {
                        fiber: read_u8(f, base + 21),
                        reg: read_u8(f, base + 22),
                    },
                    _ => VmFault::OldGenPromotionExhausted {
                        needed: read_u16(f, base + 24),
                        available: read_u16(f, base + 26),
                    },
                };
                FiberState::Faulted(vf)
            }
            _ => FiberState::Running,
        };
        DecodedFiberCtrl {
            pc: read_u32(f, base),
            prog_len: read_u32(f, base + 4),
            unlocked_len: read_u32(f, base + 8),
            wait_ops: read_u32(f, base + 12),
            state,
            barrier_scan_state: if read_u8(f, base + 18) == 1 {
                FiberScanState::ScannedOnce
            } else {
                FiberScanState::Unscanned
            },
            root_color: if read_u8(f, base + 19) == 1 {
                RootColor::BlackRoot
            } else {
                RootColor::GrayRoot
            },
            pending_parked_retry: read_u8(f, base + 20) != 0,
        }
    };
    let fibers = [
        decode_fiber(FRAME_OFF_CTRL_FIBER0),
        decode_fiber(FRAME_OFF_CTRL_FIBER1),
    ];

    let cr = |idx: usize| read_u32(f, FRAME_OFF_COUNTERS + idx * 4);
    let counters = ModeledCounters {
        mutator_ops: [cr(0), cr(1)],
        parked_steps: [cr(2), cr(3)],
        active_steps: [cr(4), cr(5)],
        mutator_heap_global_stores: cr(6),
        tricolor_barrier_checks: cr(7),
        tricolor_barrier_shades: cr(8),
        poll_safepoint_ops: cr(9),
        safepoint_requests: cr(10),
        stw_collector_ops: cr(11),
        current_cycle_stw_ops: cr(12),
        last_completed_cycle_stw_ops: cr(13),
        mark_term_stw_ops: cr(14),
        mark_term_aborts: cr(15),
        current_contiguous_stw_ops: cr(16),
        max_contiguous_stw_ops: cr(17),
        collector_concurrent_ops: cr(18),
        collector_mark_pops: cr(19),
        ttsp_last_fiber_mutator_ops: cr(20),
        max_ttsp_mutator_ops: cr(21),
        safepoint_warnings: cr(22),
        mutator_oldgen_field_stores: cr(23),
        card_barrier_writes: cr(24),
        cards_dirtied_transitions: cr(25),
        minor_scavenges: cr(26),
        total_promoted_objects: cr(27),
        last_scavenge_promoted_count: cr(28) as u16,
        old_slots_scanned_in_dirty_cards: cr(29),
        dirty_card_slots_with_young_ref: cr(30),
        total_old_gen_slots: cr(31) as u16,
    };

    let executed_op = decode_executed_op_64(f, FRAME_OFF_EXECUTED_OP);
    let fiber_fault = decode_vm_fault_24(f, FRAME_OFF_EXEC_FAULT);
    let warning = if read_u8(f, FRAME_OFF_WARNING) == 1 {
        Some(CollectorWarning::SafepointStarvation {
            fiber: read_u8(f, FRAME_OFF_WARNING + 1),
            wait_ops: read_u32(f, FRAME_OFF_WARNING + 4),
        })
    } else {
        None
    };
    let pre_sweep_live_hit = if read_u8(f, FRAME_OFF_SWEEP_HIT) == 1 {
        Some(ObjRef {
            slot: read_u16(f, FRAME_OFF_SWEEP_HIT + 4),
            epoch: read_u32(f, FRAME_OFF_SWEEP_HIT + 8),
        })
    } else {
        None
    };

    let mut digest = [0u8; 32];
    digest.copy_from_slice(&f[FRAME_OFF_DIGEST..FRAME_OFF_DIGEST + 32]);

    let mut masks = [0u64; 10];
    for (i, m_out) in masks.iter_mut().enumerate() {
        *m_out = read_u64(f, FRAME_OFF_MASKS + i * 8);
    }

    let retained_count = read_u16(f, FRAME_OFF_RETAINED_COUNT);
    let mut retained_phys_ids = [0u16; MAX_SLOTS];
    for (i, r_out) in retained_phys_ids
        .iter_mut()
        .enumerate()
        .take(usize::from(retained_count).min(MAX_SLOTS))
    {
        *r_out = read_u16(f, FRAME_OFF_RETAINED_IDS + i * 2);
    }

    Ok(DecodedFrame {
        slots,
        global_ids,
        fiber_reg_ids,
        worklist_ids,
        worklist_len,
        cards,
        num_cards,
        step_index,
        cycle_index,
        next_alloc_seq,
        total_slots,
        phase,
        active_fibers,
        safepoint_requested,
        global_root_color,
        generational,
        minor_scavenge_deferred,
        halted_scavenge,
        pre_sweep_occupied_count,
        policy,
        fibers,
        counters,
        executed_op,
        fiber_fault,
        warning,
        pre_sweep_live_hit,
        digest,
        masks,
        retained_phys_ids,
        transition_flags: read_u32(f, FRAME_OFF_TRANSITION_FLAGS),
        retained_count,
        floating_count: read_u16(f, FRAME_OFF_FLOATING_COUNT),
        precision_count: read_u16(f, FRAME_OFF_PRECISION_COUNT),
        newly_classified_count: read_u16(f, FRAME_OFF_NEWLY_CLASSIFIED_COUNT),
        cycle_end_cycle: read_u32(f, FRAME_OFF_CYCLE_END_CYCLE),
        cycle_end_pre_sweep_occ: read_u16(f, FRAME_OFF_CYCLE_END_PRE_SWEEP_OCC),
        cycle_mutator_ops: read_u32(f, FRAME_OFF_CYCLE_MUTATOR_OPS),
    })
}

pub fn bank_read_frame_digest(bank: &[u8], step: usize) -> Option<[u8; 32]> {
    let f = bank_frame_slice(bank, step)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&f[FRAME_OFF_DIGEST..FRAME_OFF_DIGEST + 32]);
    Some(out)
}

// ---------- Page 121 Cached Counterfactual Badges & Summaries ----------

#[derive(Clone, Copy, Debug)]
pub struct CachedAltSummary {
    pub alt_policy: CollectorPolicy,
    pub delta_count: u16,
    pub alt_safety_fault_count: u32,
    pub alt_precision_fault_count: u32,
    pub first_divergence: Option<FirstDivergence>,
    pub alt_final_digest: [u8; 32],
}

pub fn bank_write_cached_badges(
    bank: &mut [u8],
    alt_idx: usize,
    summary: &CachedAltSummary,
    deltas: &[ObjectSurvivalDelta],
) -> Result<(), FixedError> {
    if alt_idx >= MAX_BADGE_ALTS {
        return Err(FixedError::exec("badge alt_idx >= 3"));
    }
    let sum_off = BANK_OFF_BADGE_SUMMARIES + alt_idx * 1_024;
    bank[sum_off..sum_off + 1_024].fill(0);
    let d_cnt = deltas.len().min(MAX_DELTAS_PER_ALT);
    write_u32(bank, sum_off, pack_policy(summary.alt_policy))?;
    write_u16(bank, sum_off + 4, d_cnt as u16)?;
    write_u32(bank, sum_off + 8, summary.alt_safety_fault_count)?;
    write_u32(bank, sum_off + 12, summary.alt_precision_fault_count)?;
    match summary.first_divergence {
        None => write_u8(bank, sum_off + 16, 0)?,
        Some(FirstDivergence::MutatorFaultHalt { fiber, op_idx }) => {
            write_u8(bank, sum_off + 16, 1)?;
            write_u8(bank, sum_off + 17, fiber)?;
            write_u32(bank, sum_off + 20, op_idx)?;
        }
        Some(FirstDivergence::OutOfMemoryHalt { fiber, op_idx }) => {
            write_u8(bank, sum_off + 16, 2)?;
            write_u8(bank, sum_off + 17, fiber)?;
            write_u32(bank, sum_off + 20, op_idx)?;
        }
        Some(FirstDivergence::ParkStateMismatch { fiber, op_idx }) => {
            write_u8(bank, sum_off + 16, 3)?;
            write_u8(bank, sum_off + 17, fiber)?;
            write_u32(bank, sum_off + 20, op_idx)?;
        }
    }
    bank[sum_off + 24..sum_off + 56].copy_from_slice(&summary.alt_final_digest);

    let delta_base = BANK_OFF_BADGE_DELTAS + alt_idx * MAX_DELTAS_PER_ALT * 64;
    for (i, d) in deltas.iter().take(d_cnt).enumerate() {
        let off = delta_base + i * 64;
        bank[off..off + 64].fill(0);
        write_u32(bank, off, d.alloc_seq)?;
        write_u8(
            bank,
            off + 4,
            match d.outcome {
                DeltaOutcome::SavedInAlt => 1,
                DeltaOutcome::LostInAlt => 2,
            },
        )?;
        match d.shade_cause {
            None => write_u8(bank, off + 5, 0)?,
            Some(ShadeCause::RootScan { step }) => {
                write_u8(bank, off + 5, 1)?;
                write_u32(bank, off + 12, step)?;
            }
            Some(ShadeCause::GraphTraverse {
                parent_alloc_seq,
                step,
            }) => {
                write_u8(bank, off + 5, 2)?;
                write_u32(bank, off + 8, parent_alloc_seq)?;
                write_u32(bank, off + 12, step)?;
            }
            Some(ShadeCause::DijkstraHalf {
                fiber,
                op_idx,
                step,
            }) => {
                write_u8(bank, off + 5, 3)?;
                write_u8(bank, off + 6, fiber)?;
                write_u32(bank, off + 8, op_idx)?;
                write_u32(bank, off + 12, step)?;
            }
            Some(ShadeCause::YuasaHalf {
                fiber,
                op_idx,
                step,
            }) => {
                write_u8(bank, off + 5, 4)?;
                write_u8(bank, off + 6, fiber)?;
                write_u32(bank, off + 8, op_idx)?;
                write_u32(bank, off + 12, step)?;
            }
        }
    }
    Ok(())
}

pub fn bank_read_cached_alt_summary(bank: &[u8], alt_idx: usize) -> Option<CachedAltSummary> {
    if alt_idx >= usize::from(read_u8(bank, BHDR_OFF_BADGE_ALT_COUNT)).min(MAX_BADGE_ALTS) {
        return None;
    }
    let sum_off = BANK_OFF_BADGE_SUMMARIES + alt_idx * 1_024;
    let first_divergence = match read_u8(bank, sum_off + 16) {
        1 => Some(FirstDivergence::MutatorFaultHalt {
            fiber: read_u8(bank, sum_off + 17),
            op_idx: read_u32(bank, sum_off + 20),
        }),
        2 => Some(FirstDivergence::OutOfMemoryHalt {
            fiber: read_u8(bank, sum_off + 17),
            op_idx: read_u32(bank, sum_off + 20),
        }),
        3 => Some(FirstDivergence::ParkStateMismatch {
            fiber: read_u8(bank, sum_off + 17),
            op_idx: read_u32(bank, sum_off + 20),
        }),
        _ => None,
    };
    let mut alt_final_digest = [0u8; 32];
    alt_final_digest.copy_from_slice(&bank[sum_off + 24..sum_off + 56]);
    Some(CachedAltSummary {
        alt_policy: unpack_policy(read_u32(bank, sum_off)),
        delta_count: read_u16(bank, sum_off + 4),
        alt_safety_fault_count: read_u32(bank, sum_off + 8),
        alt_precision_fault_count: read_u32(bank, sum_off + 12),
        first_divergence,
        alt_final_digest,
    })
}

pub fn bank_read_cached_delta(
    bank: &[u8],
    alt_idx: usize,
    delta_idx: usize,
) -> Option<ObjectSurvivalDelta> {
    if alt_idx >= MAX_BADGE_ALTS || delta_idx >= MAX_DELTAS_PER_ALT {
        return None;
    }
    let off = BANK_OFF_BADGE_DELTAS + (alt_idx * MAX_DELTAS_PER_ALT + delta_idx) * 64;
    let alloc_seq = read_u32(bank, off);
    let outcome = match read_u8(bank, off + 4) {
        1 => DeltaOutcome::SavedInAlt,
        2 => DeltaOutcome::LostInAlt,
        _ => return None,
    };
    let shade_cause = match read_u8(bank, off + 5) {
        1 => Some(ShadeCause::RootScan {
            step: read_u32(bank, off + 12),
        }),
        2 => Some(ShadeCause::GraphTraverse {
            parent_alloc_seq: read_u32(bank, off + 8),
            step: read_u32(bank, off + 12),
        }),
        3 => Some(ShadeCause::DijkstraHalf {
            fiber: read_u8(bank, off + 6),
            op_idx: read_u32(bank, off + 8),
            step: read_u32(bank, off + 12),
        }),
        4 => Some(ShadeCause::YuasaHalf {
            fiber: read_u8(bank, off + 6),
            op_idx: read_u32(bank, off + 8),
            step: read_u32(bank, off + 12),
        }),
        _ => None,
    };
    Some(ObjectSurvivalDelta {
        alloc_seq,
        outcome,
        shade_cause,
    })
}

// ---------- Fork Prefix Copy (Strict No-Future-Leak & Bounded Identity Truncation) ----------

/// Copies prefix `0..=fork_step` from published `src` into inactive `dst` bank.
/// Strictly drops ALL physical identities, logical records, and retirement events created after
/// `fork_step`, and clears ALL timed attributes (`retired_step`, `audit_index`, `first_fault_step`,
/// post-fork `birth_step` on initial-ref-only reuse, `first_shade`, `promotion_step`,
/// `nepotism_start/end`) occurring after `fork_step`.
pub fn bank_copy_fork_prefix(
    src: &[u8],
    dst: &mut [u8],
    fork_step: usize,
    dst_role: BankRole,
    host_gen: u32,
    new_bank_gen: u32,
) -> Result<(), FixedError> {
    let src_frames = bank_frame_count(src);
    if fork_step >= src_frames {
        return Err(FixedError::bounds(
            "fork_step exceeds source bank frame count",
        ));
    }
    let fork_u16 = fork_step as u16;
    let src_policy = bank_policy(src);
    let src_preset = bank_preset_id(src);
    let total_slots = read_u16(src, BHDR_OFF_TOTAL_SLOTS);
    let active_fibers = read_u8(src, BHDR_OFF_ACTIVE_FIBERS);
    let ui_mode = read_u8(src, BHDR_OFF_UI_MODE) != 0;

    bank_init_header(
        dst,
        dst_role,
        host_gen,
        new_bank_gen,
        src_preset,
        src_policy,
        total_slots,
        active_fibers,
        ui_mode,
    )?;

    // 1. Copy frames 0..=fork_step and frame directory
    let copy_frames = fork_step + 1;
    let frame_bytes = copy_frames * FRAME_BYTES;
    dst[BANK_OFF_FRAMES..BANK_OFF_FRAMES + frame_bytes]
        .copy_from_slice(&src[BANK_OFF_FRAMES..BANK_OFF_FRAMES + frame_bytes]);
    dst[BANK_OFF_FRAME_DIR..BANK_OFF_FRAME_DIR + copy_frames * 4]
        .copy_from_slice(&src[BANK_OFF_FRAME_DIR..BANK_OFF_FRAME_DIR + copy_frames * 4]);
    write_u16(dst, BHDR_OFF_FRAME_COUNT, copy_frames as u16)?;
    write_u16(dst, BHDR_OFF_CURSOR, fork_u16)?;

    // 2. Copy initial state block and milestones prefix
    dst[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES].copy_from_slice(
        &src[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
    );
    if fork_step > 0 {
        dst[BANK_OFF_ACTORS..BANK_OFF_ACTORS + fork_step * 2]
            .copy_from_slice(&src[BANK_OFF_ACTORS..BANK_OFF_ACTORS + fork_step * 2]);
        dst[BANK_OFF_MILESTONES..BANK_OFF_MILESTONES + fork_step * 8]
            .copy_from_slice(&src[BANK_OFF_MILESTONES..BANK_OFF_MILESTONES + fork_step * 8]);
    }
    write_u16(dst, BHDR_OFF_ACTOR_LEN, fork_u16)?;

    // 3. Copy programs, trimming any dropped `EditMutator` tail instructions from `fork_step..src_actor_len`
    let src_actor_len = bank_actor_len(src);
    let mut dropped_edits = [0usize; MAX_FIBERS_CAPACITY];
    for step_i in fork_step..src_actor_len {
        if let Ok(ActorSlot::EditMutator { fiber }) =
            decode_actor_2(src, BANK_OFF_ACTORS + step_i * 2)
        {
            if usize::from(fiber) < MAX_FIBERS_CAPACITY {
                dropped_edits[usize::from(fiber)] += 1;
            }
        }
    }
    let keep_p0 = bank_prog_len(src, 0).saturating_sub(dropped_edits[0]);
    let keep_p1 = bank_prog_len(src, 1).saturating_sub(dropped_edits[1]);
    if keep_p0 > 0 {
        dst[BANK_OFF_PROG0..BANK_OFF_PROG0 + keep_p0 * PROG_OP_STRIDE]
            .copy_from_slice(&src[BANK_OFF_PROG0..BANK_OFF_PROG0 + keep_p0 * PROG_OP_STRIDE]);
    }
    if keep_p1 > 0 {
        dst[BANK_OFF_PROG1..BANK_OFF_PROG1 + keep_p1 * PROG_OP_STRIDE]
            .copy_from_slice(&src[BANK_OFF_PROG1..BANK_OFF_PROG1 + keep_p1 * PROG_OP_STRIDE]);
    }
    write_u16(dst, BHDR_OFF_PROG0_LEN, keep_p0 as u16)?;
    write_u16(dst, BHDR_OFF_PROG1_LEN, keep_p1 as u16)?;
    write_u16(dst, BHDR_OFF_UNLOCKED0, read_u16(src, BHDR_OFF_UNLOCKED0))?;
    write_u16(dst, BHDR_OFF_UNLOCKED1, read_u16(src, BHDR_OFF_UNLOCKED1))?;

    // 4..7. Fast path when copying the entire published bank (`fork_step + 1 == src_frames`, tail append):
    if fork_step + 1 == src_frames {
        let src_phys_n = bank_phys_count(src);
        let src_log_n = bank_logical_count(src);
        let src_aud_n = bank_audit_count(src);
        if src_phys_n > 0 {
            let pbytes = (usize::from(src_phys_n) + 1) * BANK_PHYS_STRIDE;
            dst[BANK_OFF_PHYS_TABLE..BANK_OFF_PHYS_TABLE + pbytes]
                .copy_from_slice(&src[BANK_OFF_PHYS_TABLE..BANK_OFF_PHYS_TABLE + pbytes]);
            let ibytes = usize::from(src_phys_n) * 4;
            dst[BANK_OFF_PHYS_INDEX..BANK_OFF_PHYS_INDEX + ibytes]
                .copy_from_slice(&src[BANK_OFF_PHYS_INDEX..BANK_OFF_PHYS_INDEX + ibytes]);
        }
        if src_log_n > 0 {
            let lbytes = (usize::from(src_log_n) + 1) * BANK_LOGICAL_STRIDE;
            dst[BANK_OFF_LOGICAL_TABLE..BANK_OFF_LOGICAL_TABLE + lbytes]
                .copy_from_slice(&src[BANK_OFF_LOGICAL_TABLE..BANK_OFF_LOGICAL_TABLE + lbytes]);
            let ibytes = usize::from(src_log_n) * 2;
            dst[BANK_OFF_LOGICAL_INDEX..BANK_OFF_LOGICAL_INDEX + ibytes]
                .copy_from_slice(&src[BANK_OFF_LOGICAL_INDEX..BANK_OFF_LOGICAL_INDEX + ibytes]);
        }
        if src_aud_n > 0 {
            let abytes = usize::from(src_aud_n) * BANK_AUDIT_STRIDE;
            dst[BANK_OFF_AUDIT_TABLE..BANK_OFF_AUDIT_TABLE + abytes]
                .copy_from_slice(&src[BANK_OFF_AUDIT_TABLE..BANK_OFF_AUDIT_TABLE + abytes]);
        }
        write_u16(dst, BHDR_OFF_PHYS_COUNT, src_phys_n)?;
        write_u16(dst, BHDR_OFF_LOGICAL_COUNT, src_log_n)?;
        write_u16(dst, BHDR_OFF_AUDIT_COUNT, src_aud_n)?;
        write_u8(
            dst,
            BHDR_OFF_PHYS_INDEX_SORTED,
            read_u8(src, BHDR_OFF_PHYS_INDEX_SORTED),
        )?;
        write_u8(
            dst,
            BHDR_OFF_LOGICAL_INDEX_SORTED,
            read_u8(src, BHDR_OFF_LOGICAL_INDEX_SORTED),
        )?;
        dst[BANK_OFF_TAIL_VM_STATE..BANK_OFF_TAIL_VM_STATE + BANK_TAIL_VM_STATE_BYTES]
            .copy_from_slice(
                &src[BANK_OFF_TAIL_VM_STATE..BANK_OFF_TAIL_VM_STATE + BANK_TAIL_VM_STATE_BYTES],
            );
        // Preserve cached counterfactual badge page 121 and badge header metadata on whole-bank copy.
        dst[BANK_OFF_BADGE_PAGE..BANK_OFF_BADGE_PAGE + PAGE_SIZE]
            .copy_from_slice(&src[BANK_OFF_BADGE_PAGE..BANK_OFF_BADGE_PAGE + PAGE_SIZE]);
        write_u8(
            dst,
            BHDR_OFF_BADGE_ALT_COUNT,
            read_u8(src, BHDR_OFF_BADGE_ALT_COUNT),
        )?;
        write_u32(dst, BHDR_OFF_BADGES_VALID_GEN, new_bank_gen)?;
        write_u32(
            dst,
            BHDR_OFF_BADGES_VALID_STEPS,
            read_u32(src, BHDR_OFF_BADGES_VALID_STEPS),
        )?;
        return Ok(());
    }

    // 4. Truncate physical identities strictly to `first_seen_step <= fork_step` and clear post-fork timed attrs
    let src_phys_n = bank_phys_count(src);
    let mut keep_phys = 0u16;
    for pid in 1..=src_phys_n {
        let mut rec = bank_read_phys(src, pid);
        if rec.first_seen_step > fork_u16 {
            break; // monotonic assignment guarantees suffix is strictly > fork_step!
        }
        if rec.birth_step != STEP_SENTINEL_NONE && rec.birth_step > fork_u16 {
            // Initially invalid ref that was only occupied in the abandoned future!
            rec.birth_step = STEP_SENTINEL_NONE;
            rec.logical_id = ID_SENTINEL_NONE;
            rec.flags &= PFLAG_INITIAL_REF_ONLY;
        }
        if rec.retired_step != STEP_SENTINEL_NONE && rec.retired_step > fork_u16 {
            rec.retired_step = STEP_SENTINEL_NONE;
            rec.audit_index = AUDIT_SENTINEL_NONE;
        }
        if rec.first_fault_step != STEP_SENTINEL_NONE && rec.first_fault_step > fork_u16 {
            rec.first_fault_step = STEP_SENTINEL_NONE;
            rec.first_offending_src_ord = STEP_SENTINEL_NONE;
            rec.first_bad_src_kind = 0;
            rec.first_bad_src_a = 0;
            rec.first_bad_src_b = 0;
            rec.first_bad_src_phys_id = 0;
        }
        bank_write_phys(dst, pid, rec)?;
        keep_phys = pid;
    }
    write_u16(dst, BHDR_OFF_PHYS_COUNT, keep_phys)?;

    // 5. Truncate logical records strictly to `birth_step <= fork_step` and clear post-fork timed attrs
    let src_log_n = bank_logical_count(src);
    let mut keep_log = 0u16;
    for lid in 1..=src_log_n {
        let mut rec = bank_read_logical(src, lid);
        if rec.birth_step > fork_u16 {
            break;
        }
        if logical_shade_at_step(rec, fork_u16).is_none() {
            rec.first_shade = None;
            rec.first_shade_cycle = 0;
        }
        if rec.promotion_step != STEP_SENTINEL_NONE && rec.promotion_step > fork_u16 {
            rec.promotion_step = STEP_SENTINEL_NONE;
        }
        if rec.nepotism_start_step != STEP_SENTINEL_NONE && rec.nepotism_start_step > fork_u16 {
            rec.nepotism_start_step = STEP_SENTINEL_NONE;
            rec.nepotism_end_step = STEP_SENTINEL_NONE;
        } else if rec.nepotism_end_step != STEP_SENTINEL_NONE && rec.nepotism_end_step > fork_u16 {
            rec.nepotism_end_step = STEP_SENTINEL_NONE;
        }
        bank_write_logical(dst, lid, rec)?;
        keep_log = lid;
    }
    write_u16(dst, BHDR_OFF_LOGICAL_COUNT, keep_log)?;

    // 6. Truncate retirement audit events strictly to `step <= fork_step`
    let src_aud_n = bank_audit_count(src);
    let mut keep_aud = 0u16;
    for aid in 0..src_aud_n {
        let rec = bank_read_audit(src, aid);
        if rec.step > u32::from(fork_u16) {
            break;
        }
        bank_write_audit(dst, aid, rec)?;
        keep_aud = aid + 1;
    }
    write_u16(dst, BHDR_OFF_AUDIT_COUNT, keep_aud)?;

    // 7. Rebuild sorted lookup indexes in page 120 from truncated prefix
    bank_rebuild_sorted_indexes(dst)?;
    Ok(())
}

// ---------- TC-CP2 Per-Side Binary Export (`286,752 B` Exact) ----------

pub fn bank_export_cp2_side(bank: &[u8], out: &mut [u8]) -> Result<usize, FixedError> {
    if out.len() < CP2_SIDE_BYTES {
        return Err(FixedError::exec("CP2 side output buffer < 286,752 B"));
    }
    if !bank_is_valid(bank) {
        return Err(FixedError::exec("cannot checkpoint invalid bank"));
    }
    let decoded_init = decode_initial_state_16k(
        &bank[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
        false,
    )?;
    let p0_len = bank_prog_len(bank, 0) as u32;
    let p1_len = bank_prog_len(bank, 1) as u32;
    let act_len = bank_actor_len(bank) as u32;
    let frame_cnt = bank_frame_count(bank) as u32;
    let preset_id = read_u32(bank, BHDR_OFF_PRESET_ID);
    let cursor = bank_cursor(bank) as u32;
    let ui_mode = u32::from(read_u8(bank, BHDR_OFF_UI_MODE));

    out[..CP2_SIDE_BYTES].fill(0);
    encode_initial_state_16k(
        &mut out[..CP2_SIDE_INIT_BYTES],
        &decoded_init.init,
        p0_len,
        p1_len,
        act_len,
        frame_cnt,
        preset_id,
        cursor,
        ui_mode,
    )?;

    // Full programs including dormant future (`131,072 B`)
    let prog0_off = CP2_SIDE_INIT_BYTES;
    let prog1_off = prog0_off + MAX_STEPS * PROG_OP_STRIDE;
    if p0_len > 0 {
        let bytes = (p0_len as usize) * PROG_OP_STRIDE;
        out[prog0_off..prog0_off + bytes]
            .copy_from_slice(&bank[BANK_OFF_PROG0..BANK_OFF_PROG0 + bytes]);
    }
    if p1_len > 0 {
        let bytes = (p1_len as usize) * PROG_OP_STRIDE;
        out[prog1_off..prog1_off + bytes]
            .copy_from_slice(&bank[BANK_OFF_PROG1..BANK_OFF_PROG1 + bytes]);
    }

    // Complete actor tape (`8,192 B`)
    let act_off = prog0_off + CP2_SIDE_PROGS_BYTES;
    if act_len > 0 {
        let bytes = (act_len as usize) * 2;
        out[act_off..act_off + bytes]
            .copy_from_slice(&bank[BANK_OFF_ACTORS..BANK_OFF_ACTORS + bytes]);
    }

    // All raw 32-byte digests (`131,104 B`)
    let dig_off = act_off + CP2_SIDE_ACTORS_BYTES;
    for step in 0..(frame_cnt as usize) {
        if let Some(d) = bank_read_frame_digest(bank, step) {
            out[dig_off + step * 32..dig_off + (step + 1) * 32].copy_from_slice(&d);
        }
    }

    Ok(CP2_SIDE_BYTES)
}

/// Computes exact resident bytes charged inside this bank (for telemetry and reduced-budget checks).
pub fn bank_logical_bytes_used(bank: &[u8]) -> u64 {
    let frames = (bank_frame_count(bank) as u64).saturating_mul(FRAME_BYTES as u64);
    let phys = (u64::from(bank_phys_count(bank)) + 1).saturating_mul(BANK_PHYS_STRIDE as u64);
    let log = (u64::from(bank_logical_count(bank)) + 1).saturating_mul(BANK_LOGICAL_STRIDE as u64);
    let audit = u64::from(bank_audit_count(bank)).saturating_mul(BANK_AUDIT_STRIDE as u64);
    let progs = ((bank_prog_len(bank, 0) + bank_prog_len(bank, 1)) as u64)
        .saturating_mul(PROG_OP_STRIDE as u64);
    let actors = (bank_actor_len(bank) as u64).saturating_mul(2);
    frames
        .saturating_add(phys)
        .saturating_add(log)
        .saturating_add(audit)
        .saturating_add(progs)
        .saturating_add(actors)
}
