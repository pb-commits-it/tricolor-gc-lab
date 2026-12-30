//! Self-contained fixed-span VM execution lane (`W_VM_A` / `W_VM_B`, 2 MiB each) plus
//! collector-blind `SafetyOracle` and root-aware `InvariantMonitor` in `W_ORACLE_MON` (2 MiB).
//! Pure `#![forbid(unsafe_code)]`, `#![no_std]`, zero heap allocation.

use crate::arena::{
    AllocMarkColor, CardState, EdgeSrc, GenerationalConfig, ObjRef, TriColor, MAX_FIBERS_CAPACITY,
    NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use crate::blake3::Blake3Hasher;
use crate::counterfactual::ActorSlot;
use crate::fixed::bank::*;
use crate::fixed::layout::*;
use crate::monitor::{CardCoverageStatus, PointerEdge, PrecisionFault, StrongStatus, WeakStatus};
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::step_projection::{ProjectedSafetyFault, SafetyFaultCause};
use crate::vm::{
    CollectorOp, CollectorPhase, CollectorWarning, ExecutedOp, FiberScanState, FiberState,
    LegalMutatorOp, ModeledCounters, RootColor, SafepointReason, SafepointTarget, ShadeCause,
    VmFault, SAFEPOINT_WARN_THRESHOLD,
};

// ---------- W_VM_LANE (2 MiB) Exact Internal Byte Offsets ----------
pub const LANE_OFF_PHYS: usize = 0; // 512 KiB (16,384 × 32 B)
pub const LANE_OFF_LOGICAL: usize = 524_288; // 256 KiB (8,192 × 32 B)
pub const LANE_OFF_AUDIT: usize = 786_432; // 256 KiB (8,320 × 24 B = 199,680 B)
pub const LANE_OFF_PROG0: usize = 1_048_576; // 64 KiB (4,096 × 16 B)
pub const LANE_OFF_PROG1: usize = 1_114_112; // 64 KiB (4,096 × 16 B)
pub const LANE_OFF_ACTORS: usize = 1_179_648; // 8 KiB (4,096 × 2 B)
pub const LANE_OFF_INIT: usize = 1_187_840; // 16 KiB
pub const LANE_OFF_SETS: usize = 1_310_720; // 256 KiB

pub const LANE_OFF_PLANES: usize = LANE_OFF_SETS; // 16 × 2,048 B = 32,768 B
pub const PLANE_BYTES: usize = 2_048; // 16,384 bits
pub const PLANE_SEEN_BAD: usize = 0;
pub const PLANE_CYCLE_ADMISSIBLE: usize = 1;
pub const PLANE_PREV_FLOATING: usize = 2;
pub const PLANE_CYCLE_SHADED: usize = 3;
pub const PLANE_MAX_COLOR_LO: usize = 4;
pub const PLANE_MAX_COLOR_HI: usize = 5;
pub const PLANE_NEPOTISM: usize = 6;
pub const PLANE_CYCLE1_RETAINED: usize = 7;
pub const PLANE_CYCLE1_FLOATING: usize = 8;
pub const PLANE_SWEPT_LIVE: usize = 9;
pub const PLANE_TEMP_RETAINED: usize = 10;

const LANE_OFF_PHYS_HASH: usize = LANE_OFF_SETS + 32_768; // 16,384 × 4 B = 65,536 B
const PHYS_HASH_BUCKETS: usize = 16_384;
const LANE_OFF_LOG_HASH: usize = LANE_OFF_SETS + 98_304; // 8,192 × 4 B = 32,768 B
const LOG_HASH_BUCKETS: usize = 8_192;

// ---------- W_ORACLE_MON (2 MiB) Exact Internal Byte Offsets ----------
// Each EdgeRecord is 24 B: kind(u8), a(u8), b(u8), pad(u8), src_slot(u16), pad(u16), src_epoch(u32), target_slot(u16), target_phys_id(u16), target_epoch(u32), pad(u32)
const OM_EDGE_STRIDE: usize = 24;
const OM_OFF_BAD_EDGES: usize = 0; // 272 × 24 B = 6,528 B
const OM_OFF_STRONG_EDGES: usize = 8_192; // 272 × 24 B = 6,528 B
const OM_OFF_FATAL_EDGES: usize = 16_384; // 272 × 24 B = 6,528 B
const OM_OFF_PRED_EDGES: usize = 24_576; // 64 × 16 B = 1,024 B
const OM_OFF_PRED_SLOT: usize = 25_600; // 64 B
const OM_OFF_BFS_QUEUE: usize = 25_728; // 64 × 2 B = 128 B

// ---------- Bitplane Helpers ----------

#[inline]
pub fn plane_get(lane: &[u8], plane: usize, idx: u16) -> bool {
    let i = usize::from(idx);
    if i >= 16_384 {
        return false;
    }
    let off = LANE_OFF_PLANES + plane * PLANE_BYTES + (i >> 3);
    (read_u8(lane, off) & (1u8 << (i & 7))) != 0
}

#[inline]
pub fn plane_set(lane: &mut [u8], plane: usize, idx: u16) -> bool {
    let i = usize::from(idx);
    if i >= 16_384 {
        return false;
    }
    let off = LANE_OFF_PLANES + plane * PLANE_BYTES + (i >> 3);
    let mask = 1u8 << (i & 7);
    let cur = read_u8(lane, off);
    if (cur & mask) != 0 {
        return false;
    }
    let _ = write_u8(lane, off, cur | mask);
    true
}

#[inline]
pub fn plane_clear(lane: &mut [u8], plane: usize, idx: u16) {
    let i = usize::from(idx);
    if i >= 16_384 {
        return;
    }
    let off = LANE_OFF_PLANES + plane * PLANE_BYTES + (i >> 3);
    let mask = 1u8 << (i & 7);
    let cur = read_u8(lane, off);
    let _ = write_u8(lane, off, cur & !mask);
}

#[inline]
pub fn plane_clear_all(lane: &mut [u8], plane: usize) {
    let start = LANE_OFF_PLANES + plane * PLANE_BYTES;
    lane[start..start + PLANE_BYTES].fill(0);
}

#[inline]
fn plane_set_max_color(lane: &mut [u8], lid: u16, color: TriColor) {
    let v = color as u8;
    if (v & 1) != 0 {
        plane_set(lane, PLANE_MAX_COLOR_LO, lid);
    } else {
        plane_clear(lane, PLANE_MAX_COLOR_LO, lid);
    }
    if (v & 2) != 0 {
        plane_set(lane, PLANE_MAX_COLOR_HI, lid);
    } else {
        plane_clear(lane, PLANE_MAX_COLOR_HI, lid);
    }
}

// ---------- Lane Dictionary Helpers (Exact Same 32 B / 24 B Formats as Bank!) ----------

fn lane_read_phys(lane: &[u8], phys_id: u16) -> PhysRecord {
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
    let off = LANE_OFF_PHYS + idx * BANK_PHYS_STRIDE;
    PhysRecord {
        slot: read_u16(lane, off),
        epoch: read_u32(lane, off + 2),
        logical_id: read_u16(lane, off + 6),
        birth_step: read_u16(lane, off + 8),
        retired_step: read_u16(lane, off + 10),
        audit_index: read_u16(lane, off + 12),
        first_fault_step: read_u16(lane, off + 14),
        first_offending_src_ord: read_u16(lane, off + 16),
        flags: read_u16(lane, off + 18),
        first_bad_src_kind: read_u8(lane, off + 20),
        first_bad_src_a: read_u8(lane, off + 21),
        first_bad_src_b: read_u8(lane, off + 22),
        first_bad_src_phys_id: read_u16(lane, off + 24),
        first_seen_step: read_u16(lane, off + 26),
    }
}

fn lane_write_phys(lane: &mut [u8], phys_id: u16, rec: PhysRecord) -> Result<(), FixedError> {
    let idx = usize::from(phys_id);
    if idx == 0 || idx >= BANK_PHYS_CAPACITY {
        return Err(FixedError::exec("lane phys_id out of range"));
    }
    let off = LANE_OFF_PHYS + idx * BANK_PHYS_STRIDE;
    write_u16(lane, off, rec.slot)?;
    write_u32(lane, off + 2, rec.epoch)?;
    write_u16(lane, off + 6, rec.logical_id)?;
    write_u16(lane, off + 8, rec.birth_step)?;
    write_u16(lane, off + 10, rec.retired_step)?;
    write_u16(lane, off + 12, rec.audit_index)?;
    write_u16(lane, off + 14, rec.first_fault_step)?;
    write_u16(lane, off + 16, rec.first_offending_src_ord)?;
    write_u16(lane, off + 18, rec.flags)?;
    write_u8(lane, off + 20, rec.first_bad_src_kind)?;
    write_u8(lane, off + 21, rec.first_bad_src_a)?;
    write_u8(lane, off + 22, rec.first_bad_src_b)?;
    write_u8(lane, off + 23, 0)?;
    write_u16(lane, off + 24, rec.first_bad_src_phys_id)?;
    write_u16(lane, off + 26, rec.first_seen_step)?;
    write_u32(lane, off + 28, 0)?;
    Ok(())
}

pub fn lane_read_logical(lane: &[u8], logical_id: u16) -> LogicalRecord {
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
    let off = LANE_OFF_LOGICAL + idx * BANK_LOGICAL_STRIDE;
    let shade_kind = read_u8(lane, off + 6);
    let shade_fiber = read_u8(lane, off + 7);
    let shade_arg = read_u32(lane, off + 12);
    let shade_step = read_u32(lane, off + 16);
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
        alloc_seq: read_u32(lane, off),
        label_id: read_u16(lane, off + 4),
        first_shade,
        first_shade_cycle: read_u16(lane, off + 20),
        promotion_step: read_u16(lane, off + 22),
        nepotism_start_step: read_u16(lane, off + 24),
        nepotism_end_step: read_u16(lane, off + 26),
        flags: read_u16(lane, off + 28),
        birth_step: read_u16(lane, off + 30),
    }
}

fn lane_write_logical(
    lane: &mut [u8],
    logical_id: u16,
    rec: LogicalRecord,
) -> Result<(), FixedError> {
    let idx = usize::from(logical_id);
    if idx == 0 || idx >= BANK_LOGICAL_CAPACITY {
        return Err(FixedError::exec("lane logical_id out of range"));
    }
    let off = LANE_OFF_LOGICAL + idx * BANK_LOGICAL_STRIDE;
    write_u32(lane, off, rec.alloc_seq)?;
    write_u16(lane, off + 4, rec.label_id)?;
    match rec.first_shade {
        None => {
            write_u8(lane, off + 6, 0)?;
            write_u8(lane, off + 7, 0)?;
            write_u16(lane, off + 8, STEP_SENTINEL_NONE)?;
            write_u16(lane, off + 10, 0)?;
            write_u32(lane, off + 12, 0)?;
            write_u32(lane, off + 16, 0)?;
            write_u16(lane, off + 20, 0)?;
        }
        Some(ShadeCause::RootScan { step }) => {
            write_u8(lane, off + 6, 1)?;
            write_u8(lane, off + 7, 0)?;
            write_u16(lane, off + 8, step as u16)?;
            write_u16(lane, off + 10, 0)?;
            write_u32(lane, off + 12, 0)?;
            write_u32(lane, off + 16, step)?;
            write_u16(lane, off + 20, rec.first_shade_cycle)?;
        }
        Some(ShadeCause::GraphTraverse {
            parent_alloc_seq,
            step,
        }) => {
            write_u8(lane, off + 6, 2)?;
            write_u8(lane, off + 7, 0)?;
            write_u16(lane, off + 8, step as u16)?;
            write_u16(lane, off + 10, 0)?;
            write_u32(lane, off + 12, parent_alloc_seq)?;
            write_u32(lane, off + 16, step)?;
            write_u16(lane, off + 20, rec.first_shade_cycle)?;
        }
        Some(ShadeCause::DijkstraHalf {
            fiber,
            op_idx,
            step,
        }) => {
            write_u8(lane, off + 6, 3)?;
            write_u8(lane, off + 7, fiber)?;
            write_u16(lane, off + 8, step as u16)?;
            write_u16(lane, off + 10, 0)?;
            write_u32(lane, off + 12, op_idx)?;
            write_u32(lane, off + 16, step)?;
            write_u16(lane, off + 20, rec.first_shade_cycle)?;
        }
        Some(ShadeCause::YuasaHalf {
            fiber,
            op_idx,
            step,
        }) => {
            write_u8(lane, off + 6, 4)?;
            write_u8(lane, off + 7, fiber)?;
            write_u16(lane, off + 8, step as u16)?;
            write_u16(lane, off + 10, 0)?;
            write_u32(lane, off + 12, op_idx)?;
            write_u32(lane, off + 16, step)?;
            write_u16(lane, off + 20, rec.first_shade_cycle)?;
        }
    }
    write_u16(lane, off + 22, rec.promotion_step)?;
    write_u16(lane, off + 24, rec.nepotism_start_step)?;
    write_u16(lane, off + 26, rec.nepotism_end_step)?;
    write_u16(lane, off + 28, rec.flags)?;
    write_u16(lane, off + 30, rec.birth_step)?;
    Ok(())
}

fn lane_write_audit(lane: &mut [u8], idx: u16, rec: AuditRecord) -> Result<(), FixedError> {
    let i = usize::from(idx);
    if i >= BANK_AUDIT_CAPACITY {
        return Err(FixedError::exec("lane audit index out of range"));
    }
    let off = LANE_OFF_AUDIT + i * BANK_AUDIT_STRIDE;
    write_u16(lane, off, rec.target_phys_id)?;
    write_u16(lane, off + 2, rec.promoted_phys_id)?;
    write_u32(lane, off + 4, rec.alloc_seq)?;
    write_u32(lane, off + 8, rec.step)?;
    write_u32(lane, off + 12, rec.cycle)?;
    write_u8(lane, off + 16, rec.tag)?;
    lane[off + 17..off + 24].fill(0);
    Ok(())
}

fn lane_read_audit(lane: &[u8], idx: u16) -> AuditRecord {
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
    let off = LANE_OFF_AUDIT + i * BANK_AUDIT_STRIDE;
    AuditRecord {
        target_phys_id: read_u16(lane, off),
        promoted_phys_id: read_u16(lane, off + 2),
        alloc_seq: read_u32(lane, off + 4),
        step: read_u32(lane, off + 8),
        cycle: read_u32(lane, off + 12),
        tag: read_u8(lane, off + 16),
    }
}

#[inline]
fn hash_phys_key(slot: u16, epoch: u32) -> usize {
    let mut x = (u32::from(slot) << 16) ^ epoch.wrapping_mul(0x9E37_79B1);
    x ^= x >> 16;
    x = x.wrapping_mul(0x85EB_CA6B);
    x ^= x >> 13;
    (x as usize) & (PHYS_HASH_BUCKETS - 1)
}

#[inline]
fn hash_seq_key(seq: u32) -> usize {
    let mut x = seq.wrapping_mul(0x9E37_79B1);
    x ^= x >> 16;
    x = x.wrapping_mul(0x85EB_CA6B);
    x ^= x >> 13;
    (x as usize) & (LOG_HASH_BUCKETS - 1)
}

fn lane_lookup_phys(lane: &[u8], target: ObjRef) -> Option<u16> {
    let mut b = hash_phys_key(target.slot, target.epoch);
    for _ in 0..PHYS_HASH_BUCKETS {
        let pid = read_u32(lane, LANE_OFF_PHYS_HASH + b * 4) as u16;
        if pid == 0 {
            return None;
        }
        let rec = lane_read_phys(lane, pid);
        if rec.slot == target.slot && rec.epoch == target.epoch {
            return Some(pid);
        }
        b = (b + 1) & (PHYS_HASH_BUCKETS - 1);
    }
    None
}

fn lane_insert_phys_hash(
    lane: &mut [u8],
    slot: u16,
    epoch: u32,
    pid: u16,
) -> Result<(), FixedError> {
    let mut b = hash_phys_key(slot, epoch);
    for _ in 0..PHYS_HASH_BUCKETS {
        let existing = read_u32(lane, LANE_OFF_PHYS_HASH + b * 4) as u16;
        if existing == 0 || existing == pid {
            write_u32(lane, LANE_OFF_PHYS_HASH + b * 4, u32::from(pid))?;
            return Ok(());
        }
        b = (b + 1) & (PHYS_HASH_BUCKETS - 1);
    }
    Err(FixedError::exec("lane phys hash table full"))
}

pub fn lane_lookup_logical_by_seq(lane: &[u8], seq: u32) -> Option<u16> {
    let mut b = hash_seq_key(seq);
    for _ in 0..LOG_HASH_BUCKETS {
        let lid = read_u32(lane, LANE_OFF_LOG_HASH + b * 4) as u16;
        if lid == 0 {
            return None;
        }
        if lane_read_logical(lane, lid).alloc_seq == seq {
            return Some(lid);
        }
        b = (b + 1) & (LOG_HASH_BUCKETS - 1);
    }
    None
}

fn lane_insert_logical_hash(lane: &mut [u8], seq: u32, lid: u16) -> Result<(), FixedError> {
    let mut b = hash_seq_key(seq);
    for _ in 0..LOG_HASH_BUCKETS {
        let existing = read_u32(lane, LANE_OFF_LOG_HASH + b * 4) as u16;
        if existing == 0 || existing == lid {
            write_u32(lane, LANE_OFF_LOG_HASH + b * 4, u32::from(lid))?;
            return Ok(());
        }
        b = (b + 1) & (LOG_HASH_BUCKETS - 1);
    }
    Err(FixedError::exec("lane logical hash table full"))
}

// ---------- W_ORACLE_MON Edge Encoding & Evaluation ----------

fn write_edge_src_16(buf: &mut [u8], off: usize, src: EdgeSrc) {
    buf[off..off + 16].fill(0);
    match src {
        EdgeSrc::Global(idx) => {
            let _ = write_u8(buf, off, 1);
            let _ = write_u8(buf, off + 1, idx);
        }
        EdgeSrc::FiberReg { fiber, reg } => {
            let _ = write_u8(buf, off, 2);
            let _ = write_u8(buf, off + 1, fiber);
            let _ = write_u8(buf, off + 2, reg);
        }
        EdgeSrc::HeapField { obj, field } => {
            let _ = write_u8(buf, off, 3);
            let _ = write_u8(buf, off + 1, field);
            let _ = write_u16(buf, off + 4, obj.slot);
            let _ = write_u32(buf, off + 8, obj.epoch);
        }
    }
}

fn read_edge_src_16(buf: &[u8], off: usize) -> EdgeSrc {
    match read_u8(buf, off) {
        1 => EdgeSrc::Global(read_u8(buf, off + 1)),
        2 => EdgeSrc::FiberReg {
            fiber: read_u8(buf, off + 1),
            reg: read_u8(buf, off + 2),
        },
        _ => EdgeSrc::HeapField {
            obj: ObjRef {
                slot: read_u16(buf, off + 4),
                epoch: read_u32(buf, off + 8),
            },
            field: read_u8(buf, off + 1),
        },
    }
}

fn write_om_edge(
    buf: &mut [u8],
    table_off: usize,
    idx: usize,
    src: EdgeSrc,
    target_pid: u16,
    target: ObjRef,
) {
    let off = table_off + idx * OM_EDGE_STRIDE;
    write_edge_src_16(buf, off, src);
    let _ = write_u16(buf, off + 16, target.slot);
    let _ = write_u16(buf, off + 18, target_pid);
    let _ = write_u32(buf, off + 20, target.epoch);
}

#[derive(Clone, Copy, Debug)]
pub struct OmEdge {
    pub src: EdgeSrc,
    pub target_phys_id: u16,
    pub target: ObjRef,
}

fn read_om_edge(buf: &[u8], table_off: usize, idx: usize) -> OmEdge {
    let off = table_off + idx * OM_EDGE_STRIDE;
    OmEdge {
        src: read_edge_src_16(buf, off),
        target_phys_id: read_u16(buf, off + 18),
        target: ObjRef {
            slot: read_u16(buf, off + 16),
            epoch: read_u32(buf, off + 20),
        },
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OracleMonitorSummary {
    pub live_slot_mask: u64,
    pub bad_count: u16,
    pub bad_target_slot_mask: u64,
    pub strong_status: StrongStatus,
    pub strong_count: u16,
    pub strong_slot_mask: u64,
    pub weak_status: WeakStatus,
    pub fatal_count: u16,
    pub weak_slot_mask: u64,
    pub card_coverage_status: CardCoverageStatus,
    pub missing_cards_mask: u64,
    pub missing_cards_count: u8,
}

pub fn om_read_bad_edge(om: &[u8], idx: usize) -> OmEdge {
    read_om_edge(om, OM_OFF_BAD_EDGES, idx)
}

pub fn om_read_strong_edge(om: &[u8], idx: usize) -> PointerEdge {
    let e = read_om_edge(om, OM_OFF_STRONG_EDGES, idx);
    PointerEdge {
        src: e.src,
        target: e.target,
    }
}

pub fn om_read_fatal_edge(om: &[u8], idx: usize) -> PointerEdge {
    let e = read_om_edge(om, OM_OFF_FATAL_EDGES, idx);
    PointerEdge {
        src: e.src,
        target: e.target,
    }
}

/// Reconstructs the exact BFS witness path for `bad_idx` into `out` (`<= 65` edges), returning length.
pub fn om_reconstruct_witness_path(om: &[u8], bad_idx: usize, out: &mut [EdgeSrc; 65]) -> usize {
    let bad = om_read_bad_edge(om, bad_idx);
    let mut len = 0usize;
    out[len] = bad.src;
    len += 1;
    let mut cur_src = bad.src;
    while let EdgeSrc::HeapField { obj, .. } = cur_src {
        if len >= 65 {
            break;
        }
        let s = usize::from(obj.slot);
        if s >= MAX_SLOTS {
            break;
        }
        let p_edge = read_edge_src_16(om, OM_OFF_PRED_EDGES + s * 16);
        out[len] = p_edge;
        len += 1;
        let p_slot = read_u8(om, OM_OFF_PRED_SLOT + s);
        if p_slot == 0xFF {
            break;
        }
        cur_src = p_edge;
    }
    out[..len].reverse();
    len
}

#[allow(clippy::too_many_arguments)]
fn oracle_visit_edge(
    frame: &DecodedFrame,
    total_slots: usize,
    phys_lookup: &impl Fn(u16) -> ObjRef,
    src: EdgeSrc,
    parent_slot: u8,
    target_pid: u16,
    live_mask: &mut u64,
    visited_mask: &mut u64,
    bad_count: &mut u16,
    bad_slot_mask: &mut u64,
    q_tail: &mut usize,
    om_buf: &mut [u8],
) {
    if target_pid == ID_SENTINEL_NONE {
        return;
    }
    let target = phys_lookup(target_pid);
    let s_idx = usize::from(target.slot);
    if s_idx < total_slots {
        let sl = frame.slots[s_idx];
        if sl.occupied && sl.own_phys_id == target_pid {
            let bit = 1u64 << s_idx;
            *live_mask |= bit;
            if (*visited_mask & bit) == 0 {
                *visited_mask |= bit;
                write_edge_src_16(om_buf, OM_OFF_PRED_EDGES + s_idx * 16, src);
                let _ = write_u8(om_buf, OM_OFF_PRED_SLOT + s_idx, parent_slot);
                if *q_tail < MAX_SLOTS {
                    let _ = write_u16(om_buf, OM_OFF_BFS_QUEUE + *q_tail * 2, s_idx as u16);
                    *q_tail += 1;
                }
            }
            return;
        }
    }
    if usize::from(*bad_count) < MAX_SOURCE_EDGES {
        write_om_edge(
            om_buf,
            OM_OFF_BAD_EDGES,
            usize::from(*bad_count),
            src,
            target_pid,
            target,
        );
        *bad_count += 1;
        if s_idx < MAX_SLOTS {
            *bad_slot_mask |= 1u64 << s_idx;
        }
    }
}

/// Runs the collector-blind `SafetyOracle` over a frame (or live VM projection) strictly in `W_ORACLE_MON`.
/// By type construction, inspects ONLY `total_slots`, `active_fibers`, `globals`, `fiber_regs`, and
/// slot occupancy + `(slot, epoch)` + outgoing fields — NEVER tri-color bits, worklists, cards, or forwarding!
pub fn eval_oracle_from_frame(
    frame: &DecodedFrame,
    phys_lookup: impl Fn(u16) -> ObjRef,
    om: &mut [u8],
) -> (u64, u16, u64) {
    let mut live_mask = 0u64;
    let mut visited_mask = 0u64;
    let mut bad_count = 0u16;
    let mut bad_slot_mask = 0u64;
    let mut q_head = 0usize;
    let mut q_tail = 0usize;
    om[OM_OFF_PRED_SLOT..OM_OFF_PRED_SLOT + MAX_SLOTS].fill(0xFF);

    let total_slots = usize::from(frame.total_slots).min(MAX_SLOTS);
    let active_fibers = usize::from(frame.active_fibers).min(MAX_FIBERS_CAPACITY);

    for g in 0..NUM_GLOBALS {
        let pid = frame.global_ids[g];
        if pid != 0 {
            oracle_visit_edge(
                frame,
                total_slots,
                &phys_lookup,
                EdgeSrc::Global(g as u8),
                0xFF,
                pid,
                &mut live_mask,
                &mut visited_mask,
                &mut bad_count,
                &mut bad_slot_mask,
                &mut q_tail,
                om,
            );
        }
    }
    for fi in 0..active_fibers {
        for r in 0..NUM_FIBER_REGS {
            let pid = frame.fiber_reg_ids[fi][r];
            if pid != 0 {
                oracle_visit_edge(
                    frame,
                    total_slots,
                    &phys_lookup,
                    EdgeSrc::FiberReg {
                        fiber: fi as u8,
                        reg: r as u8,
                    },
                    0xFF,
                    pid,
                    &mut live_mask,
                    &mut visited_mask,
                    &mut bad_count,
                    &mut bad_slot_mask,
                    &mut q_tail,
                    om,
                );
            }
        }
    }

    while q_head < q_tail {
        let s_idx = usize::from(read_u16(om, OM_OFF_BFS_QUEUE + q_head * 2));
        q_head += 1;
        let sl = frame.slots[s_idx];
        let obj = phys_lookup(sl.own_phys_id);
        for f_idx in 0..NUM_OBJECT_FIELDS {
            let pid = sl.field_phys_ids[f_idx];
            if pid != 0 {
                oracle_visit_edge(
                    frame,
                    total_slots,
                    &phys_lookup,
                    EdgeSrc::HeapField {
                        obj,
                        field: f_idx as u8,
                    },
                    s_idx as u8,
                    pid,
                    &mut live_mask,
                    &mut visited_mask,
                    &mut bad_count,
                    &mut bad_slot_mask,
                    &mut q_tail,
                    om,
                );
            }
        }
    }

    (live_mask, bad_count, bad_slot_mask)
}

/// Runs both `SafetyOracle` and root-aware `InvariantMonitor` over a `DecodedFrame` in `W_ORACLE_MON`.
pub fn eval_oracle_and_monitor_from_frame(
    frame: &DecodedFrame,
    phys_lookup: impl Fn(u16) -> ObjRef,
    om: &mut [u8],
    hw: &mut SpanHighWater,
) -> OracleMonitorSummary {
    let (live_slot_mask, bad_count, bad_target_slot_mask) =
        eval_oracle_from_frame(frame, &phys_lookup, om);

    let total_slots = usize::from(frame.total_slots).min(MAX_SLOTS);
    let active_fibers = usize::from(frame.active_fibers).min(MAX_FIBERS_CAPACITY);
    let oracle_bfs_nodes = live_slot_mask.count_ones() as usize;

    // 1. Card coverage evaluation
    let (card_coverage_status, missing_cards_mask, missing_cards_count) =
        if let Some(gc) = frame.generational {
            let mut missing_mask = 0u64;
            let nurs = usize::from(gc.nursery_slots);
            for s_idx in nurs..total_slots {
                let sl = frame.slots[s_idx];
                if sl.occupied {
                    let mut has_live_young = false;
                    for &fpid in &sl.field_phys_ids {
                        if fpid != 0 {
                            let t = phys_lookup(fpid);
                            let ts = usize::from(t.slot);
                            if ts < nurs
                                && ts < total_slots
                                && frame.slots[ts].occupied
                                && frame.slots[ts].own_phys_id == fpid
                            {
                                has_live_young = true;
                                break;
                            }
                        }
                    }
                    if has_live_young {
                        let c_idx = (s_idx - nurs) >> usize::from(gc.card_shift);
                        if c_idx < usize::from(frame.num_cards)
                            && frame.cards[c_idx] == CardState::Clean
                        {
                            missing_mask |= 1u64 << c_idx;
                        }
                    }
                }
            }
            let cnt = missing_mask.count_ones() as u8;
            let st = if cnt == 0 {
                CardCoverageStatus::Ok
            } else {
                CardCoverageStatus::Breach
            };
            (st, missing_mask, cnt)
        } else {
            (CardCoverageStatus::NotApplicable, 0u64, 0u8)
        };

    // 2. Strong / Weak tri-color monitor (strictly only in active marking phases!)
    let monitor_active = matches!(
        frame.phase,
        CollectorPhase::MarkStartStw
            | CollectorPhase::Marking
            | CollectorPhase::WaitingForMarkTerm
            | CollectorPhase::MarkTermStw
    );
    if !monitor_active {
        let om_measured = usize::from(bad_count) * OM_EDGE_STRIDE
            + oracle_bfs_nodes * 16
            + total_slots
            + oracle_bfs_nodes * 2;
        hw.record_oracle_mon(om_measured);
        return OracleMonitorSummary {
            live_slot_mask,
            bad_count,
            bad_target_slot_mask,
            strong_status: StrongStatus::NotApplicable,
            strong_count: 0,
            strong_slot_mask: 0,
            weak_status: WeakStatus::NotApplicable,
            fatal_count: 0,
            weak_slot_mask: 0,
            card_coverage_status,
            missing_cards_mask,
            missing_cards_count,
        };
    }

    let is_valid_white_slot = |pid: u16| -> Option<(usize, ObjRef)> {
        if pid == 0 {
            return None;
        }
        let t = phys_lookup(pid);
        let ts = usize::from(t.slot);
        if ts < total_slots
            && frame.slots[ts].occupied
            && frame.slots[ts].own_phys_id == pid
            && frame.slots[ts].color == TriColor::White
        {
            Some((ts, t))
        } else {
            None
        }
    };

    let mut strong_count = 0u16;
    let mut strong_slot_mask = 0u64;
    let mut protected_white_mask = 0u64;
    let mut wq_head = 0usize;
    let mut wq_tail = 0usize;

    // Globals
    for g in 0..NUM_GLOBALS {
        let pid = frame.global_ids[g];
        if let Some((ts, t)) = is_valid_white_slot(pid) {
            match frame.global_root_color {
                RootColor::BlackRoot => {
                    if usize::from(strong_count) < MAX_SOURCE_EDGES {
                        write_om_edge(
                            om,
                            OM_OFF_STRONG_EDGES,
                            usize::from(strong_count),
                            EdgeSrc::Global(g as u8),
                            pid,
                            t,
                        );
                        strong_count += 1;
                        strong_slot_mask |= 1u64 << ts;
                    }
                }
                RootColor::GrayRoot => {
                    let bit = 1u64 << ts;
                    if (protected_white_mask & bit) == 0 {
                        protected_white_mask |= bit;
                        let _ = write_u16(om, OM_OFF_BFS_QUEUE + wq_tail * 2, ts as u16);
                        wq_tail += 1;
                    }
                }
            }
        }
    }

    // Fiber registers
    for fi in 0..active_fibers {
        let rc = frame.fibers[fi].root_color;
        for r in 0..NUM_FIBER_REGS {
            let pid = frame.fiber_reg_ids[fi][r];
            if let Some((ts, t)) = is_valid_white_slot(pid) {
                match rc {
                    RootColor::BlackRoot => {
                        if usize::from(strong_count) < MAX_SOURCE_EDGES {
                            write_om_edge(
                                om,
                                OM_OFF_STRONG_EDGES,
                                usize::from(strong_count),
                                EdgeSrc::FiberReg {
                                    fiber: fi as u8,
                                    reg: r as u8,
                                },
                                pid,
                                t,
                            );
                            strong_count += 1;
                            strong_slot_mask |= 1u64 << ts;
                        }
                    }
                    RootColor::GrayRoot => {
                        let bit = 1u64 << ts;
                        if (protected_white_mask & bit) == 0 {
                            protected_white_mask |= bit;
                            let _ = write_u16(om, OM_OFF_BFS_QUEUE + wq_tail * 2, ts as u16);
                            wq_tail += 1;
                        }
                    }
                }
            }
        }
    }

    // Heap fields
    for s_idx in 0..total_slots {
        let sl = frame.slots[s_idx];
        if !sl.occupied {
            continue;
        }
        let obj = phys_lookup(sl.own_phys_id);
        for f_idx in 0..NUM_OBJECT_FIELDS {
            let pid = sl.field_phys_ids[f_idx];
            if let Some((ts, t)) = is_valid_white_slot(pid) {
                match sl.color {
                    TriColor::Black => {
                        if usize::from(strong_count) < MAX_SOURCE_EDGES {
                            write_om_edge(
                                om,
                                OM_OFF_STRONG_EDGES,
                                usize::from(strong_count),
                                EdgeSrc::HeapField {
                                    obj,
                                    field: f_idx as u8,
                                },
                                pid,
                                t,
                            );
                            strong_count += 1;
                            strong_slot_mask |= 1u64 << ts;
                        }
                    }
                    TriColor::Gray => {
                        let bit = 1u64 << ts;
                        if (protected_white_mask & bit) == 0 {
                            protected_white_mask |= bit;
                            let _ = write_u16(om, OM_OFF_BFS_QUEUE + wq_tail * 2, ts as u16);
                            wq_tail += 1;
                        }
                    }
                    TriColor::White => {}
                }
            }
        }
    }

    // BFS over White->White edges from protected_white
    while wq_head < wq_tail {
        let ws = usize::from(read_u16(om, OM_OFF_BFS_QUEUE + wq_head * 2));
        wq_head += 1;
        let sl = frame.slots[ws];
        for f_idx in 0..NUM_OBJECT_FIELDS {
            let cpid = sl.field_phys_ids[f_idx];
            if let Some((cs, _)) = is_valid_white_slot(cpid) {
                let bit = 1u64 << cs;
                if (protected_white_mask & bit) == 0 {
                    protected_white_mask |= bit;
                    if wq_tail < MAX_SLOTS {
                        let _ = write_u16(om, OM_OFF_BFS_QUEUE + wq_tail * 2, cs as u16);
                        wq_tail += 1;
                    }
                }
            }
        }
    }

    // Fatal unguarded edges = strong_breach_edges whose target is not in protected_white
    let mut fatal_count = 0u16;
    let mut weak_slot_mask = 0u64;
    for i in 0..usize::from(strong_count) {
        let e = read_om_edge(om, OM_OFF_STRONG_EDGES, i);
        let ts = usize::from(e.target.slot);
        if (protected_white_mask & (1u64 << ts)) == 0 {
            write_om_edge(
                om,
                OM_OFF_FATAL_EDGES,
                usize::from(fatal_count),
                e.src,
                e.target_phys_id,
                e.target,
            );
            fatal_count += 1;
            weak_slot_mask |= 1u64 << ts;
        }
    }

    let om_measured =
        (usize::from(bad_count) + usize::from(strong_count) + usize::from(fatal_count))
            * OM_EDGE_STRIDE
            + oracle_bfs_nodes * 16
            + total_slots
            + oracle_bfs_nodes.max(wq_tail) * 2;
    hw.record_oracle_mon(om_measured);

    OracleMonitorSummary {
        live_slot_mask,
        bad_count,
        bad_target_slot_mask,
        strong_status: if strong_count == 0 {
            StrongStatus::Ok
        } else {
            StrongStatus::Breach
        },
        strong_count,
        strong_slot_mask,
        weak_status: if fatal_count == 0 {
            WeakStatus::Ok
        } else {
            WeakStatus::Fatal
        },
        fatal_count,
        weak_slot_mask,
        card_coverage_status,
        missing_cards_mask,
        missing_cards_count,
    }
}

/// Reconstructs ordered `PrecisionFault`s from a frame's retained list + per-ordinal masks.
pub fn reconstruct_frame_precision_faults(
    bank: &[u8],
    frame: &DecodedFrame,
    out: &mut [PrecisionFault; MAX_PRECISION_REASONS],
) -> usize {
    if (frame.transition_flags & TFLAG_CYCLE_END_PRESENT) == 0 {
        return 0;
    }
    let cycle = frame.cycle_end_cycle;
    let mut count = 0usize;
    let r_cnt = usize::from(frame.retained_count).min(MAX_SLOTS);
    for ord in 0..r_cnt {
        let bit = 1u64 << ord;
        let pid = frame.retained_phys_ids[ord];
        let prec = bank_read_phys(bank, pid);
        let lrec = bank_read_logical(bank, prec.logical_id);
        let target = prec.obj_ref();
        let alloc_seq = lrec.alloc_seq;
        // Exact baseline order from `InvariantMonitor::evaluate_cycle_end`:
        if (frame.masks[5] & bit) != 0 && count < MAX_PRECISION_REASONS {
            out[count] = PrecisionFault::CrossCycleFloatingRetention {
                target,
                alloc_seq,
                cycle,
            };
            count += 1;
        }
        if (frame.masks[3] & bit) != 0 && count < MAX_PRECISION_REASONS {
            out[count] = PrecisionFault::OverRetainedGarbage {
                target,
                alloc_seq,
                cycle,
            };
            count += 1;
        }
        if (frame.masks[4] & bit) != 0 && count < MAX_PRECISION_REASONS {
            out[count] = PrecisionFault::QuiescentFloatingGarbage {
                target,
                alloc_seq,
                cycle,
            };
            count += 1;
        }
    }
    count
}

/// Determines `SafetyFaultCause` for a target `phys_id` at `cursor` using only timed events `<= cursor`!
pub fn safety_cause_for_phys_at_step(bank: &[u8], pid: u16, cursor: u16) -> SafetyFaultCause {
    let rec = bank_read_phys(bank, pid);
    if rec.audit_index != AUDIT_SENTINEL_NONE
        && rec.retired_step != STEP_SENTINEL_NONE
        && rec.retired_step <= cursor
    {
        let aud = bank_read_audit(bank, rec.audit_index);
        if aud.step <= u32::from(cursor) {
            return match aud.tag {
                AUDIT_TAG_SWEPT_MAJOR => SafetyFaultCause::MajorSweep,
                AUDIT_TAG_RECLAIMED_NURSERY => SafetyFaultCause::NurseryReclaim,
                AUDIT_TAG_PROMOTED_NURSERY => {
                    let dst = bank_read_phys(bank, aud.promoted_phys_id);
                    SafetyFaultCause::StaleUnforwarded {
                        promoted_to: dst.obj_ref(),
                    }
                }
                _ => SafetyFaultCause::UnknownReclaim,
            };
        }
    }
    SafetyFaultCause::UntrackedInvalid
}

/// Returns true iff `target_pid` was ALREADY a bad reachable reference target at frame 0.
/// Performs a bounded 64-slot stack BFS on frame 0 without mutating `W_ORACLE_MON`.
pub fn is_bad_reachable_target_in_frame0(bank: &[u8], target_pid: u16) -> bool {
    if target_pid == 0 {
        return false;
    }
    let Ok(f0) = bank_read_frame(bank, 0) else {
        return false;
    };
    if f0.masks[8] == 0 {
        return false;
    }
    let total_slots = usize::from(f0.total_slots).min(MAX_SLOTS);
    let active_fibers = usize::from(f0.active_fibers).min(MAX_FIBERS_CAPACITY);
    let mut visited = 0u64;
    let mut queue = [0u8; MAX_SLOTS];
    let mut qh = 0usize;
    let mut qt = 0usize;

    let visit =
        |pid: u16, visited: &mut u64, queue: &mut [u8; MAX_SLOTS], qt: &mut usize| -> bool {
            if pid == 0 {
                return false;
            }
            let t = bank_read_phys(bank, pid).obj_ref();
            let s = usize::from(t.slot);
            if s < total_slots && f0.slots[s].occupied && f0.slots[s].own_phys_id == pid {
                let bit = 1u64 << s;
                if (*visited & bit) == 0 {
                    *visited |= bit;
                    if *qt < MAX_SLOTS {
                        queue[*qt] = s as u8;
                        *qt += 1;
                    }
                }
                false
            } else {
                pid == target_pid
            }
        };

    for g in 0..NUM_GLOBALS {
        if visit(f0.global_ids[g], &mut visited, &mut queue, &mut qt) {
            return true;
        }
    }
    for fi in 0..active_fibers {
        for r in 0..NUM_FIBER_REGS {
            if visit(f0.fiber_reg_ids[fi][r], &mut visited, &mut queue, &mut qt) {
                return true;
            }
        }
    }
    while qh < qt {
        let s = usize::from(queue[qh]);
        qh += 1;
        for f_idx in 0..NUM_OBJECT_FIELDS {
            if visit(
                f0.slots[s].field_phys_ids[f_idx],
                &mut visited,
                &mut queue,
                &mut qt,
            ) {
                return true;
            }
        }
    }
    false
}

/// Reconstructs ALL `newly_classified_faults` observed at `cursor` (exact original order, up to
/// `MAX_SOURCE_EDGES = 272` with zero 64-target truncation!). When `exclude_frame0_bad` is true,
/// targets that were already invalid at frame 0 are omitted from level-2 new-fault announcements
/// at `cursor == 1` (and shown as persistent invalid references instead) without altering the
/// classifier.
pub fn reconstruct_newly_classified_at_step(
    bank: &[u8],
    cursor: u16,
    om: &[u8],
    bad_count: u16,
    exclude_frame0_bad: bool,
    out: &mut [ProjectedSafetyFault; MAX_SOURCE_EDGES],
) -> usize {
    let mut n = 0usize;
    let mut seen_pids = [0u16; MAX_SOURCE_EDGES];
    for i in 0..usize::from(bad_count) {
        let e = om_read_bad_edge(om, i);
        let pid = e.target_phys_id;
        if pid == 0 {
            continue;
        }
        let rec = bank_read_phys(bank, pid);
        if rec.first_fault_step != cursor {
            continue;
        }
        if exclude_frame0_bad && cursor == 1 && is_bad_reachable_target_in_frame0(bank, pid) {
            continue;
        }
        // Only emit once per distinct target identity (matching `seen_bad_targets.insert`)
        if seen_pids[..n].contains(&pid) {
            continue;
        }
        if n >= MAX_SOURCE_EDGES {
            break;
        }
        seen_pids[n] = pid;
        let cause = safety_cause_for_phys_at_step(bank, pid, cursor);
        let (alloc_seq, freed_at_step) = if rec.audit_index != AUDIT_SENTINEL_NONE
            && rec.retired_step != STEP_SENTINEL_NONE
            && rec.retired_step <= cursor
        {
            let aud = bank_read_audit(bank, rec.audit_index);
            (Some(aud.alloc_seq), Some(aud.step))
        } else {
            (None, None)
        };
        out[n] = ProjectedSafetyFault {
            target: e.target,
            alloc_seq,
            freed_at_step,
            bad_edge_src: e.src,
            cause,
            ordinal: n as u16,
        };
        n += 1;
    }
    n
}

// ---------- Live Fixed-Span VM Struct (~2 KiB on stack, dictionary + sets inside `W_VM_LANE`) ----------

#[derive(Clone, Copy, Debug)]
pub struct LaneSlot {
    pub occupied: bool,
    pub own_phys_id: u16,
    pub logical_id: u16,
    pub epoch: u32,
    pub alloc_seq: u32,
    pub label_id: u16,
    pub color: TriColor,
    pub fields: [u16; NUM_OBJECT_FIELDS],
    pub next_epoch: u32,
}

impl Default for LaneSlot {
    fn default() -> Self {
        Self {
            occupied: false,
            own_phys_id: 0,
            logical_id: 0,
            epoch: 0,
            alloc_seq: 0,
            label_id: 0,
            color: TriColor::White,
            fields: [0; NUM_OBJECT_FIELDS],
            next_epoch: 1,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct LaneFiber {
    pub pc: u32,
    pub prog_len: u32,
    pub unlocked_len: u32,
    pub state: FiberState,
    pub barrier_scan_state: FiberScanState,
    pub root_color: RootColor,
    pub regs: [u16; NUM_FIBER_REGS],
    pub pending_parked_retry: bool,
    pub wait_ops_since_request: u32,
}

impl Default for LaneFiber {
    fn default() -> Self {
        Self {
            pc: 0,
            prog_len: 0,
            unlocked_len: 0,
            state: FiberState::Idle,
            barrier_scan_state: FiberScanState::Unscanned,
            root_color: RootColor::GrayRoot,
            regs: [0; NUM_FIBER_REGS],
            pending_parked_retry: false,
            wait_ops_since_request: 0,
        }
    }
}

impl LaneFiber {
    #[inline]
    pub fn effective_len(&self) -> usize {
        (self.unlocked_len as usize).min(self.prog_len as usize)
    }
}

pub struct LaneVm {
    pub policy: CollectorPolicy,
    pub total_slots: u16,
    pub active_fibers: u8,
    pub next_alloc_seq: u32,
    pub generational: Option<GenerationalConfig>,
    pub cards: [CardState; MAX_CARDS],
    pub num_cards: u8,
    pub step_index: u32,
    pub cycle_index: u32,
    pub phase: CollectorPhase,
    pub safepoint_requested: Option<SafepointTarget>,
    pub minor_scavenge_deferred: bool,
    pub halted_scavenge_fault: Option<VmFault>,
    pub global_root_color: RootColor,
    pub globals: [u16; NUM_GLOBALS],
    pub fibers: [LaneFiber; MAX_FIBERS_CAPACITY],
    pub slots: [LaneSlot; MAX_SLOTS],
    pub worklist: [u16; MAX_WORKLIST],
    pub wl_head: u8,
    pub wl_len: u8,
    pub counters: ModeledCounters,
    pub phys_count: u16,
    pub logical_count: u16,
    pub audit_count: u16,
    pub cycle_retained: [(u16, u16); MAX_SLOTS], // (phys_id, logical_id)
    pub cycle_retained_len: u8,
    pub cycle_mutator_ops: u32,
    pub pre_sweep_occupied_count: u16,
    pub cycle_mark_pops: u32,
    pub cycle_shaded_count: u16,
    pub total_safety_faults: u32,
    pub total_precision_faults: u32,
    pub final_vm_fault: Option<VmFault>,
    pub last_digest: [u8; 32],
}

impl LaneVm {
    pub fn new_empty() -> Self {
        Self {
            policy: CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            total_slots: 1,
            active_fibers: 1,
            next_alloc_seq: 0,
            generational: None,
            cards: [CardState::Clean; MAX_CARDS],
            num_cards: 0,
            step_index: 0,
            cycle_index: 0,
            phase: CollectorPhase::Idle,
            safepoint_requested: None,
            minor_scavenge_deferred: false,
            halted_scavenge_fault: None,
            global_root_color: RootColor::GrayRoot,
            globals: [0; NUM_GLOBALS],
            fibers: [LaneFiber::default(); MAX_FIBERS_CAPACITY],
            slots: [LaneSlot::default(); MAX_SLOTS],
            worklist: [0; MAX_WORKLIST],
            wl_head: 0,
            wl_len: 0,
            counters: ModeledCounters::default(),
            phys_count: 0,
            logical_count: 0,
            audit_count: 0,
            cycle_retained: [(0, 0); MAX_SLOTS],
            cycle_retained_len: 0,
            cycle_mutator_ops: 0,
            pre_sweep_occupied_count: 0,
            cycle_mark_pops: 0,
            cycle_shaded_count: 0,
            total_safety_faults: 0,
            total_precision_faults: 0,
            final_vm_fault: None,
            last_digest: [0u8; 32],
        }
    }

    /// Runtime-measured bytes actively occupied across `W_VM_LANE` subregions.
    pub fn measured_lane_bytes(&self) -> usize {
        let phys_b = (usize::from(self.phys_count) + 1) * BANK_PHYS_STRIDE;
        let log_b = (usize::from(self.logical_count) + 1) * BANK_LOGICAL_STRIDE;
        let aud_b = usize::from(self.audit_count) * BANK_AUDIT_STRIDE;
        let prog_b =
            (self.fibers[0].prog_len as usize + self.fibers[1].prog_len as usize) * PROG_OP_STRIDE;
        let max_id = usize::from(self.phys_count.max(self.logical_count));
        let plane_b = 11 * ((max_id >> 3) + 1);
        let hash_b = usize::from(self.phys_count) * 4 + usize::from(self.logical_count) * 4;
        phys_b + log_b + aud_b + prog_b + plane_b + hash_b
    }

    fn clear_lane_tables(lane: &mut [u8]) {
        lane[LANE_OFF_PHYS..LANE_OFF_PHYS + BANK_PHYS_STRIDE].fill(0);
        lane[LANE_OFF_LOGICAL..LANE_OFF_LOGICAL + BANK_LOGICAL_STRIDE].fill(0);
        lane[LANE_OFF_SETS..LANE_OFF_SETS + 131_072].fill(0);
    }

    fn register_phys_ref_only(
        &mut self,
        lane: &mut [u8],
        target: ObjRef,
        step: u16,
    ) -> Result<u16, FixedError> {
        if let Some(pid) = lane_lookup_phys(lane, target) {
            return Ok(pid);
        }
        let next = self.phys_count + 1;
        if usize::from(next) > MAX_DISTINCT_REFS {
            return Err(FixedError::exec("physical identity capacity 8592 exceeded"));
        }
        self.phys_count = next;
        lane_write_phys(
            lane,
            next,
            PhysRecord {
                slot: target.slot,
                epoch: target.epoch,
                logical_id: ID_SENTINEL_NONE,
                birth_step: STEP_SENTINEL_NONE,
                retired_step: STEP_SENTINEL_NONE,
                audit_index: AUDIT_SENTINEL_NONE,
                first_fault_step: STEP_SENTINEL_NONE,
                first_offending_src_ord: STEP_SENTINEL_NONE,
                flags: PFLAG_INITIAL_REF_ONLY,
                first_bad_src_kind: 0,
                first_bad_src_a: 0,
                first_bad_src_b: 0,
                first_bad_src_phys_id: 0,
                first_seen_step: step,
            },
        )?;
        lane_insert_phys_hash(lane, target.slot, target.epoch, next)?;
        Ok(next)
    }

    fn register_new_logical(
        &mut self,
        lane: &mut [u8],
        alloc_seq: u32,
        label_id: u16,
        birth_step: u16,
    ) -> Result<u16, FixedError> {
        let next = self.logical_count + 1;
        if usize::from(next) > MAX_LOGICAL_OBJECTS {
            return Err(FixedError::exec("logical object capacity 4160 exceeded"));
        }
        self.logical_count = next;
        lane_write_logical(
            lane,
            next,
            LogicalRecord {
                alloc_seq,
                label_id,
                first_shade: None,
                first_shade_cycle: 0,
                promotion_step: STEP_SENTINEL_NONE,
                nepotism_start_step: STEP_SENTINEL_NONE,
                nepotism_end_step: STEP_SENTINEL_NONE,
                flags: 0,
                birth_step,
            },
        )?;
        lane_insert_logical_hash(lane, alloc_seq, next)?;
        Ok(next)
    }

    fn register_occupied_phys(
        &mut self,
        lane: &mut [u8],
        target: ObjRef,
        logical_id: u16,
        birth_step: u16,
        extra_flags: u16,
    ) -> Result<u16, FixedError> {
        if let Some(pid) = lane_lookup_phys(lane, target) {
            let mut rec = lane_read_phys(lane, pid);
            rec.logical_id = logical_id;
            rec.birth_step = birth_step;
            rec.flags |= PFLAG_EVER_OCCUPIED | extra_flags;
            lane_write_phys(lane, pid, rec)?;
            return Ok(pid);
        }
        let next = self.phys_count + 1;
        if usize::from(next) > MAX_DISTINCT_REFS {
            return Err(FixedError::exec("physical identity capacity 8592 exceeded"));
        }
        self.phys_count = next;
        lane_write_phys(
            lane,
            next,
            PhysRecord {
                slot: target.slot,
                epoch: target.epoch,
                logical_id,
                birth_step,
                retired_step: STEP_SENTINEL_NONE,
                audit_index: AUDIT_SENTINEL_NONE,
                first_fault_step: STEP_SENTINEL_NONE,
                first_offending_src_ord: STEP_SENTINEL_NONE,
                flags: PFLAG_EVER_OCCUPIED | extra_flags,
                first_bad_src_kind: 0,
                first_bad_src_a: 0,
                first_bad_src_b: 0,
                first_bad_src_phys_id: 0,
                first_seen_step: birth_step,
            },
        )?;
        lane_insert_phys_hash(lane, target.slot, target.epoch, next)?;
        Ok(next)
    }

    fn push_audit(&mut self, lane: &mut [u8], rec: AuditRecord) -> Result<u16, FixedError> {
        let idx = self.audit_count;
        if usize::from(idx) >= BANK_AUDIT_CAPACITY {
            return Err(FixedError::exec("audit capacity 8320 exceeded"));
        }
        lane_write_audit(lane, idx, rec)?;
        self.audit_count = idx + 1;
        Ok(idx)
    }

    /// Initializes `LaneVm` from a bank's tape (initial state + programs + unlocked lengths), overriding `policy`.
    pub fn init_from_bank_tape(
        bank: &[u8],
        policy: CollectorPolicy,
        lane: &mut [u8],
    ) -> Result<Self, FixedError> {
        if lane.len() < W_VM_LANE_BYTES {
            return Err(FixedError::exec("W_VM_LANE < 2 MiB"));
        }
        Self::clear_lane_tables(lane);
        let decoded = decode_initial_state_16k(
            &bank[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
            false,
        )?;
        let init = decoded.init;
        let p0_len = bank_prog_len(bank, 0);
        let p1_len = bank_prog_len(bank, 1);
        let u0 = u32::from(read_u16(bank, BHDR_OFF_UNLOCKED0));
        let u1 = u32::from(read_u16(bank, BHDR_OFF_UNLOCKED1));

        // Copy programs into lane
        if p0_len > 0 {
            let b = p0_len * PROG_OP_STRIDE;
            lane[LANE_OFF_PROG0..LANE_OFF_PROG0 + b]
                .copy_from_slice(&bank[BANK_OFF_PROG0..BANK_OFF_PROG0 + b]);
        }
        if p1_len > 0 {
            let b = p1_len * PROG_OP_STRIDE;
            lane[LANE_OFF_PROG1..LANE_OFF_PROG1 + b]
                .copy_from_slice(&bank[BANK_OFF_PROG1..BANK_OFF_PROG1 + b]);
        }

        let mut vm = Self::new_empty();
        vm.policy = policy;
        vm.total_slots = init.total_slots;
        vm.active_fibers = init.active_fibers;
        vm.generational = init.generational;

        // Pass 1: allocate logical & occupied phys IDs for every initial occupied slot
        let mut max_seq: Option<u32> = None;
        let n_init = usize::from(init.initial_slot_count).min(MAX_SLOTS);
        for i in 0..n_init {
            let sp = init.initial_slots[i];
            let s_idx = usize::from(sp.slot);
            if s_idx >= usize::from(vm.total_slots) {
                return Err(FixedError::schema("initial slot out of bounds"));
            }
            if vm.slots[s_idx].occupied {
                return Err(FixedError::schema("duplicate initial slot"));
            }
            let lid = vm.register_new_logical(lane, sp.alloc_seq, sp.label_id, 0)?;
            let pid = vm.register_occupied_phys(
                lane,
                ObjRef {
                    slot: sp.slot,
                    epoch: sp.epoch,
                },
                lid,
                0,
                0,
            )?;
            vm.slots[s_idx] = LaneSlot {
                occupied: true,
                own_phys_id: pid,
                logical_id: lid,
                epoch: sp.epoch,
                alloc_seq: sp.alloc_seq,
                label_id: sp.label_id,
                color: TriColor::White,
                fields: [0; NUM_OBJECT_FIELDS],
                next_epoch: 0,
            };
            max_seq = Some(max_seq.map_or(sp.alloc_seq, |cur| cur.max(sp.alloc_seq)));
        }
        vm.next_alloc_seq = max_seq.map_or(0, |s| s.saturating_add(1));

        // Pass 2: wire initial fields (including dangling / never-occupied refs!)
        for i in 0..n_init {
            let sp = init.initial_slots[i];
            let s_idx = usize::from(sp.slot);
            for f_idx in 0..NUM_OBJECT_FIELDS {
                if let Some(t) = sp.fields[f_idx] {
                    let t_pid = vm.register_phys_ref_only(lane, t, 0)?;
                    vm.slots[s_idx].fields[f_idx] = t_pid;
                }
            }
        }

        // Pass 3: wire initial globals and fiber regs
        for g in 0..NUM_GLOBALS {
            if let Some(t) = init.initial_globals[g] {
                vm.globals[g] = vm.register_phys_ref_only(lane, t, 0)?;
            }
        }
        let plens = [p0_len as u32, p1_len as u32];
        let ulens = [u0, u1];
        for fi in 0..usize::from(vm.active_fibers) {
            let eff = (ulens[fi] as usize).min(plens[fi] as usize);
            vm.fibers[fi] = LaneFiber {
                pc: 0,
                prog_len: plens[fi],
                unlocked_len: ulens[fi],
                state: if eff == 0 {
                    FiberState::Idle
                } else {
                    FiberState::Running
                },
                barrier_scan_state: FiberScanState::Unscanned,
                root_color: RootColor::GrayRoot,
                regs: [0; NUM_FIBER_REGS],
                pending_parked_retry: false,
                wait_ops_since_request: 0,
            };
            for r in 0..NUM_FIBER_REGS {
                if let Some(t) = init.initial_fiber_regs[fi][r] {
                    vm.fibers[fi].regs[r] = vm.register_phys_ref_only(lane, t, 0)?;
                }
            }
        }

        // Pass 4: initialize generational cards & counters (`Arena::enable_generational`)
        if let Some(gc) = vm.generational {
            let nc = usize::from(gc.num_cards(vm.total_slots)).min(MAX_CARDS);
            vm.num_cards = nc as u8;
            vm.counters.total_old_gen_slots = gc.old_gen_slots(vm.total_slots);
            if gc.card_barrier_enabled {
                let nurs = usize::from(gc.nursery_slots);
                for s_idx in nurs..usize::from(vm.total_slots) {
                    if vm.slots[s_idx].occupied {
                        let mut has_young = false;
                        for &fpid in &vm.slots[s_idx].fields {
                            if fpid != 0 {
                                let t = lane_read_phys(lane, fpid);
                                let ts = usize::from(t.slot);
                                if ts < nurs
                                    && vm.slots[ts].occupied
                                    && vm.slots[ts].own_phys_id == fpid
                                {
                                    has_young = true;
                                    break;
                                }
                            }
                        }
                        if has_young {
                            let c_idx = (s_idx - nurs) >> usize::from(gc.card_shift);
                            if c_idx < nc {
                                vm.cards[c_idx] = CardState::Dirty;
                            }
                        }
                    }
                }
            }
        }

        Ok(vm)
    }

    // ---------- O(1) Tail VM State Save & Restore ----------

    pub fn save_tail_state_to_bank(&self, lane: &[u8], bank: &mut [u8]) -> Result<(), FixedError> {
        let base = BANK_OFF_TAIL_VM_STATE;
        bank[base..base + BANK_TAIL_VM_STATE_BYTES].fill(0);
        // Header (64 B):
        write_u32(bank, base, 0x5456_4D32)?; // "TVM2"
        write_u32(bank, base + 4, self.cycle_mutator_ops)?;
        write_u16(bank, base + 8, self.pre_sweep_occupied_count)?;
        write_u16(bank, base + 10, self.cycle_shaded_count)?;
        write_u32(bank, base + 12, self.cycle_mark_pops)?;
        write_u32(bank, base + 16, self.total_safety_faults)?;
        write_u32(bank, base + 20, self.total_precision_faults)?;
        write_u8(bank, base + 24, self.cycle_retained_len)?;
        if let Some(VmFault::OldGenPromotionExhausted { needed, available }) =
            self.halted_scavenge_fault
        {
            write_u8(bank, base + 25, 1)?;
            write_u16(bank, base + 26, needed)?;
            write_u16(bank, base + 28, available)?;
        }
        // cycle_retained: 64 × 4 B = 256 B at +64..+320
        for i in 0..usize::from(self.cycle_retained_len).min(MAX_SLOTS) {
            let (p, l) = self.cycle_retained[i];
            write_u16(bank, base + 64 + i * 4, p)?;
            write_u16(bank, base + 64 + i * 4 + 2, l)?;
        }
        // 10 bitplanes (0..10): 10 × 2,048 B = 20,480 B at +512..+20,992 (fits in 24,576 B!)
        let planes_bytes = 10 * PLANE_BYTES;
        bank[base + 512..base + 512 + planes_bytes]
            .copy_from_slice(&lane[LANE_OFF_PLANES..LANE_OFF_PLANES + planes_bytes]);
        Ok(())
    }

    pub fn restore_tail_from_bank(bank: &[u8], lane: &mut [u8]) -> Result<Self, FixedError> {
        let fc = bank_frame_count(bank);
        if fc == 0 {
            return Err(FixedError::exec("cannot restore tail from empty bank"));
        }
        let base = BANK_OFF_TAIL_VM_STATE;
        if read_u32(bank, base) != 0x5456_4D32 {
            return Err(FixedError::exec("missing tail VM state marker"));
        }
        Self::clear_lane_tables(lane);

        // Copy phys, logical, audit, programs directly from bank into lane
        let phys_n = bank_phys_count(bank);
        let log_n = bank_logical_count(bank);
        let aud_n = bank_audit_count(bank);
        if phys_n > 0 {
            let pb = (usize::from(phys_n) + 1) * BANK_PHYS_STRIDE;
            lane[LANE_OFF_PHYS..LANE_OFF_PHYS + pb]
                .copy_from_slice(&bank[BANK_OFF_PHYS_TABLE..BANK_OFF_PHYS_TABLE + pb]);
            for pid in 1..=phys_n {
                let rec = lane_read_phys(lane, pid);
                lane_insert_phys_hash(lane, rec.slot, rec.epoch, pid)?;
            }
        }
        if log_n > 0 {
            let lb = (usize::from(log_n) + 1) * BANK_LOGICAL_STRIDE;
            lane[LANE_OFF_LOGICAL..LANE_OFF_LOGICAL + lb]
                .copy_from_slice(&bank[BANK_OFF_LOGICAL_TABLE..BANK_OFF_LOGICAL_TABLE + lb]);
            for lid in 1..=log_n {
                let rec = lane_read_logical(lane, lid);
                lane_insert_logical_hash(lane, rec.alloc_seq, lid)?;
            }
        }
        if aud_n > 0 {
            let ab = usize::from(aud_n) * BANK_AUDIT_STRIDE;
            lane[LANE_OFF_AUDIT..LANE_OFF_AUDIT + ab]
                .copy_from_slice(&bank[BANK_OFF_AUDIT_TABLE..BANK_OFF_AUDIT_TABLE + ab]);
        }
        let p0 = bank_prog_len(bank, 0);
        let p1 = bank_prog_len(bank, 1);
        if p0 > 0 {
            let b = p0 * PROG_OP_STRIDE;
            lane[LANE_OFF_PROG0..LANE_OFF_PROG0 + b]
                .copy_from_slice(&bank[BANK_OFF_PROG0..BANK_OFF_PROG0 + b]);
        }
        if p1 > 0 {
            let b = p1 * PROG_OP_STRIDE;
            lane[LANE_OFF_PROG1..LANE_OFF_PROG1 + b]
                .copy_from_slice(&bank[BANK_OFF_PROG1..BANK_OFF_PROG1 + b]);
        }

        // Restore bitplanes 0..10
        let planes_bytes = 10 * PLANE_BYTES;
        lane[LANE_OFF_PLANES..LANE_OFF_PLANES + planes_bytes]
            .copy_from_slice(&bank[base + 512..base + 512 + planes_bytes]);

        // Restore scalar + heap state from the last published frame
        let last = bank_read_frame(bank, fc - 1)?;
        let mut vm = Self::new_empty();
        vm.policy = last.policy;
        vm.total_slots = last.total_slots;
        vm.active_fibers = last.active_fibers;
        vm.next_alloc_seq = last.next_alloc_seq;
        vm.generational = last.generational;
        vm.cards = last.cards;
        vm.num_cards = last.num_cards;
        vm.step_index = last.step_index;
        vm.cycle_index = last.cycle_index;
        vm.phase = last.phase;
        vm.safepoint_requested = last.safepoint_requested;
        vm.minor_scavenge_deferred = last.minor_scavenge_deferred;
        vm.halted_scavenge_fault = if read_u8(bank, base + 25) == 1 {
            Some(VmFault::OldGenPromotionExhausted {
                needed: read_u16(bank, base + 26),
                available: read_u16(bank, base + 28),
            })
        } else {
            None
        };
        vm.global_root_color = last.global_root_color;
        vm.globals = last.global_ids;
        for fi in 0..MAX_FIBERS_CAPACITY {
            let fc_f = last.fibers[fi];
            vm.fibers[fi] = LaneFiber {
                pc: fc_f.pc,
                prog_len: if fi == 0 { p0 as u32 } else { p1 as u32 },
                unlocked_len: fc_f.unlocked_len,
                state: fc_f.state,
                barrier_scan_state: fc_f.barrier_scan_state,
                root_color: fc_f.root_color,
                regs: last.fiber_reg_ids[fi],
                pending_parked_retry: fc_f.pending_parked_retry,
                wait_ops_since_request: fc_f.wait_ops,
            };
        }
        for s_idx in 0..usize::from(vm.total_slots).min(MAX_SLOTS) {
            let sl = last.slots[s_idx];
            if sl.occupied {
                let pr = lane_read_phys(lane, sl.own_phys_id);
                let lr = lane_read_logical(lane, pr.logical_id);
                vm.slots[s_idx] = LaneSlot {
                    occupied: true,
                    own_phys_id: sl.own_phys_id,
                    logical_id: pr.logical_id,
                    epoch: pr.epoch,
                    alloc_seq: lr.alloc_seq,
                    label_id: lr.label_id,
                    color: sl.color,
                    fields: sl.field_phys_ids,
                    next_epoch: 0,
                };
            } else {
                vm.slots[s_idx] = LaneSlot {
                    occupied: false,
                    next_epoch: sl.next_epoch,
                    ..LaneSlot::default()
                };
            }
        }
        vm.worklist = last.worklist_ids;
        vm.wl_head = 0;
        vm.wl_len = last.worklist_len;
        vm.counters = last.counters;
        vm.phys_count = phys_n;
        vm.logical_count = log_n;
        vm.audit_count = aud_n;
        vm.cycle_mutator_ops = read_u32(bank, base + 4);
        vm.pre_sweep_occupied_count = read_u16(bank, base + 8);
        vm.cycle_shaded_count = read_u16(bank, base + 10);
        vm.cycle_mark_pops = read_u32(bank, base + 12);
        vm.total_safety_faults = read_u32(bank, base + 16);
        vm.total_precision_faults = read_u32(bank, base + 20);
        vm.cycle_retained_len = read_u8(bank, base + 24);
        for i in 0..usize::from(vm.cycle_retained_len).min(MAX_SLOTS) {
            vm.cycle_retained[i] = (
                read_u16(bank, base + 64 + i * 4),
                read_u16(bank, base + 64 + i * 4 + 2),
            );
        }
        vm.last_digest = last.digest;
        Ok(vm)
    }

    /// Flushes lane dictionaries (phys, logical, audit) + tail VM state into `bank` and rebuilds sorted indexes.
    pub fn flush_dictionaries_to_bank(
        &self,
        lane: &[u8],
        bank: &mut [u8],
    ) -> Result<(), FixedError> {
        if self.phys_count > 0 {
            let pb = (usize::from(self.phys_count) + 1) * BANK_PHYS_STRIDE;
            bank[BANK_OFF_PHYS_TABLE..BANK_OFF_PHYS_TABLE + pb]
                .copy_from_slice(&lane[LANE_OFF_PHYS..LANE_OFF_PHYS + pb]);
        }
        if self.logical_count > 0 {
            let lb = (usize::from(self.logical_count) + 1) * BANK_LOGICAL_STRIDE;
            bank[BANK_OFF_LOGICAL_TABLE..BANK_OFF_LOGICAL_TABLE + lb]
                .copy_from_slice(&lane[LANE_OFF_LOGICAL..LANE_OFF_LOGICAL + lb]);
        }
        if self.audit_count > 0 {
            let ab = usize::from(self.audit_count) * BANK_AUDIT_STRIDE;
            bank[BANK_OFF_AUDIT_TABLE..BANK_OFF_AUDIT_TABLE + ab]
                .copy_from_slice(&lane[LANE_OFF_AUDIT..LANE_OFF_AUDIT + ab]);
        }
        write_u16(bank, BHDR_OFF_PHYS_COUNT, self.phys_count)?;
        write_u16(bank, BHDR_OFF_LOGICAL_COUNT, self.logical_count)?;
        write_u16(bank, BHDR_OFF_AUDIT_COUNT, self.audit_count)?;
        bank_rebuild_sorted_indexes(bank)?;
        self.save_tail_state_to_bank(lane, bank)?;
        Ok(())
    }

    // ---------- Worklist Ring Helpers ----------

    #[inline]
    fn wl_is_empty(&self) -> bool {
        self.wl_len == 0
    }

    fn wl_push(&mut self, pid: u16) -> Result<(), FixedError> {
        if usize::from(self.wl_len) >= MAX_WORKLIST {
            return Err(FixedError::exec("mark worklist overflow > 64"));
        }
        let tail = (usize::from(self.wl_head) + usize::from(self.wl_len)) % MAX_WORKLIST;
        self.worklist[tail] = pid;
        self.wl_len += 1;
        Ok(())
    }

    fn wl_pop(&mut self) -> Option<u16> {
        if self.wl_len == 0 {
            return None;
        }
        let pid = self.worklist[usize::from(self.wl_head)];
        self.wl_head = ((usize::from(self.wl_head) + 1) % MAX_WORKLIST) as u8;
        self.wl_len -= 1;
        Some(pid)
    }

    fn wl_linear(&self) -> [u16; MAX_WORKLIST] {
        let mut out = [0u16; MAX_WORKLIST];
        for (i, dst) in out.iter_mut().enumerate().take(usize::from(self.wl_len)) {
            let idx = (usize::from(self.wl_head) + i) % MAX_WORKLIST;
            *dst = self.worklist[idx];
        }
        out
    }

    // ---------- Arena Helpers ----------

    #[inline]
    fn valid_slot_idx(&self, lane: &[u8], pid: u16) -> Option<usize> {
        if pid == 0 {
            return None;
        }
        let s = usize::from(lane_read_phys(lane, pid).slot);
        if s < usize::from(self.total_slots)
            && self.slots[s].occupied
            && self.slots[s].own_phys_id == pid
        {
            Some(s)
        } else {
            None
        }
    }

    fn has_free_in_range(&self, start: u16, end: u16) -> bool {
        let s = usize::from(start).min(usize::from(self.total_slots));
        let e = usize::from(end).min(usize::from(self.total_slots));
        self.slots[s..e].iter().any(|st| !st.occupied)
    }

    fn count_free_in_range(&self, start: u16, end: u16) -> u16 {
        let s = usize::from(start).min(usize::from(self.total_slots));
        let e = usize::from(end).min(usize::from(self.total_slots));
        self.slots[s..e].iter().filter(|st| !st.occupied).count() as u16
    }

    fn occupied_count(&self) -> u16 {
        self.slots[..usize::from(self.total_slots)]
            .iter()
            .filter(|s| s.occupied)
            .count() as u16
    }

    fn allocate_in_range(
        &mut self,
        lane: &mut [u8],
        start: u16,
        end: u16,
        label_id: u16,
        birth_color: TriColor,
        step: u16,
    ) -> Result<Option<(u16, u16, u32)>, FixedError> {
        let s = usize::from(start).min(usize::from(self.total_slots));
        let e = usize::from(end).min(usize::from(self.total_slots));
        for idx in s..e {
            if !self.slots[idx].occupied {
                let epoch = self.slots[idx].next_epoch;
                let alloc_seq = self.next_alloc_seq;
                let Some(next_seq) = self.next_alloc_seq.checked_add(1) else {
                    return Ok(None);
                };
                self.next_alloc_seq = next_seq;
                let lid = self.register_new_logical(lane, alloc_seq, label_id, step)?;
                let pid = self.register_occupied_phys(
                    lane,
                    ObjRef {
                        slot: idx as u16,
                        epoch,
                    },
                    lid,
                    step,
                    0,
                )?;
                self.slots[idx] = LaneSlot {
                    occupied: true,
                    own_phys_id: pid,
                    logical_id: lid,
                    epoch,
                    alloc_seq,
                    label_id,
                    color: birth_color,
                    fields: [0; NUM_OBJECT_FIELDS],
                    next_epoch: 0,
                };
                return Ok(Some((pid, lid, alloc_seq)));
            }
        }
        Ok(None)
    }

    fn promote_to_lowest_old(
        &mut self,
        lane: &mut [u8],
        logical_id: u16,
        alloc_seq: u32,
        label_id: u16,
        step: u16,
    ) -> Result<Option<u16>, FixedError> {
        let Some(gc) = self.generational else {
            return Ok(None);
        };
        let s = usize::from(gc.nursery_slots);
        let e = usize::from(self.total_slots);
        for idx in s..e {
            if !self.slots[idx].occupied {
                let epoch = self.slots[idx].next_epoch;
                let pid = self.register_occupied_phys(
                    lane,
                    ObjRef {
                        slot: idx as u16,
                        epoch,
                    },
                    logical_id,
                    step,
                    PFLAG_PROMOTED_DST,
                )?;
                self.slots[idx] = LaneSlot {
                    occupied: true,
                    own_phys_id: pid,
                    logical_id,
                    epoch,
                    alloc_seq,
                    label_id,
                    color: TriColor::White,
                    fields: [0; NUM_OBJECT_FIELDS],
                    next_epoch: 0,
                };
                return Ok(Some(pid));
            }
        }
        Ok(None)
    }

    fn free_slot(&mut self, slot: u16) -> Option<(u16, u16, u32)> {
        let idx = usize::from(slot);
        if !self.slots[idx].occupied {
            return None;
        }
        let pid = self.slots[idx].own_phys_id;
        let lid = self.slots[idx].logical_id;
        let seq = self.slots[idx].alloc_seq;
        let next_epoch = self.slots[idx].epoch.checked_add(1)?;
        self.slots[idx] = LaneSlot {
            occupied: false,
            next_epoch,
            ..LaneSlot::default()
        };
        Some((pid, lid, seq))
    }

    // ---------- Canonical `TRICOLOR_STATE_V1` Zero-Allocation Streaming BLAKE3-256 ----------

    pub fn compute_state_v1_digest(&self, lane: &[u8]) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"TRICOLOR_STATE_V1\0");
        h.update_u32_le(self.step_index);
        h.update_u32_le(self.cycle_index);
        h.update_u16_le(self.total_slots);
        h.update_u8(self.active_fibers);
        h.update_u32_le(self.next_alloc_seq);

        let pol = self.policy;
        let barrier_tag = match pol.barrier {
            HeapBarrierKind::None => 0u8,
            HeapBarrierKind::DijkstraInsert => 1,
            HeapBarrierKind::YuasaDelete => 2,
            HeapBarrierKind::HybridUnconditional => 3,
            HeapBarrierKind::Go18HybridConditional => 4,
        };
        let rs_tag = match pol.root_scan {
            RootScanMode::AtomicAllStacksStw => 0u8,
            RootScanMode::IncrementalPerFiberSafepoint => 1,
        };
        let ac_tag = match pol.alloc_color_during_mark {
            AllocMarkColor::White => 0u8,
            AllocMarkColor::Black => 1,
        };
        h.update(&[
            barrier_tag,
            rs_tag,
            u8::from(pol.mark_term_rescan_stacks),
            ac_tag,
        ]);

        let (ptag, pcur) = phase_to_tag_cursor(self.phase);
        h.update_u8(ptag);
        h.update_u16_le(pcur);

        match self.safepoint_requested {
            None => h.update(&[0u8, 0u8]),
            Some(SafepointTarget::AllFibers(r)) => h.update(&[1u8, reason_to_u8(r)]),
            Some(SafepointTarget::Fiber(f)) => h.update(&[2u8, f]),
        }

        h.update_u8(match self.global_root_color {
            RootColor::GrayRoot => 0,
            RootColor::BlackRoot => 1,
        });

        let hash_opt_pid = |h_ref: &mut Blake3Hasher, pid: u16| {
            if pid == 0 {
                h_ref.update_u8(0);
            } else {
                let rec = lane_read_phys(lane, pid);
                h_ref.update_u8(1);
                h_ref.update_u16_le(rec.slot);
                h_ref.update_u32_le(rec.epoch);
            }
        };

        for g in 0..NUM_GLOBALS {
            hash_opt_pid(&mut h, self.globals[g]);
        }

        for fi in 0..usize::from(self.active_fibers) {
            let f = &self.fibers[fi];
            h.update_u32_le(f.pc);
            match f.state {
                FiberState::Running => h.update_u8(0),
                FiberState::Parked { reason } => h.update(&[1u8, reason_to_u8(reason)]),
                FiberState::Idle => h.update_u8(2),
                FiberState::Faulted(VmFault::UseAfterFree(r)) => {
                    h.update(&[3u8, 0u8]);
                    h.update_u16_le(r.slot);
                    h.update_u32_le(r.epoch);
                }
                FiberState::Faulted(VmFault::OutOfMemory) => h.update(&[3u8, 1u8]),
                FiberState::Faulted(VmFault::InvalidRegisterRef { fiber, reg }) => {
                    h.update(&[3u8, 2u8, fiber, reg]);
                }
                FiberState::Faulted(VmFault::OldGenPromotionExhausted { needed, available }) => {
                    h.update(&[3u8, 3u8]);
                    h.update_u16_le(needed);
                    h.update_u16_le(available);
                }
            }
            h.update_u8(match f.barrier_scan_state {
                FiberScanState::Unscanned => 0,
                FiberScanState::ScannedOnce => 1,
            });
            h.update_u8(match f.root_color {
                RootColor::GrayRoot => 0,
                RootColor::BlackRoot => 1,
            });
            for r in 0..NUM_FIBER_REGS {
                hash_opt_pid(&mut h, f.regs[r]);
            }
        }

        for s_idx in 0..usize::from(self.total_slots) {
            let sl = self.slots[s_idx];
            if !sl.occupied {
                h.update_u8(0);
                h.update_u32_le(sl.next_epoch);
            } else {
                h.update_u8(1);
                h.update_u32_le(sl.epoch);
                h.update_u32_le(sl.alloc_seq);
                h.update_u16_le(sl.label_id);
                h.update_u8(sl.color as u8);
                for k in 0..NUM_OBJECT_FIELDS {
                    hash_opt_pid(&mut h, sl.fields[k]);
                }
            }
        }

        let wl = self.wl_linear();
        h.update_u16_le(u16::from(self.wl_len));
        for &pid in &wl[..usize::from(self.wl_len)] {
            let rec = lane_read_phys(lane, pid);
            h.update_u16_le(rec.slot);
            h.update_u32_le(rec.epoch);
        }

        if let Some(gc) = self.generational {
            h.update(b"GEN1");
            h.update_u16_le(gc.nursery_slots);
            h.update_u8(gc.card_shift);
            h.update_u8(gc.promotion_age);
            h.update_u8(u8::from(gc.card_barrier_enabled));
            h.update_u8(u8::from(self.minor_scavenge_deferred));
            h.update_u16_le(u16::from(self.num_cards));
            for ci in 0..usize::from(self.num_cards) {
                h.update_u8(self.cards[ci] as u8);
            }
        }

        h.finalize()
    }

    // ---------- Read-Only State Queries (Exact Parity with `Vm`) ----------

    pub fn all_fibers_at_safepoint(&self) -> bool {
        self.fibers[..usize::from(self.active_fibers)]
            .iter()
            .all(|f| f.state.is_at_safepoint())
    }

    pub fn any_fiber_scanned_once(&self) -> bool {
        self.fibers[..usize::from(self.active_fibers)]
            .iter()
            .any(|f| f.barrier_scan_state == FiberScanState::ScannedOnce)
    }

    pub fn all_fibers_scanned_once(&self) -> bool {
        self.fibers[..usize::from(self.active_fibers)]
            .iter()
            .all(|f| f.barrier_scan_state == FiberScanState::ScannedOnce)
    }

    fn first_unscanned_fiber_at_safepoint(&self) -> Option<u8> {
        for fi in 0..usize::from(self.active_fibers) {
            if self.fibers[fi].barrier_scan_state == FiberScanState::Unscanned
                && self.fibers[fi].state.is_at_safepoint()
            {
                return Some(fi as u8);
            }
        }
        None
    }

    fn first_unscanned_running_fiber(&self) -> Option<u8> {
        for fi in 0..usize::from(self.active_fibers) {
            if self.fibers[fi].barrier_scan_state == FiberScanState::Unscanned
                && self.fibers[fi].state == FiberState::Running
            {
                return Some(fi as u8);
            }
        }
        None
    }

    pub fn can_step_mutator(&self, fiber: u8) -> bool {
        let idx = usize::from(fiber);
        idx < usize::from(self.active_fibers)
            && self.fibers[idx].state == FiberState::Running
            && (self.fibers[idx].pc as usize) < self.fibers[idx].effective_len()
    }

    pub fn can_apply_legal_mutator_edit(&self, fiber: u8) -> Result<(), FixedError> {
        let idx = usize::from(fiber);
        if idx >= usize::from(self.active_fibers) {
            return Err(FixedError::exec("fiber out of bounds"));
        }
        if self.halted_scavenge_fault.is_some() {
            return Err(FixedError::exec(
                "collector halted after OldGenPromotionExhausted",
            ));
        }
        if matches!(
            self.phase,
            CollectorPhase::MarkStartStw
                | CollectorPhase::MarkTermStw
                | CollectorPhase::MinorScavengeStw
        ) {
            return Err(FixedError::exec(
                "cannot execute mutator edit during stop-the-world phase",
            ));
        }
        if self
            .safepoint_requested
            .and_then(|t| t.targets_fiber(fiber))
            .is_some()
        {
            return Err(FixedError::exec(
                "cannot edit fiber while targeted by pending safepoint",
            ));
        }
        if self.fibers[idx].pending_parked_retry {
            return Err(FixedError::exec(
                "fiber has a pending retried instruction at pc",
            ));
        }
        match self.fibers[idx].state {
            FiberState::Running => Ok(()),
            FiberState::Idle => {
                if self.phase == CollectorPhase::Idle && self.safepoint_requested.is_none() {
                    Ok(())
                } else {
                    Err(FixedError::exec(
                        "cannot resume Idle fiber unless collector is Idle",
                    ))
                }
            }
            _ => Err(FixedError::exec("cannot edit fiber in current state")),
        }
    }

    pub fn can_step_collector(&self) -> bool {
        if self.halted_scavenge_fault.is_some() {
            return false;
        }
        match self.phase {
            CollectorPhase::Idle => true,
            CollectorPhase::WaitingForMarkStart | CollectorPhase::MarkStartStw => {
                self.all_fibers_at_safepoint()
            }
            CollectorPhase::Marking => {
                self.first_unscanned_fiber_at_safepoint().is_some()
                    || (self.safepoint_requested.is_none()
                        && self.first_unscanned_running_fiber().is_some()
                        && (self.wl_is_empty() || !self.any_fiber_scanned_once()))
                    || !self.wl_is_empty()
                    || (self.safepoint_requested.is_none() && self.all_fibers_scanned_once())
            }
            CollectorPhase::WaitingForMarkTerm | CollectorPhase::MarkTermStw => {
                self.all_fibers_at_safepoint()
            }
            CollectorPhase::Sweep { cursor } => cursor < self.total_slots,
            CollectorPhase::WaitingForMinorScavenge | CollectorPhase::MinorScavengeStw => {
                self.all_fibers_at_safepoint()
            }
        }
    }

    // ---------- Build `DecodedFrame` + Run Oracle/Monitor + Update Timed Dictionary Facts ----------

    fn make_raw_decoded_frame(&self, lane: &[u8]) -> DecodedFrame {
        let mut slots = [DecodedFrameSlot {
            occupied: false,
            own_phys_id: 0,
            field_phys_ids: [0; NUM_OBJECT_FIELDS],
            color: TriColor::White,
            next_epoch: 1,
        }; MAX_SLOTS];
        for (i, dst) in slots
            .iter_mut()
            .enumerate()
            .take(usize::from(self.total_slots).min(MAX_SLOTS))
        {
            let sl = self.slots[i];
            if sl.occupied {
                *dst = DecodedFrameSlot {
                    occupied: true,
                    own_phys_id: sl.own_phys_id,
                    field_phys_ids: sl.fields,
                    color: sl.color,
                    next_epoch: 0,
                };
            } else {
                dst.next_epoch = sl.next_epoch;
            }
        }
        let mk_fib = |fi: usize| DecodedFiberCtrl {
            pc: self.fibers[fi].pc,
            prog_len: self.fibers[fi].effective_len() as u32,
            unlocked_len: self.fibers[fi].unlocked_len,
            wait_ops: self.fibers[fi].wait_ops_since_request,
            state: self.fibers[fi].state,
            barrier_scan_state: self.fibers[fi].barrier_scan_state,
            root_color: self.fibers[fi].root_color,
            pending_parked_retry: self.fibers[fi].pending_parked_retry,
        };
        let mut nep_mask = 0u64;
        for s in 0..usize::from(self.total_slots).min(MAX_SLOTS) {
            if self.slots[s].occupied && plane_get(lane, PLANE_NEPOTISM, self.slots[s].logical_id) {
                nep_mask |= 1u64 << s;
            }
        }
        DecodedFrame {
            slots,
            global_ids: self.globals,
            fiber_reg_ids: [self.fibers[0].regs, self.fibers[1].regs],
            worklist_ids: self.wl_linear(),
            worklist_len: self.wl_len,
            cards: self.cards,
            num_cards: self.num_cards,
            step_index: self.step_index,
            cycle_index: self.cycle_index,
            next_alloc_seq: self.next_alloc_seq,
            total_slots: self.total_slots,
            phase: self.phase,
            active_fibers: self.active_fibers,
            safepoint_requested: self.safepoint_requested,
            global_root_color: self.global_root_color,
            generational: self.generational,
            minor_scavenge_deferred: self.minor_scavenge_deferred,
            halted_scavenge: self.halted_scavenge_fault.is_some(),
            pre_sweep_occupied_count: self.pre_sweep_occupied_count,
            policy: self.policy,
            fibers: [mk_fib(0), mk_fib(1)],
            counters: self.counters.clone(),
            executed_op: ExecutedOp::Initial,
            fiber_fault: None,
            warning: None,
            pre_sweep_live_hit: None,
            digest: [0u8; 32],
            masks: [0, nep_mask, 0, 0, 0, 0, 0, 0, 0, 0],
            retained_phys_ids: [0u16; MAX_SLOTS],
            transition_flags: 0,
            retained_count: 0,
            floating_count: 0,
            precision_count: 0,
            newly_classified_count: 0,
            cycle_end_cycle: 0,
            cycle_end_pre_sweep_occ: 0,
            cycle_mutator_ops: self.cycle_mutator_ops,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_step_frame(
        &mut self,
        lane: &mut [u8],
        om: &mut [u8],
        hw: &mut SpanHighWater,
        executed_op: ExecutedOp,
        pre_sweep_live_hit: Option<ObjRef>,
        cycle_end_info: Option<CycleEndFrameData>,
        fiber_fault: Option<VmFault>,
        warning: Option<CollectorWarning>,
        classify_faults: bool,
    ) -> Result<DecodedFrame, FixedError> {
        let mut df = self.make_raw_decoded_frame(lane);
        df.executed_op = executed_op;
        df.pre_sweep_live_hit = pre_sweep_live_hit;
        df.fiber_fault = fiber_fault;
        df.warning = warning;

        let summary = eval_oracle_and_monitor_from_frame(
            &df,
            |pid| lane_read_phys(lane, pid).obj_ref(),
            om,
            hw,
        );

        let mut newly_count = 0u16;
        if classify_faults {
            let step_u16 = self.step_index as u16;
            for i in 0..usize::from(summary.bad_count) {
                let e = om_read_bad_edge(om, i);
                let pid = e.target_phys_id;
                if pid != 0 && plane_set(lane, PLANE_SEEN_BAD, pid) {
                    let mut prec = lane_read_phys(lane, pid);
                    prec.first_fault_step = step_u16;
                    prec.first_offending_src_ord = newly_count;
                    match e.src {
                        EdgeSrc::Global(idx) => {
                            prec.first_bad_src_kind = 1;
                            prec.first_bad_src_a = idx;
                            prec.first_bad_src_b = 0;
                            prec.first_bad_src_phys_id = 0;
                        }
                        EdgeSrc::FiberReg { fiber, reg } => {
                            prec.first_bad_src_kind = 2;
                            prec.first_bad_src_a = fiber;
                            prec.first_bad_src_b = reg;
                            prec.first_bad_src_phys_id = 0;
                        }
                        EdgeSrc::HeapField { obj, field } => {
                            prec.first_bad_src_kind = 3;
                            prec.first_bad_src_a = field;
                            prec.first_bad_src_b = 0;
                            prec.first_bad_src_phys_id = lane_lookup_phys(lane, obj).unwrap_or(0);
                        }
                    }
                    lane_write_phys(lane, pid, prec)?;

                    // Track `SweptLiveObject` logical IDs for counterfactual delta comparison!
                    if prec.audit_index != AUDIT_SENTINEL_NONE {
                        let aud = lane_read_audit(lane, prec.audit_index);
                        if matches!(aud.tag, AUDIT_TAG_SWEPT_MAJOR | AUDIT_TAG_RECLAIMED_NURSERY)
                            && prec.logical_id != 0
                        {
                            plane_set(lane, PLANE_SWEPT_LIVE, prec.logical_id);
                        }
                    }
                    newly_count += 1;
                    self.total_safety_faults += 1;
                }
            }
        }

        if let Some(vf) = fiber_fault {
            self.final_vm_fault = Some(vf);
        }

        let digest = self.compute_state_v1_digest(lane);
        self.last_digest = digest;
        df.digest = digest;

        df.masks[0] = summary.live_slot_mask;
        df.masks[6] = summary.strong_slot_mask;
        df.masks[7] = summary.weak_slot_mask;
        df.masks[8] = summary.bad_target_slot_mask;
        df.masks[9] = summary.missing_cards_mask;

        let mut tflags = 0u32;
        if let Some(ce) = cycle_end_info {
            tflags |= TFLAG_CYCLE_END_PRESENT;
            df.retained_count = ce.retained_count;
            df.retained_phys_ids = ce.retained_phys_ids;
            df.floating_count = ce.floating_count;
            df.precision_count = ce.precision_count;
            df.cycle_end_cycle = ce.cycle;
            df.cycle_end_pre_sweep_occ = ce.pre_sweep_occupied_count;
            df.masks[2] = ce.floating_mask;
            df.masks[3] = ce.prec_over_mask;
            df.masks[4] = ce.prec_quiescent_mask;
            df.masks[5] = ce.prec_cross_mask;
            if ce.precision_count > 0 {
                tflags |= TFLAG_HAS_PRECISION_FAULT;
                self.total_precision_faults += u32::from(ce.precision_count);
            }
        }
        df.newly_classified_count = newly_count;
        if newly_count > 0 {
            tflags |= TFLAG_HAS_NEWLY_CLASSIFIED;
        }
        if pre_sweep_live_hit.is_some() {
            tflags |= TFLAG_HAS_PRE_SWEEP_HIT;
        }
        if warning.is_some() {
            tflags |= TFLAG_HAS_WARNING;
        }
        if fiber_fault.is_some() {
            tflags |= TFLAG_HAS_EXEC_FAULT;
        }
        if summary.card_coverage_status == CardCoverageStatus::Breach {
            tflags |= TFLAG_CARD_COVERAGE_BREACH;
        }
        if summary.weak_status == WeakStatus::Fatal {
            tflags |= TFLAG_WEAK_FATAL;
        }
        if summary.strong_status == StrongStatus::Breach {
            tflags |= TFLAG_STRONG_BREACH;
        }
        if self.minor_scavenge_deferred {
            tflags |= TFLAG_MINOR_DEFERRED;
        }
        let notable = summary.strong_status == StrongStatus::Breach
            || summary.weak_status == WeakStatus::Fatal
            || newly_count > 0
            || fiber_fault.is_some()
            || warning.is_some()
            || self.minor_scavenge_deferred
            || matches!(
                executed_op,
                ExecutedOp::Collector(
                    CollectorOp::MinorScavenge { .. } | CollectorOp::MarkTermAbortStw
                )
            );
        if notable {
            tflags |= TFLAG_NOTABLE_MILESTONE;
        }
        df.transition_flags = tflags;
        Ok(df)
    }

    pub fn initial_frame(
        &mut self,
        lane: &mut [u8],
        om: &mut [u8],
        hw: &mut SpanHighWater,
    ) -> Result<DecodedFrame, FixedError> {
        self.finalize_step_frame(
            lane,
            om,
            hw,
            ExecutedOp::Initial,
            None,
            None,
            None,
            None,
            false,
        )
    }

    // ---------- Mutator Stepping ----------

    pub fn step_mutator(
        &mut self,
        fiber: u8,
        lane: &mut [u8],
        om: &mut [u8],
        hw: &mut SpanHighWater,
    ) -> Result<DecodedFrame, FixedError> {
        let f_idx = usize::from(fiber);
        if f_idx >= usize::from(self.active_fibers) {
            return Err(FixedError::exec("fiber out of bounds"));
        }
        if self.fibers[f_idx].state != FiberState::Running {
            return Err(FixedError::exec(
                "fiber cannot execute mutator op in current state",
            ));
        }
        let op_idx = self.fibers[f_idx].pc;
        let eff_len = self.fibers[f_idx].effective_len();
        if (op_idx as usize) >= eff_len {
            return Err(FixedError::exec("fiber program counter exhausted"));
        }
        let prog_base = if f_idx == 0 {
            LANE_OFF_PROG0
        } else {
            LANE_OFF_PROG1
        };
        let op = decode_mutator_op_16(lane, prog_base + (op_idx as usize) * PROG_OP_STRIDE)?;

        self.account_fiber_activity_before_step();
        self.step_index = self.step_index.saturating_add(1);
        self.counters.current_contiguous_stw_ops = 0;
        let step = self.step_index;
        let step_u16 = step as u16;

        let mut parked_without_advancing = false;
        let mut fiber_fault = None;
        let mut step_warning = None;

        match op {
            LegalMutatorOp::Alloc {
                dst_reg, label_id, ..
            } => {
                if let Some(reason) = self
                    .safepoint_requested
                    .and_then(|t| t.targets_fiber(fiber))
                {
                    self.park_fiber(fiber, reason);
                    self.fibers[f_idx].pending_parked_retry = true;
                    parked_without_advancing = true;
                } else if let Some(gen_cfg) = self.generational {
                    if self.has_free_in_range(0, gen_cfg.nursery_slots) {
                        step_warning = self.record_mutator_exec(fiber);
                        let birth_color = self.birth_color_for_alloc();
                        match self.allocate_in_range(
                            lane,
                            0,
                            gen_cfg.nursery_slots,
                            label_id,
                            birth_color,
                            step_u16,
                        )? {
                            Some((pid, lid, _seq)) => {
                                if matches!(
                                    self.phase,
                                    CollectorPhase::MarkStartStw
                                        | CollectorPhase::Marking
                                        | CollectorPhase::WaitingForMarkTerm
                                        | CollectorPhase::MarkTermStw
                                        | CollectorPhase::Sweep { .. }
                                ) {
                                    plane_set(lane, PLANE_CYCLE_ADMISSIBLE, lid);
                                    plane_set_max_color(lane, lid, birth_color);
                                }
                                self.fibers[f_idx].regs[usize::from(dst_reg)] = pid;
                                self.advance_pc(fiber);
                            }
                            None => {
                                let fault = VmFault::OutOfMemory;
                                self.fibers[f_idx].state = FiberState::Faulted(fault);
                                fiber_fault = Some(fault);
                            }
                        }
                    } else {
                        self.fibers[f_idx].pending_parked_retry = true;
                        parked_without_advancing = true;
                        if self.phase == CollectorPhase::Idle {
                            let target = SafepointTarget::AllFibers(SafepointReason::MinorScavenge);
                            self.safepoint_requested = Some(target);
                            self.counters.safepoint_requests += 1;
                            self.reset_wait_ops();
                            self.park_fiber(fiber, SafepointReason::MinorScavenge);
                            self.phase = if self.all_fibers_at_safepoint() {
                                CollectorPhase::MinorScavengeStw
                            } else {
                                CollectorPhase::WaitingForMinorScavenge
                            };
                        } else if matches!(
                            self.phase,
                            CollectorPhase::WaitingForMinorScavenge
                                | CollectorPhase::MinorScavengeStw
                        ) {
                            self.park_fiber(fiber, SafepointReason::MinorScavenge);
                            if self.all_fibers_at_safepoint() {
                                self.phase = CollectorPhase::MinorScavengeStw;
                            }
                        } else {
                            self.minor_scavenge_deferred = true;
                            self.park_fiber(fiber, SafepointReason::MinorScavenge);
                        }
                    }
                } else {
                    step_warning = self.record_mutator_exec(fiber);
                    let birth_color = self.birth_color_for_alloc();
                    match self.allocate_in_range(
                        lane,
                        0,
                        self.total_slots,
                        label_id,
                        birth_color,
                        step_u16,
                    )? {
                        Some((pid, lid, _seq)) => {
                            if matches!(
                                self.phase,
                                CollectorPhase::MarkStartStw
                                    | CollectorPhase::Marking
                                    | CollectorPhase::WaitingForMarkTerm
                                    | CollectorPhase::MarkTermStw
                                    | CollectorPhase::Sweep { .. }
                            ) {
                                plane_set(lane, PLANE_CYCLE_ADMISSIBLE, lid);
                                plane_set_max_color(lane, lid, birth_color);
                            }
                            self.fibers[f_idx].regs[usize::from(dst_reg)] = pid;
                            self.advance_pc(fiber);
                        }
                        None => {
                            let fault = VmFault::OutOfMemory;
                            self.fibers[f_idx].state = FiberState::Faulted(fault);
                            fiber_fault = Some(fault);
                        }
                    }
                }
            }
            LegalMutatorOp::LoadGlobal {
                dst_reg,
                global_idx,
                ..
            } => {
                step_warning = self.record_mutator_exec(fiber);
                let val = self.globals[usize::from(global_idx)];
                self.fibers[f_idx].regs[usize::from(dst_reg)] = val;
                self.advance_pc(fiber);
            }
            LegalMutatorOp::StoreGlobal {
                global_idx,
                src_reg,
                ..
            } => {
                step_warning = self.record_mutator_exec(fiber);
                self.counters.mutator_heap_global_stores += 1;
                let new_val = src_reg.map_or(0, |r| self.fibers[f_idx].regs[usize::from(r)]);
                let old_val = self.globals[usize::from(global_idx)];
                self.run_write_barrier(lane, fiber, op_idx, step, old_val, new_val)?;
                self.globals[usize::from(global_idx)] = new_val;
                self.advance_pc(fiber);
            }
            LegalMutatorOp::LoadField {
                dst_reg,
                obj_reg,
                field_idx,
                ..
            } => {
                step_warning = self.record_mutator_exec(fiber);
                let obj_pid = self.fibers[f_idx].regs[usize::from(obj_reg)];
                if obj_pid == 0 {
                    let fault = VmFault::InvalidRegisterRef {
                        fiber,
                        reg: obj_reg,
                    };
                    self.fibers[f_idx].state = FiberState::Faulted(fault);
                    fiber_fault = Some(fault);
                } else if let Some(s_idx) = self.valid_slot_idx(lane, obj_pid) {
                    let val = self.slots[s_idx].fields[usize::from(field_idx)];
                    self.fibers[f_idx].regs[usize::from(dst_reg)] = val;
                    self.advance_pc(fiber);
                } else {
                    let obj_ref = lane_read_phys(lane, obj_pid).obj_ref();
                    let fault = VmFault::UseAfterFree(obj_ref);
                    self.fibers[f_idx].state = FiberState::Faulted(fault);
                    fiber_fault = Some(fault);
                }
            }
            LegalMutatorOp::StoreField {
                obj_reg,
                field_idx,
                val_reg,
                ..
            } => {
                step_warning = self.record_mutator_exec(fiber);
                let obj_pid = self.fibers[f_idx].regs[usize::from(obj_reg)];
                if obj_pid == 0 {
                    let fault = VmFault::InvalidRegisterRef {
                        fiber,
                        reg: obj_reg,
                    };
                    self.fibers[f_idx].state = FiberState::Faulted(fault);
                    fiber_fault = Some(fault);
                } else if let Some(s_idx) = self.valid_slot_idx(lane, obj_pid) {
                    self.counters.mutator_heap_global_stores += 1;
                    let new_val = val_reg.map_or(0, |r| self.fibers[f_idx].regs[usize::from(r)]);
                    let old_val = self.slots[s_idx].fields[usize::from(field_idx)];
                    self.run_write_barrier(lane, fiber, op_idx, step, old_val, new_val)?;
                    if let Some(gen_cfg) = self.generational {
                        if (s_idx as u16) >= gen_cfg.nursery_slots {
                            self.counters.mutator_oldgen_field_stores += 1;
                            if gen_cfg.card_barrier_enabled {
                                self.counters.card_barrier_writes += 1;
                                let c_idx = (s_idx - usize::from(gen_cfg.nursery_slots))
                                    >> usize::from(gen_cfg.card_shift);
                                if c_idx < usize::from(self.num_cards)
                                    && self.cards[c_idx] == CardState::Clean
                                {
                                    self.cards[c_idx] = CardState::Dirty;
                                    self.counters.cards_dirtied_transitions += 1;
                                }
                            }
                        }
                    }
                    self.slots[s_idx].fields[usize::from(field_idx)] = new_val;
                    self.advance_pc(fiber);
                } else {
                    let obj_ref = lane_read_phys(lane, obj_pid).obj_ref();
                    let fault = VmFault::UseAfterFree(obj_ref);
                    self.fibers[f_idx].state = FiberState::Faulted(fault);
                    fiber_fault = Some(fault);
                }
            }
            LegalMutatorOp::ClearReg { dst_reg, .. } => {
                step_warning = self.record_mutator_exec(fiber);
                self.fibers[f_idx].regs[usize::from(dst_reg)] = 0;
                self.advance_pc(fiber);
            }
            LegalMutatorOp::ComputeStep { .. } => {
                step_warning = self.record_mutator_exec(fiber);
                self.advance_pc(fiber);
            }
            LegalMutatorOp::PollSafepoint { .. } => {
                self.counters.mutator_ops[f_idx] += 1;
                self.counters.poll_safepoint_ops += 1;
                if self.phase != CollectorPhase::Idle {
                    self.cycle_mutator_ops += 1;
                }
                self.fibers[f_idx].pc += 1;
                if (self.fibers[f_idx].pc as usize) >= self.fibers[f_idx].effective_len() {
                    self.finish_fiber_to_idle(fiber);
                } else if let Some(reason) = self
                    .safepoint_requested
                    .and_then(|t| t.targets_fiber(fiber))
                {
                    self.park_fiber(fiber, reason);
                }
            }
        }

        self.update_implicit_safepoint_phase_transitions();

        self.finalize_step_frame(
            lane,
            om,
            hw,
            ExecutedOp::Mutator {
                fiber,
                op_idx,
                op,
                parked_without_advancing,
            },
            None,
            None,
            fiber_fault,
            step_warning,
            true,
        )
    }

    pub fn step_edit_mutator(
        &mut self,
        fiber: u8,
        lane: &mut [u8],
        om: &mut [u8],
        hw: &mut SpanHighWater,
    ) -> Result<DecodedFrame, FixedError> {
        self.can_apply_legal_mutator_edit(fiber)?;
        let f_idx = usize::from(fiber);
        let next_unlocked = self.fibers[f_idx]
            .unlocked_len
            .checked_add(1)
            .ok_or_else(|| FixedError::exec("unlocked_len overflow"))?;
        if next_unlocked > self.fibers[f_idx].prog_len {
            return Err(FixedError::exec("fiber edit slot exceeds program length"));
        }
        self.fibers[f_idx].unlocked_len = next_unlocked;
        if self.fibers[f_idx].state == FiberState::Idle {
            self.fibers[f_idx].state = FiberState::Running;
        }
        self.step_mutator(fiber, lane, om, hw)
    }

    pub fn apply_legal_mutator_edit(
        &mut self,
        op: LegalMutatorOp,
        lane: &mut [u8],
        om: &mut [u8],
        hw: &mut SpanHighWater,
    ) -> Result<(DecodedFrame, bool, usize), FixedError> {
        crate::fixed::json_codec::validate_mutator_op_bounds_no_alloc(op, self.active_fibers)?;
        self.can_apply_legal_mutator_edit(op.fiber())?;
        let f_idx = usize::from(op.fiber());
        let was_idle = self.fibers[f_idx].state == FiberState::Idle;
        let pc = self.fibers[f_idx].pc as usize;
        if pc >= MAX_STEPS {
            return Err(FixedError::bounds("fiber program length exceeds 4096"));
        }
        let prog_base = if f_idx == 0 {
            LANE_OFF_PROG0
        } else {
            LANE_OFF_PROG1
        };
        encode_mutator_op_16(lane, prog_base + pc * PROG_OP_STRIDE, op)?;
        self.fibers[f_idx].prog_len = (pc + 1) as u32;
        self.fibers[f_idx].unlocked_len = (pc + 1) as u32;
        if was_idle {
            self.fibers[f_idx].state = FiberState::Running;
        }
        let df = self.step_mutator(op.fiber(), lane, om, hw)?;
        Ok((df, was_idle, pc))
    }

    // ---------- Collector Stepping ----------

    pub fn step_collector_request_minor(
        &mut self,
        lane: &mut [u8],
        om: &mut [u8],
        hw: &mut SpanHighWater,
    ) -> Result<DecodedFrame, FixedError> {
        if self.generational.is_none() {
            return Err(FixedError::exec(
                "MinorScavenge directive requires generational mode",
            ));
        }
        if self.halted_scavenge_fault.is_some() {
            return Err(FixedError::exec(
                "collector halted after OldGenPromotionExhausted",
            ));
        }
        self.account_fiber_activity_before_step();
        self.step_index = self.step_index.saturating_add(1);
        let target = SafepointTarget::AllFibers(SafepointReason::MinorScavenge);

        if self.phase == CollectorPhase::Idle {
            self.safepoint_requested = Some(target);
            self.counters.safepoint_requests += 1;
            self.reset_wait_ops();
            if self.all_fibers_at_safepoint() {
                self.counters.ttsp_last_fiber_mutator_ops = 0;
                self.phase = CollectorPhase::MinorScavengeStw;
            } else {
                self.phase = CollectorPhase::WaitingForMinorScavenge;
            }
        } else if !matches!(
            self.phase,
            CollectorPhase::WaitingForMinorScavenge | CollectorPhase::MinorScavengeStw
        ) {
            self.minor_scavenge_deferred = true;
            self.counters.safepoint_requests += 1;
        }

        let op = CollectorOp::RequestSafepoint(target);
        self.account_collector_op_counters(op);
        self.finalize_step_frame(
            lane,
            om,
            hw,
            ExecutedOp::Collector(op),
            None,
            None,
            None,
            None,
            true,
        )
    }

    pub fn step_collector(
        &mut self,
        lane: &mut [u8],
        om: &mut [u8],
        hw: &mut SpanHighWater,
    ) -> Result<DecodedFrame, FixedError> {
        if !self.can_step_collector() {
            return Err(FixedError::exec("collector cannot step in current phase"));
        }

        self.account_fiber_activity_before_step();
        let next_step = self.step_index.saturating_add(1);

        // Observational pre-sweep check on PureHeapView(t - 1)
        let mut pre_sweep_live_candidate: Option<ObjRef> = None;
        if let CollectorPhase::Sweep { cursor } = self.phase {
            let s_idx = usize::from(cursor);
            if s_idx < usize::from(self.total_slots) && self.slots[s_idx].occupied {
                let raw_before = self.make_raw_decoded_frame(lane);
                let (live_before, _, _) = eval_oracle_from_frame(
                    &raw_before,
                    |pid| lane_read_phys(lane, pid).obj_ref(),
                    om,
                );
                if (live_before & (1u64 << s_idx)) != 0 {
                    pre_sweep_live_candidate = Some(ObjRef {
                        slot: cursor,
                        epoch: self.slots[s_idx].epoch,
                    });
                }
            }
        }

        self.step_index = next_step;
        let step = self.step_index;
        let step_u16 = step as u16;
        let mut cycle_end_info: Option<CycleEndFrameData> = None;
        let mut swept_freed_obj: Option<ObjRef> = None;
        let mut scavenge_fault: Option<VmFault> = None;

        let collector_op = match self.phase {
            CollectorPhase::Idle => {
                self.safepoint_requested =
                    Some(SafepointTarget::AllFibers(SafepointReason::MarkStart));
                self.counters.safepoint_requests += 1;
                self.reset_wait_ops();
                if self.all_fibers_at_safepoint() {
                    self.counters.ttsp_last_fiber_mutator_ops = 0;
                }
                self.phase = CollectorPhase::WaitingForMarkStart;
                CollectorOp::RequestSafepoint(SafepointTarget::AllFibers(
                    SafepointReason::MarkStart,
                ))
            }
            CollectorPhase::WaitingForMarkStart => {
                self.begin_major_cycle(lane, om)?;
                for g in 0..NUM_GLOBALS {
                    let pid = self.globals[g];
                    if pid != 0 {
                        self.shade_object(lane, pid, ShadeCause::RootScan { step })?;
                    }
                }
                self.global_root_color = RootColor::BlackRoot;
                for fi in 0..usize::from(self.active_fibers) {
                    self.fibers[fi].barrier_scan_state = FiberScanState::Unscanned;
                    self.fibers[fi].root_color = RootColor::GrayRoot;
                }
                match self.policy.root_scan {
                    RootScanMode::AtomicAllStacksStw => {
                        self.phase = CollectorPhase::MarkStartStw;
                    }
                    RootScanMode::IncrementalPerFiberSafepoint => {
                        self.safepoint_requested = None;
                        self.unpark_all_fibers();
                        self.phase = CollectorPhase::Marking;
                    }
                }
                CollectorOp::ScanGlobalsStw
            }
            CollectorPhase::MarkStartStw => {
                for fi in 0..usize::from(self.active_fibers) {
                    let regs = self.fibers[fi].regs;
                    for &pid in &regs {
                        if pid != 0 {
                            self.shade_object(lane, pid, ShadeCause::RootScan { step })?;
                        }
                    }
                    self.fibers[fi].barrier_scan_state = FiberScanState::ScannedOnce;
                    self.fibers[fi].root_color = if self.policy.mark_term_rescan_stacks {
                        RootColor::GrayRoot
                    } else {
                        RootColor::BlackRoot
                    };
                }
                self.safepoint_requested = None;
                self.unpark_all_fibers();
                self.phase = CollectorPhase::Marking;
                CollectorOp::ScanAllStacksStw
            }
            CollectorPhase::Marking => {
                if let Some(unscanned_at_sp) = self.first_unscanned_fiber_at_safepoint() {
                    self.scan_single_fiber(lane, unscanned_at_sp, step)?;
                    CollectorOp::ScanFiber {
                        fiber: unscanned_at_sp,
                    }
                } else if self.safepoint_requested.is_none()
                    && self.first_unscanned_running_fiber().is_some()
                    && (self.wl_is_empty() || !self.any_fiber_scanned_once())
                {
                    let unscanned_running = self
                        .first_unscanned_running_fiber()
                        .ok_or_else(|| FixedError::exec("expected unscanned running fiber"))?;
                    let target = SafepointTarget::Fiber(unscanned_running);
                    self.safepoint_requested = Some(target);
                    self.counters.safepoint_requests += 1;
                    self.fibers[usize::from(unscanned_running)].wait_ops_since_request = 0;
                    CollectorOp::RequestSafepoint(target)
                } else if let Some(popped_pid) = self.wl_pop() {
                    let popped_ref = lane_read_phys(lane, popped_pid).obj_ref();
                    self.pop_and_scan_gray_object(lane, popped_pid, step)?;
                    CollectorOp::PopMarkGray { popped: popped_ref }
                } else {
                    let target = SafepointTarget::AllFibers(SafepointReason::MarkTerm);
                    self.safepoint_requested = Some(target);
                    self.counters.safepoint_requests += 1;
                    self.reset_wait_ops();
                    if self.all_fibers_at_safepoint() {
                        self.counters.ttsp_last_fiber_mutator_ops = 0;
                        self.phase = CollectorPhase::MarkTermStw;
                    } else {
                        self.phase = CollectorPhase::WaitingForMarkTerm;
                    }
                    CollectorOp::RequestSafepoint(target)
                }
            }
            CollectorPhase::WaitingForMarkTerm => {
                self.phase = CollectorPhase::MarkTermStw;
                self.execute_mark_term_stw_op(lane, step)?
            }
            CollectorPhase::MarkTermStw => self.execute_mark_term_stw_op(lane, step)?,
            CollectorPhase::Sweep { cursor } => {
                let s_idx = usize::from(cursor);
                let sl = self.slots[s_idx];
                if sl.occupied {
                    match sl.color {
                        TriColor::White => {
                            let (freed_pid, _freed_lid, freed_seq) =
                                self.free_slot(cursor).ok_or_else(|| {
                                    FixedError::exec("occupied white slot failed free")
                                })?;
                            let freed_ref = ObjRef {
                                slot: cursor,
                                epoch: sl.epoch,
                            };
                            swept_freed_obj = Some(freed_ref);
                            let aid = self.push_audit(
                                lane,
                                AuditRecord {
                                    target_phys_id: freed_pid,
                                    promoted_phys_id: 0,
                                    alloc_seq: freed_seq,
                                    step,
                                    cycle: self.cycle_index,
                                    tag: AUDIT_TAG_SWEPT_MAJOR,
                                },
                            )?;
                            let mut pr = lane_read_phys(lane, freed_pid);
                            pr.retired_step = step_u16;
                            pr.audit_index = aid;
                            lane_write_phys(lane, freed_pid, pr)?;
                        }
                        TriColor::Black => {
                            self.slots[s_idx].color = TriColor::White;
                            let r_idx = usize::from(self.cycle_retained_len);
                            if r_idx < MAX_SLOTS {
                                self.cycle_retained[r_idx] = (sl.own_phys_id, sl.logical_id);
                                self.cycle_retained_len += 1;
                            }
                        }
                        TriColor::Gray => {
                            return Err(FixedError::exec(
                                "invariant violation: Gray object encountered at SweepSlot",
                            ));
                        }
                    }
                }

                let next_cursor = cursor + 1;
                if next_cursor >= self.total_slots {
                    // Retain nepotism only for objects retained in this sweep; close timed nepotism interval for cleared ones!
                    plane_clear_all(lane, PLANE_TEMP_RETAINED);
                    for i in 0..usize::from(self.cycle_retained_len) {
                        plane_set(lane, PLANE_TEMP_RETAINED, self.cycle_retained[i].1);
                    }
                    for lid in 1..=self.logical_count {
                        if plane_get(lane, PLANE_NEPOTISM, lid)
                            && !plane_get(lane, PLANE_TEMP_RETAINED, lid)
                        {
                            plane_clear(lane, PLANE_NEPOTISM, lid);
                            let mut lr = lane_read_logical(lane, lid);
                            if lr.nepotism_end_step == STEP_SENTINEL_NONE {
                                lr.nepotism_end_step = step_u16;
                                lane_write_logical(lane, lid, lr)?;
                            }
                        }
                    }

                    self.counters.last_completed_cycle_stw_ops =
                        self.counters.current_cycle_stw_ops;

                    let raw_after = self.make_raw_decoded_frame(lane);
                    let (live_after_mask, _, _) = eval_oracle_from_frame(
                        &raw_after,
                        |pid| lane_read_phys(lane, pid).obj_ref(),
                        om,
                    );

                    // Evaluate cycle-end floating garbage & precision faults indexed by retained ordinal!
                    let mut retained_phys_ids = [0u16; MAX_SLOTS];
                    let mut floating_mask = 0u64;
                    let mut prec_over_mask = 0u64;
                    let mut prec_quiescent_mask = 0u64;
                    let mut prec_cross_mask = 0u64;
                    let mut floating_count = 0u16;
                    let mut precision_count = 0u16;

                    let r_len = usize::from(self.cycle_retained_len).min(MAX_SLOTS);
                    for ord in 0..r_len {
                        let (pid, lid) = self.cycle_retained[ord];
                        retained_phys_ids[ord] = pid;
                        let bit = 1u64 << ord;
                        let slot_idx = usize::from(lane_read_phys(lane, pid).slot);
                        if plane_get(lane, PLANE_PREV_FLOATING, lid) {
                            prec_cross_mask |= bit;
                            precision_count += 1;
                        }
                        if (live_after_mask & (1u64 << slot_idx)) == 0 {
                            floating_mask |= bit;
                            floating_count += 1;
                            if !plane_get(lane, PLANE_CYCLE_ADMISSIBLE, lid) {
                                prec_over_mask |= bit;
                                precision_count += 1;
                            }
                            if self.cycle_mutator_ops == 0 {
                                prec_quiescent_mask |= bit;
                                precision_count += 1;
                            }
                        }
                    }

                    // Update cycle-1 retained/floating sets (for counterfactuals) & prev_cycle_floating!
                    plane_clear_all(lane, PLANE_PREV_FLOATING);
                    if self.cycle_index == 1 {
                        plane_clear_all(lane, PLANE_CYCLE1_RETAINED);
                        plane_clear_all(lane, PLANE_CYCLE1_FLOATING);
                    }
                    for ord in 0..r_len {
                        let (_, lid) = self.cycle_retained[ord];
                        let is_flt = (floating_mask & (1u64 << ord)) != 0;
                        if is_flt {
                            plane_set(lane, PLANE_PREV_FLOATING, lid);
                        }
                        if self.cycle_index == 1 {
                            plane_set(lane, PLANE_CYCLE1_RETAINED, lid);
                            if is_flt {
                                plane_set(lane, PLANE_CYCLE1_FLOATING, lid);
                            }
                        }
                    }

                    cycle_end_info = Some(CycleEndFrameData {
                        cycle: self.cycle_index,
                        retained_count: r_len as u16,
                        retained_phys_ids,
                        floating_count,
                        precision_count,
                        pre_sweep_occupied_count: self.pre_sweep_occupied_count,
                        floating_mask,
                        prec_over_mask,
                        prec_quiescent_mask,
                        prec_cross_mask,
                    });

                    if self.minor_scavenge_deferred {
                        self.minor_scavenge_deferred = false;
                        let target = SafepointTarget::AllFibers(SafepointReason::MinorScavenge);
                        self.safepoint_requested = Some(target);
                        self.reset_wait_ops();
                        if self.all_fibers_at_safepoint() {
                            self.counters.ttsp_last_fiber_mutator_ops = 0;
                            self.phase = CollectorPhase::MinorScavengeStw;
                        } else {
                            self.phase = CollectorPhase::WaitingForMinorScavenge;
                        }
                    } else {
                        self.phase = CollectorPhase::Idle;
                    }
                } else {
                    self.phase = CollectorPhase::Sweep {
                        cursor: next_cursor,
                    };
                }
                CollectorOp::SweepSlot { slot: cursor }
            }
            CollectorPhase::WaitingForMinorScavenge | CollectorPhase::MinorScavengeStw => {
                let (op, maybe_fault) = self.execute_minor_scavenge_stw(lane, om, step)?;
                scavenge_fault = maybe_fault;
                op
            }
        };

        self.account_collector_op_counters(collector_op);

        let pre_sweep_live_hit = if swept_freed_obj.is_some() {
            pre_sweep_live_candidate
        } else {
            None
        };

        self.finalize_step_frame(
            lane,
            om,
            hw,
            ExecutedOp::Collector(collector_op),
            pre_sweep_live_hit,
            cycle_end_info,
            scavenge_fault,
            None,
            true,
        )
    }

    fn execute_minor_scavenge_stw(
        &mut self,
        lane: &mut [u8],
        om: &mut [u8],
        step: u32,
    ) -> Result<(CollectorOp, Option<VmFault>), FixedError> {
        let gc = self
            .generational
            .ok_or_else(|| FixedError::exec("MinorScavenge requires generational config"))?;
        let nurs = gc.nursery_slots;
        let total = self.total_slots;
        let cw = gc.card_width();
        let nc = usize::from(self.num_cards);
        let step_u16 = step as u16;

        let raw_before = self.make_raw_decoded_frame(lane);
        let (true_live_before_mask, _, _) =
            eval_oracle_from_frame(&raw_before, |pid| lane_read_phys(lane, pid).obj_ref(), om);

        let mut dirty_cards = [0u16; MAX_CARDS];
        let mut dirty_len = 0usize;
        for ci in 0..nc {
            if self.cards[ci] == CardState::Dirty {
                dirty_cards[dirty_len] = ci as u16;
                dirty_len += 1;
            }
        }

        let mut slots_scanned: u16 = 0;
        let mut dirty_slots_with_young_ref: u32 = 0;
        let mut live_young_mask = 0u64;
        let mut yq = [0u16; MAX_SLOTS];
        let mut yq_head = 0usize;
        let mut yq_tail = 0usize;

        let valid_young_slot = |vm: &Self, ln: &[u8], pid: u16| -> Option<usize> {
            let s = vm.valid_slot_idx(ln, pid)?;
            if s < usize::from(nurs) {
                Some(s)
            } else {
                None
            }
        };

        for g in 0..NUM_GLOBALS {
            if let Some(ys) = valid_young_slot(self, lane, self.globals[g]) {
                let bit = 1u64 << ys;
                if (live_young_mask & bit) == 0 {
                    live_young_mask |= bit;
                    yq[yq_tail] = ys as u16;
                    yq_tail += 1;
                }
            }
        }
        for fi in 0..usize::from(self.active_fibers) {
            for r in 0..NUM_FIBER_REGS {
                if let Some(ys) = valid_young_slot(self, lane, self.fibers[fi].regs[r]) {
                    let bit = 1u64 << ys;
                    if (live_young_mask & bit) == 0 {
                        live_young_mask |= bit;
                        yq[yq_tail] = ys as u16;
                        yq_tail += 1;
                    }
                }
            }
        }
        for &c_idx in &dirty_cards[..dirty_len] {
            let start = nurs.saturating_add(c_idx.saturating_mul(cw));
            let end = start.saturating_add(cw).min(total);
            slots_scanned = slots_scanned.saturating_add(end.saturating_sub(start));
            for s in start..end {
                let sl = self.slots[usize::from(s)];
                if sl.occupied {
                    let mut slot_had_young = false;
                    for &fpid in &sl.fields {
                        if let Some(ys) = valid_young_slot(self, lane, fpid) {
                            slot_had_young = true;
                            let bit = 1u64 << ys;
                            if (live_young_mask & bit) == 0 {
                                live_young_mask |= bit;
                                yq[yq_tail] = ys as u16;
                                yq_tail += 1;
                            }
                        }
                    }
                    if slot_had_young {
                        dirty_slots_with_young_ref += 1;
                    }
                }
            }
        }

        // Transitive Nursery -> Nursery closure
        while yq_head < yq_tail {
            let ys = usize::from(yq[yq_head]);
            yq_head += 1;
            let sl = self.slots[ys];
            for &fpid in &sl.fields {
                if let Some(cs) = valid_young_slot(self, lane, fpid) {
                    let bit = 1u64 << cs;
                    if (live_young_mask & bit) == 0 {
                        live_young_mask |= bit;
                        yq[yq_tail] = cs as u16;
                        yq_tail += 1;
                    }
                }
            }
        }

        // Atomic pre-flight OldGen capacity check: ZERO partial movement on failure!
        let free_old = self.count_free_in_range(nurs, total);
        let needed = live_young_mask.count_ones() as u16;
        if needed > free_old {
            let fault = VmFault::OldGenPromotionExhausted {
                needed,
                available: free_old,
            };
            self.halted_scavenge_fault = Some(fault);
            self.counters.minor_scavenges += 1;
            self.counters.last_scavenge_promoted_count = 0;
            return Ok((
                CollectorOp::MinorScavenge {
                    promoted_count: 0,
                    slots_scanned,
                },
                Some(fault),
            ));
        }

        // Promote in ascending nursery slot order!
        let mut forward_old_pid = [0u16; MAX_SLOTS];
        let mut forward_new_pid = [0u16; MAX_SLOTS];
        let mut orig_fields_saved = [[0u16; NUM_OBJECT_FIELDS]; MAX_SLOTS];
        let mut promoted_count = 0u16;

        for s in 0..usize::from(nurs) {
            if (live_young_mask & (1u64 << s)) == 0 {
                continue;
            }
            let sl = self.slots[s];
            let old_pid = sl.own_phys_id;
            let lid = sl.logical_id;
            let seq = sl.alloc_seq;
            let lbl = sl.label_id;
            orig_fields_saved[s] = sl.fields;

            let new_pid = self
                .promote_to_lowest_old(lane, lid, seq, lbl, step_u16)?
                .ok_or_else(|| FixedError::exec("pre-flight checked oldgen slot missing"))?;

            forward_old_pid[s] = old_pid;
            forward_new_pid[s] = new_pid;
            promoted_count += 1;

            // Update logical promotion_step & nepotism interval
            let mut lrec = lane_read_logical(lane, lid);
            lrec.promotion_step = step_u16;
            if (true_live_before_mask & (1u64 << s)) == 0 {
                plane_set(lane, PLANE_NEPOTISM, lid);
                if lrec.nepotism_start_step == STEP_SENTINEL_NONE {
                    lrec.nepotism_start_step = step_u16;
                }
                lrec.nepotism_end_step = STEP_SENTINEL_NONE;
            }
            lane_write_logical(lane, lid, lrec)?;

            let aid = self.push_audit(
                lane,
                AuditRecord {
                    target_phys_id: old_pid,
                    promoted_phys_id: new_pid,
                    alloc_seq: seq,
                    step,
                    cycle: 0,
                    tag: AUDIT_TAG_PROMOTED_NURSERY,
                },
            )?;
            let mut old_pr = lane_read_phys(lane, old_pid);
            old_pr.retired_step = step_u16;
            old_pr.audit_index = aid;
            old_pr.flags |= PFLAG_PROMOTED_SRC;
            lane_write_phys(lane, old_pid, old_pr)?;
        }

        let rewrite_pid = |pid: u16, ln: &[u8]| -> u16 {
            if pid == 0 {
                return 0;
            }
            let s = usize::from(lane_read_phys(ln, pid).slot);
            if s < usize::from(nurs) && forward_old_pid[s] == pid && forward_new_pid[s] != 0 {
                forward_new_pid[s]
            } else {
                pid
            }
        };

        // Rewrite promoted objects' fields
        for s in 0..usize::from(nurs) {
            let new_pid = forward_new_pid[s];
            if new_pid == 0 {
                continue;
            }
            let new_slot = usize::from(lane_read_phys(lane, new_pid).slot);
            for k in 0..NUM_OBJECT_FIELDS {
                self.slots[new_slot].fields[k] = rewrite_pid(orig_fields_saved[s][k], lane);
            }
        }

        // Rewrite Globals & FiberRegs
        for g in 0..NUM_GLOBALS {
            self.globals[g] = rewrite_pid(self.globals[g], lane);
        }
        for fi in 0..usize::from(self.active_fibers) {
            for r in 0..NUM_FIBER_REGS {
                self.fibers[fi].regs[r] = rewrite_pid(self.fibers[fi].regs[r], lane);
            }
        }

        // Rewrite ONLY scanned DIRTY OldGen cards
        for &c_idx in &dirty_cards[..dirty_len] {
            let start = nurs.saturating_add(c_idx.saturating_mul(cw));
            let end = start.saturating_add(cw).min(total);
            for s in start..end {
                let si = usize::from(s);
                if self.slots[si].occupied {
                    for k in 0..NUM_OBJECT_FIELDS {
                        self.slots[si].fields[k] = rewrite_pid(self.slots[si].fields[k], lane);
                    }
                }
            }
        }

        // Reclaim ALL occupied Nursery slots 0..nurs
        for s in 0..nurs {
            let si = usize::from(s);
            if self.slots[si].occupied {
                let (old_pid, _lid, seq) = self
                    .free_slot(s)
                    .ok_or_else(|| FixedError::exec("nursery slot free failed"))?;
                if forward_new_pid[si] == 0 {
                    let aid = self.push_audit(
                        lane,
                        AuditRecord {
                            target_phys_id: old_pid,
                            promoted_phys_id: 0,
                            alloc_seq: seq,
                            step,
                            cycle: 0,
                            tag: AUDIT_TAG_RECLAIMED_NURSERY,
                        },
                    )?;
                    let mut pr = lane_read_phys(lane, old_pid);
                    pr.retired_step = step_u16;
                    pr.audit_index = aid;
                    lane_write_phys(lane, old_pid, pr)?;
                }
            }
        }

        // Conditional card reset
        for &c_idx in &dirty_cards[..dirty_len] {
            let start = nurs.saturating_add(c_idx.saturating_mul(cw));
            let end = start.saturating_add(cw).min(total);
            let mut still_has_young = false;
            for s in start..end {
                let sl = self.slots[usize::from(s)];
                if sl.occupied {
                    for &fpid in &sl.fields {
                        if fpid != 0 && lane_read_phys(lane, fpid).slot < nurs {
                            still_has_young = true;
                            break;
                        }
                    }
                }
                if still_has_young {
                    break;
                }
            }
            if !still_has_young {
                self.cards[usize::from(c_idx)] = CardState::Clean;
            }
        }

        self.counters.minor_scavenges += 1;
        self.counters.last_scavenge_promoted_count = promoted_count;
        self.counters.total_promoted_objects += u32::from(promoted_count);
        self.counters.old_slots_scanned_in_dirty_cards += u32::from(slots_scanned);
        self.counters.dirty_card_slots_with_young_ref += dirty_slots_with_young_ref;

        self.safepoint_requested = None;
        self.phase = CollectorPhase::Idle;
        self.unpark_all_fibers_including_minor();

        Ok((
            CollectorOp::MinorScavenge {
                promoted_count,
                slots_scanned,
            },
            None,
        ))
    }

    fn execute_mark_term_stw_op(
        &mut self,
        lane: &mut [u8],
        step: u32,
    ) -> Result<CollectorOp, FixedError> {
        if self.policy.mark_term_rescan_stacks {
            for fi in 0..usize::from(self.active_fibers) {
                if self.fibers[fi].root_color == RootColor::GrayRoot {
                    let regs = self.fibers[fi].regs;
                    for &pid in &regs {
                        if pid != 0 {
                            self.shade_object(lane, pid, ShadeCause::RootScan { step })?;
                        }
                    }
                    self.fibers[fi].root_color = RootColor::BlackRoot;
                    self.counters.mark_term_stw_ops += 1;
                    return Ok(CollectorOp::RescanFiberStw { fiber: fi as u8 });
                }
            }
            if let Some(popped_pid) = self.wl_pop() {
                let popped_ref = lane_read_phys(lane, popped_pid).obj_ref();
                self.pop_and_scan_gray_object(lane, popped_pid, step)?;
                self.counters.mark_term_stw_ops += 1;
                return Ok(CollectorOp::MarkTermDrainPop { popped: popped_ref });
            }
            self.enter_sweep_from_mark_term()?;
            self.counters.mark_term_stw_ops += 1;
            Ok(CollectorOp::MarkTermFinishStw)
        } else if !self.wl_is_empty() {
            self.safepoint_requested = None;
            self.unpark_all_fibers();
            self.phase = CollectorPhase::Marking;
            self.counters.mark_term_stw_ops += 1;
            self.counters.mark_term_aborts += 1;
            Ok(CollectorOp::MarkTermAbortStw)
        } else {
            self.enter_sweep_from_mark_term()?;
            self.counters.mark_term_stw_ops += 1;
            Ok(CollectorOp::MarkTermFinishStw)
        }
    }

    fn enter_sweep_from_mark_term(&mut self) -> Result<(), FixedError> {
        if self.cycle_mark_pops != u32::from(self.cycle_shaded_count) {
            return Err(FixedError::exec("cycle mark pops != shaded count"));
        }
        self.safepoint_requested = None;
        self.unpark_all_fibers();
        self.pre_sweep_occupied_count = self.occupied_count();
        self.phase = CollectorPhase::Sweep { cursor: 0 };
        Ok(())
    }

    fn begin_major_cycle(&mut self, lane: &mut [u8], om: &mut [u8]) -> Result<(), FixedError> {
        self.cycle_index = self.cycle_index.saturating_add(1);
        self.counters.current_cycle_stw_ops = 0;
        self.counters.mark_term_stw_ops = 0;
        self.cycle_retained_len = 0;
        plane_clear_all(lane, PLANE_CYCLE_ADMISSIBLE);
        plane_clear_all(lane, PLANE_MAX_COLOR_LO);
        plane_clear_all(lane, PLANE_MAX_COLOR_HI);
        plane_clear_all(lane, PLANE_CYCLE_SHADED);
        self.cycle_mark_pops = 0;
        self.cycle_shaded_count = 0;
        self.cycle_mutator_ops = 0;

        let raw = self.make_raw_decoded_frame(lane);
        let (live_mask, _, _) =
            eval_oracle_from_frame(&raw, |pid| lane_read_phys(lane, pid).obj_ref(), om);
        for s in 0..usize::from(self.total_slots) {
            if self.slots[s].occupied {
                let lid = self.slots[s].logical_id;
                if (live_mask & (1u64 << s)) != 0 {
                    plane_set(lane, PLANE_CYCLE_ADMISSIBLE, lid);
                }
                plane_set_max_color(lane, lid, self.slots[s].color);
            }
        }
        Ok(())
    }

    fn birth_color_for_alloc(&self) -> TriColor {
        match self.phase {
            CollectorPhase::Idle
            | CollectorPhase::WaitingForMarkStart
            | CollectorPhase::WaitingForMinorScavenge
            | CollectorPhase::MinorScavengeStw => TriColor::White,
            CollectorPhase::MarkStartStw
            | CollectorPhase::Marking
            | CollectorPhase::WaitingForMarkTerm
            | CollectorPhase::MarkTermStw => self.policy.alloc_color_during_mark.to_tricolor(),
            CollectorPhase::Sweep { cursor } => {
                let first_free = (0..usize::from(self.total_slots))
                    .find(|&s| !self.slots[s].occupied)
                    .map(|s| s as u16);
                match first_free {
                    Some(slot) if slot < cursor => TriColor::White,
                    _ => TriColor::Black,
                }
            }
        }
    }

    fn run_write_barrier(
        &mut self,
        lane: &mut [u8],
        fiber: u8,
        op_idx: u32,
        step: u32,
        old_pid: u16,
        new_pid: u16,
    ) -> Result<(), FixedError> {
        let active = matches!(
            self.phase,
            CollectorPhase::Marking | CollectorPhase::WaitingForMarkTerm
        );
        if !active {
            return Ok(());
        }
        match self.policy.barrier {
            HeapBarrierKind::None => {}
            HeapBarrierKind::DijkstraInsert => {
                self.counters.tricolor_barrier_checks += 1;
                if new_pid != 0
                    && self.shade_object(
                        lane,
                        new_pid,
                        ShadeCause::DijkstraHalf {
                            fiber,
                            op_idx,
                            step,
                        },
                    )?
                {
                    self.counters.tricolor_barrier_shades += 1;
                }
            }
            HeapBarrierKind::YuasaDelete => {
                self.counters.tricolor_barrier_checks += 1;
                if old_pid != 0
                    && self.shade_object(
                        lane,
                        old_pid,
                        ShadeCause::YuasaHalf {
                            fiber,
                            op_idx,
                            step,
                        },
                    )?
                {
                    self.counters.tricolor_barrier_shades += 1;
                }
            }
            HeapBarrierKind::HybridUnconditional => {
                self.counters.tricolor_barrier_checks += 1;
                if old_pid != 0
                    && self.shade_object(
                        lane,
                        old_pid,
                        ShadeCause::YuasaHalf {
                            fiber,
                            op_idx,
                            step,
                        },
                    )?
                {
                    self.counters.tricolor_barrier_shades += 1;
                }
                if new_pid != 0
                    && self.shade_object(
                        lane,
                        new_pid,
                        ShadeCause::DijkstraHalf {
                            fiber,
                            op_idx,
                            step,
                        },
                    )?
                {
                    self.counters.tricolor_barrier_shades += 1;
                }
            }
            HeapBarrierKind::Go18HybridConditional => {
                self.counters.tricolor_barrier_checks += 1;
                if old_pid != 0
                    && self.shade_object(
                        lane,
                        old_pid,
                        ShadeCause::YuasaHalf {
                            fiber,
                            op_idx,
                            step,
                        },
                    )?
                {
                    self.counters.tricolor_barrier_shades += 1;
                }
                if self.fibers[usize::from(fiber)].barrier_scan_state == FiberScanState::Unscanned
                    && new_pid != 0
                    && self.shade_object(
                        lane,
                        new_pid,
                        ShadeCause::DijkstraHalf {
                            fiber,
                            op_idx,
                            step,
                        },
                    )?
                {
                    self.counters.tricolor_barrier_shades += 1;
                }
            }
        }
        Ok(())
    }

    /// Shades `target_pid` White -> Gray and records per-logical-object first-ever `ShadeCause`,
    /// matching baseline `Vm::shade_causes.entry(seq).or_insert(cause)` without per-cycle overwrite!
    fn shade_object(
        &mut self,
        lane: &mut [u8],
        target_pid: u16,
        cause: ShadeCause,
    ) -> Result<bool, FixedError> {
        let Some(s_idx) = self.valid_slot_idx(lane, target_pid) else {
            return Ok(false);
        };
        if self.slots[s_idx].color != TriColor::White {
            return Ok(false);
        }
        self.slots[s_idx].color = TriColor::Gray;
        self.wl_push(target_pid)?;
        let lid = self.slots[s_idx].logical_id;
        let mut lrec = lane_read_logical(lane, lid);
        if lrec.first_shade.is_none() {
            lrec.first_shade = Some(cause);
            lrec.first_shade_cycle = self.cycle_index as u16;
            lane_write_logical(lane, lid, lrec)?;
        }
        if plane_set(lane, PLANE_CYCLE_SHADED, lid) {
            self.cycle_shaded_count += 1;
        }
        plane_set_max_color(lane, lid, TriColor::Gray);
        Ok(true)
    }

    fn pop_and_scan_gray_object(
        &mut self,
        lane: &mut [u8],
        obj_pid: u16,
        step: u32,
    ) -> Result<(), FixedError> {
        let Some(s_idx) = self.valid_slot_idx(lane, obj_pid) else {
            self.cycle_mark_pops += 1;
            return Ok(());
        };
        let parent_seq = self.slots[s_idx].alloc_seq;
        let fields = self.slots[s_idx].fields;
        for &child_pid in &fields {
            if child_pid != 0 {
                self.shade_object(
                    lane,
                    child_pid,
                    ShadeCause::GraphTraverse {
                        parent_alloc_seq: parent_seq,
                        step,
                    },
                )?;
            }
        }
        self.slots[s_idx].color = TriColor::Black;
        plane_set_max_color(lane, self.slots[s_idx].logical_id, TriColor::Black);
        self.cycle_mark_pops += 1;
        Ok(())
    }

    fn scan_single_fiber(
        &mut self,
        lane: &mut [u8],
        fiber: u8,
        step: u32,
    ) -> Result<(), FixedError> {
        let fi = usize::from(fiber);
        let regs = self.fibers[fi].regs;
        for &pid in &regs {
            if pid != 0 {
                self.shade_object(lane, pid, ShadeCause::RootScan { step })?;
            }
        }
        self.fibers[fi].barrier_scan_state = FiberScanState::ScannedOnce;
        self.fibers[fi].root_color = if self.policy.mark_term_rescan_stacks {
            RootColor::GrayRoot
        } else {
            RootColor::BlackRoot
        };
        if self.safepoint_requested == Some(SafepointTarget::Fiber(fiber)) {
            self.safepoint_requested = None;
            if matches!(
                self.fibers[fi].state,
                FiberState::Parked {
                    reason: SafepointReason::FiberScan
                }
            ) {
                self.fibers[fi].state =
                    if (self.fibers[fi].pc as usize) >= self.fibers[fi].effective_len() {
                        FiberState::Idle
                    } else {
                        FiberState::Running
                    };
            }
        }
        Ok(())
    }

    fn account_fiber_activity_before_step(&mut self) {
        for fi in 0..usize::from(self.active_fibers) {
            match self.fibers[fi].state {
                FiberState::Running => {
                    self.counters.active_steps[fi] += 1;
                }
                FiberState::Parked { .. } => {
                    self.counters.active_steps[fi] += 1;
                    self.counters.parked_steps[fi] += 1;
                }
                FiberState::Idle | FiberState::Faulted(_) => {}
            }
        }
    }

    fn record_mutator_exec(&mut self, fiber: u8) -> Option<CollectorWarning> {
        let fi = usize::from(fiber);
        self.counters.mutator_ops[fi] += 1;
        if self.phase != CollectorPhase::Idle {
            self.cycle_mutator_ops += 1;
        }
        if self
            .safepoint_requested
            .and_then(|t| t.targets_fiber(fiber))
            .is_some()
        {
            self.fibers[fi].wait_ops_since_request += 1;
            let wait_ops = self.fibers[fi].wait_ops_since_request;
            if wait_ops == SAFEPOINT_WARN_THRESHOLD + 1 {
                self.counters.safepoint_warnings += 1;
                return Some(CollectorWarning::SafepointStarvation { fiber, wait_ops });
            }
        }
        None
    }

    fn advance_pc(&mut self, fiber: u8) {
        let fi = usize::from(fiber);
        self.fibers[fi].pending_parked_retry = false;
        self.fibers[fi].pc += 1;
        if (self.fibers[fi].pc as usize) >= self.fibers[fi].effective_len() {
            self.finish_fiber_to_idle(fiber);
        }
    }

    fn finish_fiber_to_idle(&mut self, fiber: u8) {
        let fi = usize::from(fiber);
        if self
            .safepoint_requested
            .and_then(|t| t.targets_fiber(fiber))
            .is_some()
        {
            let wait = self.fibers[fi].wait_ops_since_request;
            if self.all_other_targeted_fibers_at_safepoint(fiber) {
                self.counters.ttsp_last_fiber_mutator_ops = wait;
                if wait > self.counters.max_ttsp_mutator_ops {
                    self.counters.max_ttsp_mutator_ops = wait;
                }
            }
        }
        self.fibers[fi].state = FiberState::Idle;
    }

    fn park_fiber(&mut self, fiber: u8, reason: SafepointReason) {
        let fi = usize::from(fiber);
        let wait = self.fibers[fi].wait_ops_since_request;
        if self.all_other_targeted_fibers_at_safepoint(fiber) {
            self.counters.ttsp_last_fiber_mutator_ops = wait;
            if wait > self.counters.max_ttsp_mutator_ops {
                self.counters.max_ttsp_mutator_ops = wait;
            }
        }
        self.fibers[fi].state = FiberState::Parked { reason };
    }

    fn all_other_targeted_fibers_at_safepoint(&self, arriving_fiber: u8) -> bool {
        let Some(target) = self.safepoint_requested else {
            return false;
        };
        for fi in 0..usize::from(self.active_fibers) {
            let f = fi as u8;
            if f != arriving_fiber
                && target.targets_fiber(f).is_some()
                && !self.fibers[fi].state.is_at_safepoint()
            {
                return false;
            }
        }
        true
    }

    fn update_implicit_safepoint_phase_transitions(&mut self) {
        if self.phase == CollectorPhase::WaitingForMarkTerm && self.all_fibers_at_safepoint() {
            self.phase = CollectorPhase::MarkTermStw;
        } else if self.phase == CollectorPhase::WaitingForMinorScavenge
            && self.all_fibers_at_safepoint()
        {
            self.phase = CollectorPhase::MinorScavengeStw;
        }
    }

    fn reset_wait_ops(&mut self) {
        for fi in 0..usize::from(self.active_fibers) {
            self.fibers[fi].wait_ops_since_request = 0;
        }
    }

    fn unpark_all_fibers(&mut self) {
        for fi in 0..usize::from(self.active_fibers) {
            if let FiberState::Parked { reason } = self.fibers[fi].state {
                if reason == SafepointReason::MinorScavenge && self.minor_scavenge_deferred {
                    continue;
                }
                self.fibers[fi].state =
                    if (self.fibers[fi].pc as usize) >= self.fibers[fi].effective_len() {
                        FiberState::Idle
                    } else {
                        FiberState::Running
                    };
            }
        }
    }

    fn unpark_all_fibers_including_minor(&mut self) {
        for fi in 0..usize::from(self.active_fibers) {
            if matches!(self.fibers[fi].state, FiberState::Parked { .. }) {
                self.fibers[fi].state =
                    if (self.fibers[fi].pc as usize) >= self.fibers[fi].effective_len() {
                        FiberState::Idle
                    } else {
                        FiberState::Running
                    };
            }
        }
    }

    fn account_collector_op_counters(&mut self, op: CollectorOp) {
        if op.is_stw() {
            self.counters.stw_collector_ops += 1;
            self.counters.current_cycle_stw_ops += 1;
            self.counters.current_contiguous_stw_ops += 1;
            if self.counters.current_contiguous_stw_ops > self.counters.max_contiguous_stw_ops {
                self.counters.max_contiguous_stw_ops = self.counters.current_contiguous_stw_ops;
            }
            if matches!(op, CollectorOp::MarkTermDrainPop { .. }) {
                self.counters.collector_mark_pops += 1;
            }
        } else {
            self.counters.current_contiguous_stw_ops = 0;
            match op {
                CollectorOp::RequestSafepoint(_) => {}
                CollectorOp::ScanFiber { .. } | CollectorOp::SweepSlot { .. } => {
                    self.counters.collector_concurrent_ops += 1;
                }
                CollectorOp::PopMarkGray { .. } => {
                    self.counters.collector_concurrent_ops += 1;
                    self.counters.collector_mark_pops += 1;
                }
                _ => {}
            }
        }
    }

    /// Executes a single `ActorSlot` on `self`.
    pub fn step_actor(
        &mut self,
        actor: ActorSlot,
        lane: &mut [u8],
        om: &mut [u8],
        hw: &mut SpanHighWater,
    ) -> Result<DecodedFrame, FixedError> {
        match actor {
            ActorSlot::Collector => self.step_collector(lane, om, hw),
            ActorSlot::CollectorRequestMinor => self.step_collector_request_minor(lane, om, hw),
            ActorSlot::Mutator { fiber } => self.step_mutator(fiber, lane, om, hw),
            ActorSlot::EditMutator { fiber } => self.step_edit_mutator(fiber, lane, om, hw),
        }
    }
}

#[derive(Clone, Copy)]
struct CycleEndFrameData {
    cycle: u32,
    retained_count: u16,
    retained_phys_ids: [u16; MAX_SLOTS],
    floating_count: u16,
    precision_count: u16,
    pre_sweep_occupied_count: u16,
    floating_mask: u64,
    prec_over_mask: u64,
    prec_quiescent_mask: u64,
    prec_cross_mask: u64,
}

/// Runs the tape already stored inside `target_bank` (`initial_state`, `prog0/1`, `actor_slots`)
/// using `lane` (`W_VM_A` or `W_VM_B`) and `om` (`W_ORACLE_MON`), writing all `1 + actor_len` frames
/// directly into `target_bank`, enforcing `history_byte_budget` (including reduced-budget tests).
#[allow(clippy::too_many_arguments)]
pub fn simulate_tape_into_bank(
    target_bank: &mut [u8],
    policy: CollectorPolicy,
    lane: &mut [u8],
    om: &mut [u8],
    hw: &mut SpanHighWater,
    history_byte_budget: u64,
    is_lane_b: bool,
) -> Result<LaneVm, FixedError> {
    let actor_len = bank_actor_len(target_bank);
    let mut vm = LaneVm::init_from_bank_tape(target_bank, policy, lane)?;

    let check_budget =
        |frames_so_far: usize, vm_ref: &LaneVm, bank_ref: &[u8]| -> Result<(), FixedError> {
            let frames_b = (frames_so_far as u64).saturating_mul(FRAME_BYTES as u64);
            let phys_b = (u64::from(vm_ref.phys_count) + 1).saturating_mul(BANK_PHYS_STRIDE as u64);
            let log_b =
                (u64::from(vm_ref.logical_count) + 1).saturating_mul(BANK_LOGICAL_STRIDE as u64);
            let aud_b = u64::from(vm_ref.audit_count).saturating_mul(BANK_AUDIT_STRIDE as u64);
            let prog_b = ((bank_prog_len(bank_ref, 0) + bank_prog_len(bank_ref, 1)) as u64)
                .saturating_mul(PROG_OP_STRIDE as u64);
            let act_b = (frames_so_far.saturating_sub(1) as u64).saturating_mul(2);
            let req = frames_b
                .saturating_add(phys_b)
                .saturating_add(log_b)
                .saturating_add(aud_b)
                .saturating_add(prog_b)
                .saturating_add(act_b);
            if req > history_byte_budget {
                return Err(FixedError::history_budget(req, history_byte_budget));
            }
            Ok(())
        };

    let f0 = vm.initial_frame(lane, om, hw)?;
    check_budget(1, &vm, target_bank)?;
    bank_write_frame(target_bank, 0, &f0)?;

    for step_i in 0..actor_len {
        let actor = decode_actor_2(target_bank, BANK_OFF_ACTORS + step_i * 2)?;
        let df = vm.step_actor(actor, lane, om, hw)?;
        check_budget(step_i + 2, &vm, target_bank)?;
        bank_write_frame(target_bank, step_i + 1, &df)?;
        // Store mutator milestone in page 119 for O(1) cursor alignment
        if let ExecutedOp::Mutator { fiber, op_idx, .. } = df.executed_op {
            write_u32(
                target_bank,
                BANK_OFF_MILESTONES + step_i * 8,
                u32::from(fiber) | (1u32 << 8),
            )?;
            write_u32(target_bank, BANK_OFF_MILESTONES + step_i * 8 + 4, op_idx)?;
        } else {
            write_u32(target_bank, BANK_OFF_MILESTONES + step_i * 8, 0)?;
            write_u32(target_bank, BANK_OFF_MILESTONES + step_i * 8 + 4, 0)?;
        }
    }

    write_u16(target_bank, BHDR_OFF_FRAME_COUNT, (actor_len + 1) as u16)?;
    write_u16(target_bank, BHDR_OFF_CURSOR, actor_len as u16)?;
    vm.flush_dictionaries_to_bank(lane, target_bank)?;
    let measured = vm.measured_lane_bytes();
    if is_lane_b {
        hw.record_vm_b(measured);
    } else {
        hw.record_vm_a(measured);
    }
    Ok(vm)
}
