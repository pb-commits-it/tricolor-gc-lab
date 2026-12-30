//! Four-bank transactional engine, counterfactual alignment & badge streamer, TC-CP2 binary
//! checkpoint export/restore, and segmented streaming JSON export.
//! Pure `#![forbid(unsafe_code)]`, `#![no_std]`, zero heap allocation.

use core::fmt::Write;

use crate::arena::{AllocMarkColor, MAX_FIBERS_CAPACITY};
use crate::counterfactual::{
    ActorSlot, DeltaOutcome, FirstDivergence, ObjectSurvivalDelta, MAX_ADAPTED_STEPS,
};
use crate::fixed::bank::*;
use crate::fixed::json_codec::{
    decode_legal_edit_flat, decode_optional_policy_flat, decode_replay_b64_into_bank,
    decode_replay_json_into_bank, encode_base64url_into, stream_bank_replay_json_window,
    validate_mutator_op_bounds_no_alloc, WindowWriter,
};
use crate::fixed::layout::*;
use crate::fixed::presets_fixed::write_preset_tape_to_bank;
use crate::fixed::view_render::{
    render_bank_active_view_response_json, render_counterfactual_diff_response_json,
    render_witness_path_response_json, write_cells_catalog_response_json,
    write_error_response_json, write_ok_str_response_json,
};
use crate::fixed::vm_lane::{
    lane_lookup_logical_by_seq, lane_read_logical, plane_get, simulate_tape_into_bank, LaneVm,
    PLANE_BYTES, PLANE_CYCLE1_RETAINED, PLANE_SWEPT_LIVE,
};
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::presets::PresetId;
use crate::vm::{
    CollectorOp, CollectorPhase, ExecutedOp, FiberScanState, FiberState, LegalMutatorOp,
    SafepointReason, SafepointTarget, VmFault,
};

pub const DEFAULT_HISTORY_BYTE_BUDGET: u64 = 33_554_432; // 32 MiB

// ---------- W_ALIGN_CMP (2 MiB) Exact Internal Byte Offsets ----------
// Block table: up to 4,097 collector blocks × 16 B = 65,552 B
const AC_OFF_BLOCKS: usize = 0;
const AC_BLOCK_STRIDE: usize = 16; // start_actor(u16), len(u16), has_minor_req(u8), milestone_kind(u8), pad(u16), arg(u32), pad(u32)
                                   // Mutator list: up to 4,096 mutators × 16 B = 65,536 B
const AC_OFF_MUTATORS: usize = 65_568;
const AC_MUT_STRIDE: usize = 16; // fiber(u8), is_edit(u8), primary_fault_tag(u8), fa(u8), fb(u8), pad(u8), fslot(u16), fepoch(u32), fneeded_avail(u32)
                                 // Adapted alt actor slots: 4,096 × 2 B = 8,192 B
const AC_OFF_ALT_ACTORS: usize = 131_104;
const TX_JOURNAL_ENTRY_BYTES: usize = 64;

const MS_NONE: u8 = 0;
const MS_WAIT_MARK_START: u8 = 1;
const MS_IN_MARKING: u8 = 2;
const MS_WAIT_OR_ENTER_MARK_TERM: u8 = 3;
const MS_IN_SWEEP: u8 = 4;
const MS_FINISHED_TO_IDLE: u8 = 5;

#[inline]
fn bank_tail_plane_get(bank: &[u8], plane: usize, idx: u16) -> bool {
    let i = usize::from(idx);
    if i >= 16_384 {
        return false;
    }
    let off = BANK_OFF_TAIL_VM_STATE + 512 + plane * PLANE_BYTES + (i >> 3);
    (read_u8(bank, off) & (1u8 << (i & 7))) != 0
}

fn encode_opt_fault_into_mut(buf: &mut [u8], off: usize, f: Option<VmFault>) {
    buf[off + 2..off + 16].fill(0);
    if let Some(vf) = f {
        match vf {
            VmFault::UseAfterFree(r) => {
                let _ = write_u8(buf, off + 2, 1);
                let _ = write_u16(buf, off + 6, r.slot);
                let _ = write_u32(buf, off + 8, r.epoch);
            }
            VmFault::OutOfMemory => {
                let _ = write_u8(buf, off + 2, 2);
            }
            VmFault::OldGenPromotionExhausted { needed, available } => {
                let _ = write_u8(buf, off + 2, 3);
                let _ = write_u16(buf, off + 6, needed);
                let _ = write_u16(buf, off + 8, available);
            }
            VmFault::InvalidRegisterRef { fiber, reg } => {
                let _ = write_u8(buf, off + 2, 4);
                let _ = write_u8(buf, off + 3, fiber);
                let _ = write_u8(buf, off + 4, reg);
            }
        }
    }
}

fn decode_opt_fault_from_mut(buf: &[u8], off: usize) -> Option<VmFault> {
    match read_u8(buf, off + 2) {
        1 => Some(VmFault::UseAfterFree(crate::arena::ObjRef {
            slot: read_u16(buf, off + 6),
            epoch: read_u32(buf, off + 8),
        })),
        2 => Some(VmFault::OutOfMemory),
        3 => Some(VmFault::OldGenPromotionExhausted {
            needed: read_u16(buf, off + 6),
            available: read_u16(buf, off + 8),
        }),
        4 => Some(VmFault::InvalidRegisterRef {
            fiber: read_u8(buf, off + 3),
            reg: read_u8(buf, off + 4),
        }),
        _ => None,
    }
}

/// Scans `src_bank`'s actor tape & frames into `W_ALIGN_CMP` (blocks + mutators + primary milestones).
fn extract_primary_milestones_into_align(
    src_bank: &[u8],
    align_ws: &mut [u8],
) -> Result<(usize, usize), FixedError> {
    let actor_len = bank_actor_len(src_bank);
    let frame_count = bank_frame_count(src_bank);
    let mut n_blocks = 0usize;
    let mut n_muts = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;
    let mut cur_has_minor = false;

    let finalize_block = |b_idx: usize,
                          start: usize,
                          len: usize,
                          has_minor: bool,
                          ws: &mut [u8]|
     -> Result<(), FixedError> {
        let mut ms_kind = MS_NONE;
        let mut ms_arg = 0u32;
        if len > 0 && start + len < frame_count {
            let mut pops = 0u32;
            for step_i in (start + 1)..=(start + len) {
                let df = bank_read_frame(src_bank, step_i)?;
                if matches!(
                    df.executed_op,
                    ExecutedOp::Collector(CollectorOp::PopMarkGray { .. })
                ) {
                    pops += 1;
                }
                if step_i == start + len {
                    match df.phase {
                        CollectorPhase::WaitingForMarkStart => ms_kind = MS_WAIT_MARK_START,
                        CollectorPhase::MarkStartStw | CollectorPhase::Marking => {
                            ms_kind = MS_IN_MARKING;
                            ms_arg = pops;
                        }
                        CollectorPhase::WaitingForMarkTerm | CollectorPhase::MarkTermStw => {
                            ms_kind = MS_WAIT_OR_ENTER_MARK_TERM;
                        }
                        CollectorPhase::Sweep { cursor } => {
                            ms_kind = MS_IN_SWEEP;
                            ms_arg = u32::from(cursor);
                        }
                        CollectorPhase::WaitingForMinorScavenge
                        | CollectorPhase::MinorScavengeStw => {
                            ms_kind = MS_NONE;
                        }
                        CollectorPhase::Idle => ms_kind = MS_FINISHED_TO_IDLE,
                    }
                }
            }
        }
        let off = AC_OFF_BLOCKS + b_idx * AC_BLOCK_STRIDE;
        write_u16(ws, off, start as u16)?;
        write_u16(ws, off + 2, len as u16)?;
        write_u8(ws, off + 4, u8::from(has_minor))?;
        write_u8(ws, off + 5, ms_kind)?;
        write_u16(ws, off + 6, 0)?;
        write_u32(ws, off + 8, ms_arg)?;
        write_u32(ws, off + 12, 0)?;
        Ok(())
    };

    for i in 0..actor_len {
        let act = decode_actor_2(src_bank, BANK_OFF_ACTORS + i * 2)?;
        match act {
            ActorSlot::Collector => {
                cur_len += 1;
            }
            ActorSlot::CollectorRequestMinor => {
                cur_len += 1;
                cur_has_minor = true;
            }
            ActorSlot::Mutator { fiber } | ActorSlot::EditMutator { fiber } => {
                finalize_block(n_blocks, cur_start, cur_len, cur_has_minor, align_ws)?;
                n_blocks += 1;
                let is_edit = matches!(act, ActorSlot::EditMutator { .. });
                let m_off = AC_OFF_MUTATORS + n_muts * AC_MUT_STRIDE;
                write_u8(align_ws, m_off, fiber)?;
                write_u8(align_ws, m_off + 1, u8::from(is_edit))?;
                let p_fault = if i + 1 < frame_count {
                    bank_read_frame(src_bank, i + 1)?.fiber_fault
                } else {
                    None
                };
                encode_opt_fault_into_mut(align_ws, m_off, p_fault);
                n_muts += 1;
                cur_start = i + 1;
                cur_len = 0;
                cur_has_minor = false;
            }
        }
    }
    finalize_block(n_blocks, cur_start, cur_len, cur_has_minor, align_ws)?;
    n_blocks += 1;
    Ok((n_blocks, n_muts))
}

#[derive(Clone, Copy)]
struct AltResimResult {
    alt_actor_len: usize,
    first_divergence: Option<FirstDivergence>,
    alt_final_digest: [u8; 32],
    alt_safety_fault_count: u32,
    alt_precision_fault_count: u32,
}

/// Drives `target_policy` in `lane` (`W_VM_B`) aligned to `src_bank`'s milestones in `W_ALIGN_CMP`
/// with EXACT parity to `counterfactual::resimulate_for_policy`!
/// If `dest_bank_opt` is `Some(dst)`, streams frames directly into `dst` (enforcing `budget`).
#[allow(clippy::too_many_arguments)]
fn resimulate_aligned_in_lane(
    src_bank: &[u8],
    target_policy: CollectorPolicy,
    drain_to_idle_on_exhaustion: bool,
    mut dest_bank_opt: Option<&mut [u8]>,
    lane: &mut [u8],
    om: &mut [u8],
    align_ws: &mut [u8],
    hw: &mut SpanHighWater,
    budget: u64,
) -> Result<(LaneVm, AltResimResult), FixedError> {
    let (n_blocks, n_muts) = extract_primary_milestones_into_align(src_bank, align_ws)?;
    let mut vm = LaneVm::init_from_bank_tape(src_bank, target_policy, lane)?;
    let mut alt_actor_len = 0usize;
    let mut first_divergence: Option<FirstDivergence> = None;

    let p0_len = bank_prog_len(src_bank, 0);
    let p1_len = bank_prog_len(src_bank, 1);

    let check_dest_budget = |frames_so_far: usize, vm_ref: &LaneVm| -> Result<(), FixedError> {
        let frames_b = (frames_so_far as u64).saturating_mul(FRAME_BYTES as u64);
        let phys_b = (u64::from(vm_ref.phys_count) + 1).saturating_mul(BANK_PHYS_STRIDE as u64);
        let log_b =
            (u64::from(vm_ref.logical_count) + 1).saturating_mul(BANK_LOGICAL_STRIDE as u64);
        let aud_b = u64::from(vm_ref.audit_count).saturating_mul(BANK_AUDIT_STRIDE as u64);
        let prog_b = ((p0_len + p1_len) as u64).saturating_mul(PROG_OP_STRIDE as u64);
        let act_b = (frames_so_far.saturating_sub(1) as u64).saturating_mul(2);
        let req = frames_b
            .saturating_add(phys_b)
            .saturating_add(log_b)
            .saturating_add(aud_b)
            .saturating_add(prog_b)
            .saturating_add(act_b);
        if req > budget {
            return Err(FixedError::history_budget(req, budget));
        }
        Ok(())
    };

    let f0 = vm.initial_frame(lane, om, hw)?;
    if let Some(ref mut dst) = dest_bank_opt {
        check_dest_budget(1, &vm)?;
        bank_write_frame(dst, 0, &f0)?;
    }

    let step_c_slot = |slot: ActorSlot,
                       vm_ref: &mut LaneVm,
                       alt_len: &mut usize,
                       dst_opt: &mut Option<&mut [u8]>,
                       ln: &mut [u8],
                       om_buf: &mut [u8],
                       al_ws: &mut [u8],
                       hw_ref: &mut SpanHighWater|
     -> Result<CollectorOp, FixedError> {
        if vm_ref.step_index >= MAX_ADAPTED_STEPS {
            return Err(FixedError::exec("exceeded MAX_ADAPTED_STEPS (4096)"));
        }
        let df = match slot {
            ActorSlot::CollectorRequestMinor => {
                vm_ref.step_collector_request_minor(ln, om_buf, hw_ref)?
            }
            _ => vm_ref.step_collector(ln, om_buf, hw_ref)?,
        };
        let ExecutedOp::Collector(cop) = df.executed_op else {
            return Err(FixedError::exec("expected Collector executed_op"));
        };
        let rec_slot = match slot {
            ActorSlot::CollectorRequestMinor => ActorSlot::CollectorRequestMinor,
            _ => ActorSlot::Collector,
        };
        encode_actor_2(al_ws, AC_OFF_ALT_ACTORS + *alt_len * 2, rec_slot)?;
        if let Some(ref mut dst) = dst_opt {
            check_dest_budget(*alt_len + 2, vm_ref)?;
            bank_write_frame(dst, *alt_len + 1, &df)?;
            write_u32(dst, BANK_OFF_MILESTONES + *alt_len * 8, 0)?;
            write_u32(dst, BANK_OFF_MILESTONES + *alt_len * 8 + 4, 0)?;
        }
        *alt_len += 1;
        Ok(cop)
    };

    let drive_block = |b_idx: usize,
                       vm_ref: &mut LaneVm,
                       alt_len: &mut usize,
                       dst_opt: &mut Option<&mut [u8]>,
                       ln: &mut [u8],
                       om_buf: &mut [u8],
                       al_ws: &mut [u8],
                       hw_ref: &mut SpanHighWater|
     -> Result<(), FixedError> {
        let boff = AC_OFF_BLOCKS + b_idx * AC_BLOCK_STRIDE;
        let b_start = usize::from(read_u16(al_ws, boff));
        let b_len = usize::from(read_u16(al_ws, boff + 2));
        let has_minor = read_u8(al_ws, boff + 4) != 0;
        let ms_kind = read_u8(al_ws, boff + 5);
        let ms_arg = read_u32(al_ws, boff + 8);

        if has_minor || ms_kind == MS_NONE {
            for off_i in 0..b_len {
                let raw_slot = decode_actor_2(src_bank, BANK_OFF_ACTORS + (b_start + off_i) * 2)?;
                if raw_slot == ActorSlot::Collector && !vm_ref.can_step_collector() {
                    break;
                }
                step_c_slot(
                    raw_slot, vm_ref, alt_len, dst_opt, ln, om_buf, al_ws, hw_ref,
                )?;
            }
            return Ok(());
        }
        match ms_kind {
            MS_WAIT_MARK_START => {
                if vm_ref.phase == CollectorPhase::Idle && vm_ref.can_step_collector() {
                    step_c_slot(
                        ActorSlot::Collector,
                        vm_ref,
                        alt_len,
                        dst_opt,
                        ln,
                        om_buf,
                        al_ws,
                        hw_ref,
                    )?;
                }
            }
            MS_IN_MARKING => {
                while matches!(
                    vm_ref.phase,
                    CollectorPhase::WaitingForMarkStart | CollectorPhase::MarkStartStw
                ) && vm_ref.can_step_collector()
                {
                    step_c_slot(
                        ActorSlot::Collector,
                        vm_ref,
                        alt_len,
                        dst_opt,
                        ln,
                        om_buf,
                        al_ws,
                        hw_ref,
                    )?;
                }
                let mut pops_done = 0u32;
                while vm_ref.phase == CollectorPhase::Marking && vm_ref.can_step_collector() {
                    let active = usize::from(vm_ref.active_fibers);
                    let has_unscanned_work = vm_ref.safepoint_requested.is_none()
                        && (vm_ref.wl_len == 0 || !vm_ref.any_fiber_scanned_once())
                        && vm_ref.fibers[..active]
                            .iter()
                            .any(|f| f.barrier_scan_state == FiberScanState::Unscanned);
                    let has_at_sp_scan = vm_ref.fibers[..active].iter().any(|f| {
                        f.barrier_scan_state == FiberScanState::Unscanned
                            && f.state.is_at_safepoint()
                    });
                    if has_at_sp_scan || has_unscanned_work {
                        step_c_slot(
                            ActorSlot::Collector,
                            vm_ref,
                            alt_len,
                            dst_opt,
                            ln,
                            om_buf,
                            al_ws,
                            hw_ref,
                        )?;
                        continue;
                    }
                    if pops_done < ms_arg && vm_ref.wl_len > 0 {
                        let cop = step_c_slot(
                            ActorSlot::Collector,
                            vm_ref,
                            alt_len,
                            dst_opt,
                            ln,
                            om_buf,
                            al_ws,
                            hw_ref,
                        )?;
                        if matches!(cop, CollectorOp::PopMarkGray { .. }) {
                            pops_done += 1;
                        }
                    } else {
                        break;
                    }
                }
            }
            MS_WAIT_OR_ENTER_MARK_TERM => {
                while matches!(
                    vm_ref.phase,
                    CollectorPhase::WaitingForMarkStart
                        | CollectorPhase::MarkStartStw
                        | CollectorPhase::Marking
                ) && vm_ref.can_step_collector()
                {
                    let cop = step_c_slot(
                        ActorSlot::Collector,
                        vm_ref,
                        alt_len,
                        dst_opt,
                        ln,
                        om_buf,
                        al_ws,
                        hw_ref,
                    )?;
                    if matches!(
                        cop,
                        CollectorOp::RequestSafepoint(SafepointTarget::AllFibers(
                            SafepointReason::MarkTerm
                        ))
                    ) {
                        break;
                    }
                }
            }
            MS_IN_SWEEP => {
                let target_cur = ms_arg as u16;
                while vm_ref.phase != CollectorPhase::Idle && vm_ref.can_step_collector() {
                    if let CollectorPhase::Sweep { cursor: alt_c } = vm_ref.phase {
                        if alt_c >= target_cur {
                            break;
                        }
                    }
                    step_c_slot(
                        ActorSlot::Collector,
                        vm_ref,
                        alt_len,
                        dst_opt,
                        ln,
                        om_buf,
                        al_ws,
                        hw_ref,
                    )?;
                }
            }
            MS_FINISHED_TO_IDLE => {
                while vm_ref.phase != CollectorPhase::Idle && vm_ref.can_step_collector() {
                    step_c_slot(
                        ActorSlot::Collector,
                        vm_ref,
                        alt_len,
                        dst_opt,
                        ln,
                        om_buf,
                        al_ws,
                        hw_ref,
                    )?;
                }
            }
            _ => {}
        }
        Ok(())
    };

    for m_pos in 0..n_muts {
        drive_block(
            m_pos,
            &mut vm,
            &mut alt_actor_len,
            &mut dest_bank_opt,
            lane,
            om,
            align_ws,
            hw,
        )?;
        let m_off = AC_OFF_MUTATORS + m_pos * AC_MUT_STRIDE;
        let fiber = read_u8(align_ws, m_off);
        let is_edit = read_u8(align_ws, m_off + 1) != 0;
        let p_fault = decode_opt_fault_from_mut(align_ws, m_off);

        if is_edit {
            while vm.phase != CollectorPhase::Idle && vm.can_step_collector() {
                step_c_slot(
                    ActorSlot::Collector,
                    &mut vm,
                    &mut alt_actor_len,
                    &mut dest_bank_opt,
                    lane,
                    om,
                    align_ws,
                    hw,
                )?;
            }
        }

        let fi = usize::from(fiber);
        let alt_op_idx = vm.fibers[fi].pc;
        let can_run = if is_edit {
            vm.can_apply_legal_mutator_edit(fiber).is_ok()
        } else {
            vm.can_step_mutator(fiber)
        };
        if !can_run {
            if first_divergence.is_none() {
                first_divergence = Some(match vm.fibers[fi].state {
                    FiberState::Faulted(VmFault::OutOfMemory) => FirstDivergence::OutOfMemoryHalt {
                        fiber,
                        op_idx: alt_op_idx,
                    },
                    FiberState::Faulted(_) => FirstDivergence::MutatorFaultHalt {
                        fiber,
                        op_idx: alt_op_idx,
                    },
                    _ => FirstDivergence::ParkStateMismatch {
                        fiber,
                        op_idx: alt_op_idx,
                    },
                });
            }
            break;
        }

        if vm.step_index >= MAX_ADAPTED_STEPS {
            return Err(FixedError::exec("exceeded MAX_ADAPTED_STEPS (4096)"));
        }
        let (slot_rec, df) = if is_edit {
            (
                ActorSlot::EditMutator { fiber },
                vm.step_edit_mutator(fiber, lane, om, hw)?,
            )
        } else {
            (
                ActorSlot::Mutator { fiber },
                vm.step_mutator(fiber, lane, om, hw)?,
            )
        };
        encode_actor_2(align_ws, AC_OFF_ALT_ACTORS + alt_actor_len * 2, slot_rec)?;
        if let Some(ref mut dst) = dest_bank_opt {
            check_dest_budget(alt_actor_len + 2, &vm)?;
            bank_write_frame(dst, alt_actor_len + 1, &df)?;
            if let ExecutedOp::Mutator {
                fiber: mf, op_idx, ..
            } = df.executed_op
            {
                write_u32(
                    dst,
                    BANK_OFF_MILESTONES + alt_actor_len * 8,
                    u32::from(mf) | (1u32 << 8),
                )?;
                write_u32(dst, BANK_OFF_MILESTONES + alt_actor_len * 8 + 4, op_idx)?;
            }
        }
        alt_actor_len += 1;

        if first_divergence.is_none() && p_fault != df.fiber_fault {
            let is_oom = matches!(p_fault, Some(VmFault::OutOfMemory))
                || matches!(df.fiber_fault, Some(VmFault::OutOfMemory));
            first_divergence = Some(if is_oom {
                FirstDivergence::OutOfMemoryHalt {
                    fiber,
                    op_idx: alt_op_idx,
                }
            } else {
                FirstDivergence::MutatorFaultHalt {
                    fiber,
                    op_idx: alt_op_idx,
                }
            });
        }

        let parked_single = matches!(
            vm.fibers[fi].state,
            FiberState::Parked {
                reason: SafepointReason::FiberScan
            }
        );
        if parked_single && vm.can_step_collector() {
            let next_b_len = if m_pos + 1 < n_blocks {
                usize::from(read_u16(
                    align_ws,
                    AC_OFF_BLOCKS + (m_pos + 1) * AC_BLOCK_STRIDE + 2,
                ))
            } else {
                0
            };
            if next_b_len == 0 {
                step_c_slot(
                    ActorSlot::Collector,
                    &mut vm,
                    &mut alt_actor_len,
                    &mut dest_bank_opt,
                    lane,
                    om,
                    align_ws,
                    hw,
                )?;
            }
        }
    }

    // Final collector block
    drive_block(
        n_blocks - 1,
        &mut vm,
        &mut alt_actor_len,
        &mut dest_bank_opt,
        lane,
        om,
        align_ws,
        hw,
    )?;

    if drain_to_idle_on_exhaustion {
        while vm.phase != CollectorPhase::Idle {
            if vm.can_step_collector() {
                step_c_slot(
                    ActorSlot::Collector,
                    &mut vm,
                    &mut alt_actor_len,
                    &mut dest_bank_opt,
                    lane,
                    om,
                    align_ws,
                    hw,
                )?;
            } else if let Some(rf) = (0..vm.active_fibers).find(|&f| vm.can_step_mutator(f)) {
                if vm.step_index >= MAX_ADAPTED_STEPS {
                    return Err(FixedError::exec("exceeded MAX_ADAPTED_STEPS (4096)"));
                }
                let df = vm.step_mutator(rf, lane, om, hw)?;
                encode_actor_2(
                    align_ws,
                    AC_OFF_ALT_ACTORS + alt_actor_len * 2,
                    ActorSlot::Mutator { fiber: rf },
                )?;
                if let Some(ref mut dst) = dest_bank_opt {
                    check_dest_budget(alt_actor_len + 2, &vm)?;
                    bank_write_frame(dst, alt_actor_len + 1, &df)?;
                    if let ExecutedOp::Mutator {
                        fiber: mf, op_idx, ..
                    } = df.executed_op
                    {
                        write_u32(
                            dst,
                            BANK_OFF_MILESTONES + alt_actor_len * 8,
                            u32::from(mf) | (1u32 << 8),
                        )?;
                        write_u32(dst, BANK_OFF_MILESTONES + alt_actor_len * 8 + 4, op_idx)?;
                    }
                }
                alt_actor_len += 1;
            } else {
                break;
            }
        }
    }

    let ac_measured = n_blocks * AC_BLOCK_STRIDE + n_muts * AC_MUT_STRIDE + alt_actor_len * 2;
    hw.record_align_cmp(ac_measured);
    hw.record_vm_b(vm.measured_lane_bytes());

    let res = AltResimResult {
        alt_actor_len,
        first_divergence,
        alt_final_digest: vm.last_digest,
        alt_safety_fault_count: vm.total_safety_faults,
        alt_precision_fault_count: vm.total_precision_faults,
    };
    Ok((vm, res))
}

/// Computes counterfactual diff for `alt_policy` against `src_bank` strictly inside `W_VM_B` + `W_ALIGN_CMP`.
fn compute_counterfactual_diff_in_scratch(
    src_bank: &[u8],
    alt_policy: CollectorPolicy,
    lane_b: &mut [u8],
    om: &mut [u8],
    align_ws: &mut [u8],
    hw: &mut SpanHighWater,
    deltas_out: &mut [ObjectSurvivalDelta; MAX_DELTAS_PER_ALT],
) -> Result<(CachedAltSummary, usize), FixedError> {
    let (alt_vm, res) = resimulate_aligned_in_lane(
        src_bank,
        alt_policy,
        true,
        None,
        lane_b,
        om,
        align_ws,
        hw,
        u64::MAX,
    )?;

    let mut d_cnt = 0usize;
    // 1. SavedInAlt: iterate primary logical records in ascending `alloc_seq` order (sorted index in Page 120!)
    let prim_log_n = usize::from(bank_logical_count(src_bank)).min(MAX_LOGICAL_OBJECTS);
    for i in 0..prim_log_n {
        let p_lid = read_u16(src_bank, BANK_OFF_LOGICAL_INDEX + i * 2);
        if bank_tail_plane_get(src_bank, PLANE_SWEPT_LIVE, p_lid) {
            let seq = bank_read_logical(src_bank, p_lid).alloc_seq;
            if let Some(a_lid) = lane_lookup_logical_by_seq(lane_b, seq) {
                if plane_get(lane_b, PLANE_CYCLE1_RETAINED, a_lid)
                    && !plane_get(lane_b, PLANE_SWEPT_LIVE, a_lid)
                    && d_cnt < MAX_DELTAS_PER_ALT
                {
                    deltas_out[d_cnt] = ObjectSurvivalDelta {
                        alloc_seq: seq,
                        outcome: DeltaOutcome::SavedInAlt,
                        shade_cause: lane_read_logical(lane_b, a_lid).first_shade,
                    };
                    d_cnt += 1;
                }
            }
        }
    }

    // 2. LostInAlt: collect alt swept objects whose seq was retained (and not swept) in primary, sorted by alloc_seq
    let lost_start = d_cnt;
    for a_lid in 1..=alt_vm.logical_count {
        if plane_get(lane_b, PLANE_SWEPT_LIVE, a_lid) {
            let seq = lane_read_logical(lane_b, a_lid).alloc_seq;
            if let Some(p_lid) = bank_lookup_logical_id(src_bank, seq) {
                if bank_tail_plane_get(src_bank, PLANE_CYCLE1_RETAINED, p_lid)
                    && !bank_tail_plane_get(src_bank, PLANE_SWEPT_LIVE, p_lid)
                    && d_cnt < MAX_DELTAS_PER_ALT
                {
                    deltas_out[d_cnt] = ObjectSurvivalDelta {
                        alloc_seq: seq,
                        outcome: DeltaOutcome::LostInAlt,
                        shade_cause: bank_read_logical(src_bank, p_lid).first_shade,
                    };
                    d_cnt += 1;
                }
            }
        }
    }
    // Insertion sort `LostInAlt` slice by ascending `alloc_seq` (<= 64 elements!)
    for i in (lost_start + 1)..d_cnt {
        let mut j = i;
        while j > lost_start && deltas_out[j - 1].alloc_seq > deltas_out[j].alloc_seq {
            deltas_out.swap(j - 1, j);
            j -= 1;
        }
    }

    let summary = CachedAltSummary {
        alt_policy,
        delta_count: d_cnt as u16,
        alt_safety_fault_count: res.alt_safety_fault_count,
        alt_precision_fault_count: res.alt_precision_fault_count,
        first_divergence: res.first_divergence,
        alt_final_digest: res.alt_final_digest,
    };
    Ok((summary, d_cnt))
}

/// Computes and caches the up-to-3 default counterfactual badges in `bank` Page 121 (strictly serial via `W_VM_B`).
fn compute_and_store_default_badges(
    bank: &mut [u8],
    lane_b: &mut [u8],
    om: &mut [u8],
    align_ws: &mut [u8],
    hw: &mut SpanHighWater,
) -> Result<(), FixedError> {
    let policy = bank_policy(bank);
    let init_dec = decode_initial_state_16k(
        &bank[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
        false,
    )?;
    if init_dec.init.generational.is_some() || policy.is_sound() {
        write_u8(bank, BHDR_OFF_BADGE_ALT_COUNT, 0)?;
        return Ok(());
    }
    let candidates = [
        CollectorPolicy {
            barrier: HeapBarrierKind::YuasaDelete,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: false,
            alloc_color_during_mark: AllocMarkColor::Black,
        },
        CollectorPolicy {
            barrier: HeapBarrierKind::DijkstraInsert,
            root_scan: policy.root_scan,
            mark_term_rescan_stacks: true,
            alloc_color_during_mark: AllocMarkColor::White,
        },
        CollectorPolicy {
            barrier: HeapBarrierKind::Go18HybridConditional,
            root_scan: policy.root_scan,
            mark_term_rescan_stacks: policy.mark_term_rescan_stacks,
            alloc_color_during_mark: AllocMarkColor::Black,
        },
    ];
    let mut stored = 0usize;
    let mut deltas_buf = [ObjectSurvivalDelta {
        alloc_seq: 0,
        outcome: DeltaOutcome::SavedInAlt,
        shade_cause: None,
    }; MAX_DELTAS_PER_ALT];

    for alt_p in candidates {
        if alt_p == policy {
            continue;
        }
        if let Ok((sum, d_cnt)) = compute_counterfactual_diff_in_scratch(
            bank,
            alt_p,
            lane_b,
            om,
            align_ws,
            hw,
            &mut deltas_buf,
        ) {
            if d_cnt > 0 && stored < MAX_BADGE_ALTS {
                bank_write_cached_badges(bank, stored, &sum, &deltas_buf[..d_cnt])?;
                stored += 1;
            }
        }
    }
    write_u8(bank, BHDR_OFF_BADGE_ALT_COUNT, stored as u8)?;
    write_u32(bank, BHDR_OFF_BADGES_VALID_GEN, bank_gen(bank))?;
    write_u32(
        bank,
        BHDR_OFF_BADGES_VALID_STEPS,
        bank_actor_len(bank) as u32,
    )?;
    Ok(())
}

/// Builds a policy-switched timeline from `src_bank` into `dst_bank`, preserving cursor milestone alignment.
#[allow(clippy::too_many_arguments)]
fn build_policy_switched_bank(
    src_bank: &[u8],
    dst_bank: &mut [u8],
    new_policy: CollectorPolicy,
    dst_role: BankRole,
    host_gen: u32,
    new_bank_gen: u32,
    lane_b: &mut [u8],
    om: &mut [u8],
    align_ws: &mut [u8],
    hw: &mut SpanHighWater,
    budget: u64,
) -> Result<(), FixedError> {
    let src_fc = bank_frame_count(src_bank);
    let prev_cursor = bank_cursor(src_bank);
    let was_at_end = prev_cursor + 1 >= src_fc;
    let prev_preset = bank_preset_id(src_bank);
    let total_slots = read_u16(src_bank, BHDR_OFF_TOTAL_SLOTS);
    let active_fibers = read_u8(src_bank, BHDR_OFF_ACTIVE_FIBERS);
    let ui_mode = read_u8(src_bank, BHDR_OFF_UI_MODE) != 0;

    bank_init_header(
        dst_bank,
        dst_role,
        host_gen,
        new_bank_gen,
        prev_preset,
        new_policy,
        total_slots,
        active_fibers,
        ui_mode,
    )?;

    // Copy initial state & programs from src_bank
    let mut init_dec = decode_initial_state_16k(
        &src_bank[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
        false,
    )?;
    init_dec.init.policy = new_policy;
    let mut p_lens = [bank_prog_len(src_bank, 0), bank_prog_len(src_bank, 1)];
    if p_lens[0] > 0 {
        let b = p_lens[0] * PROG_OP_STRIDE;
        dst_bank[BANK_OFF_PROG0..BANK_OFF_PROG0 + b]
            .copy_from_slice(&src_bank[BANK_OFF_PROG0..BANK_OFF_PROG0 + b]);
    }
    if p_lens[1] > 0 {
        let b = p_lens[1] * PROG_OP_STRIDE;
        dst_bank[BANK_OFF_PROG1..BANK_OFF_PROG1 + b]
            .copy_from_slice(&src_bank[BANK_OFF_PROG1..BANK_OFF_PROG1 + b]);
    }

    if new_policy == bank_policy(src_bank) {
        let act_len = bank_actor_len(src_bank);
        if act_len > 0 {
            dst_bank[BANK_OFF_ACTORS..BANK_OFF_ACTORS + act_len * 2]
                .copy_from_slice(&src_bank[BANK_OFF_ACTORS..BANK_OFF_ACTORS + act_len * 2]);
        }
        write_u16(dst_bank, BHDR_OFF_PROG0_LEN, p_lens[0] as u16)?;
        write_u16(dst_bank, BHDR_OFF_PROG1_LEN, p_lens[1] as u16)?;
        write_u16(
            dst_bank,
            BHDR_OFF_UNLOCKED0,
            read_u16(src_bank, BHDR_OFF_UNLOCKED0),
        )?;
        write_u16(
            dst_bank,
            BHDR_OFF_UNLOCKED1,
            read_u16(src_bank, BHDR_OFF_UNLOCKED1),
        )?;
        write_u16(dst_bank, BHDR_OFF_ACTOR_LEN, act_len as u16)?;
        encode_initial_state_16k(
            &mut dst_bank[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
            &init_dec.init,
            p_lens[0] as u32,
            p_lens[1] as u32,
            act_len as u32,
            (act_len + 1) as u32,
            read_u32(src_bank, BHDR_OFF_PRESET_ID),
            prev_cursor as u32,
            u32::from(ui_mode),
        )?;
        let _ = simulate_tape_into_bank(dst_bank, new_policy, lane_b, om, hw, budget, true)?;
        let new_cur = prev_cursor.min(bank_frame_count(dst_bank).saturating_sub(1));
        bank_set_cursor(dst_bank, new_cur)?;
        compute_and_store_default_badges(dst_bank, lane_b, om, align_ws, hw)?;
        bank_set_valid(dst_bank, true)?;
        return Ok(());
    }

    // Find mutator milestone at or before prev_cursor (`replay.rs:678-688`)
    let mut milestone_key: Option<(u8, u32)> = None;
    if !was_at_end {
        for s_idx in (1..=prev_cursor).rev() {
            let w0 = read_u32(src_bank, BANK_OFF_MILESTONES + (s_idx - 1) * 8);
            if (w0 & (1u32 << 8)) != 0 {
                let f = (w0 & 0xFF) as u8;
                let op_i = read_u32(src_bank, BANK_OFF_MILESTONES + (s_idx - 1) * 8 + 4);
                milestone_key = Some((f, op_i));
                break;
            }
        }
    }

    let ended_at_idle = bank_read_frame(src_bank, src_fc - 1)?.phase == CollectorPhase::Idle;
    let (alt_vm, res) = resimulate_aligned_in_lane(
        src_bank,
        new_policy,
        ended_at_idle,
        Some(dst_bank),
        lane_b,
        om,
        align_ws,
        hw,
        budget,
    )?;

    // Copy adapted actors from W_ALIGN_CMP into dst_bank and adjust EditMutator program tails (`replay.rs:698-715`)
    let new_act_len = res.alt_actor_len;
    if new_act_len > 0 {
        dst_bank[BANK_OFF_ACTORS..BANK_OFF_ACTORS + new_act_len * 2]
            .copy_from_slice(&align_ws[AC_OFF_ALT_ACTORS..AC_OFF_ALT_ACTORS + new_act_len * 2]);
    }
    let src_act_len = bank_actor_len(src_bank);
    let mut orig_edits = [0usize; 2];
    for i in 0..src_act_len {
        if let Ok(ActorSlot::EditMutator { fiber }) =
            decode_actor_2(src_bank, BANK_OFF_ACTORS + i * 2)
        {
            if usize::from(fiber) < 2 {
                orig_edits[usize::from(fiber)] += 1;
            }
        }
    }
    let mut kept_edits = [0usize; 2];
    for i in 0..new_act_len {
        if let Ok(ActorSlot::EditMutator { fiber }) =
            decode_actor_2(dst_bank, BANK_OFF_ACTORS + i * 2)
        {
            if usize::from(fiber) < 2 {
                kept_edits[usize::from(fiber)] += 1;
            }
        }
    }
    for fi in 0..usize::from(active_fibers).min(2) {
        if kept_edits[fi] < orig_edits[fi] {
            let drop_n = orig_edits[fi] - kept_edits[fi];
            p_lens[fi] = p_lens[fi].saturating_sub(drop_n);
        }
    }
    let u0 = p_lens[0].saturating_sub(kept_edits[0]) as u16;
    let u1 = p_lens[1].saturating_sub(kept_edits[1]) as u16;

    write_u16(dst_bank, BHDR_OFF_PROG0_LEN, p_lens[0] as u16)?;
    write_u16(dst_bank, BHDR_OFF_PROG1_LEN, p_lens[1] as u16)?;
    write_u16(dst_bank, BHDR_OFF_UNLOCKED0, u0)?;
    write_u16(dst_bank, BHDR_OFF_UNLOCKED1, u1)?;
    write_u16(dst_bank, BHDR_OFF_ACTOR_LEN, new_act_len as u16)?;
    write_u16(dst_bank, BHDR_OFF_FRAME_COUNT, (new_act_len + 1) as u16)?;

    let new_fc = new_act_len + 1;
    let new_cursor = if was_at_end {
        new_fc - 1
    } else if let Some((tf, top)) = milestone_key {
        let mut found = new_fc - 1;
        for step_i in 0..new_act_len {
            let w0 = read_u32(dst_bank, BANK_OFF_MILESTONES + step_i * 8);
            if (w0 & (1u32 << 8)) != 0
                && (w0 & 0xFF) as u8 == tf
                && read_u32(dst_bank, BANK_OFF_MILESTONES + step_i * 8 + 4) == top
            {
                found = step_i + 1;
                break;
            }
        }
        found
    } else {
        prev_cursor.min(new_fc - 1)
    };
    write_u16(dst_bank, BHDR_OFF_CURSOR, new_cursor as u16)?;

    encode_initial_state_16k(
        &mut dst_bank[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
        &init_dec.init,
        p_lens[0] as u32,
        p_lens[1] as u32,
        new_act_len as u32,
        new_fc as u32,
        read_u32(src_bank, BHDR_OFF_PRESET_ID),
        new_cursor as u32,
        u32::from(ui_mode),
    )?;

    alt_vm.flush_dictionaries_to_bank(lane_b, dst_bank)?;
    compute_and_store_default_badges(dst_bank, lane_b, om, align_ws, hw)?;
    bank_set_valid(dst_bank, true)?;
    Ok(())
}

// ---------- Four-Bank Transactional Controller (`FixedEngine`) ----------

#[derive(Clone, Copy, Debug)]
pub struct BankTelemetry {
    pub generation: u32,
    pub tx_active: bool,
    pub tx_token: u32,
    pub primary_bank: i8,
    pub compare_bank: i8,
    pub pending_primary_bank: i8,
    pub pending_compare_bank: i8,
    pub primary_handle: u32,
    pub compare_handle: u32,
    pub bank_roles: [u8; NUM_BANKS],
    pub bank_frames: [u16; NUM_BANKS],
    pub bank_bytes_used: [u64; NUM_BANKS],
    pub bank_phys_counts: [u16; NUM_BANKS],
    pub bank_logical_counts: [u16; NUM_BANKS],
    pub bank_audit_counts: [u16; NUM_BANKS],
    pub history_byte_budget: u64,
    pub high_water: SpanHighWater,
}

pub struct FixedEngine {
    pub generation: u32,
    next_handle_seq: u32,
    next_bank_gen: u32,
    primary_bank: Option<usize>,
    primary_handle: u32,
    compare_bank: Option<usize>,
    compare_handle: u32,
    // Active serial transaction state (`one serial transaction, one outstanding command`)
    tx_active: bool,
    tx_token: u32,
    pending_primary_bank: Option<usize>,
    pending_primary_handle: u32,
    pending_compare_bank: Option<usize>,
    pending_compare_handle: u32,
    pending_drop_compare: bool,
    tx_ctrl_cursor: usize,
    // Output tracking (fixed I/O spans)
    pub last_output_is_error: bool,
    pub last_output_is_pending: bool,
    pub last_output_len: usize,
    pub last_stream_total: usize,
    pub history_byte_budget: u64,
    pub high_water: SpanHighWater,
}

impl Default for FixedEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FixedEngine {
    pub const fn new() -> Self {
        Self {
            generation: 1,
            next_handle_seq: 1,
            next_bank_gen: 1,
            primary_bank: None,
            primary_handle: 0,
            compare_bank: None,
            compare_handle: 0,
            tx_active: false,
            tx_token: 0,
            pending_primary_bank: None,
            pending_primary_handle: 0,
            pending_compare_bank: None,
            pending_compare_handle: 0,
            pending_drop_compare: false,
            tx_ctrl_cursor: 0,
            last_output_is_error: false,
            last_output_is_pending: false,
            last_output_len: 0,
            last_stream_total: 0,
            history_byte_budget: DEFAULT_HISTORY_BYTE_BUDGET,
            high_water: SpanHighWater {
                decode_peak: 0,
                vm_a_peak: 0,
                vm_b_peak: 0,
                oracle_mon_peak: 0,
                align_cmp_peak: 0,
                views_export_peak: 0,
                recovery_peak: 0,
                tx_ctrl_peak: 0,
                ingress_peak: 0,
                resp_peak: 0,
                stream_peak: 0,
                error_peak: 0,
            },
        }
    }

    pub fn set_generation(&mut self, gen: u32) {
        self.generation = gen.max(1);
    }

    /// Test-only reduced budget override (never exported in release WASM!).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_history_byte_budget_for_test(&mut self, budget: u64) {
        self.history_byte_budget = budget;
    }

    fn alloc_handle(&mut self) -> u32 {
        let seq = self.next_handle_seq & 0xFFFF;
        self.next_handle_seq = self.next_handle_seq.wrapping_add(1).max(1);
        ((self.generation & 0xFFFF) << 16) | seq.max(1)
    }

    fn alloc_bank_gen(&mut self) -> u32 {
        let g = self.next_bank_gen;
        self.next_bank_gen = self.next_bank_gen.wrapping_add(1).max(1);
        g
    }

    fn check_handle_generation(&self, handle: u32) -> Result<(), FixedError> {
        if handle == 0 {
            return Err(FixedError::exec("invalid session_id"));
        }
        let h_gen = handle >> 16;
        if h_gen != (self.generation & 0xFFFF) {
            return Err(FixedError::exec("stale generation handle rejected"));
        }
        Ok(())
    }

    fn resolve_bank_for_handle(&self, handle: u32) -> Result<usize, FixedError> {
        self.check_handle_generation(handle)?;
        if handle == self.primary_handle {
            if let Some(b) = self.primary_bank {
                return Ok(b);
            }
        }
        if handle == self.compare_handle {
            if let Some(b) = self.compare_bank {
                return Ok(b);
            }
        }
        if self.tx_active {
            if handle == self.pending_primary_handle {
                if let Some(b) = self.pending_primary_bank {
                    return Ok(b);
                }
            }
            if handle == self.pending_compare_handle {
                if let Some(b) = self.pending_compare_bank {
                    return Ok(b);
                }
            }
        }
        Err(FixedError::exec("invalid session_id"))
    }

    fn find_free_bank(&self) -> Result<usize, FixedError> {
        for idx in 0..NUM_BANKS {
            if self.primary_bank != Some(idx)
                && self.compare_bank != Some(idx)
                && self.pending_primary_bank != Some(idx)
                && self.pending_compare_bank != Some(idx)
            {
                return Ok(idx);
            }
        }
        Err(FixedError::exec(
            "all four fixed banks are currently occupied",
        ))
    }

    fn total_live_and_staged_bytes(
        &self,
        spans: &LinearSpans<'_>,
        extra_bank: Option<usize>,
    ) -> u64 {
        let mut total = 0u64;
        for idx in 0..NUM_BANKS {
            let active = self.primary_bank == Some(idx)
                || self.compare_bank == Some(idx)
                || self.pending_primary_bank == Some(idx)
                || self.pending_compare_bank == Some(idx)
                || extra_bank == Some(idx);
            if active && bank_frame_count(spans.banks[idx]) > 0 {
                total = total.saturating_add(bank_logical_bytes_used(spans.banks[idx]));
            }
        }
        total
    }

    fn remaining_budget_for_bank(&self, spans: &LinearSpans<'_>, candidate_bank: usize) -> u64 {
        // Production 32 MiB budget covers 4 × 8 MiB banks by construction (never refuses valid 64×4097)!
        if self.history_byte_budget >= DEFAULT_HISTORY_BYTE_BUDGET {
            return DEFAULT_HISTORY_BYTE_BUDGET;
        }
        // Test-only reduced budget: charge live + already-staged banks simultaneously!
        let mut used = 0u64;
        for idx in 0..NUM_BANKS {
            if idx == candidate_bank {
                continue;
            }
            let occupied = self.primary_bank == Some(idx)
                || self.compare_bank == Some(idx)
                || self.pending_primary_bank == Some(idx)
                || self.pending_compare_bank == Some(idx);
            if occupied {
                used = used.saturating_add(bank_logical_bytes_used(spans.banks[idx]));
            }
        }
        self.history_byte_budget.saturating_sub(used)
    }

    pub fn store_error(&mut self, spans: &mut LinearSpans<'_>, err: FixedError) -> i32 {
        let n = write_error_response_json(&err, spans.io.error_page);
        self.high_water.record_error(n);
        self.last_output_is_error = true;
        self.last_output_is_pending = false;
        self.last_output_len = n;
        0
    }

    fn finish_ok_committed(&mut self, len: usize) -> i32 {
        self.last_output_is_error = false;
        self.last_output_is_pending = false;
        self.last_output_len = len;
        1
    }

    fn finish_ok_pending(&mut self, len: usize) -> i32 {
        self.last_output_is_error = false;
        self.last_output_is_pending = true;
        self.last_output_len = len;
        1
    }

    pub fn last_output_slice<'a>(&self, spans: &'a LinearSpans<'a>) -> &'a [u8] {
        let buf: &[u8] = if self.last_output_is_error {
            spans.io.error_page
        } else if self.last_output_is_pending {
            spans.io.pending_resp
        } else {
            spans.io.committed_resp
        };
        &buf[..self.last_output_len.min(buf.len())]
    }

    pub fn last_output_linear_offset(&self) -> usize {
        if self.last_output_is_error {
            I_ERROR_LINEAR_OFFSET
        } else if self.last_output_is_pending {
            I_PENDING_RESP_LINEAR_OFFSET
        } else {
            I_COMMITTED_RESP_LINEAR_OFFSET
        }
    }

    fn record_tx_journal(&mut self, spans: &mut LinearSpans<'_>, event_tag: u8) {
        let off = self.tx_ctrl_cursor;
        if off + TX_JOURNAL_ENTRY_BYTES <= spans.work.tx_ctrl.len() {
            let entry = &mut spans.work.tx_ctrl[off..off + TX_JOURNAL_ENTRY_BYTES];
            entry.fill(0);
            let _ = write_u8(entry, 0, event_tag);
            let _ = write_u8(entry, 1, u8::from(self.tx_active));
            let _ = write_u8(entry, 2, u8::from(self.pending_drop_compare));
            let _ = write_u32(entry, 4, self.generation);
            let _ = write_u32(entry, 8, self.tx_token);
            let _ = write_u32(entry, 12, self.primary_handle);
            let _ = write_u32(entry, 16, self.compare_handle);
            let _ = write_u32(entry, 20, self.pending_primary_handle);
            let _ = write_u32(entry, 24, self.pending_compare_handle);
            let _ = write_u8(entry, 28, self.primary_bank.map_or(0xFF, |b| b as u8));
            let _ = write_u8(entry, 29, self.compare_bank.map_or(0xFF, |b| b as u8));
            let _ = write_u8(
                entry,
                30,
                self.pending_primary_bank.map_or(0xFF, |b| b as u8),
            );
            let _ = write_u8(
                entry,
                31,
                self.pending_compare_bank.map_or(0xFF, |b| b as u8),
            );
            for i in 0..NUM_BANKS {
                let b_off = 32 + i * 8;
                let _ = write_u8(entry, b_off, bank_role(spans.banks[i]) as u8);
                let _ = write_u8(entry, b_off + 1, u8::from(bank_is_valid(spans.banks[i])));
                let _ = write_u16(entry, b_off + 2, bank_frame_count(spans.banks[i]) as u16);
                let _ = write_u16(entry, b_off + 4, bank_cursor(spans.banks[i]) as u16);
            }
            self.tx_ctrl_cursor = off + TX_JOURNAL_ENTRY_BYTES;
            self.high_water.record_tx_ctrl(self.tx_ctrl_cursor);
        }
    }

    fn is_bank_compare_role(&self, bank_idx: usize) -> bool {
        self.compare_bank == Some(bank_idx)
            || (self.tx_active && self.pending_compare_bank == Some(bank_idx))
    }

    fn release_failed_target_bank(
        &mut self,
        spans: &mut LinearSpans<'_>,
        bank_idx: usize,
        in_tx: bool,
        is_compare: bool,
    ) {
        let _ = bank_set_role(spans.banks[bank_idx], BankRole::Free);
        let _ = bank_set_valid(spans.banks[bank_idx], false);
        if in_tx {
            if is_compare && self.pending_compare_bank == Some(bank_idx) {
                self.pending_compare_bank = None;
                self.pending_compare_handle = 0;
            } else if !is_compare && self.pending_primary_bank == Some(bank_idx) {
                self.pending_primary_bank = None;
                self.pending_primary_handle = 0;
            }
        }
    }

    // ---------- Transaction Lifecycle ----------

    pub fn tx_begin(&mut self, spans: &mut LinearSpans<'_>, tx_token: u32) -> i32 {
        if self.tx_active {
            return self.store_error(
                spans,
                FixedError::exec("a serial transaction is already in progress"),
            );
        }
        if tx_token == 0 {
            return self.store_error(spans, FixedError::bounds("tx_token must be non-zero"));
        }
        self.tx_active = true;
        self.tx_token = tx_token;
        self.pending_primary_bank = None;
        self.pending_primary_handle = 0;
        self.pending_compare_bank = None;
        self.pending_compare_handle = 0;
        self.pending_drop_compare = false;
        self.tx_ctrl_cursor = 0;
        self.record_tx_journal(spans, 1);
        let mut w = WindowWriter::new(spans.io.committed_resp, 0);
        let _ = write!(
            w,
            "{{\"ok\":true,\"tx_token\":{tx_token},\"generation\":{}}}",
            self.generation
        );
        self.finish_ok_committed(w.written())
    }

    pub fn tx_abort(&mut self, spans: &mut LinearSpans<'_>, tx_token: u32) -> i32 {
        if !self.tx_active || (tx_token != 0 && tx_token != self.tx_token) {
            // Idempotent cleanup of pending ownership only (never touches published pair!)
            if let Some(b) = self.pending_primary_bank.take() {
                let _ = bank_set_role(spans.banks[b], BankRole::Free);
                let _ = bank_set_valid(spans.banks[b], false);
            }
            if let Some(b) = self.pending_compare_bank.take() {
                let _ = bank_set_role(spans.banks[b], BankRole::Free);
                let _ = bank_set_valid(spans.banks[b], false);
            }
            self.tx_active = false;
            self.tx_token = 0;
            self.pending_primary_handle = 0;
            self.pending_compare_handle = 0;
            self.pending_drop_compare = false;
            self.record_tx_journal(spans, 4);
            return 1;
        }
        if let Some(b) = self.pending_primary_bank.take() {
            let _ = bank_set_role(spans.banks[b], BankRole::Free);
            let _ = bank_set_valid(spans.banks[b], false);
        }
        if let Some(b) = self.pending_compare_bank.take() {
            let _ = bank_set_role(spans.banks[b], BankRole::Free);
            let _ = bank_set_valid(spans.banks[b], false);
        }
        self.tx_active = false;
        self.tx_token = 0;
        self.pending_primary_handle = 0;
        self.pending_compare_handle = 0;
        self.pending_drop_compare = false;
        self.record_tx_journal(spans, 4);
        1
    }

    pub fn tx_mark_drop_compare(&mut self, tx_token: u32) -> i32 {
        if !self.tx_active || tx_token != self.tx_token {
            return 0;
        }
        self.pending_drop_compare = true;
        1
    }

    /// Atomically publishes staged pending bank(s) into published `Primary` / `Comparison` roles
    /// and releases the retired banks strictly AFTER the role swap.
    /// Validates ALL pending banks BEFORE mutating ANY published or pending role/handle.
    pub fn tx_commit(&mut self, spans: &mut LinearSpans<'_>, tx_token: u32) -> i32 {
        if !self.tx_active || tx_token != self.tx_token {
            return self.store_error(spans, FixedError::exec("mismatched or inactive tx_token"));
        }

        // Validate ALL staged pending banks BEFORE mutating any role or handle!
        if let Some(new_p) = self.pending_primary_bank {
            if !bank_is_valid(spans.banks[new_p]) {
                return self.store_error(spans, FixedError::exec("pending primary bank invalid"));
            }
        }
        if !self.pending_drop_compare {
            if let Some(new_c) = self.pending_compare_bank {
                if !bank_is_valid(spans.banks[new_c]) {
                    return self
                        .store_error(spans, FixedError::exec("pending comparison bank invalid"));
                }
                if self.pending_primary_bank == Some(new_c) {
                    return self.store_error(
                        spans,
                        FixedError::exec("pending primary and comparison alias the same bank"),
                    );
                }
            }
        }

        let mut retired_banks = [None, None];
        let mut ret_n = 0usize;

        if let Some(new_p) = self.pending_primary_bank.take() {
            if let Some(old_p) = self.primary_bank {
                if old_p != new_p {
                    retired_banks[ret_n] = Some(old_p);
                    ret_n += 1;
                }
            }
            let _ = bank_set_role(spans.banks[new_p], BankRole::Primary);
            self.primary_bank = Some(new_p);
            self.primary_handle = self.pending_primary_handle;
            self.pending_primary_handle = 0;
        }

        if self.pending_drop_compare {
            if let Some(old_c) = self.compare_bank.take() {
                retired_banks[ret_n] = Some(old_c);
                ret_n += 1;
            }
            self.compare_handle = 0;
            if let Some(pc) = self.pending_compare_bank.take() {
                let _ = bank_set_role(spans.banks[pc], BankRole::Free);
                let _ = bank_set_valid(spans.banks[pc], false);
            }
            self.pending_compare_handle = 0;
            self.pending_drop_compare = false;
        } else if let Some(new_c) = self.pending_compare_bank.take() {
            if let Some(old_c) = self.compare_bank {
                if old_c != new_c {
                    retired_banks[ret_n] = Some(old_c);
                    ret_n += 1;
                }
            }
            let _ = bank_set_role(spans.banks[new_c], BankRole::Comparison);
            self.compare_bank = Some(new_c);
            self.compare_handle = self.pending_compare_handle;
            self.pending_compare_handle = 0;
        }

        // Release retired banks ONLY AFTER role switch has published!
        for b_opt in &retired_banks[..ret_n] {
            if let Some(rb) = *b_opt {
                let _ = bank_set_role(spans.banks[rb], BankRole::Free);
                let _ = bank_set_valid(spans.banks[rb], false);
            }
        }

        self.tx_active = false;
        self.tx_token = 0;
        self.record_tx_journal(spans, 3);

        let mut w = WindowWriter::new(spans.io.committed_resp, 0);
        let _ = write!(
            w,
            "{{\"ok\":true,\"generation\":{},\"primary_handle\":{},\"compare_handle\":{}}}",
            self.generation, self.primary_handle, self.compare_handle
        );
        self.finish_ok_committed(w.written())
    }

    fn allocate_target_bank_and_role(
        &mut self,
        is_compare: bool,
    ) -> Result<(usize, BankRole, bool), FixedError> {
        if self.tx_active {
            if is_compare {
                if let Some(existing) = self.pending_compare_bank {
                    return Ok((existing, BankRole::PendingComparison, true));
                }
                let b = self.find_free_bank()?;
                return Ok((b, BankRole::PendingComparison, true));
            } else {
                if let Some(existing) = self.pending_primary_bank {
                    return Ok((existing, BankRole::PendingPrimary, true));
                }
                let b = self.find_free_bank()?;
                return Ok((b, BankRole::PendingPrimary, true));
            }
        }
        // Non-transactional convenience API (used by legacy standalone tests like `wasmParity.test.ts`):
        // place into Primary if free, else Comparison if free!
        if !is_compare && self.primary_bank.is_none() {
            let b = self.find_free_bank()?;
            Ok((b, BankRole::Primary, false))
        } else if self.compare_bank.is_none() {
            let b = self.find_free_bank()?;
            Ok((b, BankRole::Comparison, false))
        } else {
            Err(FixedError::exec(
                "both published banks occupied; free a handle or use a transaction",
            ))
        }
    }

    fn register_built_bank(&mut self, bank_idx: usize, role: BankRole, in_tx: bool) -> u32 {
        let h = self.alloc_handle();
        if in_tx {
            match role {
                BankRole::PendingComparison => {
                    self.pending_compare_bank = Some(bank_idx);
                    self.pending_compare_handle = h;
                }
                _ => {
                    self.pending_primary_bank = Some(bank_idx);
                    self.pending_primary_handle = h;
                }
            }
        } else {
            match role {
                BankRole::Comparison => {
                    self.compare_bank = Some(bank_idx);
                    self.compare_handle = h;
                }
                _ => {
                    self.primary_bank = Some(bank_idx);
                    self.primary_handle = h;
                }
            }
        }
        h
    }

    // ---------- Core Operations ----------

    pub fn cells_catalog(&mut self, spans: &mut LinearSpans<'_>) -> i32 {
        let n = write_cells_catalog_response_json(spans.io.committed_resp);
        self.high_water.record_resp(n);
        self.finish_ok_committed(n)
    }

    pub fn free_session(&mut self, spans: &mut LinearSpans<'_>, handle: u32) -> i32 {
        if self.check_handle_generation(handle).is_err() {
            return 0;
        }
        if handle == self.primary_handle {
            if let Some(b) = self.primary_bank.take() {
                let _ = bank_set_role(spans.banks[b], BankRole::Free);
                let _ = bank_set_valid(spans.banks[b], false);
            }
            self.primary_handle = 0;
            return 1;
        }
        if handle == self.compare_handle {
            if let Some(b) = self.compare_bank.take() {
                let _ = bank_set_role(spans.banks[b], BankRole::Free);
                let _ = bank_set_valid(spans.banks[b], false);
            }
            self.compare_handle = 0;
            return 1;
        }
        if self.tx_active {
            if handle == self.pending_primary_handle {
                if let Some(b) = self.pending_primary_bank.take() {
                    let _ = bank_set_role(spans.banks[b], BankRole::Free);
                    let _ = bank_set_valid(spans.banks[b], false);
                }
                self.pending_primary_handle = 0;
                return 1;
            }
            if handle == self.pending_compare_handle {
                if let Some(b) = self.pending_compare_bank.take() {
                    let _ = bank_set_role(spans.banks[b], BankRole::Free);
                    let _ = bank_set_valid(spans.banks[b], false);
                }
                self.pending_compare_handle = 0;
                return 1;
            }
        }
        0
    }

    pub fn load_preset(
        &mut self,
        spans: &mut LinearSpans<'_>,
        preset_slug_bytes: &[u8],
        pol_bytes: &[u8],
        ui_mode: bool,
        is_compare: bool,
    ) -> i32 {
        self.high_water
            .record_ingress(preset_slug_bytes.len() + pol_bytes.len());
        let preset_slug = match core::str::from_utf8(preset_slug_bytes) {
            Ok(s) => s,
            Err(_) => {
                return self.store_error(spans, FixedError::schema("invalid UTF-8 in preset slug"))
            }
        };
        let Some(preset_id) = PresetId::from_slug(preset_slug) else {
            return self.store_error(spans, FixedError::schema("unknown preset"));
        };
        let pol_override =
            match decode_optional_policy_flat(pol_bytes, spans.work.decode, &mut self.high_water) {
                Ok(p) => p,
                Err(e) => return self.store_error(spans, e),
            };

        let (bank_idx, role, in_tx) = match self.allocate_target_bank_and_role(is_compare) {
            Ok(v) => v,
            Err(e) => return self.store_error(spans, e),
        };
        let budget = self.remaining_budget_for_bank(spans, bank_idx);
        let bgen = self.alloc_bank_gen();
        let hgen = self.generation;

        // Build default tape into `bank_idx`
        let default_pol = match bank_init_header(
            spans.banks[bank_idx],
            role,
            hgen,
            bgen,
            Some(preset_id),
            CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            1,
            1,
            ui_mode,
        )
        .and_then(|()| write_preset_tape_to_bank(spans.banks[bank_idx], preset_id, ui_mode))
        {
            Ok(p) => p,
            Err(e) => {
                self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
                return self.store_error(spans, e);
            }
        };

        let init_dec = match decode_initial_state_16k(
            &spans.banks[bank_idx]
                [BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
            false,
        ) {
            Ok(d) => d,
            Err(e) => {
                self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
                return self.store_error(spans, e);
            }
        };
        let _ = write_u16(
            spans.banks[bank_idx],
            BHDR_OFF_TOTAL_SLOTS,
            init_dec.init.total_slots,
        );
        let _ = write_u8(
            spans.banks[bank_idx],
            BHDR_OFF_ACTIVE_FIBERS,
            init_dec.init.active_fibers,
        );
        let _ = write_u32(
            spans.banks[bank_idx],
            BHDR_OFF_POLICY_PACKED,
            pack_policy(default_pol),
        );

        let target_pol = pol_override.unwrap_or(default_pol);
        let sim_res = if target_pol == default_pol {
            simulate_tape_into_bank(
                spans.banks[bank_idx],
                default_pol,
                spans.work.vm_a,
                spans.work.oracle_mon,
                &mut self.high_water,
                budget,
                false,
            )
            .map(|_| ())
        } else {
            // Simulate default first, then adapt to `target_pol` cleanly using `vm_b` into same bank!
            simulate_tape_into_bank(
                spans.banks[bank_idx],
                default_pol,
                spans.work.vm_a,
                spans.work.oracle_mon,
                &mut self.high_water,
                DEFAULT_HISTORY_BYTE_BUDGET,
                false,
            )
            .and_then(|_| {
                let (_vm_b, alt_res) = resimulate_aligned_in_lane(
                    spans.banks[bank_idx],
                    target_pol,
                    true,
                    None,
                    spans.work.vm_b,
                    spans.work.oracle_mon,
                    spans.work.align_cmp,
                    &mut self.high_water,
                    DEFAULT_HISTORY_BYTE_BUDGET,
                )?;
                let new_act_len = alt_res.alt_actor_len;
                if new_act_len > 0 {
                    spans.banks[bank_idx][BANK_OFF_ACTORS..BANK_OFF_ACTORS + new_act_len * 2]
                        .copy_from_slice(
                            &spans.work.align_cmp
                                [AC_OFF_ALT_ACTORS..AC_OFF_ALT_ACTORS + new_act_len * 2],
                        );
                }
                write_u16(
                    spans.banks[bank_idx],
                    BHDR_OFF_ACTOR_LEN,
                    new_act_len as u16,
                )?;
                write_u32(
                    spans.banks[bank_idx],
                    BHDR_OFF_POLICY_PACKED,
                    pack_policy(target_pol),
                )?;
                let mut new_init = init_dec.init;
                new_init.policy = target_pol;
                let p0_l = bank_prog_len(spans.banks[bank_idx], 0) as u32;
                let p1_l = bank_prog_len(spans.banks[bank_idx], 1) as u32;
                encode_initial_state_16k(
                    &mut spans.banks[bank_idx]
                        [BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
                    &new_init,
                    p0_l,
                    p1_l,
                    new_act_len as u32,
                    (new_act_len + 1) as u32,
                    u32::from(preset_id.to_u16()),
                    new_act_len as u32,
                    u32::from(ui_mode),
                )?;
                simulate_tape_into_bank(
                    spans.banks[bank_idx],
                    target_pol,
                    spans.work.vm_a,
                    spans.work.oracle_mon,
                    &mut self.high_water,
                    budget,
                    false,
                )
                .map(|_| ())
            })
        };

        if let Err(e) = sim_res {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }

        // Default opening cursor: T1 (`LostObjectUaf`, `None`) opens at `t = 10` in UI mode.
        if ui_mode
            && preset_id == PresetId::LostObjectUaf
            && target_pol.barrier == HeapBarrierKind::None
            && bank_frame_count(spans.banks[bank_idx]) > 10
        {
            let _ = bank_set_cursor(spans.banks[bank_idx], 10);
        }

        if let Err(e) = compute_and_store_default_badges(
            spans.banks[bank_idx],
            spans.work.vm_b,
            spans.work.oracle_mon,
            spans.work.align_cmp,
            &mut self.high_water,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }
        let _ = bank_set_valid(spans.banks[bank_idx], true);

        let handle = self.register_built_bank(bank_idx, role, in_tx);
        if in_tx {
            self.record_tx_journal(spans, 2);
        }
        let cur = bank_cursor(spans.banks[bank_idx]);
        let out_buf = if in_tx {
            &mut spans.io.pending_resp
        } else {
            &mut spans.io.committed_resp
        };
        match render_bank_active_view_response_json(
            handle,
            spans.banks[bank_idx],
            cur,
            self.history_byte_budget,
            spans.work.oracle_mon,
            out_buf,
            &mut self.high_water,
        ) {
            Ok(len) => {
                if in_tx {
                    self.finish_ok_pending(len)
                } else {
                    self.finish_ok_committed(len)
                }
            }
            Err(e) => self.store_error(spans, e),
        }
    }

    pub fn load_replay_json(
        &mut self,
        spans: &mut LinearSpans<'_>,
        raw_json: &[u8],
        visual_slot_cap: bool,
        is_compare: bool,
    ) -> i32 {
        self.high_water.record_ingress(raw_json.len());
        let (bank_idx, role, in_tx) = match self.allocate_target_bank_and_role(is_compare) {
            Ok(v) => v,
            Err(e) => return self.store_error(spans, e),
        };
        let budget = self.remaining_budget_for_bank(spans, bank_idx);
        let bgen = self.alloc_bank_gen();
        let hgen = self.generation;

        if let Err(e) = bank_init_header(
            spans.banks[bank_idx],
            role,
            hgen,
            bgen,
            None,
            CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            1,
            1,
            visual_slot_cap,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }

        let policy = match decode_replay_json_into_bank(
            raw_json,
            visual_slot_cap,
            spans.banks[bank_idx],
            spans.work.decode,
            &mut self.high_water,
        ) {
            Ok(p) => p,
            Err(e) => {
                self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
                return self.store_error(spans, e);
            }
        };

        let init_dec = match decode_initial_state_16k(
            &spans.banks[bank_idx]
                [BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
            false,
        ) {
            Ok(d) => d,
            Err(e) => {
                self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
                return self.store_error(spans, e);
            }
        };
        let _ = write_u8(
            spans.banks[bank_idx],
            BHDR_OFF_ACTIVE_FIBERS,
            init_dec.init.active_fibers,
        );

        if let Err(e) = simulate_tape_into_bank(
            spans.banks[bank_idx],
            policy,
            spans.work.vm_a,
            spans.work.oracle_mon,
            &mut self.high_water,
            budget,
            false,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }

        if let Err(e) = compute_and_store_default_badges(
            spans.banks[bank_idx],
            spans.work.vm_b,
            spans.work.oracle_mon,
            spans.work.align_cmp,
            &mut self.high_water,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }
        let _ = bank_set_valid(spans.banks[bank_idx], true);

        let handle = self.register_built_bank(bank_idx, role, in_tx);
        if in_tx {
            self.record_tx_journal(spans, 2);
        }
        let cur = bank_cursor(spans.banks[bank_idx]);
        let out_buf = if in_tx {
            &mut spans.io.pending_resp
        } else {
            &mut spans.io.committed_resp
        };
        match render_bank_active_view_response_json(
            handle,
            spans.banks[bank_idx],
            cur,
            self.history_byte_budget,
            spans.work.oracle_mon,
            out_buf,
            &mut self.high_water,
        ) {
            Ok(len) => {
                if in_tx {
                    self.finish_ok_pending(len)
                } else {
                    self.finish_ok_committed(len)
                }
            }
            Err(e) => self.store_error(spans, e),
        }
    }

    pub fn load_replay_b64(
        &mut self,
        spans: &mut LinearSpans<'_>,
        raw_b64: &[u8],
        visual_slot_cap: bool,
        is_compare: bool,
    ) -> i32 {
        self.high_water.record_ingress(raw_b64.len());
        let (bank_idx, role, in_tx) = match self.allocate_target_bank_and_role(is_compare) {
            Ok(v) => v,
            Err(e) => return self.store_error(spans, e),
        };
        let budget = self.remaining_budget_for_bank(spans, bank_idx);
        let bgen = self.alloc_bank_gen();
        let hgen = self.generation;

        if let Err(e) = bank_init_header(
            spans.banks[bank_idx],
            role,
            hgen,
            bgen,
            None,
            CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            1,
            1,
            visual_slot_cap,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }

        let policy = match decode_replay_b64_into_bank(
            raw_b64,
            visual_slot_cap,
            spans.banks[bank_idx],
            spans.work.decode,
            spans.io.stream_scratch,
            &mut self.high_water,
        ) {
            Ok(p) => p,
            Err(e) => {
                self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
                return self.store_error(spans, e);
            }
        };

        let init_dec = match decode_initial_state_16k(
            &spans.banks[bank_idx]
                [BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
            false,
        ) {
            Ok(d) => d,
            Err(e) => {
                self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
                return self.store_error(spans, e);
            }
        };
        let _ = write_u8(
            spans.banks[bank_idx],
            BHDR_OFF_ACTIVE_FIBERS,
            init_dec.init.active_fibers,
        );

        if let Err(e) = simulate_tape_into_bank(
            spans.banks[bank_idx],
            policy,
            spans.work.vm_a,
            spans.work.oracle_mon,
            &mut self.high_water,
            budget,
            false,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }

        if let Err(e) = compute_and_store_default_badges(
            spans.banks[bank_idx],
            spans.work.vm_b,
            spans.work.oracle_mon,
            spans.work.align_cmp,
            &mut self.high_water,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }
        let _ = bank_set_valid(spans.banks[bank_idx], true);

        let handle = self.register_built_bank(bank_idx, role, in_tx);
        if in_tx {
            self.record_tx_journal(spans, 2);
        }
        let cur = bank_cursor(spans.banks[bank_idx]);
        let out_buf = if in_tx {
            &mut spans.io.pending_resp
        } else {
            &mut spans.io.committed_resp
        };
        match render_bank_active_view_response_json(
            handle,
            spans.banks[bank_idx],
            cur,
            self.history_byte_budget,
            spans.work.oracle_mon,
            out_buf,
            &mut self.high_water,
        ) {
            Ok(len) => {
                if in_tx {
                    self.finish_ok_pending(len)
                } else {
                    self.finish_ok_committed(len)
                }
            }
            Err(e) => self.store_error(spans, e),
        }
    }

    /// Direct O(1) indexed scrub (`bank_base + 1664 * step`, ZERO prefix replay!).
    pub fn scrub_to(&mut self, spans: &mut LinearSpans<'_>, handle: u32, step_index: u32) -> i32 {
        let bank_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        if let Err(e) = bank_set_cursor(spans.banks[bank_idx], step_index as usize) {
            return self.store_error(spans, e);
        }
        let cur = bank_cursor(spans.banks[bank_idx]);
        let is_pending = self.tx_active
            && (self.pending_primary_bank == Some(bank_idx)
                || self.pending_compare_bank == Some(bank_idx));
        let out_buf = if is_pending {
            &mut spans.io.pending_resp
        } else {
            &mut spans.io.committed_resp
        };
        match render_bank_active_view_response_json(
            handle,
            spans.banks[bank_idx],
            cur,
            self.history_byte_budget,
            spans.work.oracle_mon,
            out_buf,
            &mut self.high_water,
        ) {
            Ok(len) => {
                if is_pending {
                    self.finish_ok_pending(len)
                } else {
                    self.finish_ok_committed(len)
                }
            }
            Err(e) => self.store_error(spans, e),
        }
    }

    /// Opens/stages a comparison bank aligned to `src_handle` (strictly into `PendingComparison` in a tx,
    /// NEVER mutating live `Primary` or live `Comparison`, and NEVER round-tripping through public JSON!).
    pub fn open_or_stage_compare(
        &mut self,
        spans: &mut LinearSpans<'_>,
        src_handle: u32,
        alt_pol_bytes: &[u8],
    ) -> i32 {
        self.high_water.record_ingress(alt_pol_bytes.len());
        let src_bank_idx = match self.resolve_bank_for_handle(src_handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        let alt_pol = match decode_optional_policy_flat(
            alt_pol_bytes,
            spans.work.decode,
            &mut self.high_water,
        ) {
            Ok(Some(p)) => p,
            Ok(None) => return self.store_error(spans, FixedError::schema("missing alt_policy")),
            Err(e) => return self.store_error(spans, e),
        };
        let (dst_idx, role, in_tx) = match self.allocate_target_bank_and_role(true) {
            Ok(v) => v,
            Err(e) => return self.store_error(spans, e),
        };
        if dst_idx == src_bank_idx {
            return self.store_error(
                spans,
                FixedError::exec("compare destination aliases source"),
            );
        }
        let budget = self.remaining_budget_for_bank(spans, dst_idx);
        let bgen = self.alloc_bank_gen();
        let hgen = self.generation;

        // Split disjoint references to `src_bank_idx` and `dst_idx` safely.
        let build_res = match split_two_banks(&mut spans.banks, src_bank_idx, dst_idx) {
            Ok((src_ref, dst_ref)) => build_policy_switched_bank(
                src_ref,
                dst_ref,
                alt_pol,
                role,
                hgen,
                bgen,
                spans.work.vm_b,
                spans.work.oracle_mon,
                spans.work.align_cmp,
                &mut self.high_water,
                budget,
            ),
            Err(e) => Err(e),
        };
        if let Err(e) = build_res {
            self.release_failed_target_bank(spans, dst_idx, in_tx, true);
            return self.store_error(spans, e);
        }

        // Align comparison cursor with source cursor (bounded by comparison total steps)
        let src_cur = bank_cursor(spans.banks[src_bank_idx]);
        let _ = bank_set_cursor(spans.banks[dst_idx], src_cur);

        let handle = self.register_built_bank(dst_idx, role, in_tx);
        if in_tx {
            self.record_tx_journal(spans, 2);
        }
        let cur = bank_cursor(spans.banks[dst_idx]);
        let out_buf = if in_tx {
            &mut spans.io.pending_resp
        } else {
            &mut spans.io.committed_resp
        };
        match render_bank_active_view_response_json(
            handle,
            spans.banks[dst_idx],
            cur,
            self.history_byte_budget,
            spans.work.oracle_mon,
            out_buf,
            &mut self.high_water,
        ) {
            Ok(len) => {
                if in_tx {
                    self.finish_ok_pending(len)
                } else {
                    self.finish_ok_committed(len)
                }
            }
            Err(e) => self.store_error(spans, e),
        }
    }

    /// Policy switch & resimulation: builds strictly in an inactive bank (`PendingPrimary` in tx, or free bank swapped atomically when standalone!).
    pub fn change_policy(
        &mut self,
        spans: &mut LinearSpans<'_>,
        handle: u32,
        pol_bytes: &[u8],
    ) -> i32 {
        self.high_water.record_ingress(pol_bytes.len());
        let src_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        let new_pol =
            match decode_optional_policy_flat(pol_bytes, spans.work.decode, &mut self.high_water) {
                Ok(Some(p)) => p,
                Ok(None) => return self.store_error(spans, FixedError::schema("missing policy")),
                Err(e) => return self.store_error(spans, e),
            };

        // Resolve staged role from BOTH published AND pending registration!
        let is_src_compare = self.is_bank_compare_role(src_idx);
        let dst_idx = if self.tx_active {
            match self.allocate_target_bank_and_role(is_src_compare) {
                Ok((b, _, _)) => b,
                Err(e) => return self.store_error(spans, e),
            }
        } else {
            match self.find_free_bank() {
                Ok(b) => b,
                Err(e) => return self.store_error(spans, e),
            }
        };
        // Never alias source and destination bank (typed error, zero panic!).
        if dst_idx == src_idx {
            return self.store_error(
                spans,
                FixedError::exec("destination bank aliases source bank"),
            );
        }
        let dst_role = if self.tx_active {
            if is_src_compare {
                BankRole::PendingComparison
            } else {
                BankRole::PendingPrimary
            }
        } else if is_src_compare {
            BankRole::Comparison
        } else {
            BankRole::Primary
        };

        let budget = self.remaining_budget_for_bank(spans, dst_idx);
        let bgen = self.alloc_bank_gen();
        let hgen = self.generation;

        let build_res = match split_two_banks(&mut spans.banks, src_idx, dst_idx) {
            Ok((src_ref, dst_ref)) => build_policy_switched_bank(
                src_ref,
                dst_ref,
                new_pol,
                dst_role,
                hgen,
                bgen,
                spans.work.vm_b,
                spans.work.oracle_mon,
                spans.work.align_cmp,
                &mut self.high_water,
                budget,
            ),
            Err(e) => Err(e),
        };
        if let Err(e) = build_res {
            self.release_failed_target_bank(spans, dst_idx, self.tx_active, is_src_compare);
            return self.store_error(spans, e);
        }

        let ret_handle = if self.tx_active {
            let h = self.register_built_bank(dst_idx, dst_role, true);
            self.record_tx_journal(spans, 2);
            h
        } else {
            // Standalone non-tx call: swap bank atomically while keeping caller's handle intact!
            if is_src_compare {
                self.compare_bank = Some(dst_idx);
            } else {
                self.primary_bank = Some(dst_idx);
            }
            let _ = bank_set_role(spans.banks[src_idx], BankRole::Free);
            let _ = bank_set_valid(spans.banks[src_idx], false);
            handle
        };

        let cur = bank_cursor(spans.banks[dst_idx]);
        let out_buf = if self.tx_active {
            &mut spans.io.pending_resp
        } else {
            &mut spans.io.committed_resp
        };
        match render_bank_active_view_response_json(
            ret_handle,
            spans.banks[dst_idx],
            cur,
            self.history_byte_budget,
            spans.work.oracle_mon,
            out_buf,
            &mut self.high_water,
        ) {
            Ok(len) => {
                if self.tx_active {
                    self.finish_ok_pending(len)
                } else {
                    self.finish_ok_committed(len)
                }
            }
            Err(e) => self.store_error(spans, e),
        }
    }

    /// Helper: executes a single step or legal edit (fork truncation + O(1) tail append).
    /// - If `is_edit == false` and `cursor < frame_count - 1` and actor matches existing future: O(1) cursor advance!
    /// - If `cursor == frame_count - 1` AND `!self.tx_active` AND no comparison open:
    ///   validated in-place append strictly past published length, zero 8 MiB copy!
    /// - Otherwise (any mid-trace fork, or transactional replacement with comparison open):
    ///   builds strictly in an inactive pending bank (truncated prefix + new step), never mutating live banks!
    fn step_or_edit_internal(
        &mut self,
        spans: &mut LinearSpans<'_>,
        handle: u32,
        action: StepAction,
    ) -> i32 {
        let src_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        let fc = bank_frame_count(spans.banks[src_idx]);
        if fc == 0 {
            return self.store_error(spans, FixedError::exec("empty bank"));
        }
        let cur = bank_cursor(spans.banks[src_idx]);

        // 1. Check O(1) cursor advance along existing published future (non-edit steps)
        if cur + 1 < fc {
            let existing = decode_actor_2(spans.banks[src_idx], BANK_OFF_ACTORS + cur * 2).ok();
            let matches_existing = match (action, existing) {
                (
                    StepAction::Mutator(f),
                    Some(ActorSlot::Mutator { fiber } | ActorSlot::EditMutator { fiber }),
                ) => f == fiber,
                (
                    StepAction::Collector,
                    Some(ActorSlot::Collector | ActorSlot::CollectorRequestMinor),
                ) => true,
                (StepAction::Scheduled, Some(_)) => true,
                _ => false,
            };
            if matches_existing {
                if !self.tx_active {
                    let _ = bank_set_cursor(spans.banks[src_idx], cur + 1);
                    match render_bank_active_view_response_json(
                        handle,
                        spans.banks[src_idx],
                        cur + 1,
                        self.history_byte_budget,
                        spans.work.oracle_mon,
                        spans.io.committed_resp,
                        &mut self.high_water,
                    ) {
                        Ok(len) => return self.finish_ok_committed(len),
                        Err(e) => return self.store_error(spans, e),
                    }
                } else {
                    // In a transaction: copy full bank (preserving page 121 badges) into
                    // the inactive pending bank so commit is uniform and live bank stays immutable.
                    let is_src_compare = self.is_bank_compare_role(src_idx);
                    let dst_idx = match self.allocate_target_bank_and_role(is_src_compare) {
                        Ok((b, _, _)) => b,
                        Err(e) => return self.store_error(spans, e),
                    };
                    if dst_idx == src_idx {
                        return self.store_error(
                            spans,
                            FixedError::exec("destination bank aliases source bank"),
                        );
                    }
                    let bgen = self.alloc_bank_gen();
                    let hgen = self.generation;
                    let role = if is_src_compare {
                        BankRole::PendingComparison
                    } else {
                        BankRole::PendingPrimary
                    };
                    let copy_res = match split_two_banks(&mut spans.banks, src_idx, dst_idx) {
                        Ok((src_ref, dst_ref)) => {
                            bank_copy_fork_prefix(src_ref, dst_ref, fc - 1, role, hgen, bgen)
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = copy_res {
                        self.release_failed_target_bank(spans, dst_idx, true, is_src_compare);
                        return self.store_error(spans, e);
                    }
                    let _ = bank_set_cursor(spans.banks[dst_idx], cur + 1);
                    let _ = bank_set_valid(spans.banks[dst_idx], true);
                    let new_h = self.register_built_bank(dst_idx, role, true);
                    self.record_tx_journal(spans, 2);
                    match render_bank_active_view_response_json(
                        new_h,
                        spans.banks[dst_idx],
                        cur + 1,
                        self.history_byte_budget,
                        spans.work.oracle_mon,
                        spans.io.pending_resp,
                        &mut self.high_water,
                    ) {
                        Ok(len) => return self.finish_ok_pending(len),
                        Err(e) => {
                            self.release_failed_target_bank(spans, dst_idx, true, is_src_compare);
                            return self.store_error(spans, e);
                        }
                    }
                }
            }
        }

        // 2. Check step limit (`MAX_ADAPTED_STEPS = 4096`, preserving original `BoundsExceeded`!)
        let new_step_idx = cur + 1;
        if new_step_idx > MAX_ADAPTED_STEPS as usize {
            return self.store_error(spans, FixedError::bounds("step limit 4096 reached"));
        }

        let is_tail_append = cur + 1 == fc;
        let active_fibers = read_u8(spans.banks[src_idx], BHDR_OFF_ACTIVE_FIBERS);

        // Pre-validate legal edit op bounds BEFORE touching any bank
        if let StepAction::Edit(op) = action {
            if let Err(e) = validate_mutator_op_bounds_no_alloc(op, active_fibers) {
                return self.store_error(spans, e);
            }
        }

        // 3. Reconstruct live VM at `cur` strictly inside `W_VM_A` (never touches any bank on failure!)
        let mut vm = if is_tail_append {
            match LaneVm::restore_tail_from_bank(spans.banks[src_idx], spans.work.vm_a) {
                Ok(v) => v,
                Err(e) => return self.store_error(spans, e),
            }
        } else {
            // Mid-trace fork: replay prefix 0..=cur in `W_VM_A` (bounded <= 4096 steps, zero bank mutation!)
            let pol = bank_policy(spans.banks[src_idx]);
            let mut v =
                match LaneVm::init_from_bank_tape(spans.banks[src_idx], pol, spans.work.vm_a) {
                    Ok(v) => v,
                    Err(e) => return self.store_error(spans, e),
                };
            if let Err(e) =
                v.initial_frame(spans.work.vm_a, spans.work.oracle_mon, &mut self.high_water)
            {
                return self.store_error(spans, e);
            }
            for step_i in 0..cur {
                let act = match decode_actor_2(spans.banks[src_idx], BANK_OFF_ACTORS + step_i * 2) {
                    Ok(a) => a,
                    Err(e) => return self.store_error(spans, e),
                };
                if let Err(e) = v.step_actor(
                    act,
                    spans.work.vm_a,
                    spans.work.oracle_mon,
                    &mut self.high_water,
                ) {
                    return self.store_error(spans, e);
                }
            }
            // Adjust program lengths for dropped future `EditMutator` slots
            let orig_act_len = bank_actor_len(spans.banks[src_idx]);
            for step_i in cur..orig_act_len {
                if let Ok(ActorSlot::EditMutator { fiber }) =
                    decode_actor_2(spans.banks[src_idx], BANK_OFF_ACTORS + step_i * 2)
                {
                    let fi = usize::from(fiber);
                    if fi < MAX_FIBERS_CAPACITY {
                        v.fibers[fi].prog_len = v.fibers[fi].prog_len.saturating_sub(1);
                    }
                }
            }
            v
        };

        // Resolve `Scheduled` action on live `vm`
        let resolved = match action {
            StepAction::Scheduled => {
                if vm.phase != CollectorPhase::Idle && vm.can_step_collector() {
                    StepAction::Collector
                } else if let Some(f) = (0..vm.active_fibers).find(|&f| vm.can_step_mutator(f)) {
                    StepAction::Mutator(f)
                } else if vm.can_step_collector() {
                    StepAction::Collector
                } else {
                    return self.store_error(
                        spans,
                        FixedError::exec("trace complete: no runnable mutator or collector action"),
                    );
                }
            }
            other => other,
        };

        // 4. Execute the single candidate step strictly inside `W_VM_A`!
        let (df, new_actor, edit_prog_update) = match resolved {
            StepAction::Mutator(f) => {
                let df = match vm.step_mutator(
                    f,
                    spans.work.vm_a,
                    spans.work.oracle_mon,
                    &mut self.high_water,
                ) {
                    Ok(d) => d,
                    Err(e) => return self.store_error(spans, e),
                };
                (df, ActorSlot::Mutator { fiber: f }, None)
            }
            StepAction::Collector => {
                let df = match vm.step_collector(
                    spans.work.vm_a,
                    spans.work.oracle_mon,
                    &mut self.high_water,
                ) {
                    Ok(d) => d,
                    Err(e) => return self.store_error(spans, e),
                };
                (df, ActorSlot::Collector, None)
            }
            StepAction::Edit(op) => {
                let (df, was_idle, pc) = match vm.apply_legal_mutator_edit(
                    op,
                    spans.work.vm_a,
                    spans.work.oracle_mon,
                    &mut self.high_water,
                ) {
                    Ok(v) => v,
                    Err(e) => return self.store_error(spans, e),
                };
                let slot = if was_idle {
                    ActorSlot::EditMutator { fiber: op.fiber() }
                } else {
                    ActorSlot::Mutator { fiber: op.fiber() }
                };
                (df, slot, Some((op, was_idle, pc)))
            }
            StepAction::Scheduled => unreachable!(),
        };
        self.high_water.record_vm_a(vm.measured_lane_bytes());

        // 5. Check reduced-budget ceiling BEFORE modifying any bank!
        let new_frames_count = new_step_idx + 1;
        let check_new_bank_bytes = {
            let mut p0_l = bank_prog_len(spans.banks[src_idx], 0);
            let mut p1_l = bank_prog_len(spans.banks[src_idx], 1);
            if !is_tail_append {
                let orig_act_len = bank_actor_len(spans.banks[src_idx]);
                for si in cur..orig_act_len {
                    if let Ok(ActorSlot::EditMutator { fiber }) =
                        decode_actor_2(spans.banks[src_idx], BANK_OFF_ACTORS + si * 2)
                    {
                        if fiber == 0 {
                            p0_l = p0_l.saturating_sub(1);
                        } else if fiber == 1 {
                            p1_l = p1_l.saturating_sub(1);
                        }
                    }
                }
            }
            if let Some((op, was_idle, pc)) = edit_prog_update {
                if op.fiber() == 0 {
                    p0_l = if was_idle { p0_l + 1 } else { pc + 1 };
                } else {
                    p1_l = if was_idle { p1_l + 1 } else { pc + 1 };
                }
            }
            let frames_b = (new_frames_count as u64).saturating_mul(FRAME_BYTES as u64);
            let phys_b = (u64::from(vm.phys_count) + 1).saturating_mul(BANK_PHYS_STRIDE as u64);
            let log_b =
                (u64::from(vm.logical_count) + 1).saturating_mul(BANK_LOGICAL_STRIDE as u64);
            let aud_b = u64::from(vm.audit_count).saturating_mul(BANK_AUDIT_STRIDE as u64);
            let prog_b = ((p0_l + p1_l) as u64).saturating_mul(PROG_OP_STRIDE as u64);
            let act_b = (new_step_idx as u64).saturating_mul(2);
            frames_b + phys_b + log_b + aud_b + prog_b + act_b
        };

        // 6. Decide target bank (validated in-place tail append vs inactive bank fork copy)
        let use_in_place_tail = is_tail_append && !self.tx_active;
        if use_in_place_tail {
            let other_used = if self.history_byte_budget < DEFAULT_HISTORY_BYTE_BUDGET {
                self.total_live_and_staged_bytes(spans, None)
                    .saturating_sub(bank_logical_bytes_used(spans.banks[src_idx]))
            } else {
                0
            };
            let req = other_used.saturating_add(check_new_bank_bytes);
            if req > self.history_byte_budget {
                return self.store_error(
                    spans,
                    FixedError::history_budget(req, self.history_byte_budget),
                );
            }

            // Write strictly past published length `cur + 1`, then advance published `FRAME_COUNT` last!
            if let Err(e) = apply_appended_step_to_bank(
                spans.banks[src_idx],
                new_step_idx,
                new_actor,
                edit_prog_update,
                &df,
                &vm,
                spans.work.vm_a,
                spans.work.vm_b,
                spans.work.oracle_mon,
                spans.work.align_cmp,
                &mut self.high_water,
            ) {
                return self.store_error(spans, e);
            }
            match render_bank_active_view_response_json(
                handle,
                spans.banks[src_idx],
                new_step_idx,
                self.history_byte_budget,
                spans.work.oracle_mon,
                spans.io.committed_resp,
                &mut self.high_water,
            ) {
                Ok(len) => self.finish_ok_committed(len),
                Err(e) => self.store_error(spans, e),
            }
        } else {
            // Build strictly in inactive bank (truncated prefix + new step)!
            let is_src_compare = self.is_bank_compare_role(src_idx);
            let dst_idx = if self.tx_active {
                match self.allocate_target_bank_and_role(is_src_compare) {
                    Ok((b, _, _)) => b,
                    Err(e) => return self.store_error(spans, e),
                }
            } else {
                match self.find_free_bank() {
                    Ok(b) => b,
                    Err(e) => return self.store_error(spans, e),
                }
            };
            if dst_idx == src_idx {
                return self.store_error(
                    spans,
                    FixedError::exec("destination bank aliases source bank"),
                );
            }
            let dst_role = if self.tx_active {
                if is_src_compare {
                    BankRole::PendingComparison
                } else {
                    BankRole::PendingPrimary
                }
            } else if is_src_compare {
                BankRole::Comparison
            } else {
                BankRole::Primary
            };

            let avail_budget = self.remaining_budget_for_bank(spans, dst_idx);
            if check_new_bank_bytes > avail_budget {
                let used = self.history_byte_budget.saturating_sub(avail_budget);
                return self.store_error(
                    spans,
                    FixedError::history_budget(
                        used.saturating_add(check_new_bank_bytes),
                        self.history_byte_budget,
                    ),
                );
            }

            let bgen = self.alloc_bank_gen();
            let hgen = self.generation;
            let copy_res = match split_two_banks(&mut spans.banks, src_idx, dst_idx) {
                Ok((src_ref, dst_ref)) => {
                    bank_copy_fork_prefix(src_ref, dst_ref, cur, dst_role, hgen, bgen)
                }
                Err(e) => Err(e),
            };
            if let Err(e) = copy_res {
                self.release_failed_target_bank(spans, dst_idx, self.tx_active, is_src_compare);
                return self.store_error(spans, e);
            }

            if let Err(e) = apply_appended_step_to_bank(
                spans.banks[dst_idx],
                new_step_idx,
                new_actor,
                edit_prog_update,
                &df,
                &vm,
                spans.work.vm_a,
                spans.work.vm_b,
                spans.work.oracle_mon,
                spans.work.align_cmp,
                &mut self.high_water,
            ) {
                self.release_failed_target_bank(spans, dst_idx, self.tx_active, is_src_compare);
                return self.store_error(spans, e);
            }
            let _ = bank_set_valid(spans.banks[dst_idx], true);

            let ret_handle = if self.tx_active {
                let h = self.register_built_bank(dst_idx, dst_role, true);
                self.record_tx_journal(spans, 2);
                h
            } else {
                if is_src_compare {
                    self.compare_bank = Some(dst_idx);
                } else {
                    self.primary_bank = Some(dst_idx);
                }
                let _ = bank_set_role(spans.banks[src_idx], BankRole::Free);
                let _ = bank_set_valid(spans.banks[src_idx], false);
                handle
            };

            let out_buf = if self.tx_active {
                &mut spans.io.pending_resp
            } else {
                &mut spans.io.committed_resp
            };
            match render_bank_active_view_response_json(
                ret_handle,
                spans.banks[dst_idx],
                new_step_idx,
                self.history_byte_budget,
                spans.work.oracle_mon,
                out_buf,
                &mut self.high_water,
            ) {
                Ok(len) => {
                    if self.tx_active {
                        self.finish_ok_pending(len)
                    } else {
                        self.finish_ok_committed(len)
                    }
                }
                Err(e) => self.store_error(spans, e),
            }
        }
    }

    pub fn step_mutator(&mut self, spans: &mut LinearSpans<'_>, handle: u32, fiber: u32) -> i32 {
        let Ok(f_u8) = u8::try_from(fiber) else {
            return self.store_error(spans, FixedError::bounds("fiber out of range"));
        };
        self.step_or_edit_internal(spans, handle, StepAction::Mutator(f_u8))
    }

    pub fn step_collector(&mut self, spans: &mut LinearSpans<'_>, handle: u32) -> i32 {
        self.step_or_edit_internal(spans, handle, StepAction::Collector)
    }

    pub fn step_scheduled(&mut self, spans: &mut LinearSpans<'_>, handle: u32) -> i32 {
        self.step_or_edit_internal(spans, handle, StepAction::Scheduled)
    }

    pub fn apply_edit(&mut self, spans: &mut LinearSpans<'_>, handle: u32, raw_op: &[u8]) -> i32 {
        self.high_water.record_ingress(raw_op.len());
        let bank_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        let active_fibers = read_u8(spans.banks[bank_idx], BHDR_OFF_ACTIVE_FIBERS);
        let op = match decode_legal_edit_flat(
            raw_op,
            active_fibers,
            spans.work.decode,
            &mut self.high_water,
        ) {
            Ok(o) => o,
            Err(e) => return self.store_error(spans, e),
        };
        self.step_or_edit_internal(spans, handle, StepAction::Edit(op))
    }

    pub fn compare_counterfactual(
        &mut self,
        spans: &mut LinearSpans<'_>,
        handle: u32,
        alt_pol_bytes: &[u8],
    ) -> i32 {
        self.high_water.record_ingress(alt_pol_bytes.len());
        let bank_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        let alt_pol = match decode_optional_policy_flat(
            alt_pol_bytes,
            spans.work.decode,
            &mut self.high_water,
        ) {
            Ok(Some(p)) => p,
            Ok(None) => return self.store_error(spans, FixedError::schema("missing alt_policy")),
            Err(e) => return self.store_error(spans, e),
        };
        let mut deltas_buf = [ObjectSurvivalDelta {
            alloc_seq: 0,
            outcome: DeltaOutcome::SavedInAlt,
            shade_cause: None,
        }; MAX_DELTAS_PER_ALT];
        let (summary, d_cnt) = match compute_counterfactual_diff_in_scratch(
            spans.banks[bank_idx],
            alt_pol,
            spans.work.vm_b,
            spans.work.oracle_mon,
            spans.work.align_cmp,
            &mut self.high_water,
            &mut deltas_buf,
        ) {
            Ok(v) => v,
            Err(e) => return self.store_error(spans, e),
        };
        let len = render_counterfactual_diff_response_json(
            handle,
            &summary,
            &deltas_buf[..d_cnt],
            spans.io.committed_resp,
            &mut self.high_water,
        );
        self.finish_ok_committed(len)
    }

    pub fn witness_path(
        &mut self,
        spans: &mut LinearSpans<'_>,
        handle: u32,
        step_index: u32,
        bad_edge_idx: u32,
    ) -> i32 {
        let bank_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        // Bound frame reads strictly by published `FRAME_COUNT` (`step_index < frame_count`).
        let fc = bank_frame_count(spans.banks[bank_idx]);
        if (step_index as usize) >= fc {
            return self.store_error(
                spans,
                FixedError::bounds("witness step_index exceeds published frame_count"),
            );
        }
        match render_witness_path_response_json(
            handle,
            spans.banks[bank_idx],
            step_index as usize,
            bad_edge_idx as usize,
            spans.work.oracle_mon,
            spans.io.committed_resp,
            &mut self.high_water,
        ) {
            Ok(len) => self.finish_ok_committed(len),
            Err(e) => self.store_error(spans, e),
        }
    }

    // ---------- Export (Single-Call Compatibility + Unbounded Segmented Streaming!) ----------

    /// Streams raw public replay JSON chunk starting at `byte_offset` into `I_COMMITTED_RESP`
    /// (up to `max_chunk_bytes <= 1 MiB`), recording `last_stream_total` so arbitrarily large valid
    /// edited exports NEVER fail on the 1 MiB FFI window.
    pub fn export_replay_json_chunk(
        &mut self,
        spans: &mut LinearSpans<'_>,
        handle: u32,
        byte_offset: usize,
        max_chunk_bytes: usize,
    ) -> i32 {
        let bank_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        let cap = max_chunk_bytes.clamp(1, I_RESP_BYTES);
        match stream_bank_replay_json_window(
            spans.banks[bank_idx],
            byte_offset,
            &mut spans.io.committed_resp[..cap],
        ) {
            Ok((written, total)) => {
                self.last_stream_total = total;
                self.high_water.record_views_export(written);
                self.high_water.record_resp(written);
                self.finish_ok_committed(written)
            }
            Err(e) => self.store_error(spans, e),
        }
    }

    /// Legacy JSON-wrapped export for traces fitting inside `I_STREAM_SCRATCH` (uses chunked streaming for larger exports).
    pub fn export_replay_json_wrapped(&mut self, spans: &mut LinearSpans<'_>, handle: u32) -> i32 {
        let bank_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        let (written, total) =
            match stream_bank_replay_json_window(spans.banks[bank_idx], 0, spans.io.stream_scratch)
            {
                Ok(v) => v,
                Err(e) => return self.store_error(spans, e),
            };
        self.last_stream_total = total;
        self.high_water.record_stream(written);
        if total > written {
            return self.store_error(
                spans,
                FixedError::bounds("export exceeds single-call wrapper; use chunked export"),
            );
        }
        let s = match core::str::from_utf8(&spans.io.stream_scratch[..written]) {
            Ok(v) => v,
            Err(_) => return self.store_error(spans, FixedError::exec("export UTF-8 error")),
        };
        let len = write_ok_str_response_json(handle, s, spans.io.committed_resp);
        self.high_water.record_resp(len);
        self.finish_ok_committed(len)
    }

    pub fn export_replay_b64(&mut self, spans: &mut LinearSpans<'_>, handle: u32) -> i32 {
        let bank_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        let (written, total) =
            match stream_bank_replay_json_window(spans.banks[bank_idx], 0, spans.io.stream_scratch)
            {
                Ok(v) => v,
                Err(e) => return self.store_error(spans, e),
            };
        self.high_water.record_stream(written);
        if total > written || total > 12_288 {
            return self.store_error(
                spans,
                FixedError::bounds("base64url trace length exceeds 16384-char cap"),
            );
        }
        let mut b64_buf = [0u8; 16_384];
        let enc_len = match encode_base64url_into(&spans.io.stream_scratch[..written], &mut b64_buf)
        {
            Ok(n) => n,
            Err(e) => return self.store_error(spans, e),
        };
        let b64_str = core::str::from_utf8(&b64_buf[..enc_len]).unwrap_or("");
        let len = write_ok_str_response_json(handle, b64_str, spans.io.committed_resp);
        self.high_water.record_resp(len);
        self.finish_ok_committed(len)
    }

    // ---------- TC-CP2 Binary Checkpoint Export & Streaming Verified Restore ----------

    /// Exports one bank's complete 286,752-byte TC-CP2 binary side record into `I_COMMITTED_RESP` (or `I_PENDING_RESP`).
    pub fn cp2_export_side(&mut self, spans: &mut LinearSpans<'_>, handle: u32) -> i32 {
        let bank_idx = match self.resolve_bank_for_handle(handle) {
            Ok(b) => b,
            Err(e) => return self.store_error(spans, e),
        };
        match bank_export_cp2_side(spans.banks[bank_idx], spans.io.committed_resp) {
            Ok(len) => {
                self.high_water.record_recovery(len);
                self.high_water.record_resp(len);
                self.finish_ok_committed(len)
            }
            Err(e) => self.store_error(spans, e),
        }
    }

    /// Validates, deterministically rebuilds, and stream-verifies EVERY 32-byte digest of a
    /// 286,752-byte TC-CP2 side record (in `raw_side`, copied through `W_RECOVERY`) into a bank!
    pub fn cp2_restore_side(
        &mut self,
        spans: &mut LinearSpans<'_>,
        raw_side: &[u8],
        is_compare: bool,
    ) -> i32 {
        if raw_side.len() != CP2_SIDE_BYTES {
            return self.store_error(
                spans,
                FixedError::schema("TC-CP2 side record length != 286752"),
            );
        }
        // Stage into `W_RECOVERY` first for bounded validation.
        spans.work.recovery[..CP2_SIDE_BYTES].copy_from_slice(raw_side);
        self.high_water.record_recovery(CP2_SIDE_BYTES);
        let side = &spans.work.recovery[..CP2_SIDE_BYTES];

        let decoded = match decode_initial_state_16k(&side[..CP2_SIDE_INIT_BYTES], true) {
            Ok(d) => d,
            Err(e) => return self.store_error(spans, e),
        };
        let p0_len = decoded.prog0_len as usize;
        let p1_len = decoded.prog1_len as usize;
        let act_len = decoded.actor_len as usize;
        let active_fibers = decoded.init.active_fibers;

        let prog0_off = CP2_SIDE_INIT_BYTES;
        let prog1_off = prog0_off + MAX_STEPS * PROG_OP_STRIDE;
        let act_off = prog0_off + CP2_SIDE_PROGS_BYTES;
        let dig_off = act_off + CP2_SIDE_ACTORS_BYTES;

        // Validate every program op and zero-padded tails
        for oi in 0..p0_len {
            let op = match decode_mutator_op_16(side, prog0_off + oi * PROG_OP_STRIDE) {
                Ok(o) => o,
                Err(e) => return self.store_error(spans, e),
            };
            if op.fiber() != 0 || validate_mutator_op_bounds_no_alloc(op, active_fibers).is_err() {
                return self.store_error(spans, FixedError::schema("invalid CP2 prog0 op"));
            }
        }
        for oi in 0..p1_len {
            let op = match decode_mutator_op_16(side, prog1_off + oi * PROG_OP_STRIDE) {
                Ok(o) => o,
                Err(e) => return self.store_error(spans, e),
            };
            if op.fiber() != 1 || validate_mutator_op_bounds_no_alloc(op, active_fibers).is_err() {
                return self.store_error(spans, FixedError::schema("invalid CP2 prog1 op"));
            }
        }

        // Validate every actor slot & edit counts
        let mut edit_counts = [0usize; 2];
        for ai in 0..act_len {
            let act = match decode_actor_2(side, act_off + ai * 2) {
                Ok(a) => a,
                Err(e) => return self.store_error(spans, e),
            };
            match act {
                ActorSlot::Collector => {}
                ActorSlot::CollectorRequestMinor => {
                    if decoded.init.generational.is_none() {
                        return self.store_error(
                            spans,
                            FixedError::schema("CP2 minor actor without generational config"),
                        );
                    }
                }
                ActorSlot::Mutator { fiber } => {
                    if fiber >= active_fibers {
                        return self
                            .store_error(spans, FixedError::schema("CP2 mutator fiber OOB"));
                    }
                }
                ActorSlot::EditMutator { fiber } => {
                    if fiber >= active_fibers {
                        return self.store_error(spans, FixedError::schema("CP2 edit fiber OOB"));
                    }
                    edit_counts[usize::from(fiber)] += 1;
                }
            }
        }
        if edit_counts[0] > p0_len || edit_counts[1] > p1_len {
            return self.store_error(
                spans,
                FixedError::schema("CP2 edit slot count exceeds program length"),
            );
        }

        let (bank_idx, role, in_tx) = match self.allocate_target_bank_and_role(is_compare) {
            Ok(v) => v,
            Err(e) => return self.store_error(spans, e),
        };
        let budget = self.remaining_budget_for_bank(spans, bank_idx);
        let bgen = self.alloc_bank_gen();
        let hgen = self.generation;
        let preset_opt = if decoded.preset_id == PRESET_ID_CUSTOM {
            None
        } else {
            PresetId::from_u16(decoded.preset_id as u16)
        };

        if let Err(e) = bank_init_header(
            spans.banks[bank_idx],
            role,
            hgen,
            bgen,
            preset_opt,
            decoded.init.policy,
            decoded.init.total_slots,
            active_fibers,
            decoded.ui_mode != 0,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }

        // Copy initial state, full programs (including dormant future!), and complete actor tape into bank
        spans.banks[bank_idx][BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES]
            .copy_from_slice(&side[..CP2_SIDE_INIT_BYTES]);
        if p0_len > 0 {
            let b = p0_len * PROG_OP_STRIDE;
            spans.banks[bank_idx][BANK_OFF_PROG0..BANK_OFF_PROG0 + b]
                .copy_from_slice(&side[prog0_off..prog0_off + b]);
        }
        if p1_len > 0 {
            let b = p1_len * PROG_OP_STRIDE;
            spans.banks[bank_idx][BANK_OFF_PROG1..BANK_OFF_PROG1 + b]
                .copy_from_slice(&side[prog1_off..prog1_off + b]);
        }
        if act_len > 0 {
            let b = act_len * 2;
            spans.banks[bank_idx][BANK_OFF_ACTORS..BANK_OFF_ACTORS + b]
                .copy_from_slice(&side[act_off..act_off + b]);
        }
        let _ = write_u16(spans.banks[bank_idx], BHDR_OFF_PROG0_LEN, p0_len as u16);
        let _ = write_u16(spans.banks[bank_idx], BHDR_OFF_PROG1_LEN, p1_len as u16);
        let _ = write_u16(
            spans.banks[bank_idx],
            BHDR_OFF_UNLOCKED0,
            (p0_len - edit_counts[0]) as u16,
        );
        let _ = write_u16(
            spans.banks[bank_idx],
            BHDR_OFF_UNLOCKED1,
            (p1_len - edit_counts[1]) as u16,
        );
        let _ = write_u16(spans.banks[bank_idx], BHDR_OFF_ACTOR_LEN, act_len as u16);

        // Deterministically rebuild full history in `bank_idx`
        if let Err(e) = simulate_tape_into_bank(
            spans.banks[bank_idx],
            decoded.init.policy,
            spans.work.vm_a,
            spans.work.oracle_mon,
            &mut self.high_water,
            budget,
            false,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }

        // Stream-verify ALL `act_len + 1` raw 32-byte BLAKE3-256 digests.
        let rebuilt_fc = bank_frame_count(spans.banks[bank_idx]);
        if rebuilt_fc != act_len + 1 {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(
                spans,
                FixedError::schema("checkpoint restore frame count mismatch"),
            );
        }
        for step in 0..rebuilt_fc {
            let expected = &spans.work.recovery[dig_off + step * 32..dig_off + (step + 1) * 32];
            let actual = bank_read_frame_digest(spans.banks[bank_idx], step);
            if actual.as_ref().map(|d| d.as_slice()) != Some(expected) {
                self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
                return self.store_error(
                    spans,
                    FixedError::schema("checkpoint restore digest divergence"),
                );
            }
        }

        // Restore exact cursor & badges
        let _ = bank_set_cursor(spans.banks[bank_idx], decoded.cursor as usize);
        if let Err(e) = compute_and_store_default_badges(
            spans.banks[bank_idx],
            spans.work.vm_b,
            spans.work.oracle_mon,
            spans.work.align_cmp,
            &mut self.high_water,
        ) {
            self.release_failed_target_bank(spans, bank_idx, in_tx, is_compare);
            return self.store_error(spans, e);
        }
        let _ = bank_set_valid(spans.banks[bank_idx], true);

        let handle = self.register_built_bank(bank_idx, role, in_tx);
        if in_tx {
            self.record_tx_journal(spans, 2);
        }
        let cur = bank_cursor(spans.banks[bank_idx]);
        let out_buf = if in_tx {
            &mut spans.io.pending_resp
        } else {
            &mut spans.io.committed_resp
        };
        match render_bank_active_view_response_json(
            handle,
            spans.banks[bank_idx],
            cur,
            self.history_byte_budget,
            spans.work.oracle_mon,
            out_buf,
            &mut self.high_water,
        ) {
            Ok(len) => {
                if in_tx {
                    self.finish_ok_pending(len)
                } else {
                    self.finish_ok_committed(len)
                }
            }
            Err(e) => self.store_error(spans, e),
        }
    }

    // ---------- Telemetry & Span Accounting ----------

    pub fn telemetry(&self, spans: &LinearSpans<'_>) -> BankTelemetry {
        let mut bank_roles = [0u8; NUM_BANKS];
        let mut bank_frames = [0u16; NUM_BANKS];
        let mut bank_bytes_used = [0u64; NUM_BANKS];
        let mut bank_phys_counts = [0u16; NUM_BANKS];
        let mut bank_logical_counts = [0u16; NUM_BANKS];
        let mut bank_audit_counts = [0u16; NUM_BANKS];
        for i in 0..NUM_BANKS {
            bank_roles[i] = bank_role(spans.banks[i]) as u8;
            if bank_roles[i] != BankRole::Free as u8 {
                bank_frames[i] = bank_frame_count(spans.banks[i]) as u16;
                bank_bytes_used[i] = bank_logical_bytes_used(spans.banks[i]);
                bank_phys_counts[i] = bank_phys_count(spans.banks[i]);
                bank_logical_counts[i] = bank_logical_count(spans.banks[i]);
                bank_audit_counts[i] = bank_audit_count(spans.banks[i]);
            }
        }
        BankTelemetry {
            generation: self.generation,
            tx_active: self.tx_active,
            tx_token: self.tx_token,
            primary_bank: self.primary_bank.map_or(-1, |i| i as i8),
            compare_bank: self.compare_bank.map_or(-1, |i| i as i8),
            pending_primary_bank: self.pending_primary_bank.map_or(-1, |i| i as i8),
            pending_compare_bank: self.pending_compare_bank.map_or(-1, |i| i as i8),
            primary_handle: self.primary_handle,
            compare_handle: self.compare_handle,
            bank_roles,
            bank_frames,
            bank_bytes_used,
            bank_phys_counts,
            bank_logical_counts,
            bank_audit_counts,
            history_byte_budget: self.history_byte_budget,
            high_water: self.high_water,
        }
    }

    pub fn render_stats_json(&mut self, spans: &mut LinearSpans<'_>) -> i32 {
        let t = self.telemetry(spans);
        let mut w = WindowWriter::new(spans.io.committed_resp, 0);
        let _ = write!(
            w,
            "{{\"ok\":true,\"generation\":{},\"tx_active\":{},\"tx_token\":{},\"primary_bank\":{},\"compare_bank\":{},\"pending_primary_bank\":{},\"pending_compare_bank\":{},\"primary_handle\":{},\"compare_handle\":{},\"bank_roles\":[{},{},{},{}],\"bank_frames\":[{},{},{},{}],\"bank_bytes_used\":[{},{},{},{}],\"bank_phys_counts\":[{},{},{},{}],\"bank_logical_counts\":[{},{},{},{}],\"bank_audit_counts\":[{},{},{},{}],\"history_byte_budget\":{},\"high_water\":{{\"decode\":{},\"vm_a\":{},\"vm_b\":{},\"oracle_mon\":{},\"align_cmp\":{},\"views_export\":{},\"recovery\":{},\"tx_ctrl\":{},\"ingress\":{},\"resp\":{},\"stream\":{},\"error\":{}}}}}",
            t.generation,
            t.tx_active,
            t.tx_token,
            t.primary_bank,
            t.compare_bank,
            t.pending_primary_bank,
            t.pending_compare_bank,
            t.primary_handle,
            t.compare_handle,
            t.bank_roles[0],
            t.bank_roles[1],
            t.bank_roles[2],
            t.bank_roles[3],
            t.bank_frames[0],
            t.bank_frames[1],
            t.bank_frames[2],
            t.bank_frames[3],
            t.bank_bytes_used[0],
            t.bank_bytes_used[1],
            t.bank_bytes_used[2],
            t.bank_bytes_used[3],
            t.bank_phys_counts[0],
            t.bank_phys_counts[1],
            t.bank_phys_counts[2],
            t.bank_phys_counts[3],
            t.bank_logical_counts[0],
            t.bank_logical_counts[1],
            t.bank_logical_counts[2],
            t.bank_logical_counts[3],
            t.bank_audit_counts[0],
            t.bank_audit_counts[1],
            t.bank_audit_counts[2],
            t.bank_audit_counts[3],
            t.history_byte_budget,
            t.high_water.decode_peak,
            t.high_water.vm_a_peak,
            t.high_water.vm_b_peak,
            t.high_water.oracle_mon_peak,
            t.high_water.align_cmp_peak,
            t.high_water.views_export_peak,
            t.high_water.recovery_peak,
            t.high_water.tx_ctrl_peak,
            t.high_water.ingress_peak,
            t.high_water.resp_peak,
            t.high_water.stream_peak,
            t.high_water.error_peak,
        );
        self.finish_ok_committed(w.written())
    }
}

#[derive(Clone, Copy)]
enum StepAction {
    Mutator(u8),
    Collector,
    Scheduled,
    Edit(LegalMutatorOp),
}

#[allow(clippy::too_many_arguments)]
fn apply_appended_step_to_bank(
    dst: &mut [u8],
    new_step_idx: usize,
    new_actor: ActorSlot,
    edit_prog_update: Option<(LegalMutatorOp, bool, usize)>,
    df: &DecodedFrame,
    vm: &LaneVm,
    lane_a: &[u8],
    lane_b: &mut [u8],
    om: &mut [u8],
    align_ws: &mut [u8],
    hw: &mut SpanHighWater,
) -> Result<(), FixedError> {
    // 1. Update program if this was an interactive legal edit
    if let Some((op, was_idle, pc)) = edit_prog_update {
        let fi = usize::from(op.fiber());
        let base = if fi == 0 {
            BANK_OFF_PROG0
        } else {
            BANK_OFF_PROG1
        };
        let len_off = if fi == 0 {
            BHDR_OFF_PROG0_LEN
        } else {
            BHDR_OFF_PROG1_LEN
        };
        let cur_plen = bank_prog_len(dst, fi);
        let write_pos = if was_idle { cur_plen } else { pc };
        if write_pos >= MAX_STEPS {
            return Err(FixedError::bounds("fiber program length exceeds 4096"));
        }
        encode_mutator_op_16(dst, base + write_pos * PROG_OP_STRIDE, op)?;
        write_u16(dst, len_off, (write_pos + 1) as u16)?;
    }

    // 2. Write actor slot, milestone, and frame STRICTLY at `new_step_idx` (past old published length!)
    encode_actor_2(dst, BANK_OFF_ACTORS + (new_step_idx - 1) * 2, new_actor)?;
    if let ExecutedOp::Mutator { fiber, op_idx, .. } = df.executed_op {
        write_u32(
            dst,
            BANK_OFF_MILESTONES + (new_step_idx - 1) * 8,
            u32::from(fiber) | (1u32 << 8),
        )?;
        write_u32(
            dst,
            BANK_OFF_MILESTONES + (new_step_idx - 1) * 8 + 4,
            op_idx,
        )?;
    } else {
        write_u32(dst, BANK_OFF_MILESTONES + (new_step_idx - 1) * 8, 0)?;
        write_u32(dst, BANK_OFF_MILESTONES + (new_step_idx - 1) * 8 + 4, 0)?;
    }
    bank_write_frame(dst, new_step_idx, df)?;

    // 3. Flush dictionaries & tail state
    vm.flush_dictionaries_to_bank(lane_a, dst)?;

    // 4. Advance published lengths atomically LAST!
    write_u16(dst, BHDR_OFF_ACTOR_LEN, new_step_idx as u16)?;
    write_u16(dst, BHDR_OFF_FRAME_COUNT, (new_step_idx + 1) as u16)?;
    write_u16(dst, BHDR_OFF_CURSOR, new_step_idx as u16)?;

    // 5. Recompute default badges into Page 121 (only if non-generational & unsound)
    compute_and_store_default_badges(dst, lane_b, om, align_ws, hw)?;
    Ok(())
}

/// Safe disjoint borrow of two distinct bank slices (`#![forbid(unsafe_code)]`).
/// Never panics: returns a typed `FixedError` if `src_idx == dst_idx` or either index is out of range.
fn split_two_banks<'b>(
    banks: &'b mut [&mut [u8]; NUM_BANKS],
    src_idx: usize,
    dst_idx: usize,
) -> Result<(&'b [u8], &'b mut [u8]), FixedError> {
    if src_idx >= NUM_BANKS || dst_idx >= NUM_BANKS {
        return Err(FixedError::bounds("bank index out of range"));
    }
    if src_idx == dst_idx {
        return Err(FixedError::exec("destination bank aliases source bank"));
    }
    if src_idx < dst_idx {
        let (left, right) = banks.split_at_mut(dst_idx);
        Ok((&*left[src_idx], &mut *right[0]))
    } else {
        let (left, right) = banks.split_at_mut(src_idx);
        Ok((&*right[0], &mut *left[dst_idx]))
    }
}
