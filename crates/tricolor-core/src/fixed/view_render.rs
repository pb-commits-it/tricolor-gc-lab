//! Zero-allocation JSON response renderers (`ActiveStepView`, `cells_catalog`, `CounterfactualDiff`,
//! `FixedError`, witness path streaming) writing directly into fixed `I` response spans.
//! Pure `#![forbid(unsafe_code)]`, `#![no_std]`-clean.

use core::fmt::Write;

use crate::arena::{
    AllocMarkColor, CardState, EdgeSrc, ObjRef, TriColor, NUM_FIBER_REGS, NUM_GLOBALS,
    NUM_OBJECT_FIELDS,
};
use crate::blake3::blake3_digest_to_hex_bytes;
use crate::counterfactual::{DeltaOutcome, FirstDivergence, ObjectSurvivalDelta};
use crate::fixed::bank::*;
use crate::fixed::json_codec::WindowWriter;
use crate::fixed::layout::*;
use crate::fixed::vm_lane::{
    eval_oracle_and_monitor_from_frame, om_read_bad_edge, om_read_fatal_edge, om_read_strong_edge,
    om_reconstruct_witness_path, reconstruct_frame_precision_faults,
    reconstruct_newly_classified_at_step, safety_cause_for_phys_at_step, OracleMonitorSummary,
};
use crate::monitor::{PointerEdge, PrecisionFault, WeakStatus};
use crate::policy::{CellSoundness, CollectorPolicy};
use crate::presets::PresetId;
use crate::step_projection::{
    format_executed_op_parts, phase_str, project_step, reason_str, slot_fault_kind_and_label,
    write_object_label, CycleEndProjection, FixedText, ProjectedSafetyFault, SafetyFaultCause,
    StepProjection, StepProjectionInput, WeakTransitionCause,
};
use crate::vm::{
    CollectorPhase, ExecutedOp, FiberScanState, FiberState, LegalMutatorOp, RootColor, ShadeCause,
    VmFault,
};

/// Writes a structured error JSON object into `out` (strictly NO user content, imports, edit ops,
/// or raw exception text).
pub fn write_error_response_json(err: &FixedError, out: &mut [u8]) -> usize {
    let mut w = WindowWriter::new(out, 0);
    w.push_str("{\"ok\":false,\"error_kind\":");
    w.push_escaped_str(err.kind.as_str());
    w.push_str(",\"message\":");
    if err.kind == FixedErrorKind::HistoryByteBudgetExceeded {
        let _ = write!(
            w,
            "\"compact step history ({} bytes) exceeds {}-byte cap\",\"required\":{},\"budget\":{}",
            err.required_bytes, err.budget_bytes, err.required_bytes, err.budget_bytes
        );
    } else {
        w.push_escaped_str(err.message);
    }
    w.push_str("}");
    w.written()
}

pub fn write_ok_str_response_json(handle_id: u32, value: &str, out: &mut [u8]) -> usize {
    let mut w = WindowWriter::new(out, 0);
    let _ = write!(w, "{{\"ok\":true,\"session_id\":{handle_id},\"value\":");
    w.push_escaped_str(value);
    w.push_str("}");
    w.written()
}

pub fn write_cells_catalog_response_json(out: &mut [u8]) -> usize {
    let mut w = WindowWriter::new(out, 0);
    w.push_str("{\"ok\":true,\"session_id\":0,\"data\":[");
    let cells = CollectorPolicy::all_40_cells_array();
    for (idx, cell) in cells.iter().enumerate() {
        if idx > 0 {
            w.push_str(",");
        }
        let ac = match cell.alloc_color_during_mark {
            AllocMarkColor::White => "White",
            AllocMarkColor::Black => "Black",
        };
        let _ = write!(
            w,
            "{{\"alloc_color_during_mark\":\"{ac}\",\"barrier\":\"{}\",",
            cell.barrier.as_str()
        );
        match cell.classify() {
            CellSoundness::Sound => {
                let _ = write!(
                    w,
                    "\"label\":\"SOUND\",\"rescan\":{},\"root_scan\":\"{}\",\"sound\":true,\"witness\":null}}",
                    cell.mark_term_rescan_stacks,
                    cell.root_scan.as_str()
                );
            }
            CellSoundness::Unsound { witness } => {
                let _ = write!(
                    w,
                    "\"label\":\"UNSOUND — witness {}\",\"rescan\":{},\"root_scan\":\"{}\",\"sound\":false,\"witness\":\"{}\"}}",
                    witness.as_str(),
                    cell.mark_term_rescan_stacks,
                    cell.root_scan.as_str(),
                    witness.as_str()
                );
            }
        }
    }
    w.push_str("]}");
    w.written()
}

fn write_edge_src_json(w: &mut WindowWriter<'_>, src: EdgeSrc) {
    match src {
        EdgeSrc::Global(idx) => {
            let _ = write!(w, "{{\"index\":{idx},\"kind\":\"Global\"}}");
        }
        EdgeSrc::FiberReg { fiber, reg } => {
            let _ = write!(
                w,
                "{{\"fiber\":{fiber},\"kind\":\"FiberReg\",\"reg\":{reg}}}"
            );
        }
        EdgeSrc::HeapField { obj, field } => {
            let _ = write!(
                w,
                "{{\"field\":{field},\"kind\":\"HeapField\",\"obj\":{{\"epoch\":{},\"slot\":{}}}}}",
                obj.epoch, obj.slot
            );
        }
    }
}

fn write_pointer_edge_json(w: &mut WindowWriter<'_>, e: PointerEdge) {
    w.push_str("{\"src\":");
    write_edge_src_json(w, e.src);
    let _ = write!(
        w,
        ",\"target\":{{\"epoch\":{},\"slot\":{}}}}}",
        e.target.epoch, e.target.slot
    );
}

fn write_labeled_ref_json(w: &mut WindowWriter<'_>, bank: &[u8], frame: &DecodedFrame, pid: u16) {
    if pid == ID_SENTINEL_NONE {
        w.push_str("null");
        return;
    }
    let prec = bank_read_phys(bank, pid);
    let s_idx = usize::from(prec.slot);
    let mut lbl = FixedText::<32>::new();
    if s_idx < usize::from(frame.total_slots).min(MAX_SLOTS)
        && frame.slots[s_idx].occupied
        && frame.slots[s_idx].own_phys_id == pid
    {
        let lrec = bank_read_logical(bank, prec.logical_id);
        write_object_label(&mut lbl, lrec.label_id, prec.slot);
    } else {
        let _ = write!(lbl, "stale({},{})", prec.slot, prec.epoch);
    }
    let _ = write!(w, "{{\"epoch\":{},\"label\":", prec.epoch);
    w.push_escaped_str(lbl.as_str());
    let _ = write!(w, ",\"slot\":{}}}", prec.slot);
}

fn label_id_for_valid_pid(bank: &[u8], frame: &DecodedFrame, pid: u16) -> u16 {
    if pid == 0 {
        return 0;
    }
    let prec = bank_read_phys(bank, pid);
    let s_idx = usize::from(prec.slot);
    if s_idx < usize::from(frame.total_slots).min(MAX_SLOTS)
        && frame.slots[s_idx].occupied
        && frame.slots[s_idx].own_phys_id == pid
    {
        bank_read_logical(bank, prec.logical_id).label_id
    } else {
        0
    }
}

fn detect_weak_cause_from_frames(
    bank: &[u8],
    frame: &DecodedFrame,
    prev_frame: Option<&DecodedFrame>,
    om: &[u8],
    summary: &OracleMonitorSummary,
) -> Option<WeakTransitionCause> {
    if summary.weak_status != WeakStatus::Fatal || summary.fatal_count == 0 {
        return None;
    }
    let first_fatal = om_read_fatal_edge(om, 0);
    let first_target_slot = usize::from(first_fatal.target.slot);
    let target_label_id =
        if first_target_slot < MAX_SLOTS && frame.slots[first_target_slot].occupied {
            label_id_for_valid_pid(bank, frame, frame.slots[first_target_slot].own_phys_id)
        } else {
            0
        };

    let target_is_fatal = |target_pid: u16| -> Option<ObjRef> {
        if target_pid == 0 {
            return None;
        }
        let t_ref = bank_read_phys(bank, target_pid).obj_ref();
        for i in 0..usize::from(summary.fatal_count) {
            if om_read_fatal_edge(om, i).target == t_ref {
                return Some(t_ref);
            }
        }
        None
    };

    if let Some(prev) = prev_frame {
        let total = usize::from(frame.total_slots).min(MAX_SLOTS);
        // 1. Cleared heap link (`F1 t10`, etc.)
        for s_idx in 0..total {
            let ps = prev.slots[s_idx];
            let cs = frame.slots[s_idx];
            if ps.occupied && cs.occupied && ps.own_phys_id == cs.own_phys_id {
                for f_idx in 0..NUM_OBJECT_FIELDS {
                    let old_pid = ps.field_phys_ids[f_idx];
                    if old_pid != 0 && cs.field_phys_ids[f_idx] != old_pid {
                        if let Some(old_t) = target_is_fatal(old_pid) {
                            let src_lbl = label_id_for_valid_pid(bank, prev, ps.own_phys_id);
                            let tgt_lbl = label_id_for_valid_pid(bank, frame, old_pid);
                            return Some(WeakTransitionCause::ClearedHeapLink {
                                src_slot: s_idx as u16,
                                src_label_id: src_lbl,
                                field: f_idx as u8,
                                target: old_t,
                                target_label_id: tgt_lbl,
                            });
                        }
                    }
                }
            }
        }

        // 2. Cleared GrayRoot fiber register or global (`F3b/c t8`)
        let active_f = usize::from(frame.active_fibers).min(MAX_FIBERS);
        for fi in 0..active_f {
            if prev.fibers[fi].root_color == RootColor::GrayRoot {
                for r in 0..NUM_FIBER_REGS {
                    let old_pid = prev.fiber_reg_ids[fi][r];
                    if old_pid != 0 && frame.fiber_reg_ids[fi][r] != old_pid {
                        if let Some(old_t) = target_is_fatal(old_pid) {
                            let tgt_lbl = label_id_for_valid_pid(bank, frame, old_pid);
                            return Some(WeakTransitionCause::ClearedGrayRoot {
                                root_src: EdgeSrc::FiberReg {
                                    fiber: fi as u8,
                                    reg: r as u8,
                                },
                                target: old_t,
                                target_label_id: tgt_lbl,
                            });
                        }
                    }
                }
            }
        }
        if prev.global_root_color == RootColor::GrayRoot {
            for g in 0..NUM_GLOBALS {
                let old_pid = prev.global_ids[g];
                if old_pid != 0 && frame.global_ids[g] != old_pid {
                    if let Some(old_t) = target_is_fatal(old_pid) {
                        let tgt_lbl = label_id_for_valid_pid(bank, frame, old_pid);
                        return Some(WeakTransitionCause::ClearedGrayRoot {
                            root_src: EdgeSrc::Global(g as u8),
                            target: old_t,
                            target_label_id: tgt_lbl,
                        });
                    }
                }
            }
        }
    }

    // 3. White object allocated into or held by already-scanned register (`F12 t7/t8`)
    if let EdgeSrc::FiberReg { fiber, reg } = first_fatal.src {
        if matches!(
            frame.executed_op,
            ExecutedOp::Mutator {
                op: LegalMutatorOp::Alloc { .. },
                parked_without_advancing: false,
                ..
            }
        ) {
            return Some(WeakTransitionCause::AllocWhiteInScannedReg {
                fiber,
                reg,
                target: first_fatal.target,
                target_label_id,
            });
        }
        return Some(WeakTransitionCause::HeldByScannedReg {
            fiber,
            reg,
            target: first_fatal.target,
            target_label_id,
        });
    }

    Some(WeakTransitionCause::MissingProtection {
        target: first_fatal.target,
        target_label_id,
    })
}

/// Computes the unified `StepProjection` for `cursor` directly from `bank` + `W_ORACLE_MON` (O(1) scrub!).
pub fn build_bank_step_projection(
    bank: &[u8],
    cursor: usize,
    frame: &DecodedFrame,
    prev_frame: Option<&DecodedFrame>,
    om: &[u8],
    summary: &OracleMonitorSummary,
) -> StepProjection {
    let cursor_u16 = cursor as u16;

    let mut newly = [ProjectedSafetyFault {
        target: ObjRef { slot: 0, epoch: 1 },
        alloc_seq: None,
        freed_at_step: None,
        bad_edge_src: EdgeSrc::Global(0),
        cause: SafetyFaultCause::UntrackedInvalid,
        ordinal: 0,
    }; MAX_SOURCE_EDGES];
    let newly_n = reconstruct_newly_classified_at_step(
        bank,
        cursor_u16,
        om,
        summary.bad_count,
        true,
        &mut newly,
    );

    let first_persistent_bad_target = if summary.bad_count > 0 {
        let e = om_read_bad_edge(om, 0);
        Some((
            e.target,
            safety_cause_for_phys_at_step(bank, e.target_phys_id, cursor_u16),
        ))
    } else {
        None
    };

    let mut prec_buf = [PrecisionFault::OverRetainedGarbage {
        target: ObjRef { slot: 0, epoch: 1 },
        alloc_seq: 0,
        cycle: 0,
    }; MAX_PRECISION_REASONS];
    let prec_n = reconstruct_frame_precision_faults(bank, frame, &mut prec_buf);

    let mut missing_cards = [0u16; MAX_CARDS];
    let mut missing_n = 0usize;
    for c in 0..MAX_CARDS {
        if (summary.missing_cards_mask & (1u64 << c)) != 0 {
            missing_cards[missing_n] = c as u16;
            missing_n += 1;
        }
    }

    // Compute actual safety & precision fault counts recorded during this completed major cycle.
    let cycle_end = if (frame.transition_flags & TFLAG_CYCLE_END_PRESENT) != 0 {
        let mut cycle_safety = 0u32;
        for s in (1..=cursor).rev() {
            if let Some(fslice) = bank_frame_slice(bank, s) {
                if s < cursor
                    && (read_u32(fslice, FRAME_OFF_TRANSITION_FLAGS) & TFLAG_CYCLE_END_PRESENT) != 0
                {
                    break;
                }
                cycle_safety = cycle_safety.saturating_add(u32::from(read_u16(
                    fslice,
                    FRAME_OFF_NEWLY_CLASSIFIED_COUNT,
                )));
            }
        }
        Some(CycleEndProjection {
            cycle: frame.cycle_end_cycle,
            retained_count: frame.retained_count,
            floating_count: frame.floating_count,
            safety_fault_count: cycle_safety,
            precision_fault_count: u32::from(frame.precision_count),
        })
    } else {
        None
    };

    let weak_cause = detect_weak_cause_from_frames(bank, frame, prev_frame, om, summary);

    let inp = StepProjectionInput {
        step_index: frame.step_index,
        policy: frame.policy,
        executed_op: frame.executed_op,
        phase: frame.phase,
        fiber_fault: frame.fiber_fault,
        newly_classified: &newly[..newly_n],
        persistent_bad_ref_count: summary.bad_count,
        first_persistent_bad_target,
        precision_faults: &prec_buf[..prec_n],
        warning: frame.warning,
        card_coverage: summary.card_coverage_status,
        missing_dirty_cards: &missing_cards[..missing_n],
        strong_status: summary.strong_status,
        weak_status: summary.weak_status,
        weak_cause,
        cycle_end,
    };
    project_step(&inp)
}

/// Renders the complete `{"ok":true,"session_id":...,"data":{...}}` `ActiveStepView` JSON
/// directly into `out` (in `I_PENDING_RESP` / `I_COMMITTED_RESP`) with ZERO heap allocation!
#[allow(clippy::too_many_arguments)]
pub fn render_bank_active_view_response_json(
    handle_id: u32,
    bank: &[u8],
    cursor: usize,
    history_byte_budget: u64,
    om: &mut [u8],
    out: &mut [u8],
    hw: &mut SpanHighWater,
) -> Result<usize, FixedError> {
    let frame_count = bank_frame_count(bank);
    if frame_count == 0 {
        return Err(FixedError::exec("cannot render view from empty bank"));
    }
    let cur = cursor.min(frame_count - 1);
    let total_steps = (frame_count - 1) as u32;
    let frame = bank_read_frame(bank, cur)?;
    let prev_frame = if cur > 0 {
        Some(bank_read_frame(bank, cur - 1)?)
    } else {
        None
    };

    let summary = eval_oracle_and_monitor_from_frame(
        &frame,
        |pid| bank_read_phys(bank, pid).obj_ref(),
        om,
        hw,
    );
    let projection =
        build_bank_step_projection(bank, cur, &frame, prev_frame.as_ref(), om, &summary);

    let preset_id = bank_preset_id(bank);
    let policy = frame.policy;
    let history_bytes_used = bank_logical_bytes_used(bank);

    let mut w = WindowWriter::new(out, 0);
    let _ = write!(w, "{{\"ok\":true,\"session_id\":{handle_id},\"data\":{{");

    // 1. Top-level metadata
    let preset_slug = preset_id.map_or("custom", |p| p.as_slug());
    w.push_str("\"preset_id\":");
    w.push_escaped_str(preset_slug);
    let _ = write!(
        w,
        ",\"total_steps\":{total_steps},\"step_index\":{},\"cycle_index\":{},\"history_bytes_used\":{history_bytes_used},\"history_byte_budget\":{history_byte_budget}",
        frame.step_index, frame.cycle_index
    );
    let stage_mode = if frame.generational.is_some() {
        "address_strip"
    } else {
        "graph"
    };
    let show_ttsp = matches!(
        preset_id,
        Some(PresetId::SafepointTtspLoop | PresetId::SafepointTtspPolled)
    );
    let _ = write!(
        w,
        ",\"stage_mode\":\"{stage_mode}\",\"show_ttsp_strip\":{show_ttsp}"
    );

    // 2. Policy
    let ac = match policy.alloc_color_during_mark {
        AllocMarkColor::White => "White",
        AllocMarkColor::Black => "Black",
    };
    w.push_str(",\"policy\":{");
    let _ = write!(
        w,
        "\"alloc_color_during_mark\":\"{ac}\",\"barrier\":\"{}\",\"rescan\":{},\"root_scan\":\"{}\"",
        policy.barrier.as_str(),
        policy.mark_term_rescan_stacks,
        policy.root_scan.as_str()
    );
    match policy.classify() {
        CellSoundness::Sound => w.push_str(",\"sound\":true,\"witness\":null}"),
        CellSoundness::Unsound { witness } => {
            let _ = write!(w, ",\"sound\":false,\"witness\":\"{}\"}}", witness.as_str());
        }
    }

    // 3. Phase, executed_op, why_line, unified projection, digest
    let (p_str, sc_opt) = phase_str(frame.phase);
    let _ = write!(w, ",\"phase\":\"{p_str}\",\"sweep_cursor\":");
    match sc_opt {
        Some(c) => {
            let _ = write!(w, "{c}");
        }
        None => w.push_str("null"),
    }
    w.push_str(",\"executed_op\":{\"actor\":");
    w.push_escaped_str(projection.actor);
    w.push_str(",\"tag\":");
    w.push_escaped_str(projection.op_tag);
    w.push_str(",\"detail\":");
    w.push_escaped_str(projection.header.as_str());
    w.push_str("},\"why_line\":");
    w.push_escaped_str(projection.headline.as_str());

    w.push_str(",\"projection\":{\"headline_level\":");
    let _ = write!(w, "{}", projection.headline_level.as_u8());
    w.push_str(",\"headline\":");
    w.push_escaped_str(projection.headline.as_str());
    w.push_str(",\"header\":");
    w.push_escaped_str(projection.header.as_str());
    w.push_str(",\"fault_badge\":");
    if projection.has_fault_badge {
        w.push_escaped_str(projection.fault_badge.as_str());
    } else {
        w.push_str("null");
    }
    w.push_str(",\"assertive_alert\":");
    if projection.has_assertive_alert {
        w.push_escaped_str(projection.assertive_alert.as_str());
    } else {
        w.push_str("null");
    }
    w.push_str(",\"polite_summary\":");
    w.push_escaped_str(projection.polite_summary.as_str());
    w.push_str(",\"facts\":[");
    for fi in 0..projection.fact_count {
        if fi > 0 {
            w.push_str(",");
        }
        let fact = &projection.facts[fi];
        let _ = write!(
            w,
            "{{\"level\":{},\"kind\":\"{}\",\"ordinal\":{},\"summary\":",
            fact.level.as_u8(),
            fact.kind,
            fact.ordinal
        );
        w.push_escaped_str(fact.summary.as_str());
        w.push_str("}");
    }
    w.push_str("]}");

    let hex_bytes = blake3_digest_to_hex_bytes(&frame.digest);
    let hex_str = core::str::from_utf8(&hex_bytes).unwrap_or("");
    w.push_str(",\"state_digest_hex\":\"");
    w.push_str(hex_str);
    w.push_str("\"");

    // 4. Visible globals
    let min_visible_globals: usize = match preset_id {
        Some(PresetId::LostObjectUaf | PresetId::StackHideDropYuasa) => 2,
        Some(
            PresetId::NurseryCardDropSoleRef
            | PresetId::NurseryCardDropSoleRefSound
            | PresetId::NurseryCardUnforwardedAlias
            | PresetId::NurseryCardUnforwardedAliasSound,
        ) => 5,
        Some(PresetId::NurseryDeferCapacityNepotism) => 2,
        _ => 1,
    };
    let g_rc_str = match frame.global_root_color {
        RootColor::GrayRoot => "GrayRoot",
        RootColor::BlackRoot => "BlackRoot",
    };
    w.push_str(",\"visible_globals\":[");
    let mut first_g = true;
    for g_idx in 0..NUM_GLOBALS {
        if g_idx < min_visible_globals || frame.global_ids[g_idx] != 0 {
            if !first_g {
                w.push_str(",");
            }
            first_g = false;
            let _ = write!(
                w,
                "{{\"index\":{g_idx},\"name\":\"G{g_idx}\",\"root_color\":\"{g_rc_str}\",\"target\":"
            );
            write_labeled_ref_json(&mut w, bank, &frame, frame.global_ids[g_idx]);
            w.push_str("}");
        }
    }
    w.push_str("]");

    // 5. Fibers & mutator controls
    let active_f = usize::from(frame.active_fibers).min(MAX_FIBERS);
    let visible_regs_min: usize = match preset_id {
        Some(PresetId::StackHideDropDijkstra | PresetId::StackHideDropDijkstraRescan) => 2,
        _ => 3,
    };
    let in_stw = matches!(
        frame.phase,
        CollectorPhase::MarkStartStw
            | CollectorPhase::MarkTermStw
            | CollectorPhase::MinorScavengeStw
    );
    w.push_str(",\"fibers\":[");
    let mut ctrl_enabled = [false; MAX_FIBERS];
    let mut ctrl_reasons = [FixedText::<96>::new(); MAX_FIBERS];
    for fi in 0..active_f {
        if fi > 0 {
            w.push_str(",");
        }
        let ff = frame.fibers[fi];
        let scan_s = match ff.barrier_scan_state {
            FiberScanState::Unscanned => "Unscanned",
            FiberScanState::ScannedOnce => "ScannedOnce",
        };
        let rc_s = match ff.root_color {
            RootColor::GrayRoot => "GrayRoot",
            RootColor::BlackRoot => "BlackRoot",
        };
        let st_label = match ff.state {
            FiberState::Running => {
                if ff.pc < ff.prog_len {
                    ctrl_enabled[fi] = true;
                    let _ = write!(ctrl_reasons[fi], "Step M{fi} next micro-op");
                    "Running"
                } else {
                    let _ = write!(ctrl_reasons[fi], "M{fi} program complete (Idle)");
                    "Idle"
                }
            }
            FiberState::Parked { reason } => {
                let _ = write!(ctrl_reasons[fi], "M{fi} parked for {}", reason_str(reason));
                "Parked"
            }
            FiberState::Idle => {
                let _ = write!(ctrl_reasons[fi], "M{fi} finished (Idle at safepoint)");
                "Idle"
            }
            FiberState::Faulted(vf) => {
                let _ = write!(ctrl_reasons[fi], "M{fi} halted (");
                write_vm_fault_short(&mut ctrl_reasons[fi], vf);
                ctrl_reasons[fi].push_str_clamped(")");
                "Faulted"
            }
        };
        let targeted_by_sp = frame
            .safepoint_requested
            .and_then(|t| t.targets_fiber(fi as u8))
            .is_some();
        let can_edit = !in_stw
            && !targeted_by_sp
            && !frame.halted_scavenge
            && !ff.pending_parked_retry
            && (ff.state == FiberState::Running
                || (ff.state == FiberState::Idle
                    && frame.phase == CollectorPhase::Idle
                    && frame.safepoint_requested.is_none()));
        let _ = write!(
            w,
            "{{\"fiber\":{fi},\"pc\":{},\"prog_len\":{},\"wait_ops\":{},\"scan_state\":\"{scan_s}\",\"root_color\":\"{rc_s}\",\"state\":\"{st_label}\",\"can_edit\":{can_edit},\"regs\":[",
            ff.pc, ff.prog_len, ff.wait_ops
        );
        let mut first_r = true;
        for r_idx in 0..NUM_FIBER_REGS {
            let rpid = frame.fiber_reg_ids[fi][r_idx];
            if r_idx < visible_regs_min || rpid != 0 {
                if !first_r {
                    w.push_str(",");
                }
                first_r = false;
                let _ = write!(w, "{{\"reg\":{r_idx},\"name\":\"r{r_idx}\",\"target\":");
                write_labeled_ref_json(&mut w, bank, &frame, rpid);
                w.push_str("}");
            }
        }
        w.push_str("]}");
    }
    w.push_str("],\"mutator_controls\":[");
    for fi in 0..active_f {
        if fi > 0 {
            w.push_str(",");
        }
        let _ = write!(
            w,
            "{{\"fiber\":{fi},\"enabled\":{},\"reason\":",
            ctrl_enabled[fi]
        );
        w.push_escaped_str(ctrl_reasons[fi].as_str());
        w.push_str("}");
    }
    w.push_str("]");

    // 6. Collector control
    let all_at_sp = (0..active_f).all(|i| frame.fibers[i].state.is_at_safepoint());
    let first_unparked = (0..active_f).find(|&i| !frame.fibers[i].state.is_at_safepoint());
    let mut c_reason = FixedText::<96>::new();
    let format_wait = |out_r: &mut FixedText<96>, uf: usize, suffix: &str| {
        if let FiberState::Faulted(vf) = frame.fibers[uf].state {
            let _ = write!(out_r, "Collector blocked: M{uf} halted (");
            write_vm_fault_short(out_r, vf);
            out_r.push_str_clamped(")");
        } else if suffix.is_empty() {
            let _ = write!(out_r, "Waiting for M{uf} PollSafepoint");
        } else {
            let _ = write!(out_r, "Waiting for M{uf} PollSafepoint ({suffix})");
        }
    };
    let c_enabled = if frame.halted_scavenge {
        c_reason.push_str_clamped("Collector halted: OldGenPromotionExhausted");
        false
    } else {
        match frame.phase {
            CollectorPhase::Idle => {
                c_reason.push_str_clamped("Step Collector micro-op");
                true
            }
            CollectorPhase::WaitingForMarkStart => {
                if all_at_sp {
                    c_reason.push_str_clamped("Run ScanGlobalsStw");
                    true
                } else {
                    format_wait(&mut c_reason, first_unparked.unwrap_or(0), "MarkStart");
                    false
                }
            }
            CollectorPhase::MarkStartStw => {
                if all_at_sp {
                    c_reason.push_str_clamped("Step MarkStart STW");
                    true
                } else {
                    format_wait(&mut c_reason, first_unparked.unwrap_or(0), "MarkStart");
                    false
                }
            }
            CollectorPhase::WaitingForMarkTerm | CollectorPhase::MarkTermStw => {
                if all_at_sp {
                    c_reason.push_str_clamped("Run MarkTerm STW");
                    true
                } else {
                    format_wait(&mut c_reason, first_unparked.unwrap_or(0), "MarkTerm");
                    false
                }
            }
            CollectorPhase::WaitingForMinorScavenge | CollectorPhase::MinorScavengeStw => {
                if all_at_sp {
                    c_reason.push_str_clamped("Run MinorScavenge");
                    true
                } else {
                    format_wait(&mut c_reason, first_unparked.unwrap_or(0), "MinorScavenge");
                    false
                }
            }
            CollectorPhase::Sweep { cursor: sc } => {
                if sc < frame.total_slots {
                    let _ = write!(c_reason, "SweepSlot({sc})");
                    true
                } else {
                    c_reason.push_str_clamped("Sweep complete");
                    false
                }
            }
            CollectorPhase::Marking => {
                let has_unscanned_at_sp = (0..active_f).any(|i| {
                    frame.fibers[i].barrier_scan_state == FiberScanState::Unscanned
                        && frame.fibers[i].state.is_at_safepoint()
                });
                let first_unscanned_running = (0..active_f).find(|&i| {
                    frame.fibers[i].barrier_scan_state == FiberScanState::Unscanned
                        && frame.fibers[i].state == FiberState::Running
                });
                let any_scanned_once = (0..active_f)
                    .any(|i| frame.fibers[i].barrier_scan_state == FiberScanState::ScannedOnce);
                let all_scanned_once = (0..active_f)
                    .all(|i| frame.fibers[i].barrier_scan_state == FiberScanState::ScannedOnce);
                if has_unscanned_at_sp {
                    c_reason.push_str_clamped("Scan parked fiber stack");
                    true
                } else if frame.safepoint_requested.is_none()
                    && first_unscanned_running.is_some()
                    && (frame.worklist_len == 0 || !any_scanned_once)
                {
                    let _ = write!(
                        c_reason,
                        "Request M{} stack scan",
                        first_unscanned_running.unwrap_or(0)
                    );
                    true
                } else if frame.worklist_len > 0 {
                    c_reason.push_str_clamped("PopMarkGray from worklist");
                    true
                } else if frame.safepoint_requested.is_none() && all_scanned_once {
                    c_reason.push_str_clamped("Request MarkTerm safepoint");
                    true
                } else {
                    let uf = (0..active_f)
                        .find(|&i| {
                            frame.fibers[i].barrier_scan_state == FiberScanState::Unscanned
                                && !frame.fibers[i].state.is_at_safepoint()
                        })
                        .unwrap_or(0);
                    format_wait(&mut c_reason, uf, "");
                    false
                }
            }
        }
    };
    let _ = write!(
        w,
        ",\"collector_control\":{{\"enabled\":{c_enabled},\"reason\":"
    );
    w.push_escaped_str(c_reason.as_str());
    w.push_str("}");

    // 7. Slots
    let total_slots = usize::from(frame.total_slots).min(MAX_SLOTS);
    let cur_u16 = cur as u16;
    let is_cycle_end = (frame.transition_flags & TFLAG_CYCLE_END_PRESENT) != 0;
    let r_cnt = usize::from(frame.retained_count).min(MAX_SLOTS);

    w.push_str(",\"slots\":[");
    for s_idx in 0..total_slots {
        if s_idx > 0 {
            w.push_str(",");
        }
        let slot_u16 = s_idx as u16;
        let sl = frame.slots[s_idx];
        let (gen_str, card_idx_opt) = match frame.generational {
            None => ("Unified", None),
            Some(gc) => {
                if slot_u16 < gc.nursery_slots {
                    ("Nursery", None)
                } else {
                    (
                        "OldGen",
                        Some((slot_u16 - gc.nursery_slots) >> gc.card_shift),
                    )
                }
            }
        };
        let _ = write!(
            w,
            "{{\"slot\":{slot_u16},\"generation\":\"{gen_str}\",\"card_index\":"
        );
        match card_idx_opt {
            Some(ci) => {
                let _ = write!(w, "{ci}");
            }
            None => w.push_str("null"),
        }

        // Find first bad edge targeting this slot (if any)
        let mut slot_bad_cause: Option<SafetyFaultCause> = None;
        if (summary.bad_target_slot_mask & (1u64 << s_idx)) != 0 {
            for bi in 0..usize::from(summary.bad_count) {
                let be = om_read_bad_edge(om, bi);
                if be.target.slot == slot_u16 {
                    slot_bad_cause = Some(safety_cause_for_phys_at_step(
                        bank,
                        be.target_phys_id,
                        cur_u16,
                    ));
                    break;
                }
            }
        }
        let is_uaf =
            matches!(frame.fiber_fault, Some(VmFault::UseAfterFree(r)) if r.slot == slot_u16);

        if !sl.occupied {
            let (fk, fl) = slot_fault_kind_and_label(
                false,
                is_uaf,
                frame.executed_op,
                slot_bad_cause,
                false,
                false,
            );
            let _ = write!(
                w,
                ",\"occupied\":false,\"next_epoch\":{},\"fault_kind\":",
                sl.next_epoch
            );
            match fk {
                Some(k) => w.push_escaped_str(k),
                None => w.push_str("null"),
            }
            w.push_str(",\"fault_label\":");
            match fl {
                Some(l) => w.push_escaped_str(l),
                None => w.push_str("null"),
            }
            w.push_str("}");
        } else {
            let prec = bank_read_phys(bank, sl.own_phys_id);
            let lrec = bank_read_logical(bank, prec.logical_id);
            let mut lbl = FixedText::<32>::new();
            write_object_label(&mut lbl, lrec.label_id, slot_u16);
            let c_name = match sl.color {
                TriColor::White => "White",
                TriColor::Gray => "Gray",
                TriColor::Black => "Black",
            };
            let wl_rank = (0..usize::from(frame.worklist_len))
                .position(|i| frame.worklist_ids[i] == sl.own_phys_id)
                .map(|p| p + 1);
            let is_live = (summary.live_slot_mask & (1u64 << s_idx)) != 0;
            let is_nepotism = (frame.masks[1] & (1u64 << s_idx)) != 0;
            let is_floating = is_cycle_end
                && (0..r_cnt).any(|ord| {
                    frame.retained_phys_ids[ord] == sl.own_phys_id
                        && (frame.masks[2] & (1u64 << ord)) != 0
                });
            let garbage_tag = if is_nepotism {
                Some("NEPOTISM (needs major GC)")
            } else if is_floating {
                Some("FLOAT (+1 major cyc)")
            } else if !is_live {
                Some("unreachable (next major)")
            } else {
                None
            };
            let is_weak_fatal = (summary.weak_slot_mask & (1u64 << s_idx)) != 0;
            let is_strong_breach = (summary.strong_slot_mask & (1u64 << s_idx)) != 0;
            let (fk, fl) = slot_fault_kind_and_label(
                true,
                is_uaf,
                frame.executed_op,
                slot_bad_cause,
                is_weak_fatal,
                is_strong_breach,
            );
            let _ = write!(
                w,
                ",\"occupied\":true,\"epoch\":{},\"alloc_seq\":{},\"label\":",
                prec.epoch, lrec.alloc_seq
            );
            w.push_escaped_str(lbl.as_str());
            let _ = write!(w, ",\"color\":\"{c_name}\",\"worklist_rank\":");
            match wl_rank {
                Some(rk) => {
                    let _ = write!(w, "{rk}");
                }
                None => w.push_str("null"),
            }
            let _ = write!(w, ",\"live_valid\":{is_live},\"garbage_tag\":");
            match garbage_tag {
                Some(gt) => w.push_escaped_str(gt),
                None => w.push_str("null"),
            }
            w.push_str(",\"fault_kind\":");
            match fk {
                Some(k) => w.push_escaped_str(k),
                None => w.push_str("null"),
            }
            w.push_str(",\"fault_label\":");
            match fl {
                Some(l) => w.push_escaped_str(l),
                None => w.push_str("null"),
            }
            w.push_str(",\"fields\":[");
            for f_idx in 0..NUM_OBJECT_FIELDS {
                if f_idx > 0 {
                    w.push_str(",");
                }
                write_labeled_ref_json(&mut w, bank, &frame, sl.field_phys_ids[f_idx]);
            }
            w.push_str("]}");
        }
    }
    w.push_str("]");

    // 8. State-derived severed edges (`frames[cur - 1]` -> `frames[cur]`)
    w.push_str(",\"severed_edges\":[");
    let mut first_sev = true;
    if let Some(ref prev) = prev_frame {
        for s_idx in 0..total_slots {
            let ps = prev.slots[s_idx];
            let cs = frame.slots[s_idx];
            if ps.occupied && cs.occupied && ps.own_phys_id == cs.own_phys_id {
                let p_prec = bank_read_phys(bank, ps.own_phys_id);
                let p_lrec = bank_read_logical(bank, p_prec.logical_id);
                let mut src_lbl = FixedText::<32>::new();
                write_object_label(&mut src_lbl, p_lrec.label_id, s_idx as u16);
                for f_idx in 0..NUM_OBJECT_FIELDS {
                    let old_pid = ps.field_phys_ids[f_idx];
                    if old_pid != 0 && cs.field_phys_ids[f_idx] != old_pid {
                        if !first_sev {
                            w.push_str(",");
                        }
                        first_sev = false;
                        let _ = write!(
                            w,
                            "{{\"src_slot\":{s_idx},\"src_epoch\":{},\"src_label\":",
                            p_prec.epoch
                        );
                        w.push_escaped_str(src_lbl.as_str());
                        let _ = write!(w, ",\"field\":{f_idx},\"old_target\":");
                        write_labeled_ref_json(&mut w, bank, &frame, old_pid);
                        let _ = write!(
                            w,
                            ",\"lost_last_gray_path\":{}}}",
                            summary.weak_status == WeakStatus::Fatal
                        );
                    }
                }
            }
        }
    }
    w.push_str("]");

    // 9. Generational view
    if let Some(gc) = frame.generational {
        let cw = gc.card_width();
        let _ = write!(
            w,
            ",\"generational_view\":{{\"nursery_slots\":{},\"card_shift\":{},\"card_width\":{cw},\"card_barrier_enabled\":{},\"minor_scavenge_deferred\":{},\"cards\":[",
            gc.nursery_slots, gc.card_shift, gc.card_barrier_enabled, frame.minor_scavenge_deferred
        );
        for ci in 0..usize::from(frame.num_cards).min(MAX_CARDS) {
            if ci > 0 {
                w.push_str(",");
            }
            let c_u16 = ci as u16;
            let start_s = gc.nursery_slots.saturating_add(c_u16.saturating_mul(cw));
            let end_s = start_s.saturating_add(cw).min(frame.total_slots);
            let cst = match frame.cards[ci] {
                CardState::Clean => "Clean",
                CardState::Dirty => "Dirty",
            };
            let missing = (summary.missing_cards_mask & (1u64 << ci)) != 0;
            let _ = write!(
                w,
                "{{\"card_index\":{ci},\"start_slot\":{start_s},\"end_slot\":{end_s},\"state\":\"{cst}\",\"missing_dirty\":{missing}}}"
            );
        }
        w.push_str("]}");
    } else {
        w.push_str(",\"generational_view\":null");
    }

    // 10. Invariants & Oracle summary
    w.push_str(",\"invariants\":{\"strong\":\"");
    w.push_str(summary.strong_status.as_str());
    w.push_str("\",\"strong_breach_edges\":[");
    for i in 0..usize::from(summary.strong_count) {
        if i > 0 {
            w.push_str(",");
        }
        write_pointer_edge_json(&mut w, om_read_strong_edge(om, i));
    }
    w.push_str("],\"weak\":\"");
    w.push_str(summary.weak_status.as_str());
    w.push_str("\",\"fatal_unguarded_edges\":[");
    for i in 0..usize::from(summary.fatal_count) {
        if i > 0 {
            w.push_str(",");
        }
        write_pointer_edge_json(&mut w, om_read_fatal_edge(om, i));
    }
    w.push_str("],\"card_coverage\":\"");
    w.push_str(summary.card_coverage_status.as_str());
    w.push_str("\",\"missing_dirty_cards\":[");
    let mut first_mc = true;
    for ci in 0..MAX_CARDS {
        if (summary.missing_cards_mask & (1u64 << ci)) != 0 {
            if !first_mc {
                w.push_str(",");
            }
            first_mc = false;
            let _ = write!(w, "{ci}");
        }
    }
    let oracle_safe = summary.bad_count == 0;
    let _ = write!(
        w,
        "],\"oracle_safe\":{oracle_safe},\"bad_reachable_refs\":["
    );
    for i in 0..usize::from(summary.bad_count) {
        if i > 0 {
            w.push_str(",");
        }
        let be = om_read_bad_edge(om, i);
        write_pointer_edge_json(
            &mut w,
            PointerEdge {
                src: be.src,
                target: be.target,
            },
        );
    }
    let has_any_fault = !oracle_safe
        || (frame.transition_flags & TFLAG_HAS_NEWLY_CLASSIFIED) != 0
        || frame.fiber_fault.is_some()
        || frame.precision_count > 0;
    let _ = write!(w, "],\"has_fault\":{has_any_fault},\"fault_banner\":");
    if projection.has_fault_badge {
        w.push_escaped_str(projection.fault_badge.as_str());
    } else {
        w.push_str("null");
    }
    w.push_str(",\"assertive_alert\":");
    if projection.has_assertive_alert {
        w.push_escaped_str(projection.assertive_alert.as_str());
    } else {
        w.push_str("null");
    }
    w.push_str("}");

    // 11. Tape window (O(1) direct frame reads!)
    let win_start = cur.saturating_sub(2);
    let win_end = (cur + 3).min(frame_count - 1);
    w.push_str(",\"tape_window\":[");
    for idx in win_start..=win_end {
        if idx > win_start {
            w.push_str(",");
        }
        let wf = bank_read_frame(bank, idx)?;
        let mut det = FixedText::<160>::new();
        let (act, tag) = format_executed_op_parts(wf.executed_op, &mut det);
        let is_alert = (wf.transition_flags
            & (TFLAG_HAS_NEWLY_CLASSIFIED
                | TFLAG_HAS_EXEC_FAULT
                | TFLAG_WEAK_FATAL
                | TFLAG_HAS_WARNING))
            != 0;
        let _ = write!(
            w,
            "{{\"step\":{idx},\"actor\":\"{act}\",\"tag\":\"{tag}\",\"detail\":"
        );
        w.push_escaped_str(det.as_str());
        let _ = write!(w, ",\"current\":{},\"alert\":{is_alert}}}", idx == cur);
    }
    w.push_str("]");

    // 12. Milestones (fast 4-byte transition_flags check per frame!)
    let mut milestones = [0u32; 9];
    let mut m_len = 1usize;
    milestones[0] = 0;
    for idx in 1..frame_count {
        if m_len >= 8 {
            break;
        }
        if let Some(fslice) = bank_frame_slice(bank, idx) {
            let tf = read_u32(fslice, FRAME_OFF_TRANSITION_FLAGS);
            if (tf & TFLAG_NOTABLE_MILESTONE) != 0 {
                milestones[m_len] = idx as u32;
                m_len += 1;
            }
        }
    }
    if milestones[m_len - 1] != total_steps && m_len < 9 {
        milestones[m_len] = total_steps;
        m_len += 1;
    }
    w.push_str(",\"milestones\":[");
    for (i, &mv) in milestones[..m_len].iter().enumerate() {
        if i > 0 {
            w.push_str(",");
        }
        let _ = write!(w, "{mv}");
    }
    w.push_str("]");

    // 13. Modeled VM cost counters
    let cnt = &frame.counters;
    let stw_per_cyc = if cnt.last_completed_cycle_stw_ops > 0 {
        cnt.last_completed_cycle_stw_ops
    } else {
        cnt.current_cycle_stw_ops
    };
    let total_mut_ops = cnt.mutator_ops[0].saturating_add(cnt.mutator_ops[1]);
    let (flt_cnt, pre_occ) = if is_cycle_end {
        (frame.floating_count, frame.cycle_end_pre_sweep_occ)
    } else {
        (0u16, 0u16)
    };
    let _ = write!(
        w,
        ",\"modeled_vm_cost\":{{\"stw_collector_ops_per_cycle\":{stw_per_cyc},\"max_contiguous_stw_ops\":{},\"stw_collector_ops\":{},\"mark_term_aborts\":{},\"ttsp_last_fiber_mutator_ops\":{},\"max_ttsp_mutator_ops\":{},\"poll_safepoint_ops\":{},\"total_mutator_ops\":{total_mut_ops},\"parked_steps_m0\":{},\"active_steps_m0\":{},\"parked_steps_m1\":{},\"active_steps_m1\":{},\"tricolor_barrier_checks\":{},\"tricolor_barrier_shades\":{},\"mutator_heap_global_stores\":{},\"card_barrier_writes\":{},\"cards_dirtied_transitions\":{},\"mutator_oldgen_field_stores\":{},\"old_slots_scanned_in_dirty_cards\":{},\"dirty_card_slots_with_young_ref\":{},\"total_old_gen_slots\":{},\"minor_scavenges\":{},\"last_scavenge_promoted_count\":{},\"floating_garbage_count\":{flt_cnt},\"pre_sweep_occupied_count\":{pre_occ}}}",
        cnt.max_contiguous_stw_ops,
        cnt.stw_collector_ops,
        cnt.mark_term_aborts,
        cnt.ttsp_last_fiber_mutator_ops,
        cnt.max_ttsp_mutator_ops,
        cnt.poll_safepoint_ops,
        cnt.parked_steps[0],
        cnt.active_steps[0],
        cnt.parked_steps[1],
        cnt.active_steps[1],
        cnt.tricolor_barrier_checks,
        cnt.tricolor_barrier_shades,
        cnt.mutator_heap_global_stores,
        cnt.card_barrier_writes,
        cnt.cards_dirtied_transitions,
        cnt.mutator_oldgen_field_stores,
        cnt.old_slots_scanned_in_dirty_cards,
        cnt.dirty_card_slots_with_young_ref,
        cnt.total_old_gen_slots,
        cnt.minor_scavenges,
        cnt.last_scavenge_promoted_count,
    );

    // 14. Cached default counterfactual badges from Bank Page 121 (zero simulation on scrub!)
    w.push_str(",\"counterfactual_badges\":[");
    if frame.generational.is_none() {
        let alt_cnt = usize::from(read_u8(bank, BHDR_OFF_BADGE_ALT_COUNT)).min(MAX_BADGE_ALTS);
        // Deduplicate by (alloc_seq, summary_hash, div_hash) matching `encode_counterfactual_badges`!
        let mut seen = [(0u32, 0u64, 0u64); MAX_BADGE_ALTS * MAX_DELTAS_PER_ALT];
        let mut seen_n = 0usize;
        let mut first_b = true;
        for ai in 0..alt_cnt {
            let Some(alt_sum) = bank_read_cached_alt_summary(bank, ai) else {
                continue;
            };
            let alt_name = alt_sum.alt_policy.barrier.as_str();
            let mut div_txt = FixedText::<64>::new();
            let has_div = match alt_sum.first_divergence {
                Some(FirstDivergence::MutatorFaultHalt { fiber, op_idx }) => {
                    let _ = write!(div_txt, "MutatorFaultHalt at M{fiber}#{op_idx}");
                    true
                }
                Some(FirstDivergence::OutOfMemoryHalt { fiber, op_idx }) => {
                    let _ = write!(div_txt, "OutOfMemoryHalt at M{fiber}#{op_idx}");
                    true
                }
                Some(FirstDivergence::ParkStateMismatch { fiber, op_idx }) => {
                    let _ = write!(div_txt, "ParkStateMismatch at M{fiber}#{op_idx}");
                    true
                }
                None => false,
            };
            let div_h = if has_div {
                fnv64(div_txt.as_str().as_bytes())
            } else {
                0
            };

            for di in 0..usize::from(alt_sum.delta_count).min(MAX_DELTAS_PER_ALT) {
                let Some(od) = bank_read_cached_delta(bank, ai, di) else {
                    continue;
                };
                let mut sum_txt = FixedText::<96>::new();
                match od.shade_cause {
                    Some(ShadeCause::DijkstraHalf { fiber, op_idx, .. }) => {
                        let _ = write!(sum_txt, "saved by Dijkstra half at M{fiber}#{op_idx}");
                    }
                    Some(ShadeCause::YuasaHalf { fiber, op_idx, .. }) => {
                        let _ = write!(sum_txt, "saved by Yuasa half at M{fiber}#{op_idx}");
                    }
                    Some(ShadeCause::RootScan { .. }) => {
                        let _ = write!(sum_txt, "saved by {alt_name} terminal root scan");
                    }
                    Some(ShadeCause::GraphTraverse { .. }) => {
                        let _ = write!(sum_txt, "saved by {alt_name} traversal");
                    }
                    None => {
                        let _ = write!(sum_txt, "changed under {alt_name}");
                    }
                }
                let key = (od.alloc_seq, fnv64(sum_txt.as_str().as_bytes()), div_h);
                if seen[..seen_n].contains(&key) {
                    continue;
                }
                if seen_n < seen.len() {
                    seen[seen_n] = key;
                    seen_n += 1;
                }
                if !first_b {
                    w.push_str(",");
                }
                first_b = false;
                let out_s = match od.outcome {
                    DeltaOutcome::SavedInAlt => "SavedInAlt",
                    DeltaOutcome::LostInAlt => "LostInAlt",
                };
                let _ = write!(
                    w,
                    "{{\"alt_barrier\":\"{alt_name}\",\"alloc_seq\":{},\"outcome\":\"{out_s}\",\"text\":",
                    od.alloc_seq
                );
                w.push_escaped_str(sum_txt.as_str());
                w.push_str(",\"first_divergence\":");
                if has_div {
                    w.push_escaped_str(div_txt.as_str());
                } else {
                    w.push_str("null");
                }
                w.push_str("}");
            }
        }
    }
    w.push_str("]}}");
    hw.record_views_export(w.total_bytes());
    hw.record_resp(w.written());
    Ok(w.written())
}

/// Renders a `CounterfactualDiff` JSON response directly into `out`.
pub fn render_counterfactual_diff_response_json(
    handle_id: u32,
    summary: &CachedAltSummary,
    deltas: &[ObjectSurvivalDelta],
    out: &mut [u8],
    hw: &mut SpanHighWater,
) -> usize {
    let mut w = WindowWriter::new(out, 0);
    let hex_bytes = blake3_digest_to_hex_bytes(&summary.alt_final_digest);
    let hex_str = core::str::from_utf8(&hex_bytes).unwrap_or("");
    let _ = write!(
        w,
        "{{\"ok\":true,\"session_id\":{handle_id},\"data\":{{\"alt_final_digest_hex\":\"{hex_str}\",\"alt_safety_fault_count\":{},\"alt_precision_fault_count\":{},\"object_deltas\":[",
        summary.alt_safety_fault_count, summary.alt_precision_fault_count
    );
    for (i, od) in deltas.iter().enumerate() {
        if i > 0 {
            w.push_str(",");
        }
        let out_s = match od.outcome {
            DeltaOutcome::SavedInAlt => "SavedInAlt",
            DeltaOutcome::LostInAlt => "LostInAlt",
        };
        let _ = write!(
            w,
            "{{\"alloc_seq\":{},\"outcome\":\"{out_s}\"",
            od.alloc_seq
        );
        if let Some(c) = od.shade_cause {
            match c {
                ShadeCause::DijkstraHalf {
                    fiber,
                    op_idx,
                    step,
                } => {
                    let _ = write!(
                        w,
                        ",\"cause\":\"DijkstraHalf\",\"fiber\":{fiber},\"op_idx\":{op_idx},\"step\":{step}"
                    );
                }
                ShadeCause::YuasaHalf {
                    fiber,
                    op_idx,
                    step,
                } => {
                    let _ = write!(
                        w,
                        ",\"cause\":\"YuasaHalf\",\"fiber\":{fiber},\"op_idx\":{op_idx},\"step\":{step}"
                    );
                }
                ShadeCause::RootScan { step } => {
                    let _ = write!(w, ",\"cause\":\"RootScan\",\"step\":{step}");
                }
                ShadeCause::GraphTraverse {
                    parent_alloc_seq,
                    step,
                } => {
                    let _ = write!(
                        w,
                        ",\"cause\":\"GraphTraverse\",\"parent_alloc_seq\":{parent_alloc_seq},\"step\":{step}"
                    );
                }
            }
        }
        w.push_str("}");
    }
    w.push_str("],\"first_divergence\":");
    match summary.first_divergence {
        None => w.push_str("null"),
        Some(FirstDivergence::MutatorFaultHalt { fiber, op_idx }) => {
            let _ = write!(
                w,
                "{{\"kind\":\"MutatorFaultHalt\",\"fiber\":{fiber},\"op_idx\":{op_idx}}}"
            );
        }
        Some(FirstDivergence::OutOfMemoryHalt { fiber, op_idx }) => {
            let _ = write!(
                w,
                "{{\"kind\":\"OutOfMemoryHalt\",\"fiber\":{fiber},\"op_idx\":{op_idx}}}"
            );
        }
        Some(FirstDivergence::ParkStateMismatch { fiber, op_idx }) => {
            let _ = write!(
                w,
                "{{\"kind\":\"ParkStateMismatch\",\"fiber\":{fiber},\"op_idx\":{op_idx}}}"
            );
        }
    }
    w.push_str("}}");
    hw.record_resp(w.written());
    w.written()
}

/// Streams the exact BFS witness path for bad edge `bad_edge_idx` at `cursor`.
pub fn render_witness_path_response_json(
    handle_id: u32,
    bank: &[u8],
    cursor: usize,
    bad_edge_idx: usize,
    om: &mut [u8],
    out: &mut [u8],
    hw: &mut SpanHighWater,
) -> Result<usize, FixedError> {
    let frame_count = bank_frame_count(bank);
    if cursor >= frame_count {
        return Err(FixedError::bounds(
            "witness step_index exceeds published frame_count",
        ));
    }
    let frame = bank_read_frame(bank, cursor)?;
    let summary = eval_oracle_and_monitor_from_frame(
        &frame,
        |pid| bank_read_phys(bank, pid).obj_ref(),
        om,
        hw,
    );
    if bad_edge_idx >= usize::from(summary.bad_count) {
        return Err(FixedError::bounds("bad_edge_idx out of range"));
    }
    let bad = om_read_bad_edge(om, bad_edge_idx);
    let mut path_buf = [EdgeSrc::Global(0); 65];
    let path_len = om_reconstruct_witness_path(om, bad_edge_idx, &mut path_buf);

    let mut w = WindowWriter::new(out, 0);
    let _ = write!(
        w,
        "{{\"ok\":true,\"session_id\":{handle_id},\"data\":{{\"target\":{{\"slot\":{},\"epoch\":{}}},\"bad_edge_src\":",
        bad.target.slot, bad.target.epoch
    );
    write_edge_src_json(&mut w, bad.src);
    w.push_str(",\"witness_path\":[");
    for (i, &edge) in path_buf[..path_len].iter().enumerate() {
        if i > 0 {
            w.push_str(",");
        }
        write_edge_src_json(&mut w, edge);
    }
    w.push_str("]}}");
    hw.record_resp(w.written());
    Ok(w.written())
}

fn write_vm_fault_short(out: &mut impl Write, vf: VmFault) {
    match vf {
        VmFault::UseAfterFree(r) => {
            let _ = write!(out, "UseAfterFree({}, ep {})", r.slot, r.epoch);
        }
        VmFault::OutOfMemory => {
            let _ = out.write_str("OutOfMemory");
        }
        VmFault::OldGenPromotionExhausted { needed, available } => {
            let _ = write!(out, "OldGenPromotionExhausted({needed}>{available})");
        }
        VmFault::InvalidRegisterRef { fiber, reg } => {
            let _ = write!(out, "InvalidRegisterRef(M{fiber}.r{reg})");
        }
    }
}

fn fnv64(bytes: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}
