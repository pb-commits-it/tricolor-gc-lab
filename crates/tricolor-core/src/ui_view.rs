use std::collections::BTreeMap;

use crate::arena::{
    AllocMarkColor, CardState, EdgeSrc, ObjRef, SlotState, TriColor, MAX_FIBERS_CAPACITY,
    NUM_FIBER_REGS, NUM_GLOBALS,
};
use crate::classifier::ClassifiedFault;
use crate::counterfactual::{
    compare_counterfactual, CounterfactualDiff, DeltaOutcome, FirstDivergence,
};
use crate::json::{parse_strict_json, serialize_json, JsonValue};
use crate::monitor::{PointerEdge, PrecisionFault, StrongStatus, WeakStatus};
use crate::policy::{CellSoundness, CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::presets::PresetId;
use crate::replay::{decode_mutator_op_public, encode_obj_ref_json, encode_policy_json, SimError};
use crate::step_projection::{
    project_step, slot_fault_kind_and_label, CycleEndProjection, ProjectedSafetyFault,
    SafetyFaultCause, StepProjection, StepProjectionInput, WeakTransitionCause,
};
use crate::vm::{
    CollectorOp, CollectorPhase, ExecutedOp, FiberScanState, FiberState, LegalMutatorOp, RootColor,
    SafepointReason, SafepointTarget, ShadeCause, StepSnapshot, Vm, VmFault,
};

#[derive(Clone, Debug)]
pub struct CompactFiberFrame {
    pub pc: u32,
    pub prog_len: u32,
    pub pending_parked_retry: bool,
    pub state: FiberState,
    pub barrier_scan_state: FiberScanState,
    pub root_color: RootColor,
    pub wait_ops: u32,
    pub regs: [Option<ObjRef>; NUM_FIBER_REGS],
}

/// Compact per-step frame stored inside Rust/WASM linear memory (`~2.4 KiB` for 64 slots),
/// avoiding O(steps^2) audit-log/program cloning while enabling O(1) scrubbing.
#[derive(Clone, Debug)]
pub struct CompactStepFrame {
    pub globals: [Option<ObjRef>; NUM_GLOBALS],
    pub global_root_color: RootColor,
    pub safepoint_requested: Option<SafepointTarget>,
    pub halted_scavenge: bool,
    pub active_fibers: u8,
    pub fibers: [CompactFiberFrame; MAX_FIBERS_CAPACITY],
    pub slots: Vec<SlotState>,
    pub cards: Vec<CardState>,
    pub mark_worklist: Vec<ObjRef>,
}

impl CompactStepFrame {
    pub fn from_vm(vm: &Vm) -> Self {
        let make_fiber = |idx: usize| -> CompactFiberFrame {
            let f = &vm.fibers()[idx];
            CompactFiberFrame {
                pc: f.pc,
                prog_len: f.effective_len() as u32,
                pending_parked_retry: f.pending_parked_retry,
                state: f.state,
                barrier_scan_state: f.barrier_scan_state,
                root_color: f.root_color,
                wait_ops: f.wait_ops_since_request,
                regs: f.regs,
            }
        };
        Self {
            globals: *vm.globals(),
            global_root_color: vm.global_root_color(),
            safepoint_requested: vm.safepoint_requested(),
            halted_scavenge: vm.halted_scavenge(),
            active_fibers: vm.active_fibers(),
            fibers: [make_fiber(0), make_fiber(1)],
            slots: vm.arena().slots().to_vec(),
            cards: vm.arena().cards().to_vec(),
            mark_worklist: vm.mark_worklist().iter().copied().collect(),
        }
    }
}

pub fn object_display_label(label_id: u16, slot: u16) -> String {
    match label_id {
        0 => "A".to_string(),
        1 => "B".to_string(),
        2 => "C".to_string(),
        3 => "D".to_string(),
        4 => "E".to_string(),
        7 => "S0".to_string(),
        8 => "S2".to_string(),
        9 => "N".to_string(),
        10 => "OldA".to_string(),
        11 => "OldB".to_string(),
        12 => "OldC".to_string(),
        13 => "OldD".to_string(),
        14 => "OldE".to_string(),
        20 => "Y0".to_string(),
        21 => "Y1".to_string(),
        24 => "YoungX".to_string(),
        25 => "NepY".to_string(),
        26 => "SurvZ".to_string(),
        other => format!("O{other}_s{slot}"),
    }
}

fn reason_str(r: SafepointReason) -> &'static str {
    match r {
        SafepointReason::MarkStart => "MarkStart",
        SafepointReason::FiberScan => "FiberScan",
        SafepointReason::MarkTerm => "MarkTerm",
        SafepointReason::MinorScavenge => "MinorScavenge",
    }
}

fn phase_str(p: CollectorPhase) -> (&'static str, Option<u16>) {
    match p {
        CollectorPhase::Idle => ("Idle", None),
        CollectorPhase::WaitingForMarkStart => ("WaitingForMarkStart", None),
        CollectorPhase::MarkStartStw => ("MarkStartStw", None),
        CollectorPhase::Marking => ("Marking", None),
        CollectorPhase::WaitingForMarkTerm => ("WaitingForMarkTerm", None),
        CollectorPhase::MarkTermStw => ("MarkTermStw", None),
        CollectorPhase::Sweep { cursor } => ("Sweep", Some(cursor)),
        CollectorPhase::WaitingForMinorScavenge => ("WaitingForMinorScavenge", None),
        CollectorPhase::MinorScavengeStw => ("MinorScavengeStw", None),
    }
}

fn format_op_detail(executed_op: ExecutedOp) -> (&'static str, String, String) {
    match executed_op {
        ExecutedOp::Initial => ("Initial", "Initial heap state".into(), "t = 0".into()),
        ExecutedOp::Mutator {
            fiber,
            op_idx,
            op,
            parked_without_advancing,
        } => {
            let actor = if fiber == 0 { "M0" } else { "M1" };
            let detail = match op {
                LegalMutatorOp::Alloc {
                    dst_reg, label_id, ..
                } => {
                    if parked_without_advancing {
                        format!("{actor}#{op_idx} Alloc -> parked before alloc")
                    } else {
                        format!(
                            "{actor}#{op_idx} Alloc(r{dst_reg}, {})",
                            object_display_label(label_id, 0)
                        )
                    }
                }
                LegalMutatorOp::LoadGlobal {
                    dst_reg,
                    global_idx,
                    ..
                } => format!("{actor}#{op_idx} r{dst_reg} := G{global_idx}"),
                LegalMutatorOp::StoreGlobal {
                    global_idx,
                    src_reg,
                    ..
                } => match src_reg {
                    Some(r) => format!("{actor}#{op_idx} G{global_idx} := r{r}"),
                    None => format!("{actor}#{op_idx} G{global_idx} := null"),
                },
                LegalMutatorOp::LoadField {
                    dst_reg,
                    obj_reg,
                    field_idx,
                    ..
                } => format!("{actor}#{op_idx} r{dst_reg} := r{obj_reg}.f{field_idx}"),
                LegalMutatorOp::StoreField {
                    obj_reg,
                    field_idx,
                    val_reg,
                    ..
                } => match val_reg {
                    Some(vr) => format!("{actor}#{op_idx} r{obj_reg}.f{field_idx} := r{vr}"),
                    None => format!("{actor}#{op_idx} r{obj_reg}.f{field_idx} := null"),
                },
                LegalMutatorOp::ClearReg { dst_reg, .. } => {
                    format!("{actor}#{op_idx} r{dst_reg} := null")
                }
                LegalMutatorOp::ComputeStep { .. } => {
                    format!("{actor}#{op_idx} ComputeStep")
                }
                LegalMutatorOp::PollSafepoint { .. } => {
                    format!("{actor}#{op_idx} PollSafepoint")
                }
            };
            (
                if fiber == 0 { "M0" } else { "M1" },
                op.short_tag().into(),
                detail,
            )
        }
        ExecutedOp::Collector(cop) => {
            let detail = match cop {
                CollectorOp::RequestSafepoint(SafepointTarget::AllFibers(r)) => {
                    format!("RequestSafepoint(AllFibers({}))", reason_str(r))
                }
                CollectorOp::RequestSafepoint(SafepointTarget::Fiber(f)) => {
                    format!("RequestSafepoint(Fiber(M{f}))")
                }
                CollectorOp::ScanGlobalsStw => "ScanGlobalsStw (STW)".into(),
                CollectorOp::ScanAllStacksStw => "ScanAllStacksStw (STW)".into(),
                CollectorOp::ScanFiber { fiber } => format!("ScanFiber(M{fiber})"),
                CollectorOp::PopMarkGray { popped } => {
                    format!("PopMarkGray(slot {}, ep {})", popped.slot, popped.epoch)
                }
                CollectorOp::RescanFiberStw { fiber } => format!("RescanFiberStw(M{fiber})"),
                CollectorOp::MarkTermDrainPop { popped } => {
                    format!("MarkTermDrainPop(slot {}, ep {})", popped.slot, popped.epoch)
                }
                CollectorOp::MarkTermAbortStw => "MarkTermAbortStw -> return to Marking".into(),
                CollectorOp::MarkTermFinishStw => "MarkTermFinishStw -> enter Sweep".into(),
                CollectorOp::SweepSlot { slot } => format!("SweepSlot({slot})"),
                CollectorOp::MinorScavenge {
                    promoted_count,
                    slots_scanned,
                } => format!(
                    "MinorScavenge (STW: promoted {promoted_count}, scanned {slots_scanned} old slots)"
                ),
            };
            ("C", cop.short_tag().into(), detail)
        }
    }
}

fn cause_for_classified_fault(
    cf: &ClassifiedFault,
    steps: &[StepSnapshot],
    cursor: usize,
) -> SafetyFaultCause {
    match *cf {
        ClassifiedFault::SweptLiveObject { freed_at_step, .. } => {
            if let Some(s) = steps.get(freed_at_step as usize) {
                match s.executed_op {
                    ExecutedOp::Collector(CollectorOp::MinorScavenge { .. }) => {
                        SafetyFaultCause::NurseryReclaim
                    }
                    ExecutedOp::Collector(CollectorOp::SweepSlot { .. }) => {
                        SafetyFaultCause::MajorSweep
                    }
                    _ => SafetyFaultCause::UnknownReclaim,
                }
            } else {
                match steps[cursor].executed_op {
                    ExecutedOp::Collector(CollectorOp::MinorScavenge { .. }) => {
                        SafetyFaultCause::NurseryReclaim
                    }
                    ExecutedOp::Collector(CollectorOp::SweepSlot { .. }) => {
                        SafetyFaultCause::MajorSweep
                    }
                    _ => SafetyFaultCause::UnknownReclaim,
                }
            }
        }
        ClassifiedFault::StaleUnforwardedRef { promoted_to, .. } => {
            SafetyFaultCause::StaleUnforwarded { promoted_to }
        }
        ClassifiedFault::UntrackedInvalidReference { .. } => SafetyFaultCause::UntrackedInvalid,
    }
}

fn infer_cause_for_bad_target(
    target: ObjRef,
    steps: &[StepSnapshot],
    cursor: usize,
) -> SafetyFaultCause {
    for step_idx in (0..=cursor).rev() {
        for cf in &steps[step_idx].newly_classified_faults {
            if cf.target_identity() == target {
                return cause_for_classified_fault(cf, steps, step_idx);
            }
        }
    }
    SafetyFaultCause::UntrackedInvalid
}

fn detect_weak_transition_cause(
    snap: &StepSnapshot,
    frame: &CompactStepFrame,
    prev_frame: Option<&CompactStepFrame>,
) -> Option<WeakTransitionCause> {
    if snap.invariants.weak_status != WeakStatus::Fatal {
        return None;
    }
    let first_fatal = *snap.invariants.fatal_unguarded_edges.first()?;
    let target_label_id = match frame.slots.get(usize::from(first_fatal.target.slot)) {
        Some(SlotState::Occupied {
            epoch, label_id, ..
        }) if *epoch == first_fatal.target.epoch => *label_id,
        _ => 0,
    };

    if let Some(prev) = prev_frame {
        // Check cleared heap link first (`F1 t10`, etc.)
        for (s_idx, (p_st, c_st)) in prev.slots.iter().zip(frame.slots.iter()).enumerate() {
            if let (
                SlotState::Occupied {
                    epoch: p_ep,
                    label_id: p_lbl,
                    fields: p_fields,
                    ..
                },
                SlotState::Occupied {
                    epoch: c_ep,
                    fields: c_fields,
                    ..
                },
            ) = (*p_st, *c_st)
            {
                if p_ep == c_ep {
                    for f_idx in 0..crate::arena::NUM_OBJECT_FIELDS {
                        if let Some(old_t) = p_fields[f_idx] {
                            if c_fields[f_idx] != Some(old_t)
                                && snap
                                    .invariants
                                    .fatal_unguarded_edges
                                    .iter()
                                    .any(|e| e.target == old_t)
                            {
                                let t_lbl = match frame.slots.get(usize::from(old_t.slot)) {
                                    Some(SlotState::Occupied {
                                        epoch, label_id, ..
                                    }) if *epoch == old_t.epoch => *label_id,
                                    _ => target_label_id,
                                };
                                return Some(WeakTransitionCause::ClearedHeapLink {
                                    src_slot: s_idx as u16,
                                    src_label_id: p_lbl,
                                    field: f_idx as u8,
                                    target: old_t,
                                    target_label_id: t_lbl,
                                });
                            }
                        }
                    }
                }
            }
        }

        // Check cleared GrayRoot fiber register or global (`F3b/c t8`)
        for f_idx in 0..usize::from(frame.active_fibers) {
            if prev.fibers[f_idx].root_color == RootColor::GrayRoot {
                for r_idx in 0..NUM_FIBER_REGS {
                    if let Some(old_t) = prev.fibers[f_idx].regs[r_idx] {
                        if frame.fibers[f_idx].regs[r_idx] != Some(old_t)
                            && snap
                                .invariants
                                .fatal_unguarded_edges
                                .iter()
                                .any(|e| e.target == old_t)
                        {
                            let t_lbl = match frame.slots.get(usize::from(old_t.slot)) {
                                Some(SlotState::Occupied {
                                    epoch, label_id, ..
                                }) if *epoch == old_t.epoch => *label_id,
                                _ => target_label_id,
                            };
                            return Some(WeakTransitionCause::ClearedGrayRoot {
                                root_src: EdgeSrc::FiberReg {
                                    fiber: f_idx as u8,
                                    reg: r_idx as u8,
                                },
                                target: old_t,
                                target_label_id: t_lbl,
                            });
                        }
                    }
                }
            }
        }
        if prev.global_root_color == RootColor::GrayRoot {
            for g_idx in 0..NUM_GLOBALS {
                if let Some(old_t) = prev.globals[g_idx] {
                    if frame.globals[g_idx] != Some(old_t)
                        && snap
                            .invariants
                            .fatal_unguarded_edges
                            .iter()
                            .any(|e| e.target == old_t)
                    {
                        let t_lbl = match frame.slots.get(usize::from(old_t.slot)) {
                            Some(SlotState::Occupied {
                                epoch, label_id, ..
                            }) if *epoch == old_t.epoch => *label_id,
                            _ => target_label_id,
                        };
                        return Some(WeakTransitionCause::ClearedGrayRoot {
                            root_src: EdgeSrc::Global(g_idx as u8),
                            target: old_t,
                            target_label_id: t_lbl,
                        });
                    }
                }
            }
        }
    }

    // Check White object allocated into or held by an already-scanned (`BlackRoot`) register (`F12 t7/t8`)
    if let EdgeSrc::FiberReg { fiber, reg } = first_fatal.src {
        if matches!(
            snap.executed_op,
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

pub fn build_step_projection(
    policy: CollectorPolicy,
    steps: &[StepSnapshot],
    frames: &[CompactStepFrame],
    cursor: usize,
) -> StepProjection {
    let snap = &steps[cursor];
    let frame = &frames[cursor];
    let prev_frame = if cursor > 0 {
        Some(&frames[cursor - 1])
    } else {
        None
    };

    let mut newly: Vec<ProjectedSafetyFault> = snap
        .newly_classified_faults
        .iter()
        .enumerate()
        .filter(|(_, cf)| {
            if cursor != 1 {
                return true;
            }
            let t = match **cf {
                ClassifiedFault::SweptLiveObject { target, .. }
                | ClassifiedFault::UntrackedInvalidReference { target, .. } => target,
                ClassifiedFault::StaleUnforwardedRef { old_target, .. } => old_target,
            };
            !steps[0]
                .oracle
                .bad_reachable_refs
                .iter()
                .any(|b| b.target == t)
        })
        .map(|(ord, cf)| {
            let (target, alloc_seq, freed_at_step, bad_edge_src) = match *cf {
                ClassifiedFault::SweptLiveObject {
                    target,
                    alloc_seq,
                    freed_at_step,
                    bad_edge_src,
                    ..
                } => (target, Some(alloc_seq), Some(freed_at_step), bad_edge_src),
                ClassifiedFault::StaleUnforwardedRef {
                    bad_edge_src,
                    old_target,
                    alloc_seq,
                    promoted_at_step,
                    ..
                } => (
                    old_target,
                    Some(alloc_seq),
                    Some(promoted_at_step),
                    bad_edge_src,
                ),
                ClassifiedFault::UntrackedInvalidReference {
                    bad_edge_src,
                    target,
                    ..
                } => (target, None, None, bad_edge_src),
            };
            ProjectedSafetyFault {
                target,
                alloc_seq,
                freed_at_step,
                bad_edge_src,
                cause: cause_for_classified_fault(cf, steps, cursor),
                ordinal: ord as u16,
            }
        })
        .collect();
    newly.sort_by_key(|f| (f.ordinal, f.bad_edge_src));

    let first_persistent_bad_target = snap.oracle.bad_reachable_refs.first().map(|b| {
        (
            b.target,
            infer_cause_for_bad_target(b.target, steps, cursor),
        )
    });
    let prec_slice: &[PrecisionFault] = snap
        .cycle_end
        .as_ref()
        .map_or(&[], |c| c.precision_faults.as_slice());
    let cycle_end_tuple = snap.cycle_end.as_ref().map(|c| {
        let mut cyc_safety = 0u32;
        for s in (1..=cursor).rev() {
            if s < cursor && steps[s].cycle_end.is_some() {
                break;
            }
            cyc_safety = cyc_safety.saturating_add(steps[s].newly_classified_faults.len() as u32);
        }
        CycleEndProjection {
            cycle: c.cycle,
            retained_count: c.retained.len() as u16,
            floating_count: c.floating_garbage.len() as u16,
            safety_fault_count: cyc_safety,
            precision_fault_count: c.precision_faults.len() as u32,
        }
    });
    let weak_cause = detect_weak_transition_cause(snap, frame, prev_frame);

    let inp = StepProjectionInput {
        step_index: snap.step_index,
        policy,
        executed_op: snap.executed_op,
        phase: snap.phase,
        fiber_fault: snap.fiber_fault,
        newly_classified: &newly,
        persistent_bad_ref_count: snap.oracle.bad_reachable_refs.len() as u16,
        first_persistent_bad_target,
        precision_faults: prec_slice,
        warning: snap.warnings.first().copied(),
        card_coverage: snap.invariants.card_coverage_status,
        missing_dirty_cards: &snap.invariants.missing_dirty_cards,
        strong_status: snap.invariants.strong_status,
        weak_status: snap.invariants.weak_status,
        weak_cause,
        cycle_end: cycle_end_tuple,
    };
    project_step(&inp)
}

pub fn compute_why_line(snap: &StepSnapshot, policy: CollectorPolicy) -> String {
    let newly: Vec<ProjectedSafetyFault> = snap
        .newly_classified_faults
        .iter()
        .enumerate()
        .map(|(ord, cf)| {
            let cause = match *cf {
                ClassifiedFault::SweptLiveObject { .. } => match snap.executed_op {
                    ExecutedOp::Collector(CollectorOp::MinorScavenge { .. }) => {
                        SafetyFaultCause::NurseryReclaim
                    }
                    ExecutedOp::Collector(CollectorOp::SweepSlot { .. }) => {
                        SafetyFaultCause::MajorSweep
                    }
                    _ => SafetyFaultCause::UnknownReclaim,
                },
                ClassifiedFault::StaleUnforwardedRef { promoted_to, .. } => {
                    SafetyFaultCause::StaleUnforwarded { promoted_to }
                }
                ClassifiedFault::UntrackedInvalidReference { .. } => {
                    SafetyFaultCause::UntrackedInvalid
                }
            };
            let (target, alloc_seq, freed_at_step, bad_edge_src) = match *cf {
                ClassifiedFault::SweptLiveObject {
                    target,
                    alloc_seq,
                    freed_at_step,
                    bad_edge_src,
                    ..
                } => (target, Some(alloc_seq), Some(freed_at_step), bad_edge_src),
                ClassifiedFault::StaleUnforwardedRef {
                    bad_edge_src,
                    old_target,
                    alloc_seq,
                    promoted_at_step,
                    ..
                } => (
                    old_target,
                    Some(alloc_seq),
                    Some(promoted_at_step),
                    bad_edge_src,
                ),
                ClassifiedFault::UntrackedInvalidReference {
                    bad_edge_src,
                    target,
                    ..
                } => (target, None, None, bad_edge_src),
            };
            ProjectedSafetyFault {
                target,
                alloc_seq,
                freed_at_step,
                bad_edge_src,
                cause,
                ordinal: ord as u16,
            }
        })
        .collect();
    let prec_slice: &[PrecisionFault] = snap
        .cycle_end
        .as_ref()
        .map_or(&[], |c| c.precision_faults.as_slice());
    let cycle_end_tuple = snap.cycle_end.as_ref().map(|c| CycleEndProjection {
        cycle: c.cycle,
        retained_count: c.retained.len() as u16,
        floating_count: c.floating_garbage.len() as u16,
        safety_fault_count: snap.newly_classified_faults.len() as u32,
        precision_fault_count: c.precision_faults.len() as u32,
    });
    let inp = StepProjectionInput {
        step_index: snap.step_index,
        policy,
        executed_op: snap.executed_op,
        phase: snap.phase,
        fiber_fault: snap.fiber_fault,
        newly_classified: &newly,
        persistent_bad_ref_count: snap.oracle.bad_reachable_refs.len() as u16,
        first_persistent_bad_target: snap
            .oracle
            .bad_reachable_refs
            .first()
            .map(|b| (b.target, SafetyFaultCause::UntrackedInvalid)),
        precision_faults: prec_slice,
        warning: snap.warnings.first().copied(),
        card_coverage: snap.invariants.card_coverage_status,
        missing_dirty_cards: &snap.invariants.missing_dirty_cards,
        strong_status: snap.invariants.strong_status,
        weak_status: snap.invariants.weak_status,
        weak_cause: None,
        cycle_end: cycle_end_tuple,
    };
    project_step(&inp).headline.as_str().to_string()
}

fn encode_edge_json(e: PointerEdge) -> JsonValue {
    let mut m = BTreeMap::new();
    let mut src_m = BTreeMap::new();
    match e.src {
        EdgeSrc::Global(idx) => {
            src_m.insert("kind".into(), JsonValue::Str("Global".into()));
            src_m.insert("index".into(), JsonValue::Int(i64::from(idx)));
        }
        EdgeSrc::FiberReg { fiber, reg } => {
            src_m.insert("kind".into(), JsonValue::Str("FiberReg".into()));
            src_m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
            src_m.insert("reg".into(), JsonValue::Int(i64::from(reg)));
        }
        EdgeSrc::HeapField { obj, field } => {
            src_m.insert("kind".into(), JsonValue::Str("HeapField".into()));
            src_m.insert("obj".into(), encode_obj_ref_json(obj));
            src_m.insert("field".into(), JsonValue::Int(i64::from(field)));
        }
    }
    m.insert("src".into(), JsonValue::Object(src_m));
    m.insert("target".into(), encode_obj_ref_json(e.target));
    JsonValue::Object(m)
}

pub fn cells_catalog_json() -> String {
    let mut arr = Vec::with_capacity(40);
    for cell in CollectorPolicy::all_40_cells() {
        let mut m = BTreeMap::new();
        m.insert(
            "barrier".into(),
            JsonValue::Str(cell.barrier.as_str().into()),
        );
        m.insert(
            "root_scan".into(),
            JsonValue::Str(cell.root_scan.as_str().into()),
        );
        m.insert(
            "rescan".into(),
            JsonValue::Bool(cell.mark_term_rescan_stacks),
        );
        let ac = match cell.alloc_color_during_mark {
            AllocMarkColor::White => "White",
            AllocMarkColor::Black => "Black",
        };
        m.insert("alloc_color_during_mark".into(), JsonValue::Str(ac.into()));
        match cell.classify() {
            CellSoundness::Sound => {
                m.insert("sound".into(), JsonValue::Bool(true));
                m.insert("witness".into(), JsonValue::Null);
                m.insert("label".into(), JsonValue::Str("SOUND".into()));
            }
            CellSoundness::Unsound { witness } => {
                m.insert("sound".into(), JsonValue::Bool(false));
                m.insert("witness".into(), JsonValue::Str(witness.as_str().into()));
                m.insert(
                    "label".into(),
                    JsonValue::Str(format!("UNSOUND — witness {}", witness.as_str())),
                );
            }
        }
        arr.push(JsonValue::Object(m));
    }
    serialize_json(&JsonValue::Array(arr))
}

pub fn parse_legal_edit_json(
    raw_json: &str,
    active_fibers: u8,
) -> Result<LegalMutatorOp, SimError> {
    let val = parse_strict_json(raw_json)?;
    Ok(decode_mutator_op_public(&val, active_fibers)?)
}

pub fn encode_counterfactual_badges(diffs: &[CounterfactualDiff]) -> JsonValue {
    let mut badges = Vec::new();
    let mut seen_keys: Vec<(u32, String, Option<String>)> = Vec::new();
    for diff in diffs {
        let alt_name = diff.alt_policy.barrier.as_str();
        for od in &diff.object_deltas {
            let mut bm = BTreeMap::new();
            bm.insert("alt_barrier".into(), JsonValue::Str(alt_name.into()));
            bm.insert("alloc_seq".into(), JsonValue::Int(i64::from(od.alloc_seq)));
            bm.insert(
                "outcome".into(),
                JsonValue::Str(
                    match od.outcome {
                        DeltaOutcome::SavedInAlt => "SavedInAlt",
                        DeltaOutcome::LostInAlt => "LostInAlt",
                    }
                    .into(),
                ),
            );
            let summary = match od.shade_cause {
                Some(ShadeCause::DijkstraHalf { fiber, op_idx, .. }) => {
                    format!("saved by Dijkstra half at M{fiber}#{op_idx}")
                }
                Some(ShadeCause::YuasaHalf { fiber, op_idx, .. }) => {
                    format!("saved by Yuasa half at M{fiber}#{op_idx}")
                }
                Some(ShadeCause::RootScan { .. }) => {
                    format!("saved by {alt_name} terminal root scan")
                }
                Some(ShadeCause::GraphTraverse { .. }) => {
                    format!("saved by {alt_name} traversal")
                }
                None => format!("changed under {alt_name}"),
            };
            let div_opt = diff.first_divergence.map(|div| match div {
                FirstDivergence::MutatorFaultHalt { fiber, op_idx } => {
                    format!("MutatorFaultHalt at M{fiber}#{op_idx}")
                }
                FirstDivergence::OutOfMemoryHalt { fiber, op_idx } => {
                    format!("OutOfMemoryHalt at M{fiber}#{op_idx}")
                }
                FirstDivergence::ParkStateMismatch { fiber, op_idx } => {
                    format!("ParkStateMismatch at M{fiber}#{op_idx}")
                }
            });
            let dedup_key = (od.alloc_seq, summary.clone(), div_opt.clone());
            if seen_keys.contains(&dedup_key) {
                continue;
            }
            seen_keys.push(dedup_key);
            bm.insert("text".into(), JsonValue::Str(summary));
            if let Some(div_text) = div_opt {
                bm.insert("first_divergence".into(), JsonValue::Str(div_text));
            } else {
                bm.insert("first_divergence".into(), JsonValue::Null);
            }
            badges.push(JsonValue::Object(bm));
        }
    }
    JsonValue::Array(badges)
}

pub fn compute_default_counterfactual_badges(
    tape: &crate::counterfactual::ScheduleTape,
    policy: CollectorPolicy,
) -> JsonValue {
    if tape.generational.is_some() || policy.is_sound() {
        return JsonValue::Array(Vec::new());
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
    let mut diffs = Vec::new();
    for alt_p in candidates {
        if alt_p != policy {
            if let Ok(d) = compare_counterfactual(tape, policy, alt_p) {
                if !d.object_deltas.is_empty() {
                    diffs.push(d);
                }
            }
        }
    }
    encode_counterfactual_badges(&diffs)
}

#[allow(clippy::too_many_arguments)]
pub fn build_active_step_view_json(
    preset_id: Option<PresetId>,
    policy: CollectorPolicy,
    generational: Option<crate::arena::GenerationalConfig>,
    steps: &[StepSnapshot],
    frames: &[CompactStepFrame],
    cursor: usize,
    history_bytes_used: u64,
    history_byte_budget: u64,
    tape: &crate::counterfactual::ScheduleTape,
    cached_default_badges: &JsonValue,
    counterfactual_alt: Option<CollectorPolicy>,
) -> String {
    let snap = &steps[cursor];
    let frame = &frames[cursor];
    let total_steps = (steps.len() - 1) as u32;

    // Build slot -> display label lookup for active step
    let label_for_ref = |r: ObjRef| -> String {
        match frame.slots.get(usize::from(r.slot)) {
            Some(SlotState::Occupied {
                epoch, label_id, ..
            }) if *epoch == r.epoch => object_display_label(*label_id, r.slot),
            _ => format!("stale({},{})", r.slot, r.epoch),
        }
    };

    let encode_labeled_ref = |maybe_r: Option<ObjRef>| -> JsonValue {
        match maybe_r {
            None => JsonValue::Null,
            Some(r) => {
                let mut m = BTreeMap::new();
                m.insert("slot".into(), JsonValue::Int(i64::from(r.slot)));
                m.insert("epoch".into(), JsonValue::Int(i64::from(r.epoch)));
                m.insert("label".into(), JsonValue::Str(label_for_ref(r)));
                JsonValue::Object(m)
            }
        }
    };

    let mut root = BTreeMap::new();
    root.insert(
        "preset_id".into(),
        JsonValue::Str(preset_id.map_or("custom", |p| p.as_slug()).into()),
    );
    root.insert("total_steps".into(), JsonValue::Int(i64::from(total_steps)));
    root.insert(
        "step_index".into(),
        JsonValue::Int(i64::from(snap.step_index)),
    );
    root.insert(
        "cycle_index".into(),
        JsonValue::Int(i64::from(snap.cycle_index)),
    );
    root.insert(
        "history_bytes_used".into(),
        JsonValue::Int(history_bytes_used as i64),
    );
    root.insert(
        "history_byte_budget".into(),
        JsonValue::Int(history_byte_budget as i64),
    );
    root.insert(
        "stage_mode".into(),
        JsonValue::Str(
            if generational.is_some() {
                "address_strip"
            } else {
                "graph"
            }
            .into(),
        ),
    );
    root.insert(
        "show_ttsp_strip".into(),
        JsonValue::Bool(matches!(
            preset_id,
            Some(PresetId::SafepointTtspLoop | PresetId::SafepointTtspPolled)
        )),
    );

    let mut pol_obj = match encode_policy_json(policy) {
        JsonValue::Object(m) => m,
        _ => BTreeMap::new(),
    };
    match policy.classify() {
        CellSoundness::Sound => {
            pol_obj.insert("sound".into(), JsonValue::Bool(true));
            pol_obj.insert("witness".into(), JsonValue::Null);
        }
        CellSoundness::Unsound { witness } => {
            pol_obj.insert("sound".into(), JsonValue::Bool(false));
            pol_obj.insert("witness".into(), JsonValue::Str(witness.as_str().into()));
        }
    }
    root.insert("policy".into(), JsonValue::Object(pol_obj));

    let (p_str, sweep_cursor) = phase_str(snap.phase);
    root.insert("phase".into(), JsonValue::Str(p_str.into()));
    root.insert(
        "sweep_cursor".into(),
        sweep_cursor.map_or(JsonValue::Null, |c| JsonValue::Int(i64::from(c))),
    );

    let projection = build_step_projection(policy, steps, frames, cursor);

    let mut op_obj = BTreeMap::new();
    op_obj.insert("actor".into(), JsonValue::Str(projection.actor.into()));
    op_obj.insert("tag".into(), JsonValue::Str(projection.op_tag.into()));
    op_obj.insert(
        "detail".into(),
        JsonValue::Str(projection.header.as_str().into()),
    );
    root.insert("executed_op".into(), JsonValue::Object(op_obj));
    root.insert(
        "why_line".into(),
        JsonValue::Str(projection.headline.as_str().into()),
    );
    let mut proj_obj = BTreeMap::new();
    proj_obj.insert(
        "headline_level".into(),
        JsonValue::Int(i64::from(projection.headline_level.as_u8())),
    );
    proj_obj.insert(
        "headline".into(),
        JsonValue::Str(projection.headline.as_str().into()),
    );
    proj_obj.insert(
        "header".into(),
        JsonValue::Str(projection.header.as_str().into()),
    );
    proj_obj.insert(
        "fault_badge".into(),
        if projection.has_fault_badge {
            JsonValue::Str(projection.fault_badge.as_str().into())
        } else {
            JsonValue::Null
        },
    );
    proj_obj.insert(
        "assertive_alert".into(),
        if projection.has_assertive_alert {
            JsonValue::Str(projection.assertive_alert.as_str().into())
        } else {
            JsonValue::Null
        },
    );
    proj_obj.insert(
        "polite_summary".into(),
        JsonValue::Str(projection.polite_summary.as_str().into()),
    );
    let facts_arr: Vec<JsonValue> = projection.facts[..projection.fact_count]
        .iter()
        .map(|f| {
            let mut fm = BTreeMap::new();
            fm.insert("level".into(), JsonValue::Int(i64::from(f.level.as_u8())));
            fm.insert("kind".into(), JsonValue::Str(f.kind.into()));
            fm.insert("ordinal".into(), JsonValue::Int(i64::from(f.ordinal)));
            fm.insert("summary".into(), JsonValue::Str(f.summary.as_str().into()));
            JsonValue::Object(fm)
        })
        .collect();
    proj_obj.insert("facts".into(), JsonValue::Array(facts_arr));
    root.insert("projection".into(), JsonValue::Object(proj_obj));
    root.insert(
        "state_digest_hex".into(),
        JsonValue::Str(snap.state_digest_hex.clone()),
    );

    // Per-preset visible global budget + any non-null global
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
    let mut globals_arr = Vec::new();
    for g_idx in 0..NUM_GLOBALS {
        if g_idx < min_visible_globals || frame.globals[g_idx].is_some() {
            let mut gm = BTreeMap::new();
            gm.insert("index".into(), JsonValue::Int(g_idx as i64));
            gm.insert("name".into(), JsonValue::Str(format!("G{g_idx}")));
            gm.insert(
                "root_color".into(),
                JsonValue::Str(
                    match frame.global_root_color {
                        RootColor::GrayRoot => "GrayRoot",
                        RootColor::BlackRoot => "BlackRoot",
                    }
                    .into(),
                ),
            );
            gm.insert("target".into(), encode_labeled_ref(frame.globals[g_idx]));
            globals_arr.push(JsonValue::Object(gm));
        }
    }
    root.insert("visible_globals".into(), JsonValue::Array(globals_arr));

    // Fibers + disabled mutator control reasons
    let mut fibers_arr = Vec::new();
    let mut mutator_controls = Vec::new();
    let visible_regs_min: usize = match preset_id {
        Some(PresetId::StackHideDropDijkstra | PresetId::StackHideDropDijkstraRescan) => 2,
        _ => 3,
    };
    for (f_idx, ff) in frame
        .fibers
        .iter()
        .enumerate()
        .take(usize::from(frame.active_fibers))
    {
        let mut fm = BTreeMap::new();
        fm.insert("fiber".into(), JsonValue::Int(f_idx as i64));
        fm.insert("pc".into(), JsonValue::Int(i64::from(ff.pc)));
        fm.insert("prog_len".into(), JsonValue::Int(i64::from(ff.prog_len)));
        fm.insert("wait_ops".into(), JsonValue::Int(i64::from(ff.wait_ops)));
        fm.insert(
            "scan_state".into(),
            JsonValue::Str(
                match ff.barrier_scan_state {
                    FiberScanState::Unscanned => "Unscanned",
                    FiberScanState::ScannedOnce => "ScannedOnce",
                }
                .into(),
            ),
        );
        fm.insert(
            "root_color".into(),
            JsonValue::Str(
                match ff.root_color {
                    RootColor::GrayRoot => "GrayRoot",
                    RootColor::BlackRoot => "BlackRoot",
                }
                .into(),
            ),
        );

        let (st_label, enabled, ctrl_reason) = match ff.state {
            FiberState::Running => {
                if ff.pc < ff.prog_len {
                    ("Running", true, format!("Step M{f_idx} next micro-op"))
                } else {
                    ("Idle", false, format!("M{f_idx} program complete (Idle)"))
                }
            }
            FiberState::Parked { reason } => (
                "Parked",
                false,
                format!("M{f_idx} parked for {}", reason_str(reason)),
            ),
            FiberState::Idle => (
                "Idle",
                false,
                format!("M{f_idx} finished (Idle at safepoint)"),
            ),
            FiberState::Faulted(vf) => ("Faulted", false, format!("M{f_idx} halted ({vf:?})")),
        };
        let in_stw = matches!(
            snap.phase,
            CollectorPhase::MarkStartStw
                | CollectorPhase::MarkTermStw
                | CollectorPhase::MinorScavengeStw
        );
        let targeted_by_sp = frame
            .safepoint_requested
            .and_then(|t| t.targets_fiber(f_idx as u8))
            .is_some();
        let can_edit = !in_stw
            && !targeted_by_sp
            && !frame.halted_scavenge
            && !ff.pending_parked_retry
            && (ff.state == FiberState::Running
                || (ff.state == FiberState::Idle
                    && snap.phase == CollectorPhase::Idle
                    && frame.safepoint_requested.is_none()));
        fm.insert("state".into(), JsonValue::Str(st_label.into()));
        fm.insert("can_edit".into(), JsonValue::Bool(can_edit));
        let mut regs_arr = Vec::new();
        for (r_idx, &reg_val) in ff.regs.iter().enumerate().take(NUM_FIBER_REGS) {
            if r_idx < visible_regs_min || reg_val.is_some() {
                let mut rm = BTreeMap::new();
                rm.insert("reg".into(), JsonValue::Int(r_idx as i64));
                rm.insert("name".into(), JsonValue::Str(format!("r{r_idx}")));
                rm.insert("target".into(), encode_labeled_ref(reg_val));
                regs_arr.push(JsonValue::Object(rm));
            }
        }
        fm.insert("regs".into(), JsonValue::Array(regs_arr));
        fibers_arr.push(JsonValue::Object(fm));

        let mut cm = BTreeMap::new();
        cm.insert("fiber".into(), JsonValue::Int(f_idx as i64));
        cm.insert("enabled".into(), JsonValue::Bool(enabled));
        cm.insert("reason".into(), JsonValue::Str(ctrl_reason));
        mutator_controls.push(JsonValue::Object(cm));
    }
    root.insert("fibers".into(), JsonValue::Array(fibers_arr));
    root.insert(
        "mutator_controls".into(),
        JsonValue::Array(mutator_controls),
    );

    // Collector control enabled + park wait reason (exact match with `Vm::can_step_collector`)
    let all_at_sp = frame.fibers[..usize::from(frame.active_fibers)]
        .iter()
        .all(|f| f.state.is_at_safepoint());
    let first_unparked =
        (0..usize::from(frame.active_fibers)).find(|&i| !frame.fibers[i].state.is_at_safepoint());
    let unparked_wait_msg = |uf: usize, suffix: &str| -> String {
        if let FiberState::Faulted(vf) = frame.fibers[uf].state {
            format!("Collector blocked: M{uf} halted ({vf:?})")
        } else if suffix.is_empty() {
            format!("Waiting for M{uf} PollSafepoint")
        } else {
            format!("Waiting for M{uf} PollSafepoint ({suffix})")
        }
    };
    let (c_enabled, c_reason) = if frame.halted_scavenge {
        (false, "Collector halted: OldGenPromotionExhausted".into())
    } else {
        match snap.phase {
            CollectorPhase::Idle => (true, "Step Collector micro-op".to_string()),
            CollectorPhase::WaitingForMarkStart => {
                if all_at_sp {
                    (true, "Run ScanGlobalsStw".to_string())
                } else {
                    (
                        false,
                        unparked_wait_msg(first_unparked.unwrap_or(0), "MarkStart"),
                    )
                }
            }
            CollectorPhase::MarkStartStw => {
                if all_at_sp {
                    (true, "Step MarkStart STW".to_string())
                } else {
                    (
                        false,
                        unparked_wait_msg(first_unparked.unwrap_or(0), "MarkStart"),
                    )
                }
            }
            CollectorPhase::WaitingForMarkTerm | CollectorPhase::MarkTermStw => {
                if all_at_sp {
                    (true, "Run MarkTerm STW".to_string())
                } else {
                    (
                        false,
                        unparked_wait_msg(first_unparked.unwrap_or(0), "MarkTerm"),
                    )
                }
            }
            CollectorPhase::WaitingForMinorScavenge | CollectorPhase::MinorScavengeStw => {
                if all_at_sp {
                    (true, "Run MinorScavenge".to_string())
                } else {
                    (
                        false,
                        unparked_wait_msg(first_unparked.unwrap_or(0), "MinorScavenge"),
                    )
                }
            }
            CollectorPhase::Sweep { cursor } => {
                if cursor < frame.slots.len() as u16 {
                    (true, format!("SweepSlot({cursor})"))
                } else {
                    (false, "Sweep complete".into())
                }
            }
            CollectorPhase::Marking => {
                let active_slice = &frame.fibers[..usize::from(frame.active_fibers)];
                let has_unscanned_at_sp = active_slice.iter().any(|f| {
                    f.barrier_scan_state == FiberScanState::Unscanned && f.state.is_at_safepoint()
                });
                let first_unscanned_running = (0..usize::from(frame.active_fibers)).find(|&i| {
                    frame.fibers[i].barrier_scan_state == FiberScanState::Unscanned
                        && frame.fibers[i].state == FiberState::Running
                });
                let any_scanned_once = active_slice
                    .iter()
                    .any(|f| f.barrier_scan_state == FiberScanState::ScannedOnce);
                let all_scanned_once = active_slice
                    .iter()
                    .all(|f| f.barrier_scan_state == FiberScanState::ScannedOnce);

                if has_unscanned_at_sp {
                    (true, "Scan parked fiber stack".to_string())
                } else if frame.safepoint_requested.is_none()
                    && first_unscanned_running.is_some()
                    && (frame.mark_worklist.is_empty() || !any_scanned_once)
                {
                    (
                        true,
                        format!(
                            "Request M{} stack scan",
                            first_unscanned_running.unwrap_or(0)
                        ),
                    )
                } else if !frame.mark_worklist.is_empty() {
                    (true, "PopMarkGray from worklist".to_string())
                } else if frame.safepoint_requested.is_none() && all_scanned_once {
                    (true, "Request MarkTerm safepoint".to_string())
                } else {
                    let uf = (0..usize::from(frame.active_fibers))
                        .find(|&i| {
                            frame.fibers[i].barrier_scan_state == FiberScanState::Unscanned
                                && !frame.fibers[i].state.is_at_safepoint()
                        })
                        .unwrap_or(0);
                    (false, unparked_wait_msg(uf, ""))
                }
            }
        }
    };
    let mut cc_map = BTreeMap::new();
    cc_map.insert("enabled".into(), JsonValue::Bool(c_enabled));
    cc_map.insert("reason".into(), JsonValue::Str(c_reason));
    root.insert("collector_control".into(), JsonValue::Object(cc_map));

    // Slots with color, worklist_rank, reachability, FLOAT / NEPOTISM / FAULT tags
    let floating_seqs: Vec<u32> = snap
        .cycle_end
        .as_ref()
        .map(|c| c.floating_garbage.iter().map(|&(_, s)| s).collect())
        .unwrap_or_default();

    let mut slots_arr = Vec::with_capacity(frame.slots.len());
    for (s_idx, st) in frame.slots.iter().enumerate() {
        let slot_u16 = s_idx as u16;
        let mut sm = BTreeMap::new();
        sm.insert("slot".into(), JsonValue::Int(i64::from(slot_u16)));
        let (gen_str, card_idx_opt) = match generational {
            None => ("Unified", None),
            Some(gcfg) => {
                if slot_u16 < gcfg.nursery_slots {
                    ("Nursery", None)
                } else {
                    (
                        "OldGen",
                        Some((slot_u16 - gcfg.nursery_slots) >> gcfg.card_shift),
                    )
                }
            }
        };
        sm.insert("generation".into(), JsonValue::Str(gen_str.into()));
        sm.insert(
            "card_index".into(),
            card_idx_opt.map_or(JsonValue::Null, |c| JsonValue::Int(i64::from(c))),
        );

        let slot_fault = snap
            .oracle
            .bad_reachable_refs
            .iter()
            .find(|b| b.target.slot == slot_u16);

        let slot_bad_cause =
            slot_fault.map(|b| infer_cause_for_bad_target(b.target, steps, cursor));

        match *st {
            SlotState::Free { next_epoch } => {
                sm.insert("occupied".into(), JsonValue::Bool(false));
                sm.insert("next_epoch".into(), JsonValue::Int(i64::from(next_epoch)));
                let is_uaf_deref = matches!(
                    snap.fiber_fault,
                    Some(VmFault::UseAfterFree(r)) if r.slot == slot_u16
                );
                let (fk, fl) = slot_fault_kind_and_label(
                    false,
                    is_uaf_deref,
                    snap.executed_op,
                    slot_bad_cause,
                    false,
                    false,
                );
                sm.insert(
                    "fault_kind".into(),
                    fk.map_or(JsonValue::Null, |s| JsonValue::Str(s.into())),
                );
                sm.insert(
                    "fault_label".into(),
                    fl.map_or(JsonValue::Null, |s| JsonValue::Str(s.into())),
                );
            }
            SlotState::Occupied {
                epoch,
                alloc_seq,
                label_id,
                color,
                fields,
            } => {
                let oref = ObjRef {
                    slot: slot_u16,
                    epoch,
                };
                sm.insert("occupied".into(), JsonValue::Bool(true));
                sm.insert("epoch".into(), JsonValue::Int(i64::from(epoch)));
                sm.insert("alloc_seq".into(), JsonValue::Int(i64::from(alloc_seq)));
                sm.insert(
                    "label".into(),
                    JsonValue::Str(object_display_label(label_id, slot_u16)),
                );
                let c_name = match color {
                    TriColor::White => "White",
                    TriColor::Gray => "Gray",
                    TriColor::Black => "Black",
                };
                sm.insert("color".into(), JsonValue::Str(c_name.into()));
                let wl_rank = frame
                    .mark_worklist
                    .iter()
                    .position(|&x| x == oref)
                    .map(|p| (p + 1) as u16);
                sm.insert(
                    "worklist_rank".into(),
                    wl_rank.map_or(JsonValue::Null, |q| JsonValue::Int(i64::from(q))),
                );
                let is_live = snap.oracle.live_valid.contains(&oref);
                sm.insert("live_valid".into(), JsonValue::Bool(is_live));

                let garbage_tag = if snap.nepotism_seqs.contains(&alloc_seq) {
                    Some("NEPOTISM (needs major GC)")
                } else if floating_seqs.contains(&alloc_seq) {
                    Some("FLOAT (+1 major cyc)")
                } else if !is_live {
                    Some("unreachable (next major)")
                } else {
                    None
                };
                sm.insert(
                    "garbage_tag".into(),
                    garbage_tag.map_or(JsonValue::Null, |t| JsonValue::Str(t.into())),
                );

                let is_uaf_deref = matches!(
                    snap.fiber_fault,
                    Some(VmFault::UseAfterFree(r)) if r.slot == slot_u16
                );
                let is_weak_fatal = snap
                    .invariants
                    .fatal_unguarded_edges
                    .iter()
                    .any(|e| e.target == oref);
                let is_strong_breach = snap
                    .invariants
                    .strong_breach_edges
                    .iter()
                    .any(|e| e.target == oref);
                let (f_tag, f_lbl) = slot_fault_kind_and_label(
                    true,
                    is_uaf_deref,
                    snap.executed_op,
                    slot_bad_cause,
                    is_weak_fatal,
                    is_strong_breach,
                );
                sm.insert(
                    "fault_kind".into(),
                    f_tag.map_or(JsonValue::Null, |s| JsonValue::Str(s.into())),
                );
                sm.insert(
                    "fault_label".into(),
                    f_lbl.map_or(JsonValue::Null, |s| JsonValue::Str(s.into())),
                );

                let f_arr: Vec<JsonValue> =
                    fields.iter().copied().map(encode_labeled_ref).collect();
                sm.insert("fields".into(), JsonValue::Array(f_arr));
            }
        }
        slots_arr.push(JsonValue::Object(sm));
    }
    root.insert("slots".into(), JsonValue::Array(slots_arr));

    // State-derived severed heap edges from `frames[cursor - 1]` -> `frames[cursor]`
    let mut severed_arr = Vec::new();
    if cursor > 0 {
        let prev_frame = &frames[cursor - 1];
        for (s_idx, (prev_st, cur_st)) in
            prev_frame.slots.iter().zip(frame.slots.iter()).enumerate()
        {
            if let (
                SlotState::Occupied {
                    epoch: p_ep,
                    label_id: p_lbl,
                    fields: p_fields,
                    ..
                },
                SlotState::Occupied {
                    epoch: c_ep,
                    fields: c_fields,
                    ..
                },
            ) = (*prev_st, *cur_st)
            {
                if p_ep == c_ep {
                    for f_idx in 0..crate::arena::NUM_OBJECT_FIELDS {
                        if let Some(old_t) = p_fields[f_idx] {
                            if c_fields[f_idx] != Some(old_t) {
                                let mut sev = BTreeMap::new();
                                sev.insert("src_slot".into(), JsonValue::Int(s_idx as i64));
                                sev.insert("src_epoch".into(), JsonValue::Int(i64::from(p_ep)));
                                sev.insert(
                                    "src_label".into(),
                                    JsonValue::Str(object_display_label(p_lbl, s_idx as u16)),
                                );
                                sev.insert("field".into(), JsonValue::Int(f_idx as i64));
                                sev.insert("old_target".into(), encode_labeled_ref(Some(old_t)));
                                sev.insert(
                                    "lost_last_gray_path".into(),
                                    JsonValue::Bool(
                                        snap.invariants.weak_status == WeakStatus::Fatal,
                                    ),
                                );
                                severed_arr.push(JsonValue::Object(sev));
                            }
                        }
                    }
                }
            }
        }
    }
    root.insert("severed_edges".into(), JsonValue::Array(severed_arr));

    // Generational view (`T4` address & card strip)
    if let Some(gcfg) = generational {
        let mut gv = BTreeMap::new();
        gv.insert(
            "nursery_slots".into(),
            JsonValue::Int(i64::from(gcfg.nursery_slots)),
        );
        gv.insert(
            "card_shift".into(),
            JsonValue::Int(i64::from(gcfg.card_shift)),
        );
        gv.insert(
            "card_width".into(),
            JsonValue::Int(i64::from(gcfg.card_width())),
        );
        gv.insert(
            "card_barrier_enabled".into(),
            JsonValue::Bool(gcfg.card_barrier_enabled),
        );
        gv.insert(
            "minor_scavenge_deferred".into(),
            JsonValue::Bool(snap.minor_scavenge_deferred),
        );
        let cw = gcfg.card_width();
        let mut cards_arr = Vec::with_capacity(frame.cards.len());
        for (c_i, &cst) in frame.cards.iter().enumerate() {
            let c_u16 = c_i as u16;
            let start_s = gcfg.nursery_slots.saturating_add(c_u16.saturating_mul(cw));
            let end_s = start_s.saturating_add(cw).min(frame.slots.len() as u16);
            let mut cm = BTreeMap::new();
            cm.insert("card_index".into(), JsonValue::Int(i64::from(c_u16)));
            cm.insert("start_slot".into(), JsonValue::Int(i64::from(start_s)));
            cm.insert("end_slot".into(), JsonValue::Int(i64::from(end_s)));
            cm.insert(
                "state".into(),
                JsonValue::Str(
                    match cst {
                        CardState::Clean => "Clean",
                        CardState::Dirty => "Dirty",
                    }
                    .into(),
                ),
            );
            cm.insert(
                "missing_dirty".into(),
                JsonValue::Bool(snap.invariants.missing_dirty_cards.contains(&c_u16)),
            );
            cards_arr.push(JsonValue::Object(cm));
        }
        gv.insert("cards".into(), JsonValue::Array(cards_arr));
        root.insert("generational_view".into(), JsonValue::Object(gv));
    } else {
        root.insert("generational_view".into(), JsonValue::Null);
    }

    // Invariants & Oracle summary
    let mut inv = BTreeMap::new();
    inv.insert(
        "strong".into(),
        JsonValue::Str(snap.invariants.strong_status.as_str().into()),
    );
    inv.insert(
        "strong_breach_edges".into(),
        JsonValue::Array(
            snap.invariants
                .strong_breach_edges
                .iter()
                .copied()
                .map(encode_edge_json)
                .collect(),
        ),
    );
    inv.insert(
        "weak".into(),
        JsonValue::Str(snap.invariants.weak_status.as_str().into()),
    );
    inv.insert(
        "fatal_unguarded_edges".into(),
        JsonValue::Array(
            snap.invariants
                .fatal_unguarded_edges
                .iter()
                .copied()
                .map(encode_edge_json)
                .collect(),
        ),
    );
    inv.insert(
        "card_coverage".into(),
        JsonValue::Str(snap.invariants.card_coverage_status.as_str().into()),
    );
    inv.insert(
        "missing_dirty_cards".into(),
        JsonValue::Array(
            snap.invariants
                .missing_dirty_cards
                .iter()
                .map(|&c| JsonValue::Int(i64::from(c)))
                .collect(),
        ),
    );
    inv.insert("oracle_safe".into(), JsonValue::Bool(snap.oracle.is_safe()));
    let bad_refs_arr: Vec<JsonValue> = snap
        .oracle
        .bad_reachable_refs
        .iter()
        .map(|b| {
            encode_edge_json(PointerEdge {
                src: b.bad_edge_src,
                target: b.target,
            })
        })
        .collect();
    inv.insert("bad_reachable_refs".into(), JsonValue::Array(bad_refs_arr));

    let prec_count = snap
        .cycle_end
        .as_ref()
        .map_or(0, |c| c.precision_faults.len());
    let has_any_fault = !snap.oracle.is_safe()
        || !snap.newly_classified_faults.is_empty()
        || snap.fiber_fault.is_some()
        || prec_count > 0;
    inv.insert("has_fault".into(), JsonValue::Bool(has_any_fault));

    let fault_banner = if projection.has_fault_badge {
        Some(projection.fault_badge.as_str().to_string())
    } else {
        None
    };
    inv.insert(
        "fault_banner".into(),
        fault_banner.map_or(JsonValue::Null, JsonValue::Str),
    );
    inv.insert(
        "assertive_alert".into(),
        if projection.has_assertive_alert {
            JsonValue::Str(projection.assertive_alert.as_str().into())
        } else {
            JsonValue::Null
        },
    );
    root.insert("invariants".into(), JsonValue::Object(inv));

    // Dual-lane step debugger window + key milestone indices
    let win_start = cursor.saturating_sub(2);
    let win_end = (cursor + 3).min(steps.len() - 1);
    let mut tape_window = Vec::new();
    for (idx, s) in steps.iter().enumerate().take(win_end + 1).skip(win_start) {
        let (act, tag, det) = format_op_detail(s.executed_op);
        let mut row = BTreeMap::new();
        row.insert("step".into(), JsonValue::Int(idx as i64));
        row.insert("actor".into(), JsonValue::Str(act.into()));
        row.insert("tag".into(), JsonValue::Str(tag));
        row.insert("detail".into(), JsonValue::Str(det));
        row.insert("current".into(), JsonValue::Bool(idx == cursor));
        let is_alert = !s.newly_classified_faults.is_empty()
            || s.fiber_fault.is_some()
            || s.invariants.weak_status == WeakStatus::Fatal
            || !s.warnings.is_empty();
        row.insert("alert".into(), JsonValue::Bool(is_alert));
        tape_window.push(JsonValue::Object(row));
    }
    root.insert("tape_window".into(), JsonValue::Array(tape_window));

    let mut milestones: Vec<u32> = vec![0];
    for (idx, s) in steps.iter().enumerate().skip(1) {
        let notable = s.invariants.strong_status == StrongStatus::Breach
            || s.invariants.weak_status == WeakStatus::Fatal
            || !s.newly_classified_faults.is_empty()
            || s.fiber_fault.is_some()
            || !s.warnings.is_empty()
            || s.minor_scavenge_deferred
            || matches!(
                s.executed_op,
                ExecutedOp::Collector(
                    CollectorOp::MinorScavenge { .. } | CollectorOp::MarkTermAbortStw
                )
            );
        if notable && milestones.len() < 8 {
            milestones.push(idx as u32);
        }
    }
    if *milestones.last().unwrap_or(&0) != total_steps {
        milestones.push(total_steps);
    }
    root.insert(
        "milestones".into(),
        JsonValue::Array(
            milestones
                .into_iter()
                .map(|m| JsonValue::Int(i64::from(m)))
                .collect(),
        ),
    );

    // Track A modeled VM cost counts & explicit denominators
    let cnt = &snap.counters;
    let mut cost = BTreeMap::new();
    cost.insert(
        "stw_collector_ops_per_cycle".into(),
        JsonValue::Int(i64::from(if cnt.last_completed_cycle_stw_ops > 0 {
            cnt.last_completed_cycle_stw_ops
        } else {
            cnt.current_cycle_stw_ops
        })),
    );
    cost.insert(
        "max_contiguous_stw_ops".into(),
        JsonValue::Int(i64::from(cnt.max_contiguous_stw_ops)),
    );
    cost.insert(
        "stw_collector_ops".into(),
        JsonValue::Int(i64::from(cnt.stw_collector_ops)),
    );
    cost.insert(
        "mark_term_aborts".into(),
        JsonValue::Int(i64::from(cnt.mark_term_aborts)),
    );
    cost.insert(
        "ttsp_last_fiber_mutator_ops".into(),
        JsonValue::Int(i64::from(cnt.ttsp_last_fiber_mutator_ops)),
    );
    cost.insert(
        "max_ttsp_mutator_ops".into(),
        JsonValue::Int(i64::from(cnt.max_ttsp_mutator_ops)),
    );
    let total_mut_ops = cnt.mutator_ops[0].saturating_add(cnt.mutator_ops[1]);
    cost.insert(
        "poll_safepoint_ops".into(),
        JsonValue::Int(i64::from(cnt.poll_safepoint_ops)),
    );
    cost.insert(
        "total_mutator_ops".into(),
        JsonValue::Int(i64::from(total_mut_ops)),
    );
    cost.insert(
        "parked_steps_m0".into(),
        JsonValue::Int(i64::from(cnt.parked_steps[0])),
    );
    cost.insert(
        "active_steps_m0".into(),
        JsonValue::Int(i64::from(cnt.active_steps[0])),
    );
    cost.insert(
        "parked_steps_m1".into(),
        JsonValue::Int(i64::from(cnt.parked_steps[1])),
    );
    cost.insert(
        "active_steps_m1".into(),
        JsonValue::Int(i64::from(cnt.active_steps[1])),
    );
    cost.insert(
        "tricolor_barrier_checks".into(),
        JsonValue::Int(i64::from(cnt.tricolor_barrier_checks)),
    );
    cost.insert(
        "tricolor_barrier_shades".into(),
        JsonValue::Int(i64::from(cnt.tricolor_barrier_shades)),
    );
    cost.insert(
        "mutator_heap_global_stores".into(),
        JsonValue::Int(i64::from(cnt.mutator_heap_global_stores)),
    );
    cost.insert(
        "card_barrier_writes".into(),
        JsonValue::Int(i64::from(cnt.card_barrier_writes)),
    );
    cost.insert(
        "cards_dirtied_transitions".into(),
        JsonValue::Int(i64::from(cnt.cards_dirtied_transitions)),
    );
    cost.insert(
        "mutator_oldgen_field_stores".into(),
        JsonValue::Int(i64::from(cnt.mutator_oldgen_field_stores)),
    );
    cost.insert(
        "old_slots_scanned_in_dirty_cards".into(),
        JsonValue::Int(i64::from(cnt.old_slots_scanned_in_dirty_cards)),
    );
    cost.insert(
        "dirty_card_slots_with_young_ref".into(),
        JsonValue::Int(i64::from(cnt.dirty_card_slots_with_young_ref)),
    );
    cost.insert(
        "total_old_gen_slots".into(),
        JsonValue::Int(i64::from(cnt.total_old_gen_slots)),
    );
    cost.insert(
        "minor_scavenges".into(),
        JsonValue::Int(i64::from(cnt.minor_scavenges)),
    );
    cost.insert(
        "last_scavenge_promoted_count".into(),
        JsonValue::Int(i64::from(cnt.last_scavenge_promoted_count)),
    );
    let (flt_cnt, pre_occ) = snap.cycle_end.as_ref().map_or((0usize, 0u16), |c| {
        (c.floating_garbage.len(), c.pre_sweep_occupied_count)
    });
    cost.insert(
        "floating_garbage_count".into(),
        JsonValue::Int(flt_cnt as i64),
    );
    cost.insert(
        "pre_sweep_occupied_count".into(),
        JsonValue::Int(i64::from(pre_occ)),
    );
    root.insert("modeled_vm_cost".into(), JsonValue::Object(cost));

    // Inline Counterfactual `Δ` badges (O(1) cached when using default counterfactuals)
    let badges_val = if generational.is_none() {
        if let Some(alt_p) = counterfactual_alt {
            let mut diffs = Vec::new();
            if let Ok(d) = compare_counterfactual(tape, policy, alt_p) {
                diffs.push(d);
            }
            encode_counterfactual_badges(&diffs)
        } else {
            cached_default_badges.clone()
        }
    } else {
        JsonValue::Array(Vec::new())
    };
    root.insert("counterfactual_badges".into(), badges_val);

    serialize_json(&JsonValue::Object(root))
}
