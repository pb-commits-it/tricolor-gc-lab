//! Unified single-source observed step explanation projection.
//! Pure `no_std`, zero heap allocation: drives operation header, why-line, graph badges,
//! inspector, fault badge, semantic mirror table, polite status, and assertive alert.

use core::fmt::{self, Write};

use crate::arena::{EdgeSrc, ObjRef};
use crate::monitor::{CardCoverageStatus, PrecisionFault, StrongStatus, WeakStatus};
use crate::policy::CollectorPolicy;
use crate::vm::{
    CollectorOp, CollectorPhase, CollectorWarning, ExecutedOp, LegalMutatorOp, SafepointReason,
    SafepointTarget, VmFault,
};

/// Bounded zero-allocation UTF-8 text buffer.
#[derive(Clone, Copy)]
pub struct FixedText<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for FixedText<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FixedText<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    pub fn push_str_clamped(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        if avail == 0 {
            return;
        }
        let mut take = bytes.len().min(avail);
        // Never split a multi-byte UTF-8 codepoint.
        while take > 0 && !s.is_char_boundary(take) {
            take -= 1;
        }
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
    }
}

impl<const N: usize> Write for FixedText<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str_clamped(s);
        Ok(())
    }
}

pub fn write_object_label(out: &mut impl Write, label_id: u16, slot: u16) {
    let static_lbl = match label_id {
        0 => Some("A"),
        1 => Some("B"),
        2 => Some("C"),
        3 => Some("D"),
        4 => Some("E"),
        7 => Some("S0"),
        8 => Some("S2"),
        9 => Some("N"),
        10 => Some("OldA"),
        11 => Some("OldB"),
        12 => Some("OldC"),
        13 => Some("OldD"),
        14 => Some("OldE"),
        20 => Some("Y0"),
        21 => Some("Y1"),
        24 => Some("YoungX"),
        25 => Some("NepY"),
        26 => Some("SurvZ"),
        _ => None,
    };
    if let Some(s) = static_lbl {
        let _ = out.write_str(s);
    } else {
        let _ = write!(out, "O{label_id}_s{slot}");
    }
}

pub fn reason_str(r: SafepointReason) -> &'static str {
    match r {
        SafepointReason::MarkStart => "MarkStart",
        SafepointReason::FiberScan => "FiberScan",
        SafepointReason::MarkTerm => "MarkTerm",
        SafepointReason::MinorScavenge => "MinorScavenge",
    }
}

pub fn phase_str(p: CollectorPhase) -> (&'static str, Option<u16>) {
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

pub fn format_executed_op_parts(
    executed_op: ExecutedOp,
    detail_out: &mut FixedText<160>,
) -> (&'static str, &'static str) {
    detail_out.clear();
    match executed_op {
        ExecutedOp::Initial => {
            detail_out.push_str_clamped("t = 0");
            ("Initial", "Initial heap state")
        }
        ExecutedOp::Mutator {
            fiber,
            op_idx,
            op,
            parked_without_advancing,
        } => {
            let actor = if fiber == 0 { "M0" } else { "M1" };
            match op {
                LegalMutatorOp::Alloc {
                    dst_reg, label_id, ..
                } => {
                    if parked_without_advancing {
                        let _ = write!(detail_out, "{actor}#{op_idx} Alloc -> parked before alloc");
                    } else {
                        let _ = write!(detail_out, "{actor}#{op_idx} Alloc(r{dst_reg}, ");
                        write_object_label(detail_out, label_id, 0);
                        detail_out.push_str_clamped(")");
                    }
                }
                LegalMutatorOp::LoadGlobal {
                    dst_reg,
                    global_idx,
                    ..
                } => {
                    let _ = write!(detail_out, "{actor}#{op_idx} r{dst_reg} := G{global_idx}");
                }
                LegalMutatorOp::StoreGlobal {
                    global_idx,
                    src_reg,
                    ..
                } => match src_reg {
                    Some(r) => {
                        let _ = write!(detail_out, "{actor}#{op_idx} G{global_idx} := r{r}");
                    }
                    None => {
                        let _ = write!(detail_out, "{actor}#{op_idx} G{global_idx} := null");
                    }
                },
                LegalMutatorOp::LoadField {
                    dst_reg,
                    obj_reg,
                    field_idx,
                    ..
                } => {
                    let _ = write!(
                        detail_out,
                        "{actor}#{op_idx} r{dst_reg} := r{obj_reg}.f{field_idx}"
                    );
                }
                LegalMutatorOp::StoreField {
                    obj_reg,
                    field_idx,
                    val_reg,
                    ..
                } => match val_reg {
                    Some(vr) => {
                        let _ = write!(
                            detail_out,
                            "{actor}#{op_idx} r{obj_reg}.f{field_idx} := r{vr}"
                        );
                    }
                    None => {
                        let _ = write!(
                            detail_out,
                            "{actor}#{op_idx} r{obj_reg}.f{field_idx} := null"
                        );
                    }
                },
                LegalMutatorOp::ClearReg { dst_reg, .. } => {
                    let _ = write!(detail_out, "{actor}#{op_idx} r{dst_reg} := null");
                }
                LegalMutatorOp::ComputeStep { .. } => {
                    let _ = write!(detail_out, "{actor}#{op_idx} ComputeStep");
                }
                LegalMutatorOp::PollSafepoint { .. } => {
                    let _ = write!(detail_out, "{actor}#{op_idx} PollSafepoint");
                }
            }
            (actor, op.short_tag())
        }
        ExecutedOp::Collector(cop) => {
            match cop {
                CollectorOp::RequestSafepoint(SafepointTarget::AllFibers(r)) => {
                    let _ = write!(detail_out, "RequestSafepoint(AllFibers({}))", reason_str(r));
                }
                CollectorOp::RequestSafepoint(SafepointTarget::Fiber(f)) => {
                    let _ = write!(detail_out, "RequestSafepoint(Fiber(M{f}))");
                }
                CollectorOp::ScanGlobalsStw => {
                    detail_out.push_str_clamped("ScanGlobalsStw (STW)");
                }
                CollectorOp::ScanAllStacksStw => {
                    detail_out.push_str_clamped("ScanAllStacksStw (STW)");
                }
                CollectorOp::ScanFiber { fiber } => {
                    let _ = write!(detail_out, "ScanFiber(M{fiber})");
                }
                CollectorOp::PopMarkGray { popped } => {
                    let _ = write!(
                        detail_out,
                        "PopMarkGray(slot {}, ep {})",
                        popped.slot, popped.epoch
                    );
                }
                CollectorOp::RescanFiberStw { fiber } => {
                    let _ = write!(detail_out, "RescanFiberStw(M{fiber})");
                }
                CollectorOp::MarkTermDrainPop { popped } => {
                    let _ = write!(
                        detail_out,
                        "MarkTermDrainPop(slot {}, ep {})",
                        popped.slot, popped.epoch
                    );
                }
                CollectorOp::MarkTermAbortStw => {
                    detail_out.push_str_clamped("MarkTermAbortStw -> return to Marking");
                }
                CollectorOp::MarkTermFinishStw => {
                    detail_out.push_str_clamped("MarkTermFinishStw -> enter Sweep");
                }
                CollectorOp::SweepSlot { slot } => {
                    let _ = write!(detail_out, "SweepSlot({slot})");
                }
                CollectorOp::MinorScavenge {
                    promoted_count,
                    slots_scanned,
                } => {
                    let _ = write!(
                        detail_out,
                        "MinorScavenge (STW: promoted {promoted_count}, scanned {slots_scanned} old slots)"
                    );
                }
            }
            ("C", cop.short_tag())
        }
    }
}

/// Operation-accurate cause for a classified safety fault (never leaks `SweptLiveObject` on nursery reclaim).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafetyFaultCause {
    MajorSweep,
    NurseryReclaim,
    UnknownReclaim,
    StaleUnforwarded { promoted_to: ObjRef },
    UntrackedInvalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProjectedSafetyFault {
    pub target: ObjRef,
    pub alloc_seq: Option<u32>,
    pub freed_at_step: Option<u32>,
    pub bad_edge_src: EdgeSrc,
    pub cause: SafetyFaultCause,
    pub ordinal: u16,
}

/// Direct evidence for why weak protection is missing on the active step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeakTransitionCause {
    ClearedHeapLink {
        src_slot: u16,
        src_label_id: u16,
        field: u8,
        target: ObjRef,
        target_label_id: u16,
    },
    ClearedGrayRoot {
        root_src: EdgeSrc,
        target: ObjRef,
        target_label_id: u16,
    },
    AllocWhiteInScannedReg {
        fiber: u8,
        reg: u8,
        target: ObjRef,
        target_label_id: u16,
    },
    HeldByScannedReg {
        fiber: u8,
        reg: u8,
        target: ObjRef,
        target_label_id: u16,
    },
    MissingProtection {
        target: ObjRef,
        target_label_id: u16,
    },
}

/// Recorded outcome summary for a completed major cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CycleEndProjection {
    pub cycle: u32,
    pub retained_count: u16,
    pub floating_count: u16,
    pub safety_fault_count: u32,
    pub precision_fault_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepProjectionInput<'a> {
    pub step_index: u32,
    pub policy: CollectorPolicy,
    pub executed_op: ExecutedOp,
    pub phase: CollectorPhase,
    pub fiber_fault: Option<VmFault>,
    pub newly_classified: &'a [ProjectedSafetyFault],
    pub persistent_bad_ref_count: u16,
    pub first_persistent_bad_target: Option<(ObjRef, SafetyFaultCause)>,
    pub precision_faults: &'a [PrecisionFault],
    pub warning: Option<CollectorWarning>,
    pub card_coverage: CardCoverageStatus,
    pub missing_dirty_cards: &'a [u16],
    pub strong_status: StrongStatus,
    pub weak_status: WeakStatus,
    pub weak_cause: Option<WeakTransitionCause>,
    pub cycle_end: Option<CycleEndProjection>,
}

/// Nine-level total headline precedence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FactLevel {
    VmExecutionFault = 1,
    SafetyViolation = 2,
    PrecisionFault = 3,
    StarvationWarning = 4,
    CardCoverageBreach = 5,
    WeakLoss = 6,
    StrongBreach = 7,
    CycleSummary = 8,
    OperationDetail = 9,
}

impl FactLevel {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Capacity covers the theoretical maximum simultaneous facts on any legal step:
/// 1 VM fault + 272 newly classified bad edges + 192 precision faults + 6 lower-level facts = 471 <= 512.
/// If a synthetic caller ever exceeds 512 facts, the final slot records an explicit `OverflowSummary`
/// fact so evidence is never dropped silently.
pub const MAX_PROJECTED_FACTS: usize = 512;

#[derive(Clone, Copy)]
pub struct ProjectedFact {
    pub level: FactLevel,
    pub kind: &'static str,
    pub ordinal: u16,
    pub summary: FixedText<224>,
}

/// Complete single-source projection driving every UI & accessibility surface.
#[derive(Clone, Copy)]
pub struct StepProjection {
    pub actor: &'static str,
    pub op_tag: &'static str,
    pub header: FixedText<160>,
    pub headline_level: FactLevel,
    pub headline: FixedText<256>,
    pub fault_badge: FixedText<160>,
    pub has_fault_badge: bool,
    pub assertive_alert: FixedText<160>,
    pub has_assertive_alert: bool,
    pub polite_summary: FixedText<320>,
    pub facts: [ProjectedFact; MAX_PROJECTED_FACTS],
    pub fact_count: usize,
}

pub fn slot_fault_kind_and_label(
    occupied: bool,
    is_uaf_target: bool,
    executed_op: ExecutedOp,
    bad_cause: Option<SafetyFaultCause>,
    weak_fatal_target: bool,
    strong_breach_target: bool,
) -> (Option<&'static str>, Option<&'static str>) {
    if !occupied {
        if is_uaf_target {
            return match executed_op {
                ExecutedOp::Mutator {
                    op: LegalMutatorOp::LoadField { .. },
                    ..
                } => (Some("UAF_READ_FAULT"), Some("UAF read failed")),
                ExecutedOp::Mutator {
                    op: LegalMutatorOp::StoreField { .. },
                    ..
                } => (Some("UAF_WRITE_FAULT"), Some("UAF write failed")),
                _ => (Some("UAF_ACCESS_FAULT"), Some("UAF access failed")),
            };
        }
        return match bad_cause {
            Some(SafetyFaultCause::MajorSweep) => {
                (Some("SWEPT_LIVE_TARGET"), Some("live object swept"))
            }
            Some(SafetyFaultCause::NurseryReclaim) => (
                Some("NURSERY_RECLAIMED_LIVE"),
                Some("live object reclaimed by nursery collection"),
            ),
            Some(SafetyFaultCause::UnknownReclaim) => {
                (Some("RECLAIMED_LIVE_TARGET"), Some("live object reclaimed"))
            }
            Some(SafetyFaultCause::StaleUnforwarded { .. }) => (
                Some("STALE_UNFORWARDED_REF"),
                Some("stale unforwarded reference"),
            ),
            Some(SafetyFaultCause::UntrackedInvalid) => {
                (Some("INVALID_REF_TARGET"), Some("invalid reference"))
            }
            None => (None, None),
        };
    }

    if is_uaf_target {
        return match executed_op {
            ExecutedOp::Mutator {
                op: LegalMutatorOp::LoadField { .. },
                ..
            } => (
                Some("UAF_READ_FAULT"),
                Some("UAF read failed (epoch mismatch)"),
            ),
            ExecutedOp::Mutator {
                op: LegalMutatorOp::StoreField { .. },
                ..
            } => (
                Some("UAF_WRITE_FAULT"),
                Some("UAF write failed (epoch mismatch)"),
            ),
            _ => (Some("ABA_EPOCH_MISMATCH"), Some("stale epoch mismatch")),
        };
    }
    if let Some(cause) = bad_cause {
        return match cause {
            SafetyFaultCause::StaleUnforwarded { .. } => (
                Some("STALE_UNFORWARDED_REF"),
                Some("stale unforwarded reference"),
            ),
            SafetyFaultCause::UntrackedInvalid => (
                Some("INVALID_REF_TARGET"),
                Some("invalid reference (epoch mismatch)"),
            ),
            _ => (Some("ABA_EPOCH_MISMATCH"), Some("stale epoch mismatch")),
        };
    }
    if weak_fatal_target {
        return (Some("WEAK_FATAL"), Some("unprotected white target"));
    }
    if strong_breach_target {
        return (Some("STRONG_BREACH"), Some("Black->White edge"));
    }
    (None, None)
}

fn push_fact(
    facts: &mut [ProjectedFact; MAX_PROJECTED_FACTS],
    count: &mut usize,
    overflow_count: &mut usize,
    level: FactLevel,
    kind: &'static str,
    ordinal: u16,
    summary: FixedText<224>,
) {
    if *count < MAX_PROJECTED_FACTS {
        facts[*count] = ProjectedFact {
            level,
            kind,
            ordinal,
            summary,
        };
        *count += 1;
    } else {
        *overflow_count += 1;
    }
}

fn write_root_name(out: &mut impl Write, src: EdgeSrc) {
    match src {
        EdgeSrc::Global(idx) => {
            let _ = write!(out, "G{idx}");
        }
        EdgeSrc::FiberReg { fiber, reg } => {
            let _ = write!(out, "M{fiber}.r{reg}");
        }
        EdgeSrc::HeapField { obj, field } => {
            let _ = write!(out, "slot({},ep{}).f{field}", obj.slot, obj.epoch);
        }
    }
}

fn is_monitor_active(phase: CollectorPhase) -> bool {
    matches!(
        phase,
        CollectorPhase::MarkStartStw
            | CollectorPhase::Marking
            | CollectorPhase::WaitingForMarkTerm
            | CollectorPhase::MarkTermStw
    )
}

pub fn project_step(inp: &StepProjectionInput<'_>) -> StepProjection {
    let mut header = FixedText::<160>::new();
    let (actor, op_tag) = format_executed_op_parts(inp.executed_op, &mut header);

    let empty_fact = ProjectedFact {
        level: FactLevel::OperationDetail,
        kind: "OperationDetail",
        ordinal: 0,
        summary: FixedText::new(),
    };
    let mut facts = [empty_fact; MAX_PROJECTED_FACTS];
    let mut fact_count = 0usize;
    let mut overflow_count = 0usize;

    let mut fault_badge = FixedText::<160>::new();
    let mut has_fault_badge = false;
    let mut assertive_alert = FixedText::<160>::new();
    let mut has_assertive_alert = false;

    // Level 1: Observed VM / execution fault
    if let Some(vf) = inp.fiber_fault {
        let mut s = FixedText::<224>::new();
        let mut badge = FixedText::<160>::new();
        let kind = match vf {
            VmFault::UseAfterFree(r) => match inp.executed_op {
                ExecutedOp::Mutator {
                    op: LegalMutatorOp::LoadField { .. },
                    ..
                } => {
                    let _ = write!(
                        s,
                        "Observed checked read failed: LoadField dereferenced invalid slot ({}, ep {}) and halted with UseAfterFree.",
                        r.slot, r.epoch
                    );
                    let _ = write!(
                        badge,
                        "VM FAULT: checked read UseAfterFree at slot ({}, ep {})",
                        r.slot, r.epoch
                    );
                    "VmUseAfterFreeRead"
                }
                ExecutedOp::Mutator {
                    op: LegalMutatorOp::StoreField { .. },
                    ..
                } => {
                    let _ = write!(
                        s,
                        "Observed checked write failed: StoreField targeted invalid slot ({}, ep {}) and halted with UseAfterFree.",
                        r.slot, r.epoch
                    );
                    let _ = write!(
                        badge,
                        "VM FAULT: checked write UseAfterFree at slot ({}, ep {})",
                        r.slot, r.epoch
                    );
                    "VmUseAfterFreeWrite"
                }
                _ => {
                    let _ = write!(
                        s,
                        "Observed checked access failed on invalid slot ({}, ep {}) and halted with UseAfterFree.",
                        r.slot, r.epoch
                    );
                    let _ = write!(
                        badge,
                        "VM FAULT: UseAfterFree at slot ({}, ep {})",
                        r.slot, r.epoch
                    );
                    "VmUseAfterFree"
                }
            },
            VmFault::OutOfMemory => {
                s.push_str_clamped(
                    "Observed allocation halt: unified arena has zero free slots; mutator halted fail-closed with OutOfMemory.",
                );
                badge.push_str_clamped("VM FAULT: OutOfMemory");
                "VmOutOfMemory"
            }
            VmFault::OldGenPromotionExhausted { needed, available } => {
                let _ = write!(
                    s,
                    "Observed scavenge halt: atomic pre-flight capacity check aborted MinorScavenge ({needed} live young > {available} free old) with zero partial movement."
                );
                let _ = write!(
                    badge,
                    "VM FAULT: OldGenPromotionExhausted ({needed} > {available})"
                );
                "VmOldGenPromotionExhausted"
            }
            VmFault::InvalidRegisterRef { fiber, reg } => match inp.executed_op {
                ExecutedOp::Mutator {
                    op: LegalMutatorOp::LoadField { .. },
                    ..
                } => {
                    let _ = write!(
                        s,
                        "Observed null read fault: LoadField saw null in M{fiber}.r{reg}."
                    );
                    let _ = write!(badge, "VM FAULT: null read on M{fiber}.r{reg}");
                    "VmNullRead"
                }
                ExecutedOp::Mutator {
                    op: LegalMutatorOp::StoreField { .. },
                    ..
                } => {
                    let _ = write!(
                        s,
                        "Observed null write fault: StoreField saw null in M{fiber}.r{reg}."
                    );
                    let _ = write!(badge, "VM FAULT: null write on M{fiber}.r{reg}");
                    "VmNullWrite"
                }
                _ => {
                    let _ = write!(
                        s,
                        "Observed null dereference fault: M{fiber}.r{reg} was null."
                    );
                    let _ = write!(badge, "VM FAULT: InvalidRegisterRef(M{fiber}.r{reg})");
                    "VmInvalidRegisterRef"
                }
            },
        };
        push_fact(
            &mut facts,
            &mut fact_count,
            &mut overflow_count,
            FactLevel::VmExecutionFault,
            kind,
            0,
            s,
        );
        if !has_fault_badge {
            fault_badge = badge;
            has_fault_badge = true;
        }
        if !has_assertive_alert {
            assertive_alert = badge;
            has_assertive_alert = true;
        }
    }

    // Level 2: Newly classified safety violation(s) (stable order: event ordinal, then source identity)
    for (idx, sf) in inp.newly_classified.iter().enumerate() {
        let mut s = FixedText::<224>::new();
        let mut badge = FixedText::<160>::new();
        let kind = match sf.cause {
            SafetyFaultCause::NurseryReclaim => {
                if let ExecutedOp::Collector(CollectorOp::MinorScavenge {
                    promoted_count,
                    slots_scanned,
                }) = inp.executed_op
                {
                    let _ = write!(
                        s,
                        "Live object reclaimed by nursery collection: MinorScavenge promoted {promoted_count} young survivor(s) and scanned {slots_scanned} old slot(s), reclaiming reachable slot ({}, ep {}) with no failed mutator access observed yet.",
                        sf.target.slot, sf.target.epoch
                    );
                } else {
                    let _ = write!(
                        s,
                        "Live object reclaimed by nursery collection: reachable slot ({}, ep {}) was reclaimed with no failed mutator access observed yet.",
                        sf.target.slot, sf.target.epoch
                    );
                }
                let _ = write!(
                    badge,
                    "SAFETY FAULT: live object reclaimed by nursery collection at slot ({}, ep {})",
                    sf.target.slot, sf.target.epoch
                );
                "SafetyNurseryReclaimedLive"
            }
            SafetyFaultCause::MajorSweep => {
                let _ = write!(
                    s,
                    "Live object swept: SweepSlot({}) reclaimed reachable slot ({}, ep {}) with no failed mutator access observed yet.",
                    sf.target.slot, sf.target.slot, sf.target.epoch
                );
                let _ = write!(
                    badge,
                    "SAFETY FAULT: live object swept at slot ({}, ep {})",
                    sf.target.slot, sf.target.epoch
                );
                "SafetySweptLive"
            }
            SafetyFaultCause::UnknownReclaim => {
                let _ = write!(
                    s,
                    "Live object reclaimed: reachable slot ({}, ep {}) was reclaimed with no failed mutator access observed yet.",
                    sf.target.slot, sf.target.epoch
                );
                let _ = write!(
                    badge,
                    "SAFETY FAULT: live object reclaimed at slot ({}, ep {})",
                    sf.target.slot, sf.target.epoch
                );
                "SafetyReclaimedLive"
            }
            SafetyFaultCause::StaleUnforwarded { promoted_to } => {
                let _ = write!(
                    s,
                    "Stale unforwarded reference: clean OldGen card kept unforwarded nursery ref ({}, ep {}) after promotion to ({}, ep {}).",
                    sf.target.slot, sf.target.epoch, promoted_to.slot, promoted_to.epoch
                );
                let _ = write!(
                    badge,
                    "SAFETY FAULT: stale unforwarded ref ({},{}) -> ({},{})",
                    sf.target.slot, sf.target.epoch, promoted_to.slot, promoted_to.epoch
                );
                "SafetyStaleUnforwardedRef"
            }
            SafetyFaultCause::UntrackedInvalid => {
                let _ = write!(
                    s,
                    "Invalid reference: reachable edge targets never-occupied or invalid slot ({}, ep {}).",
                    sf.target.slot, sf.target.epoch
                );
                let _ = write!(
                    badge,
                    "SAFETY FAULT: invalid reference to slot ({}, ep {})",
                    sf.target.slot, sf.target.epoch
                );
                "SafetyInvalidReference"
            }
        };
        push_fact(
            &mut facts,
            &mut fact_count,
            &mut overflow_count,
            FactLevel::SafetyViolation,
            kind,
            sf.ordinal.max(idx as u16),
            s,
        );
        if !has_fault_badge {
            fault_badge = badge;
            has_fault_badge = true;
        }
        if !has_assertive_alert {
            assertive_alert = badge;
            has_assertive_alert = true;
        }
    }

    // Level 3: Precision fault(s) at cycle end (visible banner, NOT assertive!)
    for (idx, pf) in inp.precision_faults.iter().enumerate() {
        let mut s = FixedText::<224>::new();
        let (kind, badge_label, target, seq, cycle) = match *pf {
            PrecisionFault::OverRetainedGarbage {
                target,
                alloc_seq,
                cycle,
            } => (
                "PrecisionOverRetained",
                "PRECISION FAULT: OverRetainedGarbage",
                target,
                alloc_seq,
                cycle,
            ),
            PrecisionFault::QuiescentFloatingGarbage {
                target,
                alloc_seq,
                cycle,
            } => (
                "PrecisionQuiescentFloating",
                "PRECISION FAULT: QuiescentFloatingGarbage",
                target,
                alloc_seq,
                cycle,
            ),
            PrecisionFault::CrossCycleFloatingRetention {
                target,
                alloc_seq,
                cycle,
            } => (
                "PrecisionCrossCycleFloating",
                "PRECISION FAULT: CrossCycleFloatingRetention",
                target,
                alloc_seq,
                cycle,
            ),
        };
        let _ = write!(
            s,
            "Precision fault in cycle {cycle}: {badge_label} at slot ({}, ep {}) (seq #{seq}).",
            target.slot, target.epoch
        );
        push_fact(
            &mut facts,
            &mut fact_count,
            &mut overflow_count,
            FactLevel::PrecisionFault,
            kind,
            idx as u16,
            s,
        );
        if !has_fault_badge {
            fault_badge.clear();
            fault_badge.push_str_clamped(badge_label);
            has_fault_badge = true;
        }
    }

    // Level 4: Starvation warning (non-assertive!)
    if let Some(CollectorWarning::SafepointStarvation { fiber, wait_ops }) = inp.warning {
        let mut s = FixedText::<224>::new();
        let _ = write!(
            s,
            "Safepoint starvation warning: M{fiber} executed {wait_ops} mutator ops (> 16 threshold) without polling safepoint."
        );
        push_fact(
            &mut facts,
            &mut fact_count,
            &mut overflow_count,
            FactLevel::StarvationWarning,
            "StarvationWarning",
            0,
            s,
        );
    }

    // Level 5: Dirty-card coverage breach (non-assertive!)
    if inp.card_coverage == CardCoverageStatus::Breach {
        let mut s = FixedText::<224>::new();
        s.push_str_clamped(
            "Dirty-card coverage breach: OldGen->Nursery pointer exists in clean card [",
        );
        for (i, &c) in inp.missing_dirty_cards.iter().enumerate() {
            if i > 0 {
                s.push_str_clamped(", ");
            }
            let _ = write!(s, "{c}");
        }
        s.push_str_clamped("] while card barrier is disabled.");
        push_fact(
            &mut facts,
            &mut fact_count,
            &mut overflow_count,
            FactLevel::CardCoverageBreach,
            "CardCoverageBreach",
            0,
            s,
        );
    }

    // Level 6 & 7: Weak / Strong tri-color invariants — STRICTLY only in active monitor phases!
    if is_monitor_active(inp.phase) {
        if inp.weak_status == WeakStatus::Fatal {
            let mut s = FixedText::<224>::new();
            let kind = match inp.weak_cause {
                Some(WeakTransitionCause::ClearedHeapLink {
                    src_slot,
                    src_label_id,
                    field,
                    target,
                    target_label_id,
                }) => {
                    s.push_str_clamped("Weak tri-color invariant lost: clearing heap link ");
                    write_object_label(&mut s, src_label_id, src_slot);
                    let _ = write!(s, ".f{field} removed the last Gray path, leaving White ");
                    write_object_label(&mut s, target_label_id, target.slot);
                    s.push_str_clamped(" reachable only from already-scanned Black objects.");
                    "WeakLossHeapClear"
                }
                Some(WeakTransitionCause::ClearedGrayRoot {
                    root_src,
                    target,
                    target_label_id,
                }) => {
                    s.push_str_clamped(
                        "Weak tri-color invariant lost: root protection was lost when ",
                    );
                    write_root_name(&mut s, root_src);
                    s.push_str_clamped(" cleared its reference to White ");
                    write_object_label(&mut s, target_label_id, target.slot);
                    s.push_str_clamped(
                        ", leaving it reachable only from already-scanned Black objects.",
                    );
                    "WeakLossRootProtection"
                }
                Some(WeakTransitionCause::AllocWhiteInScannedReg {
                    fiber,
                    reg,
                    target,
                    target_label_id,
                }) => {
                    s.push_str_clamped("Weak tri-color invariant unprotected: White ");
                    write_object_label(&mut s, target_label_id, target.slot);
                    let _ = write!(
                        s,
                        " was allocated into already-scanned register M{fiber}.r{reg} with no Gray protector."
                    );
                    "WeakUnprotectedWhiteAllocInScannedReg"
                }
                Some(WeakTransitionCause::HeldByScannedReg {
                    fiber,
                    reg,
                    target,
                    target_label_id,
                }) => {
                    s.push_str_clamped("Weak tri-color invariant unprotected: White ");
                    write_object_label(&mut s, target_label_id, target.slot);
                    let _ = write!(
                        s,
                        " is held by already-scanned register M{fiber}.r{reg} with no active Gray protector."
                    );
                    "WeakUnprotectedScannedReg"
                }
                Some(WeakTransitionCause::MissingProtection {
                    target,
                    target_label_id,
                }) => {
                    s.push_str_clamped("Weak tri-color invariant unprotected: White ");
                    write_object_label(&mut s, target_label_id, target.slot);
                    s.push_str_clamped(
                        " is currently reachable from already-scanned Black sources with no active Gray protector.",
                    );
                    "WeakMissingProtection"
                }
                None => {
                    s.push_str_clamped(
                        "Weak tri-color invariant unprotected: White object is currently reachable from already-scanned Black sources with no active Gray protector.",
                    );
                    "WeakMissingProtection"
                }
            };
            push_fact(
                &mut facts,
                &mut fact_count,
                &mut overflow_count,
                FactLevel::WeakLoss,
                kind,
                0,
                s,
            );
        } else if inp.strong_status == StrongStatus::Breach {
            let mut s = FixedText::<224>::new();
            s.push_str_clamped(
                "Strong tri-color breached (Black->White edge), while Weak protection still holds via an active Gray or GrayRoot protector.",
            );
            push_fact(
                &mut facts,
                &mut fact_count,
                &mut overflow_count,
                FactLevel::StrongBreach,
                "StrongBreach",
                0,
                s,
            );
        }
    }

    let has_step_fault = inp.fiber_fault.is_some()
        || !inp.newly_classified.is_empty()
        || !inp.precision_faults.is_empty()
        || inp.persistent_bad_ref_count > 0;

    // Level 8: Cycle summary computed strictly from recorded cycle safety & precision outcomes.
    if let Some(ce) = inp.cycle_end {
        let mut s = FixedText::<224>::new();
        let any_safety = ce.safety_fault_count > 0
            || inp.persistent_bad_ref_count > 0
            || !inp.newly_classified.is_empty();
        let any_prec = ce.precision_fault_count > 0 || !inp.precision_faults.is_empty();
        let any_vm = inp.fiber_fault.is_some();
        if any_safety || any_prec || any_vm {
            let _ = write!(
                s,
                "Major cycle {} complete: retained {} object(s)",
                ce.cycle, ce.retained_count
            );
            if ce.floating_count > 0 {
                let _ = write!(s, " ({} floating)", ce.floating_count);
            }
            let _ = write!(
                s,
                "; recorded {} safety fault(s), {} precision fault(s)",
                ce.safety_fault_count, ce.precision_fault_count
            );
            if inp.persistent_bad_ref_count > 0 {
                let _ = write!(
                    s,
                    ", {} persistent invalid reference(s)",
                    inp.persistent_bad_ref_count
                );
            }
            s.push_str_clamped(".");
        } else if ce.floating_count > 0 {
            let _ = write!(
                s,
                "Major cycle {} complete: retained {} object(s), including {} admissible floating object(s).",
                ce.cycle, ce.retained_count, ce.floating_count
            );
        } else {
            let _ = write!(
                s,
                "Major cycle {} complete: retained {} live object(s), 0 safety or precision faults.",
                ce.cycle, ce.retained_count
            );
        }
        push_fact(
            &mut facts,
            &mut fact_count,
            &mut overflow_count,
            FactLevel::CycleSummary,
            "CycleSummary",
            0,
            s,
        );
    }

    // Level 9: Operation detail computed strictly from actual step facts.
    // Never emits "0 safety faults observed" or "verified safe" when any fault or persistent bad ref exists,
    // and emits "with forwarding" ONLY when `promoted_count > 0`.
    {
        let mut s = FixedText::<224>::new();
        match inp.executed_op {
            ExecutedOp::Initial => {
                if inp.persistent_bad_ref_count > 0 {
                    if let Some((t, SafetyFaultCause::UntrackedInvalid)) =
                        inp.first_persistent_bad_target
                    {
                        let _ = write!(
                            s,
                            "Initial heap contains invalid reference to never-occupied slot ({}, ep {}).",
                            t.slot, t.epoch
                        );
                    } else {
                        let _ = write!(
                            s,
                            "Initial heap contains {} invalid reachable reference(s).",
                            inp.persistent_bad_ref_count
                        );
                    }
                } else {
                    let _ = write!(
                        s,
                        "Initial capability-safe heap before concurrent {} collection.",
                        inp.policy.barrier.as_str()
                    );
                }
            }
            ExecutedOp::Collector(CollectorOp::MarkTermAbortStw) => {
                s.push_str_clamped(
                    "Worklist gained Gray item while rescan=false: MarkTermAbortStw unparked fibers and returned to Marking.",
                );
            }
            ExecutedOp::Collector(CollectorOp::MinorScavenge {
                promoted_count,
                slots_scanned,
            }) => {
                let fwd = if promoted_count > 0 {
                    " with forwarding"
                } else {
                    ""
                };
                if has_step_fault {
                    let _ = write!(
                        s,
                        "Nursery collection promoted {promoted_count} young survivor(s){fwd} after scanning {slots_scanned} dirty-card OldGen slot(s); fault recorded above."
                    );
                } else {
                    let _ = write!(
                        s,
                        "Nursery collection promoted {promoted_count} young survivor(s){fwd} after scanning {slots_scanned} dirty-card OldGen slot(s); 0 safety faults observed."
                    );
                }
            }
            ExecutedOp::Collector(CollectorOp::PopMarkGray { popped }) => {
                if has_step_fault {
                    let _ = write!(
                        s,
                        "PopMarkGray marked slot ({}, ep {}) Black and scanned its outgoing fields.",
                        popped.slot, popped.epoch
                    );
                } else {
                    let _ = write!(
                        s,
                        "PopMarkGray marked slot ({}, ep {}) Black and scanned its outgoing fields; verified safe.",
                        popped.slot, popped.epoch
                    );
                }
            }
            _ => {
                if inp.fiber_fault.is_some()
                    || !inp.newly_classified.is_empty()
                    || !inp.precision_faults.is_empty()
                {
                    let _ = write!(s, "Executed {}; fault recorded above.", header.as_str());
                } else if inp.persistent_bad_ref_count > 0 {
                    if let Some((t, cause)) = inp.first_persistent_bad_target {
                        let desc = match cause {
                            SafetyFaultCause::NurseryReclaim => "reclaimed nursery slot",
                            SafetyFaultCause::MajorSweep => "swept slot",
                            SafetyFaultCause::StaleUnforwarded { .. } => "unforwarded slot",
                            SafetyFaultCause::UntrackedInvalid => "never-occupied invalid slot",
                            SafetyFaultCause::UnknownReclaim => "reclaimed slot",
                        };
                        let _ = write!(
                            s,
                            "Executed {}; persistent invalid reference to {desc} ({}, ep {}) remains visible.",
                            header.as_str(),
                            t.slot,
                            t.epoch
                        );
                    } else {
                        let _ = write!(
                            s,
                            "Executed {}; {} persistent invalid reference(s) remain visible.",
                            header.as_str(),
                            inp.persistent_bad_ref_count
                        );
                    }
                } else {
                    s.push_str_clamped(
                        "Atomic single-micro-op step verified safe by collector-blind SafetyOracle.",
                    );
                }
            }
        }
        push_fact(
            &mut facts,
            &mut fact_count,
            &mut overflow_count,
            FactLevel::OperationDetail,
            "OperationDetail",
            0,
            s,
        );
    }

    // Also include a secondary fact for persistent invalid references when coexisting with a Level 1 VM fault.
    if inp.fiber_fault.is_some()
        && inp.newly_classified.is_empty()
        && inp.persistent_bad_ref_count > 0
    {
        if let Some((t, cause)) = inp.first_persistent_bad_target {
            let mut s = FixedText::<224>::new();
            let desc = match cause {
                SafetyFaultCause::NurseryReclaim => "nursery-reclaimed slot",
                SafetyFaultCause::MajorSweep => "swept slot",
                SafetyFaultCause::StaleUnforwarded { .. } => "stale unforwarded slot",
                SafetyFaultCause::UntrackedInvalid => "never-occupied invalid slot",
                SafetyFaultCause::UnknownReclaim => "reclaimed slot",
            };
            let _ = write!(
                s,
                "Persistent invalid reference remains reachable to {desc} ({}, ep {}) ({} bad edge(s)).",
                t.slot, t.epoch, inp.persistent_bad_ref_count
            );
            push_fact(
                &mut facts,
                &mut fact_count,
                &mut overflow_count,
                FactLevel::OperationDetail,
                "PersistentInvalidReference",
                1,
                s,
            );
        }
    }

    // If a synthetic caller ever exceeded MAX_PROJECTED_FACTS, replace the reserved last slot with an
    // explicit overflow count fact so no evidence is ever dropped silently.
    if overflow_count > 0 {
        let mut s = FixedText::<224>::new();
        let omitted = overflow_count + 1;
        let _ = write!(s, "{omitted} more observed fact(s) omitted.");
        facts[MAX_PROJECTED_FACTS - 1] = ProjectedFact {
            level: FactLevel::OperationDetail,
            kind: "OverflowSummary",
            ordinal: 0,
            summary: s,
        };
        fact_count = MAX_PROJECTED_FACTS;
    }

    // Headline is strictly facts[0] (facts were pushed in exact 9-level order!)
    let headline_level = facts[0].level;
    let mut headline = FixedText::<256>::new();
    headline.push_str_clamped(facts[0].summary.as_str());

    let mut polite_summary = FixedText::<320>::new();
    let _ = write!(
        polite_summary,
        "Step {} ({}). {}",
        inp.step_index,
        header.as_str(),
        headline.as_str()
    );

    StepProjection {
        actor,
        op_tag,
        header,
        headline_level,
        headline,
        fault_badge,
        has_fault_badge,
        assertive_alert,
        has_assertive_alert,
        polite_summary,
        facts,
        fact_count,
    }
}
