#[cfg(not(target_arch = "wasm32"))]
use std::collections::{BTreeSet, VecDeque};

#[cfg(not(target_arch = "wasm32"))]
use crate::arena::{
    Arena, CardState, SlotState, TriColor, MAX_FIBERS_CAPACITY, NUM_FIBER_REGS, NUM_GLOBALS,
    NUM_OBJECT_FIELDS,
};
use crate::arena::{EdgeSrc, ObjRef};
#[cfg(not(target_arch = "wasm32"))]
use crate::vm::{CollectorPhase, RootColor};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrongStatus {
    NotApplicable,
    Ok,
    Breach,
}

impl StrongStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "NotApplicable",
            Self::Ok => "Ok",
            Self::Breach => "Breach",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeakStatus {
    NotApplicable,
    Ok,
    Fatal,
}

impl WeakStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "NotApplicable",
            Self::Ok => "Ok",
            Self::Fatal => "Fatal",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardCoverageStatus {
    NotApplicable,
    Ok,
    Breach,
}

impl CardCoverageStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "NotApplicable",
            Self::Ok => "Ok",
            Self::Breach => "Breach",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PointerEdge {
    pub src: EdgeSrc,
    pub target: ObjRef,
}

/// Root-aware Strong and Weak tri-color invariant evaluation at a single VM step.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvariantReport {
    pub strong_status: StrongStatus,
    pub strong_breach_edges: Vec<PointerEdge>,
    pub weak_status: WeakStatus,
    pub fatal_unguarded_edges: Vec<PointerEdge>,
    pub card_coverage_status: CardCoverageStatus,
    pub missing_dirty_cards: Vec<u16>,
}

#[cfg(not(target_arch = "wasm32"))]
impl InvariantReport {
    pub fn not_applicable() -> Self {
        Self {
            strong_status: StrongStatus::NotApplicable,
            strong_breach_edges: Vec::new(),
            weak_status: WeakStatus::NotApplicable,
            fatal_unguarded_edges: Vec::new(),
            card_coverage_status: CardCoverageStatus::NotApplicable,
            missing_dirty_cards: Vec::new(),
        }
    }
}

/// Precision fault raised at major sweep completion if floating garbage exceeds its
/// theoretical envelope or violates quiescent / 1-cycle reclamation bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrecisionFault {
    OverRetainedGarbage {
        target: ObjRef,
        alloc_seq: u32,
        cycle: u32,
    },
    QuiescentFloatingGarbage {
        target: ObjRef,
        alloc_seq: u32,
        cycle: u32,
    },
    CrossCycleFloatingRetention {
        target: ObjRef,
        alloc_seq: u32,
        cycle: u32,
    },
}

/// Summary computed once at `Sweep` completion (`t_sweep_end(c)`).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleEndReport {
    pub cycle: u32,
    pub retained: Vec<(ObjRef, u32)>,
    pub floating_garbage: Vec<(ObjRef, u32)>,
    pub pre_sweep_occupied_count: u16,
    pub precision_faults: Vec<PrecisionFault>,
}

/// Input view passed to `InvariantMonitor` for root-aware Strong/Weak evaluation.
#[cfg(not(target_arch = "wasm32"))]
pub struct MonitorStateView<'a> {
    pub phase: CollectorPhase,
    pub arena: &'a Arena,
    pub globals: &'a [Option<ObjRef>; NUM_GLOBALS],
    pub global_root_color: RootColor,
    pub fiber_regs: &'a [[Option<ObjRef>; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
    pub fiber_root_colors: &'a [RootColor; MAX_FIBERS_CAPACITY],
    pub active_fibers: u8,
}

/// Root-aware tri-color invariant monitor and cycle-end precision verifier.
/// Separate from `SafetyOracle`: explains *why* tri-color invariants hold or fail.
#[cfg(not(target_arch = "wasm32"))]
pub struct InvariantMonitor;

#[cfg(not(target_arch = "wasm32"))]
impl InvariantMonitor {
    fn evaluate_card_coverage(arena: &Arena) -> (CardCoverageStatus, Vec<u16>) {
        let Some(gen_cfg) = arena.generational_config() else {
            return (CardCoverageStatus::NotApplicable, Vec::new());
        };
        let mut missing_set = BTreeSet::new();
        for slot_idx in usize::from(gen_cfg.nursery_slots)..usize::from(arena.total_slots()) {
            if let SlotState::Occupied { fields, .. } = arena.slots()[slot_idx] {
                let has_live_young_ref = fields
                    .iter()
                    .flatten()
                    .any(|t| t.slot < gen_cfg.nursery_slots && arena.is_valid_ref(*t));
                if has_live_young_ref {
                    if let Some(card_idx) = arena.card_index_for_slot(slot_idx as u16) {
                        if arena.card_state(card_idx) == Some(CardState::Clean) {
                            missing_set.insert(card_idx);
                        }
                    }
                }
            }
        }
        let missing: Vec<u16> = missing_set.into_iter().collect();
        let status = if missing.is_empty() {
            CardCoverageStatus::Ok
        } else {
            CardCoverageStatus::Breach
        };
        (status, missing)
    }

    pub fn evaluate_step(state: &MonitorStateView<'_>) -> InvariantReport {
        let (card_coverage_status, missing_dirty_cards) = Self::evaluate_card_coverage(state.arena);
        let monitor_active = matches!(
            state.phase,
            CollectorPhase::MarkStartStw
                | CollectorPhase::Marking
                | CollectorPhase::WaitingForMarkTerm
                | CollectorPhase::MarkTermStw
        );
        if !monitor_active {
            return InvariantReport {
                strong_status: StrongStatus::NotApplicable,
                strong_breach_edges: Vec::new(),
                weak_status: WeakStatus::NotApplicable,
                fatal_unguarded_edges: Vec::new(),
                card_coverage_status,
                missing_dirty_cards,
            };
        }

        let mut strong_breach_edges = Vec::new();
        let mut protected_white: BTreeSet<ObjRef> = BTreeSet::new();
        let mut white_queue: VecDeque<ObjRef> = VecDeque::new();

        for (g_idx, maybe_ref) in state.globals.iter().enumerate().take(NUM_GLOBALS) {
            if let Some(target) = *maybe_ref {
                if state.arena.color_of(target) == Some(TriColor::White) {
                    match state.global_root_color {
                        RootColor::BlackRoot => {
                            strong_breach_edges.push(PointerEdge {
                                src: EdgeSrc::Global(g_idx as u8),
                                target,
                            });
                        }
                        RootColor::GrayRoot => {
                            if protected_white.insert(target) {
                                white_queue.push_back(target);
                            }
                        }
                    }
                }
            }
        }

        let fiber_limit = usize::from(state.active_fibers).min(MAX_FIBERS_CAPACITY);
        for f_idx in 0..fiber_limit {
            let root_color = state.fiber_root_colors[f_idx];
            for (r_idx, maybe_ref) in state.fiber_regs[f_idx]
                .iter()
                .enumerate()
                .take(NUM_FIBER_REGS)
            {
                if let Some(target) = *maybe_ref {
                    if state.arena.color_of(target) == Some(TriColor::White) {
                        match root_color {
                            RootColor::BlackRoot => {
                                strong_breach_edges.push(PointerEdge {
                                    src: EdgeSrc::FiberReg {
                                        fiber: f_idx as u8,
                                        reg: r_idx as u8,
                                    },
                                    target,
                                });
                            }
                            RootColor::GrayRoot => {
                                if protected_white.insert(target) {
                                    white_queue.push_back(target);
                                }
                            }
                        }
                    }
                }
            }
        }

        for (slot_idx, slot_state) in state.arena.slots().iter().enumerate() {
            if let SlotState::Occupied {
                epoch,
                color,
                fields,
                ..
            } = *slot_state
            {
                let obj = ObjRef {
                    slot: slot_idx as u16,
                    epoch,
                };
                for (k_idx, maybe_target) in fields.iter().enumerate().take(NUM_OBJECT_FIELDS) {
                    if let Some(target) = *maybe_target {
                        if state.arena.color_of(target) == Some(TriColor::White) {
                            match color {
                                TriColor::Black => {
                                    strong_breach_edges.push(PointerEdge {
                                        src: EdgeSrc::HeapField {
                                            obj,
                                            field: k_idx as u8,
                                        },
                                        target,
                                    });
                                }
                                TriColor::Gray => {
                                    if protected_white.insert(target) {
                                        white_queue.push_back(target);
                                    }
                                }
                                TriColor::White => {}
                            }
                        }
                    }
                }
            }
        }

        while let Some(white_obj) = white_queue.pop_front() {
            for field_idx in 0..(NUM_OBJECT_FIELDS as u8) {
                if let Some(Some(child)) = state.arena.read_field(white_obj, field_idx) {
                    if state.arena.color_of(child) == Some(TriColor::White)
                        && protected_white.insert(child)
                    {
                        white_queue.push_back(child);
                    }
                }
            }
        }

        let fatal_unguarded_edges: Vec<PointerEdge> = strong_breach_edges
            .iter()
            .filter(|edge| !protected_white.contains(&edge.target))
            .copied()
            .collect();

        let strong_status = if strong_breach_edges.is_empty() {
            StrongStatus::Ok
        } else {
            StrongStatus::Breach
        };
        let weak_status = if fatal_unguarded_edges.is_empty() {
            WeakStatus::Ok
        } else {
            WeakStatus::Fatal
        };

        InvariantReport {
            strong_status,
            strong_breach_edges,
            weak_status,
            fatal_unguarded_edges,
            card_coverage_status,
            missing_dirty_cards,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_cycle_end(
        cycle: u32,
        retained: &[(ObjRef, u32)],
        live_at_sweep_end: &BTreeSet<ObjRef>,
        admissible_alloc_seqs: &BTreeSet<u32>,
        prev_cycle_floating_seqs: &BTreeSet<u32>,
        cycle_mutator_ops: u32,
        pre_sweep_occupied_count: u16,
    ) -> CycleEndReport {
        let mut floating_garbage = Vec::new();
        let mut precision_faults = Vec::new();

        for &(obj_ref, alloc_seq) in retained {
            if prev_cycle_floating_seqs.contains(&alloc_seq) {
                precision_faults.push(PrecisionFault::CrossCycleFloatingRetention {
                    target: obj_ref,
                    alloc_seq,
                    cycle,
                });
            }
            if !live_at_sweep_end.contains(&obj_ref) {
                floating_garbage.push((obj_ref, alloc_seq));
                if !admissible_alloc_seqs.contains(&alloc_seq) {
                    precision_faults.push(PrecisionFault::OverRetainedGarbage {
                        target: obj_ref,
                        alloc_seq,
                        cycle,
                    });
                }
                if cycle_mutator_ops == 0 {
                    precision_faults.push(PrecisionFault::QuiescentFloatingGarbage {
                        target: obj_ref,
                        alloc_seq,
                        cycle,
                    });
                }
            }
        }

        CycleEndReport {
            cycle,
            retained: retained.to_vec(),
            floating_garbage,
            pre_sweep_occupied_count,
            precision_faults,
        }
    }
}
