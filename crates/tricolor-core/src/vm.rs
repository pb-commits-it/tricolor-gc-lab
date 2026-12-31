#[cfg(not(target_arch = "wasm32"))]
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[cfg(not(target_arch = "wasm32"))]
use crate::arena::{
    Arena, CardState, PureHeapView, SlotState, TriColor, MAX_ACTIVE_FIBERS, NUM_FIBER_REGS,
    NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use crate::arena::{ObjRef, MAX_FIBERS_CAPACITY};
#[cfg(not(target_arch = "wasm32"))]
use crate::classifier::{ClassifiedFault, FaultClassifier, SlotAuditEvent};
#[cfg(not(target_arch = "wasm32"))]
use crate::monitor::{CycleEndReport, InvariantMonitor, InvariantReport, MonitorStateView};
#[cfg(not(target_arch = "wasm32"))]
use crate::oracle::{OracleReport, SafetyOracle};
#[cfg(not(target_arch = "wasm32"))]
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};

pub const SAFEPOINT_WARN_THRESHOLD: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectorWarning {
    SafepointStarvation { fiber: u8, wait_ops: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FiberScanState {
    Unscanned,
    ScannedOnce,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootColor {
    GrayRoot,
    BlackRoot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafepointReason {
    MarkStart,
    FiberScan,
    MarkTerm,
    MinorScavenge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafepointTarget {
    AllFibers(SafepointReason),
    Fiber(u8),
}

impl SafepointTarget {
    pub const fn targets_fiber(self, fiber: u8) -> Option<SafepointReason> {
        match self {
            Self::AllFibers(reason) => Some(reason),
            Self::Fiber(target) if target == fiber => Some(SafepointReason::FiberScan),
            Self::Fiber(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmFault {
    UseAfterFree(ObjRef),
    OutOfMemory,
    OldGenPromotionExhausted { needed: u16, available: u16 },
    InvalidRegisterRef { fiber: u8, reg: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FiberState {
    Running,
    Parked { reason: SafepointReason },
    Idle,
    Faulted(VmFault),
}

impl FiberState {
    pub const fn is_at_safepoint(self) -> bool {
        matches!(self, Self::Parked { .. } | Self::Idle)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectorPhase {
    Idle,
    WaitingForMarkStart,
    MarkStartStw,
    Marking,
    WaitingForMarkTerm,
    MarkTermStw,
    Sweep { cursor: u16 },
    WaitingForMinorScavenge,
    MinorScavengeStw,
}

/// Capability-legal mutator instruction operating exclusively on globals and fiber registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegalMutatorOp {
    Alloc {
        fiber: u8,
        dst_reg: u8,
        label_id: u16,
    },
    LoadGlobal {
        fiber: u8,
        dst_reg: u8,
        global_idx: u8,
    },
    StoreGlobal {
        fiber: u8,
        global_idx: u8,
        src_reg: Option<u8>,
    },
    LoadField {
        fiber: u8,
        dst_reg: u8,
        obj_reg: u8,
        field_idx: u8,
    },
    StoreField {
        fiber: u8,
        obj_reg: u8,
        field_idx: u8,
        val_reg: Option<u8>,
    },
    ClearReg {
        fiber: u8,
        dst_reg: u8,
    },
    ComputeStep {
        fiber: u8,
    },
    PollSafepoint {
        fiber: u8,
    },
}

impl LegalMutatorOp {
    pub const fn fiber(self) -> u8 {
        match self {
            Self::Alloc { fiber, .. }
            | Self::LoadGlobal { fiber, .. }
            | Self::StoreGlobal { fiber, .. }
            | Self::LoadField { fiber, .. }
            | Self::StoreField { fiber, .. }
            | Self::ClearReg { fiber, .. }
            | Self::ComputeStep { fiber }
            | Self::PollSafepoint { fiber } => fiber,
        }
    }

    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Alloc { .. } => "Mutator:Alloc",
            Self::LoadGlobal { .. } => "Mutator:LoadGlobal",
            Self::StoreGlobal { .. } => "Mutator:StoreGlobal",
            Self::LoadField { .. } => "Mutator:LoadField",
            Self::StoreField { .. } => "Mutator:StoreField",
            Self::ClearReg { .. } => "Mutator:ClearReg",
            Self::ComputeStep { .. } => "Mutator:ComputeStep",
            Self::PollSafepoint { .. } => "Mutator:PollSafepoint",
        }
    }
}

/// Atomic collector micro-op derived deterministically from the collector state machine.
/// Includes `MarkTermAbortStw` for the `rescan=false` non-empty worklist abort path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectorOp {
    RequestSafepoint(SafepointTarget),
    ScanGlobalsStw,
    ScanAllStacksStw,
    ScanFiber {
        fiber: u8,
    },
    PopMarkGray {
        popped: ObjRef,
    },
    RescanFiberStw {
        fiber: u8,
    },
    MarkTermDrainPop {
        popped: ObjRef,
    },
    MarkTermAbortStw,
    MarkTermFinishStw,
    SweepSlot {
        slot: u16,
    },
    MinorScavenge {
        promoted_count: u16,
        slots_scanned: u16,
    },
}

impl CollectorOp {
    pub const fn is_stw(self) -> bool {
        matches!(
            self,
            Self::ScanGlobalsStw
                | Self::ScanAllStacksStw
                | Self::RescanFiberStw { .. }
                | Self::MarkTermDrainPop { .. }
                | Self::MarkTermAbortStw
                | Self::MarkTermFinishStw
                | Self::MinorScavenge { .. }
        )
    }

    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::RequestSafepoint(_) => "Collector:RequestSafepoint",
            Self::ScanGlobalsStw => "Collector:ScanGlobalsStw",
            Self::ScanAllStacksStw => "Collector:ScanAllStacksStw",
            Self::ScanFiber { .. } => "Collector:ScanFiber",
            Self::PopMarkGray { .. } => "Collector:PopMarkGray",
            Self::RescanFiberStw { .. } => "Collector:RescanFiberStw",
            Self::MarkTermDrainPop { .. } => "Collector:MarkTermDrainPop",
            Self::MarkTermAbortStw => "Collector:MarkTermAbortStw",
            Self::MarkTermFinishStw => "Collector:MarkTermFinishStw",
            Self::SweepSlot { .. } => "Collector:SweepSlot",
            Self::MinorScavenge { .. } => "Collector:MinorScavenge",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutedOp {
    Initial,
    Mutator {
        fiber: u8,
        op_idx: u32,
        op: LegalMutatorOp,
        parked_without_advancing: bool,
    },
    Collector(CollectorOp),
}

impl ExecutedOp {
    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Initial => "Initial",
            Self::Mutator { op, .. } => op.short_tag(),
            Self::Collector(op) => op.short_tag(),
        }
    }
}

/// Attribution recorded the first time an object (`alloc_seq`) is shaded `Gray` in a cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadeCause {
    RootScan { step: u32 },
    GraphTraverse { parent_alloc_seq: u32, step: u32 },
    DijkstraHalf { fiber: u8, op_idx: u32, step: u32 },
    YuasaHalf { fiber: u8, op_idx: u32, step: u32 },
}

/// Track A deterministic modeled abstract-VM cost counters.
/// `active_steps[f]` counts steps where fiber `f` was `Running` or `Parked`
/// (excluding steps after `f` reached `Idle` or `Faulted`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModeledCounters {
    pub mutator_ops: [u32; MAX_FIBERS_CAPACITY],
    pub parked_steps: [u32; MAX_FIBERS_CAPACITY],
    pub active_steps: [u32; MAX_FIBERS_CAPACITY],
    pub mutator_heap_global_stores: u32,
    pub tricolor_barrier_checks: u32,
    pub tricolor_barrier_shades: u32,
    pub poll_safepoint_ops: u32,
    pub safepoint_requests: u32,
    pub stw_collector_ops: u32,
    pub current_cycle_stw_ops: u32,
    pub last_completed_cycle_stw_ops: u32,
    pub mark_term_stw_ops: u32,
    pub mark_term_aborts: u32,
    pub current_contiguous_stw_ops: u32,
    pub max_contiguous_stw_ops: u32,
    pub collector_concurrent_ops: u32,
    pub collector_mark_pops: u32,
    pub ttsp_last_fiber_mutator_ops: u32,
    pub max_ttsp_mutator_ops: u32,
    pub safepoint_warnings: u32,
    pub mutator_oldgen_field_stores: u32,
    pub card_barrier_writes: u32,
    pub cards_dirtied_transitions: u32,
    pub minor_scavenges: u32,
    pub total_promoted_objects: u32,
    pub last_scavenge_promoted_count: u16,
    pub old_slots_scanned_in_dirty_cards: u32,
    pub dirty_card_slots_with_young_ref: u32,
    pub total_old_gen_slots: u16,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FiberControl {
    pub pc: u32,
    pub state: FiberState,
    pub barrier_scan_state: FiberScanState,
    pub root_color: RootColor,
    pub regs: [Option<ObjRef>; NUM_FIBER_REGS],
    pub program: Vec<LegalMutatorOp>,
    pub unlocked_len: u32,
    pub pending_parked_retry: bool,
    pub wait_ops_since_request: u32,
}

#[cfg(not(target_arch = "wasm32"))]
impl FiberControl {
    pub fn new(program: Vec<LegalMutatorOp>) -> Self {
        let len = program.len() as u32;
        Self::new_with_unlocked(program, len)
    }

    pub fn new_with_unlocked(program: Vec<LegalMutatorOp>, unlocked_len: u32) -> Self {
        let eff_len = (unlocked_len as usize).min(program.len());
        let state = if eff_len == 0 {
            FiberState::Idle
        } else {
            FiberState::Running
        };
        Self {
            pc: 0,
            state,
            barrier_scan_state: FiberScanState::Unscanned,
            root_color: RootColor::GrayRoot,
            regs: [None; NUM_FIBER_REGS],
            program,
            unlocked_len,
            pending_parked_retry: false,
            wait_ops_since_request: 0,
        }
    }

    pub fn effective_len(&self) -> usize {
        (self.unlocked_len as usize).min(self.program.len())
    }
}

/// Complete step observation emitted at `t = 0` and after every atomic micro-op `t >= 1`.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepSnapshot {
    pub step_index: u32,
    pub cycle_index: u32,
    pub executed_op: ExecutedOp,
    pub phase: CollectorPhase,
    pub oracle: OracleReport,
    pub pre_sweep_live_hit: Option<ObjRef>,
    pub newly_classified_faults: Vec<ClassifiedFault>,
    pub invariants: InvariantReport,
    pub cycle_end: Option<CycleEndReport>,
    pub fiber_fault: Option<VmFault>,
    pub warnings: Vec<CollectorWarning>,
    pub minor_scavenge_deferred: bool,
    pub nepotism_seqs: Vec<u32>,
    pub counters: ModeledCounters,
    pub state_digest_hex: String,
}

/// Selective single-site barrier omission mutation for comparative mutant detection.
/// Strictly an in-memory native API on `Vm`; unreachable from replay JSON, fixtures,
/// `SimSession`, or `wasm32` targets.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BarrierMutation {
    None,
    OmitHeapFieldInsert,
    OmitHeapFieldDelete,
    OmitGlobalInsert,
    OmitUnscannedFiberConditional,
    OmitBlackAllocDuringMark,
    OmitOldGenCardMark,
    OmitGlobalDelete,
}

#[cfg(not(target_arch = "wasm32"))]
impl BarrierMutation {
    pub const ALL_SAFETY_KILLABLE_MUTANTS: [Self; 6] = [
        Self::OmitHeapFieldInsert,
        Self::OmitHeapFieldDelete,
        Self::OmitGlobalInsert,
        Self::OmitUnscannedFiberConditional,
        Self::OmitBlackAllocDuringMark,
        Self::OmitOldGenCardMark,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::OmitHeapFieldInsert => "OmitHeapFieldInsert",
            Self::OmitHeapFieldDelete => "OmitHeapFieldDelete",
            Self::OmitGlobalInsert => "OmitGlobalInsert",
            Self::OmitUnscannedFiberConditional => "OmitUnscannedFiberConditional",
            Self::OmitBlackAllocDuringMark => "OmitBlackAllocDuringMark",
            Self::OmitOldGenCardMark => "OmitOldGenCardMark",
            Self::OmitGlobalDelete => "OmitGlobalDelete",
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        match s {
            "none" | "None" => Some(Self::None),
            "omit-heap-field-insert" | "OmitHeapFieldInsert" => Some(Self::OmitHeapFieldInsert),
            "omit-heap-field-delete" | "OmitHeapFieldDelete" => Some(Self::OmitHeapFieldDelete),
            "omit-global-insert" | "OmitGlobalInsert" => Some(Self::OmitGlobalInsert),
            "omit-unscanned-fiber-conditional" | "OmitUnscannedFiberConditional" => {
                Some(Self::OmitUnscannedFiberConditional)
            }
            "omit-black-alloc-during-mark" | "OmitBlackAllocDuringMark" => {
                Some(Self::OmitBlackAllocDuringMark)
            }
            "omit-oldgen-card-mark" | "OmitOldGenCardMark" => Some(Self::OmitOldGenCardMark),
            "omit-global-delete" | "OmitGlobalDelete" => Some(Self::OmitGlobalDelete),
            _ => None,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoreOrigin {
    HeapField,
    Global,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub struct Vm {
    policy: CollectorPolicy,
    active_fibers: u8,
    step_index: u32,
    cycle_index: u32,
    phase: CollectorPhase,
    safepoint_requested: Option<SafepointTarget>,
    minor_scavenge_deferred: bool,
    nepotism_seqs: BTreeSet<u32>,
    halted_scavenge_fault: Option<VmFault>,
    global_root_color: RootColor,
    globals: [Option<ObjRef>; NUM_GLOBALS],
    fibers: [FiberControl; MAX_FIBERS_CAPACITY],
    arena: Arena,
    mark_worklist: VecDeque<ObjRef>,
    counters: ModeledCounters,
    slot_audit_log: Vec<SlotAuditEvent>,
    seen_bad_targets: BTreeSet<ObjRef>,
    shade_causes: BTreeMap<u32, ShadeCause>,
    cycle_admissible_seqs: BTreeSet<u32>,
    prev_cycle_floating_seqs: BTreeSet<u32>,
    cycle_retained: Vec<(ObjRef, u32)>,
    cycle_mutator_ops: u32,
    pre_sweep_occupied_count: u16,
    cycle_max_colors: BTreeMap<u32, TriColor>,
    cycle_shaded_seqs: BTreeSet<u32>,
    cycle_mark_pops: u32,
    barrier_mutation: BarrierMutation,
    #[cfg(any(test, feature = "fault_inject_test_only"))]
    bypass_write_barriers_test_only: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl Vm {
    pub fn new(
        policy: CollectorPolicy,
        arena: Arena,
        active_fibers: u8,
        initial_globals: [Option<ObjRef>; NUM_GLOBALS],
        initial_fiber_regs: [[Option<ObjRef>; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: Vec<Vec<LegalMutatorOp>>,
    ) -> Result<Self, String> {
        let u0 = fiber_programs.first().map_or(0, |p| p.len() as u32);
        let u1 = fiber_programs.get(1).map_or(0, |p| p.len() as u32);
        Self::new_with_unlocked_lens(
            policy,
            arena,
            active_fibers,
            initial_globals,
            initial_fiber_regs,
            fiber_programs,
            [u0, u1],
        )
    }

    pub fn new_with_unlocked_lens(
        policy: CollectorPolicy,
        arena: Arena,
        active_fibers: u8,
        initial_globals: [Option<ObjRef>; NUM_GLOBALS],
        initial_fiber_regs: [[Option<ObjRef>; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: Vec<Vec<LegalMutatorOp>>,
        initial_unlocked_lens: [u32; MAX_FIBERS_CAPACITY],
    ) -> Result<Self, String> {
        if active_fibers == 0 || active_fibers > MAX_ACTIVE_FIBERS {
            return Err(format!(
                "active_fibers must be in 1..={MAX_ACTIVE_FIBERS}, got {active_fibers}"
            ));
        }
        if fiber_programs.len() != usize::from(active_fibers) {
            return Err(format!(
                "expected {} fiber programs, got {}",
                active_fibers,
                fiber_programs.len()
            ));
        }
        for target in initial_globals.iter().flatten() {
            if target.slot >= arena.total_slots() || target.epoch == 0 {
                return Err(format!(
                    "initial global target ({}, {}) out of bounds",
                    target.slot, target.epoch
                ));
            }
        }
        for f_idx in 0..usize::from(active_fibers) {
            for target in initial_fiber_regs[f_idx].iter().flatten() {
                if target.slot >= arena.total_slots() || target.epoch == 0 {
                    return Err(format!(
                        "initial fiber {f_idx} reg target ({}, {}) out of bounds",
                        target.slot, target.epoch
                    ));
                }
            }
            for op in &fiber_programs[f_idx] {
                if op.fiber() != f_idx as u8 {
                    return Err(format!(
                        "fiber {f_idx} program contains instruction targeting fiber {}",
                        op.fiber()
                    ));
                }
                Self::validate_mutator_op_bounds(*op, active_fibers)?;
            }
        }

        let mut prog_iter = fiber_programs.into_iter();
        let mut f0 = FiberControl::new_with_unlocked(
            prog_iter.next().unwrap_or_default(),
            initial_unlocked_lens[0],
        );
        f0.regs = initial_fiber_regs[0];
        let mut f1 = FiberControl::new_with_unlocked(
            prog_iter.next().unwrap_or_default(),
            initial_unlocked_lens[1],
        );
        f1.regs = initial_fiber_regs[1];

        let mut counters = ModeledCounters::default();
        if let Some(gen_cfg) = arena.generational_config() {
            counters.total_old_gen_slots = gen_cfg.old_gen_slots(arena.total_slots());
        }

        Ok(Self {
            policy,
            active_fibers,
            step_index: 0,
            cycle_index: 0,
            phase: CollectorPhase::Idle,
            safepoint_requested: None,
            minor_scavenge_deferred: false,
            nepotism_seqs: BTreeSet::new(),
            halted_scavenge_fault: None,
            global_root_color: RootColor::GrayRoot,
            globals: initial_globals,
            fibers: [f0, f1],
            arena,
            mark_worklist: VecDeque::new(),
            counters,
            slot_audit_log: Vec::new(),
            seen_bad_targets: BTreeSet::new(),
            shade_causes: BTreeMap::new(),
            cycle_admissible_seqs: BTreeSet::new(),
            prev_cycle_floating_seqs: BTreeSet::new(),
            cycle_retained: Vec::new(),
            cycle_mutator_ops: 0,
            pre_sweep_occupied_count: 0,
            cycle_max_colors: BTreeMap::new(),
            cycle_shaded_seqs: BTreeSet::new(),
            cycle_mark_pops: 0,
            barrier_mutation: BarrierMutation::None,
            #[cfg(any(test, feature = "fault_inject_test_only"))]
            bypass_write_barriers_test_only: false,
        })
    }

    pub fn validate_mutator_op_bounds(op: LegalMutatorOp, active_fibers: u8) -> Result<(), String> {
        if op.fiber() >= active_fibers {
            return Err(format!(
                "fiber index {} >= active_fibers {}",
                op.fiber(),
                active_fibers
            ));
        }
        let reg_limit = NUM_FIBER_REGS as u8;
        let global_limit = NUM_GLOBALS as u8;
        let field_limit = NUM_OBJECT_FIELDS as u8;
        match op {
            LegalMutatorOp::Alloc { dst_reg, .. } | LegalMutatorOp::ClearReg { dst_reg, .. } => {
                if dst_reg >= reg_limit {
                    return Err(format!("register index {dst_reg} out of bounds"));
                }
            }
            LegalMutatorOp::LoadGlobal {
                dst_reg,
                global_idx,
                ..
            } => {
                if dst_reg >= reg_limit {
                    return Err(format!("register index {dst_reg} out of bounds"));
                }
                if global_idx >= global_limit {
                    return Err(format!("global index {global_idx} out of bounds"));
                }
            }
            LegalMutatorOp::StoreGlobal {
                global_idx,
                src_reg,
                ..
            } => {
                if global_idx >= global_limit {
                    return Err(format!("global index {global_idx} out of bounds"));
                }
                if let Some(r) = src_reg {
                    if r >= reg_limit {
                        return Err(format!("register index {r} out of bounds"));
                    }
                }
            }
            LegalMutatorOp::LoadField {
                dst_reg,
                obj_reg,
                field_idx,
                ..
            } => {
                if dst_reg >= reg_limit || obj_reg >= reg_limit {
                    return Err("register index out of bounds".to_string());
                }
                if field_idx >= field_limit {
                    return Err(format!("field index {field_idx} out of bounds"));
                }
            }
            LegalMutatorOp::StoreField {
                obj_reg,
                field_idx,
                val_reg,
                ..
            } => {
                if obj_reg >= reg_limit {
                    return Err(format!("register index {obj_reg} out of bounds"));
                }
                if field_idx >= field_limit {
                    return Err(format!("field index {field_idx} out of bounds"));
                }
                if let Some(r) = val_reg {
                    if r >= reg_limit {
                        return Err(format!("register index {r} out of bounds"));
                    }
                }
            }
            LegalMutatorOp::ComputeStep { .. } | LegalMutatorOp::PollSafepoint { .. } => {}
        }
        Ok(())
    }

    #[cfg(any(test, feature = "fault_inject_test_only"))]
    pub fn set_bypass_write_barriers_test_only(&mut self, bypass: bool) {
        self.bypass_write_barriers_test_only = bypass;
    }

    pub fn set_barrier_mutation(&mut self, mutation: BarrierMutation) {
        self.barrier_mutation = mutation;
    }

    pub const fn barrier_mutation(&self) -> BarrierMutation {
        self.barrier_mutation
    }

    pub const fn policy(&self) -> CollectorPolicy {
        self.policy
    }

    pub const fn active_fibers(&self) -> u8 {
        self.active_fibers
    }

    pub const fn step_index(&self) -> u32 {
        self.step_index
    }

    pub const fn cycle_index(&self) -> u32 {
        self.cycle_index
    }

    pub const fn phase(&self) -> CollectorPhase {
        self.phase
    }

    pub const fn safepoint_requested(&self) -> Option<SafepointTarget> {
        self.safepoint_requested
    }

    pub const fn halted_scavenge(&self) -> bool {
        self.halted_scavenge_fault.is_some()
    }

    pub const fn minor_scavenge_deferred(&self) -> bool {
        self.minor_scavenge_deferred
    }

    pub fn nepotism_seqs(&self) -> &BTreeSet<u32> {
        &self.nepotism_seqs
    }

    pub const fn global_root_color(&self) -> RootColor {
        self.global_root_color
    }

    pub const fn globals(&self) -> &[Option<ObjRef>; NUM_GLOBALS] {
        &self.globals
    }

    pub const fn fibers(&self) -> &[FiberControl; MAX_FIBERS_CAPACITY] {
        &self.fibers
    }

    pub const fn arena(&self) -> &Arena {
        &self.arena
    }

    pub const fn mark_worklist(&self) -> &VecDeque<ObjRef> {
        &self.mark_worklist
    }

    pub const fn counters(&self) -> &ModeledCounters {
        &self.counters
    }

    pub fn shade_causes(&self) -> &BTreeMap<u32, ShadeCause> {
        &self.shade_causes
    }

    /// Injects a synthetic occupied dead object outside `cycle_admissible_seqs` strictly for
    /// unit-testing `PrecisionFault::OverRetainedGarbage` detection.
    #[cfg(test)]
    pub fn inject_untracked_black_object_for_precision_test(
        &mut self,
        label_id: u16,
    ) -> Option<ObjRef> {
        let (obj_ref, _seq) = self.arena.allocate(label_id, TriColor::Black)?;
        Some(obj_ref)
    }

    fn fiber_regs_snapshot(&self) -> [[Option<ObjRef>; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY] {
        [self.fibers[0].regs, self.fibers[1].regs]
    }

    fn fiber_root_colors_snapshot(&self) -> [RootColor; MAX_FIBERS_CAPACITY] {
        [self.fibers[0].root_color, self.fibers[1].root_color]
    }

    pub fn initial_snapshot(&self) -> StepSnapshot {
        let regs = self.fiber_regs_snapshot();
        let view = PureHeapView {
            globals: &self.globals,
            fiber_regs: &regs,
            active_fibers: self.active_fibers,
            slots: self.arena.pure_slots(),
        };
        let oracle = SafetyOracle::check_step_safety(&view);
        let root_colors = self.fiber_root_colors_snapshot();
        let invariants = InvariantMonitor::evaluate_step(&MonitorStateView {
            phase: self.phase,
            arena: &self.arena,
            globals: &self.globals,
            global_root_color: self.global_root_color,
            fiber_regs: &regs,
            fiber_root_colors: &root_colors,
            active_fibers: self.active_fibers,
        });
        StepSnapshot {
            step_index: 0,
            cycle_index: 0,
            executed_op: ExecutedOp::Initial,
            phase: self.phase,
            oracle,
            pre_sweep_live_hit: None,
            newly_classified_faults: Vec::new(),
            invariants,
            cycle_end: None,
            fiber_fault: None,
            warnings: Vec::new(),
            minor_scavenge_deferred: self.minor_scavenge_deferred,
            nepotism_seqs: self.nepotism_seqs.iter().copied().collect(),
            counters: self.counters.clone(),
            state_digest_hex: crate::replay::state_digest_hex(self),
        }
    }

    pub fn can_step_mutator(&self, fiber: u8) -> bool {
        let idx = usize::from(fiber);
        idx < usize::from(self.active_fibers)
            && matches!(self.fibers[idx].state, FiberState::Running)
            && (self.fibers[idx].pc as usize) < self.fibers[idx].effective_len()
    }

    pub fn can_apply_legal_mutator_edit(&self, fiber: u8) -> Result<(), String> {
        let idx = usize::from(fiber);
        if idx >= usize::from(self.active_fibers) {
            return Err(format!("fiber {fiber} out of bounds"));
        }
        if self.halted_scavenge_fault.is_some() {
            return Err("collector halted after OldGenPromotionExhausted".into());
        }
        if matches!(
            self.phase,
            CollectorPhase::MarkStartStw
                | CollectorPhase::MarkTermStw
                | CollectorPhase::MinorScavengeStw
        ) {
            return Err(format!(
                "cannot execute mutator edit during stop-the-world phase {:?}",
                self.phase
            ));
        }
        if self
            .safepoint_requested
            .and_then(|t| t.targets_fiber(fiber))
            .is_some()
        {
            return Err(format!(
                "cannot edit fiber {fiber} while targeted by pending safepoint {:?}",
                self.safepoint_requested
            ));
        }
        if self.fibers[idx].pending_parked_retry {
            return Err(format!(
                "fiber {fiber} has a pending retried instruction at pc {}",
                self.fibers[idx].pc
            ));
        }
        match self.fibers[idx].state {
            FiberState::Running => Ok(()),
            FiberState::Idle => {
                if self.phase == CollectorPhase::Idle && self.safepoint_requested.is_none() {
                    Ok(())
                } else {
                    Err(format!(
                        "cannot resume Idle fiber {fiber} unless collector is Idle (phase={:?})",
                        self.phase
                    ))
                }
            }
            other => Err(format!("cannot edit fiber {fiber} in state {other:?}")),
        }
    }

    pub fn all_fibers_at_safepoint(&self) -> bool {
        let limit = usize::from(self.active_fibers);
        self.fibers[..limit]
            .iter()
            .all(|f| f.state.is_at_safepoint())
    }

    pub fn can_step_collector(&self) -> bool {
        if self.halted_scavenge_fault.is_some() {
            return false;
        }
        match self.phase {
            CollectorPhase::Idle => true,
            CollectorPhase::WaitingForMarkStart => self.all_fibers_at_safepoint(),
            CollectorPhase::MarkStartStw => self.all_fibers_at_safepoint(),
            CollectorPhase::Marking => {
                self.first_unscanned_fiber_at_safepoint().is_some()
                    || (self.safepoint_requested.is_none()
                        && self.first_unscanned_running_fiber().is_some()
                        && (self.mark_worklist.is_empty() || !self.any_fiber_scanned_once()))
                    || !self.mark_worklist.is_empty()
                    || (self.safepoint_requested.is_none() && self.all_fibers_scanned_once())
            }
            CollectorPhase::WaitingForMarkTerm => self.all_fibers_at_safepoint(),
            CollectorPhase::MarkTermStw => self.all_fibers_at_safepoint(),
            CollectorPhase::Sweep { cursor } => cursor < self.arena.total_slots(),
            CollectorPhase::WaitingForMinorScavenge | CollectorPhase::MinorScavengeStw => {
                self.all_fibers_at_safepoint()
            }
        }
    }

    /// Executes the next instruction of `fiber` as one atomic step `t := t + 1`.
    pub fn step_mutator(&mut self, fiber: u8) -> Result<StepSnapshot, String> {
        let f_idx = usize::from(fiber);
        if f_idx >= usize::from(self.active_fibers) {
            return Err(format!("fiber {fiber} out of bounds"));
        }
        if self.fibers[f_idx].state != FiberState::Running {
            return Err(format!(
                "fiber {fiber} cannot execute mutator op in state {:?}",
                self.fibers[f_idx].state
            ));
        }
        let op_idx = self.fibers[f_idx].pc;
        let eff_len = self.fibers[f_idx].effective_len();
        if (op_idx as usize) >= eff_len {
            return Err(format!("fiber {fiber} program counter exhausted"));
        }
        let Some(&op) = self.fibers[f_idx].program.get(op_idx as usize) else {
            return Err(format!("fiber {fiber} program counter exhausted"));
        };

        self.account_fiber_activity_before_step();
        self.step_index = self.step_index.saturating_add(1);
        self.counters.current_contiguous_stw_ops = 0;
        let step = self.step_index;

        let mut parked_without_advancing = false;
        let mut fiber_fault = None;
        let mut step_warnings = Vec::new();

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
                } else if let Some(gen_cfg) = self.arena.generational_config() {
                    if self.arena.has_free_slot_in_range(0, gen_cfg.nursery_slots) {
                        if let Some(w) = self.record_mutator_exec(fiber) {
                            step_warnings.push(w);
                        }
                        let birth_color = self.birth_color_for_alloc();
                        match self.arena.allocate_in_range(
                            0,
                            gen_cfg.nursery_slots,
                            label_id,
                            birth_color,
                        ) {
                            Some((obj_ref, alloc_seq)) => {
                                if matches!(
                                    self.phase,
                                    CollectorPhase::MarkStartStw
                                        | CollectorPhase::Marking
                                        | CollectorPhase::WaitingForMarkTerm
                                        | CollectorPhase::MarkTermStw
                                        | CollectorPhase::Sweep { .. }
                                ) {
                                    self.cycle_admissible_seqs.insert(alloc_seq);
                                    self.cycle_max_colors.insert(alloc_seq, birth_color);
                                }
                                self.fibers[f_idx].regs[usize::from(dst_reg)] = Some(obj_ref);
                                self.advance_pc(fiber);
                            }
                            None => {
                                let fault = VmFault::OutOfMemory;
                                self.fibers[f_idx].state = FiberState::Faulted(fault);
                                fiber_fault = Some(fault);
                            }
                        }
                    } else {
                        // Nursery is full: request MinorScavenge if Major is Idle, else defer until Major Idle!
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
                    if let Some(w) = self.record_mutator_exec(fiber) {
                        step_warnings.push(w);
                    }
                    let birth_color = self.birth_color_for_alloc();
                    match self.arena.allocate(label_id, birth_color) {
                        Some((obj_ref, alloc_seq)) => {
                            if matches!(
                                self.phase,
                                CollectorPhase::MarkStartStw
                                    | CollectorPhase::Marking
                                    | CollectorPhase::WaitingForMarkTerm
                                    | CollectorPhase::MarkTermStw
                                    | CollectorPhase::Sweep { .. }
                            ) {
                                self.cycle_admissible_seqs.insert(alloc_seq);
                                self.cycle_max_colors.insert(alloc_seq, birth_color);
                            }
                            self.fibers[f_idx].regs[usize::from(dst_reg)] = Some(obj_ref);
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
                if let Some(w) = self.record_mutator_exec(fiber) {
                    step_warnings.push(w);
                }
                let val = self.globals[usize::from(global_idx)];
                self.fibers[f_idx].regs[usize::from(dst_reg)] = val;
                self.advance_pc(fiber);
            }
            LegalMutatorOp::StoreGlobal {
                global_idx,
                src_reg,
                ..
            } => {
                if let Some(w) = self.record_mutator_exec(fiber) {
                    step_warnings.push(w);
                }
                self.counters.mutator_heap_global_stores += 1;
                let new_val = src_reg.and_then(|r| self.fibers[f_idx].regs[usize::from(r)]);
                let old_val = self.globals[usize::from(global_idx)];
                self.run_write_barrier(StoreOrigin::Global, fiber, op_idx, step, old_val, new_val);
                self.globals[usize::from(global_idx)] = new_val;
                self.advance_pc(fiber);
            }
            LegalMutatorOp::LoadField {
                dst_reg,
                obj_reg,
                field_idx,
                ..
            } => {
                if let Some(w) = self.record_mutator_exec(fiber) {
                    step_warnings.push(w);
                }
                match self.fibers[f_idx].regs[usize::from(obj_reg)] {
                    Some(obj_ref) => match self.arena.read_field(obj_ref, field_idx) {
                        Some(val) => {
                            self.fibers[f_idx].regs[usize::from(dst_reg)] = val;
                            self.advance_pc(fiber);
                        }
                        None => {
                            let fault = VmFault::UseAfterFree(obj_ref);
                            self.fibers[f_idx].state = FiberState::Faulted(fault);
                            fiber_fault = Some(fault);
                        }
                    },
                    None => {
                        let fault = VmFault::InvalidRegisterRef {
                            fiber,
                            reg: obj_reg,
                        };
                        self.fibers[f_idx].state = FiberState::Faulted(fault);
                        fiber_fault = Some(fault);
                    }
                }
            }
            LegalMutatorOp::StoreField {
                obj_reg,
                field_idx,
                val_reg,
                ..
            } => {
                if let Some(w) = self.record_mutator_exec(fiber) {
                    step_warnings.push(w);
                }
                match self.fibers[f_idx].regs[usize::from(obj_reg)] {
                    Some(obj_ref) => {
                        if !self.arena.is_valid_ref(obj_ref) {
                            let fault = VmFault::UseAfterFree(obj_ref);
                            self.fibers[f_idx].state = FiberState::Faulted(fault);
                            fiber_fault = Some(fault);
                        } else {
                            self.counters.mutator_heap_global_stores += 1;
                            let new_val =
                                val_reg.and_then(|r| self.fibers[f_idx].regs[usize::from(r)]);
                            let old_val = self
                                .arena
                                .read_field(obj_ref, field_idx)
                                .expect("validated occupied slot");
                            self.run_write_barrier(
                                StoreOrigin::HeapField,
                                fiber,
                                op_idx,
                                step,
                                old_val,
                                new_val,
                            );
                            if let Some(gen_cfg) = self.arena.generational_config() {
                                if obj_ref.slot >= gen_cfg.nursery_slots {
                                    self.counters.mutator_oldgen_field_stores += 1;
                                    if gen_cfg.card_barrier_enabled
                                        && self.barrier_mutation
                                            != BarrierMutation::OmitOldGenCardMark
                                    {
                                        self.counters.card_barrier_writes += 1;
                                        if let Some(c_idx) =
                                            self.arena.card_index_for_slot(obj_ref.slot)
                                        {
                                            if self.arena.set_card_state(c_idx, CardState::Dirty) {
                                                self.counters.cards_dirtied_transitions += 1;
                                            }
                                        }
                                    }
                                }
                            }
                            self.arena.write_field(obj_ref, field_idx, new_val);
                            self.advance_pc(fiber);
                        }
                    }
                    None => {
                        let fault = VmFault::InvalidRegisterRef {
                            fiber,
                            reg: obj_reg,
                        };
                        self.fibers[f_idx].state = FiberState::Faulted(fault);
                        fiber_fault = Some(fault);
                    }
                }
            }
            LegalMutatorOp::ClearReg { dst_reg, .. } => {
                if let Some(w) = self.record_mutator_exec(fiber) {
                    step_warnings.push(w);
                }
                self.fibers[f_idx].regs[usize::from(dst_reg)] = None;
                self.advance_pc(fiber);
            }
            LegalMutatorOp::ComputeStep { .. } => {
                if let Some(w) = self.record_mutator_exec(fiber) {
                    step_warnings.push(w);
                }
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
        self.assert_color_and_worklist_invariants();

        Ok(self.build_step_snapshot(
            ExecutedOp::Mutator {
                fiber,
                op_idx,
                op,
                parked_without_advancing,
            },
            None,
            None,
            fiber_fault,
            step_warnings,
        ))
    }

    /// Unlocks one recorded `Idle`-resuming interactive edit slot (`ActorSlot::EditMutator`)
    /// and executes it immediately.
    pub fn step_edit_mutator(&mut self, fiber: u8) -> Result<StepSnapshot, String> {
        self.can_apply_legal_mutator_edit(fiber)?;
        let f_idx = usize::from(fiber);
        let next_unlocked = self.fibers[f_idx]
            .unlocked_len
            .checked_add(1)
            .ok_or_else(|| "unlocked_len overflow".to_string())?;
        if (next_unlocked as usize) > self.fibers[f_idx].program.len() {
            return Err(format!("fiber {fiber} edit slot exceeds program length"));
        }
        self.fibers[f_idx].unlocked_len = next_unlocked;
        if self.fibers[f_idx].state == FiberState::Idle {
            self.fibers[f_idx].state = FiberState::Running;
        }
        self.step_mutator(fiber)
    }

    /// Appends a capability-legal interactive edit to `fiber` and executes it immediately.
    pub fn apply_legal_mutator_edit(&mut self, op: LegalMutatorOp) -> Result<StepSnapshot, String> {
        Self::validate_mutator_op_bounds(op, self.active_fibers)?;
        self.can_apply_legal_mutator_edit(op.fiber())?;
        let f_idx = usize::from(op.fiber());
        let pc = self.fibers[f_idx].pc as usize;
        self.fibers[f_idx].program.truncate(pc);
        self.fibers[f_idx].program.push(op);
        self.fibers[f_idx].unlocked_len = (pc + 1) as u32;
        if self.fibers[f_idx].state == FiberState::Idle {
            self.fibers[f_idx].state = FiberState::Running;
        }
        self.step_mutator(op.fiber())
    }

    /// Explicit collector directive requesting a `MinorScavenge` even when `Nursery` is not full.
    /// If Major GC is currently active (`Marking`/`MarkTerm`/`Sweep`), sets `minor_scavenge_deferred = true`
    /// so the scavenge runs immediately upon Major `Sweep` reaching `Idle` (`F4c`).
    pub fn step_collector_request_minor(&mut self) -> Result<StepSnapshot, String> {
        if self.arena.generational_config().is_none() {
            return Err("MinorScavenge directive requires generational mode".into());
        }
        if self.halted_scavenge_fault.is_some() {
            return Err("collector halted after OldGenPromotionExhausted".into());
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
        self.assert_color_and_worklist_invariants();
        Ok(self.build_step_snapshot(ExecutedOp::Collector(op), None, None, None, Vec::new()))
    }

    /// Derives and executes one atomic collector micro-op from current collector state (`t := t + 1`).
    pub fn step_collector(&mut self) -> Result<StepSnapshot, String> {
        if !self.can_step_collector() {
            return Err(format!(
                "collector cannot step in phase {:?} (safepoint={:?})",
                self.phase, self.safepoint_requested
            ));
        }

        self.account_fiber_activity_before_step();
        let next_step = self.step_index.saturating_add(1);

        let mut pre_sweep_live_candidate: Option<ObjRef> = None;
        if let CollectorPhase::Sweep { cursor } = self.phase {
            let regs_before = self.fiber_regs_snapshot();
            let view_before = PureHeapView {
                globals: &self.globals,
                fiber_regs: &regs_before,
                active_fibers: self.active_fibers,
                slots: self.arena.pure_slots(),
            };
            pre_sweep_live_candidate =
                SafetyOracle::observational_pre_sweep_live(&view_before, cursor);
        }

        self.step_index = next_step;
        let step = self.step_index;
        let mut cycle_end_report: Option<CycleEndReport> = None;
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
                assert!(
                    self.all_fibers_at_safepoint(),
                    "ScanGlobalsStw requires all fibers at safepoint"
                );
                self.begin_major_cycle(step);
                for target in self.globals.into_iter().flatten() {
                    self.shade_object(target, ShadeCause::RootScan { step });
                }
                self.global_root_color = RootColor::BlackRoot;
                for f_idx in 0..usize::from(self.active_fibers) {
                    self.fibers[f_idx].barrier_scan_state = FiberScanState::Unscanned;
                    self.fibers[f_idx].root_color = RootColor::GrayRoot;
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
                assert!(
                    self.all_fibers_at_safepoint(),
                    "ScanAllStacksStw requires all fibers at safepoint"
                );
                for f_idx in 0..usize::from(self.active_fibers) {
                    let regs = self.fibers[f_idx].regs;
                    for target in regs.into_iter().flatten() {
                        self.shade_object(target, ShadeCause::RootScan { step });
                    }
                    self.fibers[f_idx].barrier_scan_state = FiberScanState::ScannedOnce;
                    self.fibers[f_idx].root_color = if self.policy.mark_term_rescan_stacks {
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
                    self.scan_single_fiber(unscanned_at_sp, step);
                    CollectorOp::ScanFiber {
                        fiber: unscanned_at_sp,
                    }
                } else if self.safepoint_requested.is_none()
                    && self.first_unscanned_running_fiber().is_some()
                    && (self.mark_worklist.is_empty() || !self.any_fiber_scanned_once())
                {
                    let unscanned_running = self
                        .first_unscanned_running_fiber()
                        .expect("checked running unscanned fiber");
                    let target = SafepointTarget::Fiber(unscanned_running);
                    self.safepoint_requested = Some(target);
                    self.counters.safepoint_requests += 1;
                    self.fibers[usize::from(unscanned_running)].wait_ops_since_request = 0;
                    CollectorOp::RequestSafepoint(target)
                } else if let Some(popped) = self.mark_worklist.pop_front() {
                    self.pop_and_scan_gray_object(popped, step);
                    CollectorOp::PopMarkGray { popped }
                } else {
                    assert!(
                        self.safepoint_requested.is_none() && self.all_fibers_scanned_once(),
                        "MarkTerm requires all fibers scanned once"
                    );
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
                assert!(self.all_fibers_at_safepoint());
                self.phase = CollectorPhase::MarkTermStw;
                self.execute_mark_term_stw_op(step)
            }
            CollectorPhase::MarkTermStw => {
                assert!(
                    self.all_fibers_at_safepoint(),
                    "MarkTermStw ops require all fibers at safepoint"
                );
                self.execute_mark_term_stw_op(step)
            }
            CollectorPhase::Sweep { cursor } => {
                let swept_slot = cursor;
                let slot_state = self.arena.slots()[usize::from(swept_slot)];
                match slot_state {
                    SlotState::Occupied {
                        epoch,
                        alloc_seq,
                        color: TriColor::White,
                        ..
                    } => {
                        let freed = self
                            .arena
                            .free_slot(swept_slot)
                            .expect("occupied white slot frees cleanly");
                        let freed_ref = ObjRef {
                            slot: swept_slot,
                            epoch,
                        };
                        debug_assert_eq!(freed, (freed_ref, alloc_seq));
                        swept_freed_obj = Some(freed_ref);
                        self.slot_audit_log.push(SlotAuditEvent::SweptByMajor {
                            target: freed_ref,
                            alloc_seq,
                            step,
                            cycle: self.cycle_index,
                        });
                    }
                    SlotState::Occupied {
                        epoch,
                        alloc_seq,
                        color: TriColor::Black,
                        ..
                    } => {
                        let obj_ref = ObjRef {
                            slot: swept_slot,
                            epoch,
                        };
                        self.arena.set_color(obj_ref, TriColor::White);
                        self.cycle_retained.push((obj_ref, alloc_seq));
                    }
                    SlotState::Occupied {
                        color: TriColor::Gray,
                        ..
                    } => {
                        return Err(format!(
                            "invariant violation: Gray object encountered at SweepSlot({swept_slot})"
                        ));
                    }
                    SlotState::Free { .. } => {}
                }

                let next_cursor = swept_slot + 1;
                if next_cursor >= self.arena.total_slots() {
                    let retained_seqs_set: BTreeSet<u32> =
                        self.cycle_retained.iter().map(|&(_, s)| s).collect();
                    self.nepotism_seqs.retain(|s| retained_seqs_set.contains(s));
                    self.counters.last_completed_cycle_stw_ops =
                        self.counters.current_cycle_stw_ops;
                    let regs_after = self.fiber_regs_snapshot();
                    let view_after = PureHeapView {
                        globals: &self.globals,
                        fiber_regs: &regs_after,
                        active_fibers: self.active_fibers,
                        slots: self.arena.pure_slots(),
                    };
                    let oracle_after = SafetyOracle::check_step_safety(&view_after);
                    let report = InvariantMonitor::evaluate_cycle_end(
                        self.cycle_index,
                        &self.cycle_retained,
                        &oracle_after.live_valid,
                        &self.cycle_admissible_seqs,
                        &self.prev_cycle_floating_seqs,
                        self.cycle_mutator_ops,
                        self.pre_sweep_occupied_count,
                    );
                    self.prev_cycle_floating_seqs = report
                        .floating_garbage
                        .iter()
                        .map(|&(_, seq)| seq)
                        .collect();
                    cycle_end_report = Some(report);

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
                CollectorOp::SweepSlot { slot: swept_slot }
            }
            CollectorPhase::WaitingForMinorScavenge | CollectorPhase::MinorScavengeStw => {
                assert!(
                    self.all_fibers_at_safepoint(),
                    "MinorScavenge requires all fibers Parked or Idle"
                );
                let (op, maybe_fault) = self.execute_minor_scavenge_stw(step)?;
                scavenge_fault = maybe_fault;
                op
            }
        };

        self.account_collector_op_counters(collector_op);
        self.assert_color_and_worklist_invariants();

        let pre_sweep_live_hit = if swept_freed_obj.is_some() {
            pre_sweep_live_candidate
        } else {
            None
        };

        let snap = self.build_step_snapshot(
            ExecutedOp::Collector(collector_op),
            pre_sweep_live_hit,
            cycle_end_report,
            scavenge_fault,
            Vec::new(),
        );

        if let Some(freed_ref) = swept_freed_obj {
            assert_eq!(
                pre_sweep_live_hit.is_some(),
                snap.oracle.has_bad_ref_to(freed_ref),
                "observational pre_sweep_live_hit ({:?}) for freed {:?} must iff post-sweep BadReachableRef",
                pre_sweep_live_hit,
                freed_ref
            );
        }

        Ok(snap)
    }

    fn execute_minor_scavenge_stw(
        &mut self,
        step: u32,
    ) -> Result<(CollectorOp, Option<VmFault>), String> {
        let gen_cfg = self
            .arena
            .generational_config()
            .ok_or_else(|| "MinorScavenge requires generational config".to_string())?;
        let nursery_slots = gen_cfg.nursery_slots;
        let total_slots = self.arena.total_slots();
        let card_width = gen_cfg.card_width();
        let num_cards = gen_cfg.num_cards(total_slots);

        let regs_before = self.fiber_regs_snapshot();
        let pure_before = PureHeapView {
            globals: &self.globals,
            fiber_regs: &regs_before,
            active_fibers: self.active_fibers,
            slots: self.arena.pure_slots(),
        };
        let true_live_before = SafetyOracle::check_step_safety(&pure_before).live_valid;

        let mut dirty_cards: Vec<u16> = Vec::new();
        for c_idx in 0..num_cards {
            if self.arena.card_state(c_idx) == Some(CardState::Dirty) {
                dirty_cards.push(c_idx);
            }
        }

        let mut slots_scanned: u16 = 0;
        let mut dirty_slots_with_young_ref: u32 = 0;
        let mut live_young: BTreeSet<ObjRef> = BTreeSet::new();
        let mut young_queue: VecDeque<ObjRef> = VecDeque::new();

        let is_valid_young =
            |arena: &Arena, r: ObjRef| -> bool { r.slot < nursery_slots && arena.is_valid_ref(r) };

        for target in self.globals.into_iter().flatten() {
            if is_valid_young(&self.arena, target) && live_young.insert(target) {
                young_queue.push_back(target);
            }
        }
        for f_idx in 0..usize::from(self.active_fibers) {
            for target in self.fibers[f_idx].regs.into_iter().flatten() {
                if is_valid_young(&self.arena, target) && live_young.insert(target) {
                    young_queue.push_back(target);
                }
            }
        }
        for &c_idx in &dirty_cards {
            let start = nursery_slots.saturating_add(c_idx.saturating_mul(card_width));
            let end = start.saturating_add(card_width).min(total_slots);
            slots_scanned = slots_scanned.saturating_add(end.saturating_sub(start));
            for s in start..end {
                if let SlotState::Occupied { fields, .. } = self.arena.slots()[usize::from(s)] {
                    let mut slot_had_young = false;
                    for target in fields.into_iter().flatten() {
                        if is_valid_young(&self.arena, target) {
                            slot_had_young = true;
                            if live_young.insert(target) {
                                young_queue.push_back(target);
                            }
                        }
                    }
                    if slot_had_young {
                        dirty_slots_with_young_ref += 1;
                    }
                }
            }
        }

        // Transitive closure over young-to-young (`Nursery -> Nursery`) fields.
        while let Some(young_obj) = young_queue.pop_front() {
            if let Some(fields) = self.arena.fields_of(young_obj) {
                for child in fields.into_iter().flatten() {
                    if is_valid_young(&self.arena, child) && live_young.insert(child) {
                        young_queue.push_back(child);
                    }
                }
            }
        }

        // Atomic pre-flight OldGen capacity check (`F4c`): ZERO partial movement on failure!
        let free_old_slots = self
            .arena
            .count_free_slots_in_range(nursery_slots, total_slots);
        let needed = live_young.len() as u16;
        if needed > free_old_slots {
            let fault = VmFault::OldGenPromotionExhausted {
                needed,
                available: free_old_slots,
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

        // Promote `LiveYoung` in ascending nursery slot order (`ObjRef` Ord is `(slot, epoch)`).
        let mut forward_map: BTreeMap<ObjRef, ObjRef> = BTreeMap::new();
        let mut original_fields_map: BTreeMap<ObjRef, [Option<ObjRef>; NUM_OBJECT_FIELDS]> =
            BTreeMap::new();

        for &young_ref in &live_young {
            let alloc_seq = self
                .arena
                .alloc_seq_of(young_ref)
                .expect("live young has alloc_seq");
            let label_id = self
                .arena
                .label_id_of(young_ref)
                .expect("live young has label_id");
            let orig_fields = self
                .arena
                .fields_of(young_ref)
                .expect("live young has fields");
            original_fields_map.insert(young_ref, orig_fields);

            let promoted_ref = self
                .arena
                .promote_to_lowest_old_slot(alloc_seq, label_id, [None; NUM_OBJECT_FIELDS])
                .expect("pre-flight capacity checked");
            forward_map.insert(young_ref, promoted_ref);

            if !true_live_before.contains(&young_ref) {
                self.nepotism_seqs.insert(alloc_seq);
            }

            self.slot_audit_log.push(SlotAuditEvent::PromotedNursery {
                old_target: young_ref,
                promoted_to: promoted_ref,
                alloc_seq,
                step,
            });
        }

        // Rewrite promoted objects' fields using `forward_map`.
        for (&young_ref, &promoted_ref) in &forward_map {
            let orig_fields = original_fields_map[&young_ref];
            for (k_idx, maybe_child) in orig_fields.into_iter().enumerate() {
                let rewritten = maybe_child.map(|c| forward_map.get(&c).copied().unwrap_or(c));
                self.arena.write_field(promoted_ref, k_idx as u8, rewritten);
            }
        }

        // Rewrite Globals and FiberRegs.
        for g_ref in &mut self.globals {
            if let Some(cur) = *g_ref {
                if let Some(&new_r) = forward_map.get(&cur) {
                    *g_ref = Some(new_r);
                }
            }
        }
        for f_idx in 0..usize::from(self.active_fibers) {
            for r_ref in &mut self.fibers[f_idx].regs {
                if let Some(cur) = *r_ref {
                    if let Some(&new_r) = forward_map.get(&cur) {
                        *r_ref = Some(new_r);
                    }
                }
            }
        }

        // Rewrite ONLY scanned `DIRTY` OldGen cards (`CLEAN` cards remain untouched!).
        for &c_idx in &dirty_cards {
            let start = nursery_slots.saturating_add(c_idx.saturating_mul(card_width));
            let end = start.saturating_add(card_width).min(total_slots);
            for s in start..end {
                if let SlotState::Occupied { epoch, fields, .. } =
                    self.arena.slots()[usize::from(s)]
                {
                    let holder = ObjRef { slot: s, epoch };
                    for (k_idx, maybe_val) in fields.into_iter().enumerate() {
                        if let Some(cur) = maybe_val {
                            if let Some(&new_r) = forward_map.get(&cur) {
                                self.arena.write_field(holder, k_idx as u8, Some(new_r));
                            }
                        }
                    }
                }
            }
        }

        // Reclaim all occupied Nursery slots `[0..nursery_slots)`.
        for s in 0..nursery_slots {
            if let SlotState::Occupied {
                epoch, alloc_seq, ..
            } = self.arena.slots()[usize::from(s)]
            {
                let old_ref = ObjRef { slot: s, epoch };
                self.arena.free_slot(s);
                if !forward_map.contains_key(&old_ref) {
                    self.slot_audit_log.push(SlotAuditEvent::ReclaimedNursery {
                        target: old_ref,
                        alloc_seq,
                        step,
                    });
                }
            }
        }

        // Conditional card reset: reset scanned card `c = Clean` iff 0 young refs remain in `c`.
        for &c_idx in &dirty_cards {
            let start = nursery_slots.saturating_add(c_idx.saturating_mul(card_width));
            let end = start.saturating_add(card_width).min(total_slots);
            let mut still_has_young = false;
            for s in start..end {
                if let SlotState::Occupied { fields, .. } = self.arena.slots()[usize::from(s)] {
                    if fields.into_iter().flatten().any(|t| t.slot < nursery_slots) {
                        still_has_young = true;
                        break;
                    }
                }
            }
            if !still_has_young {
                self.arena.set_card_state(c_idx, CardState::Clean);
            }
        }

        let promoted_count = forward_map.len() as u16;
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

    fn execute_mark_term_stw_op(&mut self, step: u32) -> CollectorOp {
        if self.policy.mark_term_rescan_stacks {
            for f_idx in 0..usize::from(self.active_fibers) {
                if self.fibers[f_idx].root_color == RootColor::GrayRoot {
                    let regs = self.fibers[f_idx].regs;
                    for target in regs.into_iter().flatten() {
                        self.shade_object(target, ShadeCause::RootScan { step });
                    }
                    self.fibers[f_idx].root_color = RootColor::BlackRoot;
                    self.counters.mark_term_stw_ops += 1;
                    return CollectorOp::RescanFiberStw { fiber: f_idx as u8 };
                }
            }
            if let Some(popped) = self.mark_worklist.pop_front() {
                self.pop_and_scan_gray_object(popped, step);
                self.counters.mark_term_stw_ops += 1;
                return CollectorOp::MarkTermDrainPop { popped };
            }
            self.enter_sweep_from_mark_term();
            self.counters.mark_term_stw_ops += 1;
            CollectorOp::MarkTermFinishStw
        } else if !self.mark_worklist.is_empty() {
            self.safepoint_requested = None;
            self.unpark_all_fibers();
            self.phase = CollectorPhase::Marking;
            self.counters.mark_term_stw_ops += 1;
            self.counters.mark_term_aborts += 1;
            CollectorOp::MarkTermAbortStw
        } else {
            self.enter_sweep_from_mark_term();
            self.counters.mark_term_stw_ops += 1;
            CollectorOp::MarkTermFinishStw
        }
    }

    fn enter_sweep_from_mark_term(&mut self) {
        assert_eq!(
            self.cycle_mark_pops as usize,
            self.cycle_shaded_seqs.len(),
            "mark pops must equal distinct objects shaded Gray in cycle"
        );
        assert!(self.cycle_shaded_seqs.len() <= usize::from(self.arena.total_slots()));
        self.safepoint_requested = None;
        self.unpark_all_fibers();
        self.pre_sweep_occupied_count = self.arena.occupied_count();
        self.phase = CollectorPhase::Sweep { cursor: 0 };
    }

    fn begin_major_cycle(&mut self, _step: u32) {
        self.cycle_index = self.cycle_index.saturating_add(1);
        self.counters.current_cycle_stw_ops = 0;
        self.counters.mark_term_stw_ops = 0;
        self.cycle_retained.clear();
        self.cycle_admissible_seqs.clear();
        self.cycle_max_colors.clear();
        self.cycle_shaded_seqs.clear();
        self.cycle_mark_pops = 0;
        self.cycle_mutator_ops = 0;

        let regs = self.fiber_regs_snapshot();
        let view = PureHeapView {
            globals: &self.globals,
            fiber_regs: &regs,
            active_fibers: self.active_fibers,
            slots: self.arena.pure_slots(),
        };
        let oracle = SafetyOracle::check_step_safety(&view);
        for valid_ref in oracle.live_valid {
            if let Some(seq) = self.arena.alloc_seq_of(valid_ref) {
                self.cycle_admissible_seqs.insert(seq);
            }
        }
        for slot_state in self.arena.slots() {
            if let SlotState::Occupied {
                alloc_seq, color, ..
            } = *slot_state
            {
                self.cycle_max_colors.insert(alloc_seq, color);
            }
        }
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
            | CollectorPhase::MarkTermStw => {
                if self.policy.alloc_color_during_mark == crate::arena::AllocMarkColor::Black
                    && self.barrier_mutation == BarrierMutation::OmitBlackAllocDuringMark
                {
                    TriColor::White
                } else {
                    self.policy.alloc_color_during_mark.to_tricolor()
                }
            }
            CollectorPhase::Sweep { cursor } => {
                let first_free = self
                    .arena
                    .slots()
                    .iter()
                    .position(|s| matches!(s, SlotState::Free { .. }))
                    .map(|idx| idx as u16);
                match first_free {
                    Some(slot) if slot < cursor => TriColor::White,
                    _ => TriColor::Black,
                }
            }
        }
    }

    fn run_write_barrier(
        &mut self,
        origin: StoreOrigin,
        fiber: u8,
        op_idx: u32,
        step: u32,
        old_val: Option<ObjRef>,
        new_val: Option<ObjRef>,
    ) {
        let barrier_active = matches!(
            self.phase,
            CollectorPhase::Marking | CollectorPhase::WaitingForMarkTerm
        );
        if !barrier_active {
            return;
        }
        #[cfg(any(test, feature = "fault_inject_test_only"))]
        if self.bypass_write_barriers_test_only {
            return;
        }

        let omit_insert = (origin == StoreOrigin::HeapField
            && self.barrier_mutation == BarrierMutation::OmitHeapFieldInsert)
            || (origin == StoreOrigin::Global
                && self.barrier_mutation == BarrierMutation::OmitGlobalInsert);
        let omit_delete = (origin == StoreOrigin::HeapField
            && self.barrier_mutation == BarrierMutation::OmitHeapFieldDelete)
            || (origin == StoreOrigin::Global
                && self.barrier_mutation == BarrierMutation::OmitGlobalDelete);

        match self.policy.barrier {
            HeapBarrierKind::None => {}
            HeapBarrierKind::DijkstraInsert => {
                self.counters.tricolor_barrier_checks += 1;
                if !omit_insert {
                    if let Some(target) = new_val {
                        if self.shade_object(
                            target,
                            ShadeCause::DijkstraHalf {
                                fiber,
                                op_idx,
                                step,
                            },
                        ) {
                            self.counters.tricolor_barrier_shades += 1;
                        }
                    }
                }
            }
            HeapBarrierKind::YuasaDelete => {
                self.counters.tricolor_barrier_checks += 1;
                if !omit_delete {
                    if let Some(target) = old_val {
                        if self.shade_object(
                            target,
                            ShadeCause::YuasaHalf {
                                fiber,
                                op_idx,
                                step,
                            },
                        ) {
                            self.counters.tricolor_barrier_shades += 1;
                        }
                    }
                }
            }
            HeapBarrierKind::HybridUnconditional => {
                self.counters.tricolor_barrier_checks += 1;
                if !omit_delete {
                    if let Some(target) = old_val {
                        if self.shade_object(
                            target,
                            ShadeCause::YuasaHalf {
                                fiber,
                                op_idx,
                                step,
                            },
                        ) {
                            self.counters.tricolor_barrier_shades += 1;
                        }
                    }
                }
                if !omit_insert {
                    if let Some(target) = new_val {
                        if self.shade_object(
                            target,
                            ShadeCause::DijkstraHalf {
                                fiber,
                                op_idx,
                                step,
                            },
                        ) {
                            self.counters.tricolor_barrier_shades += 1;
                        }
                    }
                }
            }
            HeapBarrierKind::Go18HybridConditional => {
                self.counters.tricolor_barrier_checks += 1;
                if !omit_delete {
                    if let Some(target) = old_val {
                        if self.shade_object(
                            target,
                            ShadeCause::YuasaHalf {
                                fiber,
                                op_idx,
                                step,
                            },
                        ) {
                            self.counters.tricolor_barrier_shades += 1;
                        }
                    }
                }
                if self.fibers[usize::from(fiber)].barrier_scan_state == FiberScanState::Unscanned
                    && self.barrier_mutation != BarrierMutation::OmitUnscannedFiberConditional
                {
                    if let Some(target) = new_val {
                        if self.shade_object(
                            target,
                            ShadeCause::DijkstraHalf {
                                fiber,
                                op_idx,
                                step,
                            },
                        ) {
                            self.counters.tricolor_barrier_shades += 1;
                        }
                    }
                }
            }
        }
    }

    fn shade_object(&mut self, target: ObjRef, cause: ShadeCause) -> bool {
        if self.arena.color_of(target) != Some(TriColor::White) {
            return false;
        }
        self.arena.set_color(target, TriColor::Gray);
        self.mark_worklist.push_back(target);
        if let Some(seq) = self.arena.alloc_seq_of(target) {
            self.shade_causes.entry(seq).or_insert(cause);
            self.cycle_shaded_seqs.insert(seq);
            self.cycle_max_colors.insert(seq, TriColor::Gray);
        }
        true
    }

    fn pop_and_scan_gray_object(&mut self, obj: ObjRef, step: u32) {
        let parent_seq = self.arena.alloc_seq_of(obj).unwrap_or(0);
        for field_idx in 0..(NUM_OBJECT_FIELDS as u8) {
            if let Some(Some(child)) = self.arena.read_field(obj, field_idx) {
                self.shade_object(
                    child,
                    ShadeCause::GraphTraverse {
                        parent_alloc_seq: parent_seq,
                        step,
                    },
                );
            }
        }
        self.arena.set_color(obj, TriColor::Black);
        if let Some(seq) = self.arena.alloc_seq_of(obj) {
            self.cycle_max_colors.insert(seq, TriColor::Black);
        }
        self.cycle_mark_pops += 1;
    }

    pub fn any_fiber_scanned_once(&self) -> bool {
        let limit = usize::from(self.active_fibers);
        self.fibers[..limit]
            .iter()
            .any(|f| f.barrier_scan_state == FiberScanState::ScannedOnce)
    }

    pub fn all_fibers_scanned_once(&self) -> bool {
        let limit = usize::from(self.active_fibers);
        self.fibers[..limit]
            .iter()
            .all(|f| f.barrier_scan_state == FiberScanState::ScannedOnce)
    }

    fn first_unscanned_fiber_at_safepoint(&self) -> Option<u8> {
        for (f_idx, fiber) in self
            .fibers
            .iter()
            .enumerate()
            .take(usize::from(self.active_fibers))
        {
            if fiber.barrier_scan_state == FiberScanState::Unscanned
                && fiber.state.is_at_safepoint()
            {
                return Some(f_idx as u8);
            }
        }
        None
    }

    fn first_unscanned_running_fiber(&self) -> Option<u8> {
        for (f_idx, fiber) in self
            .fibers
            .iter()
            .enumerate()
            .take(usize::from(self.active_fibers))
        {
            if fiber.barrier_scan_state == FiberScanState::Unscanned
                && fiber.state == FiberState::Running
            {
                return Some(f_idx as u8);
            }
        }
        None
    }

    fn scan_single_fiber(&mut self, fiber: u8, step: u32) {
        let f_idx = usize::from(fiber);
        assert!(self.fibers[f_idx].state.is_at_safepoint());
        let regs = self.fibers[f_idx].regs;
        for target in regs.into_iter().flatten() {
            self.shade_object(target, ShadeCause::RootScan { step });
        }
        self.fibers[f_idx].barrier_scan_state = FiberScanState::ScannedOnce;
        self.fibers[f_idx].root_color = if self.policy.mark_term_rescan_stacks {
            RootColor::GrayRoot
        } else {
            RootColor::BlackRoot
        };
        if self.safepoint_requested == Some(SafepointTarget::Fiber(fiber)) {
            self.safepoint_requested = None;
            if matches!(
                self.fibers[f_idx].state,
                FiberState::Parked {
                    reason: SafepointReason::FiberScan
                }
            ) {
                self.fibers[f_idx].state =
                    if (self.fibers[f_idx].pc as usize) >= self.fibers[f_idx].effective_len() {
                        FiberState::Idle
                    } else {
                        FiberState::Running
                    };
            }
        }
    }

    fn account_fiber_activity_before_step(&mut self) {
        for f_idx in 0..usize::from(self.active_fibers) {
            match self.fibers[f_idx].state {
                FiberState::Running => {
                    self.counters.active_steps[f_idx] += 1;
                }
                FiberState::Parked { .. } => {
                    self.counters.active_steps[f_idx] += 1;
                    self.counters.parked_steps[f_idx] += 1;
                }
                FiberState::Idle | FiberState::Faulted(_) => {}
            }
        }
    }

    fn record_mutator_exec(&mut self, fiber: u8) -> Option<CollectorWarning> {
        let f_idx = usize::from(fiber);
        self.counters.mutator_ops[f_idx] += 1;
        if self.phase != CollectorPhase::Idle {
            self.cycle_mutator_ops += 1;
        }
        if self
            .safepoint_requested
            .and_then(|t| t.targets_fiber(fiber))
            .is_some()
        {
            self.fibers[f_idx].wait_ops_since_request += 1;
            let wait_ops = self.fibers[f_idx].wait_ops_since_request;
            if wait_ops == SAFEPOINT_WARN_THRESHOLD + 1 {
                self.counters.safepoint_warnings += 1;
                return Some(CollectorWarning::SafepointStarvation { fiber, wait_ops });
            }
        }
        None
    }

    fn advance_pc(&mut self, fiber: u8) {
        let f_idx = usize::from(fiber);
        self.fibers[f_idx].pending_parked_retry = false;
        self.fibers[f_idx].pc += 1;
        if (self.fibers[f_idx].pc as usize) >= self.fibers[f_idx].effective_len() {
            self.finish_fiber_to_idle(fiber);
        }
    }

    fn finish_fiber_to_idle(&mut self, fiber: u8) {
        let f_idx = usize::from(fiber);
        if self
            .safepoint_requested
            .and_then(|t| t.targets_fiber(fiber))
            .is_some()
        {
            let wait = self.fibers[f_idx].wait_ops_since_request;
            if self.all_other_targeted_fibers_at_safepoint(fiber) {
                self.counters.ttsp_last_fiber_mutator_ops = wait;
                if wait > self.counters.max_ttsp_mutator_ops {
                    self.counters.max_ttsp_mutator_ops = wait;
                }
            }
        }
        self.fibers[f_idx].state = FiberState::Idle;
    }

    fn park_fiber(&mut self, fiber: u8, reason: SafepointReason) {
        let f_idx = usize::from(fiber);
        let wait = self.fibers[f_idx].wait_ops_since_request;
        if self.all_other_targeted_fibers_at_safepoint(fiber) {
            self.counters.ttsp_last_fiber_mutator_ops = wait;
            if wait > self.counters.max_ttsp_mutator_ops {
                self.counters.max_ttsp_mutator_ops = wait;
            }
        }
        self.fibers[f_idx].state = FiberState::Parked { reason };
    }

    fn all_other_targeted_fibers_at_safepoint(&self, arriving_fiber: u8) -> bool {
        let Some(target) = self.safepoint_requested else {
            return false;
        };
        for (f_idx, fiber) in self
            .fibers
            .iter()
            .enumerate()
            .take(usize::from(self.active_fibers))
        {
            let f = f_idx as u8;
            if f != arriving_fiber
                && target.targets_fiber(f).is_some()
                && !fiber.state.is_at_safepoint()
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
        for f_idx in 0..usize::from(self.active_fibers) {
            self.fibers[f_idx].wait_ops_since_request = 0;
        }
    }

    fn unpark_all_fibers(&mut self) {
        for f_idx in 0..usize::from(self.active_fibers) {
            if let FiberState::Parked { reason } = self.fibers[f_idx].state {
                // Keep fibers parked on full-Nursery `MinorScavenge` while `minor_scavenge_deferred`
                // is pending during an active Major GC cycle (`F4c`).
                if reason == SafepointReason::MinorScavenge && self.minor_scavenge_deferred {
                    continue;
                }
                if (self.fibers[f_idx].pc as usize) >= self.fibers[f_idx].effective_len() {
                    self.fibers[f_idx].state = FiberState::Idle;
                } else {
                    self.fibers[f_idx].state = FiberState::Running;
                }
            }
        }
    }

    fn unpark_all_fibers_including_minor(&mut self) {
        for f_idx in 0..usize::from(self.active_fibers) {
            if matches!(self.fibers[f_idx].state, FiberState::Parked { .. }) {
                if (self.fibers[f_idx].pc as usize) >= self.fibers[f_idx].effective_len() {
                    self.fibers[f_idx].state = FiberState::Idle;
                } else {
                    self.fibers[f_idx].state = FiberState::Running;
                }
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

    fn assert_color_and_worklist_invariants(&self) {
        let mut worklist_set = BTreeSet::new();
        for &r in &self.mark_worklist {
            assert!(
                worklist_set.insert(r),
                "mark_worklist must not contain duplicates"
            );
            assert_eq!(
                self.arena.color_of(r),
                Some(TriColor::Gray),
                "every entry in mark_worklist must have color Gray"
            );
        }

        let in_marking_window = matches!(
            self.phase,
            CollectorPhase::MarkStartStw
                | CollectorPhase::Marking
                | CollectorPhase::WaitingForMarkTerm
                | CollectorPhase::MarkTermStw
        );

        for (slot_idx, slot_state) in self.arena.slots().iter().enumerate() {
            if let SlotState::Occupied {
                epoch,
                alloc_seq,
                color,
                ..
            } = *slot_state
            {
                let obj_ref = ObjRef {
                    slot: slot_idx as u16,
                    epoch,
                };
                if color == TriColor::Gray {
                    assert!(
                        worklist_set.contains(&obj_ref),
                        "Gray object {:?} must reside on mark_worklist",
                        obj_ref
                    );
                }
                if matches!(
                    self.phase,
                    CollectorPhase::Idle
                        | CollectorPhase::WaitingForMinorScavenge
                        | CollectorPhase::MinorScavengeStw
                ) {
                    assert_eq!(
                        color,
                        TriColor::White,
                        "at Idle/MinorScavenge all occupied slots must be White"
                    );
                }
                if in_marking_window {
                    if let Some(&prev_max) = self.cycle_max_colors.get(&alloc_seq) {
                        assert!(
                            color >= prev_max,
                            "monotone color violation for alloc_seq {alloc_seq}"
                        );
                    }
                }
            }
        }
    }

    fn build_step_snapshot(
        &mut self,
        executed_op: ExecutedOp,
        pre_sweep_live_hit: Option<ObjRef>,
        cycle_end: Option<CycleEndReport>,
        fiber_fault: Option<VmFault>,
        warnings: Vec<CollectorWarning>,
    ) -> StepSnapshot {
        let regs = self.fiber_regs_snapshot();
        let view = PureHeapView {
            globals: &self.globals,
            fiber_regs: &regs,
            active_fibers: self.active_fibers,
            slots: self.arena.pure_slots(),
        };
        let oracle = SafetyOracle::check_step_safety(&view);
        let all_classified =
            FaultClassifier::classify(&oracle.bad_reachable_refs, &self.slot_audit_log);
        let mut newly_classified_faults = Vec::new();
        for fault in all_classified {
            if self.seen_bad_targets.insert(fault.target_identity()) {
                newly_classified_faults.push(fault);
            }
        }

        let root_colors = self.fiber_root_colors_snapshot();
        let invariants = InvariantMonitor::evaluate_step(&MonitorStateView {
            phase: self.phase,
            arena: &self.arena,
            globals: &self.globals,
            global_root_color: self.global_root_color,
            fiber_regs: &regs,
            fiber_root_colors: &root_colors,
            active_fibers: self.active_fibers,
        });

        StepSnapshot {
            step_index: self.step_index,
            cycle_index: self.cycle_index,
            executed_op,
            phase: self.phase,
            oracle,
            pre_sweep_live_hit,
            newly_classified_faults,
            invariants,
            cycle_end,
            fiber_fault,
            warnings,
            minor_scavenge_deferred: self.minor_scavenge_deferred,
            nepotism_seqs: self.nepotism_seqs.iter().copied().collect(),
            counters: self.counters.clone(),
            state_digest_hex: crate::replay::state_digest_hex(self),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arena::AllocMarkColor;
    use crate::monitor::PrecisionFault;
    use crate::presets::{build_preset, PresetId};

    #[test]
    fn negative_control_bypassing_barriers_causes_sound_yuasa_and_hybrid_to_fail() {
        let spec = build_preset(PresetId::LostObjectUaf);
        for barrier in [
            HeapBarrierKind::YuasaDelete,
            HeapBarrierKind::Go18HybridConditional,
        ] {
            let policy = CollectorPolicy {
                barrier,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut vm = spec.tape.build_vm(policy).expect("build vm");
            vm.set_bypass_write_barriers_test_only(true);
            let mut detected = Vec::new();
            for actor in &spec.tape.actor_slots {
                let snap = match *actor {
                    crate::counterfactual::ActorSlot::Collector => {
                        vm.step_collector().expect("collector step")
                    }
                    crate::counterfactual::ActorSlot::CollectorRequestMinor => {
                        vm.step_collector_request_minor().expect("minor req")
                    }
                    crate::counterfactual::ActorSlot::Mutator { fiber } => {
                        vm.step_mutator(fiber).expect("mutator step")
                    }
                    crate::counterfactual::ActorSlot::EditMutator { fiber } => {
                        vm.step_edit_mutator(fiber).expect("edit mutator step")
                    }
                };
                detected.extend(snap.newly_classified_faults);
            }
            assert_eq!(
                detected.len(),
                1,
                "bypassing {barrier:?} must be caught by SafetyOracle"
            );
        }
    }

    #[test]
    fn synthetic_untracked_black_retention_triggers_precision_fault() {
        let policy = CollectorPolicy {
            barrier: HeapBarrierKind::Go18HybridConditional,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: false,
            alloc_color_during_mark: AllocMarkColor::Black,
        };
        let arena = Arena::new(2);
        let mut vm = Vm::new(
            policy,
            arena,
            1,
            [None; NUM_GLOBALS],
            [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
            vec![Vec::new()],
        )
        .expect("vm init");

        vm.step_collector().expect("req mark start");
        vm.step_collector().expect("scan globals");
        vm.step_collector().expect("scan stacks");
        let injected = vm
            .inject_untracked_black_object_for_precision_test(99)
            .expect("inject synthetic black dead slot");
        vm.step_collector().expect("req mark term");
        vm.step_collector().expect("finish mark term");
        let _s0 = vm.step_collector().expect("sweep slot 0");
        let s1 = vm.step_collector().expect("sweep slot 1 -> end cycle");
        let cyc = s1.cycle_end.expect("cycle end report");
        assert!(cyc
            .precision_faults
            .contains(&PrecisionFault::OverRetainedGarbage {
                target: injected,
                alloc_seq: 0,
                cycle: 1,
            }));
    }
}
