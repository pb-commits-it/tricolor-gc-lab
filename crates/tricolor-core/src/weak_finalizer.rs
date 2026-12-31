use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::arena::{
    AllocMarkColor, Arena, ObjRef, PureHeapView, PureSlotState, SlotState, TriColor,
    MAX_ACTIVE_FIBERS, MAX_FIBERS_CAPACITY, NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use crate::blake3::blake3_256_hex;
use crate::oracle::SafetyOracle;
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::vm::{FiberScanState, FiberState, RootColor, SafepointReason, SafepointTarget, VmFault};

pub const MAX_WF_SLOTS: u16 = 64;
pub const MAX_WF_WEAK_CELLS: usize = 64;
pub const MAX_WF_FINALIZER_QUEUE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalizerState {
    None,
    Registered,
    PendingResurrection,
    Finalized,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkTermSubphase {
    RescanOrCheck,
    DrainRescanned,
    ResurrectFinalizers,
    ClearDeadWeaks,
    Finish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WfPhase {
    Idle,
    WaitingForMarkStart,
    MarkStartStw,
    Marking,
    WaitingForMarkTerm,
    MarkTermStw(MarkTermSubphase),
    Sweep { cursor: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WfMutatorOp {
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
    CreateWeak {
        fiber: u8,
        src_reg: u8,
        weak_id: u8,
    },
    UpgradeWeak {
        fiber: u8,
        weak_id: u8,
        dst_reg: u8,
    },
    RegisterFinalizer {
        fiber: u8,
        obj_reg: u8,
    },
    RunNextFinalizer {
        fiber: u8,
        resurrect_into_global: Option<u8>,
    },
}

impl WfMutatorOp {
    pub const fn fiber(self) -> u8 {
        match self {
            Self::Alloc { fiber, .. }
            | Self::LoadGlobal { fiber, .. }
            | Self::StoreGlobal { fiber, .. }
            | Self::LoadField { fiber, .. }
            | Self::StoreField { fiber, .. }
            | Self::ClearReg { fiber, .. }
            | Self::ComputeStep { fiber }
            | Self::PollSafepoint { fiber }
            | Self::CreateWeak { fiber, .. }
            | Self::UpgradeWeak { fiber, .. }
            | Self::RegisterFinalizer { fiber, .. }
            | Self::RunNextFinalizer { fiber, .. } => fiber,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WfCollectorOp {
    RequestSafepoint(SafepointTarget),
    ScanGlobalsAndQueueStw,
    ScanAllStacksStw,
    ScanFiber { fiber: u8 },
    PopMarkGray { popped: ObjRef },
    RescanFiberStw { fiber: u8 },
    MarkTermDrainPop { popped: ObjRef },
    MarkTermAbortStw,
    ResurrectFinalizersStw { resurrected: u16 },
    ClearDeadWeaksStw { cleared: u16 },
    MarkTermFinishStw,
    SweepSlot { slot: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WfInvariantKind {
    OracleDanglingPointer,
    DanglingFinalizerQueueRef,
    WeakCellValidity,
    NoDoubleFinalization,
    EventualCyclicReclamation,
}

impl WfInvariantKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OracleDanglingPointer => "OracleDanglingPointer",
            Self::DanglingFinalizerQueueRef => "DanglingFinalizerQueueRef",
            Self::WeakCellValidity => "WeakCellValidity",
            Self::NoDoubleFinalization => "NoDoubleFinalization",
            Self::EventualCyclicReclamation => "EventualCyclicReclamation",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WfInvariantViolation {
    pub kind: WfInvariantKind,
    pub step: u32,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WfFiber {
    pub state: FiberState,
    pub barrier_scan_state: FiberScanState,
    pub root_color: RootColor,
    pub regs: [Option<ObjRef>; NUM_FIBER_REGS],
}

impl Default for WfFiber {
    fn default() -> Self {
        Self {
            state: FiberState::Running,
            barrier_scan_state: FiberScanState::Unscanned,
            root_color: RootColor::GrayRoot,
            regs: [None; NUM_FIBER_REGS],
        }
    }
}

#[derive(Clone, Debug)]
pub struct WfStepReport {
    pub step_index: u32,
    pub cycle_index: u32,
    pub phase: WfPhase,
    pub violations: Vec<WfInvariantViolation>,
}

/// Non-generational cooperative tri-color mark-sweep VM extended with weak references
/// (`CreateWeak`, `UpgradeWeak` with read barrier across `Marking | WaitingForMarkTerm`),
/// one-shot finalizers with queue-as-root scanning at `MarkStart`, transitive resurrection
/// before weak clearing in `MarkTermStw`, and barriered global resurrection in `RunNextFinalizer`.
///
/// Documented semantics: finalizer resurrection executes before weak-reference clearing
/// (`ResurrectFinalizersStw` -> `ClearDeadWeaksStw` -> `MarkTermFinishStw`). This order is
/// memory-safe and allows upgrading a weak reference to a `PendingResurrection` object during
/// its resurrection cycle before clearing it atomically once `Finalized` and unreachable on the
/// subsequent collection cycle.
#[derive(Clone, Debug)]
pub struct WeakFinalizerVm {
    policy: CollectorPolicy,
    active_fibers: u8,
    step_index: u32,
    cycle_index: u32,
    phase: WfPhase,
    safepoint_requested: Option<SafepointTarget>,
    globals: [Option<ObjRef>; NUM_GLOBALS],
    fibers: [WfFiber; MAX_FIBERS_CAPACITY],
    arena: Arena,
    mark_worklist: VecDeque<ObjRef>,
    weak_cells: Vec<Option<ObjRef>>,
    finalizer_states: BTreeMap<u32, FinalizerState>,
    finalizer_queue: VecDeque<ObjRef>,
    finalizer_run_counts: BTreeMap<u32, u32>,
    weak_read_barrier_enabled: bool,
    skip_finalizer_resurrection_drain: bool,
    weak_upgrades_in_marking: u32,
    weak_upgrades_in_waiting_mark_term: u32,
    weak_clears_total: u32,
    finalizers_queued_total: u32,
    finalizers_executed_total: u32,
    queued_across_cycle_starts: u32,
    violations: Vec<WfInvariantViolation>,
}

impl WeakFinalizerVm {
    pub fn new(
        policy: CollectorPolicy,
        total_slots: u16,
        active_fibers: u8,
        weak_cell_count: usize,
    ) -> Result<Self, String> {
        if total_slots == 0 || total_slots > MAX_WF_SLOTS {
            return Err(format!(
                "total_slots {total_slots} outside valid range 1..={MAX_WF_SLOTS}"
            ));
        }
        if active_fibers == 0 || active_fibers > MAX_ACTIVE_FIBERS {
            return Err(format!(
                "active_fibers {active_fibers} outside valid range 1..={MAX_ACTIVE_FIBERS}"
            ));
        }
        if weak_cell_count > MAX_WF_WEAK_CELLS {
            return Err(format!(
                "weak_cell_count {weak_cell_count} exceeds {MAX_WF_WEAK_CELLS}"
            ));
        }
        let mut fibers = [WfFiber::default(); MAX_FIBERS_CAPACITY];
        for f in fibers.iter_mut().skip(usize::from(active_fibers)) {
            f.state = FiberState::Idle;
        }
        Ok(Self {
            policy,
            active_fibers,
            step_index: 0,
            cycle_index: 0,
            phase: WfPhase::Idle,
            safepoint_requested: None,
            globals: [None; NUM_GLOBALS],
            fibers,
            arena: Arena::new(total_slots),
            mark_worklist: VecDeque::new(),
            weak_cells: vec![None; weak_cell_count],
            finalizer_states: BTreeMap::new(),
            finalizer_queue: VecDeque::new(),
            finalizer_run_counts: BTreeMap::new(),
            weak_read_barrier_enabled: true,
            skip_finalizer_resurrection_drain: false,
            weak_upgrades_in_marking: 0,
            weak_upgrades_in_waiting_mark_term: 0,
            weak_clears_total: 0,
            finalizers_queued_total: 0,
            finalizers_executed_total: 0,
            queued_across_cycle_starts: 0,
            violations: Vec::new(),
        })
    }

    pub fn set_weak_read_barrier_enabled(&mut self, enabled: bool) {
        self.weak_read_barrier_enabled = enabled;
    }

    pub fn set_skip_finalizer_resurrection_drain(&mut self, skip: bool) {
        self.skip_finalizer_resurrection_drain = skip;
    }

    pub const fn policy(&self) -> CollectorPolicy {
        self.policy
    }

    pub const fn phase(&self) -> WfPhase {
        self.phase
    }

    pub const fn step_index(&self) -> u32 {
        self.step_index
    }

    pub const fn cycle_index(&self) -> u32 {
        self.cycle_index
    }

    pub const fn safepoint_requested(&self) -> Option<SafepointTarget> {
        self.safepoint_requested
    }

    pub const fn globals(&self) -> &[Option<ObjRef>; NUM_GLOBALS] {
        &self.globals
    }

    pub const fn fibers(&self) -> &[WfFiber; MAX_FIBERS_CAPACITY] {
        &self.fibers
    }

    pub const fn arena(&self) -> &Arena {
        &self.arena
    }

    pub fn weak_cells(&self) -> &[Option<ObjRef>] {
        &self.weak_cells
    }

    pub fn finalizer_queue(&self) -> &VecDeque<ObjRef> {
        &self.finalizer_queue
    }

    pub fn finalizer_state(&self, alloc_seq: u32) -> FinalizerState {
        self.finalizer_states
            .get(&alloc_seq)
            .copied()
            .unwrap_or(FinalizerState::None)
    }

    pub fn finalizer_run_count(&self, alloc_seq: u32) -> u32 {
        self.finalizer_run_counts
            .get(&alloc_seq)
            .copied()
            .unwrap_or(0)
    }

    pub const fn weak_upgrades_in_marking(&self) -> u32 {
        self.weak_upgrades_in_marking
    }

    pub const fn weak_upgrades_in_waiting_mark_term(&self) -> u32 {
        self.weak_upgrades_in_waiting_mark_term
    }

    pub const fn weak_clears_total(&self) -> u32 {
        self.weak_clears_total
    }

    pub const fn finalizers_queued_total(&self) -> u32 {
        self.finalizers_queued_total
    }

    pub const fn finalizers_executed_total(&self) -> u32 {
        self.finalizers_executed_total
    }

    pub const fn queued_across_cycle_starts(&self) -> u32 {
        self.queued_across_cycle_starts
    }

    pub fn violations(&self) -> &[WfInvariantViolation] {
        &self.violations
    }

    pub fn all_fibers_at_safepoint(&self) -> bool {
        self.fibers[..usize::from(self.active_fibers)]
            .iter()
            .all(|f| f.state.is_at_safepoint())
    }

    pub fn can_step_mutator(&self, fiber: u8) -> bool {
        let idx = usize::from(fiber);
        idx < usize::from(self.active_fibers)
            && matches!(self.fibers[idx].state, FiberState::Running)
    }

    pub fn set_fiber_idle(&mut self, fiber: u8) {
        let idx = usize::from(fiber);
        if idx < usize::from(self.active_fibers) {
            self.fibers[idx].state = FiberState::Idle;
            self.update_implicit_safepoint_transitions();
        }
    }

    pub fn can_step_collector(&self) -> bool {
        match self.phase {
            WfPhase::Idle => true,
            WfPhase::WaitingForMarkStart | WfPhase::MarkStartStw => self.all_fibers_at_safepoint(),
            WfPhase::Marking => {
                self.first_unscanned_fiber_at_safepoint().is_some()
                    || (self.safepoint_requested.is_none()
                        && self.first_unscanned_running_fiber().is_some()
                        && (self.mark_worklist.is_empty() || !self.any_fiber_scanned_once()))
                    || !self.mark_worklist.is_empty()
                    || (self.safepoint_requested.is_none() && self.all_fibers_scanned_once())
            }
            WfPhase::WaitingForMarkTerm | WfPhase::MarkTermStw(_) => self.all_fibers_at_safepoint(),
            WfPhase::Sweep { cursor } => cursor < self.arena.total_slots(),
        }
    }

    pub fn digest_hex(&self) -> String {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"TRICOLOR_WF_STATE_V1\0");
        buf.extend_from_slice(&self.step_index.to_le_bytes());
        buf.extend_from_slice(&self.cycle_index.to_le_bytes());
        buf.extend_from_slice(&(self.arena.occupied_count()).to_le_bytes());
        for &g in &self.globals {
            match g {
                None => buf.push(0),
                Some(r) => {
                    buf.push(1);
                    buf.extend_from_slice(&r.slot.to_le_bytes());
                    buf.extend_from_slice(&r.epoch.to_le_bytes());
                }
            }
        }
        for &w in &self.weak_cells {
            match w {
                None => buf.push(0),
                Some(r) => {
                    buf.push(1);
                    buf.extend_from_slice(&r.slot.to_le_bytes());
                    buf.extend_from_slice(&r.epoch.to_le_bytes());
                }
            }
        }
        for &q in &self.finalizer_queue {
            buf.extend_from_slice(&q.slot.to_le_bytes());
            buf.extend_from_slice(&q.epoch.to_le_bytes());
        }
        blake3_256_hex(&buf)
    }

    /// Executes one capability-legal extended mutator instruction and evaluates all step invariants.
    pub fn step_mutator(&mut self, op: WfMutatorOp) -> Result<WfStepReport, String> {
        let fiber = op.fiber();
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
        self.step_index = self.step_index.saturating_add(1);

        match op {
            WfMutatorOp::Alloc {
                dst_reg, label_id, ..
            } => {
                if usize::from(dst_reg) >= NUM_FIBER_REGS {
                    return Err(format!("dst_reg {dst_reg} out of bounds"));
                }
                if let Some(reason) = self
                    .safepoint_requested
                    .and_then(|t| t.targets_fiber(fiber))
                {
                    self.fibers[f_idx].state = FiberState::Parked { reason };
                } else {
                    let birth_color = self.birth_color_for_alloc();
                    if let Some((obj_ref, alloc_seq)) = self.arena.allocate(label_id, birth_color) {
                        self.finalizer_states
                            .insert(alloc_seq, FinalizerState::None);
                        self.fibers[f_idx].regs[usize::from(dst_reg)] = Some(obj_ref);
                    } else {
                        self.fibers[f_idx].state = FiberState::Faulted(VmFault::OutOfMemory);
                    }
                }
            }
            WfMutatorOp::LoadGlobal {
                dst_reg,
                global_idx,
                ..
            } => {
                if usize::from(dst_reg) >= NUM_FIBER_REGS || usize::from(global_idx) >= NUM_GLOBALS
                {
                    return Err("register/global out of bounds".into());
                }
                self.fibers[f_idx].regs[usize::from(dst_reg)] =
                    self.globals[usize::from(global_idx)];
            }
            WfMutatorOp::StoreGlobal {
                global_idx,
                src_reg,
                ..
            } => {
                if usize::from(global_idx) >= NUM_GLOBALS {
                    return Err("global_idx out of bounds".into());
                }
                if let Some(r) = src_reg {
                    if usize::from(r) >= NUM_FIBER_REGS {
                        return Err("src_reg out of bounds".into());
                    }
                }
                let new_val = src_reg.and_then(|r| self.fibers[f_idx].regs[usize::from(r)]);
                let old_val = self.globals[usize::from(global_idx)];
                self.run_write_barrier(fiber, old_val, new_val);
                self.globals[usize::from(global_idx)] = new_val;
            }
            WfMutatorOp::LoadField {
                dst_reg,
                obj_reg,
                field_idx,
                ..
            } => {
                if usize::from(dst_reg) >= NUM_FIBER_REGS
                    || usize::from(obj_reg) >= NUM_FIBER_REGS
                    || usize::from(field_idx) >= NUM_OBJECT_FIELDS
                {
                    return Err("LoadField index out of bounds".into());
                }
                if let Some(obj_ref) = self.fibers[f_idx].regs[usize::from(obj_reg)] {
                    if let Some(val) = self.arena.read_field(obj_ref, field_idx) {
                        self.fibers[f_idx].regs[usize::from(dst_reg)] = val;
                    } else {
                        self.fibers[f_idx].state =
                            FiberState::Faulted(VmFault::UseAfterFree(obj_ref));
                    }
                }
            }
            WfMutatorOp::StoreField {
                obj_reg,
                field_idx,
                val_reg,
                ..
            } => {
                if usize::from(obj_reg) >= NUM_FIBER_REGS
                    || usize::from(field_idx) >= NUM_OBJECT_FIELDS
                {
                    return Err("StoreField index out of bounds".into());
                }
                if let Some(r) = val_reg {
                    if usize::from(r) >= NUM_FIBER_REGS {
                        return Err("val_reg out of bounds".into());
                    }
                }
                if let Some(obj_ref) = self.fibers[f_idx].regs[usize::from(obj_reg)] {
                    if let Some(old_val) = self.arena.read_field(obj_ref, field_idx) {
                        let new_val = val_reg.and_then(|r| self.fibers[f_idx].regs[usize::from(r)]);
                        self.run_write_barrier(fiber, old_val, new_val);
                        self.arena.write_field(obj_ref, field_idx, new_val);
                    } else {
                        self.fibers[f_idx].state =
                            FiberState::Faulted(VmFault::UseAfterFree(obj_ref));
                    }
                }
            }
            WfMutatorOp::ClearReg { dst_reg, .. } => {
                if usize::from(dst_reg) >= NUM_FIBER_REGS {
                    return Err("dst_reg out of bounds".into());
                }
                self.fibers[f_idx].regs[usize::from(dst_reg)] = None;
            }
            WfMutatorOp::ComputeStep { .. } => {}
            WfMutatorOp::PollSafepoint { .. } => {
                if let Some(reason) = self
                    .safepoint_requested
                    .and_then(|t| t.targets_fiber(fiber))
                {
                    self.fibers[f_idx].state = FiberState::Parked { reason };
                }
            }
            WfMutatorOp::CreateWeak {
                src_reg, weak_id, ..
            } => {
                if usize::from(src_reg) >= NUM_FIBER_REGS
                    || usize::from(weak_id) >= self.weak_cells.len()
                {
                    return Err("CreateWeak index out of bounds".into());
                }
                self.weak_cells[usize::from(weak_id)] =
                    self.fibers[f_idx].regs[usize::from(src_reg)];
            }
            WfMutatorOp::UpgradeWeak {
                weak_id, dst_reg, ..
            } => {
                if usize::from(dst_reg) >= NUM_FIBER_REGS
                    || usize::from(weak_id) >= self.weak_cells.len()
                {
                    return Err("UpgradeWeak index out of bounds".into());
                }
                let val = self.weak_cells[usize::from(weak_id)];
                self.fibers[f_idx].regs[usize::from(dst_reg)] = val;
                if let Some(target) = val {
                    match self.phase {
                        WfPhase::Marking => {
                            self.weak_upgrades_in_marking += 1;
                            if self.weak_read_barrier_enabled {
                                self.shade_object(target);
                            }
                        }
                        WfPhase::WaitingForMarkTerm => {
                            self.weak_upgrades_in_waiting_mark_term += 1;
                            if self.weak_read_barrier_enabled {
                                self.shade_object(target);
                            }
                        }
                        _ => {}
                    }
                }
            }
            WfMutatorOp::RegisterFinalizer { obj_reg, .. } => {
                if usize::from(obj_reg) >= NUM_FIBER_REGS {
                    return Err("RegisterFinalizer obj_reg out of bounds".into());
                }
                if let Some(obj_ref) = self.fibers[f_idx].regs[usize::from(obj_reg)] {
                    if let Some(alloc_seq) = self.arena.alloc_seq_of(obj_ref) {
                        let cur = self.finalizer_state(alloc_seq);
                        if cur == FinalizerState::None {
                            self.finalizer_states
                                .insert(alloc_seq, FinalizerState::Registered);
                        }
                    }
                }
            }
            WfMutatorOp::RunNextFinalizer {
                resurrect_into_global,
                ..
            } => {
                if let Some(g) = resurrect_into_global {
                    if usize::from(g) >= NUM_GLOBALS {
                        return Err("resurrect_into_global out of bounds".into());
                    }
                }
                if let Some(obj_ref) = self.finalizer_queue.pop_front() {
                    if let Some(alloc_seq) = self.arena.alloc_seq_of(obj_ref) {
                        self.finalizer_states
                            .insert(alloc_seq, FinalizerState::Finalized);
                        let count = self.finalizer_run_counts.entry(alloc_seq).or_insert(0);
                        *count += 1;
                        self.finalizers_executed_total += 1;
                    }
                    if let Some(g_idx) = resurrect_into_global {
                        let old_val = self.globals[usize::from(g_idx)];
                        let new_val = Some(obj_ref);
                        self.run_write_barrier(fiber, old_val, new_val);
                        self.globals[usize::from(g_idx)] = new_val;
                    }
                }
            }
        }

        self.update_implicit_safepoint_transitions();
        let step_viols = self.check_all_step_invariants(false);
        self.violations.extend(step_viols.iter().cloned());

        Ok(WfStepReport {
            step_index: self.step_index,
            cycle_index: self.cycle_index,
            phase: self.phase,
            violations: step_viols,
        })
    }

    /// Executes one atomic collector micro-op and evaluates all step invariants.
    pub fn step_collector(&mut self) -> Result<(WfCollectorOp, WfStepReport), String> {
        if !self.can_step_collector() {
            return Err(format!(
                "collector cannot step in phase {:?} (safepoint={:?})",
                self.phase, self.safepoint_requested
            ));
        }
        self.step_index = self.step_index.saturating_add(1);
        let mut just_finished_mark_term = false;

        let op = match self.phase {
            WfPhase::Idle => {
                let target = SafepointTarget::AllFibers(SafepointReason::MarkStart);
                self.safepoint_requested = Some(target);
                self.phase = WfPhase::WaitingForMarkStart;
                WfCollectorOp::RequestSafepoint(target)
            }
            WfPhase::WaitingForMarkStart => {
                self.cycle_index = self.cycle_index.saturating_add(1);
                if !self.finalizer_queue.is_empty() {
                    self.queued_across_cycle_starts += 1;
                }
                // Scan BOTH globals AND finalizer_queue as MarkStart roots!
                for target in self.globals.into_iter().flatten() {
                    self.shade_object(target);
                }
                let queued: Vec<ObjRef> = self.finalizer_queue.iter().copied().collect();
                for target in queued {
                    self.shade_object(target);
                }
                for f_idx in 0..usize::from(self.active_fibers) {
                    self.fibers[f_idx].barrier_scan_state = FiberScanState::Unscanned;
                    self.fibers[f_idx].root_color = RootColor::GrayRoot;
                }
                match self.policy.root_scan {
                    RootScanMode::AtomicAllStacksStw => {
                        self.phase = WfPhase::MarkStartStw;
                    }
                    RootScanMode::IncrementalPerFiberSafepoint => {
                        self.safepoint_requested = None;
                        self.unpark_all_fibers();
                        self.phase = WfPhase::Marking;
                    }
                }
                WfCollectorOp::ScanGlobalsAndQueueStw
            }
            WfPhase::MarkStartStw => {
                for f_idx in 0..usize::from(self.active_fibers) {
                    let regs = self.fibers[f_idx].regs;
                    for target in regs.into_iter().flatten() {
                        self.shade_object(target);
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
                self.phase = WfPhase::Marking;
                WfCollectorOp::ScanAllStacksStw
            }
            WfPhase::Marking => {
                if let Some(f) = self.first_unscanned_fiber_at_safepoint() {
                    self.scan_single_fiber(f);
                    WfCollectorOp::ScanFiber { fiber: f }
                } else if self.safepoint_requested.is_none()
                    && self.first_unscanned_running_fiber().is_some()
                    && (self.mark_worklist.is_empty() || !self.any_fiber_scanned_once())
                {
                    let f = self
                        .first_unscanned_running_fiber()
                        .expect("running unscanned fiber");
                    let target = SafepointTarget::Fiber(f);
                    self.safepoint_requested = Some(target);
                    WfCollectorOp::RequestSafepoint(target)
                } else if let Some(popped) = self.mark_worklist.pop_front() {
                    self.pop_and_scan_gray_object(popped);
                    WfCollectorOp::PopMarkGray { popped }
                } else {
                    let target = SafepointTarget::AllFibers(SafepointReason::MarkTerm);
                    self.safepoint_requested = Some(target);
                    if self.all_fibers_at_safepoint() {
                        self.phase = WfPhase::MarkTermStw(MarkTermSubphase::RescanOrCheck);
                    } else {
                        self.phase = WfPhase::WaitingForMarkTerm;
                    }
                    WfCollectorOp::RequestSafepoint(target)
                }
            }
            WfPhase::WaitingForMarkTerm => {
                self.phase = WfPhase::MarkTermStw(MarkTermSubphase::RescanOrCheck);
                self.execute_mark_term_step(&mut just_finished_mark_term)
            }
            WfPhase::MarkTermStw(_) => self.execute_mark_term_step(&mut just_finished_mark_term),
            WfPhase::Sweep { cursor } => {
                match self.arena.slots()[usize::from(cursor)] {
                    SlotState::Occupied {
                        color: TriColor::White,
                        ..
                    } => {
                        self.arena.free_slot(cursor);
                    }
                    SlotState::Occupied {
                        epoch,
                        color: TriColor::Black,
                        ..
                    } => {
                        self.arena.set_color(
                            ObjRef {
                                slot: cursor,
                                epoch,
                            },
                            TriColor::White,
                        );
                    }
                    SlotState::Occupied {
                        color: TriColor::Gray,
                        ..
                    } => {
                        return Err(format!("Gray slot encountered at SweepSlot({cursor})"));
                    }
                    SlotState::Free { .. } => {}
                }
                let next_cursor = cursor + 1;
                if next_cursor >= self.arena.total_slots() {
                    self.phase = WfPhase::Idle;
                } else {
                    self.phase = WfPhase::Sweep {
                        cursor: next_cursor,
                    };
                }
                WfCollectorOp::SweepSlot { slot: cursor }
            }
        };

        let step_viols = self.check_all_step_invariants(just_finished_mark_term);
        self.violations.extend(step_viols.iter().cloned());

        Ok((
            op,
            WfStepReport {
                step_index: self.step_index,
                cycle_index: self.cycle_index,
                phase: self.phase,
                violations: step_viols,
            },
        ))
    }

    fn execute_mark_term_step(&mut self, just_finished_mark_term: &mut bool) -> WfCollectorOp {
        let WfPhase::MarkTermStw(subphase) = self.phase else {
            unreachable!("execute_mark_term_step called outside MarkTermStw");
        };
        match subphase {
            MarkTermSubphase::RescanOrCheck => {
                if self.policy.mark_term_rescan_stacks {
                    for f_idx in 0..usize::from(self.active_fibers) {
                        if self.fibers[f_idx].root_color == RootColor::GrayRoot {
                            let regs = self.fibers[f_idx].regs;
                            for target in regs.into_iter().flatten() {
                                self.shade_object(target);
                            }
                            self.fibers[f_idx].root_color = RootColor::BlackRoot;
                            return WfCollectorOp::RescanFiberStw { fiber: f_idx as u8 };
                        }
                    }
                    self.phase = WfPhase::MarkTermStw(MarkTermSubphase::DrainRescanned);
                    self.execute_mark_term_step(just_finished_mark_term)
                } else if !self.mark_worklist.is_empty() {
                    self.safepoint_requested = None;
                    self.unpark_all_fibers();
                    self.phase = WfPhase::Marking;
                    WfCollectorOp::MarkTermAbortStw
                } else {
                    self.phase = WfPhase::MarkTermStw(MarkTermSubphase::ResurrectFinalizers);
                    self.execute_mark_term_step(just_finished_mark_term)
                }
            }
            MarkTermSubphase::DrainRescanned => {
                if let Some(popped) = self.mark_worklist.pop_front() {
                    self.pop_and_scan_gray_object(popped);
                    WfCollectorOp::MarkTermDrainPop { popped }
                } else {
                    self.phase = WfPhase::MarkTermStw(MarkTermSubphase::ResurrectFinalizers);
                    self.execute_mark_term_step(just_finished_mark_term)
                }
            }
            MarkTermSubphase::ResurrectFinalizers => {
                let mut newly_resurrected = Vec::new();
                for (slot_idx, slot_state) in self.arena.slots().iter().enumerate() {
                    if let SlotState::Occupied {
                        epoch,
                        alloc_seq,
                        color: TriColor::White,
                        ..
                    } = *slot_state
                    {
                        if self.finalizer_state(alloc_seq) == FinalizerState::Registered
                            && self.finalizer_queue.len() < MAX_WF_FINALIZER_QUEUE
                        {
                            newly_resurrected.push((
                                ObjRef {
                                    slot: slot_idx as u16,
                                    epoch,
                                },
                                alloc_seq,
                            ));
                        }
                    }
                }
                let count = newly_resurrected.len() as u16;
                for (obj_ref, alloc_seq) in newly_resurrected {
                    self.finalizer_states
                        .insert(alloc_seq, FinalizerState::PendingResurrection);
                    self.finalizer_queue.push_back(obj_ref);
                    self.finalizers_queued_total += 1;
                    if self.skip_finalizer_resurrection_drain {
                        // Negative control: mark root Black WITHOUT draining its transitive subgraph!
                        self.arena.set_color(obj_ref, TriColor::Black);
                    } else {
                        self.shade_object(obj_ref);
                    }
                }
                if !self.skip_finalizer_resurrection_drain {
                    while let Some(popped) = self.mark_worklist.pop_front() {
                        self.pop_and_scan_gray_object(popped);
                    }
                }
                self.phase = WfPhase::MarkTermStw(MarkTermSubphase::ClearDeadWeaks);
                WfCollectorOp::ResurrectFinalizersStw { resurrected: count }
            }
            MarkTermSubphase::ClearDeadWeaks => {
                let mut cleared = 0u16;
                for cell in &mut self.weak_cells {
                    if let Some(target) = *cell {
                        let dead = !self.arena.is_valid_ref(target)
                            || self.arena.color_of(target) == Some(TriColor::White);
                        if dead {
                            *cell = None;
                            cleared += 1;
                        }
                    }
                }
                self.weak_clears_total += u32::from(cleared);
                self.phase = WfPhase::MarkTermStw(MarkTermSubphase::Finish);
                WfCollectorOp::ClearDeadWeaksStw { cleared }
            }
            MarkTermSubphase::Finish => {
                self.safepoint_requested = None;
                self.unpark_all_fibers();
                self.phase = WfPhase::Sweep { cursor: 0 };
                *just_finished_mark_term = true;
                WfCollectorOp::MarkTermFinishStw
            }
        }
    }

    /// Drops all roots, drains any queued finalizers, and runs up to 2 quiescent major cycles
    /// (draining finalizers between cycles) to verify `EventualCyclicReclamation` (0 occupied slots).
    pub fn drain_and_verify_eventual_reclamation(
        &mut self,
    ) -> Result<Vec<WfInvariantViolation>, String> {
        // First finish any active cycle while polling fibers safely to Idle
        for f_idx in 0..usize::from(self.active_fibers) {
            self.fibers[f_idx].regs = [None; NUM_FIBER_REGS];
            self.fibers[f_idx].state = FiberState::Idle;
        }
        self.globals = [None; NUM_GLOBALS];
        self.update_implicit_safepoint_transitions();

        self.drain_active_cycle_to_idle()?;

        // Drain any already-queued finalizers before Cycle 1
        self.drain_finalizer_queue_without_resurrection()?;

        // Quiescent Cycle 1: resurrects any remaining Registered unreachable objects -> finalizer_queue
        self.run_one_quiescent_cycle()?;

        // Drain all finalizers queued during Cycle 1 -> Finalized
        self.drain_finalizer_queue_without_resurrection()?;

        // Quiescent Cycle 2: reclaims all Finalized cyclic & acyclic garbage
        self.run_one_quiescent_cycle()?;

        let mut extra_viols = Vec::new();
        let occ = self.arena.occupied_count();
        if occ != 0 {
            let v = WfInvariantViolation {
                kind: WfInvariantKind::EventualCyclicReclamation,
                step: self.step_index,
                detail: format!(
                    "expected 0 occupied slots after draining finalizers + 2 quiescent cycles, found {occ}"
                ),
            };
            self.violations.push(v.clone());
            extra_viols.push(v);
        }
        Ok(extra_viols)
    }

    fn drain_active_cycle_to_idle(&mut self) -> Result<(), String> {
        let mut guard = 0u32;
        while self.phase != WfPhase::Idle {
            guard += 1;
            if guard > 4096 {
                return Err("drain_active_cycle_to_idle exceeded step guard".into());
            }
            self.step_collector()?;
        }
        Ok(())
    }

    fn run_one_quiescent_cycle(&mut self) -> Result<(), String> {
        if self.phase != WfPhase::Idle {
            self.drain_active_cycle_to_idle()?;
        }
        let target_cycle = self.cycle_index + 1;
        let mut guard = 0u32;
        loop {
            guard += 1;
            if guard > 4096 {
                return Err("run_one_quiescent_cycle exceeded step guard".into());
            }
            self.step_collector()?;
            if self.cycle_index >= target_cycle && self.phase == WfPhase::Idle {
                break;
            }
        }
        Ok(())
    }

    fn drain_finalizer_queue_without_resurrection(&mut self) -> Result<(), String> {
        let prev_state = self.fibers[0].state;
        self.fibers[0].state = FiberState::Running;
        while !self.finalizer_queue.is_empty() {
            self.step_mutator(WfMutatorOp::RunNextFinalizer {
                fiber: 0,
                resurrect_into_global: None,
            })?;
        }
        self.fibers[0].state = prev_state;
        self.update_implicit_safepoint_transitions();
        Ok(())
    }

    fn check_all_step_invariants(
        &self,
        just_finished_mark_term: bool,
    ) -> Vec<WfInvariantViolation> {
        let mut out = Vec::new();
        let step = self.step_index;

        // 1. OracleDanglingPointer (collector-blind SafetyOracle over Globals + FiberRegs)
        let regs = [self.fibers[0].regs, self.fibers[1].regs];
        let view = PureHeapView {
            globals: &self.globals,
            fiber_regs: &regs,
            active_fibers: self.active_fibers,
            slots: self.arena.pure_slots(),
        };
        let oracle = SafetyOracle::check_step_safety(&view);
        if !oracle.bad_reachable_refs.is_empty() {
            out.push(WfInvariantViolation {
                kind: WfInvariantKind::OracleDanglingPointer,
                step,
                detail: format!(
                    "SafetyOracle found {} bad reachable ref(s), first={:?}",
                    oracle.bad_reachable_refs.len(),
                    oracle.bad_reachable_refs[0].target
                ),
            });
        }

        // 2. DanglingFinalizerQueueRef (independent collector-blind BFS from finalizer_queue)
        if let Some(bad) = self.check_finalizer_queue_bfs() {
            out.push(WfInvariantViolation {
                kind: WfInvariantKind::DanglingFinalizerQueueRef,
                step,
                detail: format!(
                    "dangling reference reachable from finalizer_queue: {:?}",
                    bad
                ),
            });
        }

        // 3. WeakCellValidity (phase-scoped)
        if just_finished_mark_term {
            for (idx, maybe_ref) in self.weak_cells.iter().enumerate() {
                if let Some(r) = *maybe_ref {
                    if !self.arena.is_valid_ref(r)
                        || self.arena.color_of(r) != Some(TriColor::Black)
                    {
                        out.push(WfInvariantViolation {
                            kind: WfInvariantKind::WeakCellValidity,
                            step,
                            detail: format!(
                                "weak_cells[{idx}]={r:?} not Occupied+Black at MarkTermFinishStw (color={:?})",
                                self.arena.color_of(r)
                            ),
                        });
                    }
                }
            }
        } else if let WfPhase::Sweep { cursor } = self.phase {
            for (idx, maybe_ref) in self.weak_cells.iter().enumerate() {
                if let Some(r) = *maybe_ref {
                    let expected_color = if r.slot >= cursor {
                        TriColor::Black
                    } else {
                        TriColor::White
                    };
                    if !self.arena.is_valid_ref(r) || self.arena.color_of(r) != Some(expected_color)
                    {
                        out.push(WfInvariantViolation {
                            kind: WfInvariantKind::WeakCellValidity,
                            step,
                            detail: format!(
                                "weak_cells[{idx}]={r:?} invalid during Sweep({cursor}): expected {expected_color:?}, got {:?}",
                                self.arena.color_of(r)
                            ),
                        });
                    }
                }
            }
        } else if self.phase == WfPhase::Idle {
            for (idx, maybe_ref) in self.weak_cells.iter().enumerate() {
                if let Some(r) = *maybe_ref {
                    if !self.arena.is_valid_ref(r)
                        || self.arena.color_of(r) != Some(TriColor::White)
                    {
                        out.push(WfInvariantViolation {
                            kind: WfInvariantKind::WeakCellValidity,
                            step,
                            detail: format!(
                                "weak_cells[{idx}]={r:?} invalid at Idle (color={:?})",
                                self.arena.color_of(r)
                            ),
                        });
                    }
                }
            }
        }

        // 4. NoDoubleFinalization
        for (&alloc_seq, &count) in &self.finalizer_run_counts {
            if count > 1 {
                out.push(WfInvariantViolation {
                    kind: WfInvariantKind::NoDoubleFinalization,
                    step,
                    detail: format!("alloc_seq {alloc_seq} finalized {count} times"),
                });
            }
        }

        out
    }

    fn check_finalizer_queue_bfs(&self) -> Option<ObjRef> {
        let pure = self.arena.pure_slots();
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for &root in &self.finalizer_queue {
            match pure.get(usize::from(root.slot)) {
                Some(PureSlotState::Occupied { epoch, .. }) if *epoch == root.epoch => {
                    if visited.insert(root) {
                        queue.push_back(root);
                    }
                }
                _ => return Some(root),
            }
        }
        while let Some(obj) = queue.pop_front() {
            if let Some(PureSlotState::Occupied { fields, .. }) = pure.get(usize::from(obj.slot)) {
                for child in fields.iter().take(NUM_OBJECT_FIELDS).flatten() {
                    match pure.get(usize::from(child.slot)) {
                        Some(PureSlotState::Occupied { epoch, .. }) if *epoch == child.epoch => {
                            if visited.insert(*child) {
                                queue.push_back(*child);
                            }
                        }
                        _ => return Some(*child),
                    }
                }
            }
        }
        None
    }

    fn birth_color_for_alloc(&self) -> TriColor {
        match self.phase {
            WfPhase::Idle | WfPhase::WaitingForMarkStart => TriColor::White,
            WfPhase::MarkStartStw
            | WfPhase::Marking
            | WfPhase::WaitingForMarkTerm
            | WfPhase::MarkTermStw(_) => self.policy.alloc_color_during_mark.to_tricolor(),
            WfPhase::Sweep { cursor } => {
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

    fn run_write_barrier(&mut self, fiber: u8, old_val: Option<ObjRef>, new_val: Option<ObjRef>) {
        if !matches!(self.phase, WfPhase::Marking | WfPhase::WaitingForMarkTerm) {
            return;
        }
        match self.policy.barrier {
            HeapBarrierKind::None => {}
            HeapBarrierKind::DijkstraInsert => {
                if let Some(t) = new_val {
                    self.shade_object(t);
                }
            }
            HeapBarrierKind::YuasaDelete => {
                if let Some(t) = old_val {
                    self.shade_object(t);
                }
            }
            HeapBarrierKind::HybridUnconditional => {
                if let Some(t) = old_val {
                    self.shade_object(t);
                }
                if let Some(t) = new_val {
                    self.shade_object(t);
                }
            }
            HeapBarrierKind::Go18HybridConditional => {
                if let Some(t) = old_val {
                    self.shade_object(t);
                }
                if self.fibers[usize::from(fiber)].barrier_scan_state == FiberScanState::Unscanned {
                    if let Some(t) = new_val {
                        self.shade_object(t);
                    }
                }
            }
        }
    }

    fn shade_object(&mut self, target: ObjRef) -> bool {
        if self.arena.color_of(target) != Some(TriColor::White) {
            return false;
        }
        self.arena.set_color(target, TriColor::Gray);
        self.mark_worklist.push_back(target);
        true
    }

    fn pop_and_scan_gray_object(&mut self, obj: ObjRef) {
        for field_idx in 0..(NUM_OBJECT_FIELDS as u8) {
            if let Some(Some(child)) = self.arena.read_field(obj, field_idx) {
                self.shade_object(child);
            }
        }
        self.arena.set_color(obj, TriColor::Black);
    }

    fn any_fiber_scanned_once(&self) -> bool {
        self.fibers[..usize::from(self.active_fibers)]
            .iter()
            .any(|f| f.barrier_scan_state == FiberScanState::ScannedOnce)
    }

    fn all_fibers_scanned_once(&self) -> bool {
        self.fibers[..usize::from(self.active_fibers)]
            .iter()
            .all(|f| f.barrier_scan_state == FiberScanState::ScannedOnce)
    }

    fn first_unscanned_fiber_at_safepoint(&self) -> Option<u8> {
        for (idx, f) in self
            .fibers
            .iter()
            .enumerate()
            .take(usize::from(self.active_fibers))
        {
            if f.barrier_scan_state == FiberScanState::Unscanned && f.state.is_at_safepoint() {
                return Some(idx as u8);
            }
        }
        None
    }

    fn first_unscanned_running_fiber(&self) -> Option<u8> {
        for (idx, f) in self
            .fibers
            .iter()
            .enumerate()
            .take(usize::from(self.active_fibers))
        {
            if f.barrier_scan_state == FiberScanState::Unscanned && f.state == FiberState::Running {
                return Some(idx as u8);
            }
        }
        None
    }

    fn scan_single_fiber(&mut self, fiber: u8) {
        let f_idx = usize::from(fiber);
        let regs = self.fibers[f_idx].regs;
        for target in regs.into_iter().flatten() {
            self.shade_object(target);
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
                self.fibers[f_idx].state = FiberState::Running;
            }
        }
    }

    fn unpark_all_fibers(&mut self) {
        for f_idx in 0..usize::from(self.active_fibers) {
            if matches!(self.fibers[f_idx].state, FiberState::Parked { .. }) {
                self.fibers[f_idx].state = FiberState::Running;
            }
        }
    }

    fn update_implicit_safepoint_transitions(&mut self) {
        if self.phase == WfPhase::WaitingForMarkTerm && self.all_fibers_at_safepoint() {
            self.phase = WfPhase::MarkTermStw(MarkTermSubphase::RescanOrCheck);
        }
    }
}

pub const BLACK_ROOT_YUASA_POLICY: CollectorPolicy = CollectorPolicy {
    barrier: HeapBarrierKind::YuasaDelete,
    root_scan: RootScanMode::AtomicAllStacksStw,
    mark_term_rescan_stacks: false,
    alloc_color_during_mark: AllocMarkColor::Black,
};
