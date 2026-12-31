use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

use crate::arena::{
    AllocMarkColor, CardState, EdgeSrc, GenerationalConfig, InitialSlotSpec, ObjRef, SlotState,
    MAX_ACTIVE_FIBERS, MAX_CLI_SLOTS, MAX_FIBERS_CAPACITY, MAX_SAFE_INITIAL_SEQ_OR_EPOCH,
    MAX_VISUAL_SLOTS, NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use crate::blake3::blake3_256_hex;
use crate::classifier::ClassifiedFault;
use crate::counterfactual::{
    compare_counterfactual, resimulate_for_policy, run_raw_tape, ActorSlot, CounterfactualDiff,
    DeltaOutcome, ExecutionSummary, FirstDivergence, ScheduleTape, MAX_ADAPTED_STEPS,
};
use crate::json::{
    check_allowed_fields, decode_base64url_bounded, encode_base64url_bounded, parse_strict_json,
    req_field, req_u16, req_u32, req_u8, serialize_json, JsonError, JsonValue,
};
use crate::monitor::{CardCoverageStatus, PointerEdge, PrecisionFault, StrongStatus, WeakStatus};
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::presets::{build_preset, PresetId};
pub use crate::ui_view::cells_catalog_json;
use crate::ui_view::{
    build_active_step_view_json, compute_default_counterfactual_badges, CompactStepFrame,
};
use crate::vm::{
    CollectorPhase, ExecutedOp, FiberScanState, FiberState, LegalMutatorOp, RootColor,
    SafepointReason, SafepointTarget, ShadeCause, StepSnapshot, Vm, VmFault,
};

pub const MAX_HISTORY_BYTES: u64 = 33_554_432;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimError {
    BoundsExceeded(String),
    HistoryByteBudgetExceeded { required: u64, budget: u64 },
    InvalidReplaySchema(String),
    Execution(String),
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BoundsExceeded(msg) => write!(f, "bounds exceeded: {msg}"),
            Self::HistoryByteBudgetExceeded { required, budget } => {
                write!(
                    f,
                    "compact step history ({required} bytes) exceeds {budget}-byte cap"
                )
            }
            Self::InvalidReplaySchema(msg) => write!(f, "invalid replay schema: {msg}"),
            Self::Execution(msg) => write!(f, "execution error: {msg}"),
        }
    }
}

impl From<JsonError> for SimError {
    fn from(err: JsonError) -> Self {
        match err {
            JsonError::ByteBudgetExceeded { .. }
            | JsonError::DepthExceeded { .. }
            | JsonError::RangeError { .. }
            | JsonError::Base64UrlCapExceeded { .. } => Self::BoundsExceeded(err.to_string()),
            _ => Self::InvalidReplaySchema(err.to_string()),
        }
    }
}

fn push_opt_obj_ref(buf: &mut Vec<u8>, maybe_ref: Option<ObjRef>) {
    match maybe_ref {
        None => buf.push(0u8),
        Some(r) => {
            buf.push(1u8);
            buf.extend_from_slice(&r.slot.to_le_bytes());
            buf.extend_from_slice(&r.epoch.to_le_bytes());
        }
    }
}

fn reason_tag(reason: SafepointReason) -> u8 {
    match reason {
        SafepointReason::MarkStart => 0,
        SafepointReason::FiberScan => 1,
        SafepointReason::MarkTerm => 2,
        SafepointReason::MinorScavenge => 3,
    }
}

/// Encodes `Vm` into the canonical versioned (`TRICOLOR_STATE_V1`) fixed-width little-endian
/// byte stream (zero `usize`, zero `HashMap`, ascending slot/index order).
pub fn encode_state_v1_le(vm: &Vm) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"TRICOLOR_STATE_V1\0");
    buf.extend_from_slice(&vm.step_index().to_le_bytes());
    buf.extend_from_slice(&vm.cycle_index().to_le_bytes());
    buf.extend_from_slice(&vm.arena().total_slots().to_le_bytes());
    buf.push(vm.active_fibers());
    buf.extend_from_slice(&vm.arena().next_alloc_seq().to_le_bytes());

    let pol = vm.policy();
    let barrier_tag = match pol.barrier {
        HeapBarrierKind::None => 0u8,
        HeapBarrierKind::DijkstraInsert => 1u8,
        HeapBarrierKind::YuasaDelete => 2u8,
        HeapBarrierKind::HybridUnconditional => 3u8,
        HeapBarrierKind::Go18HybridConditional => 4u8,
    };
    let root_scan_tag = match pol.root_scan {
        RootScanMode::AtomicAllStacksStw => 0u8,
        RootScanMode::IncrementalPerFiberSafepoint => 1u8,
    };
    let rescan_tag = u8::from(pol.mark_term_rescan_stacks);
    let alloc_color_tag = match pol.alloc_color_during_mark {
        AllocMarkColor::White => 0u8,
        AllocMarkColor::Black => 1u8,
    };
    buf.extend_from_slice(&[barrier_tag, root_scan_tag, rescan_tag, alloc_color_tag]);

    match vm.phase() {
        CollectorPhase::Idle => {
            buf.push(0u8);
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
        CollectorPhase::WaitingForMarkStart => {
            buf.push(1u8);
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
        CollectorPhase::MarkStartStw => {
            buf.push(2u8);
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
        CollectorPhase::Marking => {
            buf.push(3u8);
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
        CollectorPhase::WaitingForMarkTerm => {
            buf.push(4u8);
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
        CollectorPhase::MarkTermStw => {
            buf.push(5u8);
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
        CollectorPhase::Sweep { cursor } => {
            buf.push(6u8);
            buf.extend_from_slice(&cursor.to_le_bytes());
        }
        CollectorPhase::WaitingForMinorScavenge => {
            buf.push(7u8);
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
        CollectorPhase::MinorScavengeStw => {
            buf.push(8u8);
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
    }

    match vm.safepoint_requested() {
        None => buf.extend_from_slice(&[0u8, 0u8]),
        Some(SafepointTarget::AllFibers(reason)) => {
            buf.extend_from_slice(&[1u8, reason_tag(reason)]);
        }
        Some(SafepointTarget::Fiber(f)) => buf.extend_from_slice(&[2u8, f]),
    }

    buf.push(match vm.global_root_color() {
        RootColor::GrayRoot => 0u8,
        RootColor::BlackRoot => 1u8,
    });

    for &g in vm.globals().iter().take(NUM_GLOBALS) {
        push_opt_obj_ref(&mut buf, g);
    }

    for fiber in vm.fibers().iter().take(usize::from(vm.active_fibers())) {
        buf.extend_from_slice(&fiber.pc.to_le_bytes());
        match fiber.state {
            FiberState::Running => buf.push(0u8),
            FiberState::Parked { reason } => buf.extend_from_slice(&[1u8, reason_tag(reason)]),
            FiberState::Idle => buf.push(2u8),
            FiberState::Faulted(VmFault::UseAfterFree(r)) => {
                buf.extend_from_slice(&[3u8, 0u8]);
                buf.extend_from_slice(&r.slot.to_le_bytes());
                buf.extend_from_slice(&r.epoch.to_le_bytes());
            }
            FiberState::Faulted(VmFault::OutOfMemory) => buf.extend_from_slice(&[3u8, 1u8]),
            FiberState::Faulted(VmFault::InvalidRegisterRef { fiber: f, reg }) => {
                buf.extend_from_slice(&[3u8, 2u8, f, reg]);
            }
            FiberState::Faulted(VmFault::OldGenPromotionExhausted { needed, available }) => {
                buf.extend_from_slice(&[3u8, 3u8]);
                buf.extend_from_slice(&needed.to_le_bytes());
                buf.extend_from_slice(&available.to_le_bytes());
            }
        }
        buf.push(match fiber.barrier_scan_state {
            FiberScanState::Unscanned => 0u8,
            FiberScanState::ScannedOnce => 1u8,
        });
        buf.push(match fiber.root_color {
            RootColor::GrayRoot => 0u8,
            RootColor::BlackRoot => 1u8,
        });
        for &reg_val in fiber.regs.iter().take(NUM_FIBER_REGS) {
            push_opt_obj_ref(&mut buf, reg_val);
        }
    }

    for slot_state in vm.arena().slots() {
        match *slot_state {
            SlotState::Free { next_epoch } => {
                buf.push(0u8);
                buf.extend_from_slice(&next_epoch.to_le_bytes());
            }
            SlotState::Occupied {
                epoch,
                alloc_seq,
                label_id,
                color,
                fields,
            } => {
                buf.push(1u8);
                buf.extend_from_slice(&epoch.to_le_bytes());
                buf.extend_from_slice(&alloc_seq.to_le_bytes());
                buf.extend_from_slice(&label_id.to_le_bytes());
                buf.push(color as u8);
                for &field_val in fields.iter().take(NUM_OBJECT_FIELDS) {
                    push_opt_obj_ref(&mut buf, field_val);
                }
            }
        }
    }

    let wl_len = vm.mark_worklist().len() as u16;
    buf.extend_from_slice(&wl_len.to_le_bytes());
    for &r in vm.mark_worklist() {
        buf.extend_from_slice(&r.slot.to_le_bytes());
        buf.extend_from_slice(&r.epoch.to_le_bytes());
    }

    if let Some(gen_cfg) = vm.arena().generational_config() {
        buf.extend_from_slice(b"GEN1");
        buf.extend_from_slice(&gen_cfg.nursery_slots.to_le_bytes());
        buf.push(gen_cfg.card_shift);
        buf.push(gen_cfg.promotion_age);
        buf.push(u8::from(gen_cfg.card_barrier_enabled));
        buf.push(u8::from(vm.minor_scavenge_deferred()));
        let cards = vm.arena().cards();
        buf.extend_from_slice(&(cards.len() as u16).to_le_bytes());
        for &c in cards {
            buf.push(match c {
                CardState::Clean => 0u8,
                CardState::Dirty => 1u8,
            });
        }
    }

    buf
}

/// Computes the canonical `BLAKE3-256` hex digest of `vm` over `TRICOLOR_STATE_V1`.
pub fn state_digest_hex(vm: &Vm) -> String {
    blake3_256_hex(&encode_state_v1_le(vm))
}

#[derive(Clone, Debug)]
pub struct RunReport {
    pub policy: CollectorPolicy,
    pub total_steps: u32,
    pub steps: Vec<StepSnapshot>,
    pub detected_safety_faults: Vec<ClassifiedFault>,
    pub precision_faults: Vec<PrecisionFault>,
    pub final_vm_fault: Option<VmFault>,
    pub final_digest_hex: String,
    pub history_bytes_used: u64,
}

/// Interactive/headless simulation session enforcing the fail-closed `32 MiB` compact
/// step-record byte budget and supporting policy switching, scrubbing, capability-legal
/// fork editing, and `#trace=` codecs.
#[derive(Clone, Debug)]
pub struct SimSession {
    preset_id: Option<PresetId>,
    policy: CollectorPolicy,
    tape: ScheduleTape,
    live_vm: Vm,
    steps: Vec<StepSnapshot>,
    frames: Vec<CompactStepFrame>,
    cached_default_badges: JsonValue,
    cursor: usize,
    visual_slot_cap: bool,
    history_bytes_used: u64,
    history_byte_budget: u64,
}

fn estimate_step_resident_bytes(vm: &Vm, snap: &StepSnapshot) -> u64 {
    // Deterministic target-independent resident footprint bound for `StepSnapshot` + `CompactStepFrame`
    // (`~3.2 KiB/step` at 64 visual slots -> `~13.1 MiB` at 4,096 steps; zero `usize` target drift).
    let v1_bytes = encode_state_v1_le(vm).len() as u64;
    let fixed_frame_bytes = 960u64;
    let heap_slots = (vm.arena().slots().len() as u64).saturating_mul(32);
    let heap_cards = (vm.arena().cards().len() as u64).saturating_mul(4);
    let heap_wl = (vm.mark_worklist().len() as u64).saturating_mul(8);
    let heap_live = (snap.oracle.live_valid.len() as u64).saturating_mul(8);
    v1_bytes
        .saturating_add(fixed_frame_bytes)
        .saturating_add(heap_slots)
        .saturating_add(heap_cards)
        .saturating_add(heap_wl)
        .saturating_add(heap_live)
}

impl SimSession {
    pub fn from_tape_with_budget(
        tape: ScheduleTape,
        policy: CollectorPolicy,
        visual_slot_cap: bool,
        history_byte_budget: u64,
    ) -> Result<Self, SimError> {
        let max_slots = if visual_slot_cap {
            MAX_VISUAL_SLOTS
        } else {
            MAX_CLI_SLOTS
        };
        if tape.total_slots == 0 || tape.total_slots > max_slots {
            return Err(SimError::BoundsExceeded(format!(
                "total_slots {} outside 1..={max_slots}",
                tape.total_slots
            )));
        }
        if tape.actor_slots.len() > MAX_ADAPTED_STEPS as usize {
            return Err(SimError::BoundsExceeded(format!(
                "actor_slots length {} exceeds MAX_ADAPTED_STEPS ({MAX_ADAPTED_STEPS})",
                tape.actor_slots.len()
            )));
        }
        for (f_idx, prog) in tape.fiber_programs.iter().enumerate() {
            if prog.len() > MAX_ADAPTED_STEPS as usize {
                return Err(SimError::BoundsExceeded(format!(
                    "fiber {f_idx} program length {} exceeds MAX_ADAPTED_STEPS ({MAX_ADAPTED_STEPS})",
                    prog.len()
                )));
            }
        }

        let mut vm = tape
            .build_vm(policy)
            .map_err(SimError::InvalidReplaySchema)?;
        let mut steps = Vec::with_capacity(tape.actor_slots.len() + 1);
        let mut frames = Vec::with_capacity(tape.actor_slots.len() + 1);
        let init_snap = vm.initial_snapshot();
        let mut history_bytes_used = estimate_step_resident_bytes(&vm, &init_snap);
        if history_bytes_used > history_byte_budget {
            return Err(SimError::HistoryByteBudgetExceeded {
                required: history_bytes_used,
                budget: history_byte_budget,
            });
        }
        steps.push(init_snap);
        frames.push(CompactStepFrame::from_vm(&vm));

        for &actor in &tape.actor_slots {
            let snap = match actor {
                ActorSlot::Collector => vm.step_collector().map_err(SimError::Execution)?,
                ActorSlot::CollectorRequestMinor => vm
                    .step_collector_request_minor()
                    .map_err(SimError::Execution)?,
                ActorSlot::Mutator { fiber } => {
                    vm.step_mutator(fiber).map_err(SimError::Execution)?
                }
                ActorSlot::EditMutator { fiber } => {
                    vm.step_edit_mutator(fiber).map_err(SimError::Execution)?
                }
            };
            let record_len = estimate_step_resident_bytes(&vm, &snap);
            let next_total = history_bytes_used.saturating_add(record_len);
            if next_total > history_byte_budget {
                return Err(SimError::HistoryByteBudgetExceeded {
                    required: next_total,
                    budget: history_byte_budget,
                });
            }
            history_bytes_used = next_total;
            frames.push(CompactStepFrame::from_vm(&vm));
            steps.push(snap);
        }

        let cursor = steps.len() - 1;
        let cached_default_badges = compute_default_counterfactual_badges(&tape, policy);
        Ok(Self {
            preset_id: None,
            policy,
            tape,
            live_vm: vm,
            steps,
            frames,
            cached_default_badges,
            cursor,
            visual_slot_cap,
            history_bytes_used,
            history_byte_budget,
        })
    }

    pub fn load_preset(
        preset_id: PresetId,
        policy_override: Option<CollectorPolicy>,
    ) -> Result<Self, SimError> {
        let spec = build_preset(preset_id);
        let target_policy = policy_override.unwrap_or(spec.default_policy);
        let tape = if target_policy == spec.default_policy {
            spec.tape
        } else {
            let (adapted, _) =
                resimulate_for_policy(&spec.tape, Some(spec.default_policy), target_policy, true)
                    .map_err(SimError::Execution)?;
            let mut new_tape = spec.tape;
            new_tape.actor_slots = adapted.executed_actor_slots;
            new_tape
        };
        let mut session =
            Self::from_tape_with_budget(tape, target_policy, false, MAX_HISTORY_BYTES)?;
        session.preset_id = Some(preset_id);
        Ok(session)
    }

    /// Loads `preset_id` under the `<= 64` visual slot cap and positions `T1` (`LostObjectUaf`)
    /// at the default interactive opening step `t = 10`.
    pub fn load_preset_for_ui(
        preset_id: PresetId,
        policy_override: Option<CollectorPolicy>,
    ) -> Result<Self, SimError> {
        let spec = build_preset(preset_id);
        let target_policy = policy_override.unwrap_or(spec.default_policy);
        let tape = if target_policy == spec.default_policy {
            spec.tape
        } else {
            let (adapted, _) =
                resimulate_for_policy(&spec.tape, Some(spec.default_policy), target_policy, true)
                    .map_err(SimError::Execution)?;
            let mut new_tape = spec.tape;
            new_tape.actor_slots = adapted.executed_actor_slots;
            new_tape
        };
        let mut session =
            Self::from_tape_with_budget(tape, target_policy, true, MAX_HISTORY_BYTES)?;
        session.preset_id = Some(preset_id);
        if preset_id == PresetId::LostObjectUaf
            && target_policy.barrier == HeapBarrierKind::None
            && session.steps.len() > 10
        {
            session.cursor = 10;
        }
        Ok(session)
    }

    pub const fn preset_id(&self) -> Option<PresetId> {
        self.preset_id
    }

    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    pub const fn policy(&self) -> CollectorPolicy {
        self.policy
    }

    pub const fn tape(&self) -> &ScheduleTape {
        &self.tape
    }

    pub fn steps(&self) -> &[StepSnapshot] {
        &self.steps
    }

    pub const fn history_bytes_used(&self) -> u64 {
        self.history_bytes_used
    }

    pub fn active_snapshot(&self) -> &StepSnapshot {
        &self.steps[self.cursor]
    }

    pub fn scrub_to(&mut self, step_index: usize) -> &StepSnapshot {
        self.cursor = step_index.min(self.steps.len() - 1);
        &self.steps[self.cursor]
    }

    fn fork_at_cursor_preserving_programs(&mut self) -> Result<(), SimError> {
        if self.cursor == self.steps.len() - 1 {
            return Ok(());
        }
        let mut new_tape = self.tape.clone();
        for f_idx in 0..usize::from(new_tape.active_fibers) {
            let dropped_edits = self.tape.actor_slots[self.cursor..]
                .iter()
                .filter(|&&s| s == ActorSlot::EditMutator { fiber: f_idx as u8 })
                .count();
            if dropped_edits > 0 {
                let keep = new_tape.fiber_programs[f_idx]
                    .len()
                    .saturating_sub(dropped_edits);
                new_tape.fiber_programs[f_idx].truncate(keep);
            }
        }
        new_tape.actor_slots.truncate(self.cursor);
        let prev_preset = self.preset_id;
        let mut rebuilt = Self::from_tape_with_budget(
            new_tape,
            self.policy,
            self.visual_slot_cap,
            self.history_byte_budget,
        )?;
        rebuilt.preset_id = prev_preset;
        *self = rebuilt;
        Ok(())
    }

    fn commit_step(
        &mut self,
        actor: ActorSlot,
        snap: StepSnapshot,
    ) -> Result<&StepSnapshot, SimError> {
        let record_len = estimate_step_resident_bytes(&self.live_vm, &snap);
        let next_total = self.history_bytes_used.saturating_add(record_len);
        if next_total > self.history_byte_budget {
            return Err(SimError::HistoryByteBudgetExceeded {
                required: next_total,
                budget: self.history_byte_budget,
            });
        }
        self.history_bytes_used = next_total;
        self.tape.actor_slots.push(actor);
        self.frames.push(CompactStepFrame::from_vm(&self.live_vm));
        self.steps.push(snap);
        self.cached_default_badges = compute_default_counterfactual_badges(&self.tape, self.policy);
        self.cursor = self.steps.len() - 1;
        Ok(&self.steps[self.cursor])
    }

    pub fn step_mutator(&mut self, fiber: u8) -> Result<&StepSnapshot, SimError> {
        if self.cursor < self.steps.len() - 1
            && matches!(
                self.tape.actor_slots.get(self.cursor),
                Some(&ActorSlot::Mutator { fiber: f } | &ActorSlot::EditMutator { fiber: f }) if f == fiber
            )
        {
            self.cursor += 1;
            return Ok(&self.steps[self.cursor]);
        }
        let mut candidate = self.clone();
        if candidate.cursor < candidate.steps.len() - 1 {
            candidate.fork_at_cursor_preserving_programs()?;
        }
        if candidate.steps.len() > MAX_ADAPTED_STEPS as usize {
            return Err(SimError::BoundsExceeded("step limit 4096 reached".into()));
        }
        let mut next_vm = candidate.live_vm.clone();
        let snap = next_vm.step_mutator(fiber).map_err(SimError::Execution)?;
        candidate.live_vm = next_vm;
        candidate.commit_step(ActorSlot::Mutator { fiber }, snap)?;
        *self = candidate;
        Ok(&self.steps[self.cursor])
    }

    pub fn step_collector(&mut self) -> Result<&StepSnapshot, SimError> {
        if self.cursor < self.steps.len() - 1
            && matches!(
                self.tape.actor_slots.get(self.cursor),
                Some(ActorSlot::Collector | ActorSlot::CollectorRequestMinor)
            )
        {
            self.cursor += 1;
            return Ok(&self.steps[self.cursor]);
        }
        let mut candidate = self.clone();
        if candidate.cursor < candidate.steps.len() - 1 {
            candidate.fork_at_cursor_preserving_programs()?;
        }
        if candidate.steps.len() > MAX_ADAPTED_STEPS as usize {
            return Err(SimError::BoundsExceeded("step limit 4096 reached".into()));
        }
        let mut next_vm = candidate.live_vm.clone();
        let snap = next_vm.step_collector().map_err(SimError::Execution)?;
        candidate.live_vm = next_vm;
        candidate.commit_step(ActorSlot::Collector, snap)?;
        *self = candidate;
        Ok(&self.steps[self.cursor])
    }

    pub fn step_scheduled(&mut self) -> Result<&StepSnapshot, SimError> {
        if self.cursor < self.steps.len() - 1 {
            self.cursor += 1;
            return Ok(&self.steps[self.cursor]);
        }
        if self.live_vm.phase() != CollectorPhase::Idle && self.live_vm.can_step_collector() {
            return self.step_collector();
        }
        for f in 0..self.live_vm.active_fibers() {
            if self.live_vm.can_step_mutator(f) {
                return self.step_mutator(f);
            }
        }
        if self.live_vm.can_step_collector() {
            return self.step_collector();
        }
        Err(SimError::Execution(
            "trace complete: no runnable mutator or collector action".into(),
        ))
    }

    /// Forks history cleanly on a candidate clone and commits only when the edit is legal.
    pub fn apply_legal_mutator_edit(
        &mut self,
        op: LegalMutatorOp,
    ) -> Result<&StepSnapshot, SimError> {
        Vm::validate_mutator_op_bounds(op, self.tape.active_fibers)
            .map_err(SimError::BoundsExceeded)?;
        let mut candidate = self.clone();
        if candidate.cursor < candidate.steps.len() - 1 {
            candidate.fork_at_cursor_preserving_programs()?;
        }
        if candidate.steps.len() > MAX_ADAPTED_STEPS as usize {
            return Err(SimError::BoundsExceeded("step limit 4096 reached".into()));
        }
        candidate
            .live_vm
            .can_apply_legal_mutator_edit(op.fiber())
            .map_err(SimError::Execution)?;

        let f_idx = usize::from(op.fiber());
        let was_idle = candidate.live_vm.fibers()[f_idx].state == FiberState::Idle;
        let pc = candidate.live_vm.fibers()[f_idx].pc as usize;

        let mut next_vm = candidate.live_vm.clone();
        let snap = next_vm
            .apply_legal_mutator_edit(op)
            .map_err(SimError::Execution)?;

        let slot = if was_idle {
            candidate.tape.fiber_programs[f_idx].push(op);
            ActorSlot::EditMutator { fiber: op.fiber() }
        } else {
            candidate.tape.fiber_programs[f_idx].truncate(pc);
            candidate.tape.fiber_programs[f_idx].push(op);
            ActorSlot::Mutator { fiber: op.fiber() }
        };
        candidate.live_vm = next_vm;
        candidate.commit_step(slot, snap)?;
        *self = candidate;
        Ok(&self.steps[self.cursor])
    }

    pub fn change_policy_and_resimulate(
        &mut self,
        new_policy: CollectorPolicy,
    ) -> Result<&StepSnapshot, SimError> {
        let was_at_end = self.cursor == self.steps.len() - 1;
        let prev_cursor = self.cursor;
        let prev_preset = self.preset_id;

        if new_policy == self.policy {
            let mut rebuilt = Self::from_tape_with_budget(
                self.tape.clone(),
                new_policy,
                self.visual_slot_cap,
                self.history_byte_budget,
            )?;
            rebuilt.preset_id = prev_preset;
            rebuilt.cursor = prev_cursor.min(rebuilt.steps.len() - 1);
            *self = rebuilt;
            return Ok(self.active_snapshot());
        }

        let milestone_key: Option<(u8, u32)> = if was_at_end {
            None
        } else {
            self.steps[..=self.cursor]
                .iter()
                .rev()
                .find_map(|s| match s.executed_op {
                    ExecutedOp::Mutator { fiber, op_idx, .. } => Some((fiber, op_idx)),
                    _ => None,
                })
        };

        let ended_at_idle = self
            .steps
            .last()
            .is_some_and(|s| s.phase == CollectorPhase::Idle);
        let (adapted, _) =
            resimulate_for_policy(&self.tape, Some(self.policy), new_policy, ended_at_idle)
                .map_err(SimError::Execution)?;
        let mut new_tape = self.tape.clone();
        for f_idx in 0..usize::from(new_tape.active_fibers) {
            let orig_edits = self
                .tape
                .actor_slots
                .iter()
                .filter(|&&s| s == ActorSlot::EditMutator { fiber: f_idx as u8 })
                .count();
            let kept_edits = adapted
                .executed_actor_slots
                .iter()
                .filter(|&&s| s == ActorSlot::EditMutator { fiber: f_idx as u8 })
                .count();
            if kept_edits < orig_edits {
                let drop_n = orig_edits - kept_edits;
                let keep = new_tape.fiber_programs[f_idx].len().saturating_sub(drop_n);
                new_tape.fiber_programs[f_idx].truncate(keep);
            }
        }
        new_tape.actor_slots = adapted.executed_actor_slots;
        let mut rebuilt = Self::from_tape_with_budget(
            new_tape,
            new_policy,
            self.visual_slot_cap,
            self.history_byte_budget,
        )?;
        rebuilt.preset_id = prev_preset;
        if !was_at_end {
            rebuilt.cursor = match milestone_key {
                Some((target_f, target_op_idx)) => rebuilt
                    .steps
                    .iter()
                    .position(|s| {
                        matches!(
                            s.executed_op,
                            ExecutedOp::Mutator { fiber, op_idx, .. }
                                if fiber == target_f && op_idx == target_op_idx
                        )
                    })
                    .unwrap_or(rebuilt.steps.len() - 1),
                None => prev_cursor.min(rebuilt.steps.len() - 1),
            };
        }
        *self = rebuilt;
        Ok(self.active_snapshot())
    }

    pub fn active_step_view_json(&self, counterfactual_alt: Option<CollectorPolicy>) -> String {
        build_active_step_view_json(
            self.preset_id,
            self.policy,
            self.tape.generational,
            &self.steps,
            &self.frames,
            self.cursor,
            self.history_bytes_used,
            self.history_byte_budget,
            &self.tape,
            &self.cached_default_badges,
            counterfactual_alt,
        )
    }

    pub fn compare_counterfactual(
        &self,
        alt_policy: CollectorPolicy,
    ) -> Result<CounterfactualDiff, SimError> {
        compare_counterfactual(&self.tape, self.policy, alt_policy).map_err(SimError::Execution)
    }

    pub fn export_replay_json(&self) -> String {
        serialize_json(&encode_replay_bundle_json(self.policy, &self.tape))
    }

    pub fn load_replay_json(raw_json: &str, visual_slot_cap: bool) -> Result<Self, SimError> {
        let val = parse_strict_json(raw_json)?;
        let (policy, tape) = decode_replay_bundle_json(&val)?;
        Self::from_tape_with_budget(tape, policy, visual_slot_cap, MAX_HISTORY_BYTES)
    }

    pub fn export_replay_base64url(&self) -> Result<String, SimError> {
        let json_str = self.export_replay_json();
        Ok(encode_base64url_bounded(json_str.as_bytes())?)
    }

    pub fn load_replay_base64url(encoded: &str, visual_slot_cap: bool) -> Result<Self, SimError> {
        let raw_bytes = decode_base64url_bounded(encoded)?;
        let raw_json = std::str::from_utf8(&raw_bytes).map_err(|_| {
            SimError::InvalidReplaySchema("invalid UTF-8 in base64url trace".into())
        })?;
        Self::load_replay_json(raw_json, visual_slot_cap)
    }
}

pub fn run_preset_session(
    preset_id: PresetId,
    policy_override: Option<CollectorPolicy>,
) -> Result<RunReport, SimError> {
    let session = SimSession::load_preset(preset_id, policy_override)?;
    let mut detected_safety_faults = Vec::new();
    let mut precision_faults = Vec::new();
    let mut final_vm_fault = None;
    for snap in &session.steps {
        detected_safety_faults.extend(snap.newly_classified_faults.iter().cloned());
        if let Some(ref cyc) = snap.cycle_end {
            precision_faults.extend(cyc.precision_faults.iter().copied());
        }
        if let Some(f) = snap.fiber_fault {
            final_vm_fault = Some(f);
        }
    }
    let final_digest_hex = session
        .steps
        .last()
        .map(|s| s.state_digest_hex.clone())
        .unwrap_or_default();
    Ok(RunReport {
        policy: session.policy,
        total_steps: (session.steps.len() - 1) as u32,
        steps: session.steps,
        detected_safety_faults,
        precision_faults,
        final_vm_fault,
        final_digest_hex,
        history_bytes_used: session.history_bytes_used,
    })
}

// ---------- JSON Codec Helpers ----------

pub(crate) fn encode_obj_ref_json(r: ObjRef) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("slot".to_string(), JsonValue::Int(i64::from(r.slot)));
    m.insert("epoch".to_string(), JsonValue::Int(i64::from(r.epoch)));
    JsonValue::Object(m)
}

fn decode_obj_ref_json(val: &JsonValue, max_slots: u16) -> Result<ObjRef, JsonError> {
    let obj = val.as_object()?;
    check_allowed_fields(obj, &["slot", "epoch"])?;
    let slot = req_u16(obj, "slot")?;
    let epoch = req_u32(obj, "epoch")?;
    if slot >= max_slots {
        return Err(JsonError::RangeError {
            field: "slot".to_string(),
            detail: format!("slot {slot} >= total_slots {max_slots}"),
        });
    }
    if epoch == 0 {
        return Err(JsonError::RangeError {
            field: "epoch".to_string(),
            detail: "epoch must be >= 1".to_string(),
        });
    }
    Ok(ObjRef { slot, epoch })
}

fn decode_opt_obj_ref_json(val: &JsonValue, max_slots: u16) -> Result<Option<ObjRef>, JsonError> {
    if *val == JsonValue::Null {
        Ok(None)
    } else {
        Ok(Some(decode_obj_ref_json(val, max_slots)?))
    }
}

pub(crate) fn encode_policy_json(policy: CollectorPolicy) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "barrier".to_string(),
        JsonValue::Str(policy.barrier.as_str().to_string()),
    );
    m.insert(
        "root_scan".to_string(),
        JsonValue::Str(policy.root_scan.as_str().to_string()),
    );
    m.insert(
        "rescan".to_string(),
        JsonValue::Bool(policy.mark_term_rescan_stacks),
    );
    let alloc_str = match policy.alloc_color_during_mark {
        AllocMarkColor::White => "White",
        AllocMarkColor::Black => "Black",
    };
    m.insert(
        "alloc_color_during_mark".to_string(),
        JsonValue::Str(alloc_str.to_string()),
    );
    JsonValue::Object(m)
}

pub fn decode_policy_public(val: &JsonValue) -> Result<CollectorPolicy, JsonError> {
    decode_policy_json(val)
}

pub fn decode_mutator_op_public(
    val: &JsonValue,
    active_fibers: u8,
) -> Result<LegalMutatorOp, JsonError> {
    decode_mutator_op_json(val, active_fibers)
}

pub(crate) fn decode_policy_json(val: &JsonValue) -> Result<CollectorPolicy, JsonError> {
    let obj = val.as_object()?;
    check_allowed_fields(
        obj,
        &["barrier", "root_scan", "rescan", "alloc_color_during_mark"],
    )?;
    let barrier = match req_field(obj, "barrier")?.as_str()? {
        "None" => HeapBarrierKind::None,
        "DijkstraInsert" => HeapBarrierKind::DijkstraInsert,
        "YuasaDelete" => HeapBarrierKind::YuasaDelete,
        "HybridUnconditional" => HeapBarrierKind::HybridUnconditional,
        "Go18HybridConditional" => HeapBarrierKind::Go18HybridConditional,
        other => {
            return Err(JsonError::RangeError {
                field: "barrier".to_string(),
                detail: format!("unknown barrier `{other}`"),
            })
        }
    };
    let root_scan = match req_field(obj, "root_scan")?.as_str()? {
        "AtomicAllStacksStw" => RootScanMode::AtomicAllStacksStw,
        "IncrementalPerFiberSafepoint" => RootScanMode::IncrementalPerFiberSafepoint,
        other => {
            return Err(JsonError::RangeError {
                field: "root_scan".to_string(),
                detail: format!("unknown root_scan `{other}`"),
            })
        }
    };
    let rescan = req_field(obj, "rescan")?.as_bool()?;
    let alloc_color_during_mark = match req_field(obj, "alloc_color_during_mark")?.as_str()? {
        "White" => AllocMarkColor::White,
        "Black" => AllocMarkColor::Black,
        other => {
            return Err(JsonError::RangeError {
                field: "alloc_color_during_mark".to_string(),
                detail: format!("unknown alloc color `{other}`"),
            })
        }
    };
    Ok(CollectorPolicy {
        barrier,
        root_scan,
        mark_term_rescan_stacks: rescan,
        alloc_color_during_mark,
    })
}

pub(crate) fn encode_mutator_op_json(op: LegalMutatorOp) -> JsonValue {
    let mut m = BTreeMap::new();
    match op {
        LegalMutatorOp::Alloc {
            fiber,
            dst_reg,
            label_id,
        } => {
            m.insert("op".into(), JsonValue::Str("Alloc".into()));
            m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
            m.insert("dst_reg".into(), JsonValue::Int(i64::from(dst_reg)));
            m.insert("label_id".into(), JsonValue::Int(i64::from(label_id)));
        }
        LegalMutatorOp::LoadGlobal {
            fiber,
            dst_reg,
            global_idx,
        } => {
            m.insert("op".into(), JsonValue::Str("LoadGlobal".into()));
            m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
            m.insert("dst_reg".into(), JsonValue::Int(i64::from(dst_reg)));
            m.insert("global_idx".into(), JsonValue::Int(i64::from(global_idx)));
        }
        LegalMutatorOp::StoreGlobal {
            fiber,
            global_idx,
            src_reg,
        } => {
            m.insert("op".into(), JsonValue::Str("StoreGlobal".into()));
            m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
            m.insert("global_idx".into(), JsonValue::Int(i64::from(global_idx)));
            m.insert(
                "src_reg".into(),
                src_reg.map_or(JsonValue::Null, |r| JsonValue::Int(i64::from(r))),
            );
        }
        LegalMutatorOp::LoadField {
            fiber,
            dst_reg,
            obj_reg,
            field_idx,
        } => {
            m.insert("op".into(), JsonValue::Str("LoadField".into()));
            m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
            m.insert("dst_reg".into(), JsonValue::Int(i64::from(dst_reg)));
            m.insert("obj_reg".into(), JsonValue::Int(i64::from(obj_reg)));
            m.insert("field_idx".into(), JsonValue::Int(i64::from(field_idx)));
        }
        LegalMutatorOp::StoreField {
            fiber,
            obj_reg,
            field_idx,
            val_reg,
        } => {
            m.insert("op".into(), JsonValue::Str("StoreField".into()));
            m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
            m.insert("obj_reg".into(), JsonValue::Int(i64::from(obj_reg)));
            m.insert("field_idx".into(), JsonValue::Int(i64::from(field_idx)));
            m.insert(
                "val_reg".into(),
                val_reg.map_or(JsonValue::Null, |r| JsonValue::Int(i64::from(r))),
            );
        }
        LegalMutatorOp::ClearReg { fiber, dst_reg } => {
            m.insert("op".into(), JsonValue::Str("ClearReg".into()));
            m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
            m.insert("dst_reg".into(), JsonValue::Int(i64::from(dst_reg)));
        }
        LegalMutatorOp::ComputeStep { fiber } => {
            m.insert("op".into(), JsonValue::Str("ComputeStep".into()));
            m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
        }
        LegalMutatorOp::PollSafepoint { fiber } => {
            m.insert("op".into(), JsonValue::Str("PollSafepoint".into()));
            m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
        }
    }
    JsonValue::Object(m)
}

fn decode_mutator_op_json(val: &JsonValue, active_fibers: u8) -> Result<LegalMutatorOp, JsonError> {
    let obj = val.as_object()?;
    let kind = req_field(obj, "op")?.as_str()?;
    let op = match kind {
        "Alloc" => {
            check_allowed_fields(obj, &["op", "fiber", "dst_reg", "label_id"])?;
            LegalMutatorOp::Alloc {
                fiber: req_u8(obj, "fiber")?,
                dst_reg: req_u8(obj, "dst_reg")?,
                label_id: req_u16(obj, "label_id")?,
            }
        }
        "LoadGlobal" => {
            check_allowed_fields(obj, &["op", "fiber", "dst_reg", "global_idx"])?;
            LegalMutatorOp::LoadGlobal {
                fiber: req_u8(obj, "fiber")?,
                dst_reg: req_u8(obj, "dst_reg")?,
                global_idx: req_u8(obj, "global_idx")?,
            }
        }
        "StoreGlobal" => {
            check_allowed_fields(obj, &["op", "fiber", "global_idx", "src_reg"])?;
            let src_val = req_field(obj, "src_reg")?;
            let src_reg = if *src_val == JsonValue::Null {
                None
            } else {
                Some(
                    u8::try_from(src_val.as_i64()?).map_err(|_| JsonError::RangeError {
                        field: "src_reg".into(),
                        detail: "expected u8".into(),
                    })?,
                )
            };
            LegalMutatorOp::StoreGlobal {
                fiber: req_u8(obj, "fiber")?,
                global_idx: req_u8(obj, "global_idx")?,
                src_reg,
            }
        }
        "LoadField" => {
            check_allowed_fields(obj, &["op", "fiber", "dst_reg", "obj_reg", "field_idx"])?;
            LegalMutatorOp::LoadField {
                fiber: req_u8(obj, "fiber")?,
                dst_reg: req_u8(obj, "dst_reg")?,
                obj_reg: req_u8(obj, "obj_reg")?,
                field_idx: req_u8(obj, "field_idx")?,
            }
        }
        "StoreField" => {
            check_allowed_fields(obj, &["op", "fiber", "obj_reg", "field_idx", "val_reg"])?;
            let v = req_field(obj, "val_reg")?;
            let val_reg = if *v == JsonValue::Null {
                None
            } else {
                Some(
                    u8::try_from(v.as_i64()?).map_err(|_| JsonError::RangeError {
                        field: "val_reg".into(),
                        detail: "expected u8".into(),
                    })?,
                )
            };
            LegalMutatorOp::StoreField {
                fiber: req_u8(obj, "fiber")?,
                obj_reg: req_u8(obj, "obj_reg")?,
                field_idx: req_u8(obj, "field_idx")?,
                val_reg,
            }
        }
        "ClearReg" => {
            check_allowed_fields(obj, &["op", "fiber", "dst_reg"])?;
            LegalMutatorOp::ClearReg {
                fiber: req_u8(obj, "fiber")?,
                dst_reg: req_u8(obj, "dst_reg")?,
            }
        }
        "ComputeStep" => {
            check_allowed_fields(obj, &["op", "fiber"])?;
            LegalMutatorOp::ComputeStep {
                fiber: req_u8(obj, "fiber")?,
            }
        }
        "PollSafepoint" => {
            check_allowed_fields(obj, &["op", "fiber"])?;
            LegalMutatorOp::PollSafepoint {
                fiber: req_u8(obj, "fiber")?,
            }
        }
        other => {
            return Err(JsonError::RangeError {
                field: "op".into(),
                detail: format!("unknown mutator op `{other}`"),
            })
        }
    };
    Vm::validate_mutator_op_bounds(op, active_fibers).map_err(|detail| JsonError::RangeError {
        field: "op".into(),
        detail,
    })?;
    Ok(op)
}

pub(crate) fn encode_tape_arena_json(tape: &ScheduleTape) -> JsonValue {
    let mut arena_obj = BTreeMap::new();
    arena_obj.insert(
        "total_slots".into(),
        JsonValue::Int(i64::from(tape.total_slots)),
    );
    arena_obj.insert(
        "active_fibers".into(),
        JsonValue::Int(i64::from(tape.active_fibers)),
    );
    let slots_arr: Vec<JsonValue> = tape
        .initial_slots
        .iter()
        .map(|s| {
            let mut sm = BTreeMap::new();
            sm.insert("slot".into(), JsonValue::Int(i64::from(s.slot)));
            sm.insert("epoch".into(), JsonValue::Int(i64::from(s.epoch)));
            sm.insert("alloc_seq".into(), JsonValue::Int(i64::from(s.alloc_seq)));
            sm.insert("label_id".into(), JsonValue::Int(i64::from(s.label_id)));
            let fields_arr: Vec<JsonValue> = s
                .fields
                .iter()
                .map(|f| f.map_or(JsonValue::Null, encode_obj_ref_json))
                .collect();
            sm.insert("fields".into(), JsonValue::Array(fields_arr));
            JsonValue::Object(sm)
        })
        .collect();
    arena_obj.insert("initial_slots".into(), JsonValue::Array(slots_arr));

    let mut globals_arr = Vec::new();
    for (idx, maybe_ref) in tape.initial_globals.iter().enumerate() {
        if let Some(target) = *maybe_ref {
            let mut gm = BTreeMap::new();
            gm.insert("index".into(), JsonValue::Int(idx as i64));
            gm.insert("target".into(), encode_obj_ref_json(target));
            globals_arr.push(JsonValue::Object(gm));
        }
    }
    arena_obj.insert("initial_globals".into(), JsonValue::Array(globals_arr));

    let mut fregs_arr = Vec::new();
    for (f_idx, regs) in tape
        .initial_fiber_regs
        .iter()
        .enumerate()
        .take(usize::from(tape.active_fibers))
    {
        for (r_idx, maybe_ref) in regs.iter().enumerate() {
            if let Some(target) = *maybe_ref {
                let mut rm = BTreeMap::new();
                rm.insert("fiber".into(), JsonValue::Int(f_idx as i64));
                rm.insert("reg".into(), JsonValue::Int(r_idx as i64));
                rm.insert("target".into(), encode_obj_ref_json(target));
                fregs_arr.push(JsonValue::Object(rm));
            }
        }
    }
    arena_obj.insert("initial_fiber_regs".into(), JsonValue::Array(fregs_arr));
    if let Some(gen_cfg) = tape.generational {
        let mut gm = BTreeMap::new();
        gm.insert(
            "nursery_slots".into(),
            JsonValue::Int(i64::from(gen_cfg.nursery_slots)),
        );
        gm.insert(
            "card_shift".into(),
            JsonValue::Int(i64::from(gen_cfg.card_shift)),
        );
        gm.insert(
            "promotion_age".into(),
            JsonValue::Int(i64::from(gen_cfg.promotion_age)),
        );
        gm.insert(
            "card_barrier_enabled".into(),
            JsonValue::Bool(gen_cfg.card_barrier_enabled),
        );
        arena_obj.insert("generational".into(), JsonValue::Object(gm));
    }
    JsonValue::Object(arena_obj)
}

pub(crate) fn encode_fiber_programs_json(fiber_programs: &[Vec<LegalMutatorOp>]) -> JsonValue {
    let progs: Vec<JsonValue> = fiber_programs
        .iter()
        .map(|prog| JsonValue::Array(prog.iter().copied().map(encode_mutator_op_json).collect()))
        .collect();
    JsonValue::Array(progs)
}

pub(crate) fn encode_actor_slots_json(actor_slots: &[ActorSlot]) -> JsonValue {
    let actors: Vec<JsonValue> = actor_slots
        .iter()
        .map(|a| match *a {
            ActorSlot::Collector => JsonValue::Str("C".into()),
            ActorSlot::CollectorRequestMinor => JsonValue::Str("C:MinorScavenge".into()),
            ActorSlot::Mutator { fiber } => JsonValue::Str(format!("M{fiber}")),
            ActorSlot::EditMutator { fiber } => JsonValue::Str(format!("E{fiber}")),
        })
        .collect();
    JsonValue::Array(actors)
}

fn encode_replay_bundle_json(policy: CollectorPolicy, tape: &ScheduleTape) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("schema_version".into(), JsonValue::Int(1));
    root.insert("policy".into(), encode_policy_json(policy));
    root.insert("arena".into(), encode_tape_arena_json(tape));
    root.insert(
        "fiber_programs".into(),
        encode_fiber_programs_json(&tape.fiber_programs),
    );
    root.insert(
        "actor_slots".into(),
        encode_actor_slots_json(&tape.actor_slots),
    );
    JsonValue::Object(root)
}

pub(crate) fn decode_schedule_components(
    arena_val: &JsonValue,
    progs_val: &JsonValue,
    actors_val: &JsonValue,
) -> Result<ScheduleTape, JsonError> {
    let arena_obj = arena_val.as_object()?;
    check_allowed_fields(
        arena_obj,
        &[
            "total_slots",
            "active_fibers",
            "generational",
            "initial_slots",
            "initial_globals",
            "initial_fiber_regs",
        ],
    )?;
    let total_slots = req_u16(arena_obj, "total_slots")?;
    if total_slots == 0 || total_slots > MAX_CLI_SLOTS {
        return Err(JsonError::RangeError {
            field: "total_slots".into(),
            detail: format!("total_slots {total_slots} outside 1..={MAX_CLI_SLOTS}"),
        });
    }
    let active_fibers = req_u8(arena_obj, "active_fibers")?;
    if active_fibers == 0 || active_fibers > MAX_ACTIVE_FIBERS {
        return Err(JsonError::RangeError {
            field: "active_fibers".into(),
            detail: format!("active_fibers {active_fibers} outside 1..={MAX_ACTIVE_FIBERS}"),
        });
    }
    let generational = match arena_obj.get("generational") {
        None | Some(JsonValue::Null) => None,
        Some(g_val) => {
            let g_obj = g_val.as_object()?;
            check_allowed_fields(
                g_obj,
                &[
                    "nursery_slots",
                    "card_shift",
                    "promotion_age",
                    "card_barrier_enabled",
                ],
            )?;
            let gen_cfg = GenerationalConfig {
                nursery_slots: req_u16(g_obj, "nursery_slots")?,
                card_shift: req_u8(g_obj, "card_shift")?,
                promotion_age: req_u8(g_obj, "promotion_age")?,
                card_barrier_enabled: req_field(g_obj, "card_barrier_enabled")?.as_bool()?,
            };
            gen_cfg
                .validate(total_slots)
                .map_err(|detail| JsonError::RangeError {
                    field: "generational".into(),
                    detail,
                })?;
            Some(gen_cfg)
        }
    };

    let mut initial_slots = Vec::new();
    let mut seen_slots = BTreeSet::new();
    let mut seen_alloc_seqs = BTreeSet::new();
    for s_val in req_field(arena_obj, "initial_slots")?.as_array()? {
        let s_obj = s_val.as_object()?;
        check_allowed_fields(s_obj, &["slot", "epoch", "alloc_seq", "label_id", "fields"])?;
        let slot = req_u16(s_obj, "slot")?;
        if slot >= total_slots {
            return Err(JsonError::RangeError {
                field: "slot".into(),
                detail: format!("slot {slot} >= total_slots {total_slots}"),
            });
        }
        if !seen_slots.insert(slot) {
            return Err(JsonError::DuplicateKey(format!("initial_slot:{slot}")));
        }
        let epoch = req_u32(s_obj, "epoch")?;
        if epoch == 0 || epoch > MAX_SAFE_INITIAL_SEQ_OR_EPOCH {
            return Err(JsonError::RangeError {
                field: "epoch".into(),
                detail: format!("epoch {epoch} outside 1..={MAX_SAFE_INITIAL_SEQ_OR_EPOCH}"),
            });
        }
        let alloc_seq = req_u32(s_obj, "alloc_seq")?;
        if alloc_seq > MAX_SAFE_INITIAL_SEQ_OR_EPOCH {
            return Err(JsonError::RangeError {
                field: "alloc_seq".into(),
                detail: format!(
                    "alloc_seq {alloc_seq} exceeds max {MAX_SAFE_INITIAL_SEQ_OR_EPOCH}"
                ),
            });
        }
        if !seen_alloc_seqs.insert(alloc_seq) {
            return Err(JsonError::DuplicateKey(format!("alloc_seq:{alloc_seq}")));
        }
        let label_id = req_u16(s_obj, "label_id")?;
        let raw_fields = req_field(s_obj, "fields")?.as_array()?;
        if raw_fields.len() != NUM_OBJECT_FIELDS {
            return Err(JsonError::RangeError {
                field: "fields".into(),
                detail: format!(
                    "expected {NUM_OBJECT_FIELDS} fields, got {}",
                    raw_fields.len()
                ),
            });
        }
        let mut fields = [None; NUM_OBJECT_FIELDS];
        for (i, fv) in raw_fields.iter().enumerate() {
            fields[i] = decode_opt_obj_ref_json(fv, total_slots)?;
        }
        initial_slots.push(InitialSlotSpec {
            slot,
            epoch,
            alloc_seq,
            label_id,
            fields,
        });
    }

    let mut initial_globals = [None; NUM_GLOBALS];
    for g_val in req_field(arena_obj, "initial_globals")?.as_array()? {
        let g_obj = g_val.as_object()?;
        check_allowed_fields(g_obj, &["index", "target"])?;
        let idx = req_u8(g_obj, "index")?;
        if usize::from(idx) >= NUM_GLOBALS {
            return Err(JsonError::RangeError {
                field: "index".into(),
                detail: format!("global index {idx} out of bounds"),
            });
        }
        let target = decode_obj_ref_json(req_field(g_obj, "target")?, total_slots)?;
        initial_globals[usize::from(idx)] = Some(target);
    }

    let mut initial_fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
    for r_val in req_field(arena_obj, "initial_fiber_regs")?.as_array()? {
        let r_obj = r_val.as_object()?;
        check_allowed_fields(r_obj, &["fiber", "reg", "target"])?;
        let fiber = req_u8(r_obj, "fiber")?;
        let reg = req_u8(r_obj, "reg")?;
        if fiber >= active_fibers || usize::from(reg) >= NUM_FIBER_REGS {
            return Err(JsonError::RangeError {
                field: "initial_fiber_regs".into(),
                detail: format!("({fiber}, {reg}) out of bounds"),
            });
        }
        let target = decode_obj_ref_json(req_field(r_obj, "target")?, total_slots)?;
        initial_fiber_regs[usize::from(fiber)][usize::from(reg)] = Some(target);
    }

    let raw_progs = progs_val.as_array()?;
    if raw_progs.len() != usize::from(active_fibers) {
        return Err(JsonError::RangeError {
            field: "fiber_programs".into(),
            detail: format!("expected {active_fibers} fiber programs"),
        });
    }
    let mut fiber_programs = Vec::with_capacity(raw_progs.len());
    for (f_idx, prog_val) in raw_progs.iter().enumerate() {
        let raw_ops = prog_val.as_array()?;
        if raw_ops.len() > MAX_ADAPTED_STEPS as usize {
            return Err(JsonError::RangeError {
                field: "fiber_programs".into(),
                detail: format!(
                    "fiber {f_idx} program length {} exceeds {MAX_ADAPTED_STEPS}",
                    raw_ops.len()
                ),
            });
        }
        let mut prog = Vec::with_capacity(raw_ops.len());
        for op_val in raw_ops {
            prog.push(decode_mutator_op_json(op_val, active_fibers)?);
        }
        fiber_programs.push(prog);
    }

    let raw_actors = actors_val.as_array()?;
    if raw_actors.len() > MAX_ADAPTED_STEPS as usize {
        return Err(JsonError::RangeError {
            field: "actor_slots".into(),
            detail: format!(
                "actor_slots length {} exceeds {MAX_ADAPTED_STEPS}",
                raw_actors.len()
            ),
        });
    }
    let mut actor_slots = Vec::with_capacity(raw_actors.len());
    let mut edit_counts = [0usize; MAX_FIBERS_CAPACITY];
    for a_val in raw_actors {
        let tag = a_val.as_str()?;
        let actor = match tag {
            "C" => ActorSlot::Collector,
            "C:MinorScavenge" => {
                if generational.is_none() {
                    return Err(JsonError::RangeError {
                        field: "actor_slots".into(),
                        detail: "C:MinorScavenge requires generational config".into(),
                    });
                }
                ActorSlot::CollectorRequestMinor
            }
            "M0" => ActorSlot::Mutator { fiber: 0 },
            "M1" if active_fibers >= 2 => ActorSlot::Mutator { fiber: 1 },
            "E0" => {
                edit_counts[0] += 1;
                ActorSlot::EditMutator { fiber: 0 }
            }
            "E1" if active_fibers >= 2 => {
                edit_counts[1] += 1;
                ActorSlot::EditMutator { fiber: 1 }
            }
            other => {
                return Err(JsonError::RangeError {
                    field: "actor_slots".into(),
                    detail: format!(
                        "invalid actor slot `{other}` for active_fibers={active_fibers}"
                    ),
                })
            }
        };
        actor_slots.push(actor);
    }
    for f_idx in 0..usize::from(active_fibers) {
        if edit_counts[f_idx] > fiber_programs[f_idx].len() {
            return Err(JsonError::RangeError {
                field: "actor_slots".into(),
                detail: format!(
                    "fiber {f_idx} edit slot count {} exceeds program length {}",
                    edit_counts[f_idx],
                    fiber_programs[f_idx].len()
                ),
            });
        }
    }

    Ok(ScheduleTape {
        total_slots,
        active_fibers,
        generational,
        initial_slots,
        initial_globals,
        initial_fiber_regs,
        fiber_programs,
        actor_slots,
    })
}

fn decode_replay_bundle_json(
    val: &JsonValue,
) -> Result<(CollectorPolicy, ScheduleTape), JsonError> {
    let root = val.as_object()?;
    check_allowed_fields(
        root,
        &[
            "schema_version",
            "policy",
            "arena",
            "fiber_programs",
            "actor_slots",
        ],
    )?;
    let ver = req_u8(root, "schema_version")?;
    if ver != 1 {
        return Err(JsonError::RangeError {
            field: "schema_version".into(),
            detail: format!("unsupported schema_version {ver}"),
        });
    }
    let policy = decode_policy_json(req_field(root, "policy")?)?;
    let tape = decode_schedule_components(
        req_field(root, "arena")?,
        req_field(root, "fiber_programs")?,
        req_field(root, "actor_slots")?,
    )?;
    Ok((policy, tape))
}

// ---------- Golden Fixture Corpus Verification ----------

pub const OFFICIAL_S1_FIXTURE_IDS: &[&str] = &[
    "F1", "F2", "F3a", "F6", "F7", "F9", "F10a", "F10b", "F11", "F12",
];

pub const OFFICIAL_CORPUS_FIXTURE_IDS: &[&str] = &[
    "F1", "F2", "F3a", "F3b", "F3c", "F4a", "F4b", "F4c", "F5", "F6", "F7", "F8", "F9", "F10a",
    "F10b", "F11", "F12",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundsCaseKind {
    OversizedBase64Url,
    OversizedJson,
    HistoryByteCapExceeded,
    VisualSlotCapExceeded,
    NestingDepthExceeded,
    UnknownField,
    DuplicateKey,
    FloatValue,
    SlotIndexOutOfRange,
    RegisterIndexOutOfRange,
    GlobalIndexOutOfRange,
    FieldIndexOutOfRange,
    UnalignedNurserySlots,
    InvalidCardShift,
    InvalidPromotionAge,
    DuplicateAllocSeq,
    ExhaustedAllocSeq,
    ExhaustedEpoch,
    ActorSlotsCapExceeded,
}

impl BoundsCaseKind {
    pub const ALL: [Self; 19] = [
        Self::OversizedBase64Url,
        Self::OversizedJson,
        Self::HistoryByteCapExceeded,
        Self::VisualSlotCapExceeded,
        Self::NestingDepthExceeded,
        Self::UnknownField,
        Self::DuplicateKey,
        Self::FloatValue,
        Self::SlotIndexOutOfRange,
        Self::RegisterIndexOutOfRange,
        Self::GlobalIndexOutOfRange,
        Self::FieldIndexOutOfRange,
        Self::UnalignedNurserySlots,
        Self::InvalidCardShift,
        Self::InvalidPromotionAge,
        Self::DuplicateAllocSeq,
        Self::ExhaustedAllocSeq,
        Self::ExhaustedEpoch,
        Self::ActorSlotsCapExceeded,
    ];

    pub fn parse_name(s: &str) -> Option<Self> {
        match s {
            "OversizedBase64Url" => Some(Self::OversizedBase64Url),
            "OversizedJson" => Some(Self::OversizedJson),
            "HistoryByteCapExceeded" => Some(Self::HistoryByteCapExceeded),
            "VisualSlotCapExceeded" => Some(Self::VisualSlotCapExceeded),
            "NestingDepthExceeded" => Some(Self::NestingDepthExceeded),
            "UnknownField" => Some(Self::UnknownField),
            "DuplicateKey" => Some(Self::DuplicateKey),
            "FloatValue" => Some(Self::FloatValue),
            "SlotIndexOutOfRange" => Some(Self::SlotIndexOutOfRange),
            "RegisterIndexOutOfRange" => Some(Self::RegisterIndexOutOfRange),
            "GlobalIndexOutOfRange" => Some(Self::GlobalIndexOutOfRange),
            "FieldIndexOutOfRange" => Some(Self::FieldIndexOutOfRange),
            "UnalignedNurserySlots" => Some(Self::UnalignedNurserySlots),
            "InvalidCardShift" => Some(Self::InvalidCardShift),
            "InvalidPromotionAge" => Some(Self::InvalidPromotionAge),
            "DuplicateAllocSeq" => Some(Self::DuplicateAllocSeq),
            "ExhaustedAllocSeq" => Some(Self::ExhaustedAllocSeq),
            "ExhaustedEpoch" => Some(Self::ExhaustedEpoch),
            "ActorSlotsCapExceeded" => Some(Self::ActorSlotsCapExceeded),
            _ => None,
        }
    }
}

pub fn verify_bounds_suite_case(case: BoundsCaseKind) -> Result<SimSession, SimError> {
    let pol = CollectorPolicy {
        barrier: HeapBarrierKind::Go18HybridConditional,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    match case {
        BoundsCaseKind::OversizedBase64Url => {
            let big = "A".repeat(crate::json::MAX_TRACE_BASE64URL_CHARS + 1);
            SimSession::load_replay_base64url(&big, true)
        }
        BoundsCaseKind::OversizedJson => {
            let big = " ".repeat(crate::json::MAX_JSON_BYTES + 1);
            SimSession::load_replay_json(&big, true)
        }
        BoundsCaseKind::HistoryByteCapExceeded => {
            let tape = build_preset(PresetId::LostObjectUaf).tape;
            SimSession::from_tape_with_budget(tape, pol, true, 32)
        }
        BoundsCaseKind::VisualSlotCapExceeded => {
            let mut tape = build_preset(PresetId::LostObjectUaf).tape;
            tape.total_slots = MAX_VISUAL_SLOTS + 1;
            SimSession::from_tape_with_budget(tape, pol, true, MAX_HISTORY_BYTES)
        }
        BoundsCaseKind::NestingDepthExceeded => {
            let deep = format!("{}0{}", "[".repeat(18), "]".repeat(18));
            SimSession::load_replay_json(&deep, true)
        }
        BoundsCaseKind::UnknownField => SimSession::load_replay_json(
            r#"{"schema_version":1,"unexpected_extra_field":true}"#,
            true,
        ),
        BoundsCaseKind::DuplicateKey => {
            SimSession::load_replay_json(r#"{"schema_version":1,"schema_version":1}"#, true)
        }
        BoundsCaseKind::FloatValue => {
            SimSession::load_replay_json(r#"{"schema_version":1.5}"#, true)
        }
        BoundsCaseKind::SlotIndexOutOfRange => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":2,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]}],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[]}"#,
            true,
        ),
        BoundsCaseKind::RegisterIndexOutOfRange => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"ClearReg","fiber":0,"dst_reg":4}]],"actor_slots":[]}"#,
            true,
        ),
        BoundsCaseKind::GlobalIndexOutOfRange => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"LoadGlobal","fiber":0,"dst_reg":0,"global_idx":8}]],"actor_slots":[]}"#,
            true,
        ),
        BoundsCaseKind::FieldIndexOutOfRange => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"LoadField","fiber":0,"dst_reg":0,"obj_reg":0,"field_idx":4}]],"actor_slots":[]}"#,
            true,
        ),
        BoundsCaseKind::UnalignedNurserySlots => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":12,"active_fibers":1,"generational":{"nursery_slots":3,"card_shift":2,"promotion_age":1,"card_barrier_enabled":true},"initial_slots":[],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[]}"#,
            true,
        ),
        BoundsCaseKind::InvalidCardShift => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":12,"active_fibers":1,"generational":{"nursery_slots":4,"card_shift":4,"promotion_age":1,"card_barrier_enabled":true},"initial_slots":[],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[]}"#,
            true,
        ),
        BoundsCaseKind::InvalidPromotionAge => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":12,"active_fibers":1,"generational":{"nursery_slots":4,"card_shift":2,"promotion_age":2,"card_barrier_enabled":true},"initial_slots":[],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[]}"#,
            true,
        ),
        BoundsCaseKind::DuplicateAllocSeq => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]},{"slot":1,"epoch":1,"alloc_seq":0,"label_id":1,"fields":[null,null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":1}},{"index":1,"target":{"slot":1,"epoch":1}}],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":["C","C","C","C"]}"#,
            true,
        ),
        BoundsCaseKind::ExhaustedAllocSeq => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":8,"active_fibers":1,"generational":{"nursery_slots":4,"card_shift":2,"promotion_age":1,"card_barrier_enabled":true},"initial_slots":[{"slot":4,"epoch":1,"alloc_seq":4294967295,"label_id":10,"fields":[null,null,null,null]}],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"Alloc","fiber":0,"dst_reg":0,"label_id":9}]],"actor_slots":["M0"]}"#,
            true,
        ),
        BoundsCaseKind::ExhaustedEpoch => SimSession::load_replay_json(
            r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":4294967295,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]}],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[]}"#,
            true,
        ),
        BoundsCaseKind::ActorSlotsCapExceeded => {
            let actors_body = vec!["\"C\""; 60_000].join(",");
            let long_json = format!(
                "{{\"schema_version\":1,\"policy\":{{\"barrier\":\"YuasaDelete\",\"root_scan\":\"AtomicAllStacksStw\",\"rescan\":false,\"alloc_color_during_mark\":\"Black\"}},\"arena\":{{\"total_slots\":4,\"active_fibers\":1,\"initial_slots\":[],\"initial_globals\":[],\"initial_fiber_regs\":[]}},\"fiber_programs\":[[]],\"actor_slots\":[{actors_body}]}}"
            );
            SimSession::load_replay_json(&long_json, true)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorpusVerificationMode {
    Generic,
    Official,
}

#[derive(Clone, Debug)]
pub struct FixtureCheckResult {
    pub fixture_id: String,
    pub preset_id: Option<String>,
    pub file_name: String,
    pub passed: bool,
    pub policy_runs_checked: usize,
    pub counterfactuals_checked: usize,
    pub expected_primary_digest_hex: Option<String>,
    pub measured_primary_digest_hex: Option<String>,
    pub failure_reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PolicyRunComparison {
    pub fixture_id: String,
    pub run_index: usize,
    pub policy: CollectorPolicy,
    pub run_mode: String,
    pub extra_quiescent_cycles: u8,
    pub expected_steps: Option<u32>,
    pub measured_steps: u32,
    pub expected_safety_faults: usize,
    pub measured_safety_faults: usize,
    pub expected_precision_faults: usize,
    pub measured_precision_faults: usize,
    pub expected_digest_hex: Option<String>,
    pub measured_digest_hex: String,
}

#[derive(Clone, Debug)]
pub struct CorpusVerificationSummary {
    pub mode: CorpusVerificationMode,
    pub total_count: usize,
    pub passed_count: usize,
    pub policy_runs_verified: usize,
    pub counterfactual_checks_verified: usize,
    pub distinct_unsound_cells_verified: usize,
    pub results: Vec<FixtureCheckResult>,
    pub run_comparisons: Vec<PolicyRunComparison>,
}

fn decode_edge_src_json(val: &JsonValue, max_slots: u16) -> Result<EdgeSrc, JsonError> {
    let obj = val.as_object()?;
    let kind = req_field(obj, "kind")?.as_str()?;
    match kind {
        "Global" => {
            check_allowed_fields(obj, &["kind", "index"])?;
            let index = req_u8(obj, "index")?;
            if usize::from(index) >= NUM_GLOBALS {
                return Err(JsonError::RangeError {
                    field: "index".into(),
                    detail: "global index out of bounds".into(),
                });
            }
            Ok(EdgeSrc::Global(index))
        }
        "FiberReg" => {
            check_allowed_fields(obj, &["kind", "fiber", "reg"])?;
            let fiber = req_u8(obj, "fiber")?;
            let reg = req_u8(obj, "reg")?;
            if fiber >= MAX_ACTIVE_FIBERS || usize::from(reg) >= NUM_FIBER_REGS {
                return Err(JsonError::RangeError {
                    field: "FiberReg".into(),
                    detail: "fiber/reg out of bounds".into(),
                });
            }
            Ok(EdgeSrc::FiberReg { fiber, reg })
        }
        "HeapField" => {
            check_allowed_fields(obj, &["kind", "obj", "field"])?;
            let heap_obj = decode_obj_ref_json(req_field(obj, "obj")?, max_slots)?;
            let field = req_u8(obj, "field")?;
            if usize::from(field) >= NUM_OBJECT_FIELDS {
                return Err(JsonError::RangeError {
                    field: "field".into(),
                    detail: "field out of bounds".into(),
                });
            }
            Ok(EdgeSrc::HeapField {
                obj: heap_obj,
                field,
            })
        }
        other => Err(JsonError::RangeError {
            field: "kind".into(),
            detail: format!("unknown EdgeSrc kind `{other}`"),
        }),
    }
}

fn decode_pointer_edges(val: &JsonValue, max_slots: u16) -> Result<Vec<PointerEdge>, JsonError> {
    let mut out = Vec::new();
    for item in val.as_array()? {
        let obj = item.as_object()?;
        check_allowed_fields(obj, &["src", "target"])?;
        let src = decode_edge_src_json(req_field(obj, "src")?, max_slots)?;
        let target = decode_obj_ref_json(req_field(obj, "target")?, max_slots)?;
        out.push(PointerEdge { src, target });
    }
    Ok(out)
}

fn decode_u32_vec(val: &JsonValue, field_name: &str) -> Result<Vec<u32>, JsonError> {
    let mut out = Vec::new();
    for item in val.as_array()? {
        let raw = item.as_i64()?;
        let v = u32::try_from(raw).map_err(|_| JsonError::RangeError {
            field: field_name.to_string(),
            detail: format!("expected u32, got {raw}"),
        })?;
        out.push(v);
    }
    Ok(out)
}

fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verify_run_expectations(
    fixture_id: &str,
    run_index: usize,
    tape: &ScheduleTape,
    reference_policy: CollectorPolicy,
    run_obj: &BTreeMap<String, JsonValue>,
    require_digest: bool,
    bypass_barriers_test_only: bool,
) -> Result<PolicyRunComparison, String> {
    #[cfg(not(any(test, feature = "fault_inject_test_only")))]
    let _ = bypass_barriers_test_only;
    check_allowed_fields(
        run_obj,
        &[
            "policy",
            "run_mode",
            "extra_quiescent_cycles",
            "expected_total_steps",
            "expected_final_digest_hex",
            "expected_safety_fault_count",
            "expected_precision_fault_count",
            "expected_vm_fault",
            "expected_retained_alloc_seqs",
            "expected_floating_alloc_seqs",
            "expected_stw_ops_cycle_1",
            "expected_max_contiguous_stw_ops",
            "expected_mark_term_aborts",
            "expected_warning_count",
            "expected_max_ttsp",
            "card_barrier_override",
            "expected_old_slots_scanned",
            "expected_dirty_card_slots_with_young_ref",
            "expected_total_old_gen_slots",
            "step_assertions",
        ],
    )
    .map_err(|e| e.to_string())?;

    let mut effective_tape = tape.clone();
    if let Some(cb_val) = run_obj.get("card_barrier_override") {
        if *cb_val != JsonValue::Null {
            let cb_bool = cb_val.as_bool().map_err(|e| e.to_string())?;
            if let Some(ref mut gen_cfg) = effective_tape.generational {
                gen_cfg.card_barrier_enabled = cb_bool;
            } else {
                return Err("card_barrier_override requires generational config".into());
            }
        }
    }
    let tape = &effective_tape;

    let policy = decode_policy_json(req_field(run_obj, "policy").map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let run_mode = req_field(run_obj, "run_mode")
        .map_err(|e| e.to_string())?
        .as_str()
        .map_err(|e| e.to_string())?;
    let extra_q = req_u8(run_obj, "extra_quiescent_cycles").map_err(|e| e.to_string())?;

    let exec: ExecutionSummary = match run_mode {
        "RawTape" => {
            #[cfg(any(test, feature = "fault_inject_test_only"))]
            {
                crate::counterfactual::run_raw_tape_with_barrier_bypass_test_only(
                    tape,
                    policy,
                    extra_q,
                    bypass_barriers_test_only,
                )?
            }
            #[cfg(not(any(test, feature = "fault_inject_test_only")))]
            {
                run_raw_tape(tape, policy, extra_q)?
            }
        }
        "Adapted" => {
            #[cfg(any(test, feature = "fault_inject_test_only"))]
            let (mut adapted, _) =
                crate::counterfactual::resimulate_for_policy_with_barrier_bypass_test_only(
                    tape,
                    Some(reference_policy),
                    policy,
                    true,
                    bypass_barriers_test_only,
                )?;
            #[cfg(not(any(test, feature = "fault_inject_test_only")))]
            let (mut adapted, _) =
                resimulate_for_policy(tape, Some(reference_policy), policy, true)?;
            if extra_q > 0 {
                let mut adapted_tape = tape.clone();
                adapted_tape.actor_slots = adapted.executed_actor_slots;
                #[cfg(any(test, feature = "fault_inject_test_only"))]
                {
                    adapted = crate::counterfactual::run_raw_tape_with_barrier_bypass_test_only(
                        &adapted_tape,
                        policy,
                        extra_q,
                        bypass_barriers_test_only,
                    )?;
                }
                #[cfg(not(any(test, feature = "fault_inject_test_only")))]
                {
                    adapted = run_raw_tape(&adapted_tape, policy, extra_q)?;
                }
            }
            adapted
        }
        other => return Err(format!("unknown run_mode `{other}`")),
    };

    let exp_steps_val = req_field(run_obj, "expected_total_steps").map_err(|e| e.to_string())?;
    let expected_steps = if *exp_steps_val != JsonValue::Null {
        let exp_steps = req_u32(run_obj, "expected_total_steps").map_err(|e| e.to_string())?;
        if exec.total_steps() != exp_steps {
            return Err(format!(
                "policy {:?}: expected total_steps={exp_steps}, got {}",
                policy,
                exec.total_steps()
            ));
        }
        Some(exp_steps)
    } else {
        None
    };

    let actual_digest = exec.final_digest_hex();
    let exp_digest_val =
        req_field(run_obj, "expected_final_digest_hex").map_err(|e| e.to_string())?;
    let expected_digest_hex = if *exp_digest_val == JsonValue::Null {
        if require_digest {
            return Err(format!(
                "policy {:?}: official corpus verification requires non-null expected_final_digest_hex",
                policy
            ));
        }
        None
    } else {
        let exp_digest = exp_digest_val.as_str().map_err(|e| e.to_string())?;
        if !is_valid_hex64(exp_digest) {
            return Err(format!(
                "policy {:?}: malformed expected_final_digest_hex `{exp_digest}`",
                policy
            ));
        }
        if actual_digest != exp_digest {
            return Err(format!(
                "policy {:?}: expected final digest {exp_digest}, got {actual_digest}",
                policy
            ));
        }
        Some(exp_digest.to_string())
    };

    let exp_safety =
        req_u32(run_obj, "expected_safety_fault_count").map_err(|e| e.to_string())? as usize;
    if exec.detected_safety_faults.len() != exp_safety {
        return Err(format!(
            "policy {:?}: expected {exp_safety} safety faults, got {:?}",
            policy, exec.detected_safety_faults
        ));
    }

    let exp_prec =
        req_u32(run_obj, "expected_precision_fault_count").map_err(|e| e.to_string())? as usize;
    if exec.precision_faults.len() != exp_prec {
        return Err(format!(
            "policy {:?}: expected {exp_prec} precision faults, got {:?}",
            policy, exec.precision_faults
        ));
    }

    let exp_vm_fault_val = req_field(run_obj, "expected_vm_fault").map_err(|e| e.to_string())?;
    if *exp_vm_fault_val == JsonValue::Null {
        if let Some(actual_f) = exec.final_vm_fault {
            return Err(format!(
                "policy {:?}: expected no VmFault, got {actual_f:?}",
                policy
            ));
        }
    } else {
        let vf_obj = exp_vm_fault_val.as_object().map_err(|e| e.to_string())?;
        let kind = req_field(vf_obj, "kind")
            .map_err(|e| e.to_string())?
            .as_str()
            .map_err(|e| e.to_string())?;
        match kind {
            "UseAfterFree" => {
                check_allowed_fields(vf_obj, &["kind", "target"]).map_err(|e| e.to_string())?;
                let target = decode_obj_ref_json(
                    req_field(vf_obj, "target").map_err(|e| e.to_string())?,
                    tape.total_slots,
                )
                .map_err(|e| e.to_string())?;
                if exec.final_vm_fault != Some(VmFault::UseAfterFree(target)) {
                    return Err(format!(
                        "policy {:?}: expected UseAfterFree({target:?}), got {:?}",
                        policy, exec.final_vm_fault
                    ));
                }
            }
            "OutOfMemory" => {
                check_allowed_fields(vf_obj, &["kind"]).map_err(|e| e.to_string())?;
                if exec.final_vm_fault != Some(VmFault::OutOfMemory) {
                    return Err(format!(
                        "policy {:?}: expected OutOfMemory, got {:?}",
                        policy, exec.final_vm_fault
                    ));
                }
            }
            "OldGenPromotionExhausted" => {
                check_allowed_fields(vf_obj, &["kind", "needed", "available"])
                    .map_err(|e| e.to_string())?;
                let needed = req_u16(vf_obj, "needed").map_err(|e| e.to_string())?;
                let available = req_u16(vf_obj, "available").map_err(|e| e.to_string())?;
                if exec.final_vm_fault
                    != Some(VmFault::OldGenPromotionExhausted { needed, available })
                {
                    return Err(format!(
                        "policy {:?}: expected OldGenPromotionExhausted({needed}, {available}), got {:?}",
                        policy, exec.final_vm_fault
                    ));
                }
            }
            other => return Err(format!("unknown expected_vm_fault kind `{other}`")),
        }
    }

    let ret_val = req_field(run_obj, "expected_retained_alloc_seqs").map_err(|e| e.to_string())?;
    if *ret_val != JsonValue::Null {
        let exp_ret =
            decode_u32_vec(ret_val, "expected_retained_alloc_seqs").map_err(|e| e.to_string())?;
        if exec.last_cycle_retained_seqs != exp_ret {
            return Err(format!(
                "policy {:?}: expected retained_alloc_seqs={exp_ret:?}, got {:?}",
                policy, exec.last_cycle_retained_seqs
            ));
        }
    }

    let flt_val = req_field(run_obj, "expected_floating_alloc_seqs").map_err(|e| e.to_string())?;
    if *flt_val != JsonValue::Null {
        let exp_flt =
            decode_u32_vec(flt_val, "expected_floating_alloc_seqs").map_err(|e| e.to_string())?;
        if exec.last_cycle_floating_seqs != exp_flt {
            return Err(format!(
                "policy {:?}: expected floating_alloc_seqs={exp_flt:?}, got {:?}",
                policy, exec.last_cycle_floating_seqs
            ));
        }
    }

    let stw_val = req_field(run_obj, "expected_stw_ops_cycle_1").map_err(|e| e.to_string())?;
    if *stw_val != JsonValue::Null {
        let exp_stw = req_u32(run_obj, "expected_stw_ops_cycle_1").map_err(|e| e.to_string())?;
        let actual_stw = exec.vm.counters().last_completed_cycle_stw_ops;
        if actual_stw != exp_stw {
            return Err(format!(
                "policy {:?}: expected cycle stw ops={exp_stw}, got {actual_stw}",
                policy
            ));
        }
    }

    let max_c_val =
        req_field(run_obj, "expected_max_contiguous_stw_ops").map_err(|e| e.to_string())?;
    if *max_c_val != JsonValue::Null {
        let exp_max_c =
            req_u32(run_obj, "expected_max_contiguous_stw_ops").map_err(|e| e.to_string())?;
        let actual_max_c = exec.vm.counters().max_contiguous_stw_ops;
        if actual_max_c != exp_max_c {
            return Err(format!(
                "policy {:?}: expected max_contiguous_stw_ops={exp_max_c}, got {actual_max_c}",
                policy
            ));
        }
    }

    let aborts_val = req_field(run_obj, "expected_mark_term_aborts").map_err(|e| e.to_string())?;
    if *aborts_val != JsonValue::Null {
        let exp_aborts =
            req_u32(run_obj, "expected_mark_term_aborts").map_err(|e| e.to_string())?;
        let actual_aborts = exec.vm.counters().mark_term_aborts;
        if actual_aborts != exp_aborts {
            return Err(format!(
                "policy {:?}: expected mark_term_aborts={exp_aborts}, got {actual_aborts}",
                policy
            ));
        }
    }

    if let Some(warn_val) = run_obj.get("expected_warning_count") {
        if *warn_val != JsonValue::Null {
            let exp_warn = req_u32(run_obj, "expected_warning_count").map_err(|e| e.to_string())?;
            let actual_warn = exec.vm.counters().safepoint_warnings;
            if actual_warn != exp_warn {
                return Err(format!(
                    "policy {:?}: expected safepoint_warnings={exp_warn}, got {actual_warn}",
                    policy
                ));
            }
        }
    }

    if let Some(ttsp_val) = run_obj.get("expected_max_ttsp") {
        if *ttsp_val != JsonValue::Null {
            let exp_ttsp = req_u32(run_obj, "expected_max_ttsp").map_err(|e| e.to_string())?;
            let actual_ttsp = exec.vm.counters().max_ttsp_mutator_ops;
            if actual_ttsp != exp_ttsp {
                return Err(format!(
                    "policy {:?}: expected max_ttsp_mutator_ops={exp_ttsp}, got {actual_ttsp}",
                    policy
                ));
            }
        }
    }

    if let Some(oss_val) = run_obj.get("expected_old_slots_scanned") {
        if *oss_val != JsonValue::Null {
            let exp_oss =
                req_u32(run_obj, "expected_old_slots_scanned").map_err(|e| e.to_string())?;
            let actual_oss = exec.vm.counters().old_slots_scanned_in_dirty_cards;
            if actual_oss != exp_oss {
                return Err(format!(
                    "policy {:?}: expected old_slots_scanned_in_dirty_cards={exp_oss}, got {actual_oss}",
                    policy
                ));
            }
        }
    }

    if let Some(dcy_val) = run_obj.get("expected_dirty_card_slots_with_young_ref") {
        if *dcy_val != JsonValue::Null {
            let exp_dcy = req_u32(run_obj, "expected_dirty_card_slots_with_young_ref")
                .map_err(|e| e.to_string())?;
            let actual_dcy = exec.vm.counters().dirty_card_slots_with_young_ref;
            if actual_dcy != exp_dcy {
                return Err(format!(
                    "policy {:?}: expected dirty_card_slots_with_young_ref={exp_dcy}, got {actual_dcy}",
                    policy
                ));
            }
        }
    }

    if let Some(tos_val) = run_obj.get("expected_total_old_gen_slots") {
        if *tos_val != JsonValue::Null {
            let exp_tos =
                req_u16(run_obj, "expected_total_old_gen_slots").map_err(|e| e.to_string())?;
            let actual_tos = exec.vm.counters().total_old_gen_slots;
            if actual_tos != exp_tos {
                return Err(format!(
                    "policy {:?}: expected total_old_gen_slots={exp_tos}, got {actual_tos}",
                    policy
                ));
            }
        }
    }

    let step_assertions = req_field(run_obj, "step_assertions")
        .map_err(|e| e.to_string())?
        .as_array()
        .map_err(|e| e.to_string())?;
    for sa_val in step_assertions {
        let sa = sa_val.as_object().map_err(|e| e.to_string())?;
        check_allowed_fields(
            sa,
            &[
                "step",
                "expected_op",
                "strong",
                "strong_edges",
                "weak",
                "weak_edges",
                "card_coverage",
                "missing_dirty_cards",
                "minor_scavenge_deferred",
                "nepotism_alloc_seqs",
                "oracle_safe",
                "classified_fault",
                "pre_sweep_live_hit",
            ],
        )
        .map_err(|e| e.to_string())?;

        let step_num = req_u32(sa, "step").map_err(|e| e.to_string())? as usize;
        let Some(snap) = exec.steps.get(step_num) else {
            return Err(format!("step assertion {step_num} out of range"));
        };
        let exp_op = req_field(sa, "expected_op")
            .map_err(|e| e.to_string())?
            .as_str()
            .map_err(|e| e.to_string())?;
        if snap.executed_op.short_tag() != exp_op {
            return Err(format!(
                "step {step_num}: expected op `{exp_op}`, got `{}`",
                snap.executed_op.short_tag()
            ));
        }

        let exp_strong = match req_field(sa, "strong")
            .map_err(|e| e.to_string())?
            .as_str()
            .map_err(|e| e.to_string())?
        {
            "NotApplicable" => StrongStatus::NotApplicable,
            "Ok" => StrongStatus::Ok,
            "Breach" => StrongStatus::Breach,
            other => return Err(format!("unknown StrongStatus `{other}`")),
        };
        if snap.invariants.strong_status != exp_strong {
            return Err(format!(
                "step {step_num}: expected strong={exp_strong:?}, got {:?}",
                snap.invariants.strong_status
            ));
        }
        let exp_strong_edges = decode_pointer_edges(
            req_field(sa, "strong_edges").map_err(|e| e.to_string())?,
            tape.total_slots,
        )
        .map_err(|e| e.to_string())?;
        if snap.invariants.strong_breach_edges != exp_strong_edges {
            return Err(format!(
                "step {step_num}: expected strong_edges={exp_strong_edges:?}, got {:?}",
                snap.invariants.strong_breach_edges
            ));
        }

        let exp_weak = match req_field(sa, "weak")
            .map_err(|e| e.to_string())?
            .as_str()
            .map_err(|e| e.to_string())?
        {
            "NotApplicable" => WeakStatus::NotApplicable,
            "Ok" => WeakStatus::Ok,
            "Fatal" => WeakStatus::Fatal,
            other => return Err(format!("unknown WeakStatus `{other}`")),
        };
        if snap.invariants.weak_status != exp_weak {
            return Err(format!(
                "step {step_num}: expected weak={exp_weak:?}, got {:?}",
                snap.invariants.weak_status
            ));
        }
        let exp_weak_edges = decode_pointer_edges(
            req_field(sa, "weak_edges").map_err(|e| e.to_string())?,
            tape.total_slots,
        )
        .map_err(|e| e.to_string())?;
        if snap.invariants.fatal_unguarded_edges != exp_weak_edges {
            return Err(format!(
                "step {step_num}: expected weak_edges={exp_weak_edges:?}, got {:?}",
                snap.invariants.fatal_unguarded_edges
            ));
        }

        let exp_safe = req_field(sa, "oracle_safe")
            .map_err(|e| e.to_string())?
            .as_bool()
            .map_err(|e| e.to_string())?;
        if snap.oracle.is_safe() != exp_safe {
            return Err(format!(
                "step {step_num}: expected oracle_safe={exp_safe}, got {}",
                snap.oracle.is_safe()
            ));
        }

        let exp_pre_hit = decode_opt_obj_ref_json(
            req_field(sa, "pre_sweep_live_hit").map_err(|e| e.to_string())?,
            tape.total_slots,
        )
        .map_err(|e| e.to_string())?;
        if snap.pre_sweep_live_hit != exp_pre_hit {
            return Err(format!(
                "step {step_num}: expected pre_sweep_live_hit={exp_pre_hit:?}, got {:?}",
                snap.pre_sweep_live_hit
            ));
        }

        let cf_val = req_field(sa, "classified_fault").map_err(|e| e.to_string())?;
        if let Some(cc_val) = sa.get("card_coverage") {
            if *cc_val != JsonValue::Null {
                let exp_cc = match cc_val.as_str().map_err(|e| e.to_string())? {
                    "NotApplicable" => CardCoverageStatus::NotApplicable,
                    "Ok" => CardCoverageStatus::Ok,
                    "Breach" => CardCoverageStatus::Breach,
                    other => return Err(format!("unknown CardCoverageStatus `{other}`")),
                };
                if snap.invariants.card_coverage_status != exp_cc {
                    return Err(format!(
                        "step {step_num}: expected card_coverage={exp_cc:?}, got {:?}",
                        snap.invariants.card_coverage_status
                    ));
                }
            }
        }
        if let Some(mdc_val) = sa.get("missing_dirty_cards") {
            if *mdc_val != JsonValue::Null {
                let exp_mdc: Vec<u16> = decode_u32_vec(mdc_val, "missing_dirty_cards")
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(|x| x as u16)
                    .collect();
                if snap.invariants.missing_dirty_cards != exp_mdc {
                    return Err(format!(
                        "step {step_num}: expected missing_dirty_cards={exp_mdc:?}, got {:?}",
                        snap.invariants.missing_dirty_cards
                    ));
                }
            }
        }
        if let Some(def_val) = sa.get("minor_scavenge_deferred") {
            if *def_val != JsonValue::Null {
                let exp_def = def_val.as_bool().map_err(|e| e.to_string())?;
                if snap.minor_scavenge_deferred != exp_def {
                    return Err(format!(
                        "step {step_num}: expected minor_scavenge_deferred={exp_def}, got {}",
                        snap.minor_scavenge_deferred
                    ));
                }
            }
        }
        if let Some(nep_val) = sa.get("nepotism_alloc_seqs") {
            if *nep_val != JsonValue::Null {
                let exp_nep =
                    decode_u32_vec(nep_val, "nepotism_alloc_seqs").map_err(|e| e.to_string())?;
                if snap.nepotism_seqs != exp_nep {
                    return Err(format!(
                        "step {step_num}: expected nepotism_alloc_seqs={exp_nep:?}, got {:?}",
                        snap.nepotism_seqs
                    ));
                }
            }
        }
        if *cf_val == JsonValue::Null {
            if !snap.newly_classified_faults.is_empty() {
                return Err(format!(
                    "step {step_num}: expected no new classified fault, got {:?}",
                    snap.newly_classified_faults
                ));
            }
        } else {
            let cf_obj = cf_val.as_object().map_err(|e| e.to_string())?;
            let kind = req_field(cf_obj, "kind")
                .map_err(|e| e.to_string())?
                .as_str()
                .map_err(|e| e.to_string())?;
            match kind {
                "SweptLiveObject" => {
                    check_allowed_fields(cf_obj, &["kind", "target", "alloc_seq"])
                        .map_err(|e| e.to_string())?;
                    let target = decode_obj_ref_json(
                        req_field(cf_obj, "target").map_err(|e| e.to_string())?,
                        tape.total_slots,
                    )
                    .map_err(|e| e.to_string())?;
                    let seq = req_u32(cf_obj, "alloc_seq").map_err(|e| e.to_string())?;
                    match snap.newly_classified_faults.as_slice() {
                        [ClassifiedFault::SweptLiveObject {
                            target: act_t,
                            alloc_seq: act_seq,
                            ..
                        }] if *act_t == target && *act_seq == seq => {}
                        _ => {
                            return Err(format!(
                                "step {step_num}: expected SweptLiveObject({target:?}, seq={seq}), got {:?}",
                                snap.newly_classified_faults
                            ));
                        }
                    }
                }
                "StaleUnforwardedRef" => {
                    check_allowed_fields(
                        cf_obj,
                        &["kind", "src", "old_target", "promoted_to", "alloc_seq"],
                    )
                    .map_err(|e| e.to_string())?;
                    let exp_src = decode_edge_src_json(
                        req_field(cf_obj, "src").map_err(|e| e.to_string())?,
                        tape.total_slots,
                    )
                    .map_err(|e| e.to_string())?;
                    let exp_old = decode_obj_ref_json(
                        req_field(cf_obj, "old_target").map_err(|e| e.to_string())?,
                        tape.total_slots,
                    )
                    .map_err(|e| e.to_string())?;
                    let exp_prom = decode_obj_ref_json(
                        req_field(cf_obj, "promoted_to").map_err(|e| e.to_string())?,
                        tape.total_slots,
                    )
                    .map_err(|e| e.to_string())?;
                    let exp_seq = req_u32(cf_obj, "alloc_seq").map_err(|e| e.to_string())?;
                    match snap.newly_classified_faults.as_slice() {
                        [ClassifiedFault::StaleUnforwardedRef {
                            bad_edge_src,
                            old_target,
                            promoted_to,
                            alloc_seq,
                            ..
                        }] if *bad_edge_src == exp_src
                            && *old_target == exp_old
                            && *promoted_to == exp_prom
                            && *alloc_seq == exp_seq => {}
                        _ => {
                            return Err(format!(
                                "step {step_num}: expected StaleUnforwardedRef({exp_src:?}, old={exp_old:?}, promoted={exp_prom:?}, seq={exp_seq}), got {:?}",
                                snap.newly_classified_faults
                            ));
                        }
                    }
                }
                other => return Err(format!("unknown classified_fault kind `{other}`")),
            }
        }
    }

    Ok(PolicyRunComparison {
        fixture_id: fixture_id.to_string(),
        run_index,
        policy,
        run_mode: run_mode.to_string(),
        extra_quiescent_cycles: extra_q,
        expected_steps,
        measured_steps: exec.total_steps(),
        expected_safety_faults: exp_safety,
        measured_safety_faults: exec.detected_safety_faults.len(),
        expected_precision_faults: exp_prec,
        measured_precision_faults: exec.precision_faults.len(),
        expected_digest_hex,
        measured_digest_hex: actual_digest,
    })
}

fn verify_counterfactual_expectation(
    tape: &ScheduleTape,
    fixture_native_policy: CollectorPolicy,
    cf_obj: &BTreeMap<String, JsonValue>,
) -> Result<(), String> {
    check_allowed_fields(
        cf_obj,
        &[
            "primary_policy",
            "alt_policy",
            "expected_object_deltas",
            "expected_first_divergence",
            "verify_resimulate_digest_parity",
        ],
    )
    .map_err(|e| e.to_string())?;

    let primary_policy =
        decode_policy_json(req_field(cf_obj, "primary_policy").map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let alt_policy =
        decode_policy_json(req_field(cf_obj, "alt_policy").map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;

    let prim_tape = if primary_policy == fixture_native_policy {
        tape.clone()
    } else {
        let (prim_adapted, _) =
            resimulate_for_policy(tape, Some(fixture_native_policy), primary_policy, true)?;
        let mut adapted_tape = tape.clone();
        adapted_tape.actor_slots = prim_adapted.executed_actor_slots;
        adapted_tape
    };

    let diff = compare_counterfactual(&prim_tape, primary_policy, alt_policy)?;

    let exp_deltas_arr = req_field(cf_obj, "expected_object_deltas")
        .map_err(|e| e.to_string())?
        .as_array()
        .map_err(|e| e.to_string())?;
    if diff.object_deltas.len() != exp_deltas_arr.len() {
        return Err(format!(
            "counterfactual {:?} -> {:?}: expected {} object_deltas, got {:?}",
            primary_policy,
            alt_policy,
            exp_deltas_arr.len(),
            diff.object_deltas
        ));
    }
    for (actual, exp_val) in diff.object_deltas.iter().zip(exp_deltas_arr.iter()) {
        let eo = exp_val.as_object().map_err(|e| e.to_string())?;
        check_allowed_fields(
            eo,
            &["alloc_seq", "outcome", "cause_kind", "fiber", "op_idx"],
        )
        .map_err(|e| e.to_string())?;
        let exp_seq = req_u32(eo, "alloc_seq").map_err(|e| e.to_string())?;
        let exp_outcome = match req_field(eo, "outcome")
            .map_err(|e| e.to_string())?
            .as_str()
            .map_err(|e| e.to_string())?
        {
            "SavedInAlt" => DeltaOutcome::SavedInAlt,
            "LostInAlt" => DeltaOutcome::LostInAlt,
            other => return Err(format!("unknown DeltaOutcome `{other}`")),
        };
        let exp_cause_kind = req_field(eo, "cause_kind")
            .map_err(|e| e.to_string())?
            .as_str()
            .map_err(|e| e.to_string())?;
        let exp_fiber = req_u8(eo, "fiber").map_err(|e| e.to_string())?;
        let exp_op_idx = req_u32(eo, "op_idx").map_err(|e| e.to_string())?;

        if actual.alloc_seq != exp_seq || actual.outcome != exp_outcome {
            return Err(format!(
                "object delta mismatch: expected (seq={exp_seq}, {exp_outcome:?}), got {actual:?}"
            ));
        }
        match (exp_cause_kind, actual.shade_cause) {
            ("DijkstraHalf", Some(ShadeCause::DijkstraHalf { fiber, op_idx, .. }))
                if fiber == exp_fiber && op_idx == exp_op_idx => {}
            ("YuasaHalf", Some(ShadeCause::YuasaHalf { fiber, op_idx, .. }))
                if fiber == exp_fiber && op_idx == exp_op_idx => {}
            ("RootScan", Some(ShadeCause::RootScan { .. })) => {}
            _ => {
                return Err(format!(
                    "expected shade cause {exp_cause_kind} at (M{exp_fiber}, op {exp_op_idx}), got {:?}",
                    actual.shade_cause
                ));
            }
        }
    }

    let div_val = req_field(cf_obj, "expected_first_divergence").map_err(|e| e.to_string())?;
    let exp_div = if *div_val == JsonValue::Null {
        None
    } else {
        let do_map = div_val.as_object().map_err(|e| e.to_string())?;
        check_allowed_fields(do_map, &["kind", "fiber", "op_idx"]).map_err(|e| e.to_string())?;
        let kind = req_field(do_map, "kind")
            .map_err(|e| e.to_string())?
            .as_str()
            .map_err(|e| e.to_string())?;
        let fiber = req_u8(do_map, "fiber").map_err(|e| e.to_string())?;
        let op_idx = req_u32(do_map, "op_idx").map_err(|e| e.to_string())?;
        Some(match kind {
            "MutatorFaultHalt" => FirstDivergence::MutatorFaultHalt { fiber, op_idx },
            "OutOfMemoryHalt" => FirstDivergence::OutOfMemoryHalt { fiber, op_idx },
            "ParkStateMismatch" => FirstDivergence::ParkStateMismatch { fiber, op_idx },
            other => return Err(format!("unknown FirstDivergence kind `{other}`")),
        })
    };
    if diff.first_divergence != exp_div {
        return Err(format!(
            "counterfactual {:?} -> {:?}: expected first_divergence={exp_div:?}, got {:?}",
            primary_policy, alt_policy, diff.first_divergence
        ));
    }

    let check_parity = req_field(cf_obj, "verify_resimulate_digest_parity")
        .map_err(|e| e.to_string())?
        .as_bool()
        .map_err(|e| e.to_string())?;
    if check_parity {
        let mut session =
            SimSession::from_tape_with_budget(prim_tape, primary_policy, false, MAX_HISTORY_BYTES)
                .map_err(|e| e.to_string())?;
        let switched_digest = session
            .change_policy_and_resimulate(alt_policy)
            .map_err(|e| e.to_string())?
            .state_digest_hex
            .clone();
        let fresh_run = run_raw_tape(&diff.adapted_alt_tape, alt_policy, 0)?;
        if switched_digest != fresh_run.final_digest_hex()
            || switched_digest != diff.alt_final_digest_hex
        {
            return Err(format!(
                "changePolicyAndResimulate digest {switched_digest} != fresh digest {}",
                fresh_run.final_digest_hex()
            ));
        }
    }

    Ok(())
}

struct ParsedFixtureOutcome {
    fixture_id: String,
    preset_id: String,
    policy_runs_checked: usize,
    counterfactuals_checked: usize,
    unsound_policies: BTreeSet<CollectorPolicy>,
    expected_primary_digest_hex: Option<String>,
    measured_primary_digest_hex: String,
    run_comparisons: Vec<PolicyRunComparison>,
}

fn verify_fixture_json_inner(
    raw_json: &str,
    require_digest: bool,
    bypass_barriers_test_only: bool,
) -> Result<ParsedFixtureOutcome, SimError> {
    let val = parse_strict_json(raw_json)?;
    let root = val.as_object()?;
    check_allowed_fields(
        root,
        &[
            "schema_version",
            "fixture_id",
            "preset_id",
            "description",
            "arena",
            "fiber_programs",
            "actor_slots",
            "primary_run",
            "policy_matrix_checks",
            "counterfactual_checks",
            "bounds_suite_cases",
            "sub_runs",
        ],
    )?;
    let ver = req_u8(root, "schema_version")?;
    if ver != 1 {
        return Err(SimError::InvalidReplaySchema(format!(
            "unsupported schema_version {ver}"
        )));
    }
    let fixture_id = req_field(root, "fixture_id")?.as_str()?.to_string();
    if fixture_id.trim().is_empty() {
        return Err(SimError::InvalidReplaySchema(
            "fixture_id must be non-empty".into(),
        ));
    }
    let preset_id = req_field(root, "preset_id")?.as_str()?.to_string();
    let _desc = req_field(root, "description")?.as_str()?;

    let tape = decode_schedule_components(
        req_field(root, "arena")?,
        req_field(root, "fiber_programs")?,
        req_field(root, "actor_slots")?,
    )?;

    let primary_obj = req_field(root, "primary_run")?.as_object()?;
    let primary_policy = decode_policy_json(req_field(primary_obj, "policy")?)?;
    let expected_primary_digest_hex = match req_field(primary_obj, "expected_final_digest_hex")? {
        JsonValue::Null => None,
        other => Some(other.as_str()?.to_string()),
    };

    let mut unsound_policies = BTreeSet::new();
    let mut run_comparisons = Vec::new();
    let p_cmp = verify_run_expectations(
        &fixture_id,
        0,
        &tape,
        primary_policy,
        primary_obj,
        require_digest,
        bypass_barriers_test_only,
    )
    .map_err(SimError::Execution)?;
    let measured_primary_digest_hex = p_cmp.measured_digest_hex.clone();
    if tape.generational.is_none() && p_cmp.measured_safety_faults > 0 {
        unsound_policies.insert(p_cmp.policy);
    }
    run_comparisons.push(p_cmp);

    let pm_arr = req_field(root, "policy_matrix_checks")?.as_array()?;
    for (idx, pm_val) in pm_arr.iter().enumerate() {
        let pm_obj = pm_val.as_object()?;
        let cmp = verify_run_expectations(
            &fixture_id,
            idx + 1,
            &tape,
            primary_policy,
            pm_obj,
            require_digest,
            bypass_barriers_test_only,
        )
        .map_err(SimError::Execution)?;
        if tape.generational.is_none() && cmp.measured_safety_faults > 0 {
            unsound_policies.insert(cmp.policy);
        }
        run_comparisons.push(cmp);
    }

    let cf_arr = req_field(root, "counterfactual_checks")?.as_array()?;
    for cf_val in cf_arr {
        let cf_obj = cf_val.as_object()?;
        verify_counterfactual_expectation(&tape, primary_policy, cf_obj)
            .map_err(SimError::Execution)?;
    }

    if let Some(bs_val) = root.get("bounds_suite_cases") {
        for item in bs_val.as_array()? {
            let b_obj = item.as_object()?;
            check_allowed_fields(b_obj, &["case", "expected_error_kind"])?;
            let case_name = req_field(b_obj, "case")?.as_str()?;
            let exp_err_kind = req_field(b_obj, "expected_error_kind")?.as_str()?;
            let case = BoundsCaseKind::parse_name(case_name).ok_or_else(|| {
                SimError::InvalidReplaySchema(format!("unknown bounds case `{case_name}`"))
            })?;
            let actual_err = verify_bounds_suite_case(case).err().ok_or_else(|| {
                SimError::Execution(format!("bounds case `{case_name}` unexpectedly succeeded"))
            })?;
            let actual_kind = match actual_err {
                SimError::BoundsExceeded(_) => "BoundsExceeded",
                SimError::HistoryByteBudgetExceeded { .. } => "HistoryByteBudgetExceeded",
                SimError::InvalidReplaySchema(_) => "InvalidReplaySchema",
                SimError::Execution(_) => "Execution",
            };
            if actual_kind != exp_err_kind {
                return Err(SimError::Execution(format!(
                    "bounds case `{case_name}`: expected {exp_err_kind}, got {actual_kind}"
                )));
            }
        }
    }

    if let Some(sub_val) = root.get("sub_runs") {
        for (s_idx, item) in sub_val.as_array()?.iter().enumerate() {
            let s_obj = item.as_object()?;
            check_allowed_fields(
                s_obj,
                &["arena", "fiber_programs", "actor_slots", "run_expectation"],
            )?;
            let sub_tape = decode_schedule_components(
                req_field(s_obj, "arena")?,
                req_field(s_obj, "fiber_programs")?,
                req_field(s_obj, "actor_slots")?,
            )?;
            let sub_run_obj = req_field(s_obj, "run_expectation")?.as_object()?;
            let sub_pol = decode_policy_json(req_field(sub_run_obj, "policy")?)?;
            let sub_cmp = verify_run_expectations(
                &fixture_id,
                100 + s_idx,
                &sub_tape,
                sub_pol,
                sub_run_obj,
                require_digest,
                bypass_barriers_test_only,
            )
            .map_err(SimError::Execution)?;
            run_comparisons.push(sub_cmp);
        }
    }

    Ok(ParsedFixtureOutcome {
        fixture_id,
        preset_id,
        policy_runs_checked: run_comparisons.len(),
        counterfactuals_checked: cf_arr.len(),
        unsound_policies,
        expected_primary_digest_hex,
        measured_primary_digest_hex,
        run_comparisons,
    })
}

/// Parses and verifies one deterministic JSON fixture payload in generic mode
/// (permits `expected_final_digest_hex: null` for partial/custom traces).
pub fn verify_fixture_json(raw_json: &str) -> Result<String, SimError> {
    verify_fixture_json_inner(raw_json, false, false).map(|o| o.fixture_id)
}

/// Parses and verifies one deterministic JSON fixture payload in official mode
/// (requires non-null valid 64-hex `expected_final_digest_hex` on every run).
pub fn verify_fixture_json_official(raw_json: &str) -> Result<String, SimError> {
    verify_fixture_json_inner(raw_json, true, false).map(|o| o.fixture_id)
}

fn verify_corpus_dir_internal(
    fixtures_dir: &Path,
    mode: CorpusVerificationMode,
    required_ids: &[&str],
    bypass_barriers_test_only: bool,
) -> Result<CorpusVerificationSummary, SimError> {
    let mut entries: Vec<_> = fs::read_dir(fixtures_dir)
        .map_err(|e| SimError::Execution(format!("read_dir failed: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SimError::Execution(format!("dir entry failed: {e}")))?;
    entries.sort_by_key(|e| e.file_name());

    let require_digest = mode == CorpusVerificationMode::Official;
    let mut results = Vec::new();
    let mut run_comparisons = Vec::new();
    let mut passed_count = 0usize;
    let mut policy_runs_verified = 0usize;
    let mut counterfactual_checks_verified = 0usize;
    let mut all_unsound_cells: BTreeSet<CollectorPolicy> = BTreeSet::new();
    let mut seen_ids: BTreeMap<String, String> = BTreeMap::new();

    for entry in entries {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| SimError::Execution(format!("stat failed on {file_name}: {e}")))?;
        if !meta.file_type().is_file() {
            results.push(FixtureCheckResult {
                fixture_id: file_name.clone(),
                preset_id: None,
                file_name,
                passed: false,
                policy_runs_checked: 0,
                counterfactuals_checked: 0,
                expected_primary_digest_hex: None,
                measured_primary_digest_hex: None,
                failure_reason: Some("fixture entry must be a regular non-symlink file".into()),
            });
            continue;
        }
        if meta.len() > crate::json::MAX_JSON_BYTES as u64 {
            results.push(FixtureCheckResult {
                fixture_id: file_name.clone(),
                preset_id: None,
                file_name,
                passed: false,
                policy_runs_checked: 0,
                counterfactuals_checked: 0,
                expected_primary_digest_hex: None,
                measured_primary_digest_hex: None,
                failure_reason: Some(format!(
                    "fixture size {} exceeds {}-byte cap",
                    meta.len(),
                    crate::json::MAX_JSON_BYTES
                )),
            });
            continue;
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| SimError::Execution(format!("failed reading {file_name}: {e}")))?;
        match verify_fixture_json_inner(&raw, require_digest, bypass_barriers_test_only) {
            Ok(outcome) => {
                if mode == CorpusVerificationMode::Official {
                    if let Some(prev_file) =
                        seen_ids.insert(outcome.fixture_id.clone(), file_name.clone())
                    {
                        results.push(FixtureCheckResult {
                            fixture_id: outcome.fixture_id.clone(),
                            preset_id: Some(outcome.preset_id),
                            file_name,
                            passed: false,
                            policy_runs_checked: outcome.policy_runs_checked,
                            counterfactuals_checked: outcome.counterfactuals_checked,
                            expected_primary_digest_hex: outcome.expected_primary_digest_hex,
                            measured_primary_digest_hex: Some(outcome.measured_primary_digest_hex),
                            failure_reason: Some(format!(
                                "duplicate fixture_id `{}` (already defined in `{prev_file}`)",
                                outcome.fixture_id
                            )),
                        });
                        continue;
                    }
                } else {
                    seen_ids
                        .entry(outcome.fixture_id.clone())
                        .or_insert_with(|| file_name.clone());
                }
                passed_count += 1;
                policy_runs_verified += outcome.policy_runs_checked;
                counterfactual_checks_verified += outcome.counterfactuals_checked;
                all_unsound_cells.extend(outcome.unsound_policies);
                run_comparisons.extend(outcome.run_comparisons);
                results.push(FixtureCheckResult {
                    fixture_id: outcome.fixture_id,
                    preset_id: Some(outcome.preset_id),
                    file_name,
                    passed: true,
                    policy_runs_checked: outcome.policy_runs_checked,
                    counterfactuals_checked: outcome.counterfactuals_checked,
                    expected_primary_digest_hex: outcome.expected_primary_digest_hex,
                    measured_primary_digest_hex: Some(outcome.measured_primary_digest_hex),
                    failure_reason: None,
                });
            }
            Err(err) => {
                results.push(FixtureCheckResult {
                    fixture_id: file_name.clone(),
                    preset_id: None,
                    file_name,
                    passed: false,
                    policy_runs_checked: 0,
                    counterfactuals_checked: 0,
                    expected_primary_digest_hex: None,
                    measured_primary_digest_hex: None,
                    failure_reason: Some(err.to_string()),
                });
            }
        }
    }

    if mode == CorpusVerificationMode::Official {
        for &req_id in required_ids {
            if !seen_ids.contains_key(req_id) {
                results.push(FixtureCheckResult {
                    fixture_id: req_id.to_string(),
                    preset_id: None,
                    file_name: "<missing>".to_string(),
                    passed: false,
                    policy_runs_checked: 0,
                    counterfactuals_checked: 0,
                    expected_primary_digest_hex: None,
                    measured_primary_digest_hex: None,
                    failure_reason: Some(format!(
                        "missing required official fixture_id `{req_id}`"
                    )),
                });
            }
        }
    }

    Ok(CorpusVerificationSummary {
        mode,
        total_count: results.len(),
        passed_count,
        policy_runs_verified,
        counterfactual_checks_verified,
        distinct_unsound_cells_verified: all_unsound_cells.len(),
        results,
        run_comparisons,
    })
}

/// Generic corpus reader: verifies every `.json` file inside `fixtures_dir` in deterministic
/// filename order, permitting partial subsets and `null` expected digests.
pub fn verify_corpus_dir(fixtures_dir: &Path) -> Result<CorpusVerificationSummary, SimError> {
    verify_corpus_dir_internal(fixtures_dir, CorpusVerificationMode::Generic, &[], false)
}

/// Official corpus verifier: enforces all required official fixture IDs, rejects duplicate IDs,
/// requires non-null 64-hex expected digests on every run, and fails closed on any corruption.
pub fn verify_official_corpus_dir(
    fixtures_dir: &Path,
) -> Result<CorpusVerificationSummary, SimError> {
    verify_corpus_dir_internal(
        fixtures_dir,
        CorpusVerificationMode::Official,
        OFFICIAL_CORPUS_FIXTURE_IDS,
        false,
    )
}

pub fn verify_official_corpus_dir_with_required(
    fixtures_dir: &Path,
    required_ids: &[&str],
) -> Result<CorpusVerificationSummary, SimError> {
    verify_corpus_dir_internal(
        fixtures_dir,
        CorpusVerificationMode::Official,
        required_ids,
        false,
    )
}

#[cfg(any(test, feature = "fault_inject_test_only"))]
pub fn verify_official_corpus_dir_with_barrier_bypass_test_only(
    fixtures_dir: &Path,
    bypass_barriers: bool,
) -> Result<CorpusVerificationSummary, SimError> {
    verify_corpus_dir_internal(
        fixtures_dir,
        CorpusVerificationMode::Official,
        OFFICIAL_CORPUS_FIXTURE_IDS,
        bypass_barriers,
    )
}

fn encode_edge_src_json(src: EdgeSrc) -> JsonValue {
    let mut m = BTreeMap::new();
    match src {
        EdgeSrc::Global(idx) => {
            m.insert("kind".into(), JsonValue::Str("Global".into()));
            m.insert("index".into(), JsonValue::Int(i64::from(idx)));
        }
        EdgeSrc::FiberReg { fiber, reg } => {
            m.insert("kind".into(), JsonValue::Str("FiberReg".into()));
            m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
            m.insert("reg".into(), JsonValue::Int(i64::from(reg)));
        }
        EdgeSrc::HeapField { obj, field } => {
            m.insert("kind".into(), JsonValue::Str("HeapField".into()));
            m.insert("obj".into(), encode_obj_ref_json(obj));
            m.insert("field".into(), JsonValue::Int(i64::from(field)));
        }
    }
    JsonValue::Object(m)
}

pub fn format_run_report_detailed_json(
    report: &RunReport,
    include_steps: bool,
    counterfactual: Option<&CounterfactualDiff>,
) -> String {
    let mut root = BTreeMap::new();
    root.insert("policy".into(), encode_policy_json(report.policy));
    root.insert(
        "total_steps".into(),
        JsonValue::Int(i64::from(report.total_steps)),
    );
    root.insert(
        "safety_fault_count".into(),
        JsonValue::Int(report.detected_safety_faults.len() as i64),
    );
    root.insert(
        "precision_fault_count".into(),
        JsonValue::Int(report.precision_faults.len() as i64),
    );
    root.insert(
        "final_digest_hex".into(),
        JsonValue::Str(report.final_digest_hex.clone()),
    );
    root.insert(
        "history_bytes_used".into(),
        JsonValue::Int(report.history_bytes_used as i64),
    );
    if let Some(last) = report.steps.last() {
        let mut c = BTreeMap::new();
        c.insert(
            "stw_collector_ops".into(),
            JsonValue::Int(i64::from(last.counters.stw_collector_ops)),
        );
        c.insert(
            "stw_collector_ops_per_cycle".into(),
            JsonValue::Int(i64::from(last.counters.last_completed_cycle_stw_ops)),
        );
        c.insert(
            "max_contiguous_stw_ops".into(),
            JsonValue::Int(i64::from(last.counters.max_contiguous_stw_ops)),
        );
        c.insert(
            "mark_term_aborts".into(),
            JsonValue::Int(i64::from(last.counters.mark_term_aborts)),
        );
        c.insert(
            "collector_concurrent_ops".into(),
            JsonValue::Int(i64::from(last.counters.collector_concurrent_ops)),
        );
        c.insert(
            "collector_mark_pops".into(),
            JsonValue::Int(i64::from(last.counters.collector_mark_pops)),
        );
        c.insert(
            "mutator_heap_global_stores".into(),
            JsonValue::Int(i64::from(last.counters.mutator_heap_global_stores)),
        );
        c.insert(
            "tricolor_barrier_checks".into(),
            JsonValue::Int(i64::from(last.counters.tricolor_barrier_checks)),
        );
        c.insert(
            "tricolor_barrier_shades".into(),
            JsonValue::Int(i64::from(last.counters.tricolor_barrier_shades)),
        );
        c.insert(
            "poll_safepoint_ops".into(),
            JsonValue::Int(i64::from(last.counters.poll_safepoint_ops)),
        );
        c.insert(
            "ttsp_last_fiber_mutator_ops".into(),
            JsonValue::Int(i64::from(last.counters.ttsp_last_fiber_mutator_ops)),
        );
        c.insert(
            "max_ttsp_mutator_ops".into(),
            JsonValue::Int(i64::from(last.counters.max_ttsp_mutator_ops)),
        );
        c.insert(
            "mutator_oldgen_field_stores".into(),
            JsonValue::Int(i64::from(last.counters.mutator_oldgen_field_stores)),
        );
        c.insert(
            "card_barrier_writes".into(),
            JsonValue::Int(i64::from(last.counters.card_barrier_writes)),
        );
        c.insert(
            "cards_dirtied_transitions".into(),
            JsonValue::Int(i64::from(last.counters.cards_dirtied_transitions)),
        );
        c.insert(
            "minor_scavenges".into(),
            JsonValue::Int(i64::from(last.counters.minor_scavenges)),
        );
        c.insert(
            "total_promoted_objects".into(),
            JsonValue::Int(i64::from(last.counters.total_promoted_objects)),
        );
        c.insert(
            "old_slots_scanned_in_dirty_cards".into(),
            JsonValue::Int(i64::from(last.counters.old_slots_scanned_in_dirty_cards)),
        );
        c.insert(
            "dirty_card_slots_with_young_ref".into(),
            JsonValue::Int(i64::from(last.counters.dirty_card_slots_with_young_ref)),
        );
        c.insert(
            "total_old_gen_slots".into(),
            JsonValue::Int(i64::from(last.counters.total_old_gen_slots)),
        );
        root.insert("modeled_vm_cost".into(), JsonValue::Object(c));
    }
    if include_steps {
        let steps_arr: Vec<JsonValue> = report
            .steps
            .iter()
            .map(|s| {
                let mut sm = BTreeMap::new();
                sm.insert("step".into(), JsonValue::Int(i64::from(s.step_index)));
                sm.insert(
                    "op".into(),
                    JsonValue::Str(s.executed_op.short_tag().into()),
                );
                if let crate::vm::ExecutedOp::Mutator { fiber, op_idx, .. } = s.executed_op {
                    sm.insert("mutator_fiber".into(), JsonValue::Int(i64::from(fiber)));
                    sm.insert("mutator_op_idx".into(), JsonValue::Int(i64::from(op_idx)));
                }
                sm.insert(
                    "strong".into(),
                    JsonValue::Str(s.invariants.strong_status.as_str().into()),
                );
                let sb: Vec<JsonValue> = s
                    .invariants
                    .strong_breach_edges
                    .iter()
                    .map(|e| {
                        let mut em = BTreeMap::new();
                        em.insert("src".into(), encode_edge_src_json(e.src));
                        em.insert("target".into(), encode_obj_ref_json(e.target));
                        JsonValue::Object(em)
                    })
                    .collect();
                sm.insert("strong_breach_edges".into(), JsonValue::Array(sb));
                sm.insert(
                    "weak".into(),
                    JsonValue::Str(s.invariants.weak_status.as_str().into()),
                );
                let wb: Vec<JsonValue> = s
                    .invariants
                    .fatal_unguarded_edges
                    .iter()
                    .map(|e| {
                        let mut em = BTreeMap::new();
                        em.insert("src".into(), encode_edge_src_json(e.src));
                        em.insert("target".into(), encode_obj_ref_json(e.target));
                        JsonValue::Object(em)
                    })
                    .collect();
                sm.insert("fatal_unguarded_edges".into(), JsonValue::Array(wb));
                sm.insert("oracle_safe".into(), JsonValue::Bool(s.oracle.is_safe()));
                let live_arr: Vec<JsonValue> = s
                    .oracle
                    .live_valid
                    .iter()
                    .copied()
                    .map(encode_obj_ref_json)
                    .collect();
                sm.insert("live_valid".into(), JsonValue::Array(live_arr));
                let bad_arr: Vec<JsonValue> = s
                    .oracle
                    .bad_reachable_refs
                    .iter()
                    .map(|b| {
                        let mut bm = BTreeMap::new();
                        bm.insert("src".into(), encode_edge_src_json(b.bad_edge_src));
                        bm.insert("target".into(), encode_obj_ref_json(b.target));
                        JsonValue::Object(bm)
                    })
                    .collect();
                sm.insert("bad_reachable_refs".into(), JsonValue::Array(bad_arr));
                sm.insert(
                    "pre_sweep_live_hit".into(),
                    s.pre_sweep_live_hit
                        .map_or(JsonValue::Null, encode_obj_ref_json),
                );
                let cf_arr: Vec<JsonValue> = s
                    .newly_classified_faults
                    .iter()
                    .map(|cf| {
                        let mut cm = BTreeMap::new();
                        match cf {
                            ClassifiedFault::SweptLiveObject {
                                target,
                                alloc_seq,
                                freed_at_step,
                                bad_edge_src,
                                ..
                            } => {
                                cm.insert("kind".into(), JsonValue::Str("SweptLiveObject".into()));
                                cm.insert("target".into(), encode_obj_ref_json(*target));
                                cm.insert(
                                    "alloc_seq".into(),
                                    JsonValue::Int(i64::from(*alloc_seq)),
                                );
                                cm.insert(
                                    "freed_at_step".into(),
                                    JsonValue::Int(i64::from(*freed_at_step)),
                                );
                                cm.insert("src".into(), encode_edge_src_json(*bad_edge_src));
                            }
                            ClassifiedFault::StaleUnforwardedRef {
                                bad_edge_src,
                                old_target,
                                promoted_to,
                                alloc_seq,
                                ..
                            } => {
                                cm.insert(
                                    "kind".into(),
                                    JsonValue::Str("StaleUnforwardedRef".into()),
                                );
                                cm.insert("src".into(), encode_edge_src_json(*bad_edge_src));
                                cm.insert("old_target".into(), encode_obj_ref_json(*old_target));
                                cm.insert("promoted_to".into(), encode_obj_ref_json(*promoted_to));
                                cm.insert(
                                    "alloc_seq".into(),
                                    JsonValue::Int(i64::from(*alloc_seq)),
                                );
                            }
                            ClassifiedFault::UntrackedInvalidReference {
                                bad_edge_src,
                                target,
                                ..
                            } => {
                                cm.insert(
                                    "kind".into(),
                                    JsonValue::Str("UntrackedInvalidReference".into()),
                                );
                                cm.insert("src".into(), encode_edge_src_json(*bad_edge_src));
                                cm.insert("target".into(), encode_obj_ref_json(*target));
                            }
                        }
                        JsonValue::Object(cm)
                    })
                    .collect();
                sm.insert("classified_faults".into(), JsonValue::Array(cf_arr));
                let vf_val = match s.fiber_fault {
                    None => JsonValue::Null,
                    Some(VmFault::UseAfterFree(r)) => {
                        let mut vm_m = BTreeMap::new();
                        vm_m.insert("kind".into(), JsonValue::Str("UseAfterFree".into()));
                        vm_m.insert("target".into(), encode_obj_ref_json(r));
                        JsonValue::Object(vm_m)
                    }
                    Some(VmFault::OutOfMemory) => {
                        let mut vm_m = BTreeMap::new();
                        vm_m.insert("kind".into(), JsonValue::Str("OutOfMemory".into()));
                        JsonValue::Object(vm_m)
                    }
                    Some(VmFault::OldGenPromotionExhausted { needed, available }) => {
                        let mut vm_m = BTreeMap::new();
                        vm_m.insert(
                            "kind".into(),
                            JsonValue::Str("OldGenPromotionExhausted".into()),
                        );
                        vm_m.insert("needed".into(), JsonValue::Int(i64::from(needed)));
                        vm_m.insert("available".into(), JsonValue::Int(i64::from(available)));
                        JsonValue::Object(vm_m)
                    }
                    Some(VmFault::InvalidRegisterRef { fiber, reg }) => {
                        let mut vm_m = BTreeMap::new();
                        vm_m.insert("kind".into(), JsonValue::Str("InvalidRegisterRef".into()));
                        vm_m.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
                        vm_m.insert("reg".into(), JsonValue::Int(i64::from(reg)));
                        JsonValue::Object(vm_m)
                    }
                };
                sm.insert("fiber_fault".into(), vf_val);
                sm.insert(
                    "state_digest_hex".into(),
                    JsonValue::Str(s.state_digest_hex.clone()),
                );
                JsonValue::Object(sm)
            })
            .collect();
        root.insert("steps".into(), JsonValue::Array(steps_arr));
    }
    if let Some(diff) = counterfactual {
        let mut dm = BTreeMap::new();
        dm.insert(
            "primary_policy".into(),
            encode_policy_json(diff.primary_policy),
        );
        dm.insert("alt_policy".into(), encode_policy_json(diff.alt_policy));
        dm.insert(
            "alt_final_digest_hex".into(),
            JsonValue::Str(diff.alt_final_digest_hex.clone()),
        );
        dm.insert(
            "alt_safety_fault_count".into(),
            JsonValue::Int(diff.alt_safety_fault_count as i64),
        );
        let deltas: Vec<JsonValue> = diff
            .object_deltas
            .iter()
            .map(|od| {
                let mut om = BTreeMap::new();
                om.insert("alloc_seq".into(), JsonValue::Int(i64::from(od.alloc_seq)));
                om.insert(
                    "outcome".into(),
                    JsonValue::Str(
                        match od.outcome {
                            DeltaOutcome::SavedInAlt => "SavedInAlt",
                            DeltaOutcome::LostInAlt => "LostInAlt",
                        }
                        .into(),
                    ),
                );
                if let Some(cause) = od.shade_cause {
                    match cause {
                        ShadeCause::DijkstraHalf {
                            fiber,
                            op_idx,
                            step,
                        } => {
                            om.insert("cause".into(), JsonValue::Str("DijkstraHalf".into()));
                            om.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
                            om.insert("op_idx".into(), JsonValue::Int(i64::from(op_idx)));
                            om.insert("step".into(), JsonValue::Int(i64::from(step)));
                        }
                        ShadeCause::YuasaHalf {
                            fiber,
                            op_idx,
                            step,
                        } => {
                            om.insert("cause".into(), JsonValue::Str("YuasaHalf".into()));
                            om.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
                            om.insert("op_idx".into(), JsonValue::Int(i64::from(op_idx)));
                            om.insert("step".into(), JsonValue::Int(i64::from(step)));
                        }
                        ShadeCause::RootScan { step } => {
                            om.insert("cause".into(), JsonValue::Str("RootScan".into()));
                            om.insert("step".into(), JsonValue::Int(i64::from(step)));
                        }
                        ShadeCause::GraphTraverse {
                            parent_alloc_seq,
                            step,
                        } => {
                            om.insert("cause".into(), JsonValue::Str("GraphTraverse".into()));
                            om.insert(
                                "parent_alloc_seq".into(),
                                JsonValue::Int(i64::from(parent_alloc_seq)),
                            );
                            om.insert("step".into(), JsonValue::Int(i64::from(step)));
                        }
                    }
                }
                JsonValue::Object(om)
            })
            .collect();
        dm.insert("object_deltas".into(), JsonValue::Array(deltas));
        let div_json = match diff.first_divergence {
            None => JsonValue::Null,
            Some(FirstDivergence::MutatorFaultHalt { fiber, op_idx }) => {
                let mut fm = BTreeMap::new();
                fm.insert("kind".into(), JsonValue::Str("MutatorFaultHalt".into()));
                fm.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
                fm.insert("op_idx".into(), JsonValue::Int(i64::from(op_idx)));
                JsonValue::Object(fm)
            }
            Some(FirstDivergence::OutOfMemoryHalt { fiber, op_idx }) => {
                let mut fm = BTreeMap::new();
                fm.insert("kind".into(), JsonValue::Str("OutOfMemoryHalt".into()));
                fm.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
                fm.insert("op_idx".into(), JsonValue::Int(i64::from(op_idx)));
                JsonValue::Object(fm)
            }
            Some(FirstDivergence::ParkStateMismatch { fiber, op_idx }) => {
                let mut fm = BTreeMap::new();
                fm.insert("kind".into(), JsonValue::Str("ParkStateMismatch".into()));
                fm.insert("fiber".into(), JsonValue::Int(i64::from(fiber)));
                fm.insert("op_idx".into(), JsonValue::Int(i64::from(op_idx)));
                JsonValue::Object(fm)
            }
        };
        dm.insert("first_divergence".into(), div_json);
        root.insert("counterfactual".into(), JsonValue::Object(dm));
    }
    serialize_json(&JsonValue::Object(root))
}

pub fn format_run_report_json(report: &RunReport) -> String {
    format_run_report_detailed_json(report, false, None)
}

pub fn format_corpus_summary_json(summary: &CorpusVerificationSummary) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "mode".into(),
        JsonValue::Str(
            match summary.mode {
                CorpusVerificationMode::Generic => "generic",
                CorpusVerificationMode::Official => "official",
            }
            .into(),
        ),
    );
    root.insert(
        "total_count".into(),
        JsonValue::Int(summary.total_count as i64),
    );
    root.insert(
        "passed_count".into(),
        JsonValue::Int(summary.passed_count as i64),
    );
    root.insert(
        "policy_runs_verified".into(),
        JsonValue::Int(summary.policy_runs_verified as i64),
    );
    root.insert(
        "counterfactual_checks_verified".into(),
        JsonValue::Int(summary.counterfactual_checks_verified as i64),
    );
    root.insert(
        "distinct_unsound_cells_verified".into(),
        JsonValue::Int(summary.distinct_unsound_cells_verified as i64),
    );
    let items: Vec<JsonValue> = summary
        .results
        .iter()
        .map(|r| {
            let mut m = BTreeMap::new();
            m.insert("fixture_id".into(), JsonValue::Str(r.fixture_id.clone()));
            m.insert(
                "preset_id".into(),
                r.preset_id
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
            );
            m.insert("file_name".into(), JsonValue::Str(r.file_name.clone()));
            m.insert("passed".into(), JsonValue::Bool(r.passed));
            m.insert(
                "policy_runs_checked".into(),
                JsonValue::Int(r.policy_runs_checked as i64),
            );
            m.insert(
                "counterfactuals_checked".into(),
                JsonValue::Int(r.counterfactuals_checked as i64),
            );
            m.insert(
                "expected_primary_digest_hex".into(),
                r.expected_primary_digest_hex
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
            );
            m.insert(
                "measured_primary_digest_hex".into(),
                r.measured_primary_digest_hex
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
            );
            m.insert(
                "failure_reason".into(),
                r.failure_reason
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
            );
            JsonValue::Object(m)
        })
        .collect();
    root.insert("results".into(), JsonValue::Array(items));
    let comparisons: Vec<JsonValue> = summary
        .run_comparisons
        .iter()
        .map(|rc| {
            let mut cm = BTreeMap::new();
            cm.insert("fixture_id".into(), JsonValue::Str(rc.fixture_id.clone()));
            cm.insert("run_index".into(), JsonValue::Int(rc.run_index as i64));
            cm.insert("policy".into(), encode_policy_json(rc.policy));
            cm.insert("run_mode".into(), JsonValue::Str(rc.run_mode.clone()));
            cm.insert(
                "extra_quiescent_cycles".into(),
                JsonValue::Int(i64::from(rc.extra_quiescent_cycles)),
            );
            cm.insert(
                "expected_steps".into(),
                rc.expected_steps
                    .map_or(JsonValue::Null, |v| JsonValue::Int(i64::from(v))),
            );
            cm.insert(
                "measured_steps".into(),
                JsonValue::Int(i64::from(rc.measured_steps)),
            );
            cm.insert(
                "expected_safety_faults".into(),
                JsonValue::Int(rc.expected_safety_faults as i64),
            );
            cm.insert(
                "measured_safety_faults".into(),
                JsonValue::Int(rc.measured_safety_faults as i64),
            );
            cm.insert(
                "expected_precision_faults".into(),
                JsonValue::Int(rc.expected_precision_faults as i64),
            );
            cm.insert(
                "measured_precision_faults".into(),
                JsonValue::Int(rc.measured_precision_faults as i64),
            );
            cm.insert(
                "expected_digest_hex".into(),
                rc.expected_digest_hex
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
            );
            cm.insert(
                "measured_digest_hex".into(),
                JsonValue::Str(rc.measured_digest_hex.clone()),
            );
            cm.insert(
                "digest_match".into(),
                JsonValue::Bool(
                    rc.expected_digest_hex
                        .as_deref()
                        .is_some_and(|exp| exp == rc.measured_digest_hex),
                ),
            );
            JsonValue::Object(cm)
        })
        .collect();
    root.insert("run_comparisons".into(), JsonValue::Array(comparisons));
    serialize_json(&JsonValue::Object(root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_corpus_fails_when_write_barriers_are_disabled() {
        let official_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
        let bypassed =
            verify_official_corpus_dir_with_barrier_bypass_test_only(&official_dir, true)
                .expect("run official corpus with barrier bypass");
        assert!(
            bypassed.passed_count < bypassed.total_count,
            "disabling barriers must fail official corpus verification"
        );
        assert!(
            bypassed
                .results
                .iter()
                .any(|r| r.fixture_id == "F1" && !r.passed),
            "F1 sound barrier checks must fail when barriers are disabled"
        );
    }
}
