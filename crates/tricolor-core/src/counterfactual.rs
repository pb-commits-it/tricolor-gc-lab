#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeSet;

#[cfg(not(target_arch = "wasm32"))]
use crate::arena::{
    Arena, GenerationalConfig, InitialSlotSpec, ObjRef, MAX_FIBERS_CAPACITY, NUM_FIBER_REGS,
    NUM_GLOBALS,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::classifier::ClassifiedFault;
#[cfg(not(target_arch = "wasm32"))]
use crate::monitor::PrecisionFault;
#[cfg(not(target_arch = "wasm32"))]
use crate::policy::CollectorPolicy;
use crate::vm::ShadeCause;
#[cfg(not(target_arch = "wasm32"))]
use crate::vm::{
    BarrierMutation, CollectorOp, CollectorPhase, ExecutedOp, FiberState, LegalMutatorOp,
    SafepointReason, SafepointTarget, StepSnapshot, Vm, VmFault,
};

pub const MAX_ADAPTED_STEPS: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorSlot {
    Collector,
    CollectorRequestMinor,
    Mutator { fiber: u8 },
    EditMutator { fiber: u8 },
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleTape {
    pub total_slots: u16,
    pub active_fibers: u8,
    pub generational: Option<GenerationalConfig>,
    pub initial_slots: Vec<InitialSlotSpec>,
    pub initial_globals: [Option<ObjRef>; NUM_GLOBALS],
    pub initial_fiber_regs: [[Option<ObjRef>; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
    pub fiber_programs: Vec<Vec<LegalMutatorOp>>,
    pub actor_slots: Vec<ActorSlot>,
}

#[cfg(not(target_arch = "wasm32"))]
impl ScheduleTape {
    pub fn build_vm(&self, policy: CollectorPolicy) -> Result<Vm, String> {
        if self.actor_slots.len() > MAX_ADAPTED_STEPS as usize {
            return Err(format!(
                "actor_slots length {} exceeds MAX_ADAPTED_STEPS ({MAX_ADAPTED_STEPS})",
                self.actor_slots.len()
            ));
        }
        if self.fiber_programs.len() != usize::from(self.active_fibers) {
            return Err(format!(
                "expected {} fiber programs, got {}",
                self.active_fibers,
                self.fiber_programs.len()
            ));
        }
        let mut unlocked = [0u32; MAX_FIBERS_CAPACITY];
        for f_idx in 0..usize::from(self.active_fibers) {
            let prog_len = self.fiber_programs[f_idx].len();
            if prog_len > MAX_ADAPTED_STEPS as usize {
                return Err(format!(
                    "fiber {f_idx} program length {prog_len} exceeds MAX_ADAPTED_STEPS ({MAX_ADAPTED_STEPS})"
                ));
            }
            let edit_slots = self
                .actor_slots
                .iter()
                .filter(|&&s| s == ActorSlot::EditMutator { fiber: f_idx as u8 })
                .count();
            if edit_slots > prog_len {
                return Err(format!(
                    "fiber {f_idx} edit slot count {edit_slots} exceeds program length {prog_len}"
                ));
            }
            unlocked[f_idx] = (prog_len - edit_slots) as u32;
        }
        let mut arena = Arena::from_initial_slots(self.total_slots, &self.initial_slots)?;
        if let Some(gen_cfg) = self.generational {
            arena.enable_generational(gen_cfg)?;
        }
        Vm::new_with_unlocked_lens(
            policy,
            arena,
            self.active_fibers,
            self.initial_globals,
            self.initial_fiber_regs,
            self.fiber_programs.clone(),
            unlocked,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstDivergence {
    MutatorFaultHalt { fiber: u8, op_idx: u32 },
    OutOfMemoryHalt { fiber: u8, op_idx: u32 },
    ParkStateMismatch { fiber: u8, op_idx: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaOutcome {
    SavedInAlt,
    LostInAlt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectSurvivalDelta {
    pub alloc_seq: u32,
    pub outcome: DeltaOutcome,
    pub shade_cause: Option<ShadeCause>,
}

#[cfg(not(target_arch = "wasm32"))]
mod native_cf {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CounterfactualDiff {
        pub primary_policy: CollectorPolicy,
        pub alt_policy: CollectorPolicy,
        pub object_deltas: Vec<ObjectSurvivalDelta>,
        pub first_divergence: Option<FirstDivergence>,
        pub adapted_alt_tape: ScheduleTape,
        pub alt_final_digest_hex: String,
        pub alt_safety_fault_count: usize,
        pub alt_precision_fault_count: usize,
    }

    #[derive(Clone, Debug)]
    pub struct ExecutionSummary {
        pub vm: Vm,
        pub steps: Vec<StepSnapshot>,
        pub executed_actor_slots: Vec<ActorSlot>,
        pub detected_safety_faults: Vec<ClassifiedFault>,
        pub precision_faults: Vec<PrecisionFault>,
        pub cycle_1_retained_seqs: Vec<u32>,
        pub cycle_1_floating_seqs: Vec<u32>,
        pub last_cycle_retained_seqs: Vec<u32>,
        pub last_cycle_floating_seqs: Vec<u32>,
        pub final_vm_fault: Option<VmFault>,
    }

    impl ExecutionSummary {
        pub fn total_steps(&self) -> u32 {
            self.vm.step_index()
        }

        pub fn final_digest_hex(&self) -> String {
            self.steps
                .last()
                .map(|s| s.state_digest_hex.clone())
                .unwrap_or_default()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_snapshot_into_summary(
        snap: StepSnapshot,
        steps: &mut Vec<StepSnapshot>,
        detected_safety_faults: &mut Vec<ClassifiedFault>,
        precision_faults: &mut Vec<PrecisionFault>,
        cycle_1_retained_seqs: &mut Vec<u32>,
        cycle_1_floating_seqs: &mut Vec<u32>,
        last_cycle_retained_seqs: &mut Vec<u32>,
        last_cycle_floating_seqs: &mut Vec<u32>,
        final_vm_fault: &mut Option<VmFault>,
    ) {
        detected_safety_faults.extend(snap.newly_classified_faults.iter().cloned());
        if let Some(ref cyc) = snap.cycle_end {
            precision_faults.extend(cyc.precision_faults.iter().copied());
            let retained: Vec<u32> = cyc.retained.iter().map(|&(_, seq)| seq).collect();
            let floating: Vec<u32> = cyc.floating_garbage.iter().map(|&(_, seq)| seq).collect();
            if cyc.cycle == 1 {
                *cycle_1_retained_seqs = retained.clone();
                *cycle_1_floating_seqs = floating.clone();
            }
            *last_cycle_retained_seqs = retained;
            *last_cycle_floating_seqs = floating;
        }
        if let Some(fault) = snap.fiber_fault {
            *final_vm_fault = Some(fault);
        }
        steps.push(snap);
    }

    /// Runs `tape` 1:1 without collector-slot adaptation, optionally appending quiescent cycles.
    pub fn run_raw_tape(
        tape: &ScheduleTape,
        policy: CollectorPolicy,
        extra_quiescent_cycles: u8,
    ) -> Result<ExecutionSummary, String> {
        run_raw_tape_inner(
            tape,
            policy,
            extra_quiescent_cycles,
            false,
            BarrierMutation::None,
        )
    }

    /// Runs `tape` 1:1 with an explicit single-site `BarrierMutation` applied to the target VM.
    pub fn run_raw_tape_with_mutation(
        tape: &ScheduleTape,
        policy: CollectorPolicy,
        extra_quiescent_cycles: u8,
        mutation: BarrierMutation,
    ) -> Result<ExecutionSummary, String> {
        run_raw_tape_inner(tape, policy, extra_quiescent_cycles, false, mutation)
    }

    #[cfg(any(test, feature = "fault_inject_test_only"))]
    pub fn run_raw_tape_with_barrier_bypass_test_only(
        tape: &ScheduleTape,
        policy: CollectorPolicy,
        extra_quiescent_cycles: u8,
        bypass_barriers: bool,
    ) -> Result<ExecutionSummary, String> {
        run_raw_tape_inner(
            tape,
            policy,
            extra_quiescent_cycles,
            bypass_barriers,
            BarrierMutation::None,
        )
    }

    fn run_raw_tape_inner(
        tape: &ScheduleTape,
        policy: CollectorPolicy,
        extra_quiescent_cycles: u8,
        bypass_barriers: bool,
        mutation: BarrierMutation,
    ) -> Result<ExecutionSummary, String> {
        #[cfg(not(any(test, feature = "fault_inject_test_only")))]
        let _ = bypass_barriers;
        let mut vm = tape.build_vm(policy)?;
        if mutation != BarrierMutation::None {
            vm.set_barrier_mutation(mutation);
        }
        #[cfg(any(test, feature = "fault_inject_test_only"))]
        if bypass_barriers {
            vm.set_bypass_write_barriers_test_only(true);
        }
        let mut steps = Vec::with_capacity(tape.actor_slots.len() + 1);
        steps.push(vm.initial_snapshot());

        let mut executed_actor_slots = Vec::with_capacity(tape.actor_slots.len());
        let mut detected_safety_faults = Vec::new();
        let mut precision_faults = Vec::new();
        let mut cycle_1_retained_seqs = Vec::new();
        let mut cycle_1_floating_seqs = Vec::new();
        let mut last_cycle_retained_seqs = Vec::new();
        let mut last_cycle_floating_seqs = Vec::new();
        let mut final_vm_fault = None;

        for &slot in &tape.actor_slots {
            if vm.step_index() >= MAX_ADAPTED_STEPS {
                return Err(format!("exceeded MAX_ADAPTED_STEPS ({MAX_ADAPTED_STEPS})"));
            }
            let snap = match slot {
                ActorSlot::Collector => vm.step_collector()?,
                ActorSlot::CollectorRequestMinor => vm.step_collector_request_minor()?,
                ActorSlot::Mutator { fiber } => vm.step_mutator(fiber)?,
                ActorSlot::EditMutator { fiber } => vm.step_edit_mutator(fiber)?,
            };
            executed_actor_slots.push(slot);
            record_snapshot_into_summary(
                snap,
                &mut steps,
                &mut detected_safety_faults,
                &mut precision_faults,
                &mut cycle_1_retained_seqs,
                &mut cycle_1_floating_seqs,
                &mut last_cycle_retained_seqs,
                &mut last_cycle_floating_seqs,
                &mut final_vm_fault,
            );
        }

        for _ in 0..extra_quiescent_cycles {
            if vm.phase() != CollectorPhase::Idle {
                return Err(
                    "extra_quiescent_cycles requires VM to be at CollectorPhase::Idle".to_string(),
                );
            }
            if !vm.all_fibers_at_safepoint() {
                return Err("extra_quiescent_cycles requires all fibers Parked or Idle".to_string());
            }
            let target_cycle = vm.cycle_index() + 1;
            loop {
                if vm.step_index() >= MAX_ADAPTED_STEPS {
                    return Err(format!("exceeded MAX_ADAPTED_STEPS ({MAX_ADAPTED_STEPS})"));
                }
                let snap = vm.step_collector()?;
                executed_actor_slots.push(ActorSlot::Collector);
                let done = vm.cycle_index() == target_cycle && vm.phase() == CollectorPhase::Idle;
                record_snapshot_into_summary(
                    snap,
                    &mut steps,
                    &mut detected_safety_faults,
                    &mut precision_faults,
                    &mut cycle_1_retained_seqs,
                    &mut cycle_1_floating_seqs,
                    &mut last_cycle_retained_seqs,
                    &mut last_cycle_floating_seqs,
                    &mut final_vm_fault,
                );
                if done {
                    break;
                }
            }
        }

        Ok(ExecutionSummary {
            vm,
            steps,
            executed_actor_slots,
            detected_safety_faults,
            precision_faults,
            cycle_1_retained_seqs,
            cycle_1_floating_seqs,
            last_cycle_retained_seqs,
            last_cycle_floating_seqs,
            final_vm_fault,
        })
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum CollectorBlockMilestone {
        None,
        WaitMarkStart,
        InMarking { pops_in_block: u32 },
        WaitOrEnterMarkTerm,
        InSweep { cursor: u16 },
        FinishedCycleToIdle,
    }

    fn split_tape_blocks(actor_slots: &[ActorSlot]) -> (Vec<Vec<ActorSlot>>, Vec<(u8, bool)>) {
        let mut collector_blocks: Vec<Vec<ActorSlot>> = Vec::new();
        let mut mutators: Vec<(u8, bool)> = Vec::new();
        let mut current_c = Vec::new();
        for &slot in actor_slots {
            match slot {
                ActorSlot::Collector | ActorSlot::CollectorRequestMinor => current_c.push(slot),
                ActorSlot::Mutator { fiber } => {
                    collector_blocks.push(current_c);
                    current_c = Vec::new();
                    mutators.push((fiber, false));
                }
                ActorSlot::EditMutator { fiber } => {
                    collector_blocks.push(current_c);
                    current_c = Vec::new();
                    mutators.push((fiber, true));
                }
            }
        }
        collector_blocks.push(current_c);
        (collector_blocks, mutators)
    }

    fn observe_primary_block_milestone(block_snaps: &[StepSnapshot]) -> CollectorBlockMilestone {
        let Some(last) = block_snaps.last() else {
            return CollectorBlockMilestone::None;
        };
        let pops_in_block = block_snaps
            .iter()
            .filter(|s| {
                matches!(
                    s.executed_op,
                    ExecutedOp::Collector(CollectorOp::PopMarkGray { .. })
                )
            })
            .count() as u32;
        match last.phase {
            CollectorPhase::WaitingForMarkStart => CollectorBlockMilestone::WaitMarkStart,
            CollectorPhase::MarkStartStw | CollectorPhase::Marking => {
                CollectorBlockMilestone::InMarking { pops_in_block }
            }
            CollectorPhase::WaitingForMarkTerm | CollectorPhase::MarkTermStw => {
                CollectorBlockMilestone::WaitOrEnterMarkTerm
            }
            CollectorPhase::Sweep { cursor } => CollectorBlockMilestone::InSweep { cursor },
            CollectorPhase::WaitingForMinorScavenge | CollectorPhase::MinorScavengeStw => {
                CollectorBlockMilestone::None
            }
            CollectorPhase::Idle => CollectorBlockMilestone::FinishedCycleToIdle,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_alt_collector_slot(
        slot: ActorSlot,
        vm: &mut Vm,
        steps: &mut Vec<StepSnapshot>,
        executed_actor_slots: &mut Vec<ActorSlot>,
        detected_safety_faults: &mut Vec<ClassifiedFault>,
        precision_faults: &mut Vec<PrecisionFault>,
        cycle_1_retained_seqs: &mut Vec<u32>,
        cycle_1_floating_seqs: &mut Vec<u32>,
        last_cycle_retained_seqs: &mut Vec<u32>,
        last_cycle_floating_seqs: &mut Vec<u32>,
        final_vm_fault: &mut Option<VmFault>,
    ) -> Result<CollectorOp, String> {
        if vm.step_index() >= MAX_ADAPTED_STEPS {
            return Err(format!("exceeded MAX_ADAPTED_STEPS ({MAX_ADAPTED_STEPS})"));
        }
        let snap = match slot {
            ActorSlot::CollectorRequestMinor => vm.step_collector_request_minor()?,
            _ => vm.step_collector()?,
        };
        let ExecutedOp::Collector(c_op) = snap.executed_op else {
            unreachable!("collector step always emits ExecutedOp::Collector");
        };
        executed_actor_slots.push(match slot {
            ActorSlot::CollectorRequestMinor => ActorSlot::CollectorRequestMinor,
            _ => ActorSlot::Collector,
        });
        record_snapshot_into_summary(
            snap,
            steps,
            detected_safety_faults,
            precision_faults,
            cycle_1_retained_seqs,
            cycle_1_floating_seqs,
            last_cycle_retained_seqs,
            last_cycle_floating_seqs,
            final_vm_fault,
        );
        Ok(c_op)
    }

    #[allow(clippy::too_many_arguments)]
    fn step_alt_collector(
        vm: &mut Vm,
        steps: &mut Vec<StepSnapshot>,
        executed_actor_slots: &mut Vec<ActorSlot>,
        detected_safety_faults: &mut Vec<ClassifiedFault>,
        precision_faults: &mut Vec<PrecisionFault>,
        cycle_1_retained_seqs: &mut Vec<u32>,
        cycle_1_floating_seqs: &mut Vec<u32>,
        last_cycle_retained_seqs: &mut Vec<u32>,
        last_cycle_floating_seqs: &mut Vec<u32>,
        final_vm_fault: &mut Option<VmFault>,
    ) -> Result<CollectorOp, String> {
        step_alt_collector_slot(
            ActorSlot::Collector,
            vm,
            steps,
            executed_actor_slots,
            detected_safety_faults,
            precision_faults,
            cycle_1_retained_seqs,
            cycle_1_floating_seqs,
            last_cycle_retained_seqs,
            last_cycle_floating_seqs,
            final_vm_fault,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn drive_alt_collector_to_milestone(
        vm: &mut Vm,
        milestone: CollectorBlockMilestone,
        raw_block: &[ActorSlot],
        steps: &mut Vec<StepSnapshot>,
        executed_actor_slots: &mut Vec<ActorSlot>,
        detected_safety_faults: &mut Vec<ClassifiedFault>,
        precision_faults: &mut Vec<PrecisionFault>,
        cycle_1_retained_seqs: &mut Vec<u32>,
        cycle_1_floating_seqs: &mut Vec<u32>,
        last_cycle_retained_seqs: &mut Vec<u32>,
        last_cycle_floating_seqs: &mut Vec<u32>,
        final_vm_fault: &mut Option<VmFault>,
    ) -> Result<(), String> {
        if raw_block.contains(&ActorSlot::CollectorRequestMinor) {
            for &slot in raw_block {
                if slot == ActorSlot::Collector && !vm.can_step_collector() {
                    break;
                }
                step_alt_collector_slot(
                    slot,
                    vm,
                    steps,
                    executed_actor_slots,
                    detected_safety_faults,
                    precision_faults,
                    cycle_1_retained_seqs,
                    cycle_1_floating_seqs,
                    last_cycle_retained_seqs,
                    last_cycle_floating_seqs,
                    final_vm_fault,
                )?;
            }
            return Ok(());
        }
        match milestone {
            CollectorBlockMilestone::None => {
                for &slot in raw_block {
                    if slot == ActorSlot::Collector && !vm.can_step_collector() {
                        break;
                    }
                    step_alt_collector_slot(
                        slot,
                        vm,
                        steps,
                        executed_actor_slots,
                        detected_safety_faults,
                        precision_faults,
                        cycle_1_retained_seqs,
                        cycle_1_floating_seqs,
                        last_cycle_retained_seqs,
                        last_cycle_floating_seqs,
                        final_vm_fault,
                    )?;
                }
            }
            CollectorBlockMilestone::WaitMarkStart => {
                if vm.phase() == CollectorPhase::Idle && vm.can_step_collector() {
                    step_alt_collector(
                        vm,
                        steps,
                        executed_actor_slots,
                        detected_safety_faults,
                        precision_faults,
                        cycle_1_retained_seqs,
                        cycle_1_floating_seqs,
                        last_cycle_retained_seqs,
                        last_cycle_floating_seqs,
                        final_vm_fault,
                    )?;
                }
            }
            CollectorBlockMilestone::InMarking { pops_in_block } => {
                while matches!(
                    vm.phase(),
                    CollectorPhase::WaitingForMarkStart | CollectorPhase::MarkStartStw
                ) && vm.can_step_collector()
                {
                    step_alt_collector(
                        vm,
                        steps,
                        executed_actor_slots,
                        detected_safety_faults,
                        precision_faults,
                        cycle_1_retained_seqs,
                        cycle_1_floating_seqs,
                        last_cycle_retained_seqs,
                        last_cycle_floating_seqs,
                        final_vm_fault,
                    )?;
                }
                let mut pops_done = 0u32;
                while vm.phase() == CollectorPhase::Marking && vm.can_step_collector() {
                    let has_unscanned_work = vm.safepoint_requested().is_none()
                        && (vm.mark_worklist().is_empty() || !vm.any_fiber_scanned_once())
                        && vm.fibers()[..usize::from(vm.active_fibers())]
                            .iter()
                            .any(|f| f.barrier_scan_state == crate::vm::FiberScanState::Unscanned);
                    let has_at_sp_scan =
                        vm.fibers()[..usize::from(vm.active_fibers())]
                            .iter()
                            .any(|f| {
                                f.barrier_scan_state == crate::vm::FiberScanState::Unscanned
                                    && f.state.is_at_safepoint()
                            });
                    if has_at_sp_scan || has_unscanned_work {
                        step_alt_collector(
                            vm,
                            steps,
                            executed_actor_slots,
                            detected_safety_faults,
                            precision_faults,
                            cycle_1_retained_seqs,
                            cycle_1_floating_seqs,
                            last_cycle_retained_seqs,
                            last_cycle_floating_seqs,
                            final_vm_fault,
                        )?;
                        continue;
                    }
                    if pops_done < pops_in_block && !vm.mark_worklist().is_empty() {
                        let op = step_alt_collector(
                            vm,
                            steps,
                            executed_actor_slots,
                            detected_safety_faults,
                            precision_faults,
                            cycle_1_retained_seqs,
                            cycle_1_floating_seqs,
                            last_cycle_retained_seqs,
                            last_cycle_floating_seqs,
                            final_vm_fault,
                        )?;
                        if matches!(op, CollectorOp::PopMarkGray { .. }) {
                            pops_done += 1;
                        }
                    } else {
                        break;
                    }
                }
            }
            CollectorBlockMilestone::WaitOrEnterMarkTerm => {
                // Drain all remaining `PopMarkGray` in `Marking` BEFORE issuing `RequestSafepoint(MarkTerm)`
                // so `rescan=false` never uses `MarkTermDrainPop` and `alt` having either more or less
                // collector work than primary aligns at the `MarkTerm` boundary.
                while matches!(
                    vm.phase(),
                    CollectorPhase::WaitingForMarkStart
                        | CollectorPhase::MarkStartStw
                        | CollectorPhase::Marking
                ) && vm.can_step_collector()
                {
                    let op = step_alt_collector(
                        vm,
                        steps,
                        executed_actor_slots,
                        detected_safety_faults,
                        precision_faults,
                        cycle_1_retained_seqs,
                        cycle_1_floating_seqs,
                        last_cycle_retained_seqs,
                        last_cycle_floating_seqs,
                        final_vm_fault,
                    )?;
                    if matches!(
                        op,
                        CollectorOp::RequestSafepoint(SafepointTarget::AllFibers(
                            SafepointReason::MarkTerm
                        ))
                    ) {
                        break;
                    }
                }
            }
            CollectorBlockMilestone::InSweep { cursor } => {
                while vm.phase() != CollectorPhase::Idle && vm.can_step_collector() {
                    if let CollectorPhase::Sweep { cursor: alt_c } = vm.phase() {
                        if alt_c >= cursor {
                            break;
                        }
                    }
                    step_alt_collector(
                        vm,
                        steps,
                        executed_actor_slots,
                        detected_safety_faults,
                        precision_faults,
                        cycle_1_retained_seqs,
                        cycle_1_floating_seqs,
                        last_cycle_retained_seqs,
                        last_cycle_floating_seqs,
                        final_vm_fault,
                    )?;
                }
            }
            CollectorBlockMilestone::FinishedCycleToIdle => {
                while vm.phase() != CollectorPhase::Idle && vm.can_step_collector() {
                    step_alt_collector(
                        vm,
                        steps,
                        executed_actor_slots,
                        detected_safety_faults,
                        precision_faults,
                        cycle_1_retained_seqs,
                        cycle_1_floating_seqs,
                        last_cycle_retained_seqs,
                        last_cycle_floating_seqs,
                        final_vm_fault,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Re-simulates `tape` under `target_policy`, aligning mutator milestones `(fiber, op_idx)`
    /// against `reference_policy` (when provided) and optionally draining an active GC cycle
    /// to `CollectorPhase::Idle` once explicit tape slots are exhausted (for multi-cell witnesses).
    pub fn resimulate_for_policy(
        tape: &ScheduleTape,
        reference_policy: Option<CollectorPolicy>,
        target_policy: CollectorPolicy,
        drain_to_idle_on_exhaustion: bool,
    ) -> Result<(ExecutionSummary, Option<FirstDivergence>), String> {
        resimulate_for_policy_inner(
            tape,
            reference_policy,
            target_policy,
            drain_to_idle_on_exhaustion,
            false,
            BarrierMutation::None,
        )
    }

    /// Re-simulates `tape` under `target_policy` with `target_mutation` applied ONLY to the target
    /// VM; any `reference_policy` run used for milestone alignment always executes unmutated.
    pub fn resimulate_for_policy_with_mutation(
        tape: &ScheduleTape,
        reference_policy: Option<CollectorPolicy>,
        target_policy: CollectorPolicy,
        drain_to_idle_on_exhaustion: bool,
        target_mutation: BarrierMutation,
    ) -> Result<(ExecutionSummary, Option<FirstDivergence>), String> {
        resimulate_for_policy_inner(
            tape,
            reference_policy,
            target_policy,
            drain_to_idle_on_exhaustion,
            false,
            target_mutation,
        )
    }

    #[cfg(any(test, feature = "fault_inject_test_only"))]
    pub fn resimulate_for_policy_with_barrier_bypass_test_only(
        tape: &ScheduleTape,
        reference_policy: Option<CollectorPolicy>,
        target_policy: CollectorPolicy,
        drain_to_idle_on_exhaustion: bool,
        bypass_barriers: bool,
    ) -> Result<(ExecutionSummary, Option<FirstDivergence>), String> {
        resimulate_for_policy_inner(
            tape,
            reference_policy,
            target_policy,
            drain_to_idle_on_exhaustion,
            bypass_barriers,
            BarrierMutation::None,
        )
    }

    fn resimulate_for_policy_inner(
        tape: &ScheduleTape,
        reference_policy: Option<CollectorPolicy>,
        target_policy: CollectorPolicy,
        drain_to_idle_on_exhaustion: bool,
        bypass_barriers: bool,
        target_mutation: BarrierMutation,
    ) -> Result<(ExecutionSummary, Option<FirstDivergence>), String> {
        #[cfg(not(any(test, feature = "fault_inject_test_only")))]
        let _ = bypass_barriers;
        let primary_opt = match reference_policy {
            Some(ref_pol) => Some(run_raw_tape_inner(
                tape,
                ref_pol,
                0,
                bypass_barriers,
                BarrierMutation::None,
            )?),
            None => None,
        };

        let (c_blocks, mutators) = split_tape_blocks(&tape.actor_slots);

        let mut primary_block_milestones = Vec::with_capacity(c_blocks.len());
        let mut primary_mutator_snaps: Vec<Option<StepSnapshot>> =
            Vec::with_capacity(mutators.len());

        if let Some(ref prim) = primary_opt {
            let mut snap_cursor = 1usize; // index 0 is Initial
            for (b_idx, block) in c_blocks.iter().enumerate() {
                let end = (snap_cursor + block.len()).min(prim.steps.len());
                let slice = &prim.steps[snap_cursor..end];
                primary_block_milestones.push(observe_primary_block_milestone(slice));
                snap_cursor = end;
                if b_idx < mutators.len() {
                    if snap_cursor < prim.steps.len() {
                        primary_mutator_snaps.push(Some(prim.steps[snap_cursor].clone()));
                        snap_cursor += 1;
                    } else {
                        primary_mutator_snaps.push(None);
                    }
                }
            }
        } else {
            primary_block_milestones.resize(c_blocks.len(), CollectorBlockMilestone::None);
            primary_mutator_snaps.resize(mutators.len(), None);
        }

        let mut vm = tape.build_vm(target_policy)?;
        if target_mutation != BarrierMutation::None {
            vm.set_barrier_mutation(target_mutation);
        }
        #[cfg(any(test, feature = "fault_inject_test_only"))]
        if bypass_barriers {
            vm.set_bypass_write_barriers_test_only(true);
        }
        let mut steps = Vec::new();
        steps.push(vm.initial_snapshot());

        let mut executed_actor_slots = Vec::new();
        let mut detected_safety_faults = Vec::new();
        let mut precision_faults = Vec::new();
        let mut cycle_1_retained_seqs = Vec::new();
        let mut cycle_1_floating_seqs = Vec::new();
        let mut last_cycle_retained_seqs = Vec::new();
        let mut last_cycle_floating_seqs = Vec::new();
        let mut final_vm_fault = None;
        let mut first_divergence: Option<FirstDivergence> = None;

        for (m_pos, &(fiber, is_edit)) in mutators.iter().enumerate() {
            drive_alt_collector_to_milestone(
                &mut vm,
                primary_block_milestones[m_pos],
                &c_blocks[m_pos],
                &mut steps,
                &mut executed_actor_slots,
                &mut detected_safety_faults,
                &mut precision_faults,
                &mut cycle_1_retained_seqs,
                &mut cycle_1_floating_seqs,
                &mut last_cycle_retained_seqs,
                &mut last_cycle_floating_seqs,
                &mut final_vm_fault,
            )?;

            if is_edit {
                while vm.phase() != CollectorPhase::Idle && vm.can_step_collector() {
                    step_alt_collector(
                        &mut vm,
                        &mut steps,
                        &mut executed_actor_slots,
                        &mut detected_safety_faults,
                        &mut precision_faults,
                        &mut cycle_1_retained_seqs,
                        &mut cycle_1_floating_seqs,
                        &mut last_cycle_retained_seqs,
                        &mut last_cycle_floating_seqs,
                        &mut final_vm_fault,
                    )?;
                }
            }

            let f_idx = usize::from(fiber);
            let alt_op_idx = vm.fibers()[f_idx].pc;

            let can_run = if is_edit {
                vm.can_apply_legal_mutator_edit(fiber).is_ok()
            } else {
                vm.can_step_mutator(fiber)
            };

            if !can_run {
                if first_divergence.is_none() {
                    first_divergence = Some(match vm.fibers()[f_idx].state {
                        FiberState::Faulted(VmFault::OutOfMemory) => {
                            FirstDivergence::OutOfMemoryHalt {
                                fiber,
                                op_idx: alt_op_idx,
                            }
                        }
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

            let snap = if is_edit {
                executed_actor_slots.push(ActorSlot::EditMutator { fiber });
                vm.step_edit_mutator(fiber)?
            } else {
                executed_actor_slots.push(ActorSlot::Mutator { fiber });
                vm.step_mutator(fiber)?
            };

            if let Some(Some(ref p_snap)) = primary_mutator_snaps.get(m_pos) {
                if first_divergence.is_none() {
                    let p_fault = p_snap.fiber_fault;
                    let a_fault = snap.fiber_fault;
                    if p_fault != a_fault {
                        let is_oom = matches!(p_fault, Some(VmFault::OutOfMemory))
                            || matches!(a_fault, Some(VmFault::OutOfMemory));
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
                }
            }

            let parked_for_single_fiber_scan = matches!(
                vm.fibers()[f_idx].state,
                FiberState::Parked {
                    reason: SafepointReason::FiberScan
                }
            );

            record_snapshot_into_summary(
                snap,
                &mut steps,
                &mut detected_safety_faults,
                &mut precision_faults,
                &mut cycle_1_retained_seqs,
                &mut cycle_1_floating_seqs,
                &mut last_cycle_retained_seqs,
                &mut last_cycle_floating_seqs,
                &mut final_vm_fault,
            );

            // If `IncrementalPerFiberSafepoint` parked `fiber` at a `PollSafepoint` where
            // `AtomicAllStacksStw` stayed running, immediately execute `ScanFiber(fiber)` so
            // subsequent mutator instructions remain aligned.
            if parked_for_single_fiber_scan && vm.can_step_collector() {
                let next_block_handles_it =
                    c_blocks.get(m_pos + 1).is_some_and(|blk| !blk.is_empty());
                if !next_block_handles_it {
                    step_alt_collector(
                        &mut vm,
                        &mut steps,
                        &mut executed_actor_slots,
                        &mut detected_safety_faults,
                        &mut precision_faults,
                        &mut cycle_1_retained_seqs,
                        &mut cycle_1_floating_seqs,
                        &mut last_cycle_retained_seqs,
                        &mut last_cycle_floating_seqs,
                        &mut final_vm_fault,
                    )?;
                }
            }
        }

        let last_block_idx = c_blocks.len() - 1;
        drive_alt_collector_to_milestone(
            &mut vm,
            primary_block_milestones[last_block_idx],
            &c_blocks[last_block_idx],
            &mut steps,
            &mut executed_actor_slots,
            &mut detected_safety_faults,
            &mut precision_faults,
            &mut cycle_1_retained_seqs,
            &mut cycle_1_floating_seqs,
            &mut last_cycle_retained_seqs,
            &mut last_cycle_floating_seqs,
            &mut final_vm_fault,
        )?;

        if drain_to_idle_on_exhaustion {
            while vm.phase() != CollectorPhase::Idle {
                if vm.can_step_collector() {
                    step_alt_collector(
                        &mut vm,
                        &mut steps,
                        &mut executed_actor_slots,
                        &mut detected_safety_faults,
                        &mut precision_faults,
                        &mut cycle_1_retained_seqs,
                        &mut cycle_1_floating_seqs,
                        &mut last_cycle_retained_seqs,
                        &mut last_cycle_floating_seqs,
                        &mut final_vm_fault,
                    )?;
                } else if let Some(runnable_fiber) =
                    (0..vm.active_fibers()).find(|&f| vm.can_step_mutator(f))
                {
                    if vm.step_index() >= MAX_ADAPTED_STEPS {
                        return Err(format!("exceeded MAX_ADAPTED_STEPS ({MAX_ADAPTED_STEPS})"));
                    }
                    let snap = vm.step_mutator(runnable_fiber)?;
                    executed_actor_slots.push(ActorSlot::Mutator {
                        fiber: runnable_fiber,
                    });
                    record_snapshot_into_summary(
                        snap,
                        &mut steps,
                        &mut detected_safety_faults,
                        &mut precision_faults,
                        &mut cycle_1_retained_seqs,
                        &mut cycle_1_floating_seqs,
                        &mut last_cycle_retained_seqs,
                        &mut last_cycle_floating_seqs,
                        &mut final_vm_fault,
                    );
                } else {
                    break;
                }
            }
        }

        Ok((
            ExecutionSummary {
                vm,
                steps,
                executed_actor_slots,
                detected_safety_faults,
                precision_faults,
                cycle_1_retained_seqs,
                cycle_1_floating_seqs,
                last_cycle_retained_seqs,
                last_cycle_floating_seqs,
                final_vm_fault,
            },
            first_divergence,
        ))
    }

    /// Computes the `(fiber, op_idx)`-aligned counterfactual diff between `primary_policy`
    /// and `alt_policy` on `tape`, matching objects by `alloc_seq` and recording barrier-half
    /// `ShadeCause` plus `first_divergence`.
    pub fn compare_counterfactual(
        tape: &ScheduleTape,
        primary_policy: CollectorPolicy,
        alt_policy: CollectorPolicy,
    ) -> Result<CounterfactualDiff, String> {
        let primary_run = run_raw_tape(tape, primary_policy, 0)?;
        let (alt_run, first_divergence) =
            resimulate_for_policy(tape, Some(primary_policy), alt_policy, true)?;

        let primary_swept_seqs: BTreeSet<u32> = primary_run
            .detected_safety_faults
            .iter()
            .filter_map(|f| match f {
                ClassifiedFault::SweptLiveObject { alloc_seq, .. } => Some(*alloc_seq),
                _ => None,
            })
            .collect();

        let alt_swept_seqs: BTreeSet<u32> = alt_run
            .detected_safety_faults
            .iter()
            .filter_map(|f| match f {
                ClassifiedFault::SweptLiveObject { alloc_seq, .. } => Some(*alloc_seq),
                _ => None,
            })
            .collect();

        let alt_retained: BTreeSet<u32> = alt_run.cycle_1_retained_seqs.iter().copied().collect();
        let primary_retained: BTreeSet<u32> =
            primary_run.cycle_1_retained_seqs.iter().copied().collect();

        let mut object_deltas = Vec::new();
        for &seq in &primary_swept_seqs {
            if alt_retained.contains(&seq) && !alt_swept_seqs.contains(&seq) {
                object_deltas.push(ObjectSurvivalDelta {
                    alloc_seq: seq,
                    outcome: DeltaOutcome::SavedInAlt,
                    shade_cause: alt_run.vm.shade_causes().get(&seq).copied(),
                });
            }
        }
        for &seq in &alt_swept_seqs {
            if primary_retained.contains(&seq) && !primary_swept_seqs.contains(&seq) {
                object_deltas.push(ObjectSurvivalDelta {
                    alloc_seq: seq,
                    outcome: DeltaOutcome::LostInAlt,
                    shade_cause: primary_run.vm.shade_causes().get(&seq).copied(),
                });
            }
        }

        let mut adapted_alt_tape = tape.clone();
        adapted_alt_tape.actor_slots = alt_run.executed_actor_slots.clone();

        Ok(CounterfactualDiff {
            primary_policy,
            alt_policy,
            object_deltas,
            first_divergence,
            adapted_alt_tape,
            alt_final_digest_hex: alt_run.final_digest_hex(),
            alt_safety_fault_count: alt_run.detected_safety_faults.len(),
            alt_precision_fault_count: alt_run.precision_faults.len(),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native_cf::*;
