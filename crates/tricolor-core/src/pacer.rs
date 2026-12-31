use std::collections::BTreeMap;

use crate::arena::{
    AllocMarkColor, GenerationalConfig, InitialSlotSpec, ObjRef, MAX_ACTIVE_FIBERS,
    MAX_FIBERS_CAPACITY, NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use crate::counterfactual::{ActorSlot, ScheduleTape, MAX_ADAPTED_STEPS};
use crate::json::{serialize_json, JsonValue};
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::rng::SplitMix64;
use crate::vm::{CollectorPhase, ExecutedOp, LegalMutatorOp, Vm, VmFault};

pub const MIN_PACER_SLOTS: u16 = 16;
pub const MAX_PACER_SLOTS: u16 = 512;

/// Collector pacing strategy arbitrating step turns whenever both collector and mutator
/// fibers are runnable. Every strategy obeys the work-conserving progress rule and never
/// inspects card-table granularity or dirty-card transition signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacingStrategy {
    StopTheWorldBatch {
        trigger_occupancy_pct: u8,
    },
    FixedStepInterleave {
        trigger_occupancy_pct: u8,
        mutator_ops_per_collector_op: u16,
    },
    ProportionalAssist {
        trigger_occupancy_pct: u8,
        mark_credit_per_alloc: u16,
        sweep_credit_per_alloc: u16,
        oldgen_store_credit: u16,
        emergency_occupancy_pct: u8,
    },
}

impl PacingStrategy {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::StopTheWorldBatch { .. } => "stw-batch",
            Self::FixedStepInterleave { .. } => "fixed",
            Self::ProportionalAssist { .. } => "assist",
        }
    }

    pub const fn default_stw_batch() -> Self {
        Self::StopTheWorldBatch {
            trigger_occupancy_pct: 25,
        }
    }

    pub const fn default_fixed_interleave() -> Self {
        Self::FixedStepInterleave {
            trigger_occupancy_pct: 25,
            mutator_ops_per_collector_op: 1,
        }
    }

    pub const fn default_proportional_assist() -> Self {
        Self::ProportionalAssist {
            trigger_occupancy_pct: 25,
            mark_credit_per_alloc: 6,
            sweep_credit_per_alloc: 8,
            oldgen_store_credit: 3,
            emergency_occupancy_pct: 75,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match *self {
            Self::StopTheWorldBatch {
                trigger_occupancy_pct,
            } => {
                if trigger_occupancy_pct == 0 || trigger_occupancy_pct > 100 {
                    return Err(format!(
                        "trigger_occupancy_pct must be in 1..=100, got {trigger_occupancy_pct}"
                    ));
                }
            }
            Self::FixedStepInterleave {
                trigger_occupancy_pct,
                mutator_ops_per_collector_op,
            } => {
                if trigger_occupancy_pct == 0 || trigger_occupancy_pct > 100 {
                    return Err(format!(
                        "trigger_occupancy_pct must be in 1..=100, got {trigger_occupancy_pct}"
                    ));
                }
                if mutator_ops_per_collector_op == 0 {
                    return Err(
                        "mutator_ops_per_collector_op must be >= 1 for FixedStepInterleave"
                            .to_string(),
                    );
                }
            }
            Self::ProportionalAssist {
                trigger_occupancy_pct,
                emergency_occupancy_pct,
                ..
            } => {
                if trigger_occupancy_pct == 0 || trigger_occupancy_pct > 100 {
                    return Err(format!(
                        "trigger_occupancy_pct must be in 1..=100, got {trigger_occupancy_pct}"
                    ));
                }
                if emergency_occupancy_pct < trigger_occupancy_pct || emergency_occupancy_pct > 100
                {
                    return Err(format!(
                        "emergency_occupancy_pct ({emergency_occupancy_pct}) must be in {trigger_occupancy_pct}..=100"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Explicit termination outcome of a bounded work-conserving pacing simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacingStopReason {
    TargetMutatorOpsReached,
    HaltedScavenge(VmFault),
    NoRunnableActor,
    StepCapReached,
}

impl PacingStopReason {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::TargetMutatorOpsReached => "TargetMutatorOpsReached",
            Self::HaltedScavenge(_) => "HaltedScavenge",
            Self::NoRunnableActor => "NoRunnableActor",
            Self::StepCapReached => "StepCapReached",
        }
    }
}

/// Configuration for deterministic generational card-table & incremental GC pacing workloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacingWorkloadConfig {
    pub seed: u64,
    pub policy: CollectorPolicy,
    pub total_slots: u16,
    pub nursery_slots: u16,
    pub card_shift: u8,
    pub card_barrier_enabled: bool,
    pub active_fibers: u8,
    pub alloc_probability_pct: u8,
    pub oldgen_mutation_pct: u8,
    pub target_mutator_ops: u32,
    pub max_steps: u32,
    pub strategy: PacingStrategy,
}

impl Default for PacingWorkloadConfig {
    fn default() -> Self {
        Self {
            seed: 0x5EED_2026,
            policy: CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            total_slots: 32,
            nursery_slots: 8,
            card_shift: 2,
            card_barrier_enabled: true,
            active_fibers: 2,
            alloc_probability_pct: 20,
            oldgen_mutation_pct: 40,
            target_mutator_ops: 180,
            max_steps: MAX_ADAPTED_STEPS,
            strategy: PacingStrategy::default_proportional_assist(),
        }
    }
}

impl PacingWorkloadConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.total_slots < MIN_PACER_SLOTS || self.total_slots > MAX_PACER_SLOTS {
            return Err(format!(
                "total_slots {} outside valid range {MIN_PACER_SLOTS}..={MAX_PACER_SLOTS}",
                self.total_slots
            ));
        }
        let gen_cfg = GenerationalConfig {
            nursery_slots: self.nursery_slots,
            card_shift: self.card_shift,
            promotion_age: 1,
            card_barrier_enabled: self.card_barrier_enabled,
        };
        gen_cfg.validate(self.total_slots)?;
        if self.active_fibers == 0 || self.active_fibers > MAX_ACTIVE_FIBERS {
            return Err(format!(
                "active_fibers {} outside valid range 1..={MAX_ACTIVE_FIBERS}",
                self.active_fibers
            ));
        }
        if self.alloc_probability_pct > 100 {
            return Err(format!(
                "alloc_probability_pct {} must be <= 100",
                self.alloc_probability_pct
            ));
        }
        if self.oldgen_mutation_pct > 100 {
            return Err(format!(
                "oldgen_mutation_pct {} must be <= 100",
                self.oldgen_mutation_pct
            ));
        }
        if self.max_steps == 0 || self.max_steps > MAX_ADAPTED_STEPS {
            return Err(format!(
                "max_steps {} outside valid range 1..={MAX_ADAPTED_STEPS}",
                self.max_steps
            ));
        }
        if self.target_mutator_ops == 0 || self.target_mutator_ops > self.max_steps {
            return Err(format!(
                "target_mutator_ops {} outside valid range 1..={}",
                self.target_mutator_ops, self.max_steps
            ));
        }
        self.strategy.validate()?;
        Ok(())
    }
}

/// Deterministic Track A telemetry emitted by a single generational pacing simulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacingSimulationReport {
    pub stop_reason: PacingStopReason,
    pub strategy_name: &'static str,
    pub card_shift: u8,
    pub total_steps: u32,
    pub mutator_ops_completed: u32,
    pub collector_ops_completed: u32,
    pub major_cycles_completed: u32,
    pub minor_scavenges_completed: u32,
    pub deferred_minors: u32,
    pub oom_events: u32,
    pub safety_faults: usize,
    pub precision_faults: usize,
    pub peak_occupied_slots: u16,
    pub peak_occupancy_bps: u32,
    pub mean_occupancy_bps: u32,
    pub max_contiguous_gc_burst_ops: u32,
    pub max_stw_pause_ops: u32,
    pub p95_stw_pause_ops: u32,
    pub p99_stw_pause_ops: u32,
    pub total_stw_ops: u32,
    pub mutator_utilization_bps: u32,
    pub old_slots_scanned: u32,
    pub dirty_card_slots_with_young_ref: u32,
    pub card_scan_amplification_x1000: u32,
    pub card_false_sharing_bps: u32,
    pub final_digest_hex: String,
    pub generated_tape: ScheduleTape,
}

impl PacingSimulationReport {
    pub fn is_sound_green(&self) -> bool {
        self.safety_faults == 0 && self.precision_faults == 0
    }
}

/// Side-by-side comparison across the 3 pacing strategies and `card_shift = 2` vs `card_shift = 3`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacingComparisonReport {
    pub seed: u64,
    pub stw_batch: PacingSimulationReport,
    pub fixed_interleave: PacingSimulationReport,
    pub proportional_assist: PacingSimulationReport,
    pub card_shift_2: PacingSimulationReport,
    pub card_shift_3: PacingSimulationReport,
}

impl PacingComparisonReport {
    pub fn is_green(&self) -> bool {
        let all_sound_and_completed = [
            &self.stw_batch,
            &self.fixed_interleave,
            &self.proportional_assist,
            &self.card_shift_2,
            &self.card_shift_3,
        ]
        .iter()
        .all(|r| r.is_sound_green() && r.stop_reason == PacingStopReason::TargetMutatorOpsReached);
        all_sound_and_completed
            && self.card_shift_3.old_slots_scanned >= self.card_shift_2.old_slots_scanned
            && self.card_shift_3.card_false_sharing_bps >= self.card_shift_2.card_false_sharing_bps
    }
}

/// Exact integer nearest-rank quantile over `samples` (`0` when empty).
pub fn nearest_rank_quantile(samples: &[u32], q: u32) -> u32 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let rank = (n * (q as usize)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n - 1);
    sorted[idx]
}

/// Builds a deterministic, capability-legal generational workload template (`actor_slots` empty;
/// filled dynamically by the work-conserving pacer).
pub fn build_generational_workload_tape(
    cfg: &PacingWorkloadConfig,
) -> Result<ScheduleTape, String> {
    cfg.validate()?;
    let gen_cfg = GenerationalConfig {
        nursery_slots: cfg.nursery_slots,
        card_shift: cfg.card_shift,
        promotion_age: 1,
        card_barrier_enabled: cfg.card_barrier_enabled,
    };

    // Place OldGen anchors in the lower 4-slot half of distinct 8-slot cards so
    // `card_shift = 2` (4 slots/card) vs `card_shift = 3` (8 slots/card) cleanly exposes
    // remembered-set scan amplification and false sharing while executing identical schedules.
    let mut anchor_slots: Vec<u16> = Vec::new();
    let mut base = cfg.nursery_slots;
    while base < cfg.total_slots && anchor_slots.len() < 6 {
        anchor_slots.push(base);
        if base + 1 < cfg.total_slots && anchor_slots.len() < 6 {
            anchor_slots.push(base + 1);
        }
        base = base.saturating_add(8);
    }
    if anchor_slots.is_empty() {
        anchor_slots.push(cfg.nursery_slots);
    }

    let mut initial_slots = Vec::with_capacity(anchor_slots.len());
    let mut initial_globals = [None; NUM_GLOBALS];
    for (idx, &slot) in anchor_slots.iter().enumerate() {
        let anchor_ref = ObjRef { slot, epoch: 1 };
        initial_slots.push(InitialSlotSpec {
            slot,
            epoch: 1,
            alloc_seq: idx as u32,
            label_id: 10 + (idx as u16),
            fields: [None; NUM_OBJECT_FIELDS],
        });
        initial_globals[idx] = Some(anchor_ref);
    }

    let anchor_count = anchor_slots.len() as u32;
    let mut initial_fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
    for reg_bank in initial_fiber_regs
        .iter_mut()
        .take(usize::from(cfg.active_fibers))
    {
        reg_bank[0] = initial_globals[0];
    }

    let mut rng = SplitMix64::new(cfg.seed);
    let ops_per_fiber = (cfg.max_steps as usize).min(MAX_ADAPTED_STEPS as usize);
    let mut fiber_programs = Vec::with_capacity(usize::from(cfg.active_fibers));

    let alloc_thresh = u32::from(cfg.alloc_probability_pct);
    let oldgen_thresh = alloc_thresh.saturating_add(u32::from(cfg.oldgen_mutation_pct));

    for f in 0..cfg.active_fibers {
        let mut prog = Vec::with_capacity(ops_per_fiber);
        let mut has_young_in_r1 = false;
        let mut has_young_in_r2 = false;

        for step_k in 0..ops_per_fiber {
            // Regular cooperative safepoint polls guarantee bounded TTSP for both fibers.
            if step_k > 0 && step_k.is_multiple_of(5) {
                prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
                continue;
            }
            let roll = rng.next_bounded(100);
            if roll < alloc_thresh {
                // Allocate short-lived nursery objects into r1 or r2 (keeping r0 pinned to an anchor).
                let dst = if (step_k + usize::from(f)).is_multiple_of(2) {
                    has_young_in_r1 = true;
                    1u8
                } else {
                    has_young_in_r2 = true;
                    2u8
                };
                prog.push(LegalMutatorOp::Alloc {
                    fiber: f,
                    dst_reg: dst,
                    label_id: 100 + ((step_k % 900) as u16),
                });
            } else if roll < oldgen_thresh {
                let sub = rng.next_bounded(10);
                if sub < 4 {
                    // Refresh r0 with one of the pinned OldGen anchor objects (`globals[0..anchor_count]`).
                    let g_idx = rng.next_bounded(anchor_count) as u8;
                    prog.push(LegalMutatorOp::LoadGlobal {
                        fiber: f,
                        dst_reg: 0,
                        global_idx: g_idx,
                    });
                } else if sub < 7 {
                    // Store a freshly allocated young object (or None) into anchor.f0/f1.
                    // Overwriting prior promoted objects lets Major GC reclaim dead OldGen slots.
                    let field_idx = rng.next_bounded(2) as u8;
                    let val_reg = if has_young_in_r1 && rng.next_bounded(10) < 6 {
                        Some(1u8)
                    } else if has_young_in_r2 && rng.next_bounded(10) < 5 {
                        Some(2u8)
                    } else {
                        None
                    };
                    prog.push(LegalMutatorOp::StoreField {
                        fiber: f,
                        obj_reg: 0,
                        field_idx,
                        val_reg,
                    });
                } else if sub < 9 {
                    // OldGen-to-OldGen store (`anchor.f2 := anchor`) exercises card dirtying and false sharing.
                    prog.push(LegalMutatorOp::StoreField {
                        fiber: f,
                        obj_reg: 0,
                        field_idx: 2,
                        val_reg: Some(0),
                    });
                } else {
                    // Clear anchor.f0 so previously promoted OldGen objects become collectible garbage.
                    prog.push(LegalMutatorOp::StoreField {
                        fiber: f,
                        obj_reg: 0,
                        field_idx: 0,
                        val_reg: None,
                    });
                }
            } else {
                let sub = rng.next_bounded(10);
                if sub < 4 {
                    let dst = if rng.next_bounded(2) == 0 {
                        has_young_in_r1 = false;
                        1u8
                    } else {
                        has_young_in_r2 = false;
                        2u8
                    };
                    prog.push(LegalMutatorOp::ClearReg {
                        fiber: f,
                        dst_reg: dst,
                    });
                } else if sub < 7 {
                    // Read a field from anchor into scratch register r3.
                    let field_idx = rng.next_bounded(2) as u8;
                    prog.push(LegalMutatorOp::LoadField {
                        fiber: f,
                        dst_reg: 3,
                        obj_reg: 0,
                        field_idx,
                    });
                } else if sub < 9 {
                    // Transiently root or clear scratch global G6..G7 (keeping G0..G5 pinned).
                    let g_idx = 6 + (rng.next_bounded(2) as u8);
                    let src_reg = if rng.next_bounded(3) == 0 && has_young_in_r1 {
                        Some(1u8)
                    } else {
                        None
                    };
                    prog.push(LegalMutatorOp::StoreGlobal {
                        fiber: f,
                        global_idx: g_idx,
                        src_reg,
                    });
                } else {
                    prog.push(LegalMutatorOp::ComputeStep { fiber: f });
                }
            }
        }
        fiber_programs.push(prog);
    }

    Ok(ScheduleTape {
        total_slots: cfg.total_slots,
        active_fibers: cfg.active_fibers,
        generational: Some(gen_cfg),
        initial_slots,
        initial_globals,
        initial_fiber_regs,
        fiber_programs,
        actor_slots: Vec::new(),
    })
}

fn choose_fair_runnable_fiber(vm: &Vm, runnable_fibers: &[u8], next_fiber_rr: &mut usize) -> u8 {
    // Prefer a runnable fiber targeted by any pending safepoint (rotating fairly among targeted
    // fibers), otherwise rotate round-robin across all runnable fibers.
    if let Some(target) = vm.safepoint_requested() {
        let targeted: Vec<u8> = runnable_fibers
            .iter()
            .copied()
            .filter(|&f| target.targets_fiber(f).is_some())
            .collect();
        if !targeted.is_empty() {
            let pick = targeted[*next_fiber_rr % targeted.len()];
            *next_fiber_rr = next_fiber_rr.wrapping_add(1);
            return pick;
        }
    }
    let pick = runnable_fibers[*next_fiber_rr % runnable_fibers.len()];
    *next_fiber_rr = next_fiber_rr.wrapping_add(1);
    pick
}

/// Runs the work-conserving generational pacing simulator on `base_tape` using `cfg`.
pub fn run_paced_simulation_on_tape(
    cfg: &PacingWorkloadConfig,
    base_tape: &ScheduleTape,
) -> Result<PacingSimulationReport, String> {
    cfg.validate()?;
    let mut vm = base_tape.build_vm(cfg.policy)?;
    let init_snap = vm.initial_snapshot();
    let mut final_digest_hex = init_snap.state_digest_hex;

    let nursery_slots = vm
        .arena()
        .generational_config()
        .map_or(cfg.nursery_slots, |g| g.nursery_slots);
    let total_slots = vm.arena().total_slots();

    let mut actor_slots: Vec<ActorSlot> = Vec::new();
    let mut safety_faults = 0usize;
    let mut precision_faults = 0usize;
    let mut mutator_ops_completed = 0u32;
    let mut collector_ops_completed = 0u32;
    let mut major_cycles_completed = 0u32;
    let mut deferred_minors = 0u32;
    let mut oom_events = 0u32;
    let mut last_scavenge_fault: Option<VmFault> = None;

    let mut peak_occupied_slots: u16 = vm.arena().occupied_count();
    let mut occupancy_bps_sum: u64 =
        (u64::from(peak_occupied_slots) * 10_000) / u64::from(total_slots);
    let mut occupancy_samples: u64 = 1;

    let mut current_gc_burst = 0u32;
    let mut max_contiguous_gc_burst_ops = 0u32;
    let mut current_stw_window = 0u32;
    let mut stw_windows: Vec<u32> = Vec::new();
    let mut total_stw_ops = 0u32;

    let mut prev_deferred = vm.minor_scavenge_deferred();
    let mut next_fiber_rr: usize = 0;

    // Strategy-local arbitration state (strictly independent of card-table granularity).
    let mut mutator_burst_since_gc = 0u32;
    let mut collector_credits = 0u32;
    let mut consecutive_assist_collector_ops = 0u32;
    let mut emergency_burst = 0u32;
    let mut mutator_ops_since_major_end: u32 = 4;

    let mut stop_reason = PacingStopReason::StepCapReached;

    while vm.step_index() < cfg.max_steps {
        let can_c = vm.can_step_collector();
        let runnable_fibers: Vec<u8> = (0..vm.active_fibers())
            .filter(|&f| vm.can_step_mutator(f))
            .collect();

        // Rule 2: no actor can step -> explicit halt.
        if !can_c && runnable_fibers.is_empty() {
            stop_reason = if vm.halted_scavenge() {
                PacingStopReason::HaltedScavenge(last_scavenge_fault.unwrap_or(
                    VmFault::OldGenPromotionExhausted {
                        needed: 0,
                        available: 0,
                    },
                ))
            } else {
                PacingStopReason::NoRunnableActor
            };
            break;
        }

        // Rule 3: target mutator work reached and collector quiescent -> clean completion.
        if mutator_ops_completed >= cfg.target_mutator_ops && vm.phase() == CollectorPhase::Idle {
            stop_reason = PacingStopReason::TargetMutatorOpsReached;
            break;
        }

        // Rules 4-7: work-conserving arbitration.
        let step_collector_now = if runnable_fibers.is_empty() {
            // Rule 4: collector MUST step unconditionally when no mutator is runnable.
            true
        } else if !can_c {
            // Rule 5: a runnable mutator MUST step unconditionally when collector cannot step.
            false
        } else if mutator_ops_completed >= cfg.target_mutator_ops {
            // Rule 6: drain active GC cycle to Idle once target mutator ops have completed.
            true
        } else {
            // Rule 7: both collector and mutators are runnable -> arbitrate via PacingStrategy.
            // Require at least 4 advancing mutator ops after a completed Major cycle AND at least
            // half the nursery free before initiating a new Major cycle from Idle so live sets
            // above `trigger_occupancy_pct` never spin and Major cycles begin with nursery runway.
            let occ_pct =
                ((u64::from(vm.arena().occupied_count()) * 100) / u64::from(total_slots)) as u8;
            let nursery_free = vm.arena().count_free_slots_in_range(0, nursery_slots);
            let can_trigger_major =
                mutator_ops_since_major_end >= 4 && nursery_free >= (nursery_slots / 2);
            match cfg.strategy {
                PacingStrategy::StopTheWorldBatch {
                    trigger_occupancy_pct,
                } => {
                    vm.phase() != CollectorPhase::Idle
                        || (can_trigger_major && occ_pct >= trigger_occupancy_pct)
                }
                PacingStrategy::FixedStepInterleave {
                    trigger_occupancy_pct,
                    mutator_ops_per_collector_op,
                } => {
                    if vm.phase() == CollectorPhase::Idle {
                        if can_trigger_major && occ_pct >= trigger_occupancy_pct {
                            mutator_burst_since_gc = 0;
                            true
                        } else {
                            false
                        }
                    } else if mutator_burst_since_gc >= u32::from(mutator_ops_per_collector_op) {
                        mutator_burst_since_gc = 0;
                        true
                    } else {
                        mutator_burst_since_gc += 1;
                        false
                    }
                }
                PacingStrategy::ProportionalAssist {
                    trigger_occupancy_pct,
                    emergency_occupancy_pct,
                    ..
                } => {
                    if vm.phase() == CollectorPhase::Idle {
                        if can_trigger_major && occ_pct >= trigger_occupancy_pct {
                            collector_credits = 1;
                            consecutive_assist_collector_ops = 0;
                            emergency_burst = 0;
                            true
                        } else {
                            false
                        }
                    } else if occ_pct >= emergency_occupancy_pct && emergency_burst < 4 {
                        emergency_burst += 1;
                        collector_credits = collector_credits.saturating_sub(1);
                        consecutive_assist_collector_ops += 1;
                        true
                    } else if collector_credits > 0 && consecutive_assist_collector_ops < 4 {
                        collector_credits -= 1;
                        consecutive_assist_collector_ops += 1;
                        emergency_burst = 0;
                        true
                    } else {
                        consecutive_assist_collector_ops = 0;
                        emergency_burst = 0;
                        false
                    }
                }
            }
        };

        let snap = if step_collector_now {
            actor_slots.push(ActorSlot::Collector);
            let s = vm.step_collector()?;
            collector_ops_completed += 1;
            current_gc_burst += 1;
            if current_gc_burst > max_contiguous_gc_burst_ops {
                max_contiguous_gc_burst_ops = current_gc_burst;
            }
            if let ExecutedOp::Collector(c_op) = s.executed_op {
                if c_op.is_stw() {
                    total_stw_ops += 1;
                    current_stw_window += 1;
                } else if current_stw_window > 0 {
                    stw_windows.push(current_stw_window);
                    current_stw_window = 0;
                }
            }
            s
        } else {
            let fiber = choose_fair_runnable_fiber(&vm, &runnable_fibers, &mut next_fiber_rr);
            // Inspect pre-step target slot for OldGen StoreField credit deposit (no card-table read).
            let mut oldgen_store_attempted = false;
            if let PacingStrategy::ProportionalAssist { .. } = cfg.strategy {
                let f_ctrl = &vm.fibers()[usize::from(fiber)];
                if let Some(&LegalMutatorOp::StoreField { obj_reg, .. }) =
                    f_ctrl.program.get(f_ctrl.pc as usize)
                {
                    if let Some(target_ref) = f_ctrl.regs[usize::from(obj_reg)] {
                        if target_ref.slot >= nursery_slots {
                            oldgen_store_attempted = true;
                        }
                    }
                }
            }

            actor_slots.push(ActorSlot::Mutator { fiber });
            let s = vm.step_mutator(fiber)?;
            current_gc_burst = 0;
            if current_stw_window > 0 {
                stw_windows.push(current_stw_window);
                current_stw_window = 0;
            }

            if let ExecutedOp::Mutator {
                op,
                parked_without_advancing,
                ..
            } = s.executed_op
            {
                if !parked_without_advancing && s.fiber_fault.is_none() {
                    mutator_ops_completed += 1;
                    mutator_ops_since_major_end = mutator_ops_since_major_end.saturating_add(1);
                    if let PacingStrategy::ProportionalAssist {
                        mark_credit_per_alloc,
                        sweep_credit_per_alloc,
                        oldgen_store_credit,
                        ..
                    } = cfg.strategy
                    {
                        if s.phase != CollectorPhase::Idle {
                            match op {
                                LegalMutatorOp::Alloc { .. } => {
                                    let credit = match s.phase {
                                        CollectorPhase::Sweep { .. } => sweep_credit_per_alloc,
                                        _ => mark_credit_per_alloc,
                                    };
                                    collector_credits =
                                        collector_credits.saturating_add(u32::from(credit));
                                }
                                LegalMutatorOp::StoreField { .. } if oldgen_store_attempted => {
                                    collector_credits = collector_credits
                                        .saturating_add(u32::from(oldgen_store_credit));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            s
        };

        if snap.minor_scavenge_deferred && !prev_deferred {
            deferred_minors += 1;
        }
        prev_deferred = snap.minor_scavenge_deferred;

        safety_faults += snap.newly_classified_faults.len();
        if let Some(ref cyc) = snap.cycle_end {
            major_cycles_completed += 1;
            mutator_ops_since_major_end = 0;
            precision_faults += cyc.precision_faults.len();
        }
        if let Some(fault) = snap.fiber_fault {
            match fault {
                VmFault::OutOfMemory => oom_events += 1,
                VmFault::OldGenPromotionExhausted { .. } => last_scavenge_fault = Some(fault),
                _ => {}
            }
        }

        let occ = vm.arena().occupied_count();
        if occ > peak_occupied_slots {
            peak_occupied_slots = occ;
        }
        occupancy_bps_sum += (u64::from(occ) * 10_000) / u64::from(total_slots);
        occupancy_samples += 1;
        final_digest_hex = snap.state_digest_hex;
    }

    // Re-check target completion if we stopped exactly at `cfg.max_steps` with target met & Idle.
    if stop_reason == PacingStopReason::StepCapReached
        && mutator_ops_completed >= cfg.target_mutator_ops
        && vm.phase() == CollectorPhase::Idle
    {
        stop_reason = PacingStopReason::TargetMutatorOpsReached;
    }

    if current_stw_window > 0 {
        stw_windows.push(current_stw_window);
    }

    let total_steps = vm.step_index();
    let peak_occupancy_bps =
        ((u64::from(peak_occupied_slots) * 10_000) / u64::from(total_slots)) as u32;
    let mean_occupancy_bps = occupancy_bps_sum
        .checked_div(occupancy_samples)
        .unwrap_or(0) as u32;
    let max_stw_pause_ops = stw_windows.iter().copied().max().unwrap_or(0);
    let p95_stw_pause_ops = nearest_rank_quantile(&stw_windows, 95);
    let p99_stw_pause_ops = nearest_rank_quantile(&stw_windows, 99);
    let mutator_utilization_bps = (u64::from(mutator_ops_completed) * 10_000)
        .checked_div(u64::from(total_steps))
        .unwrap_or(0) as u32;

    let counters = vm.counters();
    let old_slots_scanned = counters.old_slots_scanned_in_dirty_cards;
    let dirty_card_slots_with_young_ref = counters.dirty_card_slots_with_young_ref;
    let card_scan_amplification_x1000 = (u64::from(old_slots_scanned) * 1_000)
        .checked_div(u64::from(dirty_card_slots_with_young_ref))
        .unwrap_or(0) as u32;
    let card_false_sharing_bps =
        (u64::from(old_slots_scanned.saturating_sub(dirty_card_slots_with_young_ref)) * 10_000)
            .checked_div(u64::from(old_slots_scanned))
            .unwrap_or(0) as u32;

    let mut generated_tape = base_tape.clone();
    generated_tape.actor_slots = actor_slots;

    Ok(PacingSimulationReport {
        stop_reason,
        strategy_name: cfg.strategy.name(),
        card_shift: cfg.card_shift,
        total_steps,
        mutator_ops_completed,
        collector_ops_completed,
        major_cycles_completed,
        minor_scavenges_completed: counters.minor_scavenges,
        deferred_minors,
        oom_events,
        safety_faults,
        precision_faults,
        peak_occupied_slots,
        peak_occupancy_bps,
        mean_occupancy_bps,
        max_contiguous_gc_burst_ops,
        max_stw_pause_ops,
        p95_stw_pause_ops,
        p99_stw_pause_ops,
        total_stw_ops,
        mutator_utilization_bps,
        old_slots_scanned,
        dirty_card_slots_with_young_ref,
        card_scan_amplification_x1000,
        card_false_sharing_bps,
        final_digest_hex,
        generated_tape,
    })
}

/// Generates a deterministic generational workload from `cfg` and runs the work-conserving pacer.
pub fn run_paced_simulation(cfg: &PacingWorkloadConfig) -> Result<PacingSimulationReport, String> {
    let base_tape = build_generational_workload_tape(cfg)?;
    run_paced_simulation_on_tape(cfg, &base_tape)
}

/// Compares all 3 pacing strategies (`stw-batch`, `fixed`, `assist`) and compares
/// `card_shift = 2` vs `card_shift = 3` on identical seeded workloads.
pub fn compare_pacing_strategies(
    base_cfg: &PacingWorkloadConfig,
) -> Result<PacingComparisonReport, String> {
    base_cfg.validate()?;

    let stw_cfg = PacingWorkloadConfig {
        strategy: PacingStrategy::default_stw_batch(),
        ..*base_cfg
    };
    let fixed_cfg = PacingWorkloadConfig {
        strategy: PacingStrategy::default_fixed_interleave(),
        ..*base_cfg
    };
    let assist_cfg = PacingWorkloadConfig {
        strategy: PacingStrategy::default_proportional_assist(),
        ..*base_cfg
    };
    let shift2_cfg = PacingWorkloadConfig {
        card_shift: 2,
        strategy: PacingStrategy::default_proportional_assist(),
        ..*base_cfg
    };
    let shift3_cfg = PacingWorkloadConfig {
        card_shift: 3,
        strategy: PacingStrategy::default_proportional_assist(),
        ..*base_cfg
    };

    Ok(PacingComparisonReport {
        seed: base_cfg.seed,
        stw_batch: run_paced_simulation(&stw_cfg)?,
        fixed_interleave: run_paced_simulation(&fixed_cfg)?,
        proportional_assist: run_paced_simulation(&assist_cfg)?,
        card_shift_2: run_paced_simulation(&shift2_cfg)?,
        card_shift_3: run_paced_simulation(&shift3_cfg)?,
    })
}

/// Runs a deterministic paced negative control with `card_barrier_enabled = false` whose pinned
/// generational prefix creates a sole `OldGen -> Nursery` edge, clears registers, and fills the
/// nursery to trigger `MinorScavenge`, proving `SafetyOracle` catches card-barrier omission.
pub fn run_paced_card_barrier_negative_control(
    seed: u64,
) -> Result<PacingSimulationReport, String> {
    let cfg = PacingWorkloadConfig {
        seed,
        total_slots: 16,
        nursery_slots: 4,
        card_shift: 2,
        card_barrier_enabled: false,
        active_fibers: 1,
        target_mutator_ops: 24,
        max_steps: 256,
        strategy: PacingStrategy::default_proportional_assist(),
        ..PacingWorkloadConfig::default()
    };
    cfg.validate()?;

    let mut initial_globals = [None; NUM_GLOBALS];
    initial_globals[0] = Some(ObjRef { slot: 4, epoch: 1 });
    let initial_slots = vec![InitialSlotSpec {
        slot: 4,
        epoch: 1,
        alloc_seq: 0,
        label_id: 10,
        fields: [None; NUM_OBJECT_FIELDS],
    }];

    // Pinned prefix: allocate Young0, store into OldA.f0 (card barrier disabled!), clear r1,
    // then allocate 4 more nursery objects to fill the 4-slot nursery and force MinorScavenge!
    let mut m0 = vec![
        LegalMutatorOp::LoadGlobal {
            fiber: 0,
            dst_reg: 0,
            global_idx: 0,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 1,
            label_id: 20,
        },
        LegalMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 0,
            field_idx: 0,
            val_reg: Some(1),
        },
        LegalMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 1,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 1,
            label_id: 21,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 2,
            label_id: 22,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 3,
            label_id: 23,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 1,
            label_id: 24,
        },
        LegalMutatorOp::PollSafepoint { fiber: 0 },
    ];
    for _ in 0..20 {
        m0.push(LegalMutatorOp::ComputeStep { fiber: 0 });
    }

    let tape = ScheduleTape {
        total_slots: cfg.total_slots,
        active_fibers: 1,
        generational: Some(GenerationalConfig {
            nursery_slots: cfg.nursery_slots,
            card_shift: cfg.card_shift,
            promotion_age: 1,
            card_barrier_enabled: false,
        }),
        initial_slots,
        initial_globals,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![m0],
        actor_slots: Vec::new(),
    };

    run_paced_simulation_on_tape(&cfg, &tape)
}

pub fn encode_pacing_report_json(report: &PacingSimulationReport) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "stop_reason".into(),
        JsonValue::Str(report.stop_reason.as_str().to_string()),
    );
    m.insert(
        "strategy_name".into(),
        JsonValue::Str(report.strategy_name.to_string()),
    );
    m.insert(
        "card_shift".into(),
        JsonValue::Int(i64::from(report.card_shift)),
    );
    m.insert(
        "total_steps".into(),
        JsonValue::Int(i64::from(report.total_steps)),
    );
    m.insert(
        "mutator_ops_completed".into(),
        JsonValue::Int(i64::from(report.mutator_ops_completed)),
    );
    m.insert(
        "collector_ops_completed".into(),
        JsonValue::Int(i64::from(report.collector_ops_completed)),
    );
    m.insert(
        "major_cycles_completed".into(),
        JsonValue::Int(i64::from(report.major_cycles_completed)),
    );
    m.insert(
        "minor_scavenges_completed".into(),
        JsonValue::Int(i64::from(report.minor_scavenges_completed)),
    );
    m.insert(
        "deferred_minors".into(),
        JsonValue::Int(i64::from(report.deferred_minors)),
    );
    m.insert(
        "oom_events".into(),
        JsonValue::Int(i64::from(report.oom_events)),
    );
    m.insert(
        "safety_faults".into(),
        JsonValue::Int(report.safety_faults as i64),
    );
    m.insert(
        "precision_faults".into(),
        JsonValue::Int(report.precision_faults as i64),
    );
    m.insert(
        "peak_occupied_slots".into(),
        JsonValue::Int(i64::from(report.peak_occupied_slots)),
    );
    m.insert(
        "peak_occupancy_bps".into(),
        JsonValue::Int(i64::from(report.peak_occupancy_bps)),
    );
    m.insert(
        "mean_occupancy_bps".into(),
        JsonValue::Int(i64::from(report.mean_occupancy_bps)),
    );
    m.insert(
        "max_contiguous_gc_burst_ops".into(),
        JsonValue::Int(i64::from(report.max_contiguous_gc_burst_ops)),
    );
    m.insert(
        "max_stw_pause_ops".into(),
        JsonValue::Int(i64::from(report.max_stw_pause_ops)),
    );
    m.insert(
        "p95_stw_pause_ops".into(),
        JsonValue::Int(i64::from(report.p95_stw_pause_ops)),
    );
    m.insert(
        "p99_stw_pause_ops".into(),
        JsonValue::Int(i64::from(report.p99_stw_pause_ops)),
    );
    m.insert(
        "total_stw_ops".into(),
        JsonValue::Int(i64::from(report.total_stw_ops)),
    );
    m.insert(
        "mutator_utilization_bps".into(),
        JsonValue::Int(i64::from(report.mutator_utilization_bps)),
    );
    m.insert(
        "old_slots_scanned".into(),
        JsonValue::Int(i64::from(report.old_slots_scanned)),
    );
    m.insert(
        "dirty_card_slots_with_young_ref".into(),
        JsonValue::Int(i64::from(report.dirty_card_slots_with_young_ref)),
    );
    m.insert(
        "card_scan_amplification_x1000".into(),
        JsonValue::Int(i64::from(report.card_scan_amplification_x1000)),
    );
    m.insert(
        "card_false_sharing_bps".into(),
        JsonValue::Int(i64::from(report.card_false_sharing_bps)),
    );
    m.insert(
        "final_digest_hex".into(),
        JsonValue::Str(report.final_digest_hex.clone()),
    );
    JsonValue::Object(m)
}

pub fn format_pacing_report_json(report: &PacingSimulationReport) -> String {
    serialize_json(&encode_pacing_report_json(report))
}

pub fn format_pacing_comparison_json(report: &PacingComparisonReport) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "seed_hex".into(),
        JsonValue::Str(format!("0x{:016x}", report.seed)),
    );
    root.insert("is_green".into(), JsonValue::Bool(report.is_green()));
    root.insert(
        "stw_batch".into(),
        encode_pacing_report_json(&report.stw_batch),
    );
    root.insert(
        "fixed_interleave".into(),
        encode_pacing_report_json(&report.fixed_interleave),
    );
    root.insert(
        "proportional_assist".into(),
        encode_pacing_report_json(&report.proportional_assist),
    );
    root.insert(
        "card_shift_2".into(),
        encode_pacing_report_json(&report.card_shift_2),
    );
    root.insert(
        "card_shift_3".into(),
        encode_pacing_report_json(&report.card_shift_3),
    );
    serialize_json(&JsonValue::Object(root))
}
