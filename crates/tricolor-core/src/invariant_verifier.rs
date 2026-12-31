use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::arena::{
    AllocMarkColor, Arena, CardState, InitialSlotSpec, ObjRef, PureHeapView, PureSlotState,
    SlotState, TriColor, MAX_FIBERS_CAPACITY, NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use crate::barrier_verifier::{
    DIJKSTRA_IU_POLICY, GO18_HYBRID_POLICY, HYBRID_UNCONDITIONAL_POLICY, YUASA_SATB_POLICY,
};
use crate::blake3::blake3_256_hex;
use crate::counterfactual::{
    resimulate_for_policy_with_mutation, run_raw_tape_with_mutation, ActorSlot, ScheduleTape,
};
use crate::json::{serialize_json, JsonValue};
use crate::monitor::{InvariantMonitor, PrecisionFault, WeakStatus};
use crate::pacer::{
    build_generational_workload_tape, run_paced_simulation_on_tape, PacingStrategy,
    PacingWorkloadConfig,
};
use crate::policy::{CellSoundness, CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::presets::{build_preset, PresetId};
use crate::replay::encode_state_v1_le;
use crate::rng::SplitMix64;
use crate::trace_analyzer::HeapGraphTraceV2;
use crate::vm::{
    BarrierMutation, CollectorOp, CollectorPhase, ExecutedOp, LegalMutatorOp, StepSnapshot, Vm,
};

pub const VERIFICATION_SCOPE_LABEL: &str = "bounded_exhaustive_and_sampled_runtime_certificate";
pub const MIN_EXHAUSTIVE_DEPTH: u8 = 4;
pub const MAX_EXHAUSTIVE_DEPTH: u8 = 24;
pub const DEFAULT_EXHAUSTIVE_DEPTH: u8 = 20;

/// Non-vacuous runtime invariants evaluated over VM executions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuntimeInvariant {
    ZeroDanglingPointers,
    WeakTricolorAndMarkCompleteness,
    BoundedReclamationZeroLeaks,
    GenerationalCardTableCoverage,
}

impl RuntimeInvariant {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ZeroDanglingPointers => "ZeroDanglingPointers",
            Self::WeakTricolorAndMarkCompleteness => "WeakTricolorAndMarkCompleteness",
            Self::BoundedReclamationZeroLeaks => "BoundedReclamationZeroLeaks",
            Self::GenerationalCardTableCoverage => "GenerationalCardTableCoverage",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvariantViolation {
    pub invariant: RuntimeInvariant,
    pub step: u32,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceMonotonicityViolation {
    NonMonotoneColor {
        step: u32,
        slot: u16,
        alloc_seq: u32,
        prev: TriColor,
        next: TriColor,
    },
    NonIncreasingSlotEpoch {
        step: u32,
        slot: u16,
        prev_epoch: u32,
        next_epoch: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExhaustivePolicyResult {
    pub family_name: &'static str,
    pub policy: CollectorPolicy,
    pub states_explored: u64,
    pub transitions_explored: u64,
    pub mark_term_finishes_observed: u64,
    pub sweep_slots_observed: u64,
    pub completed_cycles_observed: u64,
    pub violations: usize,
    pub shortest_violation_depth: Option<u8>,
    pub shortest_violation_schedule: Vec<ActorSlot>,
    pub first_violation: Option<InvariantViolation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExhaustiveSmallScopeReport {
    pub max_depth: u8,
    pub sound_families: Vec<ExhaustivePolicyResult>,
    pub unsound_none_result: ExhaustivePolicyResult,
    pub exhaustive_sound_violations: usize,
    pub exhaustive_unsound_falsified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampledMatrixReport {
    pub seed: u64,
    pub schedules_per_sound_cell: u32,
    pub sound_cells_verified: usize,
    pub total_sound_schedules: u32,
    pub total_sound_cycles: u32,
    pub sound_violations: usize,
    pub generational_schedules: u32,
    pub generational_violations: usize,
    pub unsound_cells_tested: usize,
    pub unsound_cells_falsified: usize,
    pub first_sound_violation: Option<InvariantViolation>,
    pub first_generational_violation: Option<InvariantViolation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvariantCertificateReport {
    pub verification_scope: &'static str,
    pub exhaustive: ExhaustiveSmallScopeReport,
    pub sampled: SampledMatrixReport,
    pub certificate_digest_hex: String,
}

impl InvariantCertificateReport {
    pub fn is_green(&self) -> bool {
        let exhaustive_non_vacuous = !self.exhaustive.sound_families.is_empty()
            && self.exhaustive.sound_families.iter().all(|fam| {
                fam.mark_term_finishes_observed >= 1
                    && fam.sweep_slots_observed >= 1
                    && fam.completed_cycles_observed >= 1
            });
        self.exhaustive.exhaustive_sound_violations == 0
            && self.exhaustive.exhaustive_unsound_falsified
            && exhaustive_non_vacuous
            && self.sampled.sound_cells_verified == 16
            && self.sampled.sound_violations == 0
            && self.sampled.generational_violations == 0
            && self.sampled.unsound_cells_falsified == 24
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SingleRunInvariantReport {
    pub verification_scope: &'static str,
    pub policy: CollectorPolicy,
    pub total_steps: u32,
    pub violations: Vec<InvariantViolation>,
}

impl SingleRunInvariantReport {
    pub fn is_green(&self) -> bool {
        self.violations.is_empty()
    }
}

/// Independent collector-blind BFS directly over `PureHeapView` (separate from `SafetyOracle`).
/// Returns `(live_valid, dangling_targets)`.
pub fn independent_bfs_check_dangling(view: &PureHeapView<'_>) -> (BTreeSet<ObjRef>, Vec<ObjRef>) {
    let mut live_valid = BTreeSet::new();
    let mut dangling = Vec::new();
    let mut queue = VecDeque::new();

    let visit = |target: ObjRef,
                 live: &mut BTreeSet<ObjRef>,
                 bad: &mut Vec<ObjRef>,
                 q: &mut VecDeque<ObjRef>| {
        match view.slots.get(usize::from(target.slot)) {
            Some(PureSlotState::Occupied { epoch, .. }) if *epoch == target.epoch => {
                if live.insert(target) {
                    q.push_back(target);
                }
            }
            _ => {
                bad.push(target);
            }
        }
    };

    for target in view.globals.iter().take(NUM_GLOBALS).flatten() {
        visit(*target, &mut live_valid, &mut dangling, &mut queue);
    }
    let fiber_limit = usize::from(view.active_fibers).min(view.fiber_regs.len());
    for regs in view.fiber_regs.iter().take(fiber_limit) {
        for target in regs.iter().take(NUM_FIBER_REGS).flatten() {
            visit(*target, &mut live_valid, &mut dangling, &mut queue);
        }
    }

    while let Some(obj) = queue.pop_front() {
        if let Some(PureSlotState::Occupied { fields, .. }) = view.slots.get(usize::from(obj.slot))
        {
            for child in fields.iter().take(NUM_OBJECT_FIELDS).flatten() {
                visit(*child, &mut live_valid, &mut dangling, &mut queue);
            }
        }
    }

    (live_valid, dangling)
}

/// Independent OldGen scan checking that every occupied OldGen slot holding a valid Nursery edge
/// resides in a `CardState::Dirty` card whenever generational mode is enabled.
pub fn independent_check_generational_card_coverage(arena: &Arena) -> Vec<u16> {
    let Some(gen_cfg) = arena.generational_config() else {
        return Vec::new();
    };
    let mut uncovered = BTreeSet::new();
    for slot_idx in usize::from(gen_cfg.nursery_slots)..usize::from(arena.total_slots()) {
        if let SlotState::Occupied { fields, .. } = arena.slots()[slot_idx] {
            let points_to_valid_young = fields
                .iter()
                .flatten()
                .any(|t| t.slot < gen_cfg.nursery_slots && arena.is_valid_ref(*t));
            if points_to_valid_young {
                if let Some(card_idx) = arena.card_index_for_slot(slot_idx as u16) {
                    if arena.card_state(card_idx) != Some(CardState::Dirty) {
                        uncovered.insert(card_idx);
                    }
                }
            }
        }
    }
    uncovered.into_iter().collect()
}

/// Pure callable cycle-end precision check for `BoundedReclamationZeroLeaks`.
pub fn check_cycle_end_precision(
    cycle: u32,
    retained: &[(ObjRef, u32)],
    live_at_sweep_end: &BTreeSet<ObjRef>,
    admissible_seqs: &BTreeSet<u32>,
    prev_floating_seqs: &BTreeSet<u32>,
    cycle_mutator_ops: u32,
) -> Vec<PrecisionFault> {
    InvariantMonitor::evaluate_cycle_end(
        cycle,
        retained,
        live_at_sweep_end,
        admissible_seqs,
        prev_floating_seqs,
        cycle_mutator_ops,
        retained.len() as u16,
    )
    .precision_faults
}

fn check_step_safety_invariants(
    vm: &Vm,
    snap: &StepSnapshot,
    prev_live: &BTreeSet<ObjRef>,
    out: &mut Vec<InvariantViolation>,
) -> BTreeSet<ObjRef> {
    let regs = [vm.fibers()[0].regs, vm.fibers()[1].regs];
    let view = PureHeapView {
        globals: vm.globals(),
        fiber_regs: &regs,
        active_fibers: vm.active_fibers(),
        slots: vm.arena().pure_slots(),
    };

    // 1. ZeroDanglingPointers (independent BFS + pre-sweep live check)
    let (live_now, dangling) = independent_bfs_check_dangling(&view);
    if !dangling.is_empty() {
        out.push(InvariantViolation {
            invariant: RuntimeInvariant::ZeroDanglingPointers,
            step: snap.step_index,
            detail: format!(
                "{} dangling reachable reference(s), first={:?}",
                dangling.len(),
                dangling[0]
            ),
        });
    } else if let ExecutedOp::Collector(CollectorOp::SweepSlot { slot }) = snap.executed_op {
        if let Some(prev_live_ref) = prev_live.iter().find(|r| r.slot == slot) {
            if !vm.arena().is_valid_ref(*prev_live_ref) {
                out.push(InvariantViolation {
                    invariant: RuntimeInvariant::ZeroDanglingPointers,
                    step: snap.step_index,
                    detail: format!(
                        "SweepSlot({slot}) reclaimed previously reachable {:?}",
                        prev_live_ref
                    ),
                });
            }
        }
    }

    // 2. WeakTricolorAndMarkCompleteness (monitor weak status + independent MarkTermFinishStw check)
    let in_marking = matches!(
        snap.phase,
        CollectorPhase::MarkStartStw
            | CollectorPhase::Marking
            | CollectorPhase::WaitingForMarkTerm
            | CollectorPhase::MarkTermStw
    );
    if in_marking && snap.invariants.weak_status == WeakStatus::Fatal {
        out.push(InvariantViolation {
            invariant: RuntimeInvariant::WeakTricolorAndMarkCompleteness,
            step: snap.step_index,
            detail: format!(
                "Weak tri-color invariant Fatal ({} unguarded edge(s))",
                snap.invariants.fatal_unguarded_edges.len()
            ),
        });
    }
    if matches!(
        snap.executed_op,
        ExecutedOp::Collector(CollectorOp::MarkTermFinishStw)
    ) {
        let non_black_live: Vec<ObjRef> = live_now
            .iter()
            .copied()
            .filter(|&r| vm.arena().color_of(r) != Some(TriColor::Black))
            .collect();
        if !non_black_live.is_empty() {
            out.push(InvariantViolation {
                invariant: RuntimeInvariant::WeakTricolorAndMarkCompleteness,
                step: snap.step_index,
                detail: format!(
                    "MarkTermFinishStw left {} reachable non-Black object(s), first={:?}",
                    non_black_live.len(),
                    non_black_live[0]
                ),
            });
        }
    }

    // 4. GenerationalCardTableCoverage (independent OldGen scan whenever generational mode is active)
    let uncovered_cards = independent_check_generational_card_coverage(vm.arena());
    if !uncovered_cards.is_empty() {
        out.push(InvariantViolation {
            invariant: RuntimeInvariant::GenerationalCardTableCoverage,
            step: snap.step_index,
            detail: format!(
                "OldGen->Nursery edge(s) in Clean card(s): {:?}",
                uncovered_cards
            ),
        });
    }

    live_now
}

fn check_cycle_end_invariants(snap: &StepSnapshot, out: &mut Vec<InvariantViolation>) {
    if let Some(ref cyc) = snap.cycle_end {
        for fault in &cyc.precision_faults {
            out.push(InvariantViolation {
                invariant: RuntimeInvariant::BoundedReclamationZeroLeaks,
                step: snap.step_index,
                detail: format!("cycle {} precision fault: {:?}", cyc.cycle, fault),
            });
        }
    }
}

/// Evaluates all 4 runtime invariants across a full tape execution with optional `BarrierMutation`.
pub fn verify_tape_invariants(
    tape: &ScheduleTape,
    policy: CollectorPolicy,
    extra_quiescent_cycles: u8,
    mutation: BarrierMutation,
) -> Result<SingleRunInvariantReport, String> {
    let mut vm = tape.build_vm(policy)?;
    if mutation != BarrierMutation::None {
        vm.set_barrier_mutation(mutation);
    }
    let mut violations = Vec::new();
    let init_snap = vm.initial_snapshot();
    let mut prev_live = BTreeSet::new();
    prev_live = check_step_safety_invariants(&vm, &init_snap, &prev_live, &mut violations);

    for &actor in &tape.actor_slots {
        let snap = match actor {
            ActorSlot::Collector => vm.step_collector()?,
            ActorSlot::CollectorRequestMinor => vm.step_collector_request_minor()?,
            ActorSlot::Mutator { fiber } => vm.step_mutator(fiber)?,
            ActorSlot::EditMutator { fiber } => vm.step_edit_mutator(fiber)?,
        };
        prev_live = check_step_safety_invariants(&vm, &snap, &prev_live, &mut violations);
        check_cycle_end_invariants(&snap, &mut violations);
    }

    for _ in 0..extra_quiescent_cycles {
        if vm.phase() != CollectorPhase::Idle || !vm.all_fibers_at_safepoint() {
            break;
        }
        let target_cycle = vm.cycle_index() + 1;
        while vm.can_step_collector() {
            let snap = vm.step_collector()?;
            prev_live = check_step_safety_invariants(&vm, &snap, &prev_live, &mut violations);
            check_cycle_end_invariants(&snap, &mut violations);
            if vm.cycle_index() == target_cycle && vm.phase() == CollectorPhase::Idle {
                break;
            }
        }
    }

    Ok(SingleRunInvariantReport {
        verification_scope: VERIFICATION_SCOPE_LABEL,
        policy,
        total_steps: vm.step_index(),
        violations,
    })
}

/// Evaluates all 4 runtime invariants on a preset (adapting via `resimulate_for_policy_with_mutation`
/// when `policy_override` differs from `spec.default_policy`).
pub fn verify_preset_invariants(
    preset: PresetId,
    policy_override: Option<CollectorPolicy>,
    mutation: BarrierMutation,
) -> Result<SingleRunInvariantReport, String> {
    let spec = build_preset(preset);
    let target_policy = policy_override.unwrap_or(spec.default_policy);
    let summary = if target_policy == spec.default_policy {
        run_raw_tape_with_mutation(&spec.tape, target_policy, 0, mutation)?
    } else {
        resimulate_for_policy_with_mutation(
            &spec.tape,
            Some(spec.default_policy),
            target_policy,
            true,
            mutation,
        )?
        .0
    };
    let mut executed_tape = spec.tape;
    executed_tape.actor_slots = summary.executed_actor_slots;
    verify_tape_invariants(&executed_tape, target_policy, 0, mutation)
}

/// Re-scoped imported-trace validator checking color monotonicity inside every cycle's marking
/// window (`White <= Gray <= Black`) and strictly increasing per-slot `epoch` across slot reuses.
pub fn verify_trace_v2_monotonicity(
    trace: &HeapGraphTraceV2,
) -> Result<(), Vec<TraceMonotonicityViolation>> {
    let mut violations = Vec::new();
    // Track maximum observed color per (cycle_index, alloc_seq) within each cycle's mark window.
    let mut cycle_max_color: BTreeMap<(u32, u32), TriColor> = BTreeMap::new();
    // Track last seen (epoch, alloc_seq) per occupied slot, plus whether slot was Free since last seen.
    let mut last_slot_identity: BTreeMap<u16, (u32, u32, bool)> = BTreeMap::new();

    for rec in &trace.steps {
        let in_mark_window = matches!(
            rec.phase.as_str(),
            "MarkStartStw" | "Marking" | "WaitingForMarkTerm" | "MarkTermStw"
        );
        let occupied_now: BTreeSet<u16> = rec.nodes.iter().map(|n| n.slot).collect();

        for (slot, entry) in &mut last_slot_identity {
            if !occupied_now.contains(slot) {
                entry.2 = true; // observed Free
            }
        }

        for node in &rec.nodes {
            if in_mark_window {
                let key = (rec.cycle_index, node.alloc_seq);
                if let Some(&prev_color) = cycle_max_color.get(&key) {
                    if node.color < prev_color {
                        violations.push(TraceMonotonicityViolation::NonMonotoneColor {
                            step: rec.step_index,
                            slot: node.slot,
                            alloc_seq: node.alloc_seq,
                            prev: prev_color,
                            next: node.color,
                        });
                    } else {
                        cycle_max_color.insert(key, node.color);
                    }
                } else {
                    cycle_max_color.insert(key, node.color);
                }
            }

            if let Some(&(prev_epoch, prev_seq, was_freed)) = last_slot_identity.get(&node.slot) {
                let reused = was_freed || node.alloc_seq != prev_seq;
                if reused && node.epoch <= prev_epoch {
                    violations.push(TraceMonotonicityViolation::NonIncreasingSlotEpoch {
                        step: rec.step_index,
                        slot: node.slot,
                        prev_epoch,
                        next_epoch: node.epoch,
                    });
                }
                last_slot_identity.insert(node.slot, (node.epoch, node.alloc_seq, false));
            } else {
                last_slot_identity.insert(node.slot, (node.epoch, node.alloc_seq, false));
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Canonical 3-slot (`A=0, B=1, C=2`), 2-fiber (`M0, M1`) small-scope initial VM for Layer A
/// exhaustive interleaving exploration.
fn build_small_scope_vm(policy: CollectorPolicy) -> Result<Vm, String> {
    let r = |slot: u16| ObjRef { slot, epoch: 1 };
    let initial_slots = vec![
        InitialSlotSpec {
            slot: 0,
            epoch: 1,
            alloc_seq: 0,
            label_id: 0,
            fields: [None, None, None, None],
        },
        InitialSlotSpec {
            slot: 1,
            epoch: 1,
            alloc_seq: 1,
            label_id: 1,
            fields: [Some(r(2)), None, None, None],
        },
        InitialSlotSpec {
            slot: 2,
            epoch: 1,
            alloc_seq: 2,
            label_id: 2,
            fields: [None, None, None, None],
        },
    ];
    let arena = Arena::from_initial_slots(3, &initial_slots)?;
    let mut globals = [None; NUM_GLOBALS];
    globals[0] = Some(r(0)); // G0 -> A
    globals[1] = Some(r(1)); // G1 -> B -> C

    let mut fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
    fiber_regs[0][0] = Some(r(0)); // M0.r0 = A
    fiber_regs[0][1] = Some(r(1)); // M0.r1 = B
    fiber_regs[1][0] = Some(r(0)); // M1.r0 = A

    let m0 = vec![
        LegalMutatorOp::PollSafepoint { fiber: 0 },
        LegalMutatorOp::LoadField {
            fiber: 0,
            dst_reg: 2,
            obj_reg: 1,
            field_idx: 0,
        },
        LegalMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 0,
            field_idx: 0,
            val_reg: Some(2),
        },
        LegalMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 1,
            field_idx: 0,
            val_reg: None,
        },
        LegalMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 2,
        },
    ];
    let m1 = vec![
        LegalMutatorOp::PollSafepoint { fiber: 1 },
        LegalMutatorOp::ClearReg {
            fiber: 1,
            dst_reg: 0,
        },
    ];

    Vm::new(policy, arena, 2, globals, fiber_regs, vec![m0, m1])
}

/// Depth-independent safety state memoization key derived from `TRICOLOR_STATE_V1` with
/// `step_index` (bytes 18..22) zeroed so BFS deduplicates identical safety states across depths
/// without losing shortest violating interleavings.
fn safety_state_memo_key(vm: &Vm) -> String {
    let mut raw = encode_state_v1_le(vm);
    if raw.len() >= 22 {
        raw[18..22].copy_from_slice(&0u32.to_le_bytes());
    }
    blake3_256_hex(&raw)
}

fn explore_policy_bfs(
    family_name: &'static str,
    policy: CollectorPolicy,
    max_depth: u8,
    stop_on_first_violation: bool,
) -> Result<ExhaustivePolicyResult, String> {
    let init_vm = build_small_scope_vm(policy)?;
    let init_snap = init_vm.initial_snapshot();
    let mut init_viols = Vec::new();
    let init_live =
        check_step_safety_invariants(&init_vm, &init_snap, &BTreeSet::new(), &mut init_viols);

    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(safety_state_memo_key(&init_vm));

    let mut queue: VecDeque<(Vm, BTreeSet<ObjRef>, Vec<ActorSlot>)> = VecDeque::new();
    queue.push_back((init_vm, init_live, Vec::new()));

    let mut states_explored: u64 = 1;
    let mut transitions_explored: u64 = 0;
    let mut mark_term_finishes_observed: u64 = 0;
    let mut sweep_slots_observed: u64 = 0;
    let mut completed_cycles_observed: u64 = 0;
    let mut violations: usize = init_viols.len();
    let mut first_violation: Option<InvariantViolation> = init_viols.into_iter().next();
    let mut shortest_violation_depth: Option<u8> = first_violation.as_ref().map(|_| 0);
    let mut shortest_violation_schedule: Vec<ActorSlot> = Vec::new();

    if stop_on_first_violation && violations > 0 {
        return Ok(ExhaustivePolicyResult {
            family_name,
            policy,
            states_explored,
            transitions_explored,
            mark_term_finishes_observed,
            sweep_slots_observed,
            completed_cycles_observed,
            violations,
            shortest_violation_depth,
            shortest_violation_schedule,
            first_violation,
        });
    }

    while let Some((vm, prev_live, path)) = queue.pop_front() {
        let depth = path.len() as u8;
        if depth >= max_depth {
            continue;
        }

        let mut actions = Vec::with_capacity(3);
        if vm.can_step_collector() {
            actions.push(ActorSlot::Collector);
        }
        for f in 0..vm.active_fibers() {
            if vm.can_step_mutator(f) {
                actions.push(ActorSlot::Mutator { fiber: f });
            }
        }

        for actor in actions {
            transitions_explored += 1;
            let mut next_vm = vm.clone();
            let snap = match actor {
                ActorSlot::Collector => next_vm.step_collector()?,
                ActorSlot::Mutator { fiber } => next_vm.step_mutator(fiber)?,
                _ => continue,
            };
            match snap.executed_op {
                ExecutedOp::Collector(CollectorOp::MarkTermFinishStw) => {
                    mark_term_finishes_observed += 1;
                }
                ExecutedOp::Collector(CollectorOp::SweepSlot { .. }) => {
                    sweep_slots_observed += 1;
                }
                _ => {}
            }
            if snap.cycle_end.is_some() {
                completed_cycles_observed += 1;
            }
            let mut step_viols = Vec::new();
            let next_live =
                check_step_safety_invariants(&next_vm, &snap, &prev_live, &mut step_viols);
            let mut next_path = path.clone();
            next_path.push(actor);

            if !step_viols.is_empty() {
                violations += step_viols.len();
                if first_violation.is_none() {
                    first_violation = step_viols.into_iter().next();
                    shortest_violation_depth = Some(next_path.len() as u8);
                    shortest_violation_schedule = next_path.clone();
                }
                if stop_on_first_violation {
                    return Ok(ExhaustivePolicyResult {
                        family_name,
                        policy,
                        states_explored,
                        transitions_explored,
                        mark_term_finishes_observed,
                        sweep_slots_observed,
                        completed_cycles_observed,
                        violations,
                        shortest_violation_depth,
                        shortest_violation_schedule,
                        first_violation,
                    });
                }
            }

            let key = safety_state_memo_key(&next_vm);
            if visited.insert(key) {
                states_explored += 1;
                queue.push_back((next_vm, next_live, next_path));
            }
        }
    }

    Ok(ExhaustivePolicyResult {
        family_name,
        policy,
        states_explored,
        transitions_explored,
        mark_term_finishes_observed,
        sweep_slots_observed,
        completed_cycles_observed,
        violations,
        shortest_violation_depth,
        shortest_violation_schedule,
        first_violation,
    })
}

/// Layer A: Small-scope exhaustive BFS exploration (3 slots, 2 fibers, 100% of enabled
/// interleavings up to `max_depth`, safety invariants only for sound state-digest memoization).
pub fn run_exhaustive_small_scope_check(
    max_depth: u8,
) -> Result<ExhaustiveSmallScopeReport, String> {
    if !(MIN_EXHAUSTIVE_DEPTH..=MAX_EXHAUSTIVE_DEPTH).contains(&max_depth) {
        return Err(format!(
            "exhaustive depth {max_depth} outside valid range {MIN_EXHAUSTIVE_DEPTH}..={MAX_EXHAUSTIVE_DEPTH}"
        ));
    }

    let sound_specs: [(&'static str, CollectorPolicy); 4] = [
        ("DijkstraInsert-IU", DIJKSTRA_IU_POLICY),
        ("YuasaDelete-SATB", YUASA_SATB_POLICY),
        ("Go18HybridConditional", GO18_HYBRID_POLICY),
        ("HybridUnconditional", HYBRID_UNCONDITIONAL_POLICY),
    ];

    let mut sound_families = Vec::with_capacity(sound_specs.len());
    let mut exhaustive_sound_violations = 0usize;
    for &(name, pol) in &sound_specs {
        let res = explore_policy_bfs(name, pol, max_depth, false)?;
        exhaustive_sound_violations += res.violations;
        sound_families.push(res);
    }

    let none_policy = CollectorPolicy {
        barrier: HeapBarrierKind::None,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let unsound_none_result = explore_policy_bfs("None-Unsound", none_policy, max_depth, true)?;
    let exhaustive_unsound_falsified = unsound_none_result.violations > 0;

    Ok(ExhaustiveSmallScopeReport {
        max_depth,
        sound_families,
        unsound_none_result,
        exhaustive_sound_violations,
        exhaustive_unsound_falsified,
    })
}

fn run_sampled_non_generational_schedule(
    rng: &mut SplitMix64,
    policy: CollectorPolicy,
) -> Result<(u32, Option<InvariantViolation>), String> {
    let total_slots = 8 + (rng.next_bounded(9) as u16); // 8..=16
    let active_fibers: u8 = if rng.next_bounded(4) == 0 { 1 } else { 2 };
    let init_occ = 3 + (rng.next_bounded(3) as u16);

    let mut initial_slots = Vec::with_capacity(usize::from(init_occ));
    for s in 0..init_occ {
        let mut fields = [None; NUM_OBJECT_FIELDS];
        if s + 1 < init_occ && rng.next_bounded(3) != 0 {
            fields[0] = Some(ObjRef {
                slot: s + 1,
                epoch: 1,
            });
        }
        initial_slots.push(InitialSlotSpec {
            slot: s,
            epoch: 1,
            alloc_seq: u32::from(s),
            label_id: s,
            fields,
        });
    }

    let mut initial_globals = [None; NUM_GLOBALS];
    let pinned_globals = init_occ.min(3);
    for g in 0..pinned_globals {
        initial_globals[usize::from(g)] = Some(ObjRef { slot: g, epoch: 1 });
    }

    let mut initial_fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
    for (f, reg_bank) in initial_fiber_regs
        .iter_mut()
        .enumerate()
        .take(usize::from(active_fibers))
    {
        reg_bank[0] = Some(ObjRef {
            slot: (f as u16) % pinned_globals,
            epoch: 1,
        });
    }

    let mut alloc_budget = total_slots.saturating_sub(init_occ);
    let mut fiber_programs = Vec::with_capacity(usize::from(active_fibers));
    for f in 0..active_fibers {
        let mut prog = Vec::new();
        let mut valid_regs = [false; NUM_FIBER_REGS];
        valid_regs[0] = true;
        let body_len = 8 + (rng.next_bounded(10) as usize);
        for k in 0..body_len {
            if k > 0 && k.is_multiple_of(4) {
                prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
            }
            let roll = rng.next_bounded(100);
            if roll < 18 && alloc_budget > 0 {
                let dst = rng.next_bounded(NUM_FIBER_REGS as u32) as u8;
                prog.push(LegalMutatorOp::Alloc {
                    fiber: f,
                    dst_reg: dst,
                    label_id: 50 + alloc_budget,
                });
                valid_regs[usize::from(dst)] = true;
                alloc_budget -= 1;
            } else if roll < 40 {
                let g = rng.next_bounded(u32::from(pinned_globals)) as u8;
                let dst = rng.next_bounded(NUM_FIBER_REGS as u32) as u8;
                prog.push(LegalMutatorOp::LoadGlobal {
                    fiber: f,
                    dst_reg: dst,
                    global_idx: g,
                });
                valid_regs[usize::from(dst)] = true;
            } else if roll < 65 {
                if let Some(obj_r) = (0..NUM_FIBER_REGS).find(|&r| valid_regs[r]) {
                    let field_idx = rng.next_bounded(NUM_OBJECT_FIELDS as u32) as u8;
                    let val_reg = if rng.next_bounded(10) < 7 {
                        Some(rng.next_bounded(NUM_FIBER_REGS as u32) as u8)
                    } else {
                        None
                    };
                    prog.push(LegalMutatorOp::StoreField {
                        fiber: f,
                        obj_reg: obj_r as u8,
                        field_idx,
                        val_reg,
                    });
                } else {
                    prog.push(LegalMutatorOp::ComputeStep { fiber: f });
                }
            } else if roll < 80 {
                if let Some(obj_r) = (0..NUM_FIBER_REGS).find(|&r| valid_regs[r]) {
                    let dst = 1 + (rng.next_bounded((NUM_FIBER_REGS - 1) as u32) as u8);
                    let field_idx = rng.next_bounded(NUM_OBJECT_FIELDS as u32) as u8;
                    prog.push(LegalMutatorOp::LoadField {
                        fiber: f,
                        dst_reg: dst,
                        obj_reg: obj_r as u8,
                        field_idx,
                    });
                    valid_regs[usize::from(dst)] = false;
                } else {
                    prog.push(LegalMutatorOp::ComputeStep { fiber: f });
                }
            } else if roll < 92 {
                let g = 4 + (rng.next_bounded(4) as u8);
                let src_reg = if rng.next_bounded(10) < 6 {
                    Some(rng.next_bounded(NUM_FIBER_REGS as u32) as u8)
                } else {
                    None
                };
                prog.push(LegalMutatorOp::StoreGlobal {
                    fiber: f,
                    global_idx: g,
                    src_reg,
                });
            } else {
                let dst = 1 + (rng.next_bounded((NUM_FIBER_REGS - 1) as u32) as u8);
                prog.push(LegalMutatorOp::ClearReg {
                    fiber: f,
                    dst_reg: dst,
                });
                valid_regs[usize::from(dst)] = false;
            }
        }
        prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
        fiber_programs.push(prog);
    }

    let arena = Arena::from_initial_slots(total_slots, &initial_slots)?;
    let mut vm = Vm::new(
        policy,
        arena,
        active_fibers,
        initial_globals,
        initial_fiber_regs,
        fiber_programs,
    )?;

    let mut violations = Vec::new();
    let init_snap = vm.initial_snapshot();
    let mut prev_live =
        check_step_safety_invariants(&vm, &init_snap, &BTreeSet::new(), &mut violations);
    let mut cycles_completed = 0u32;
    let mut steps_taken = 0u32;

    // Run until all mutators finish and at least 1 active cycle completes, plus 1 quiescent drain cycle.
    while steps_taken < 512 && violations.is_empty() {
        let can_c = vm.can_step_collector();
        let runnable: Vec<u8> = (0..active_fibers)
            .filter(|&f| vm.can_step_mutator(f))
            .collect();
        if !can_c && runnable.is_empty() {
            break;
        }
        if runnable.is_empty() && vm.phase() == CollectorPhase::Idle && cycles_completed >= 2 {
            break;
        }
        let step_c = if runnable.is_empty() {
            true
        } else if !can_c {
            false
        } else {
            rng.next_bounded(100) < 48
        };

        let snap = if step_c {
            vm.step_collector()?
        } else {
            let f = runnable[(rng.next_bounded(runnable.len() as u32)) as usize];
            vm.step_mutator(f)?
        };
        steps_taken += 1;
        prev_live = check_step_safety_invariants(&vm, &snap, &prev_live, &mut violations);
        check_cycle_end_invariants(&snap, &mut violations);
        if snap.cycle_end.is_some() {
            cycles_completed += 1;
        }
    }

    Ok((cycles_completed, violations.into_iter().next()))
}

/// Layer B: Sampled runtime invariant certificate across all 16 sound non-generational cells,
/// generational schedules (`card_shift = 2` and `3`), and all 24 unsound cells.
pub fn run_sampled_matrix_certificate(
    schedules_per_sound_cell: u32,
    seed: u64,
) -> Result<SampledMatrixReport, String> {
    if schedules_per_sound_cell == 0 || schedules_per_sound_cell > 1_000 {
        return Err(format!(
            "schedules_per_sound_cell {schedules_per_sound_cell} outside valid range 1..=1000"
        ));
    }

    let mut sound_cells = Vec::new();
    let mut unsound_cells = Vec::new();
    for pol in CollectorPolicy::all_40_cells() {
        match pol.classify() {
            CellSoundness::Sound => sound_cells.push(pol),
            CellSoundness::Unsound { witness } => unsound_cells.push((pol, witness)),
        }
    }

    let mut rng = SplitMix64::new(seed);
    let mut sound_cells_verified = 0usize;
    let mut total_sound_schedules = 0u32;
    let mut total_sound_cycles = 0u32;
    let mut sound_violations = 0usize;
    let mut first_sound_violation = None;

    for &pol in &sound_cells {
        let mut cell_ok = true;
        for _ in 0..schedules_per_sound_cell {
            let (cycles, maybe_viol) = run_sampled_non_generational_schedule(&mut rng, pol)?;
            total_sound_schedules += 1;
            total_sound_cycles += cycles;
            if let Some(v) = maybe_viol {
                cell_ok = false;
                sound_violations += 1;
                if first_sound_violation.is_none() {
                    first_sound_violation = Some(v);
                }
            }
        }
        if cell_ok {
            sound_cells_verified += 1;
        }
    }

    // Generational sound schedules across card_shift = 2 and card_shift = 3
    let gen_runs = schedules_per_sound_cell.clamp(4, 16);
    let mut generational_schedules = 0u32;
    let mut generational_violations = 0usize;
    let mut first_generational_violation = None;

    for idx in 0..gen_runs {
        let card_shift = if idx % 2 == 0 { 2 } else { 3 };
        let gen_cfg = PacingWorkloadConfig {
            seed: seed.wrapping_add(u64::from(idx) * 0x9E37_79B9),
            card_shift,
            total_slots: 32,
            nursery_slots: 8,
            target_mutator_ops: 80,
            max_steps: 512,
            strategy: PacingStrategy::default_proportional_assist(),
            ..PacingWorkloadConfig::default()
        };
        let base_tape = build_generational_workload_tape(&gen_cfg)?;
        let paced = run_paced_simulation_on_tape(&gen_cfg, &base_tape)?;
        let inv_rep = verify_tape_invariants(
            &paced.generated_tape,
            gen_cfg.policy,
            0,
            BarrierMutation::None,
        )?;
        generational_schedules += 1;
        if !inv_rep.is_green() {
            generational_violations += inv_rep.violations.len();
            if first_generational_violation.is_none() {
                first_generational_violation = inv_rep.violations.into_iter().next();
            }
        }
    }

    // Falsify all 24/24 unsound non-generational cells against their canonical legal witness tapes
    let unsound_cells_tested = unsound_cells.len();
    let mut unsound_cells_falsified = 0usize;
    for &(unsound_pol, witness) in &unsound_cells {
        let preset_id = PresetId::for_witness(witness);
        let rep = verify_preset_invariants(preset_id, Some(unsound_pol), BarrierMutation::None)?;
        if !rep.is_green() {
            unsound_cells_falsified += 1;
        }
    }

    Ok(SampledMatrixReport {
        seed,
        schedules_per_sound_cell,
        sound_cells_verified,
        total_sound_schedules,
        total_sound_cycles,
        sound_violations,
        generational_schedules,
        generational_violations,
        unsound_cells_tested,
        unsound_cells_falsified,
        first_sound_violation,
        first_generational_violation,
    })
}

fn compute_certificate_digest_hex(
    exhaustive: &ExhaustiveSmallScopeReport,
    sampled: &SampledMatrixReport,
) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"TRICOLOR_INV_CERT_V1\0");
    buf.extend_from_slice(&sampled.seed.to_le_bytes());
    buf.extend_from_slice(&sampled.schedules_per_sound_cell.to_le_bytes());
    buf.push(exhaustive.max_depth);
    buf.extend_from_slice(&(exhaustive.exhaustive_sound_violations as u32).to_le_bytes());
    buf.push(u8::from(exhaustive.exhaustive_unsound_falsified));
    for fam in &exhaustive.sound_families {
        buf.extend_from_slice(&fam.states_explored.to_le_bytes());
        buf.extend_from_slice(&fam.transitions_explored.to_le_bytes());
        buf.extend_from_slice(&fam.mark_term_finishes_observed.to_le_bytes());
        buf.extend_from_slice(&fam.sweep_slots_observed.to_le_bytes());
        buf.extend_from_slice(&fam.completed_cycles_observed.to_le_bytes());
        buf.extend_from_slice(&(fam.violations as u32).to_le_bytes());
    }
    buf.extend_from_slice(&exhaustive.unsound_none_result.states_explored.to_le_bytes());
    buf.push(
        exhaustive
            .unsound_none_result
            .shortest_violation_depth
            .unwrap_or(0),
    );
    buf.extend_from_slice(&(sampled.sound_cells_verified as u32).to_le_bytes());
    buf.extend_from_slice(&sampled.total_sound_schedules.to_le_bytes());
    buf.extend_from_slice(&sampled.total_sound_cycles.to_le_bytes());
    buf.extend_from_slice(&(sampled.sound_violations as u32).to_le_bytes());
    buf.extend_from_slice(&sampled.generational_schedules.to_le_bytes());
    buf.extend_from_slice(&(sampled.generational_violations as u32).to_le_bytes());
    buf.extend_from_slice(&(sampled.unsound_cells_tested as u32).to_le_bytes());
    buf.extend_from_slice(&(sampled.unsound_cells_falsified as u32).to_le_bytes());
    blake3_256_hex(&buf)
}

/// Runs both Layer A (small-scope exhaustive BFS) and Layer B (sampled 40-cell + generational
/// runtime invariant certificate) and produces a deterministic `BLAKE3-256` certificate digest.
pub fn run_invariant_certificate(
    seed: u64,
    schedules_per_sound_cell: u32,
    exhaustive_depth: u8,
) -> Result<InvariantCertificateReport, String> {
    let exhaustive = run_exhaustive_small_scope_check(exhaustive_depth)?;
    let sampled = run_sampled_matrix_certificate(schedules_per_sound_cell, seed)?;
    let certificate_digest_hex = compute_certificate_digest_hex(&exhaustive, &sampled);
    Ok(InvariantCertificateReport {
        verification_scope: VERIFICATION_SCOPE_LABEL,
        exhaustive,
        sampled,
        certificate_digest_hex,
    })
}

fn encode_violation_json(v: &InvariantViolation) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "invariant".into(),
        JsonValue::Str(v.invariant.as_str().to_string()),
    );
    m.insert("step".into(), JsonValue::Int(i64::from(v.step)));
    m.insert("detail".into(), JsonValue::Str(v.detail.clone()));
    JsonValue::Object(m)
}

fn encode_exhaustive_policy_json(r: &ExhaustivePolicyResult) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "family_name".into(),
        JsonValue::Str(r.family_name.to_string()),
    );
    m.insert(
        "states_explored".into(),
        JsonValue::Int(r.states_explored as i64),
    );
    m.insert(
        "transitions_explored".into(),
        JsonValue::Int(r.transitions_explored as i64),
    );
    m.insert(
        "mark_term_finishes_observed".into(),
        JsonValue::Int(r.mark_term_finishes_observed as i64),
    );
    m.insert(
        "sweep_slots_observed".into(),
        JsonValue::Int(r.sweep_slots_observed as i64),
    );
    m.insert(
        "completed_cycles_observed".into(),
        JsonValue::Int(r.completed_cycles_observed as i64),
    );
    m.insert("violations".into(), JsonValue::Int(r.violations as i64));
    m.insert(
        "shortest_violation_depth".into(),
        r.shortest_violation_depth
            .map_or(JsonValue::Null, |d| JsonValue::Int(i64::from(d))),
    );
    JsonValue::Object(m)
}

pub fn format_invariant_certificate_json(report: &InvariantCertificateReport) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "verification_scope".into(),
        JsonValue::Str(report.verification_scope.to_string()),
    );
    root.insert("is_green".into(), JsonValue::Bool(report.is_green()));
    root.insert(
        "certificate_digest_hex".into(),
        JsonValue::Str(report.certificate_digest_hex.clone()),
    );

    let mut exh = BTreeMap::new();
    exh.insert(
        "max_depth".into(),
        JsonValue::Int(i64::from(report.exhaustive.max_depth)),
    );
    exh.insert(
        "exhaustive_sound_violations".into(),
        JsonValue::Int(report.exhaustive.exhaustive_sound_violations as i64),
    );
    exh.insert(
        "exhaustive_unsound_falsified".into(),
        JsonValue::Bool(report.exhaustive.exhaustive_unsound_falsified),
    );
    exh.insert(
        "sound_families".into(),
        JsonValue::Array(
            report
                .exhaustive
                .sound_families
                .iter()
                .map(encode_exhaustive_policy_json)
                .collect(),
        ),
    );
    exh.insert(
        "unsound_none_result".into(),
        encode_exhaustive_policy_json(&report.exhaustive.unsound_none_result),
    );
    root.insert("exhaustive_layer".into(), JsonValue::Object(exh));

    let mut smp = BTreeMap::new();
    smp.insert(
        "seed_hex".into(),
        JsonValue::Str(format!("0x{:016x}", report.sampled.seed)),
    );
    smp.insert(
        "schedules_per_sound_cell".into(),
        JsonValue::Int(i64::from(report.sampled.schedules_per_sound_cell)),
    );
    smp.insert(
        "sound_cells_verified".into(),
        JsonValue::Int(report.sampled.sound_cells_verified as i64),
    );
    smp.insert(
        "total_sound_schedules".into(),
        JsonValue::Int(i64::from(report.sampled.total_sound_schedules)),
    );
    smp.insert(
        "total_sound_cycles".into(),
        JsonValue::Int(i64::from(report.sampled.total_sound_cycles)),
    );
    smp.insert(
        "sound_violations".into(),
        JsonValue::Int(report.sampled.sound_violations as i64),
    );
    smp.insert(
        "generational_schedules".into(),
        JsonValue::Int(i64::from(report.sampled.generational_schedules)),
    );
    smp.insert(
        "generational_violations".into(),
        JsonValue::Int(report.sampled.generational_violations as i64),
    );
    smp.insert(
        "unsound_cells_tested".into(),
        JsonValue::Int(report.sampled.unsound_cells_tested as i64),
    );
    smp.insert(
        "unsound_cells_falsified".into(),
        JsonValue::Int(report.sampled.unsound_cells_falsified as i64),
    );
    root.insert("sampled_layer".into(), JsonValue::Object(smp));

    serialize_json(&JsonValue::Object(root))
}

pub fn format_single_run_invariants_json(report: &SingleRunInvariantReport) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "verification_scope".into(),
        JsonValue::Str(report.verification_scope.to_string()),
    );
    root.insert("is_green".into(), JsonValue::Bool(report.is_green()));
    root.insert(
        "total_steps".into(),
        JsonValue::Int(i64::from(report.total_steps)),
    );
    root.insert(
        "violation_count".into(),
        JsonValue::Int(report.violations.len() as i64),
    );
    root.insert(
        "violations".into(),
        JsonValue::Array(
            report
                .violations
                .iter()
                .map(encode_violation_json)
                .collect(),
        ),
    );
    serialize_json(&JsonValue::Object(root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arena::GenerationalConfig;

    #[test]
    fn live_vm_injected_untracked_black_slot_triggers_bounded_reclamation_zero_leaks() {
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
            .expect("inject synthetic black slot");
        vm.step_collector().expect("req mark term");
        vm.step_collector().expect("finish mark term");
        let _s0 = vm.step_collector().expect("sweep slot 0");
        let s1 = vm.step_collector().expect("sweep slot 1");

        let mut violations = Vec::new();
        check_cycle_end_invariants(&s1, &mut violations);
        assert!(
            violations.iter().any(|v| {
                v.invariant == RuntimeInvariant::BoundedReclamationZeroLeaks
                    && v.detail.contains("OverRetainedGarbage")
            }),
            "injected untracked black object {injected:?} must trigger BoundedReclamationZeroLeaks: {:?}",
            violations
        );
    }

    #[test]
    fn generational_config_sanity_check() {
        let cfg = GenerationalConfig {
            nursery_slots: 4,
            card_shift: 2,
            promotion_age: 1,
            card_barrier_enabled: true,
        };
        assert!(cfg.validate(16).is_ok());
    }
}
