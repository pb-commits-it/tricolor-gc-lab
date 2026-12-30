use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::arena::{
    GenerationalConfig, InitialSlotSpec, ObjRef, MAX_CLI_SLOTS, MAX_FIBERS_CAPACITY,
    NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use crate::counterfactual::{resimulate_for_policy, run_raw_tape, ActorSlot, ScheduleTape};
use crate::json::{serialize_json, JsonValue};
use crate::monitor::StrongStatus;
use crate::policy::{CellSoundness, CollectorPolicy};
use crate::presets::{build_preset, PresetId};
use crate::replay::{
    encode_mutator_op_json, encode_obj_ref_json, encode_policy_json, encode_tape_arena_json,
};
use crate::rng::SplitMix64;
use crate::vm::{CollectorPhase, ExecutedOp, FiberScanState, LegalMutatorOp, ShadeCause, VmFault};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuzzConfig {
    pub seed: u64,
    pub completed_schedules: u32,
    pub negative_controls: bool,
    pub max_slots: u16,
    pub max_steps: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FuzzCoverage {
    pub dijkstra_shades_observed: u64,
    pub yuasa_shades_observed: u64,
    pub black_to_white_strong_breaches_observed: u64,
    pub unscanned_fiber_interleavings_observed: u64,
    pub scanned_fiber_interleavings_observed: u64,
    pub mark_term_aborts_observed: u64,
    pub multi_cycle_runs_completed: u64,
    pub two_fiber_schedules_completed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedFailure {
    pub schedule_seed: u64,
    pub policy: CollectorPolicy,
    pub original_steps: usize,
    pub minimized_steps: usize,
    pub fixture_id: String,
    pub fixture_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzReport {
    pub seed: u64,
    pub sound_cells_tested: usize,
    pub completed_sweep_schedules: u32,
    pub total_completed_major_cycles: u64,
    pub oom_schedules: u32,
    pub timeout_schedules: u32,
    pub incomplete_schedules: u32,
    pub sound_safety_faults: usize,
    pub sound_precision_faults: usize,
    pub negative_controls_tested: usize,
    pub negative_controls_caught: usize,
    pub coverage: FuzzCoverage,
    pub retained_failures: Vec<RetainedFailure>,
}

impl FuzzReport {
    pub fn is_green(&self, cfg: &FuzzConfig) -> bool {
        let neg_ok = !cfg.negative_controls
            || (self.negative_controls_tested == 24 && self.negative_controls_caught == 24);
        self.sound_cells_tested == 16
            && self.completed_sweep_schedules >= cfg.completed_schedules
            && self.incomplete_schedules == 0
            && self.timeout_schedules == 0
            && self.sound_safety_faults == 0
            && self.sound_precision_faults == 0
            && neg_ok
            && self.retained_failures.is_empty()
    }
}

struct GeneratedArenaAndProgram {
    total_slots: u16,
    active_fibers: u8,
    initial_slots: Vec<InitialSlotSpec>,
    globals: [Option<ObjRef>; NUM_GLOBALS],
    fiber_regs: [[Option<ObjRef>; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
    programs: Vec<Vec<LegalMutatorOp>>,
}

fn generate_capability_program_and_arena(
    rng: &mut SplitMix64,
    max_slots: u16,
    force_oom: bool,
) -> GeneratedArenaAndProgram {
    let capped_max = max_slots.clamp(6, MAX_CLI_SLOTS);
    let total_slots = if force_oom {
        4
    } else {
        6 + (rng.next_bounded(u32::from(capped_max - 5)) as u16)
    };
    let active_fibers: u8 = if !force_oom && rng.next_bounded(10) < 7 {
        2
    } else {
        1
    };

    let init_occ = if force_oom {
        2u16
    } else {
        (total_slots / 2).clamp(3, 8)
    };

    let mut initial_slots = Vec::with_capacity(usize::from(init_occ));
    for s in 0..init_occ {
        let mut fields = [None; NUM_OBJECT_FIELDS];
        for f_slot in &mut fields {
            if rng.next_bounded(10) < 4 {
                let target_slot = rng.next_bounded(u32::from(init_occ)) as u16;
                *f_slot = Some(ObjRef {
                    slot: target_slot,
                    epoch: 1,
                });
            }
        }
        initial_slots.push(InitialSlotSpec {
            slot: s,
            epoch: 1,
            alloc_seq: u32::from(s),
            label_id: s,
            fields,
        });
    }

    let mut globals = [None; NUM_GLOBALS];
    let rooted_count = init_occ.min(4);
    for (g, g_slot) in globals
        .iter_mut()
        .enumerate()
        .take(usize::from(rooted_count))
    {
        *g_slot = Some(ObjRef {
            slot: g as u16,
            epoch: 1,
        });
    }

    let mut fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
    for (f_idx, regs) in fiber_regs
        .iter_mut()
        .enumerate()
        .take(usize::from(active_fibers))
    {
        let start_slot = (f_idx as u16) % init_occ;
        regs[0] = Some(ObjRef {
            slot: start_slot,
            epoch: 1,
        });
    }

    let mut alloc_budget: u16 = if force_oom {
        total_slots + 2
    } else {
        total_slots.saturating_sub(init_occ)
    };

    let mut programs = Vec::with_capacity(usize::from(active_fibers));
    for f in 0..active_fibers {
        let mut prog = Vec::new();
        let mut reg_guaranteed_valid = [false; NUM_FIBER_REGS];
        reg_guaranteed_valid[0] = true; // Initialized above!

        let body_len = if force_oom {
            usize::from(alloc_budget) + 2
        } else {
            6 + (rng.next_bounded(9) as usize)
        };

        for step_k in 0..body_len {
            if !force_oom && step_k > 0 && step_k.is_multiple_of(4) {
                prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
            }

            if force_oom && alloc_budget > 0 {
                let dst = (step_k % NUM_FIBER_REGS) as u8;
                prog.push(LegalMutatorOp::Alloc {
                    fiber: f,
                    dst_reg: dst,
                    label_id: 100 + (step_k as u16),
                });
                let g_idx = (step_k % NUM_GLOBALS) as u8;
                prog.push(LegalMutatorOp::StoreGlobal {
                    fiber: f,
                    global_idx: g_idx,
                    src_reg: Some(dst),
                });
                reg_guaranteed_valid[usize::from(dst)] = true;
                alloc_budget -= 1;
                continue;
            }

            let choice = rng.next_bounded(100);
            if choice < 18 && alloc_budget > 0 {
                let dst = (rng.next_bounded(NUM_FIBER_REGS as u32)) as u8;
                prog.push(LegalMutatorOp::Alloc {
                    fiber: f,
                    dst_reg: dst,
                    label_id: 50 + alloc_budget,
                });
                reg_guaranteed_valid[usize::from(dst)] = true;
                alloc_budget -= 1;
            } else if choice < 38 {
                let g_idx = rng.next_bounded(u32::from(rooted_count)) as u8;
                let dst = (rng.next_bounded(NUM_FIBER_REGS as u32)) as u8;
                prog.push(LegalMutatorOp::LoadGlobal {
                    fiber: f,
                    dst_reg: dst,
                    global_idx: g_idx,
                });
                reg_guaranteed_valid[usize::from(dst)] = true;
            } else if choice < 58 {
                if let Some(obj_r) = (0..NUM_FIBER_REGS).find(|&r| reg_guaranteed_valid[r]) {
                    let field_idx = rng.next_bounded(NUM_OBJECT_FIELDS as u32) as u8;
                    let val_reg = if rng.next_bounded(10) < 7 {
                        Some((rng.next_bounded(NUM_FIBER_REGS as u32)) as u8)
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
                    prog.push(LegalMutatorOp::LoadGlobal {
                        fiber: f,
                        dst_reg: 0,
                        global_idx: 0,
                    });
                    reg_guaranteed_valid[0] = true;
                }
            } else if choice < 74 {
                if let Some(obj_r) = (0..NUM_FIBER_REGS).find(|&r| reg_guaranteed_valid[r]) {
                    // Load into a scratch register (> 0) so r0 stays valid!
                    let dst = 1 + (rng.next_bounded((NUM_FIBER_REGS - 1) as u32) as u8);
                    let field_idx = rng.next_bounded(NUM_OBJECT_FIELDS as u32) as u8;
                    prog.push(LegalMutatorOp::LoadField {
                        fiber: f,
                        dst_reg: dst,
                        obj_reg: obj_r as u8,
                        field_idx,
                    });
                    reg_guaranteed_valid[usize::from(dst)] = false;
                } else {
                    prog.push(LegalMutatorOp::ComputeStep { fiber: f });
                }
            } else if choice < 86 {
                // Keep G0..G3 non-null so guaranteed-valid LoadGlobal roots stay anchored; mutate G4..G7 freely.
                let g_idx = 4 + (rng.next_bounded(4) as u8);
                let src_reg = if rng.next_bounded(10) < 7 {
                    Some((rng.next_bounded(NUM_FIBER_REGS as u32)) as u8)
                } else {
                    None
                };
                prog.push(LegalMutatorOp::StoreGlobal {
                    fiber: f,
                    global_idx: g_idx,
                    src_reg,
                });
            } else if choice < 94 {
                let dst = 1 + (rng.next_bounded((NUM_FIBER_REGS - 1) as u32) as u8);
                prog.push(LegalMutatorOp::ClearReg {
                    fiber: f,
                    dst_reg: dst,
                });
                reg_guaranteed_valid[usize::from(dst)] = false;
            } else {
                prog.push(LegalMutatorOp::ComputeStep { fiber: f });
            }
        }
        prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
        programs.push(prog);
    }

    GeneratedArenaAndProgram {
        total_slots,
        active_fibers,
        initial_slots,
        globals,
        fiber_regs,
        programs,
    }
}

enum SingleScheduleOutcome {
    Completed {
        cycles: u32,
        tape: Box<ScheduleTape>,
        safety_faults: usize,
        precision_faults: usize,
    },
    OutOfMemory {
        safety_faults: usize,
        precision_faults: usize,
    },
    Timeout,
    Incomplete,
}

fn execute_generated_schedule(
    rng: &mut SplitMix64,
    policy: CollectorPolicy,
    max_slots: u16,
    max_steps: u32,
    force_oom: bool,
    want_second_cycle: bool,
    coverage: &mut FuzzCoverage,
) -> Result<SingleScheduleOutcome, String> {
    let gen = generate_capability_program_and_arena(rng, max_slots, force_oom);
    let total_slots = gen.total_slots;
    let active_fibers = gen.active_fibers;
    let mut tape = ScheduleTape {
        total_slots,
        active_fibers,
        generational: None,
        initial_slots: gen.initial_slots,
        initial_globals: gen.globals,
        initial_fiber_regs: gen.fiber_regs,
        fiber_programs: gen.programs,
        actor_slots: Vec::new(),
    };

    let mut vm = tape.build_vm(policy)?;
    let mut safety_faults = 0usize;
    let mut precision_faults = 0usize;
    let mut hit_oom = false;
    let mut completed_cycles = 0u32;
    let target_cycles: u32 = if !force_oom && want_second_cycle {
        2
    } else {
        1
    };

    while vm.step_index() < max_steps {
        if completed_cycles >= target_cycles && vm.phase() == CollectorPhase::Idle {
            let any_runnable = (0..active_fibers).any(|f| vm.can_step_mutator(f));
            if !any_runnable {
                break;
            }
        }

        let reserve_for_drain = u32::from(total_slots) * 3 + 16;
        let must_drain_collector = vm.step_index().saturating_add(reserve_for_drain) >= max_steps;

        let runnable_fibers: Vec<u8> = (0..active_fibers)
            .filter(|&f| vm.can_step_mutator(f))
            .collect();
        let can_c = vm.can_step_collector()
            && (vm.phase() != CollectorPhase::Idle || completed_cycles < target_cycles);

        if !can_c && runnable_fibers.is_empty() {
            break;
        }

        let step_collector_now = if !can_c {
            false
        } else if runnable_fibers.is_empty() || must_drain_collector {
            true
        } else if vm.phase() == CollectorPhase::Idle {
            // Start Cycle 1 right away so mutator ops execute concurrently with Marking!
            true
        } else {
            rng.next_bounded(100) < 45
        };

        let snap = if step_collector_now {
            tape.actor_slots.push(ActorSlot::Collector);
            vm.step_collector()?
        } else {
            let pick = runnable_fibers[rng.next_bounded(runnable_fibers.len() as u32) as usize];
            let was_unscanned =
                vm.fibers()[usize::from(pick)].barrier_scan_state == FiberScanState::Unscanned;
            let in_mark = matches!(
                vm.phase(),
                CollectorPhase::Marking | CollectorPhase::WaitingForMarkTerm
            );
            tape.actor_slots.push(ActorSlot::Mutator { fiber: pick });
            let s = vm.step_mutator(pick)?;
            if in_mark {
                if was_unscanned {
                    coverage.unscanned_fiber_interleavings_observed += 1;
                } else {
                    coverage.scanned_fiber_interleavings_observed += 1;
                }
            }
            s
        };

        if snap.invariants.strong_status == StrongStatus::Breach {
            coverage.black_to_white_strong_breaches_observed += 1;
        }
        if matches!(
            snap.executed_op,
            ExecutedOp::Collector(crate::vm::CollectorOp::MarkTermAbortStw)
        ) {
            coverage.mark_term_aborts_observed += 1;
        }
        safety_faults += snap.newly_classified_faults.len();
        if let Some(ref cyc) = snap.cycle_end {
            precision_faults += cyc.precision_faults.len();
            completed_cycles += 1;
        }
        if matches!(snap.fiber_fault, Some(VmFault::OutOfMemory)) {
            hit_oom = true;
            break;
        }
    }

    for cause in vm.shade_causes().values() {
        match cause {
            ShadeCause::DijkstraHalf { .. } => coverage.dijkstra_shades_observed += 1,
            ShadeCause::YuasaHalf { .. } => coverage.yuasa_shades_observed += 1,
            _ => {}
        }
    }

    if hit_oom {
        return Ok(SingleScheduleOutcome::OutOfMemory {
            safety_faults,
            precision_faults,
        });
    }
    if completed_cycles == 0 {
        if vm.step_index() >= max_steps {
            return Ok(SingleScheduleOutcome::Timeout);
        }
        return Ok(SingleScheduleOutcome::Incomplete);
    }
    if vm.phase() != CollectorPhase::Idle {
        if vm.step_index() >= max_steps {
            return Ok(SingleScheduleOutcome::Timeout);
        }
        return Ok(SingleScheduleOutcome::Incomplete);
    }

    if completed_cycles >= 2 {
        coverage.multi_cycle_runs_completed += 1;
    }
    if active_fibers == 2 {
        coverage.two_fiber_schedules_completed += 1;
    }

    Ok(SingleScheduleOutcome::Completed {
        cycles: completed_cycles,
        tape: Box::new(tape),
        safety_faults,
        precision_faults,
    })
}

fn build_fixture_json_from_failing_run(
    fixture_id: &str,
    tape: &ScheduleTape,
    policy: CollectorPolicy,
) -> Result<String, String> {
    let exec = run_raw_tape(tape, policy, 0)?;
    let mut primary_run = BTreeMap::new();
    primary_run.insert("policy".into(), encode_policy_json(policy));
    primary_run.insert("run_mode".into(), JsonValue::Str("RawTape".into()));
    primary_run.insert("extra_quiescent_cycles".into(), JsonValue::Int(0));
    primary_run.insert(
        "expected_total_steps".into(),
        JsonValue::Int(i64::from(exec.total_steps())),
    );
    primary_run.insert(
        "expected_final_digest_hex".into(),
        JsonValue::Str(exec.final_digest_hex()),
    );
    primary_run.insert(
        "expected_safety_fault_count".into(),
        JsonValue::Int(exec.detected_safety_faults.len() as i64),
    );
    primary_run.insert(
        "expected_precision_fault_count".into(),
        JsonValue::Int(exec.precision_faults.len() as i64),
    );
    let vm_fault_val = match exec.final_vm_fault {
        None => JsonValue::Null,
        Some(VmFault::UseAfterFree(r)) => {
            let mut m = BTreeMap::new();
            m.insert("kind".into(), JsonValue::Str("UseAfterFree".into()));
            m.insert("target".into(), encode_obj_ref_json(r));
            JsonValue::Object(m)
        }
        Some(VmFault::OutOfMemory) => {
            let mut m = BTreeMap::new();
            m.insert("kind".into(), JsonValue::Str("OutOfMemory".into()));
            JsonValue::Object(m)
        }
        Some(VmFault::OldGenPromotionExhausted { needed, available }) => {
            let mut m = BTreeMap::new();
            m.insert(
                "kind".into(),
                JsonValue::Str("OldGenPromotionExhausted".into()),
            );
            m.insert("needed".into(), JsonValue::Int(i64::from(needed)));
            m.insert("available".into(), JsonValue::Int(i64::from(available)));
            JsonValue::Object(m)
        }
        Some(VmFault::InvalidRegisterRef { .. }) => JsonValue::Null,
    };
    primary_run.insert("expected_vm_fault".into(), vm_fault_val);
    primary_run.insert("expected_retained_alloc_seqs".into(), JsonValue::Null);
    primary_run.insert("expected_floating_alloc_seqs".into(), JsonValue::Null);
    primary_run.insert("expected_stw_ops_cycle_1".into(), JsonValue::Null);
    primary_run.insert("expected_max_contiguous_stw_ops".into(), JsonValue::Null);
    primary_run.insert("expected_mark_term_aborts".into(), JsonValue::Null);
    primary_run.insert("step_assertions".into(), JsonValue::Array(Vec::new()));

    let mut root = BTreeMap::new();
    root.insert("schema_version".into(), JsonValue::Int(1));
    root.insert("fixture_id".into(), JsonValue::Str(fixture_id.to_string()));
    root.insert("preset_id".into(), JsonValue::Str("fuzz-repro".into()));
    root.insert(
        "description".into(),
        JsonValue::Str(format!("Minimized fuzz reproducer {fixture_id}")),
    );
    root.insert("arena".into(), encode_tape_arena_json(tape));
    let progs: Vec<JsonValue> = tape
        .fiber_programs
        .iter()
        .map(|p| JsonValue::Array(p.iter().copied().map(encode_mutator_op_json).collect()))
        .collect();
    root.insert("fiber_programs".into(), JsonValue::Array(progs));
    let actors: Vec<JsonValue> = tape
        .actor_slots
        .iter()
        .map(|a| match *a {
            ActorSlot::Collector => JsonValue::Str("C".into()),
            ActorSlot::CollectorRequestMinor => JsonValue::Str("C:MinorScavenge".into()),
            ActorSlot::Mutator { fiber } => JsonValue::Str(format!("M{fiber}")),
            ActorSlot::EditMutator { fiber } => JsonValue::Str(format!("E{fiber}")),
        })
        .collect();
    root.insert("actor_slots".into(), JsonValue::Array(actors));
    root.insert("primary_run".into(), JsonValue::Object(primary_run));
    root.insert("policy_matrix_checks".into(), JsonValue::Array(Vec::new()));
    root.insert("counterfactual_checks".into(), JsonValue::Array(Vec::new()));

    Ok(serialize_json(&JsonValue::Object(root)))
}

fn schedule_exhibits_fault(tape: &ScheduleTape, policy: CollectorPolicy) -> bool {
    match run_raw_tape(tape, policy, 0) {
        Ok(exec) => !exec.detected_safety_faults.is_empty() || !exec.precision_faults.is_empty(),
        Err(_) => false,
    }
}

/// Shrinks a failing `(ScheduleTape, CollectorPolicy)` by pruning trailing steps past the first
/// fault and removing redundant non-safepoint mutator instructions while preserving the failure.
pub fn minimize_failing_schedule(
    tape: &ScheduleTape,
    policy: CollectorPolicy,
    seed: u64,
) -> Result<(ScheduleTape, String), String> {
    if !schedule_exhibits_fault(tape, policy) {
        return Err("cannot minimize a schedule that has zero safety/precision faults".into());
    }

    let mut cur = tape.clone();

    // 1. Truncate trailing actor_slots past the earliest fault-detecting step.
    if let Ok(exec) = run_raw_tape(&cur, policy, 0) {
        if let Some(first_bad_idx) = exec.steps.iter().position(|s| {
            !s.newly_classified_faults.is_empty()
                || s.cycle_end
                    .as_ref()
                    .is_some_and(|c| !c.precision_faults.is_empty())
        }) {
            if first_bad_idx < cur.actor_slots.len() {
                let mut candidate = cur.clone();
                candidate.actor_slots.truncate(first_bad_idx);
                if schedule_exhibits_fault(&candidate, policy) {
                    cur = candidate;
                }
            }
        }
    }

    // 2. Prune individual non-PollSafepoint mutator instructions + matching mutator actor_slot.
    for f_idx in 0..usize::from(cur.active_fibers) {
        let mut op_i = 0usize;
        while op_i < cur.fiber_programs[f_idx].len() {
            let op = cur.fiber_programs[f_idx][op_i];
            if matches!(op, LegalMutatorOp::PollSafepoint { .. }) {
                op_i += 1;
                continue;
            }
            // Find the `op_i`-th Mutator { fiber } occurrence in `actor_slots`.
            let mut seen_m = 0usize;
            let mut slot_pos_to_remove = None;
            for (pos, &a) in cur.actor_slots.iter().enumerate() {
                if a == (ActorSlot::Mutator { fiber: f_idx as u8 }) {
                    if seen_m == op_i {
                        slot_pos_to_remove = Some(pos);
                        break;
                    }
                    seen_m += 1;
                }
            }

            let mut candidate = cur.clone();
            candidate.fiber_programs[f_idx].remove(op_i);
            if let Some(pos) = slot_pos_to_remove {
                candidate.actor_slots.remove(pos);
            }
            if schedule_exhibits_fault(&candidate, policy) {
                cur = candidate;
            } else {
                op_i += 1;
            }
        }
    }

    let fixture_id = format!("FUZZ-MIN-{seed:016x}");
    let fixture_json = build_fixture_json_from_failing_run(&fixture_id, &cur, policy)?;
    Ok((cur, fixture_json))
}

/// Runs the seeded SplitMix64 schedule fuzzer across all 16 sound cells plus optional 24
/// negative-control cells, counting completed cycles, OOM, timeouts, and incomplete runs separately.
pub fn run_fuzz_suite(
    cfg: &FuzzConfig,
    retain_failures_dir: Option<&Path>,
) -> Result<FuzzReport, String> {
    let all_cells = CollectorPolicy::all_40_cells();
    let sound_cells: Vec<CollectorPolicy> =
        all_cells.iter().copied().filter(|c| c.is_sound()).collect();
    let unsound_cells: Vec<(CollectorPolicy, crate::policy::WitnessId)> = all_cells
        .iter()
        .filter_map(|&c| match c.classify() {
            CellSoundness::Sound => None,
            CellSoundness::Unsound { witness } => Some((c, witness)),
        })
        .collect();

    assert_eq!(sound_cells.len(), 16);
    assert_eq!(unsound_cells.len(), 24);

    let mut rng = SplitMix64::new(cfg.seed);
    let mut completed_sweep_schedules = 0u32;
    let mut total_completed_major_cycles = 0u64;
    let mut oom_schedules = 0u32;
    let mut timeout_schedules = 0u32;
    let mut incomplete_schedules = 0u32;
    let mut sound_safety_faults = 0usize;
    let mut sound_precision_faults = 0usize;
    let mut coverage = FuzzCoverage::default();
    let mut retained_failures = Vec::new();

    // 1. Dedicated bounded OOM probes across sound cells (counted separately under `oom_schedules`).
    for &pol in sound_cells.iter().take(4) {
        let out = execute_generated_schedule(
            &mut rng,
            pol,
            cfg.max_slots,
            cfg.max_steps,
            true,
            false,
            &mut coverage,
        )?;
        match out {
            SingleScheduleOutcome::OutOfMemory {
                safety_faults,
                precision_faults,
            } => {
                oom_schedules += 1;
                sound_safety_faults += safety_faults;
                sound_precision_faults += precision_faults;
            }
            SingleScheduleOutcome::Completed {
                cycles,
                safety_faults,
                precision_faults,
                ..
            } => {
                completed_sweep_schedules += 1;
                total_completed_major_cycles += u64::from(cycles);
                sound_safety_faults += safety_faults;
                sound_precision_faults += precision_faults;
            }
            SingleScheduleOutcome::Timeout => {
                timeout_schedules += 1;
                incomplete_schedules += 1;
            }
            SingleScheduleOutcome::Incomplete => {
                incomplete_schedules += 1;
            }
        }
    }

    // 2. Round-robin capability-legal schedules across all 16 sound cells until `completed_schedules` met.
    let mut cell_cursor = 0usize;
    let mut guard_attempts = 0u64;
    let max_attempts = u64::from(cfg.completed_schedules).saturating_mul(4) + 64;

    while completed_sweep_schedules < cfg.completed_schedules {
        guard_attempts += 1;
        if guard_attempts > max_attempts {
            break;
        }
        let policy = sound_cells[cell_cursor % sound_cells.len()];
        cell_cursor += 1;
        let sched_seed = rng.state();
        let want_second_cycle = cell_cursor.is_multiple_of(5) && cfg.max_steps >= 256;

        let outcome = execute_generated_schedule(
            &mut rng,
            policy,
            cfg.max_slots,
            cfg.max_steps,
            false,
            want_second_cycle,
            &mut coverage,
        )?;

        match outcome {
            SingleScheduleOutcome::Completed {
                cycles,
                tape,
                safety_faults,
                precision_faults,
            } => {
                completed_sweep_schedules += 1;
                total_completed_major_cycles += u64::from(cycles);
                sound_safety_faults += safety_faults;
                sound_precision_faults += precision_faults;

                if safety_faults > 0 || precision_faults > 0 {
                    let orig_len = tape.actor_slots.len();
                    let (min_tape, fixture_json) =
                        minimize_failing_schedule(&tape, policy, sched_seed)?;
                    let fixture_id = format!("FUZZ-MIN-{sched_seed:016x}");
                    if let Some(dir) = retain_failures_dir {
                        fs::create_dir_all(dir)
                            .map_err(|e| format!("failed creating retain dir: {e}"))?;
                        let path = dir.join(format!("fuzz-fail-{sched_seed:016x}.json"));
                        fs::write(&path, &fixture_json)
                            .map_err(|e| format!("failed writing retained fixture: {e}"))?;
                    }
                    retained_failures.push(RetainedFailure {
                        schedule_seed: sched_seed,
                        policy,
                        original_steps: orig_len,
                        minimized_steps: min_tape.actor_slots.len(),
                        fixture_id,
                        fixture_json,
                    });
                }
            }
            SingleScheduleOutcome::OutOfMemory {
                safety_faults,
                precision_faults,
            } => {
                oom_schedules += 1;
                sound_safety_faults += safety_faults;
                sound_precision_faults += precision_faults;
            }
            SingleScheduleOutcome::Timeout => {
                timeout_schedules += 1;
                incomplete_schedules += 1;
            }
            SingleScheduleOutcome::Incomplete => {
                incomplete_schedules += 1;
            }
        }
    }

    // 3. Optional 24/24 unsound negative-control verification across all 24 unsound cells.
    let mut negative_controls_tested = 0usize;
    let mut negative_controls_caught = 0usize;
    if cfg.negative_controls {
        for (unsound_policy, witness) in unsound_cells {
            negative_controls_tested += 1;
            let spec = build_preset(PresetId::for_witness(witness));
            let exec = if unsound_policy == spec.default_policy {
                run_raw_tape(&spec.tape, unsound_policy, 0)?
            } else {
                resimulate_for_policy(&spec.tape, Some(spec.default_policy), unsound_policy, true)?
                    .0
            };
            if !exec.detected_safety_faults.is_empty() {
                negative_controls_caught += 1;
            }
        }
    }

    Ok(FuzzReport {
        seed: cfg.seed,
        sound_cells_tested: sound_cells.len(),
        completed_sweep_schedules,
        total_completed_major_cycles,
        oom_schedules,
        timeout_schedules,
        incomplete_schedules,
        sound_safety_faults,
        sound_precision_faults,
        negative_controls_tested,
        negative_controls_caught,
        coverage,
        retained_failures,
    })
}

pub fn format_fuzz_report_json(report: &FuzzReport) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "seed_hex".into(),
        JsonValue::Str(format!("0x{:016x}", report.seed)),
    );
    root.insert(
        "sound_cells_tested".into(),
        JsonValue::Int(report.sound_cells_tested as i64),
    );
    root.insert(
        "completed_sweep_schedules".into(),
        JsonValue::Int(i64::from(report.completed_sweep_schedules)),
    );
    root.insert(
        "total_completed_major_cycles".into(),
        JsonValue::Int(report.total_completed_major_cycles as i64),
    );
    root.insert(
        "oom_schedules".into(),
        JsonValue::Int(i64::from(report.oom_schedules)),
    );
    root.insert(
        "timeout_schedules".into(),
        JsonValue::Int(i64::from(report.timeout_schedules)),
    );
    root.insert(
        "incomplete_schedules".into(),
        JsonValue::Int(i64::from(report.incomplete_schedules)),
    );
    root.insert(
        "sound_safety_faults".into(),
        JsonValue::Int(report.sound_safety_faults as i64),
    );
    root.insert(
        "sound_precision_faults".into(),
        JsonValue::Int(report.sound_precision_faults as i64),
    );
    root.insert(
        "negative_controls_tested".into(),
        JsonValue::Int(report.negative_controls_tested as i64),
    );
    root.insert(
        "negative_controls_caught".into(),
        JsonValue::Int(report.negative_controls_caught as i64),
    );
    root.insert(
        "retained_failures_count".into(),
        JsonValue::Int(report.retained_failures.len() as i64),
    );

    let mut cov = BTreeMap::new();
    cov.insert(
        "dijkstra_shades_observed".into(),
        JsonValue::Int(report.coverage.dijkstra_shades_observed as i64),
    );
    cov.insert(
        "yuasa_shades_observed".into(),
        JsonValue::Int(report.coverage.yuasa_shades_observed as i64),
    );
    cov.insert(
        "black_to_white_strong_breaches_observed".into(),
        JsonValue::Int(report.coverage.black_to_white_strong_breaches_observed as i64),
    );
    cov.insert(
        "unscanned_fiber_interleavings_observed".into(),
        JsonValue::Int(report.coverage.unscanned_fiber_interleavings_observed as i64),
    );
    cov.insert(
        "scanned_fiber_interleavings_observed".into(),
        JsonValue::Int(report.coverage.scanned_fiber_interleavings_observed as i64),
    );
    cov.insert(
        "mark_term_aborts_observed".into(),
        JsonValue::Int(report.coverage.mark_term_aborts_observed as i64),
    );
    cov.insert(
        "multi_cycle_runs_completed".into(),
        JsonValue::Int(report.coverage.multi_cycle_runs_completed as i64),
    );
    cov.insert(
        "two_fiber_schedules_completed".into(),
        JsonValue::Int(report.coverage.two_fiber_schedules_completed as i64),
    );
    root.insert("coverage".into(), JsonValue::Object(cov));
    serialize_json(&JsonValue::Object(root))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerationalFuzzConfig {
    pub seed: u64,
    pub completed_cycles: u32,
    pub max_steps: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenerationalFuzzReport {
    pub seed: u64,
    pub completed_generational_cycles: u32,
    pub minor_scavenges_completed: u32,
    pub major_cycles_completed: u32,
    pub deferred_minors_observed: u32,
    pub transitive_promotions_observed: u32,
    pub capacity_aborts_observed: u32,
    pub incomplete_schedules: u32,
    pub safety_faults: usize,
    pub precision_faults: usize,
    pub negative_card_off_faults: usize,
}

impl GenerationalFuzzReport {
    pub fn is_green(&self, cfg: &GenerationalFuzzConfig) -> bool {
        self.completed_generational_cycles >= cfg.completed_cycles
            && self.incomplete_schedules == 0
            && self.safety_faults == 0
            && self.precision_faults == 0
            && self.negative_card_off_faults == 2
    }
}

/// Runs the constrained generational (`Nursery` + `OldGen` + card-table) schedule fuzzer
/// across all 16 sound major policy cells with `card_barrier_enabled = true`, plus F4a/F4b
/// negative controls when `card_barrier_enabled = false`.
pub fn run_generational_fuzz_suite(
    cfg: &GenerationalFuzzConfig,
) -> Result<GenerationalFuzzReport, String> {
    let sound_cells: Vec<CollectorPolicy> = CollectorPolicy::all_40_cells()
        .into_iter()
        .filter(|c| c.is_sound())
        .collect();
    assert_eq!(sound_cells.len(), 16);

    let mut rng = SplitMix64::new(cfg.seed ^ 0x6E40_2026_A11C_E555);
    let mut report = GenerationalFuzzReport {
        seed: cfg.seed,
        ..GenerationalFuzzReport::default()
    };

    // Negative controls: `card_barrier_enabled = false` on F4a (`SweptLiveObject`) and F4b (`StaleUnforwardedRef`).
    let f4a = build_preset(PresetId::NurseryCardDropSoleRef);
    let f4a_exec = run_raw_tape(&f4a.tape, f4a.default_policy, 0)?;
    if !f4a_exec.detected_safety_faults.is_empty() {
        report.negative_card_off_faults += 1;
    }
    let f4b = build_preset(PresetId::NurseryCardUnforwardedAlias);
    let f4b_exec = run_raw_tape(&f4b.tape, f4b.default_policy, 0)?;
    if !f4b_exec.detected_safety_faults.is_empty() {
        report.negative_card_off_faults += 1;
    }

    // Exercise one explicit capacity-abort schedule (`OldGenPromotionExhausted` zero partial movement).
    let cap_spec = build_preset(PresetId::NurseryCapacityAbort);
    let cap_exec = run_raw_tape(&cap_spec.tape, cap_spec.default_policy, 0)?;
    if matches!(
        cap_exec.final_vm_fault,
        Some(VmFault::OldGenPromotionExhausted { .. })
    ) {
        report.capacity_aborts_observed += 1;
    }

    let mut idx = 0usize;
    let mut attempts = 0u64;
    let max_attempts = u64::from(cfg.completed_cycles).saturating_mul(3) + 64;

    while report.completed_generational_cycles < cfg.completed_cycles {
        attempts += 1;
        if attempts > max_attempts {
            break;
        }
        let policy = sound_cells[idx % sound_cells.len()];
        idx += 1;

        let card_shift = if idx.is_multiple_of(3) { 3u8 } else { 2u8 };
        let nursery_slots = 1u16 << card_shift; // 4 or 8
        let old_cards = 3u16; // 12 or 24 OldGen slots -> ample room for promotions!
        let total_slots = nursery_slots + old_cards * (1u16 << card_shift);
        let active_fibers: u8 = if rng.next_bounded(10) < 5 { 2 } else { 1 };

        // Place 2 initial OldGen objects in Card 0 (`nursery_slots` and `nursery_slots + 1`), held in G0..G1.
        let initial_slots = vec![
            InitialSlotSpec {
                slot: nursery_slots,
                epoch: 1,
                alloc_seq: 0,
                label_id: 0,
                fields: [None, None, None, None],
            },
            InitialSlotSpec {
                slot: nursery_slots + 1,
                epoch: 1,
                alloc_seq: 1,
                label_id: 1,
                fields: [None, None, None, None],
            },
        ];
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(ObjRef {
            slot: nursery_slots,
            epoch: 1,
        });
        globals[1] = Some(ObjRef {
            slot: nursery_slots + 1,
            epoch: 1,
        });
        let mut fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
        for (f_i, regs) in fiber_regs
            .iter_mut()
            .enumerate()
            .take(usize::from(active_fibers))
        {
            regs[0] = Some(ObjRef {
                slot: nursery_slots + (f_i as u16 % 2),
                epoch: 1,
            });
        }

        // Build capability-legal programs building transitive young chains (`Old -> Y0 -> Y1`)
        // plus random OldGen/Nursery stores and periodic PollSafepoints.
        let max_total_allocs = nursery_slots + 2; // Guaranteed `<= old_gen_slots - 2` (`10` or `22`)!
        let mut rem_allocs = max_total_allocs;
        let mut programs = Vec::with_capacity(usize::from(active_fibers));

        for f in 0..active_fibers {
            let mut prog = Vec::new();
            if f == 0 && rem_allocs >= 2 {
                // Build explicit transitive chain: G0(Old0).f0 := Y0; Y0.f0 := Y1; clear Y0, Y1 regs!
                prog.push(LegalMutatorOp::LoadGlobal {
                    fiber: 0,
                    dst_reg: 0,
                    global_idx: 0,
                });
                prog.push(LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 1,
                    label_id: 30,
                });
                prog.push(LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 2,
                    label_id: 31,
                });
                prog.push(LegalMutatorOp::StoreField {
                    fiber: 0,
                    obj_reg: 1,
                    field_idx: 0,
                    val_reg: Some(2),
                });
                prog.push(LegalMutatorOp::StoreField {
                    fiber: 0,
                    obj_reg: 0,
                    field_idx: 0,
                    val_reg: Some(1),
                });
                prog.push(LegalMutatorOp::ClearReg {
                    fiber: 0,
                    dst_reg: 1,
                });
                prog.push(LegalMutatorOp::ClearReg {
                    fiber: 0,
                    dst_reg: 2,
                });
                prog.push(LegalMutatorOp::PollSafepoint { fiber: 0 });
                rem_allocs -= 2;
            }

            let extra_ops = 4 + (rng.next_bounded(5) as usize);
            for k in 0..extra_ops {
                if k > 0 && k.is_multiple_of(3) {
                    prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
                }
                let roll = rng.next_bounded(100);
                if roll < 30 && rem_allocs > 0 {
                    let dst = 1 + (rng.next_bounded(3) as u8);
                    prog.push(LegalMutatorOp::Alloc {
                        fiber: f,
                        dst_reg: dst,
                        label_id: 40 + rem_allocs,
                    });
                    prog.push(LegalMutatorOp::StoreField {
                        fiber: f,
                        obj_reg: 0,
                        field_idx: (rng.next_bounded(NUM_OBJECT_FIELDS as u32)) as u8,
                        val_reg: Some(dst),
                    });
                    rem_allocs -= 1;
                } else if roll < 65 {
                    let g = (rng.next_bounded(2)) as u8;
                    prog.push(LegalMutatorOp::LoadGlobal {
                        fiber: f,
                        dst_reg: 0,
                        global_idx: g,
                    });
                } else {
                    prog.push(LegalMutatorOp::ComputeStep { fiber: f });
                }
            }
            prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
            programs.push(prog);
        }

        let tape = ScheduleTape {
            total_slots,
            active_fibers,
            generational: Some(GenerationalConfig {
                nursery_slots,
                card_shift,
                promotion_age: 1,
                card_barrier_enabled: true,
            }),
            initial_slots,
            initial_globals: globals,
            initial_fiber_regs: fiber_regs,
            fiber_programs: programs,
            actor_slots: Vec::new(),
        };

        let mut vm = tape.build_vm(policy)?;
        let want_defer_test = idx.is_multiple_of(4);
        let mut issued_minor_directive = false;
        let mut minor_done = 0u32;
        let mut major_done = 0u32;

        while vm.step_index() < cfg.max_steps {
            let runnable: Vec<u8> = (0..active_fibers)
                .filter(|&f| vm.can_step_mutator(f))
                .collect();
            let reserve = u32::from(total_slots) * 3 + 20;
            let near_cap = vm.step_index().saturating_add(reserve) >= cfg.max_steps;

            if runnable.is_empty()
                && vm.phase() == CollectorPhase::Idle
                && (minor_done + major_done) >= 1
            {
                break;
            }

            let snap = if !near_cap
                && !issued_minor_directive
                && ((want_defer_test && vm.phase() == CollectorPhase::Marking)
                    || (!want_defer_test
                        && vm.phase() == CollectorPhase::Idle
                        && vm.counters().mutator_ops[0] >= 7))
            {
                issued_minor_directive = true;
                vm.step_collector_request_minor()?
            } else if near_cap || runnable.is_empty() {
                if vm.can_step_collector() {
                    vm.step_collector()?
                } else if let Some(&f) = runnable.first() {
                    vm.step_mutator(f)?
                } else {
                    break;
                }
            } else if vm.can_step_collector()
                && (vm.phase() != CollectorPhase::Idle || want_defer_test || issued_minor_directive)
                && rng.next_bounded(100) < 45
            {
                vm.step_collector()?
            } else {
                let pick = runnable[rng.next_bounded(runnable.len() as u32) as usize];
                vm.step_mutator(pick)?
            };

            if snap.minor_scavenge_deferred {
                report.deferred_minors_observed += 1;
            }
            if let ExecutedOp::Collector(crate::vm::CollectorOp::MinorScavenge {
                promoted_count,
                ..
            }) = snap.executed_op
            {
                minor_done += 1;
                if promoted_count >= 2 {
                    report.transitive_promotions_observed += 1;
                }
            }
            if let Some(ref cyc) = snap.cycle_end {
                major_done += 1;
                report.precision_faults += cyc.precision_faults.len();
            }
            report.safety_faults += snap.newly_classified_faults.len();
        }

        // Finish any open collector phase cleanly if within step cap.
        while vm.phase() != CollectorPhase::Idle && vm.step_index() < cfg.max_steps {
            if vm.can_step_collector() {
                let snap = vm.step_collector()?;
                if let ExecutedOp::Collector(crate::vm::CollectorOp::MinorScavenge {
                    promoted_count,
                    ..
                }) = snap.executed_op
                {
                    minor_done += 1;
                    if promoted_count >= 2 {
                        report.transitive_promotions_observed += 1;
                    }
                }
                if let Some(ref cyc) = snap.cycle_end {
                    major_done += 1;
                    report.precision_faults += cyc.precision_faults.len();
                }
                report.safety_faults += snap.newly_classified_faults.len();
            } else if let Some(f) = (0..active_fibers).find(|&f| vm.can_step_mutator(f)) {
                let snap = vm.step_mutator(f)?;
                report.safety_faults += snap.newly_classified_faults.len();
            } else {
                break;
            }
        }

        if vm.phase() != CollectorPhase::Idle || (minor_done + major_done) == 0 {
            report.incomplete_schedules += 1;
        } else {
            report.minor_scavenges_completed += minor_done;
            report.major_cycles_completed += major_done;
            report.completed_generational_cycles += minor_done + major_done;
        }
    }

    Ok(report)
}

pub fn format_generational_fuzz_report_json(report: &GenerationalFuzzReport) -> String {
    let mut root = BTreeMap::new();
    root.insert("mode".into(), JsonValue::Str("generational".into()));
    root.insert(
        "seed_hex".into(),
        JsonValue::Str(format!("0x{:016x}", report.seed)),
    );
    root.insert(
        "completed_generational_cycles".into(),
        JsonValue::Int(i64::from(report.completed_generational_cycles)),
    );
    root.insert(
        "minor_scavenges_completed".into(),
        JsonValue::Int(i64::from(report.minor_scavenges_completed)),
    );
    root.insert(
        "major_cycles_completed".into(),
        JsonValue::Int(i64::from(report.major_cycles_completed)),
    );
    root.insert(
        "deferred_minors_observed".into(),
        JsonValue::Int(i64::from(report.deferred_minors_observed)),
    );
    root.insert(
        "transitive_promotions_observed".into(),
        JsonValue::Int(i64::from(report.transitive_promotions_observed)),
    );
    root.insert(
        "capacity_aborts_observed".into(),
        JsonValue::Int(i64::from(report.capacity_aborts_observed)),
    );
    root.insert(
        "incomplete_schedules".into(),
        JsonValue::Int(i64::from(report.incomplete_schedules)),
    );
    root.insert(
        "safety_faults".into(),
        JsonValue::Int(report.safety_faults as i64),
    );
    root.insert(
        "precision_faults".into(),
        JsonValue::Int(report.precision_faults as i64),
    );
    root.insert(
        "negative_card_off_faults".into(),
        JsonValue::Int(report.negative_card_off_faults as i64),
    );
    serialize_json(&JsonValue::Object(root))
}
