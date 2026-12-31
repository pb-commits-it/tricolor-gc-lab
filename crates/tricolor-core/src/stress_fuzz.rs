use std::collections::BTreeMap;

use crate::arena::{
    AllocMarkColor, Arena, InitialSlotSpec, ObjRef, MAX_FIBERS_CAPACITY, NUM_FIBER_REGS,
    NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use crate::json::{serialize_json, JsonValue};
use crate::pacer::{
    build_generational_workload_tape, run_paced_simulation_on_tape, PacingStrategy,
    PacingWorkloadConfig,
};
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::rng::SplitMix64;
use crate::vm::{CollectorPhase, LegalMutatorOp, Vm};
use crate::weak_finalizer::{
    WeakFinalizerVm, WfInvariantKind, WfMutatorOp, WfPhase, BLACK_ROOT_YUASA_POLICY,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StressFuzzConfig {
    pub seed: u64,
    pub iterations: u32,
    pub negative_controls: bool,
}

impl Default for StressFuzzConfig {
    fn default() -> Self {
        Self {
            seed: 0x5EED_2026,
            iterations: 128,
            negative_controls: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StressProfileSummary {
    pub name: &'static str,
    pub iterations_run: u32,
    pub cycles_completed: u32,
    pub safety_faults: usize,
    pub precision_faults: usize,
    pub invariant_violations: usize,
    pub residual_leaks: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StressFuzzReport {
    pub seed: u64,
    pub iterations: u32,
    pub cyclic_aba_profile: StressProfileSummary,
    pub weak_race_profile: StressProfileSummary,
    pub finalizer_resurrection_profile: StressProfileSummary,
    pub generational_churn_profile: StressProfileSummary,
    pub weak_upgrades_in_marking: u32,
    pub weak_upgrades_in_waiting_mark_term: u32,
    pub queued_across_cycle_starts: u32,
    pub finalizers_executed: u32,
    pub negative_controls_tested: usize,
    pub negative_controls_caught: usize,
}

impl StressFuzzReport {
    pub fn is_green(&self, cfg: &StressFuzzConfig) -> bool {
        let profiles_ok = [
            &self.cyclic_aba_profile,
            &self.weak_race_profile,
            &self.finalizer_resurrection_profile,
            &self.generational_churn_profile,
        ]
        .iter()
        .all(|p| {
            p.iterations_run == cfg.iterations
                && p.safety_faults == 0
                && p.precision_faults == 0
                && p.invariant_violations == 0
                && p.residual_leaks == 0
        });
        let neg_ok = if cfg.negative_controls {
            self.negative_controls_tested == 3 && self.negative_controls_caught == 3
        } else {
            true
        };
        profiles_ok && neg_ok
    }
}

fn sound_16_cells() -> Vec<CollectorPolicy> {
    CollectorPolicy::all_40_cells()
        .into_iter()
        .filter(CollectorPolicy::is_sound)
        .collect()
}

/// Profile 1: Dense cyclic topologies (cliques, rings of 3..=12, self-loops, diamonds) & ABA storms on core Vm.
fn run_profile_1_cyclic_aba(
    rng: &mut SplitMix64,
    iterations: u32,
    sound_cells: &[CollectorPolicy],
) -> Result<StressProfileSummary, String> {
    let mut cycles_completed = 0u32;
    let mut safety_faults = 0usize;
    let mut precision_faults = 0usize;
    let mut residual_leaks = 0usize;

    for iter in 0..iterations {
        let policy = sound_cells[(iter as usize) % sound_cells.len()];
        let ring_len = 3 + (rng.next_bounded(10) as u16); // 3..=12
        let total_slots = ring_len + 16;

        let mut initial_slots = Vec::with_capacity(usize::from(ring_len));
        for i in 0..ring_len {
            let next = (i + 1) % ring_len;
            let alt = (i + 2) % ring_len;
            let mut fields = [None; NUM_OBJECT_FIELDS];
            fields[0] = Some(ObjRef {
                slot: next,
                epoch: 1,
            });
            // Add chord / self-loop / diamond edges deterministically
            if (iter + u32::from(i)).is_multiple_of(3) {
                fields[1] = Some(ObjRef { slot: i, epoch: 1 });
            } else {
                fields[1] = Some(ObjRef {
                    slot: alt,
                    epoch: 1,
                });
            }
            initial_slots.push(InitialSlotSpec {
                slot: i,
                epoch: 1,
                alloc_seq: u32::from(i),
                label_id: i,
                fields,
            });
        }

        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(ObjRef { slot: 0, epoch: 1 });
        globals[1] = Some(ObjRef {
            slot: ring_len / 2,
            epoch: 1,
        });

        let mut fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
        fiber_regs[0][0] = globals[0];
        fiber_regs[1][0] = globals[1];

        let mut alloc_budget = total_slots.saturating_sub(ring_len).min(12);
        let mut progs = Vec::with_capacity(2);
        for f in 0..2u8 {
            let mut prog = Vec::new();
            for step_k in 0..16u16 {
                if step_k > 0 && step_k.is_multiple_of(4) {
                    prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
                }
                let roll = rng.next_bounded(100);
                if roll < 25 && alloc_budget > 0 {
                    alloc_budget -= 1;
                    let dst = 1 + (rng.next_bounded(3) as u8);
                    prog.push(LegalMutatorOp::Alloc {
                        fiber: f,
                        dst_reg: dst,
                        label_id: 200 + step_k,
                    });
                    prog.push(LegalMutatorOp::StoreField {
                        fiber: f,
                        obj_reg: dst,
                        field_idx: 0,
                        val_reg: Some(dst), // self-loop
                    });
                } else if roll < 55 {
                    prog.push(LegalMutatorOp::LoadField {
                        fiber: f,
                        dst_reg: 1,
                        obj_reg: 0,
                        field_idx: 0,
                    });
                    prog.push(LegalMutatorOp::StoreField {
                        fiber: f,
                        obj_reg: 0,
                        field_idx: (rng.next_bounded(2) + 2) as u8,
                        val_reg: Some(1),
                    });
                } else if roll < 75 {
                    // Detach cyclic edges to induce cyclic garbage + ABA reuse
                    prog.push(LegalMutatorOp::StoreField {
                        fiber: f,
                        obj_reg: 0,
                        field_idx: 0,
                        val_reg: None,
                    });
                } else {
                    prog.push(LegalMutatorOp::StoreGlobal {
                        fiber: f,
                        global_idx: 2 + (rng.next_bounded(4) as u8),
                        src_reg: if rng.next_bounded(2) == 0 {
                            Some(0)
                        } else {
                            None
                        },
                    });
                }
            }
            // Both fibers clear all globals and their own registers at teardown so whichever
            // fiber finishes last leaves zero live roots before the quiescent drain cycles.
            for g in 0..(NUM_GLOBALS as u8) {
                prog.push(LegalMutatorOp::StoreGlobal {
                    fiber: f,
                    global_idx: g,
                    src_reg: None,
                });
            }
            for r in 0..(NUM_FIBER_REGS as u8) {
                prog.push(LegalMutatorOp::ClearReg {
                    fiber: f,
                    dst_reg: r,
                });
            }
            prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
            progs.push(prog);
        }

        let arena = Arena::from_initial_slots(total_slots, &initial_slots)?;
        let mut vm = Vm::new(policy, arena, 2, globals, fiber_regs, progs)?;

        let mut steps = 0u32;
        let mut post_idle_cycles = 0u32;
        while steps < 1024 {
            let can_c = vm.can_step_collector();
            let runnable: Vec<u8> = (0..2u8).filter(|&f| vm.can_step_mutator(f)).collect();
            if !can_c && runnable.is_empty() {
                break;
            }
            if runnable.is_empty() && vm.phase() == CollectorPhase::Idle {
                if post_idle_cycles >= 2 {
                    break;
                }
                post_idle_cycles += 1;
            }
            let step_c = if runnable.is_empty() {
                true
            } else if !can_c {
                false
            } else {
                rng.next_bounded(100) < 45
            };
            let snap = if step_c {
                vm.step_collector()?
            } else {
                let f = runnable[(rng.next_bounded(runnable.len() as u32)) as usize];
                vm.step_mutator(f)?
            };
            steps += 1;
            safety_faults += snap.newly_classified_faults.len();
            if let Some(ref cyc) = snap.cycle_end {
                cycles_completed += 1;
                precision_faults += cyc.precision_faults.len();
            }
        }

        if vm.arena().occupied_count() != 0 {
            residual_leaks += usize::from(vm.arena().occupied_count());
        }
    }

    Ok(StressProfileSummary {
        name: "cyclic_topologies_and_aba",
        iterations_run: iterations,
        cycles_completed,
        safety_faults,
        precision_faults,
        invariant_violations: 0,
        residual_leaks,
    })
}

/// Profile 2: Weak-reference upgrade & clearing race fuzz across Marking and WaitingForMarkTerm.
fn run_profile_2_weak_races(
    rng: &mut SplitMix64,
    iterations: u32,
    sound_cells: &[CollectorPolicy],
) -> Result<(StressProfileSummary, u32, u32), String> {
    let mut cycles_completed = 0u32;
    let mut invariant_violations = 0usize;
    let mut residual_leaks = 0usize;
    let mut upgrades_marking = 0u32;
    let mut upgrades_waiting = 0u32;

    for iter in 0..iterations {
        let policy = sound_cells[(iter as usize) % sound_cells.len()];
        let mut vm = WeakFinalizerVm::new(policy, 16, 2, 8)?;

        // Seed initial objects and weak cells
        for r in 0..3u8 {
            vm.step_mutator(WfMutatorOp::Alloc {
                fiber: 0,
                dst_reg: r,
                label_id: u16::from(r),
            })?;
            vm.step_mutator(WfMutatorOp::CreateWeak {
                fiber: 0,
                src_reg: r,
                weak_id: r,
            })?;
            vm.step_mutator(WfMutatorOp::StoreGlobal {
                fiber: 0,
                global_idx: r,
                src_reg: Some(r),
            })?;
        }

        for _ in 0..48 {
            let can_c = vm.can_step_collector();
            let runnable: Vec<u8> = (0..2u8).filter(|&f| vm.can_step_mutator(f)).collect();
            if !can_c && runnable.is_empty() {
                break;
            }
            // Deliberately exercise UpgradeWeak during WaitingForMarkTerm when M0 is still running!
            if vm.phase() == WfPhase::WaitingForMarkTerm && !runnable.is_empty() {
                let f = runnable[0];
                if rng.next_bounded(2) == 0 {
                    let wid = rng.next_bounded(4) as u8;
                    vm.step_mutator(WfMutatorOp::UpgradeWeak {
                        fiber: f,
                        weak_id: wid,
                        dst_reg: 3,
                    })?;
                }
                vm.step_mutator(WfMutatorOp::PollSafepoint { fiber: f })?;
                continue;
            }

            let step_c = if runnable.is_empty() {
                true
            } else if !can_c {
                false
            } else {
                rng.next_bounded(100) < 48
            };
            if step_c {
                let prev_cycle = vm.cycle_index();
                let (_, _) = vm.step_collector()?;
                if vm.phase() == WfPhase::Idle && vm.cycle_index() > prev_cycle {
                    cycles_completed += 1;
                }
            } else {
                let f = runnable[(rng.next_bounded(runnable.len() as u32)) as usize];
                let op = if vm
                    .safepoint_requested()
                    .and_then(|t| t.targets_fiber(f))
                    .is_some()
                    && rng.next_bounded(10) < 6
                {
                    WfMutatorOp::PollSafepoint { fiber: f }
                } else {
                    match rng.next_bounded(8) {
                        0 => WfMutatorOp::Alloc {
                            fiber: f,
                            dst_reg: rng.next_bounded(4) as u8,
                            label_id: 50 + (iter % 100) as u16,
                        },
                        1 => WfMutatorOp::CreateWeak {
                            fiber: f,
                            src_reg: rng.next_bounded(4) as u8,
                            weak_id: rng.next_bounded(8) as u8,
                        },
                        2 | 3 => WfMutatorOp::UpgradeWeak {
                            fiber: f,
                            weak_id: rng.next_bounded(8) as u8,
                            dst_reg: rng.next_bounded(4) as u8,
                        },
                        4 => WfMutatorOp::StoreGlobal {
                            fiber: f,
                            global_idx: rng.next_bounded(4) as u8,
                            src_reg: if rng.next_bounded(2) == 0 {
                                Some(rng.next_bounded(4) as u8)
                            } else {
                                None
                            },
                        },
                        5 => WfMutatorOp::ClearReg {
                            fiber: f,
                            dst_reg: rng.next_bounded(4) as u8,
                        },
                        6 => WfMutatorOp::RegisterFinalizer {
                            fiber: f,
                            obj_reg: rng.next_bounded(4) as u8,
                        },
                        _ => WfMutatorOp::RunNextFinalizer {
                            fiber: f,
                            resurrect_into_global: None,
                        },
                    }
                };
                vm.step_mutator(op)?;
            }
        }

        let _ = vm.drain_and_verify_eventual_reclamation()?;
        cycles_completed += 2;
        upgrades_marking += vm.weak_upgrades_in_marking();
        upgrades_waiting += vm.weak_upgrades_in_waiting_mark_term();
        invariant_violations += vm.violations().len();
        residual_leaks += usize::from(vm.arena().occupied_count());
    }

    Ok((
        StressProfileSummary {
            name: "weak_upgrade_and_clearing_races",
            iterations_run: iterations,
            cycles_completed,
            safety_faults: 0,
            precision_faults: 0,
            invariant_violations,
            residual_leaks,
        },
        upgrades_marking,
        upgrades_waiting,
    ))
}

/// Profile 3: Finalizer resurrection, queued-across-cycle-start root protection, and cyclic finalizers.
fn run_profile_3_finalizer_resurrection(
    rng: &mut SplitMix64,
    iterations: u32,
    sound_cells: &[CollectorPolicy],
) -> Result<(StressProfileSummary, u32, u32), String> {
    let mut cycles_completed = 0u32;
    let mut invariant_violations = 0usize;
    let mut residual_leaks = 0usize;
    let mut queued_across_cycles = 0u32;
    let mut finalizers_executed = 0u32;

    for iter in 0..iterations {
        let policy = sound_cells[(iter as usize) % sound_cells.len()];
        let mut vm = WeakFinalizerVm::new(policy, 16, 2, 8)?;

        // Construct a mutually-referencing finalizable cycle A <-> B with weak W0 -> B
        vm.step_mutator(WfMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 0,
            label_id: 1,
        })?;
        vm.step_mutator(WfMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 1,
            label_id: 2,
        })?;
        vm.step_mutator(WfMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 0,
            field_idx: 0,
            val_reg: Some(1),
        })?;
        vm.step_mutator(WfMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 1,
            field_idx: 0,
            val_reg: Some(0),
        })?;
        vm.step_mutator(WfMutatorOp::RegisterFinalizer {
            fiber: 0,
            obj_reg: 0,
        })?;
        vm.step_mutator(WfMutatorOp::RegisterFinalizer {
            fiber: 0,
            obj_reg: 1,
        })?;
        vm.step_mutator(WfMutatorOp::CreateWeak {
            fiber: 0,
            src_reg: 1,
            weak_id: 0,
        })?;
        // Drop strong refs to A and B so cycle 1 queues them for resurrection
        vm.step_mutator(WfMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 0,
        })?;
        vm.step_mutator(WfMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 1,
        })?;

        // Run Cycle 1 to Idle WITHOUT running finalizers yet -> finalizer_queue is NON-EMPTY!
        let mut guard = 0u32;
        loop {
            guard += 1;
            if guard > 512 {
                return Err("profile 3 cycle 1 exceeded guard".into());
            }
            if vm.can_step_collector() {
                vm.step_collector()?;
                if vm.phase() == WfPhase::Idle && vm.cycle_index() >= 1 {
                    cycles_completed += 1;
                    break;
                }
            } else {
                for f in 0..2u8 {
                    if vm.can_step_mutator(f) {
                        vm.step_mutator(WfMutatorOp::PollSafepoint { fiber: f })?;
                    }
                }
            }
        }

        // Start Cycle 2 while finalizer_queue is STILL non-empty (tests queue-as-root protection!),
        // then interleave barriered RunNextFinalizer resurrection into globals mid-cycle!
        for _ in 0..48 {
            let can_c = vm.can_step_collector();
            let runnable: Vec<u8> = (0..2u8).filter(|&f| vm.can_step_mutator(f)).collect();
            if !can_c && runnable.is_empty() {
                break;
            }
            let step_c = if runnable.is_empty() {
                true
            } else if !can_c {
                false
            } else {
                rng.next_bounded(100) < 55
            };
            if step_c {
                let prev_cycle = vm.cycle_index();
                vm.step_collector()?;
                if vm.phase() == WfPhase::Idle && vm.cycle_index() > prev_cycle {
                    cycles_completed += 1;
                }
            } else {
                let f = runnable[(rng.next_bounded(runnable.len() as u32)) as usize];
                let op = if vm
                    .safepoint_requested()
                    .and_then(|t| t.targets_fiber(f))
                    .is_some()
                {
                    WfMutatorOp::PollSafepoint { fiber: f }
                } else {
                    match rng.next_bounded(5) {
                        0 => {
                            let res = if rng.next_bounded(2) == 0 {
                                Some(rng.next_bounded(4) as u8)
                            } else {
                                None
                            };
                            WfMutatorOp::RunNextFinalizer {
                                fiber: f,
                                resurrect_into_global: res,
                            }
                        }
                        1 => WfMutatorOp::UpgradeWeak {
                            fiber: f,
                            weak_id: 0,
                            dst_reg: 2,
                        },
                        2 => WfMutatorOp::Alloc {
                            fiber: f,
                            dst_reg: 3,
                            label_id: 80 + (iter % 100) as u16,
                        },
                        3 => WfMutatorOp::RegisterFinalizer {
                            fiber: f,
                            obj_reg: 3,
                        },
                        _ => WfMutatorOp::StoreGlobal {
                            fiber: f,
                            global_idx: rng.next_bounded(4) as u8,
                            src_reg: None,
                        },
                    }
                };
                vm.step_mutator(op)?;
            }
        }

        let _ = vm.drain_and_verify_eventual_reclamation()?;
        cycles_completed += 2;
        queued_across_cycles += vm.queued_across_cycle_starts();
        finalizers_executed += vm.finalizers_executed_total();
        invariant_violations += vm.violations().len();
        residual_leaks += usize::from(vm.arena().occupied_count());
    }

    Ok((
        StressProfileSummary {
            name: "finalizer_resurrection_and_cyclic_finalizers",
            iterations_run: iterations,
            cycles_completed,
            safety_faults: 0,
            precision_faults: 0,
            invariant_violations,
            residual_leaks,
        },
        queued_across_cycles,
        finalizers_executed,
    ))
}

/// Profile 4: Generational card-table adversarial churn across card_shift = 2 and 3.
fn run_profile_4_generational_churn(
    seed: u64,
    iterations: u32,
) -> Result<StressProfileSummary, String> {
    let mut cycles_completed = 0u32;
    let mut safety_faults = 0usize;
    let mut precision_faults = 0usize;

    for iter in 0..iterations {
        let card_shift = if iter.is_multiple_of(2) { 2 } else { 3 };
        let cfg = PacingWorkloadConfig {
            seed: seed.wrapping_add(u64::from(iter).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
            card_shift,
            total_slots: 32,
            nursery_slots: 8,
            alloc_probability_pct: 32,
            oldgen_mutation_pct: 42,
            target_mutator_ops: 60,
            max_steps: 512,
            strategy: PacingStrategy::default_proportional_assist(),
            ..PacingWorkloadConfig::default()
        };
        let tape = build_generational_workload_tape(&cfg)?;
        let rep = run_paced_simulation_on_tape(&cfg, &tape)?;
        cycles_completed += rep.major_cycles_completed + rep.minor_scavenges_completed;
        safety_faults += rep.safety_faults;
        precision_faults += rep.precision_faults;
    }

    Ok(StressProfileSummary {
        name: "generational_card_table_churn",
        iterations_run: iterations,
        cycles_completed,
        safety_faults,
        precision_faults,
        invariant_violations: 0,
        residual_leaks: 0,
    })
}

/// Negative control 1A & 1B: weak-upgrade read-barrier omission under black-root policy during
/// BOTH `Marking` and `WaitingForMarkTerm` must trigger `OracleDanglingPointer`!
pub fn verify_negative_control_weak_read_barrier_omission() -> Result<(bool, bool), String> {
    // Sub-case A: UpgradeWeak during Marking
    let mut vm_mark = WeakFinalizerVm::new(BLACK_ROOT_YUASA_POLICY, 4, 1, 2)?;
    vm_mark.set_weak_read_barrier_enabled(false);
    // Alloc A (slot 0) and B (slot 1), G0 -> A, A.f0 -> B, W0 -> B, clear regs
    vm_mark.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 0,
        label_id: 0,
    })?;
    vm_mark.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 1,
        label_id: 1,
    })?;
    vm_mark.step_mutator(WfMutatorOp::StoreGlobal {
        fiber: 0,
        global_idx: 0,
        src_reg: Some(0),
    })?;
    vm_mark.step_mutator(WfMutatorOp::CreateWeak {
        fiber: 0,
        src_reg: 1,
        weak_id: 0,
    })?;
    vm_mark.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 0,
    })?;
    vm_mark.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 1,
    })?;

    // Start mark cycle -> ScanGlobalsAndQueueStw (A shaded Gray, B stays White) -> ScanAllStacksStw -> Marking
    vm_mark.step_collector()?; // RequestSafepoint(MarkStart)
    vm_mark.step_mutator(WfMutatorOp::PollSafepoint { fiber: 0 })?;
    vm_mark.step_collector()?; // ScanGlobalsAndQueueStw
    vm_mark.step_collector()?; // ScanAllStacksStw -> Marking (M0 root_color = BlackRoot!)
    assert_eq!(vm_mark.phase(), WfPhase::Marking);

    // Upgrade weak ref W0 -> White B into M0.r2 during Marking (read barrier DISABLED -> B stays White!)
    vm_mark.step_mutator(WfMutatorOp::UpgradeWeak {
        fiber: 0,
        weak_id: 0,
        dst_reg: 2,
    })?;
    // Finish Marking + Sweep -> B is swept while M0.r2 still holds B -> OracleDanglingPointer!
    while vm_mark.phase() != WfPhase::Idle {
        if vm_mark.can_step_collector() {
            vm_mark.step_collector()?;
        } else {
            vm_mark.step_mutator(WfMutatorOp::PollSafepoint { fiber: 0 })?;
        }
    }
    let caught_marking = vm_mark
        .violations()
        .iter()
        .any(|v| v.kind == WfInvariantKind::OracleDanglingPointer);

    // Sub-case B: UpgradeWeak during WaitingForMarkTerm
    let mut vm_wait = WeakFinalizerVm::new(BLACK_ROOT_YUASA_POLICY, 4, 2, 2)?;
    vm_wait.set_weak_read_barrier_enabled(false);
    vm_wait.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 0,
        label_id: 0,
    })?;
    vm_wait.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 1,
        label_id: 1,
    })?;
    vm_wait.step_mutator(WfMutatorOp::StoreGlobal {
        fiber: 0,
        global_idx: 0,
        src_reg: Some(0),
    })?;
    vm_wait.step_mutator(WfMutatorOp::CreateWeak {
        fiber: 0,
        src_reg: 1,
        weak_id: 0,
    })?;
    vm_wait.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 0,
    })?;
    vm_wait.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 1,
    })?;

    vm_wait.step_collector()?; // RequestSafepoint(MarkStart)
    vm_wait.step_mutator(WfMutatorOp::PollSafepoint { fiber: 0 })?;
    vm_wait.step_mutator(WfMutatorOp::PollSafepoint { fiber: 1 })?;
    vm_wait.step_collector()?; // ScanGlobalsAndQueueStw
    vm_wait.step_collector()?; // ScanAllStacksStw -> Marking
    vm_wait.step_collector()?; // PopMarkGray(A) -> worklist empty
    vm_wait.step_collector()?; // RequestSafepoint(MarkTerm) -> WaitingForMarkTerm!
    assert_eq!(vm_wait.phase(), WfPhase::WaitingForMarkTerm);

    // M0 upgrades W0 -> White B DURING WaitingForMarkTerm (read barrier DISABLED!)
    vm_wait.step_mutator(WfMutatorOp::UpgradeWeak {
        fiber: 0,
        weak_id: 0,
        dst_reg: 2,
    })?;
    vm_wait.step_mutator(WfMutatorOp::PollSafepoint { fiber: 0 })?;
    vm_wait.step_mutator(WfMutatorOp::PollSafepoint { fiber: 1 })?;
    while vm_wait.phase() != WfPhase::Idle {
        vm_wait.step_collector()?;
    }
    let caught_waiting = vm_wait
        .violations()
        .iter()
        .any(|v| v.kind == WfInvariantKind::OracleDanglingPointer);

    Ok((caught_marking, caught_waiting))
}

/// Negative control 2: omitting finalizer transitive resurrection drain under black-root policy
/// sweeps child B while A survives; resurrecting A into G0 exposes dangling `G0 -> A.f0 -> B` to SafetyOracle!
pub fn verify_negative_control_finalizer_drain_omission() -> Result<bool, String> {
    let mut vm = WeakFinalizerVm::new(BLACK_ROOT_YUASA_POLICY, 4, 1, 2)?;
    vm.set_skip_finalizer_resurrection_drain(true);

    vm.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 0,
        label_id: 0,
    })?; // A
    vm.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 1,
        label_id: 1,
    })?; // B
    vm.step_mutator(WfMutatorOp::StoreField {
        fiber: 0,
        obj_reg: 0,
        field_idx: 0,
        val_reg: Some(1),
    })?; // A.f0 = B
    vm.step_mutator(WfMutatorOp::RegisterFinalizer {
        fiber: 0,
        obj_reg: 0,
    })?;
    vm.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 0,
    })?;
    vm.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 1,
    })?;

    // Run cycle to Idle: A is queued & marked Black, B is swept Free!
    loop {
        if vm.can_step_collector() {
            vm.step_collector()?;
            if vm.phase() == WfPhase::Idle && vm.cycle_index() >= 1 {
                break;
            }
        } else {
            vm.step_mutator(WfMutatorOp::PollSafepoint { fiber: 0 })?;
        }
    }

    // Resurrect A into G0 -> SafetyOracle immediately detects dangling G0 -> A.f0 -> B!
    vm.step_mutator(WfMutatorOp::RunNextFinalizer {
        fiber: 0,
        resurrect_into_global: Some(0),
    })?;

    Ok(vm
        .violations()
        .iter()
        .any(|v| v.kind == WfInvariantKind::OracleDanglingPointer))
}

/// Negative control 3: cyclic churn under `HeapBarrierKind::None` on core `Vm` caught by `SafetyOracle`.
pub fn verify_negative_control_none_barrier_cyclic() -> Result<bool, String> {
    let policy = CollectorPolicy {
        barrier: HeapBarrierKind::None,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let r = |slot: u16| ObjRef { slot, epoch: 1 };
    let initial_slots = vec![
        InitialSlotSpec {
            slot: 0,
            epoch: 1,
            alloc_seq: 0,
            label_id: 0,
            fields: [Some(r(1)), None, None, None],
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
            fields: [Some(r(0)), None, None, None],
        },
    ];
    let mut globals = [None; NUM_GLOBALS];
    globals[0] = Some(r(0));
    globals[1] = Some(r(1));
    let m0 = vec![
        LegalMutatorOp::PollSafepoint { fiber: 0 },
        LegalMutatorOp::LoadGlobal {
            fiber: 0,
            dst_reg: 0,
            global_idx: 0,
        },
        LegalMutatorOp::LoadGlobal {
            fiber: 0,
            dst_reg: 1,
            global_idx: 1,
        },
        LegalMutatorOp::LoadField {
            fiber: 0,
            dst_reg: 2,
            obj_reg: 1,
            field_idx: 0,
        },
        // After A(0) is popped Black and B(1) is still Gray: hide C(2) in A.f1, break B.f0 -> C, clear regs!
        LegalMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 0,
            field_idx: 1,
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
            dst_reg: 0,
        },
        LegalMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 1,
        },
        LegalMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 2,
        },
        LegalMutatorOp::PollSafepoint { fiber: 0 },
    ];
    let arena = Arena::from_initial_slots(3, &initial_slots)?;
    let mut vm = Vm::new(
        policy,
        arena,
        1,
        globals,
        [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        vec![m0],
    )?;

    let mut faults = 0usize;
    vm.step_collector()?; // Request(MarkStart)
    vm.step_mutator(0)?; // Poll
    vm.step_collector()?; // ScanGlobals (A, B Gray; C White)
    vm.step_collector()?; // ScanStacks
    vm.step_collector()?; // PopMarkGray(A) -> A is Black, B still Gray, C still White!
    for _ in 0..8 {
        let s = vm.step_mutator(0)?;
        faults += s.newly_classified_faults.len();
    }
    while vm.phase() != CollectorPhase::Idle {
        if vm.can_step_collector() {
            let s = vm.step_collector()?;
            faults += s.newly_classified_faults.len();
        } else if vm.can_step_mutator(0) {
            let s = vm.step_mutator(0)?;
            faults += s.newly_classified_faults.len();
        } else {
            break;
        }
    }
    Ok(faults >= 1)
}

/// Runs the 4-profile adversarial stress/fuzz suite and optional 3 non-vacuous negative controls.
pub fn run_stress_fuzz_suite(cfg: &StressFuzzConfig) -> Result<StressFuzzReport, String> {
    if cfg.iterations == 0 || cfg.iterations > 10_000 {
        return Err(format!(
            "iterations {} outside valid range 1..=10000",
            cfg.iterations
        ));
    }
    let sound_cells = sound_16_cells();
    let mut rng = SplitMix64::new(cfg.seed);

    let cyclic_aba_profile = run_profile_1_cyclic_aba(&mut rng, cfg.iterations, &sound_cells)?;
    let (weak_race_profile, weak_upgrades_in_marking, weak_upgrades_in_waiting_mark_term) =
        run_profile_2_weak_races(&mut rng, cfg.iterations, &sound_cells)?;
    let (finalizer_resurrection_profile, queued_across_cycle_starts, finalizers_executed) =
        run_profile_3_finalizer_resurrection(&mut rng, cfg.iterations, &sound_cells)?;
    let generational_churn_profile = run_profile_4_generational_churn(cfg.seed, cfg.iterations)?;

    let mut negative_controls_tested = 0usize;
    let mut negative_controls_caught = 0usize;
    if cfg.negative_controls {
        negative_controls_tested = 3;
        let (nc1_mark, nc1_wait) = verify_negative_control_weak_read_barrier_omission()?;
        if nc1_mark && nc1_wait {
            negative_controls_caught += 1;
        }
        if verify_negative_control_finalizer_drain_omission()? {
            negative_controls_caught += 1;
        }
        if verify_negative_control_none_barrier_cyclic()? {
            negative_controls_caught += 1;
        }
    }

    Ok(StressFuzzReport {
        seed: cfg.seed,
        iterations: cfg.iterations,
        cyclic_aba_profile,
        weak_race_profile,
        finalizer_resurrection_profile,
        generational_churn_profile,
        weak_upgrades_in_marking,
        weak_upgrades_in_waiting_mark_term,
        queued_across_cycle_starts,
        finalizers_executed,
        negative_controls_tested,
        negative_controls_caught,
    })
}

fn encode_profile_json(p: &StressProfileSummary) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("name".into(), JsonValue::Str(p.name.to_string()));
    m.insert(
        "iterations_run".into(),
        JsonValue::Int(i64::from(p.iterations_run)),
    );
    m.insert(
        "cycles_completed".into(),
        JsonValue::Int(i64::from(p.cycles_completed)),
    );
    m.insert(
        "safety_faults".into(),
        JsonValue::Int(p.safety_faults as i64),
    );
    m.insert(
        "precision_faults".into(),
        JsonValue::Int(p.precision_faults as i64),
    );
    m.insert(
        "invariant_violations".into(),
        JsonValue::Int(p.invariant_violations as i64),
    );
    m.insert(
        "residual_leaks".into(),
        JsonValue::Int(p.residual_leaks as i64),
    );
    JsonValue::Object(m)
}

pub fn format_stress_fuzz_report_json(report: &StressFuzzReport, cfg: &StressFuzzConfig) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "seed_hex".into(),
        JsonValue::Str(format!("0x{:016x}", report.seed)),
    );
    root.insert(
        "iterations".into(),
        JsonValue::Int(i64::from(report.iterations)),
    );
    root.insert("is_green".into(), JsonValue::Bool(report.is_green(cfg)));
    root.insert(
        "weak_upgrades_in_marking".into(),
        JsonValue::Int(i64::from(report.weak_upgrades_in_marking)),
    );
    root.insert(
        "weak_upgrades_in_waiting_mark_term".into(),
        JsonValue::Int(i64::from(report.weak_upgrades_in_waiting_mark_term)),
    );
    root.insert(
        "queued_across_cycle_starts".into(),
        JsonValue::Int(i64::from(report.queued_across_cycle_starts)),
    );
    root.insert(
        "finalizers_executed".into(),
        JsonValue::Int(i64::from(report.finalizers_executed)),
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
        "profiles".into(),
        JsonValue::Array(vec![
            encode_profile_json(&report.cyclic_aba_profile),
            encode_profile_json(&report.weak_race_profile),
            encode_profile_json(&report.finalizer_resurrection_profile),
            encode_profile_json(&report.generational_churn_profile),
        ]),
    );
    serialize_json(&JsonValue::Object(root))
}
