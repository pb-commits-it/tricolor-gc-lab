#![forbid(unsafe_code)]

use tricolor_core::json::parse_strict_json;
use tricolor_core::stress_fuzz::{
    format_stress_fuzz_report_json, run_stress_fuzz_suite,
    verify_negative_control_finalizer_drain_omission, verify_negative_control_none_barrier_cyclic,
    verify_negative_control_weak_read_barrier_omission, StressFuzzConfig,
};
use tricolor_core::weak_finalizer::{
    FinalizerState, WeakFinalizerVm, WfMutatorOp, WfPhase, BLACK_ROOT_YUASA_POLICY,
};

fn drive_to_idle(vm: &mut WeakFinalizerVm) {
    let mut guard = 0u32;
    loop {
        guard += 1;
        assert!(guard <= 1024, "drive_to_idle exceeded guard");
        if vm.can_step_collector() {
            let prev = vm.cycle_index();
            vm.step_collector().expect("collector step");
            if vm.phase() == WfPhase::Idle && vm.cycle_index() >= prev && prev > 0 {
                break;
            }
            if vm.phase() == WfPhase::Idle && vm.cycle_index() > prev {
                break;
            }
        } else {
            for f in 0..2u8 {
                if vm.can_step_mutator(f) {
                    vm.step_mutator(WfMutatorOp::PollSafepoint { fiber: f })
                        .expect("poll safepoint");
                }
            }
        }
    }
}

#[test]
fn weak_ref_atomic_clearing_and_upgrade_read_barrier_in_marking_and_waiting_for_mark_term_vs_negative_control(
) {
    // 1. Sound upgrade during Marking shades target Gray and keeps upgraded strong ref live!
    let mut vm_mark = WeakFinalizerVm::new(BLACK_ROOT_YUASA_POLICY, 4, 1, 2).expect("vm_mark init");
    vm_mark
        .step_mutator(WfMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 0,
            label_id: 0,
        })
        .expect("alloc A");
    vm_mark
        .step_mutator(WfMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 1,
            label_id: 1,
        })
        .expect("alloc B");
    vm_mark
        .step_mutator(WfMutatorOp::StoreGlobal {
            fiber: 0,
            global_idx: 0,
            src_reg: Some(0),
        })
        .expect("G0=A");
    vm_mark
        .step_mutator(WfMutatorOp::CreateWeak {
            fiber: 0,
            src_reg: 1,
            weak_id: 0,
        })
        .expect("W0=B");
    vm_mark
        .step_mutator(WfMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 0,
        })
        .expect("clear r0");
    vm_mark
        .step_mutator(WfMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 1,
        })
        .expect("clear r1");

    vm_mark.step_collector().expect("req MarkStart");
    vm_mark
        .step_mutator(WfMutatorOp::PollSafepoint { fiber: 0 })
        .expect("park M0");
    vm_mark.step_collector().expect("ScanGlobalsAndQueue");
    vm_mark.step_collector().expect("ScanAllStacks");
    assert_eq!(vm_mark.phase(), WfPhase::Marking);

    // Upgrade W0 -> White B during Marking (read barrier enabled -> B shaded Gray!)
    vm_mark
        .step_mutator(WfMutatorOp::UpgradeWeak {
            fiber: 0,
            weak_id: 0,
            dst_reg: 2,
        })
        .expect("upgrade W0 during Marking");
    assert_eq!(vm_mark.weak_upgrades_in_marking(), 1);
    drive_to_idle(&mut vm_mark);
    assert!(
        vm_mark.violations().is_empty(),
        "sound weak upgrade in Marking must have 0 violations: {:?}",
        vm_mark.violations()
    );
    assert!(
        vm_mark.weak_cells()[0].is_some(),
        "upgraded live referent must remain valid in weak_cells[0]"
    );

    // Drop strong ref r2 -> next cycle clears weak_cells[0] atomically before sweeping B!
    vm_mark
        .step_mutator(WfMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 2,
        })
        .expect("drop r2");
    vm_mark.step_collector().expect("start cycle 2");
    drive_to_idle(&mut vm_mark);
    assert!(vm_mark.violations().is_empty());
    assert_eq!(
        vm_mark.weak_cells()[0],
        None,
        "dead weak target must be cleared atomically at MarkTermStw"
    );
    assert!(vm_mark.weak_clears_total() >= 1);

    // 2. Sound upgrade during WaitingForMarkTerm shades target Gray -> MarkTermAbortStw drains it safely!
    let mut vm_wait = WeakFinalizerVm::new(BLACK_ROOT_YUASA_POLICY, 4, 2, 2).expect("vm_wait init");
    vm_wait
        .step_mutator(WfMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 0,
            label_id: 0,
        })
        .expect("alloc A");
    vm_wait
        .step_mutator(WfMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 1,
            label_id: 1,
        })
        .expect("alloc B");
    vm_wait
        .step_mutator(WfMutatorOp::StoreGlobal {
            fiber: 0,
            global_idx: 0,
            src_reg: Some(0),
        })
        .expect("G0=A");
    vm_wait
        .step_mutator(WfMutatorOp::CreateWeak {
            fiber: 0,
            src_reg: 1,
            weak_id: 0,
        })
        .expect("W0=B");
    vm_wait
        .step_mutator(WfMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 0,
        })
        .expect("clear r0");
    vm_wait
        .step_mutator(WfMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 1,
        })
        .expect("clear r1");

    vm_wait.step_collector().expect("req MarkStart");
    vm_wait
        .step_mutator(WfMutatorOp::PollSafepoint { fiber: 0 })
        .expect("park M0");
    vm_wait
        .step_mutator(WfMutatorOp::PollSafepoint { fiber: 1 })
        .expect("park M1");
    vm_wait.step_collector().expect("ScanGlobalsAndQueue");
    vm_wait.step_collector().expect("ScanAllStacks");
    vm_wait.step_collector().expect("PopMarkGray A");
    vm_wait.step_collector().expect("Request MarkTerm");
    assert_eq!(vm_wait.phase(), WfPhase::WaitingForMarkTerm);

    vm_wait
        .step_mutator(WfMutatorOp::UpgradeWeak {
            fiber: 0,
            weak_id: 0,
            dst_reg: 2,
        })
        .expect("upgrade W0 during WaitingForMarkTerm");
    assert_eq!(vm_wait.weak_upgrades_in_waiting_mark_term(), 1);
    drive_to_idle(&mut vm_wait);
    assert!(
        vm_wait.violations().is_empty(),
        "sound weak upgrade during WaitingForMarkTerm must have 0 violations: {:?}",
        vm_wait.violations()
    );
    assert!(vm_wait.weak_cells()[0].is_some());

    // 3. Negative control: disabling read barrier fails in BOTH Marking AND WaitingForMarkTerm!
    let (caught_marking, caught_waiting) =
        verify_negative_control_weak_read_barrier_omission().expect("neg control 1");
    assert!(
        caught_marking,
        "omitting weak read barrier during Marking must trigger OracleDanglingPointer"
    );
    assert!(
        caught_waiting,
        "omitting weak read barrier during WaitingForMarkTerm must trigger OracleDanglingPointer"
    );
}

#[test]
fn finalizer_queue_root_protection_resurrection_barrier_one_shot_and_cycle_reclamation() {
    let mut vm = WeakFinalizerVm::new(BLACK_ROOT_YUASA_POLICY, 8, 1, 4).expect("vm init");

    // Allocate A -> B, register finalizer on A, drop strong refs.
    vm.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 0,
        label_id: 1,
    })
    .expect("alloc A");
    let a_ref = vm.fibers()[0].regs[0].expect("A ref");
    let a_seq = vm.arena().alloc_seq_of(a_ref).expect("A seq");

    vm.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 1,
        label_id: 2,
    })
    .expect("alloc B");
    vm.step_mutator(WfMutatorOp::StoreField {
        fiber: 0,
        obj_reg: 0,
        field_idx: 0,
        val_reg: Some(1),
    })
    .expect("A.f0 = B");
    vm.step_mutator(WfMutatorOp::RegisterFinalizer {
        fiber: 0,
        obj_reg: 0,
    })
    .expect("register A");
    // Registering again is idempotent
    vm.step_mutator(WfMutatorOp::RegisterFinalizer {
        fiber: 0,
        obj_reg: 0,
    })
    .expect("idempotent register A");
    assert_eq!(vm.finalizer_state(a_seq), FinalizerState::Registered);

    vm.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 0,
    })
    .expect("drop A");
    vm.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 1,
    })
    .expect("drop B");

    // Cycle 1: A is unreachable & Registered -> PendingResurrection on finalizer_queue, A & B survive!
    vm.step_collector().expect("start cycle 1");
    drive_to_idle(&mut vm);
    assert!(vm.violations().is_empty());
    assert_eq!(vm.finalizer_queue().len(), 1);
    assert_eq!(
        vm.finalizer_state(a_seq),
        FinalizerState::PendingResurrection
    );
    assert_eq!(vm.arena().occupied_count(), 2);

    // Cycle 2 starts BEFORE RunNextFinalizer drains finalizer_queue -> queue-as-root protects A & B!
    vm.step_collector().expect("start cycle 2");
    drive_to_idle(&mut vm);
    assert!(vm.violations().is_empty());
    assert_eq!(vm.queued_across_cycle_starts(), 1);
    assert_eq!(vm.finalizer_queue().len(), 1);
    assert_eq!(vm.arena().occupied_count(), 2);

    // Start Cycle 3 and run RunNextFinalizer mid-marking resurrecting A into G0 via StoreGlobal barrier!
    vm.step_collector().expect("req MarkStart cycle 3");
    vm.step_mutator(WfMutatorOp::PollSafepoint { fiber: 0 })
        .expect("park M0");
    vm.step_collector().expect("ScanGlobalsAndQueue");
    vm.step_collector().expect("ScanAllStacks");
    assert_eq!(vm.phase(), WfPhase::Marking);

    vm.step_mutator(WfMutatorOp::RunNextFinalizer {
        fiber: 0,
        resurrect_into_global: Some(0),
    })
    .expect("resurrect A into G0 during Marking");
    assert_eq!(vm.finalizer_state(a_seq), FinalizerState::Finalized);
    assert_eq!(vm.finalizer_run_count(a_seq), 1);

    drive_to_idle(&mut vm);
    assert!(vm.violations().is_empty());
    assert_eq!(vm.arena().occupied_count(), 2);
    assert_eq!(vm.globals()[0], Some(a_ref));

    // Re-registering a Finalized object must be refused (one-shot finalizer contract).
    vm.step_mutator(WfMutatorOp::LoadGlobal {
        fiber: 0,
        dst_reg: 0,
        global_idx: 0,
    })
    .expect("load G0");
    vm.step_mutator(WfMutatorOp::RegisterFinalizer {
        fiber: 0,
        obj_reg: 0,
    })
    .expect("attempt re-register finalized A");
    assert_eq!(vm.finalizer_state(a_seq), FinalizerState::Finalized);

    // Drain roots + finalizers + quiescent cycles -> both A and B reclaimed with 0 leaks & 1 total run!
    let extra = vm
        .drain_and_verify_eventual_reclamation()
        .expect("eventual reclamation");
    assert!(extra.is_empty());
    assert!(vm.violations().is_empty());
    assert_eq!(vm.arena().occupied_count(), 0);
    assert_eq!(vm.finalizer_run_count(a_seq), 1);

    // Negative control: omitting finalizer transitive drain triggers OracleDanglingPointer!
    assert!(
        verify_negative_control_finalizer_drain_omission().expect("neg control 2"),
        "omitting finalizer resurrection drain must be caught by SafetyOracle"
    );
}

#[test]
fn weak_ref_to_finalizable_cycle_preserves_resurrection_then_clears_after_finalization() {
    let mut vm = WeakFinalizerVm::new(BLACK_ROOT_YUASA_POLICY, 8, 1, 4).expect("vm init");

    // Mutually-referencing finalizable cycle A <-> B with weak reference W0 -> B.
    vm.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 0,
        label_id: 10,
    })
    .expect("alloc A");
    vm.step_mutator(WfMutatorOp::Alloc {
        fiber: 0,
        dst_reg: 1,
        label_id: 11,
    })
    .expect("alloc B");
    vm.step_mutator(WfMutatorOp::StoreField {
        fiber: 0,
        obj_reg: 0,
        field_idx: 0,
        val_reg: Some(1),
    })
    .expect("A.f0 = B");
    vm.step_mutator(WfMutatorOp::StoreField {
        fiber: 0,
        obj_reg: 1,
        field_idx: 0,
        val_reg: Some(0),
    })
    .expect("B.f0 = A");
    vm.step_mutator(WfMutatorOp::RegisterFinalizer {
        fiber: 0,
        obj_reg: 0,
    })
    .expect("reg A");
    vm.step_mutator(WfMutatorOp::RegisterFinalizer {
        fiber: 0,
        obj_reg: 1,
    })
    .expect("reg B");
    vm.step_mutator(WfMutatorOp::CreateWeak {
        fiber: 0,
        src_reg: 1,
        weak_id: 0,
    })
    .expect("W0 = B");
    vm.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 0,
    })
    .expect("clear r0");
    vm.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 1,
    })
    .expect("clear r1");

    // Cycle 1: ResurrectFinalizersStw runs BEFORE ClearDeadWeaksStw, so both A and B are shaded
    // Black for finalization and W0 remains intact (upgradeable) during the resurrection cycle!
    vm.step_collector().expect("start cycle 1");
    drive_to_idle(&mut vm);
    assert!(vm.violations().is_empty());
    assert_eq!(vm.finalizer_queue().len(), 2);
    assert!(
        vm.weak_cells()[0].is_some(),
        "resurrection-before-weak-clearing preserves W0 -> PendingResurrection B"
    );

    // Explicitly test upgrading W0 to PendingResurrection B and immediately dropping the register.
    vm.step_mutator(WfMutatorOp::UpgradeWeak {
        fiber: 0,
        weak_id: 0,
        dst_reg: 2,
    })
    .expect("upgrade W0 while B is PendingResurrection");
    assert!(vm.fibers()[0].regs[2].is_some());
    vm.step_mutator(WfMutatorOp::ClearReg {
        fiber: 0,
        dst_reg: 2,
    })
    .expect("clear r2");

    // Run both finalizers without resurrection, then run Cycle 2 -> W0 cleared & cycle A<->B freed!
    vm.step_mutator(WfMutatorOp::RunNextFinalizer {
        fiber: 0,
        resurrect_into_global: None,
    })
    .expect("run fin 1");
    vm.step_mutator(WfMutatorOp::RunNextFinalizer {
        fiber: 0,
        resurrect_into_global: None,
    })
    .expect("run fin 2");
    assert!(vm.finalizer_queue().is_empty());

    vm.step_collector().expect("start cycle 2");
    drive_to_idle(&mut vm);
    assert!(vm.violations().is_empty());
    assert_eq!(
        vm.weak_cells()[0],
        None,
        "after finalization, unreachable B must be cleared from W0 atomically before sweep"
    );
    assert_eq!(
        vm.arena().occupied_count(),
        0,
        "finalized cycle A <-> B must be completely reclaimed"
    );
}

#[test]
fn adversarial_four_profile_stress_suite_passes_with_three_non_vacuous_negative_controls() {
    let cfg = StressFuzzConfig {
        seed: 0x5EED_2026,
        iterations: 32,
        negative_controls: true,
    };
    let report = run_stress_fuzz_suite(&cfg).expect("stress suite must succeed");
    assert!(
        report.is_green(&cfg),
        "stress report must be green: {:?}",
        report
    );
    assert_eq!(report.negative_controls_tested, 3);
    assert_eq!(report.negative_controls_caught, 3);
    assert!(report.weak_upgrades_in_marking > 0);
    assert!(report.weak_upgrades_in_waiting_mark_term > 0);
    assert!(report.queued_across_cycle_starts >= cfg.iterations);
    assert!(report.finalizers_executed > 0);
    assert!(verify_negative_control_none_barrier_cyclic().expect("neg control 3"));

    let json = format_stress_fuzz_report_json(&report, &cfg);
    let parsed = parse_strict_json(&json).expect("valid strict stress JSON");
    assert!(parsed.as_object().is_ok());
    assert!(json.contains("\"is_green\":true"));
    assert!(json.contains("\"negative_controls_caught\":3"));
}
