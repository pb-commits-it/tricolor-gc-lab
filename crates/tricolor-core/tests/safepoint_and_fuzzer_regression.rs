#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use tricolor_core::arena::{AllocMarkColor, EdgeSrc, ObjRef};
use tricolor_core::classifier::ClassifiedFault;
use tricolor_core::fuzz::{minimize_failing_schedule, run_fuzz_suite, FuzzConfig};
use tricolor_core::monitor::{PointerEdge, StrongStatus, WeakStatus};
use tricolor_core::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use tricolor_core::presets::{build_preset, PresetId};
use tricolor_core::replay::{
    run_preset_session, verify_fixture_json, verify_official_corpus_dir,
    OFFICIAL_CORPUS_FIXTURE_IDS,
};
use tricolor_core::vm::{
    CollectorOp, CollectorWarning, ExecutedOp, FiberState, SafepointReason, SafepointTarget,
};

#[test]
fn t3b_f3b_and_f3c_two_fiber_gray_root_protection_and_clear_reg_weak_breach() {
    // F3b: (YuasaDelete, IncrementalPerFiberSafepoint, rescan=false, Black)
    let f3b = run_preset_session(PresetId::StackHideDropDijkstra, None).expect("F3b run");
    assert_eq!(f3b.total_steps, 16);
    assert_eq!(f3b.detected_safety_faults.len(), 1);

    // Step 4: ScanFiber(M0) while M0 is Idle; M1 remains Unscanned (GrayRoot).
    assert_eq!(
        f3b.steps[4].executed_op,
        ExecutedOp::Collector(CollectorOp::ScanFiber { fiber: 0 })
    );
    // Step 5: PopMarkGray(A) turns A Black while M1 is still Unscanned (GrayRoot).
    assert_eq!(
        f3b.steps[5].executed_op,
        ExecutedOp::Collector(CollectorOp::PopMarkGray {
            popped: ObjRef { slot: 0, epoch: 1 }
        })
    );

    // Step 7: M1#2 StoreField(A.f0 := C): Strong BREACH [(HeapField(A, 0), C)], Weak OK via GrayRoot M1.r0 -> C!
    let s7 = &f3b.steps[7];
    assert_eq!(s7.invariants.strong_status, StrongStatus::Breach);
    assert_eq!(
        s7.invariants.strong_breach_edges,
        vec![PointerEdge {
            src: EdgeSrc::HeapField {
                obj: ObjRef { slot: 0, epoch: 1 },
                field: 0,
            },
            target: ObjRef { slot: 1, epoch: 1 },
        }]
    );
    assert_eq!(
        s7.invariants.weak_status,
        WeakStatus::Ok,
        "Unscanned M1.r0 -> C must act as GrayRoot protector at step 7"
    );

    // Step 8: M1#3 ClearReg(M1, r0): GrayRoot protector vanishes -> Weak FATAL at exact ClearReg step!
    let s8 = &f3b.steps[8];
    assert_eq!(s8.invariants.strong_status, StrongStatus::Breach);
    assert_eq!(s8.invariants.weak_status, WeakStatus::Fatal);
    assert_eq!(
        s8.invariants.fatal_unguarded_edges,
        vec![PointerEdge {
            src: EdgeSrc::HeapField {
                obj: ObjRef { slot: 0, epoch: 1 },
                field: 0,
            },
            target: ObjRef { slot: 1, epoch: 1 },
        }]
    );

    // Step 16: SweepSlot(1) -> SweptLiveObject(C(1, 1))
    assert!(matches!(
        f3b.steps[16].newly_classified_faults.as_slice(),
        [ClassifiedFault::SweptLiveObject {
            target: ObjRef { slot: 1, epoch: 1 },
            alloc_seq: 1,
            freed_at_step: 16,
            ..
        }]
    ));

    // Go18HybridConditional rescues T3b at step 7 (unscanned M1 triggers conditional Dijkstra half)!
    let go18 = CollectorPolicy {
        barrier: HeapBarrierKind::Go18HybridConditional,
        root_scan: RootScanMode::IncrementalPerFiberSafepoint,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let rescued =
        run_preset_session(PresetId::StackHideDropDijkstra, Some(go18)).expect("Go18 rescue");
    assert!(rescued.detected_safety_faults.is_empty());
    assert!(rescued.precision_faults.is_empty());

    // F3c: (YuasaDelete, IncrementalPerFiberSafepoint, rescan=true, Black) — terminal stack rescan
    // runs RescanFiberStw(0) and RescanFiberStw(1) at steps 14..15 and STILL fails at step 18!
    let f3c = run_preset_session(PresetId::StackHideDropDijkstraRescan, None).expect("F3c run");
    assert_eq!(f3c.total_steps, 18);
    assert_eq!(f3c.steps[7].invariants.weak_status, WeakStatus::Ok);
    assert_eq!(f3c.steps[8].invariants.weak_status, WeakStatus::Fatal);
    assert_eq!(
        f3c.steps[14].executed_op,
        ExecutedOp::Collector(CollectorOp::RescanFiberStw { fiber: 0 })
    );
    assert_eq!(
        f3c.steps[15].executed_op,
        ExecutedOp::Collector(CollectorOp::RescanFiberStw { fiber: 1 })
    );
    assert!(matches!(
        f3c.steps[18].newly_classified_faults.as_slice(),
        [ClassifiedFault::SweptLiveObject {
            target: ObjRef { slot: 1, epoch: 1 },
            alloc_seq: 1,
            freed_at_step: 18,
            ..
        }]
    ));
}

#[test]
fn t5_f5_safepoint_ttsp_starvation_vs_polled_loop() {
    let unpolled = run_preset_session(PresetId::SafepointTtspLoop, None).expect("T5 unpolled");
    assert!(unpolled.detected_safety_faults.is_empty());
    assert!(unpolled.precision_faults.is_empty());
    assert_eq!(unpolled.total_steps, 30);

    // Steps 2..=17 (wait_ops 1..=16) emit no warning; step 18 (wait_ops == 17 > 16) emits SafepointStarvation!
    assert!(unpolled.steps[..18].iter().all(|s| s.warnings.is_empty()));
    assert_eq!(
        unpolled.steps[18].warnings,
        vec![CollectorWarning::SafepointStarvation {
            fiber: 0,
            wait_ops: 17,
        }]
    );

    // Step 22: mandatory loop-exit PollSafepoint parks M0 (not last instruction -> Parked(MarkStart)) with ttsp = 20!
    assert_eq!(unpolled.steps[22].counters.ttsp_last_fiber_mutator_ops, 20);
    // Step 26: explicit RequestSafepoint(MarkTerm) before MarkTermFinishStw at step 28!
    assert_eq!(
        unpolled.steps[26].executed_op,
        ExecutedOp::Collector(CollectorOp::RequestSafepoint(SafepointTarget::AllFibers(
            SafepointReason::MarkTerm
        )))
    );

    // Polled comparison: PollSafepoint every 4 ComputeSteps -> parks at step 6 with ttsp = 4 <= 16,
    // 0 warnings, and safepoint_poll_density = 5 / 25!
    let polled = run_preset_session(PresetId::SafepointTtspPolled, None).expect("T5 polled");
    assert!(polled.detected_safety_faults.is_empty());
    assert!(polled.steps.iter().all(|s| s.warnings.is_empty()));
    assert_eq!(polled.steps[6].counters.ttsp_last_fiber_mutator_ops, 4);
    let last_polled = polled.steps.last().expect("last step");
    assert_eq!(last_polled.counters.poll_safepoint_ops, 5);
    assert_eq!(last_polled.counters.mutator_ops[0], 25);

    // Verify debug invariant that parked fibers reject mutator stepping.
    let spec = build_preset(PresetId::SafepointTtspPolled);
    let mut vm = spec.tape.build_vm(spec.default_policy).expect("vm");
    for slot in &spec.tape.actor_slots[..6] {
        match *slot {
            tricolor_core::counterfactual::ActorSlot::Collector => {
                vm.step_collector().expect("c");
            }
            tricolor_core::counterfactual::ActorSlot::CollectorRequestMinor => {
                vm.step_collector_request_minor().expect("cm");
            }
            tricolor_core::counterfactual::ActorSlot::Mutator { fiber } => {
                vm.step_mutator(fiber).expect("m");
            }
            tricolor_core::counterfactual::ActorSlot::EditMutator { fiber } => {
                vm.step_edit_mutator(fiber).expect("em");
            }
        }
    }
    assert_eq!(
        vm.fibers()[0].state,
        FiberState::Parked {
            reason: SafepointReason::MarkStart
        }
    );
    assert!(vm.step_mutator(0).is_err());
}

#[test]
fn fuzz_verifies_16_sound_cells_24_negative_controls_oom_separation_and_minimizer() {
    let cfg = FuzzConfig {
        seed: 0x5EED_2026,
        completed_schedules: 640, // 40 per sound cell in fast unit test; CLI runs >= 10,000
        negative_controls: true,
        max_slots: 24,
        max_steps: 512,
    };
    let report = run_fuzz_suite(&cfg, None).expect("fuzz suite");
    assert_eq!(report.sound_cells_tested, 16);
    assert!(report.completed_sweep_schedules >= 640);
    assert_eq!(report.incomplete_schedules, 0);
    assert_eq!(report.timeout_schedules, 0);
    assert!(
        report.oom_schedules > 0,
        "OOM schedules must be exercised and counted separately from completed/incomplete"
    );
    assert_eq!(report.sound_safety_faults, 0);
    assert_eq!(report.sound_precision_faults, 0);
    assert_eq!(report.negative_controls_tested, 24);
    assert_eq!(report.negative_controls_caught, 24);
    assert!(report.coverage.dijkstra_shades_observed > 0);
    assert!(report.coverage.yuasa_shades_observed > 0);
    assert!(report.coverage.black_to_white_strong_breaches_observed > 0);
    assert!(report.coverage.unscanned_fiber_interleavings_observed > 0);
    assert!(report.coverage.scanned_fiber_interleavings_observed > 0);
    assert!(report.coverage.multi_cycle_runs_completed > 0);

    // Minimizer + failing seed fixture retention test:
    // Take T1 padded with redundant ComputeStep instructions under None barrier, shrink it,
    // and verify the minimized reproducer is strictly smaller and round-trips as a valid fixture!
    let mut bloated = build_preset(PresetId::LostObjectUaf).tape;
    for _ in 0..6 {
        bloated.fiber_programs[0].insert(
            1,
            tricolor_core::vm::LegalMutatorOp::ComputeStep { fiber: 0 },
        );
        bloated.actor_slots.insert(
            5,
            tricolor_core::counterfactual::ActorSlot::Mutator { fiber: 0 },
        );
    }
    let none_pol = build_preset(PresetId::LostObjectUaf).default_policy;
    let orig_ops = bloated.actor_slots.len();
    let (minimized_tape, min_fixture_json) =
        minimize_failing_schedule(&bloated, none_pol, 0xDEAD_BEEF)
            .expect("must minimize failing schedule");
    assert!(
        minimized_tape.actor_slots.len() < orig_ops,
        "minimizer must prune redundant ops ({} -> {})",
        orig_ops,
        minimized_tape.actor_slots.len()
    );
    let parsed_id = verify_fixture_json(&min_fixture_json).expect("retained minimal fixture valid");
    assert!(parsed_id.starts_with("FUZZ-MIN-"));

    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let corpus = verify_official_corpus_dir(&fixtures_dir).expect("official corpus");
    assert_eq!(corpus.total_count, OFFICIAL_CORPUS_FIXTURE_IDS.len());
    assert_eq!(corpus.passed_count, OFFICIAL_CORPUS_FIXTURE_IDS.len());
    assert!(corpus.distinct_unsound_cells_verified >= 24);

    let _ = fs::metadata(&fixtures_dir).expect("fixtures dir exists");
}
