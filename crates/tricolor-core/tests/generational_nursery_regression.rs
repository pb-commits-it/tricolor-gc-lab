#![forbid(unsafe_code)]

use std::path::Path;

use tricolor_core::arena::{
    AllocMarkColor, CardState, EdgeSrc, GenerationalConfig, InitialSlotSpec, ObjRef,
    MAX_FIBERS_CAPACITY, NUM_FIBER_REGS, NUM_GLOBALS,
};
use tricolor_core::classifier::ClassifiedFault;
use tricolor_core::counterfactual::{run_raw_tape, ActorSlot, ScheduleTape};
use tricolor_core::fuzz::{run_generational_fuzz_suite, GenerationalFuzzConfig};
use tricolor_core::monitor::CardCoverageStatus;
use tricolor_core::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use tricolor_core::presets::PresetId;
use tricolor_core::replay::{
    run_preset_session, verify_bounds_suite_case, verify_official_corpus_dir, BoundsCaseKind,
    SimError,
};
use tricolor_core::vm::{CollectorOp, ExecutedOp, LegalMutatorOp, VmFault};

#[test]
fn t4_f4a_sole_oldgen_ref_swept_vs_promoted_and_card_metrics() {
    // Primary F4a: card_barrier_enabled = false -> singular SweptLiveObject(YoungX(0,1)) at t = 9!
    let f4a_bad = run_preset_session(PresetId::NurseryCardDropSoleRef, None).expect("F4a bad");
    assert_eq!(f4a_bad.total_steps, 9);
    assert_eq!(
        f4a_bad.steps[3].invariants.card_coverage_status,
        CardCoverageStatus::Breach
    );
    assert_eq!(f4a_bad.steps[3].invariants.missing_dirty_cards, vec![0]);
    assert!(matches!(
        f4a_bad.steps[9].newly_classified_faults.as_slice(),
        [ClassifiedFault::SweptLiveObject {
            target: ObjRef { slot: 0, epoch: 1 },
            alloc_seq: 5,
            freed_at_step: 9,
            ..
        }]
    ));

    // Sound F4a: card_barrier_enabled = true -> promotes YoungX(0,1) -> (9,1),
    // scans 4 of 8 OldGen slots (amplification 4/8), 1 young-holding slot (false sharing (4-1)/4),
    // resets Card 0 = Clean, 0 faults!
    let f4a_good =
        run_preset_session(PresetId::NurseryCardDropSoleRefSound, None).expect("F4a sound");
    assert!(f4a_good.detected_safety_faults.is_empty());
    assert!(f4a_good.precision_faults.is_empty());
    let s9 = &f4a_good.steps[9];
    assert_eq!(
        s9.executed_op,
        ExecutedOp::Collector(CollectorOp::MinorScavenge {
            promoted_count: 1,
            slots_scanned: 4,
        })
    );
    assert_eq!(s9.counters.old_slots_scanned_in_dirty_cards, 4);
    assert_eq!(s9.counters.total_old_gen_slots, 8);
    assert_eq!(s9.counters.dirty_card_slots_with_young_ref, 1);
    assert_eq!(s9.invariants.card_coverage_status, CardCoverageStatus::Ok);
}

#[test]
fn t4_f4b_aliased_ref_stale_unforwarded_vs_forwarded() {
    // Primary F4b: card_barrier_enabled = false -> promotes YoungX(0,1) -> (9,1) via M0.r0,
    // leaves CLEAN Card 0 OldA(4,1).f0 = (0,1) unforwarded -> StaleUnforwardedRef at t = 8!
    let f4b_bad = run_preset_session(PresetId::NurseryCardUnforwardedAlias, None).expect("F4b bad");
    assert_eq!(f4b_bad.total_steps, 8);
    assert!(matches!(
        f4b_bad.steps[8].newly_classified_faults.as_slice(),
        [ClassifiedFault::StaleUnforwardedRef {
            bad_edge_src: EdgeSrc::HeapField {
                obj: ObjRef { slot: 4, epoch: 1 },
                field: 0,
            },
            old_target: ObjRef { slot: 0, epoch: 1 },
            promoted_to: ObjRef { slot: 9, epoch: 1 },
            alloc_seq: 5,
            promoted_at_step: 8,
            ..
        }]
    ));

    let f4b_good =
        run_preset_session(PresetId::NurseryCardUnforwardedAliasSound, None).expect("F4b sound");
    assert!(f4b_good.detected_safety_faults.is_empty());
    assert!(f4b_good.precision_faults.is_empty());
}

#[test]
fn transitive_live_young_and_f4c_deferral_atomic_capacity_and_nepotism() {
    // 1. Transitive 3-hop young chain: OldA(4,1).f0 -> Y0(0,1).f0 -> Y1(1,1).f0 -> Y2(2,1)
    // with M0 registers cleared so Y1 and Y2 are reachable ONLY transitively from Y0!
    let mut globals = [None; NUM_GLOBALS];
    globals[0] = Some(ObjRef { slot: 4, epoch: 1 });
    let gen_cfg = GenerationalConfig {
        nursery_slots: 4,
        card_shift: 2,
        promotion_age: 1,
        card_barrier_enabled: true,
    };
    let m0 = vec![
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 0,
            label_id: 10,
        }, // Y0(0,1)
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 1,
            label_id: 11,
        }, // Y1(1,1)
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 2,
            label_id: 12,
        }, // Y2(2,1)
        LegalMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 0,
            field_idx: 0,
            val_reg: Some(1),
        }, // Y0.f0 := Y1
        LegalMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 1,
            field_idx: 0,
            val_reg: Some(2),
        }, // Y1.f0 := Y2
        LegalMutatorOp::LoadGlobal {
            fiber: 0,
            dst_reg: 3,
            global_idx: 0,
        }, // OldA(4,1)
        LegalMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 3,
            field_idx: 0,
            val_reg: Some(0),
        }, // OldA.f0 := Y0 (dirties Card 0)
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
        LegalMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 3,
        },
        LegalMutatorOp::PollSafepoint { fiber: 0 },
    ];
    use ActorSlot::{Collector as C, CollectorRequestMinor as CM, Mutator};
    let m = Mutator { fiber: 0 };
    let tape = ScheduleTape {
        total_slots: 12,
        active_fibers: 1,
        generational: Some(gen_cfg),
        initial_slots: vec![InitialSlotSpec {
            slot: 4,
            epoch: 1,
            alloc_seq: 0,
            label_id: 4,
            fields: [None, None, None, None],
        }],
        initial_globals: globals,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![m0],
        actor_slots: vec![m, m, m, m, m, m, m, m, m, m, m, CM, m, C],
    };
    let pol = CollectorPolicy {
        barrier: HeapBarrierKind::Go18HybridConditional,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let exec = run_raw_tape(&tape, pol, 0).expect("transitive chain run");
    assert!(exec.detected_safety_faults.is_empty());
    assert_eq!(exec.vm.counters().total_promoted_objects, 3);
    assert_eq!(
        exec.vm.arena().card_state(0),
        Some(CardState::Clean),
        "Card 0 must reset to Clean once all 3 young objects promote to OldGen"
    );

    // 2. F4c preset: deferred minor during Major Marking + nepotism tag + Major reclamation!
    let f4c = run_preset_session(PresetId::NurseryDeferCapacityNepotism, None).expect("F4c preset");
    assert!(f4c.detected_safety_faults.is_empty());
    assert!(f4c.precision_faults.is_empty());
    assert!(
        f4c.steps.iter().any(|s| s.minor_scavenge_deferred),
        "F4c must exercise minor_scavenge_deferred = true during active Major GC"
    );
    assert!(
        f4c.steps.iter().any(|s| !s.nepotism_seqs.is_empty()),
        "F4c must tag dead-OldGen dirty-card survivor as NEPOTISM until Major GC"
    );
    assert!(
        f4c.steps.last().expect("last").nepotism_seqs.is_empty(),
        "Subsequent Major GC in F4c must reclaim nepotism survivor"
    );

    // 3. Atomic pre-flight OldGen capacity check: |LiveYoung| = 2 > free_old_slots = 1 ->
    // OldGenPromotionExhausted with ZERO partial movement!
    let cap_exec = run_preset_session(PresetId::NurseryCapacityAbort, None).expect("capacity run");
    assert_eq!(
        cap_exec.final_vm_fault,
        Some(VmFault::OldGenPromotionExhausted {
            needed: 2,
            available: 1
        })
    );
    let pre_scavenge_vm_slots = cap_exec.steps[cap_exec.steps.len() - 2]
        .oracle
        .live_valid
        .clone();
    let post_abort_vm_slots = cap_exec
        .steps
        .last()
        .expect("last")
        .oracle
        .live_valid
        .clone();
    assert_eq!(
        pre_scavenge_vm_slots, post_abort_vm_slots,
        "OldGenPromotionExhausted must perform ZERO partial movement"
    );
}

#[test]
fn f8_bounds_and_malformed_inputs_and_generational_fuzzer_are_green() {
    for case in BoundsCaseKind::ALL {
        let err = verify_bounds_suite_case(case).expect_err("malformed input must fail closed");
        match case {
            BoundsCaseKind::OversizedBase64Url
            | BoundsCaseKind::OversizedJson
            | BoundsCaseKind::VisualSlotCapExceeded
            | BoundsCaseKind::NestingDepthExceeded
            | BoundsCaseKind::SlotIndexOutOfRange
            | BoundsCaseKind::RegisterIndexOutOfRange
            | BoundsCaseKind::GlobalIndexOutOfRange
            | BoundsCaseKind::FieldIndexOutOfRange
            | BoundsCaseKind::UnalignedNurserySlots
            | BoundsCaseKind::InvalidCardShift
            | BoundsCaseKind::InvalidPromotionAge
            | BoundsCaseKind::ExhaustedAllocSeq
            | BoundsCaseKind::ExhaustedEpoch
            | BoundsCaseKind::ActorSlotsCapExceeded => {
                assert!(
                    matches!(err, SimError::BoundsExceeded(_)),
                    "{case:?}: {err}"
                );
            }
            BoundsCaseKind::HistoryByteCapExceeded => {
                assert!(matches!(err, SimError::HistoryByteBudgetExceeded { .. }));
            }
            BoundsCaseKind::UnknownField
            | BoundsCaseKind::DuplicateKey
            | BoundsCaseKind::FloatValue
            | BoundsCaseKind::DuplicateAllocSeq => {
                assert!(
                    matches!(err, SimError::InvalidReplaySchema(_)),
                    "{case:?}: {err}"
                );
            }
        }
    }

    // Generational fuzzer fast unit smoke (CLI runs full 5,000 completed generational cycles)
    let gen_fuzz = run_generational_fuzz_suite(&GenerationalFuzzConfig {
        seed: 0x5EED_2026,
        completed_cycles: 320,
        max_steps: 600,
    })
    .expect("generational fuzz");
    assert!(gen_fuzz.completed_generational_cycles >= 320);
    assert_eq!(gen_fuzz.safety_faults, 0);
    assert_eq!(gen_fuzz.precision_faults, 0);
    assert_eq!(gen_fuzz.incomplete_schedules, 0);
    assert!(gen_fuzz.deferred_minors_observed > 0);
    assert!(gen_fuzz.transitive_promotions_observed > 0);
    assert!(gen_fuzz.negative_card_off_faults == 2); // F4a + F4b

    // Verify all 17 official golden fixtures pass!
    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let summary = verify_official_corpus_dir(&fixtures_dir).expect("official golden corpus");
    assert_eq!(summary.total_count, 17);
    assert_eq!(summary.passed_count, 17);
}
