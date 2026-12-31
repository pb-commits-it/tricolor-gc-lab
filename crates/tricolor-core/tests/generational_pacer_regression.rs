#![forbid(unsafe_code)]

use tricolor_core::arena::{
    GenerationalConfig, InitialSlotSpec, ObjRef, MAX_FIBERS_CAPACITY, NUM_FIBER_REGS, NUM_GLOBALS,
    NUM_OBJECT_FIELDS,
};
use tricolor_core::counterfactual::{run_raw_tape, ScheduleTape, MAX_ADAPTED_STEPS};
use tricolor_core::json::parse_strict_json;
use tricolor_core::pacer::{
    compare_pacing_strategies, format_pacing_comparison_json,
    run_paced_card_barrier_negative_control, run_paced_simulation, run_paced_simulation_on_tape,
    PacingStopReason, PacingStrategy, PacingWorkloadConfig,
};
use tricolor_core::vm::{LegalMutatorOp, VmFault};

#[test]
fn proportional_assist_reduces_gc_burst_vs_stw_batch_with_zero_faults() {
    let cfg = PacingWorkloadConfig::default();
    let cmp = compare_pacing_strategies(&cfg).expect("comparison must succeed");
    assert!(cmp.is_green());

    assert_eq!(
        cmp.stw_batch.stop_reason,
        PacingStopReason::TargetMutatorOpsReached
    );
    assert_eq!(
        cmp.fixed_interleave.stop_reason,
        PacingStopReason::TargetMutatorOpsReached
    );
    assert_eq!(
        cmp.proportional_assist.stop_reason,
        PacingStopReason::TargetMutatorOpsReached
    );
    assert_eq!(cmp.stw_batch.safety_faults, 0);
    assert_eq!(cmp.stw_batch.precision_faults, 0);
    assert_eq!(cmp.fixed_interleave.safety_faults, 0);
    assert_eq!(cmp.fixed_interleave.precision_faults, 0);
    assert_eq!(cmp.proportional_assist.safety_faults, 0);
    assert_eq!(cmp.proportional_assist.precision_faults, 0);

    assert!(
        cmp.stw_batch.major_cycles_completed >= 1,
        "STW batch workload must trigger at least one major cycle"
    );
    assert!(
        cmp.proportional_assist.major_cycles_completed >= 1,
        "proportional assist workload must trigger at least one major cycle"
    );
    assert!(
        cmp.proportional_assist.max_contiguous_gc_burst_ops
            < cmp.stw_batch.max_contiguous_gc_burst_ops,
        "proportional assist burst ({}) must be strictly smaller than STW batch burst ({})",
        cmp.proportional_assist.max_contiguous_gc_burst_ops,
        cmp.stw_batch.max_contiguous_gc_burst_ops
    );

    let json = format_pacing_comparison_json(&cmp);
    let parsed = parse_strict_json(&json).expect("valid strict pacing JSON");
    assert!(parsed.as_object().is_ok());
    assert!(json.contains("\"is_green\":true"));
}

#[test]
fn card_shift_2_vs_3_preserves_schedule_and_quantifies_scan_amplification_inequality() {
    let cfg = PacingWorkloadConfig::default();
    let cmp = compare_pacing_strategies(&cfg).expect("comparison must succeed");
    assert_eq!(
        cmp.card_shift_2.stop_reason,
        PacingStopReason::TargetMutatorOpsReached
    );
    assert_eq!(
        cmp.card_shift_3.stop_reason,
        PacingStopReason::TargetMutatorOpsReached
    );
    assert_eq!(
        cmp.card_shift_2.generated_tape.actor_slots,
        cmp.card_shift_3.generated_tape.actor_slots,
        "card_shift 2 and 3 must execute identical pacing schedules because the pacer consumes no card-granular signals"
    );
    assert!(cmp.card_shift_2.minor_scavenges_completed >= 1);
    assert!(
        cmp.card_shift_3.old_slots_scanned > cmp.card_shift_2.old_slots_scanned,
        "wider 8-slot cards ({}) must scan strictly more OldGen slots than 4-slot cards ({}) on pinned seed",
        cmp.card_shift_3.old_slots_scanned,
        cmp.card_shift_2.old_slots_scanned
    );
    assert!(
        cmp.card_shift_3.card_false_sharing_bps >= cmp.card_shift_2.card_false_sharing_bps,
        "wider cards false sharing ({}) must be >= narrower cards ({})",
        cmp.card_shift_3.card_false_sharing_bps,
        cmp.card_shift_2.card_false_sharing_bps
    );
    assert!(
        cmp.card_shift_3.card_scan_amplification_x1000
            >= cmp.card_shift_2.card_scan_amplification_x1000
    );
}

#[test]
fn paced_schedule_tape_replays_bit_identically_via_run_raw_tape() {
    let cfg = PacingWorkloadConfig::default();
    let cmp = compare_pacing_strategies(&cfg).expect("comparison must succeed");
    for rep in [
        &cmp.stw_batch,
        &cmp.fixed_interleave,
        &cmp.proportional_assist,
        &cmp.card_shift_2,
        &cmp.card_shift_3,
    ] {
        assert!(
            rep.generated_tape.actor_slots.len() <= MAX_ADAPTED_STEPS as usize,
            "generated tape must fit within MAX_ADAPTED_STEPS"
        );
        let replayed =
            run_raw_tape(&rep.generated_tape, cfg.policy, 0).expect("raw replay must succeed");
        assert_eq!(replayed.total_steps(), rep.total_steps);
        assert_eq!(replayed.final_digest_hex(), rep.final_digest_hex);
        assert_eq!(replayed.detected_safety_faults.len(), rep.safety_faults);
        assert_eq!(replayed.precision_faults.len(), rep.precision_faults);
    }
}

#[test]
fn pinned_paced_card_barrier_omission_negative_control_is_caught_by_safety_oracle() {
    let rep = run_paced_card_barrier_negative_control(0x5EED_2026)
        .expect("negative control must run cleanly");
    assert!(
        rep.minor_scavenges_completed >= 1,
        "negative control must execute at least one MinorScavenge"
    );
    assert!(
        rep.safety_faults >= 1,
        "SafetyOracle must catch omitted OldGen card barrier during paced MinorScavenge"
    );
}

#[test]
fn adversarial_pacer_termination_under_zero_credits_deferred_minor_oldgen_exhaustion_and_step_cap()
{
    // 1. Parameter rejections (ratio == 0, mutator_ops > MAX_ADAPTED_STEPS, mutator_ops == 0)
    let bad_zero_ratio = PacingWorkloadConfig {
        strategy: PacingStrategy::FixedStepInterleave {
            trigger_occupancy_pct: 50,
            mutator_ops_per_collector_op: 0,
        },
        ..PacingWorkloadConfig::default()
    };
    assert!(run_paced_simulation(&bad_zero_ratio).is_err());

    let bad_over_cap = PacingWorkloadConfig {
        target_mutator_ops: MAX_ADAPTED_STEPS + 1,
        ..PacingWorkloadConfig::default()
    };
    assert!(run_paced_simulation(&bad_over_cap).is_err());

    let bad_zero_ops = PacingWorkloadConfig {
        target_mutator_ops: 0,
        ..PacingWorkloadConfig::default()
    };
    assert!(run_paced_simulation(&bad_zero_ops).is_err());

    // 2. Zero credits (0, 0, 0) in ProportionalAssist is valid and deadlock-free!
    let zero_credit_cfg = PacingWorkloadConfig {
        target_mutator_ops: 80,
        max_steps: 1024,
        strategy: PacingStrategy::ProportionalAssist {
            trigger_occupancy_pct: 30,
            mark_credit_per_alloc: 0,
            sweep_credit_per_alloc: 0,
            oldgen_store_credit: 0,
            emergency_occupancy_pct: 95,
        },
        ..PacingWorkloadConfig::default()
    };
    let zero_credit_rep =
        run_paced_simulation(&zero_credit_cfg).expect("zero credits must not deadlock");
    assert_eq!(zero_credit_rep.safety_faults, 0);
    assert_eq!(zero_credit_rep.precision_faults, 0);
    assert!(zero_credit_rep.total_steps <= zero_credit_cfg.max_steps);

    // 3. Deferred minor scavenge on full nursery during an active Major GC cycle
    let deferred_cfg = PacingWorkloadConfig {
        total_slots: 16,
        nursery_slots: 4,
        card_shift: 2,
        active_fibers: 1,
        target_mutator_ops: 24,
        max_steps: 256,
        strategy: PacingStrategy::ProportionalAssist {
            trigger_occupancy_pct: 10,
            mark_credit_per_alloc: 0,
            sweep_credit_per_alloc: 0,
            oldgen_store_credit: 0,
            emergency_occupancy_pct: 100,
        },
        ..PacingWorkloadConfig::default()
    };
    let mut initial_globals = [None; NUM_GLOBALS];
    initial_globals[0] = Some(ObjRef { slot: 4, epoch: 1 });
    initial_globals[1] = Some(ObjRef { slot: 5, epoch: 1 });
    let mut m0 = vec![
        LegalMutatorOp::PollSafepoint { fiber: 0 },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 0,
            label_id: 1,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 1,
            label_id: 2,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 2,
            label_id: 3,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 3,
            label_id: 4,
        },
        // 5th alloc fills the 4-slot nursery while Major GC is active -> defers minor scavenge!
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 0,
            label_id: 5,
        },
    ];
    for _ in 0..24 {
        m0.push(LegalMutatorOp::ComputeStep { fiber: 0 });
    }
    let deferred_tape = ScheduleTape {
        total_slots: 16,
        active_fibers: 1,
        generational: Some(GenerationalConfig {
            nursery_slots: 4,
            card_shift: 2,
            promotion_age: 1,
            card_barrier_enabled: true,
        }),
        initial_slots: vec![
            InitialSlotSpec {
                slot: 4,
                epoch: 1,
                alloc_seq: 0,
                label_id: 10,
                fields: [None; NUM_OBJECT_FIELDS],
            },
            InitialSlotSpec {
                slot: 5,
                epoch: 1,
                alloc_seq: 1,
                label_id: 11,
                fields: [None; NUM_OBJECT_FIELDS],
            },
        ],
        initial_globals,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![m0],
        actor_slots: Vec::new(),
    };
    let deferred_rep = run_paced_simulation_on_tape(&deferred_cfg, &deferred_tape)
        .expect("deferred minor during major cycle must terminate cleanly");
    assert!(deferred_rep.deferred_minors >= 1);
    assert_eq!(deferred_rep.safety_faults, 0);
    assert_eq!(deferred_rep.precision_faults, 0);
    assert_eq!(
        deferred_rep.stop_reason,
        PacingStopReason::TargetMutatorOpsReached
    );

    // 4. OldGenPromotionExhausted -> explicit HaltedScavenge stop reason without deadlock
    let exhaust_cfg = PacingWorkloadConfig {
        total_slots: 16,
        nursery_slots: 4,
        card_shift: 2,
        active_fibers: 1,
        target_mutator_ops: 20,
        max_steps: 256,
        strategy: PacingStrategy::StopTheWorldBatch {
            trigger_occupancy_pct: 100,
        },
        ..PacingWorkloadConfig::default()
    };
    // Fill all 12 OldGen slots (4..16) as a live linked chain rooted in G0 so 0 OldGen slots remain free!
    let mut exhaust_slots = Vec::new();
    let mut exhaust_globals = [None; NUM_GLOBALS];
    exhaust_globals[0] = Some(ObjRef { slot: 4, epoch: 1 });
    for idx in 0..12u16 {
        let slot = 4 + idx;
        let next = if idx + 1 < 12 {
            Some(ObjRef {
                slot: slot + 1,
                epoch: 1,
            })
        } else {
            None
        };
        exhaust_slots.push(InitialSlotSpec {
            slot,
            epoch: 1,
            alloc_seq: u32::from(idx),
            label_id: 50 + idx,
            fields: [next, None, None, None],
        });
    }
    // Allocate 4 live nursery objects into r0..r3 (all 4 nursery slots live!), then 5th Alloc
    // hits full nursery with 4 live young objects and 0 free OldGen slots -> OldGenPromotionExhausted!
    let exhaust_prog = vec![
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 0,
            label_id: 200,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 1,
            label_id: 201,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 2,
            label_id: 202,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 3,
            label_id: 203,
        },
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 0,
            label_id: 204,
        },
    ];
    let exhaust_tape = ScheduleTape {
        total_slots: 16,
        active_fibers: 1,
        generational: Some(GenerationalConfig {
            nursery_slots: 4,
            card_shift: 2,
            promotion_age: 1,
            card_barrier_enabled: true,
        }),
        initial_slots: exhaust_slots,
        initial_globals: exhaust_globals,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![exhaust_prog],
        actor_slots: Vec::new(),
    };
    let exhaust_rep = run_paced_simulation_on_tape(&exhaust_cfg, &exhaust_tape)
        .expect("OldGen exhaustion must terminate with HaltedScavenge");
    assert!(matches!(
        exhaust_rep.stop_reason,
        PacingStopReason::HaltedScavenge(VmFault::OldGenPromotionExhausted { .. })
    ));

    // 5. Tight step cap terminates cleanly with StepCapReached within bound
    let cap_cfg = PacingWorkloadConfig {
        target_mutator_ops: 60,
        max_steps: 60,
        strategy: PacingStrategy::FixedStepInterleave {
            trigger_occupancy_pct: 15,
            mutator_ops_per_collector_op: 1,
        },
        ..PacingWorkloadConfig::default()
    };
    let cap_rep = run_paced_simulation(&cap_cfg).expect("step cap must terminate cleanly");
    assert_eq!(cap_rep.total_steps, 60);
    assert_eq!(cap_rep.stop_reason, PacingStopReason::StepCapReached);
}
