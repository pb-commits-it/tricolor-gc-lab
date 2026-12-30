#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use tricolor_core::arena::{
    AllocMarkColor, Arena, EdgeSrc, InitialSlotSpec, ObjRef, PureHeapView, TriColor,
    MAX_FIBERS_CAPACITY, MAX_VISUAL_SLOTS, NUM_FIBER_REGS, NUM_GLOBALS,
};
use tricolor_core::blake3::blake3_256_hex;
use tricolor_core::classifier::ClassifiedFault;
use tricolor_core::counterfactual::{
    compare_counterfactual, run_raw_tape, ActorSlot, DeltaOutcome, FirstDivergence, ScheduleTape,
};
use tricolor_core::json::{MAX_JSON_BYTES, MAX_TRACE_BASE64URL_CHARS};
use tricolor_core::monitor::{PointerEdge, StrongStatus, WeakStatus};
use tricolor_core::oracle::SafetyOracle;
use tricolor_core::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use tricolor_core::presets::{build_preset, PresetId};
use tricolor_core::replay::{
    encode_state_v1_le, run_preset_session, verify_corpus_dir, verify_fixture_json,
    verify_official_corpus_dir, SimError, SimSession, MAX_HISTORY_BYTES,
    OFFICIAL_CORPUS_FIXTURE_IDS,
};
use tricolor_core::vm::{CollectorOp, ExecutedOp, LegalMutatorOp, ShadeCause, Vm, VmFault};

#[test]
fn t1_none_barrier_exhibits_breach_sweep_fault_and_checked_uaf() {
    let policy = CollectorPolicy {
        barrier: HeapBarrierKind::None,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let report = run_preset_session(PresetId::LostObjectUaf, Some(policy))
        .expect("T1 None run must complete to step 21");
    assert_eq!(report.total_steps, 21);

    let s8 = &report.steps[8];
    assert_eq!(s8.invariants.strong_status, StrongStatus::Breach);
    assert_eq!(s8.invariants.weak_status, WeakStatus::Ok);
    assert!(s8.oracle.is_safe());
    assert_eq!(s8.invariants.strong_breach_edges.len(), 1);
    assert_eq!(
        s8.invariants.strong_breach_edges[0].src,
        EdgeSrc::FiberReg { fiber: 0, reg: 2 }
    );

    let s9 = &report.steps[9];
    assert_eq!(s9.invariants.strong_status, StrongStatus::Breach);
    assert_eq!(s9.invariants.weak_status, WeakStatus::Ok);
    assert_eq!(s9.invariants.strong_breach_edges.len(), 2);

    let s10 = &report.steps[10];
    assert_eq!(s10.invariants.strong_status, StrongStatus::Breach);
    assert_eq!(s10.invariants.weak_status, WeakStatus::Fatal);
    assert!(
        s10.oracle.is_safe(),
        "step 10 loses the gray path but does NOT free C"
    );
    assert!(
        s10.oracle
            .live_valid
            .contains(&ObjRef { slot: 2, epoch: 1 }),
        "step 10: C(2, 1) remains reachable in PureHeapView despite Weak loss"
    );
    assert_eq!(
        s10.invariants.fatal_unguarded_edges,
        vec![
            PointerEdge {
                src: EdgeSrc::FiberReg { fiber: 0, reg: 2 },
                target: ObjRef { slot: 2, epoch: 1 },
            },
            PointerEdge {
                src: EdgeSrc::HeapField {
                    obj: ObjRef { slot: 0, epoch: 1 },
                    field: 0,
                },
                target: ObjRef { slot: 2, epoch: 1 },
            },
        ]
    );

    assert!(
        report.steps[..18].iter().all(|s| s.oracle.is_safe()),
        "steps 0..=17 must remain safe before SweepSlot(2)"
    );
    assert_eq!(report.steps[16].pre_sweep_live_hit, None);
    assert_eq!(report.steps[17].pre_sweep_live_hit, None);

    let s18 = &report.steps[18];
    assert!(!s18.oracle.is_safe());
    assert_eq!(s18.pre_sweep_live_hit, Some(ObjRef { slot: 2, epoch: 1 }));
    assert!(matches!(
        s18.newly_classified_faults.as_slice(),
        [ClassifiedFault::SweptLiveObject {
            target: ObjRef { slot: 2, epoch: 1 },
            alloc_seq: 2,
            freed_at_step: 18,
            ..
        }]
    ));

    let s20 = &report.steps[20];
    assert_eq!(
        s20.fiber_fault, None,
        "step 20 copies stale ref (2,1) without halting M0"
    );
    assert!(
        s20.oracle.bad_reachable_refs.iter().any(|b| {
            b.bad_edge_src == EdgeSrc::FiberReg { fiber: 0, reg: 2 }
                && b.target == ObjRef { slot: 2, epoch: 1 }
        }),
        "step 20 must copy stale ref (2,1) into M0.r2"
    );

    let s21 = &report.steps[21];
    assert!(matches!(
        s21.executed_op,
        ExecutedOp::Mutator {
            fiber: 0,
            op_idx: 9,
            ..
        }
    ));
    assert_eq!(
        s21.fiber_fault,
        Some(VmFault::UseAfterFree(ObjRef { slot: 2, epoch: 1 }))
    );
}

#[test]
fn t1_dijkstra_and_yuasa_rescue_via_distinct_stores() {
    let dijkstra = CollectorPolicy {
        barrier: HeapBarrierKind::DijkstraInsert,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: true,
        alloc_color_during_mark: AllocMarkColor::White,
    };
    let d_report =
        run_preset_session(PresetId::LostObjectUaf, Some(dijkstra)).expect("Dijkstra run");
    assert!(d_report.detected_safety_faults.is_empty());
    assert!(d_report.precision_faults.is_empty());
    assert_eq!(d_report.final_vm_fault, None);

    let yuasa = CollectorPolicy {
        barrier: HeapBarrierKind::YuasaDelete,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let y_report = run_preset_session(PresetId::LostObjectUaf, Some(yuasa)).expect("Yuasa run");
    assert!(y_report.detected_safety_faults.is_empty());
    assert!(y_report.precision_faults.is_empty());
    assert_eq!(y_report.final_vm_fault, None);
}

#[test]
fn f9_catches_transient_mid_sweep_dangling_ref_before_clear_reg() {
    let report = run_preset_session(PresetId::MidSweepTransientDrop, None).expect("F9 run");
    assert_eq!(report.total_steps, 16);
    assert_eq!(report.detected_safety_faults.len(), 1);

    let s13 = &report.steps[13];
    assert!(!s13.oracle.is_safe());
    assert_eq!(s13.pre_sweep_live_hit, Some(ObjRef { slot: 1, epoch: 1 }));
    assert_eq!(s13.newly_classified_faults.len(), 1);

    let s14 = &report.steps[14];
    assert!(
        s14.oracle.is_safe(),
        "ClearReg drops the dangling reference before Sweep completes"
    );
    let s15 = &report.steps[15];
    assert!(s15.oracle.is_safe());
}

#[test]
fn mark_term_abort_stw_is_named_counted_and_returns_to_marking() {
    let report = run_preset_session(PresetId::MarkTermAbortStw, None).expect("F12 run");
    assert!(report.detected_safety_faults.is_empty());
    assert!(report.precision_faults.is_empty());

    let s11 = &report.steps[11];
    assert_eq!(
        s11.executed_op,
        ExecutedOp::Collector(CollectorOp::MarkTermAbortStw)
    );
    let last = report.steps.last().expect("non-empty steps");
    assert_eq!(last.counters.mark_term_aborts, 1);
    assert_eq!(last.counters.last_completed_cycle_stw_ops, 4);
}

#[test]
fn counterfactual_alignment_handles_more_and_less_collector_work_and_divergence() {
    let spec = build_preset(PresetId::LostObjectUaf);
    let none_pol = spec.default_policy;
    let yuasa_pol = CollectorPolicy {
        barrier: HeapBarrierKind::YuasaDelete,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let dijkstra_pol = CollectorPolicy {
        barrier: HeapBarrierKind::DijkstraInsert,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: true,
        alloc_color_during_mark: AllocMarkColor::White,
    };

    let diff_yuasa =
        compare_counterfactual(&spec.tape, none_pol, yuasa_pol).expect("None vs Yuasa");
    assert_eq!(
        diff_yuasa.first_divergence,
        Some(FirstDivergence::MutatorFaultHalt {
            fiber: 0,
            op_idx: 9
        })
    );
    assert_eq!(diff_yuasa.object_deltas.len(), 1);
    assert_eq!(diff_yuasa.object_deltas[0].alloc_seq, 2);
    assert_eq!(
        diff_yuasa.object_deltas[0].outcome,
        DeltaOutcome::SavedInAlt
    );
    assert!(matches!(
        diff_yuasa.object_deltas[0].shade_cause,
        Some(ShadeCause::YuasaHalf {
            fiber: 0,
            op_idx: 5,
            ..
        })
    ));

    // Ensure rescan=false alternate run never used MarkTermDrainPop.
    let fresh_yuasa = run_raw_tape(&diff_yuasa.adapted_alt_tape, yuasa_pol, 0).expect("fresh");
    assert!(fresh_yuasa.steps.iter().all(|s| !matches!(
        s.executed_op,
        ExecutedOp::Collector(CollectorOp::MarkTermDrainPop { .. })
    )));

    let diff_dijkstra =
        compare_counterfactual(&spec.tape, none_pol, dijkstra_pol).expect("None vs Dijkstra");
    assert_eq!(
        diff_dijkstra.first_divergence,
        Some(FirstDivergence::MutatorFaultHalt {
            fiber: 0,
            op_idx: 9
        })
    );
    assert_eq!(diff_dijkstra.object_deltas.len(), 1);
    assert!(matches!(
        diff_dijkstra.object_deltas[0].shade_cause,
        Some(ShadeCause::DijkstraHalf {
            fiber: 0,
            op_idx: 4,
            ..
        })
    ));

    // Reverse comparison: alternate (`Yuasa`) has LESS MarkTerm STW work than primary (`Dijkstra`).
    let diff_less_work =
        compare_counterfactual(&diff_dijkstra.adapted_alt_tape, dijkstra_pol, yuasa_pol)
            .expect("Dijkstra vs Yuasa");
    assert_eq!(diff_less_work.first_divergence, None);
    assert!(diff_less_work.object_deltas.is_empty());

    let mut session =
        SimSession::load_preset(PresetId::LostObjectUaf, Some(dijkstra_pol)).expect("session");
    let switched = session
        .change_policy_and_resimulate(yuasa_pol)
        .expect("switch")
        .state_digest_hex
        .clone();
    assert_eq!(switched, diff_less_work.alt_final_digest_hex);
}

#[test]
fn aba_stale_epoch_is_caught_even_after_slot_reallocation() {
    let mut globals = [None; NUM_GLOBALS];
    globals[0] = Some(ObjRef { slot: 0, epoch: 1 });
    globals[1] = Some(ObjRef { slot: 1, epoch: 1 });

    // Under None barrier: hide X(1,1) inside Black A(0,1).f0, detach G1, sweep X(1,1),
    // allocate NewObj reusing slot 1 at epoch=2, then dereference stale A.f0 = (1,1)!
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
        LegalMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 0,
            field_idx: 0,
            val_reg: Some(1),
        },
        LegalMutatorOp::StoreGlobal {
            fiber: 0,
            global_idx: 1,
            src_reg: None,
        },
        LegalMutatorOp::ClearReg {
            fiber: 0,
            dst_reg: 1,
        },
        LegalMutatorOp::PollSafepoint { fiber: 0 },
        // Reuses swept slot 1 at epoch = 2 (`Occupied { epoch: 2 }`)!
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 3,
            label_id: 42,
        },
        // Loads stale `(1, 1)` from `A.f0` into `r2`.
        LegalMutatorOp::LoadField {
            fiber: 0,
            dst_reg: 2,
            obj_reg: 0,
            field_idx: 0,
        },
        // Dereferences `(1, 1)` while slot 1 is Occupied at epoch 2 -> UseAfterFree((1, 1))!
        LegalMutatorOp::LoadField {
            fiber: 0,
            dst_reg: 2,
            obj_reg: 2,
            field_idx: 0,
        },
    ];

    use ActorSlot::{Collector as C, Mutator};
    let m = Mutator { fiber: 0 };
    let tape = ScheduleTape {
        generational: None,
        total_slots: 2,
        active_fibers: 1,
        initial_slots: vec![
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
                fields: [None, None, None, None],
            },
        ],
        initial_globals: globals,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![m0],
        // ScanGlobals([0,1]) -> wait: keep slot 1 White so None sweeps it!
        actor_slots: Vec::new(),
    };

    // Build via parent B -> X so ScanGlobals shades A and B while X stays White:
    let mut globals_aba = [None; NUM_GLOBALS];
    globals_aba[0] = Some(ObjRef { slot: 0, epoch: 1 });
    globals_aba[1] = Some(ObjRef { slot: 1, epoch: 1 });
    let m0_aba = vec![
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
        LegalMutatorOp::PollSafepoint { fiber: 0 },
        // Slot 2 was just swept (`next_epoch = 2`); allocate into slot 2 (`epoch = 2`)!
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 3,
            label_id: 77,
        },
        LegalMutatorOp::LoadField {
            fiber: 0,
            dst_reg: 2,
            obj_reg: 0,
            field_idx: 0,
        },
        LegalMutatorOp::LoadField {
            fiber: 0,
            dst_reg: 1,
            obj_reg: 2,
            field_idx: 0,
        },
    ];
    let _ = tape;
    let aba_tape = ScheduleTape {
        generational: None,
        total_slots: 3,
        active_fibers: 1,
        initial_slots: vec![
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
                fields: [Some(ObjRef { slot: 2, epoch: 1 }), None, None, None],
            },
            InitialSlotSpec {
                slot: 2,
                epoch: 1,
                alloc_seq: 2,
                label_id: 2,
                fields: [None, None, None, None],
            },
        ],
        initial_globals: globals_aba,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![m0_aba],
        actor_slots: vec![
            C, m, C, C, C, m, m, m, m, m, m, C, C, m, C, C, C, C, m, m, m,
        ],
    };
    let none_pol = CollectorPolicy {
        barrier: HeapBarrierKind::None,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let summary = run_raw_tape(&aba_tape, none_pol, 0).expect("ABA run");
    assert_eq!(
        summary.vm.fibers()[0].regs[3],
        Some(ObjRef { slot: 2, epoch: 2 }),
        "slot 2 must be occupied by epoch 2 object"
    );
    assert_eq!(
        summary.final_vm_fault,
        Some(VmFault::UseAfterFree(ObjRef { slot: 2, epoch: 1 })),
        "dereferencing stale (2, 1) while slot 2 holds (2, 2) must raise UseAfterFree"
    );
}

#[test]
fn conservative_capacity_oom_and_input_bounds_fail_closed() {
    // 1. Arena OutOfMemory preserves existing slots without panic.
    let mut oom_tape = build_preset(PresetId::AllocWhiteStackOnly).tape;
    oom_tape.total_slots = 1;
    let pol = CollectorPolicy {
        barrier: HeapBarrierKind::Go18HybridConditional,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let oom_exec = run_raw_tape(
        &ScheduleTape {
            actor_slots: vec![
                ActorSlot::Mutator { fiber: 0 },
                ActorSlot::Mutator { fiber: 0 },
                ActorSlot::Mutator { fiber: 0 },
            ],
            ..oom_tape
        },
        pol,
        0,
    )
    .expect("OOM halts fiber without crashing VM");
    assert_eq!(oom_exec.final_vm_fault, Some(VmFault::OutOfMemory));

    // 2. Visual slot bound (`> 64`) fails closed.
    let mut big_visual = build_preset(PresetId::LostObjectUaf).tape;
    big_visual.total_slots = MAX_VISUAL_SLOTS + 1;
    assert!(matches!(
        SimSession::from_tape_with_budget(big_visual, pol, true, MAX_HISTORY_BYTES),
        Err(SimError::BoundsExceeded(_))
    ));

    // 3. History byte budget (`32 MiB` cap mechanism) fails closed when exceeded.
    let normal_tape = build_preset(PresetId::LostObjectUaf).tape;
    assert!(matches!(
        SimSession::from_tape_with_budget(normal_tape, pol, true, 32),
        Err(SimError::HistoryByteBudgetExceeded { .. })
    ));

    // 4. Replay JSON / base64url roundtrip and input hardening bounds.
    let session = SimSession::load_preset(PresetId::LostObjectUaf, None).expect("load T1");
    let encoded_b64 = session.export_replay_base64url().expect("export b64");
    let reloaded = SimSession::load_replay_base64url(&encoded_b64, true).expect("reload b64");
    assert_eq!(
        session.active_snapshot().state_digest_hex,
        reloaded.active_snapshot().state_digest_hex
    );

    let oversized_json = " ".repeat(MAX_JSON_BYTES + 1);
    assert!(matches!(
        SimSession::load_replay_json(&oversized_json, true),
        Err(SimError::BoundsExceeded(_))
    ));

    let oversized_b64 = "A".repeat(MAX_TRACE_BASE64URL_CHARS + 1);
    assert!(matches!(
        SimSession::load_replay_base64url(&oversized_b64, true),
        Err(SimError::BoundsExceeded(_))
    ));

    assert!(matches!(
        SimSession::load_replay_json(r#"{"schema_version": 1.0}"#, true),
        Err(SimError::InvalidReplaySchema(_))
    ));
    assert!(matches!(
        SimSession::load_replay_json(r#"{"schema_version": 1, "schema_version": 1}"#, true),
        Err(SimError::InvalidReplaySchema(_))
    ));
    assert!(matches!(
        SimSession::load_replay_json(r#"{"schema_version": 1, "unknown_key": 0}"#, true),
        Err(SimError::InvalidReplaySchema(_))
    ));
}

#[test]
fn fixture_corpus_passes_all_golden_assertions() {
    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let summary = verify_official_corpus_dir(&fixtures_dir).expect("verify-corpus must succeed");
    assert_eq!(summary.total_count, OFFICIAL_CORPUS_FIXTURE_IDS.len());
    assert_eq!(summary.passed_count, OFFICIAL_CORPUS_FIXTURE_IDS.len());
    assert!(summary.policy_runs_verified >= 39);
    assert!(summary.counterfactual_checks_verified >= 4);
    assert!(summary.distinct_unsound_cells_verified >= 22);
    for item in &summary.results {
        assert!(
            item.passed,
            "fixture {} ({}) failed: {:?}",
            item.fixture_id, item.file_name, item.failure_reason
        );
        assert_eq!(
            item.expected_primary_digest_hex,
            item.measured_primary_digest_hex
        );
    }
}

#[test]
fn observational_sweep_retains_black_live_slot_without_false_pre_sweep_hit_and_oracle_ignores_color_corruption(
) {
    // Regression for SweepSlot observational pre-check:
    // Retaining a reachable Black slot (slot 0) must emit pre_sweep_live_hit = None
    // even though PureHeapView(t-1) reports slot 0 live; only freeing a reachable White slot
    // emits pre_sweep_live_hit = Some(ref) matching post-sweep BadReachableRef.
    let mut arena = Arena::from_initial_slots(
        2,
        &[
            InitialSlotSpec {
                slot: 0,
                epoch: 1,
                alloc_seq: 0,
                label_id: 0,
                fields: [Some(ObjRef { slot: 1, epoch: 1 }), None, None, None],
            },
            InitialSlotSpec {
                slot: 1,
                epoch: 1,
                alloc_seq: 1,
                label_id: 1,
                fields: [None, None, None, None],
            },
        ],
    )
    .expect("arena");
    let globals = [
        Some(ObjRef { slot: 0, epoch: 1 }),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ];
    let fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
    let view = PureHeapView {
        globals: &globals,
        fiber_regs: &fiber_regs,
        active_fibers: 1,
        slots: arena.pure_slots(),
    };
    assert_eq!(
        SafetyOracle::observational_pre_sweep_live(&view, 0),
        Some(ObjRef { slot: 0, epoch: 1 })
    );

    // Free slot 1 while slot 0 still points to (1, 1), then corrupt slot 0's TriColor to Black:
    // PureHeapView carries zero color bits, so SafetyOracle MUST still detect BadReachableRef((1, 1)).
    arena.free_slot(1).expect("free slot 1");
    arena.set_color(ObjRef { slot: 0, epoch: 1 }, TriColor::Black);
    let view_after = PureHeapView {
        globals: &globals,
        fiber_regs: &fiber_regs,
        active_fibers: 1,
        slots: arena.pure_slots(),
    };
    let oracle_after = SafetyOracle::check_step_safety(&view_after);
    assert!(oracle_after.has_bad_ref_to(ObjRef { slot: 1, epoch: 1 }));
}

#[test]
fn state_v1_le_encoding_and_digest_interoperability_vector() {
    let pol = CollectorPolicy {
        barrier: HeapBarrierKind::YuasaDelete,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let arena = Arena::new(1);
    let vm = Vm::new(
        pol,
        arena,
        1,
        [None; NUM_GLOBALS],
        [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        vec![Vec::new()],
    )
    .expect("minimal vm");

    let mut expected_bytes = Vec::new();
    expected_bytes.extend_from_slice(b"TRICOLOR_STATE_V1\0");
    expected_bytes.extend_from_slice(&0u32.to_le_bytes()); // step_index = 0
    expected_bytes.extend_from_slice(&0u32.to_le_bytes()); // cycle_index = 0
    expected_bytes.extend_from_slice(&1u16.to_le_bytes()); // total_slots = 1
    expected_bytes.push(1u8); // active_fibers = 1
    expected_bytes.extend_from_slice(&0u32.to_le_bytes()); // next_alloc_seq = 0
    expected_bytes.extend_from_slice(&[2u8, 0u8, 0u8, 1u8]); // Yuasa, Atomic, rescan=false, Black
    expected_bytes.push(0u8); // CollectorPhase::Idle
    expected_bytes.extend_from_slice(&0u16.to_le_bytes());
    expected_bytes.extend_from_slice(&[0u8, 0u8]); // safepoint_requested = None
    expected_bytes.push(0u8); // global_root_color = GrayRoot
    expected_bytes.extend_from_slice(&[0u8; 8]); // 8 None globals
    expected_bytes.extend_from_slice(&0u32.to_le_bytes()); // fiber 0 pc = 0
    expected_bytes.push(2u8); // FiberState::Idle (empty program)
    expected_bytes.push(0u8); // FiberScanState::Unscanned
    expected_bytes.push(0u8); // RootColor::GrayRoot
    expected_bytes.extend_from_slice(&[0u8; 4]); // 4 None regs
    expected_bytes.push(0u8); // Slot 0 = Free
    expected_bytes.extend_from_slice(&1u32.to_le_bytes()); // next_epoch = 1
    expected_bytes.extend_from_slice(&0u16.to_le_bytes()); // mark_worklist len = 0

    let actual_bytes = encode_state_v1_le(&vm);
    assert_eq!(actual_bytes, expected_bytes);
    assert_eq!(
        vm.initial_snapshot().state_digest_hex,
        blake3_256_hex(&expected_bytes)
    );
}

#[test]
fn official_corpus_rejects_missing_id_duplicate_id_null_digest_and_corruption_while_generic_allows_partial(
) {
    let official_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let scratch_base =
        std::env::temp_dir().join(format!("tricolor-s1-corpus-test-{}", std::process::id()));
    if scratch_base.exists() {
        fs::remove_dir_all(&scratch_base).expect("clean temp dir");
    }

    // 1. Partial subset directory: generic `verify_corpus_dir` passes, official `verify_official_corpus_dir` fails!
    let subset_dir = scratch_base.join("subset");
    fs::create_dir_all(&subset_dir).expect("mkdir subset");
    fs::copy(
        official_dir.join("concurrent-sweep-alloc.json"),
        subset_dir.join("concurrent-sweep-alloc.json"),
    )
    .expect("copy F7");
    let generic_subset = verify_corpus_dir(&subset_dir).expect("generic subset");
    assert_eq!(generic_subset.total_count, 1);
    assert_eq!(generic_subset.passed_count, 1);

    let official_subset = verify_official_corpus_dir(&subset_dir).expect("official subset");
    assert_eq!(official_subset.passed_count, 1);
    assert_eq!(
        official_subset.total_count,
        OFFICIAL_CORPUS_FIXTURE_IDS.len()
    );
    assert!(official_subset
        .results
        .iter()
        .any(|r| !r.passed && r.fixture_id == "F1"));

    // 3. Duplicate required fixture ID fails official verification.
    let dup_dir = scratch_base.join("dup");
    fs::create_dir_all(&dup_dir).expect("mkdir dup");
    for entry in fs::read_dir(&official_dir).expect("read official") {
        let e = entry.expect("entry");
        fs::copy(e.path(), dup_dir.join(e.file_name())).expect("copy fixture");
    }
    fs::copy(
        official_dir.join("lost-object-uaf.json"),
        dup_dir.join("zz-duplicate-f1.json"),
    )
    .expect("copy dup");
    let dup_summary = verify_official_corpus_dir(&dup_dir).expect("dup check");
    assert!(
        dup_summary.passed_count < dup_summary.total_count,
        "duplicate fixture_id must fail official verification"
    );
    assert!(dup_summary.results.iter().any(|r| {
        !r.passed
            && r.failure_reason
                .as_deref()
                .is_some_and(|msg| msg.contains("duplicate fixture_id `F1`"))
    }));

    // 4. Removed (`null`) expected digest: permitted in generic mode, rejected in official mode!
    let f7_raw =
        fs::read_to_string(official_dir.join("concurrent-sweep-alloc.json")).expect("read F7");
    let f7_null_digest = f7_raw.replace(
        "\"2787e71985318a32707c9dca83f27372dc45bc7ba10e227716da39003dcc1ae9\"",
        "null",
    );
    assert_ne!(f7_raw, f7_null_digest);
    assert_eq!(
        verify_fixture_json(&f7_null_digest).expect("generic allows null digest"),
        "F7"
    );
    let null_dir = scratch_base.join("null_digest");
    fs::create_dir_all(&null_dir).expect("mkdir null_digest");
    for entry in fs::read_dir(&official_dir).expect("read official") {
        let e = entry.expect("entry");
        fs::copy(e.path(), null_dir.join(e.file_name())).expect("copy fixture");
    }
    fs::write(
        null_dir.join("concurrent-sweep-alloc.json"),
        &f7_null_digest,
    )
    .expect("write null digest F7");
    let expected_pass_minus_one = OFFICIAL_CORPUS_FIXTURE_IDS.len() - 1;
    let null_summary = verify_official_corpus_dir(&null_dir).expect("null digest check");
    assert_eq!(null_summary.passed_count, expected_pass_minus_one);
    assert!(null_summary.passed_count < null_summary.total_count);
    assert!(null_summary.results.iter().any(|r| {
        !r.passed
            && r.failure_reason
                .as_deref()
                .is_some_and(|msg| msg.contains("non-null expected_final_digest_hex"))
    }));

    // 5. Corrupted fixture (altered golden digest OR malformed JSON) fails official verification.
    let f7_corrupt_digest = f7_raw.replace(
        "2787e71985318a32707c9dca83f27372dc45bc7ba10e227716da39003dcc1ae9",
        "0787e71985318a32707c9dca83f27372dc45bc7ba10e227716da39003dcc1ae9",
    );
    fs::write(
        null_dir.join("concurrent-sweep-alloc.json"),
        &f7_corrupt_digest,
    )
    .expect("write corrupt digest");
    let corrupt_summary = verify_official_corpus_dir(&null_dir).expect("corrupt digest check");
    assert_eq!(corrupt_summary.passed_count, expected_pass_minus_one);
    assert!(corrupt_summary.passed_count < corrupt_summary.total_count);

    fs::write(null_dir.join("concurrent-sweep-alloc.json"), "{broken json")
        .expect("write broken json");
    let broken_summary = verify_official_corpus_dir(&null_dir).expect("broken json check");
    assert_eq!(broken_summary.passed_count, expected_pass_minus_one);
    assert!(broken_summary.passed_count < broken_summary.total_count);

    fs::remove_dir_all(&scratch_base).expect("cleanup temp dir");
}
