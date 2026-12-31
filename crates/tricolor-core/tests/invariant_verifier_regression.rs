#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use tricolor_core::arena::{AllocMarkColor, ObjRef, TriColor};
use tricolor_core::invariant_verifier::{
    check_cycle_end_precision, format_invariant_certificate_json, run_exhaustive_small_scope_check,
    run_invariant_certificate, run_sampled_matrix_certificate, verify_preset_invariants,
    verify_trace_v2_monotonicity, RuntimeInvariant, TraceMonotonicityViolation,
    DEFAULT_EXHAUSTIVE_DEPTH, MAX_EXHAUSTIVE_DEPTH, MIN_EXHAUSTIVE_DEPTH, VERIFICATION_SCOPE_LABEL,
};
use tricolor_core::json::parse_strict_json;
use tricolor_core::monitor::PrecisionFault;
use tricolor_core::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use tricolor_core::presets::{build_preset, PresetId};
use tricolor_core::trace_analyzer::{export_heap_graph_trace, GraphNodeSnapshot};
use tricolor_core::vm::BarrierMutation;

#[test]
fn bounded_exhaustive_small_scope_explorer_verifies_sound_cells_and_falsifies_none() {
    let report =
        run_exhaustive_small_scope_check(DEFAULT_EXHAUSTIVE_DEPTH).expect("exhaustive BFS");
    assert_eq!(report.max_depth, DEFAULT_EXHAUSTIVE_DEPTH);
    assert_eq!(report.sound_families.len(), 4);
    assert_eq!(report.exhaustive_sound_violations, 0);
    for fam in &report.sound_families {
        assert_eq!(fam.violations, 0, "{} had violations", fam.family_name);
        assert!(
            fam.states_explored > 10 && fam.states_explored <= 200,
            "{} explored {} states (expected 11..=200)",
            fam.family_name,
            fam.states_explored
        );
        assert!(
            fam.mark_term_finishes_observed >= 1,
            "{} must reach at least one MarkTermFinishStw",
            fam.family_name
        );
        assert!(
            fam.sweep_slots_observed >= 1,
            "{} must reach at least one SweepSlot",
            fam.family_name
        );
        assert!(
            fam.completed_cycles_observed >= 1,
            "{} must complete at least one GC cycle",
            fam.family_name
        );
    }
    assert!(report.exhaustive_unsound_falsified);
    assert!(report.unsound_none_result.violations >= 1);
    let shortest_depth = report
        .unsound_none_result
        .shortest_violation_depth
        .expect("shortest violating interleaving depth");
    assert!(
        shortest_depth <= DEFAULT_EXHAUSTIVE_DEPTH,
        "shortest violation depth {shortest_depth} must be within bound"
    );
    assert_eq!(
        report.unsound_none_result.shortest_violation_schedule.len(),
        usize::from(shortest_depth)
    );

    // Depth bounds fail closed
    assert!(run_exhaustive_small_scope_check(MIN_EXHAUSTIVE_DEPTH - 1).is_err());
    assert!(run_exhaustive_small_scope_check(MAX_EXHAUSTIVE_DEPTH + 1).is_err());

    // A shallow depth that never completes a GC cycle must not produce a green certificate
    let shallow_cert = run_invariant_certificate(0x5EED_2026, 1, 12).expect("shallow certificate");
    assert!(
        shallow_cert
            .exhaustive
            .sound_families
            .iter()
            .all(|fam| fam.completed_cycles_observed == 0),
        "depth 12 must not complete a GC cycle in any sound family"
    );
    assert!(
        !shallow_cert.is_green(),
        "certificate with 0 completed cycles in exhaustive layer must not report is_green"
    );
}

#[test]
fn sampled_matrix_certificate_verifies_16_sound_cells_generational_and_falsifies_24_unsound() {
    let report = run_sampled_matrix_certificate(16, 0x5EED_2026).expect("sampled certificate");
    assert_eq!(report.sound_cells_verified, 16);
    assert_eq!(report.total_sound_schedules, 16 * 16);
    assert_eq!(
        report.sound_violations, 0,
        "unexpected sound violation: {:?}",
        report.first_sound_violation
    );
    assert!(report.generational_schedules >= 4);
    assert_eq!(
        report.generational_violations, 0,
        "unexpected generational violation: {:?}",
        report.first_generational_violation
    );
    assert_eq!(report.unsound_cells_tested, 24);
    assert_eq!(report.unsound_cells_falsified, 24);
}

#[test]
fn all_five_invariants_and_trace_validator_fire_non_vacuously_on_falsification_matrix() {
    // 1. ZeroDanglingPointers: lost-object-uaf (None barrier) AND OmitHeapFieldInsert mutant
    let lost_none = verify_preset_invariants(PresetId::LostObjectUaf, None, BarrierMutation::None)
        .expect("verify lost-object-uaf none");
    assert!(
        lost_none
            .violations
            .iter()
            .any(|v| { v.invariant == RuntimeInvariant::ZeroDanglingPointers && v.step == 18 }),
        "ZeroDanglingPointers must fire at step 18 on lost-object-uaf: {:?}",
        lost_none.violations
    );

    let dijkstra_policy = CollectorPolicy {
        barrier: HeapBarrierKind::DijkstraInsert,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: true,
        alloc_color_during_mark: AllocMarkColor::White,
    };
    let lost_mut = verify_preset_invariants(
        PresetId::LostObjectUaf,
        Some(dijkstra_policy),
        BarrierMutation::OmitHeapFieldInsert,
    )
    .expect("verify OmitHeapFieldInsert");
    assert!(lost_mut
        .violations
        .iter()
        .any(|v| v.invariant == RuntimeInvariant::ZeroDanglingPointers));

    // 2. WeakTricolorAndMarkCompleteness: lost-object-uaf (step 10) AND stack-hide-drop-dijkstra (step 8)
    assert!(
        lost_none.violations.iter().any(|v| {
            v.invariant == RuntimeInvariant::WeakTricolorAndMarkCompleteness && v.step == 10
        }),
        "WeakTricolorAndMarkCompleteness must fire at step 10 on lost-object-uaf: {:?}",
        lost_none.violations
    );
    let stack_hide =
        verify_preset_invariants(PresetId::StackHideDropDijkstra, None, BarrierMutation::None)
            .expect("verify stack-hide-drop-dijkstra");
    assert!(
        stack_hide.violations.iter().any(|v| {
            v.invariant == RuntimeInvariant::WeakTricolorAndMarkCompleteness && v.step == 8
        }),
        "WeakTricolorAndMarkCompleteness must fire at step 8 on stack-hide-drop-dijkstra: {:?}",
        stack_hide.violations
    );

    // 3. BoundedReclamationZeroLeaks: synthetic OverRetainedGarbage and QuiescentFloatingGarbage
    let dead_obj = ObjRef { slot: 1, epoch: 1 };
    let retained = vec![(dead_obj, 7u32)];
    let live_empty = BTreeSet::new();
    let admissible_empty = BTreeSet::new();
    let prev_floating_empty = BTreeSet::new();
    let faults = check_cycle_end_precision(
        1,
        &retained,
        &live_empty,
        &admissible_empty,
        &prev_floating_empty,
        0,
    );
    assert!(faults.contains(&PrecisionFault::OverRetainedGarbage {
        target: dead_obj,
        alloc_seq: 7,
        cycle: 1,
    }));
    assert!(faults.contains(&PrecisionFault::QuiescentFloatingGarbage {
        target: dead_obj,
        alloc_seq: 7,
        cycle: 1,
    }));

    // 4. GenerationalCardTableCoverage: card_barrier_enabled=false preset AND OmitOldGenCardMark mutant
    let card_off = verify_preset_invariants(
        PresetId::NurseryCardDropSoleRef,
        None,
        BarrierMutation::None,
    )
    .expect("verify nursery card off");
    assert!(
        card_off.violations.iter().any(|v| {
            v.invariant == RuntimeInvariant::GenerationalCardTableCoverage && v.step == 3
        }),
        "GenerationalCardTableCoverage must fire at step 3 when card barrier disabled: {:?}",
        card_off.violations
    );

    let card_mut = verify_preset_invariants(
        PresetId::NurseryCardDropSoleRefSound,
        None,
        BarrierMutation::OmitOldGenCardMark,
    )
    .expect("verify OmitOldGenCardMark");
    assert!(
        card_mut.violations.iter().any(|v| {
            v.invariant == RuntimeInvariant::GenerationalCardTableCoverage && v.step == 3
        }),
        "GenerationalCardTableCoverage must fire at step 3 under OmitOldGenCardMark: {:?}",
        card_mut.violations
    );

    // 5. TraceColorAndEpochMonotonicity: mutated HeapGraphTraceV2 reverting Black -> White & reusing epoch == 1
    let spec = build_preset(PresetId::LostObjectUaf);
    let mut trace = export_heap_graph_trace(&spec.tape, spec.default_policy).expect("export trace");
    assert!(verify_trace_v2_monotonicity(&trace).is_ok());

    // Find a marking-window step where slot 0 is Black and revert it to White in the next marking step
    let mark_black_idx = trace
        .steps
        .iter()
        .position(|s| {
            matches!(
                s.phase.as_str(),
                "MarkStartStw" | "Marking" | "WaitingForMarkTerm" | "MarkTermStw"
            ) && s
                .nodes
                .iter()
                .any(|n| n.slot == 0 && n.color == TriColor::Black)
        })
        .expect("Black slot 0 during marking");
    if let Some(next_step) = trace.steps.get_mut(mark_black_idx + 1) {
        if let Some(n0) = next_step.nodes.iter_mut().find(|n| n.slot == 0) {
            n0.color = TriColor::White;
        }
    }
    // Also inject a slot reuse on slot 2 at the last step with non-increasing epoch == 1 and new alloc_seq == 99
    if let Some(last_step) = trace.steps.last_mut() {
        last_step.nodes.retain(|n| n.slot != 2);
        last_step.nodes.push(GraphNodeSnapshot {
            slot: 2,
            epoch: 1,
            alloc_seq: 99,
            color: TriColor::White,
            in_nursery: false,
        });
        last_step.nodes.sort_unstable();
    }
    let trace_viols = verify_trace_v2_monotonicity(&trace).unwrap_err();
    assert!(trace_viols
        .iter()
        .any(|v| matches!(v, TraceMonotonicityViolation::NonMonotoneColor { .. })));
    assert!(trace_viols
        .iter()
        .any(|v| matches!(v, TraceMonotonicityViolation::NonIncreasingSlotEpoch { .. })));
}

#[test]
fn certificate_digest_is_deterministic_for_identical_seed_and_depth() {
    let cert_a =
        run_invariant_certificate(0x5EED_2026, 8, DEFAULT_EXHAUSTIVE_DEPTH).expect("certificate A");
    let cert_b =
        run_invariant_certificate(0x5EED_2026, 8, DEFAULT_EXHAUSTIVE_DEPTH).expect("certificate B");
    assert!(cert_a.is_green());
    assert_eq!(cert_a.verification_scope, VERIFICATION_SCOPE_LABEL);
    assert_eq!(cert_a.certificate_digest_hex, cert_b.certificate_digest_hex);
    assert_eq!(cert_a.certificate_digest_hex.len(), 64);

    let json = format_invariant_certificate_json(&cert_a);
    let parsed = parse_strict_json(&json).expect("valid strict certificate JSON");
    assert!(parsed.as_object().is_ok());
    assert!(json.contains(VERIFICATION_SCOPE_LABEL));
    assert!(json.contains("\"is_green\":true"));
    assert!(json.contains("\"mark_term_finishes_observed\":"));
    assert!(json.contains("\"sweep_slots_observed\":"));
    assert!(json.contains("\"completed_cycles_observed\":"));
}
