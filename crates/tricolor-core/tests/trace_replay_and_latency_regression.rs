#![forbid(unsafe_code)]

use tricolor_core::arena::{
    AllocMarkColor, GenerationalConfig, InitialSlotSpec, ObjRef, MAX_FIBERS_CAPACITY,
    NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS,
};
use tricolor_core::counterfactual::{resimulate_for_policy, ActorSlot, ScheduleTape};
use tricolor_core::json::parse_strict_json;
use tricolor_core::pacer::{run_paced_simulation, PacingWorkloadConfig};
use tricolor_core::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use tricolor_core::presets::{build_preset, PresetId};
use tricolor_core::trace_analyzer::{
    analyze_steps_latency, analyze_tape_latency, export_heap_graph_trace, export_step_dot,
    format_tail_latency_report_json, parse_and_replay_trace_v2_json,
    serialize_trace_v2_json_bounded, TraceReplayError, TraceReplayMismatch, MAX_MMU_WINDOWS,
    MAX_TRACE_V2_BYTES,
};
use tricolor_core::vm::{ExecutedOp, LegalMutatorOp};

#[test]
fn trace_v2_export_and_replay_verify_presets_adapted_overrides_and_paced_tapes() {
    // 1. Default preset lost-object-uaf
    let spec = build_preset(PresetId::LostObjectUaf);
    let trace = export_heap_graph_trace(&spec.tape, spec.default_policy).expect("export preset");
    let raw = serialize_trace_v2_json_bounded(&trace).expect("bounded serialize");
    let verified = parse_and_replay_trace_v2_json(&raw, Some(&trace.trace_root_digest_hex))
        .expect("canonical replay must pass");
    assert!(verified.verified);
    assert_eq!(verified.expected_root_matched, Some(true));
    assert_eq!(verified.steps_verified, spec.tape.actor_slots.len() + 1);
    assert_eq!(verified.trace_root_digest_hex, trace.trace_root_digest_hex);

    // 2. Adapted cross-policy override (lost-object-uaf under DijkstraInsert + rescan=true)
    let dijkstra = CollectorPolicy {
        barrier: HeapBarrierKind::DijkstraInsert,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: true,
        alloc_color_during_mark: AllocMarkColor::White,
    };
    let (adapted, _) = resimulate_for_policy(&spec.tape, Some(spec.default_policy), dijkstra, true)
        .expect("adapt lost-object-uaf for dijkstra");
    let mut adapted_tape = spec.tape.clone();
    adapted_tape.actor_slots = adapted.executed_actor_slots;
    let adapted_trace =
        export_heap_graph_trace(&adapted_tape, dijkstra).expect("export adapted trace");
    let adapted_raw = serialize_trace_v2_json_bounded(&adapted_trace).expect("serialize adapted");
    let adapted_rep =
        parse_and_replay_trace_v2_json(&adapted_raw, Some(&adapted_trace.trace_root_digest_hex))
            .expect("verify adapted trace");
    assert!(adapted_rep.verified);

    // 3. Paced generational tape from pacer.rs
    let pacer_cfg = PacingWorkloadConfig {
        target_mutator_ops: 40,
        max_steps: 256,
        ..PacingWorkloadConfig::default()
    };
    let paced = run_paced_simulation(&pacer_cfg).expect("run paced simulation");
    let paced_trace = export_heap_graph_trace(&paced.generated_tape, pacer_cfg.policy)
        .expect("export paced trace");
    let paced_raw = serialize_trace_v2_json_bounded(&paced_trace).expect("serialize paced trace");
    let paced_rep =
        parse_and_replay_trace_v2_json(&paced_raw, Some(&paced_trace.trace_root_digest_hex))
            .expect("verify paced trace");
    assert!(paced_rep.verified);
    assert_eq!(paced_rep.final_state_digest_hex, paced.final_digest_hex);
}

#[test]
fn trace_v2_replay_fails_closed_on_tamper_non_canonical_bytes_wrong_expect_root_step_mismatch_and_4mib_cap(
) {
    let spec = build_preset(PresetId::LostObjectUaf);
    let trace = export_heap_graph_trace(&spec.tape, spec.default_policy).expect("export trace");
    let canonical = serialize_trace_v2_json_bounded(&trace).expect("serialize");

    // 1. Wrong --expect-root fails closed with ExpectedRootMismatch
    let wrong_root = "0".repeat(64);
    let err = parse_and_replay_trace_v2_json(&canonical, Some(&wrong_root)).unwrap_err();
    assert!(matches!(
        err,
        TraceReplayError::Mismatch(TraceReplayMismatch::ExpectedRootMismatch { .. })
    ));

    // 2. Non-canonical whitespace difference fails closed with NonCanonicalBytes
    let spaced = format!("{canonical}\n");
    let err = parse_and_replay_trace_v2_json(&spaced, None).unwrap_err();
    assert!(matches!(
        err,
        TraceReplayError::Mismatch(TraceReplayMismatch::NonCanonicalBytes)
    ));

    // 3. Single-bit flip in unexecuted trailing mutator op (ClearReg dst_reg 2 -> 3) MUST fail!
    let needle = "{\"dst_reg\":2,\"fiber\":0,\"op\":\"ClearReg\"}";
    let pos = canonical
        .rfind(needle)
        .expect("trailing ClearReg op present in lost-object-uaf");
    let mut flipped = canonical.clone();
    let replacement = "{\"dst_reg\":3,\"fiber\":0,\"op\":\"ClearReg\"}";
    flipped.replace_range(pos..pos + needle.len(), replacement);
    let err_no_root = parse_and_replay_trace_v2_json(&flipped, None).unwrap_err();
    assert!(matches!(
        err_no_root,
        TraceReplayError::Mismatch(TraceReplayMismatch::ChainDigestMismatch { step: 0, .. })
    ));
    let err_with_root =
        parse_and_replay_trace_v2_json(&flipped, Some(&trace.trace_root_digest_hex)).unwrap_err();
    assert!(matches!(
        err_with_root,
        TraceReplayError::Mismatch(TraceReplayMismatch::ChainDigestMismatch { step: 0, .. })
    ));

    // 4. Tampered graph edge target_epoch fails closed at the mutated step
    let edge_tamper = canonical.replacen("\"target_epoch\":1", "\"target_epoch\":2", 1);
    assert_ne!(edge_tamper, canonical);
    let err = parse_and_replay_trace_v2_json(&edge_tamper, None).unwrap_err();
    assert!(matches!(
        err,
        TraceReplayError::Mismatch(TraceReplayMismatch::GraphEdgeMismatch { .. })
    ));

    // 5. Step count mismatch rejected before stepping VM
    let mut truncated = trace.clone();
    truncated.steps.pop();
    let trunc_json = serialize_trace_v2_json_bounded(&truncated).expect("serialize truncated");
    let err = parse_and_replay_trace_v2_json(&trunc_json, None).unwrap_err();
    assert!(matches!(
        err,
        TraceReplayError::Mismatch(TraceReplayMismatch::StepCountMismatch { .. })
    ));

    // 6. Oversized (> 4 MiB) payload rejected immediately
    let oversized = " ".repeat(MAX_TRACE_V2_BYTES + 1);
    let err = parse_and_replay_trace_v2_json(&oversized, None).unwrap_err();
    assert!(matches!(err, TraceReplayError::ByteCapExceeded { .. }));
}

#[test]
fn tail_latency_quantiles_transition_ttsp_empty_trace_and_single_cpu_mmu_match_brute_force() {
    // 1. Empty trace (N == 0) edge case + zero pause windows
    let empty_tape = ScheduleTape {
        total_slots: 4,
        active_fibers: 1,
        generational: None,
        initial_slots: Vec::new(),
        initial_globals: [None; NUM_GLOBALS],
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![Vec::new()],
        actor_slots: Vec::new(),
    };
    let policy = CollectorPolicy {
        barrier: HeapBarrierKind::YuasaDelete,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let empty_rep =
        analyze_tape_latency(&empty_tape, policy, &[4, 8]).expect("empty trace latency");
    assert_eq!(empty_rep.total_steps, 0);
    assert_eq!(empty_rep.pause_windows.len(), 0);
    assert_eq!(empty_rep.pause_min_ops, 0);
    assert_eq!(empty_rep.pause_p50_ops, 0);
    assert_eq!(empty_rep.pause_p99_ops, 0);
    assert_eq!(empty_rep.pause_max_ops, 0);
    assert_eq!(empty_rep.mmu_curve.len(), 2);
    for pt in &empty_rep.mmu_curve {
        assert_eq!(pt.effective_window_ops, 0);
        assert!(pt.clamped);
        assert_eq!(pt.min_mutator_util_bps, 0);
        assert_eq!(pt.mean_mutator_util_bps, 0);
    }

    // Window bounds validation
    assert!(analyze_tape_latency(&empty_tape, policy, &[]).is_err());
    assert!(analyze_tape_latency(&empty_tape, policy, &[0]).is_err());
    assert!(analyze_tape_latency(&empty_tape, policy, &[4097]).is_err());
    let too_many: Vec<u32> = (1..=(MAX_MMU_WINDOWS as u32 + 1)).collect();
    assert!(analyze_tape_latency(&empty_tape, policy, &too_many).is_err());

    // 2. parked_without_advancing exclusion + transition-driven TTSP with equal consecutive TTSP values
    // Build a 1-fiber generational trace where M0 fills a 4-slot nursery and parks_without_advancing
    // on the 5th Alloc, triggering MinorScavenge, plus two consecutive identical safepoint polls!
    let mut initial_globals = [None; NUM_GLOBALS];
    initial_globals[0] = Some(ObjRef { slot: 4, epoch: 1 });
    let m0 = vec![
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
        // 5th Alloc hits full nursery -> parked_without_advancing = true!
        LegalMutatorOp::Alloc {
            fiber: 0,
            dst_reg: 0,
            label_id: 5,
        },
        LegalMutatorOp::ComputeStep { fiber: 0 },
        LegalMutatorOp::PollSafepoint { fiber: 0 },
        LegalMutatorOp::ComputeStep { fiber: 0 },
        LegalMutatorOp::PollSafepoint { fiber: 0 },
    ];
    use ActorSlot::{Collector as C, Mutator};
    let m = Mutator { fiber: 0 };
    // t=1..4: 4 allocs; t=5: 5th alloc parks_without_advancing (TTSP=0); t=6: MinorScavenge (STW);
    // t=7: retry 5th alloc; t=8: C Request(MarkStart); t=9: ComputeStep; t=10: PollSafepoint (TTSP=1);
    // t=11: ScanGlobalsStw; t=12: ScanAllStacksStw; t=13..18: PopMarkGray; ...
    let mut vm_check = ScheduleTape {
        total_slots: 12,
        active_fibers: 1,
        generational: Some(GenerationalConfig {
            nursery_slots: 4,
            card_shift: 2,
            promotion_age: 1,
            card_barrier_enabled: true,
        }),
        initial_slots: vec![InitialSlotSpec {
            slot: 4,
            epoch: 1,
            alloc_seq: 0,
            label_id: 10,
            fields: [None; NUM_OBJECT_FIELDS],
        }],
        initial_globals,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![m0.clone()],
        actor_slots: vec![m, m, m, m, m, C, m, C, m, m, C, C],
    };
    let mut steps = Vec::new();
    let mut vm = vm_check.build_vm(policy).expect("build check vm");
    steps.push(vm.initial_snapshot());
    for &a in &vm_check.actor_slots {
        let s = match a {
            ActorSlot::Collector => vm.step_collector().expect("c"),
            ActorSlot::Mutator { fiber } => vm.step_mutator(fiber).expect("m"),
            _ => unreachable!(),
        };
        steps.push(s);
    }
    // Drain marking until RequestSafepoint(MarkTerm), then run 1 ComputeStep + PollSafepoint (TTSP=1 again!)
    while vm.phase() != tricolor_core::vm::CollectorPhase::WaitingForMarkTerm {
        let s = vm.step_collector().expect("drain mark");
        vm_check.actor_slots.push(C);
        steps.push(s);
    }
    for _ in 0..2 {
        let s = vm.step_mutator(0).expect("compute + poll");
        vm_check.actor_slots.push(m);
        steps.push(s);
    }
    while vm.phase() != tricolor_core::vm::CollectorPhase::Idle {
        let s = vm.step_collector().expect("finish sweep");
        vm_check.actor_slots.push(C);
        steps.push(s);
    }

    let windows = [1, 4, 8, 64];
    let rep = analyze_tape_latency(&vm_check, policy, &windows).expect("analyze latency");
    assert_eq!(
        rep.parked_mutator_ops, 1,
        "must detect parked_without_advancing step"
    );
    // Two distinct safepoints both took TTSP=1 (plus MinorScavenge TTSP=0) -> 3 samples!
    assert_eq!(
        rep.ttsp_samples.iter().filter(|&&v| v == 1).count(),
        2,
        "transition-driven TTSP must record equal consecutive TTSP=1 samples: {:?}",
        rep.ttsp_samples
    );

    // Brute-force cross-check of single-CPU step-interleaving MMU (excluding parked_without_advancing)
    let is_prod: Vec<bool> = steps[1..]
        .iter()
        .map(|s| {
            matches!(
                s.executed_op,
                ExecutedOp::Mutator {
                    parked_without_advancing: false,
                    ..
                }
            )
        })
        .collect();
    let n = is_prod.len();
    for (pt, &req_w) in rep.mmu_curve.iter().zip(windows.iter()) {
        assert_eq!(pt.requested_window_ops, req_w);
        assert_eq!(pt.clamped, (req_w as usize) > n);
        let eff = (req_w as usize).min(n);
        assert_eq!(pt.effective_window_ops as usize, eff);
        let mut bf_min = u32::MAX;
        let mut bf_sum: u64 = 0;
        let count = n - eff + 1;
        for start in 0..count {
            let prod = is_prod[start..start + eff].iter().filter(|&&b| b).count();
            let bps = ((prod as u64 * 10_000) / (eff as u64)) as u32;
            bf_min = bf_min.min(bps);
            bf_sum += u64::from(bps);
        }
        assert_eq!(pt.min_mutator_util_bps, bf_min);
        assert_eq!(pt.mean_mutator_util_bps, (bf_sum / count as u64) as u32);
    }

    // Also verify analyze_steps_latency matches MMU & pause windows
    let from_steps = analyze_steps_latency(&steps, &windows).expect("steps latency");
    assert_eq!(from_steps.mmu_curve, rep.mmu_curve);
    assert_eq!(from_steps.pause_windows, rep.pause_windows);

    let json = format_tail_latency_report_json(&rep);
    let parsed = parse_strict_json(&json).expect("valid strict tail latency JSON");
    assert!(parsed.as_object().is_ok());
    assert!(json.contains("\"single_cpu_step_interleaving_mmu\""));
}

#[test]
fn dot_export_is_deterministic_and_reflects_live_graph_topology() {
    let spec = build_preset(PresetId::LostObjectUaf);
    let trace = export_heap_graph_trace(&spec.tape, spec.default_policy).expect("export");
    let dot0_a = export_step_dot(&trace, 0).expect("dot step 0");
    let dot0_b = export_step_dot(&trace, 0).expect("dot step 0 repeat");
    assert_eq!(dot0_a, dot0_b);
    assert!(dot0_a.contains("digraph tricolor_step_0"));
    assert!(dot0_a.contains("\"root_G0\" -> \"slot_0\""));
    assert!(dot0_a.contains("\"root_G1\" -> \"slot_1\""));
    assert!(dot0_a.contains("\"slot_1\" -> \"slot_2\" [label=\"f0 (ep=1)\"]"));
    assert!(export_step_dot(&trace, 9999).is_err());
}
