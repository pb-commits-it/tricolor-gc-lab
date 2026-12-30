#![forbid(unsafe_code)]

use std::time::Instant;

use tricolor_core::arena::AllocMarkColor;
use tricolor_core::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use tricolor_core::presets::{build_preset, PresetId};
use tricolor_core::replay::{SimError, SimSession};
use tricolor_core::vm::{CollectorPhase, FiberState, LegalMutatorOp};

#[test]
fn all_presets_cursors_and_edits_preserve_prefix_reload_resimulate_and_stw_bounds() {
    let sound_yuasa = CollectorPolicy {
        barrier: HeapBarrierKind::YuasaDelete,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };

    let mut legal_edits_verified = 0usize;
    let mut stw_or_illegal_rejections_verified = 0usize;

    for preset in PresetId::ALL {
        let base_sess = SimSession::load_preset(preset, None).expect("load preset");
        let max_step = base_sess.steps().len() - 1;
        let sample_cursors = [
            0,
            1.min(max_step),
            (max_step / 3),
            (max_step / 2),
            max_step.saturating_sub(1),
            max_step,
        ];

        for &cursor in &sample_cursors {
            for fiber in 0..base_sess.tape().active_fibers {
                let candidate_ops = [
                    LegalMutatorOp::PollSafepoint { fiber },
                    LegalMutatorOp::ComputeStep { fiber },
                    LegalMutatorOp::Alloc {
                        fiber,
                        dst_reg: 0,
                        label_id: 9,
                    },
                    LegalMutatorOp::ClearReg { fiber, dst_reg: 0 },
                ];

                for op in candidate_ops {
                    let mut sess = base_sess.clone();
                    let full_before: Vec<String> = sess
                        .steps()
                        .iter()
                        .map(|s| s.state_digest_hex.clone())
                        .collect();
                    sess.scrub_to(cursor);
                    let prefix_before: Vec<String> = sess.steps()[..=cursor]
                        .iter()
                        .map(|s| s.state_digest_hex.clone())
                        .collect();
                    let cur_phase = sess.active_snapshot().phase;

                    match sess.apply_legal_mutator_edit(op) {
                        Ok(_) => {
                            legal_edits_verified += 1;
                            assert!(
                                !matches!(
                                    cur_phase,
                                    CollectorPhase::MarkStartStw
                                        | CollectorPhase::MarkTermStw
                                        | CollectorPhase::MinorScavengeStw
                                ),
                                "STW edit invariant breach: edit succeeded in STW phase {cur_phase:?}"
                            );
                            assert_eq!(sess.steps().len(), cursor + 2);
                            for (idx, want) in prefix_before.iter().enumerate() {
                                assert_eq!(
                                    &sess.steps()[idx].state_digest_hex,
                                    want,
                                    "preset {:?} cursor {cursor} op {op:?}: prefix digest changed at {idx}",
                                    preset
                                );
                            }

                            let exported = sess.export_replay_json();
                            let reloaded = SimSession::load_replay_json(&exported, false)
                                .unwrap_or_else(|e| {
                                    panic!(
                                        "preset {:?} cursor {cursor} op {op:?} failed reload: {e}\n{exported}",
                                        preset
                                    )
                                });
                            assert_eq!(reloaded.steps().len(), sess.steps().len());
                            for idx in 0..sess.steps().len() {
                                assert_eq!(
                                    reloaded.steps()[idx].state_digest_hex,
                                    sess.steps()[idx].state_digest_hex,
                                    "preset {:?} cursor {cursor} op {op:?}: reload mismatch at step {idx}",
                                    preset
                                );
                            }

                            let mut same_pol = sess.clone();
                            let pol = same_pol.policy();
                            same_pol
                                .change_policy_and_resimulate(pol)
                                .expect("same-policy resimulate must succeed");
                            assert_eq!(same_pol.steps().len(), sess.steps().len());
                            for idx in 0..sess.steps().len() {
                                assert_eq!(
                                    same_pol.steps()[idx].state_digest_hex,
                                    sess.steps()[idx].state_digest_hex,
                                    "preset {:?} cursor {cursor} op {op:?}: same-policy resimulate mismatch at {idx}",
                                    preset
                                );
                            }

                            if sess.tape().generational.is_none() {
                                let mut cross_pol = sess.clone();
                                cross_pol
                                    .change_policy_and_resimulate(sound_yuasa)
                                    .unwrap_or_else(|e| {
                                        panic!(
                                            "preset {:?} cursor {cursor} op {op:?} cross-policy resimulate failed: {e}",
                                            preset
                                        )
                                    });
                            }
                        }
                        Err(_) => {
                            stw_or_illegal_rejections_verified += 1;
                            // Non-destructive rejection: rejected edit never truncates or alters existing timeline!
                            let full_after: Vec<String> = sess
                                .steps()
                                .iter()
                                .map(|s| s.state_digest_hex.clone())
                                .collect();
                            assert_eq!(
                                full_after, full_before,
                                "rejected edit altered timeline on preset {:?} cursor {cursor}",
                                preset
                            );
                        }
                    }
                }
            }
        }
    }

    assert!(
        legal_edits_verified >= 80,
        "expected >=80 legal edits verified"
    );
    assert!(
        stw_or_illegal_rejections_verified >= 40,
        "expected >=40 STW/parked/idle rejections verified"
    );

    // Direct Vm::apply_legal_mutator_edit STW rejection check during MarkStartStw
    let spec = build_preset(PresetId::LostObjectUaf);
    let mut vm = spec.tape.build_vm(sound_yuasa).expect("build T1 VM");
    vm.step_collector().unwrap(); // RequestSafepoint(MarkStart)
    vm.step_mutator(0).unwrap(); // LoadGlobal -> parks before advancing or runs? At op 0 LoadGlobal runs; step to PollSafepoint:
    while vm.fibers()[0].state == FiberState::Running {
        vm.step_mutator(0).unwrap();
    }
    assert_eq!(vm.phase(), CollectorPhase::WaitingForMarkStart);
    vm.step_collector().unwrap(); // ScanGlobalsStw -> MarkStartStw
    assert_eq!(vm.phase(), CollectorPhase::MarkStartStw);
    assert!(
        vm.apply_legal_mutator_edit(LegalMutatorOp::StoreGlobal {
            fiber: 0,
            global_idx: 0,
            src_reg: None,
        })
        .is_err(),
        "Vm::apply_legal_mutator_edit must reject mutator execution inside MarkStartStw"
    );
}

#[test]
fn rejected_step_and_edit_preserve_full_timeline_history() {
    let mut sess = SimSession::load_preset_for_ui(PresetId::LostObjectUaf, None).expect("load T1");
    assert_eq!(sess.steps().len(), 22);
    assert_eq!(sess.active_snapshot().step_index, 10);
    let before_digests: Vec<String> = sess
        .steps()
        .iter()
        .map(|s| s.state_digest_hex.clone())
        .collect();

    // 1. Out-of-bounds fiber M1 at cursor 10 (Shift+M witness)
    assert!(sess.step_mutator(1).is_err());
    assert_eq!(
        sess.steps().len(),
        22,
        "rejected step_mutator(1) truncated future timeline!"
    );
    assert_eq!(sess.active_snapshot().step_index, 10);

    // 2. Collector rejection on T5 at t=1 (WaitingForMarkStart while M0 is Running)
    let mut t5 =
        SimSession::load_preset_for_ui(PresetId::SafepointTtspLoop, None).expect("load T5");
    let t5_before: Vec<String> = t5
        .steps()
        .iter()
        .map(|s| s.state_digest_hex.clone())
        .collect();
    t5.scrub_to(1);
    assert!(t5.step_collector().is_err());
    let t5_after: Vec<String> = t5
        .steps()
        .iter()
        .map(|s| s.state_digest_hex.clone())
        .collect();
    assert_eq!(t5_after, t5_before, "rejected step_collector truncated T5!");

    // 3. Rejected step_mutator(0) and apply_legal_mutator_edit on Parked M0 at t=3 in T1
    sess.scrub_to(3);
    assert!(sess.step_mutator(0).is_err());
    assert_eq!(sess.steps().len(), 22);
    assert!(sess
        .apply_legal_mutator_edit(LegalMutatorOp::ComputeStep { fiber: 0 })
        .is_err());
    let after_digests: Vec<String> = sess
        .steps()
        .iter()
        .map(|s| s.state_digest_hex.clone())
        .collect();
    assert_eq!(after_digests, before_digests);
}

#[test]
fn malformed_alloc_seq_epoch_long_tape_and_linear_utf8_fail_closed() {
    // (a) Duplicate alloc_seq across initial_slots
    let dup_seq_json = r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]},{"slot":1,"epoch":1,"alloc_seq":0,"label_id":1,"fields":[null,null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":1}},{"index":1,"target":{"slot":1,"epoch":1}}],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":["C","C","C","C"]}"#;
    let r_dup = std::panic::catch_unwind(|| SimSession::load_replay_json(dup_seq_json, true));
    assert!(r_dup.is_ok(), "duplicate alloc_seq panicked!");
    assert!(matches!(
        r_dup.unwrap(),
        Err(SimError::InvalidReplaySchema(_))
    ));

    // (b) alloc_seq = u32::MAX in generational mode with nursery Alloc
    let max_seq_gen_json = r#"{"schema_version":1,"policy":{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":8,"active_fibers":1,"generational":{"nursery_slots":4,"card_shift":2,"promotion_age":1,"card_barrier_enabled":true},"initial_slots":[{"slot":4,"epoch":1,"alloc_seq":4294967295,"label_id":10,"fields":[null,null,null,null]}],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"Alloc","fiber":0,"dst_reg":0,"label_id":9}]],"actor_slots":["M0"]}"#;
    let r_max = std::panic::catch_unwind(|| SimSession::load_replay_json(max_seq_gen_json, true));
    assert!(r_max.is_ok(), "u32::MAX alloc_seq panicked!");
    assert!(matches!(r_max.unwrap(), Err(SimError::BoundsExceeded(_))));

    // Epoch near u32::MAX rejected fail-closed so free_slot never saturates/aliases epochs
    let max_epoch_json = r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":4294967295,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]}],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[]}"#;
    assert!(matches!(
        SimSession::load_replay_json(max_epoch_json, true),
        Err(SimError::BoundsExceeded(_))
    ));

    // (c) <= 256 KiB JSON with 60,000 actor_slots fails closed with BoundsExceeded!
    let actors_body = vec!["\"C\""; 60_000].join(",");
    let long_tape_json = format!(
        "{{\"schema_version\":1,\"policy\":{{\"barrier\":\"YuasaDelete\",\"root_scan\":\"AtomicAllStacksStw\",\"rescan\":false,\"alloc_color_during_mark\":\"Black\"}},\"arena\":{{\"total_slots\":4,\"active_fibers\":1,\"initial_slots\":[],\"initial_globals\":[],\"initial_fiber_regs\":[]}},\"fiber_programs\":[[]],\"actor_slots\":[{actors_body}]}}"
    );
    assert!(long_tape_json.len() < 262_144);
    let r_long = SimSession::load_replay_json(&long_tape_json, true);
    assert!(
        matches!(r_long, Err(SimError::BoundsExceeded(_))),
        "expected BoundsExceeded on 60000 actor_slots, got {r_long:?}"
    );

    // Linear-time UTF-8 string scan check on a 200 KiB string
    let big_str_json = format!("{{\"k\":\"{}\"}}", "é".repeat(95_000));
    assert!(big_str_json.len() < 262_144);
    let t0 = Instant::now();
    let parsed = tricolor_core::json::parse_strict_json(&big_str_json);
    assert!(parsed.is_ok());
    assert!(
        t0.elapsed().as_millis() < 250,
        "UTF-8 string parsing took {} ms (must be O(N))",
        t0.elapsed().as_millis()
    );
}
