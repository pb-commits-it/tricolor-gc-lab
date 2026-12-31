#![forbid(unsafe_code)]

use tricolor_core::barrier_verifier::{
    format_barrier_verification_json, run_barrier_verification, summarize_mutant_pair,
    DIJKSTRA_IU_POLICY,
};
use tricolor_core::counterfactual::{resimulate_for_policy_with_mutation, run_raw_tape};
use tricolor_core::json::parse_strict_json;
use tricolor_core::presets::{build_preset, PresetId};
use tricolor_core::vm::BarrierMutation;

#[test]
fn comparative_barrier_families_are_sound_and_quantify_satb_vs_iu_tradeoffs() {
    let report = run_barrier_verification().expect("barrier verification must succeed");
    assert!(
        report.all_baselines_sound,
        "all comparative sound baselines must complete with 0 safety and 0 precision faults"
    );
    for outcome in &report.comparative_outcomes {
        assert_eq!(
            outcome.safety_faults, 0,
            "{} on {} had safety faults",
            outcome.family_name, outcome.workload_name
        );
        assert_eq!(
            outcome.precision_faults, 0,
            "{} on {} had precision faults",
            outcome.family_name, outcome.workload_name
        );
    }

    let find = |workload: &str, family: &str| {
        report
            .comparative_outcomes
            .iter()
            .find(|o| o.workload_name == workload && o.family_name == family)
            .expect("comparative outcome present")
    };

    let yuasa_fg = find("floating-garbage-satb-vs-iu", "YuasaDelete-SATB");
    let dijkstra_fg = find("floating-garbage-satb-vs-iu", "DijkstraInsert-IU");
    assert!(
        yuasa_fg.cycle_1_floating_garbage_count > dijkstra_fg.cycle_1_floating_garbage_count,
        "SATB Yuasa must retain more cycle-1 floating garbage ({}) than IU Dijkstra ({})",
        yuasa_fg.cycle_1_floating_garbage_count,
        dijkstra_fg.cycle_1_floating_garbage_count
    );
    assert!(
        dijkstra_fg.stw_collector_ops > yuasa_fg.stw_collector_ops,
        "IU Dijkstra with terminal stack rescan must require more STW ops ({}) than SATB Yuasa ({})",
        dijkstra_fg.stw_collector_ops,
        yuasa_fg.stw_collector_ops
    );

    let go18_stack_hide = find("stack-hide-drop-dijkstra", "Go18HybridConditional");
    assert_eq!(go18_stack_hide.safety_faults, 0);
    assert_eq!(go18_stack_hide.precision_faults, 0);
}

#[test]
fn all_six_single_site_barrier_omission_mutants_produce_behavioral_divergence_and_live_object_loss()
{
    let report = run_barrier_verification().expect("barrier verification must succeed");
    assert!(report.is_green());
    assert_eq!(report.mutants_tested, 6);
    assert_eq!(report.mutants_killed, 6);
    assert_eq!(report.kill_rate_bps, 10_000);

    for rec in &report.records {
        assert!(rec.killed, "mutant {} must be killed", rec.mutant.as_str());
        assert_eq!(rec.baseline_safety_faults, 0);
        assert!(rec.mutant_safety_faults >= 1);
        let div = rec
            .first_behavioral_divergence_step
            .expect("concrete untagged divergence step");
        let fault = rec.first_fault_step.expect("concrete first fault step");
        assert!(
            div < fault,
            "mutant {} divergence step ({div}) must precede first fault step ({fault})",
            rec.mutant.as_str()
        );
        assert!(rec.lost_object_alloc_seq.is_some());
    }

    let find_rec = |m: BarrierMutation| {
        report
            .records
            .iter()
            .find(|r| r.mutant == m)
            .expect("mutant record present")
    };
    assert_eq!(
        find_rec(BarrierMutation::OmitHeapFieldInsert).lost_object_alloc_seq,
        Some(2)
    );
    assert_eq!(
        find_rec(BarrierMutation::OmitHeapFieldDelete).lost_object_alloc_seq,
        Some(2)
    );
    assert_eq!(
        find_rec(BarrierMutation::OmitGlobalInsert).lost_object_alloc_seq,
        Some(2)
    );
    assert_eq!(
        find_rec(BarrierMutation::OmitUnscannedFiberConditional).lost_object_alloc_seq,
        Some(1)
    );
    assert_eq!(
        find_rec(BarrierMutation::OmitBlackAllocDuringMark).lost_object_alloc_seq,
        Some(1)
    );
    let card_sole = find_rec(BarrierMutation::OmitOldGenCardMark);
    assert_eq!(card_sole.first_fault_kind, Some("SweptLiveObject"));
    assert_eq!(card_sole.lost_object_alloc_seq, Some(5));

    let card_alias = &report.generational_alias_mutant_record;
    assert!(card_alias.killed);
    assert_eq!(card_alias.first_fault_kind, Some("StaleUnforwardedRef"));
    assert_eq!(card_alias.lost_object_alloc_seq, Some(5));
    assert!(
        card_alias.first_behavioral_divergence_step.unwrap() < card_alias.first_fault_step.unwrap()
    );

    // Non-target mutation control: OmitGlobalInsert on heap-only lost-object-uaf must not
    // alter behavior or produce faults because the workload executes zero StoreGlobal ops.
    let lost_obj = build_preset(PresetId::LostObjectUaf);
    let (base, _) = resimulate_for_policy_with_mutation(
        &lost_obj.tape,
        Some(lost_obj.default_policy),
        DIJKSTRA_IU_POLICY,
        true,
        BarrierMutation::None,
    )
    .expect("baseline dijkstra run");
    let (non_target, _) = resimulate_for_policy_with_mutation(
        &lost_obj.tape,
        Some(lost_obj.default_policy),
        DIJKSTRA_IU_POLICY,
        true,
        BarrierMutation::OmitGlobalInsert,
    )
    .expect("non-target global mutation run");
    let ctrl = summarize_mutant_pair(
        BarrierMutation::OmitGlobalInsert,
        "DijkstraInsert-IU",
        "lost-object-uaf",
        &base,
        &non_target,
    );
    assert_eq!(ctrl.first_behavioral_divergence_step, None);
    assert_eq!(ctrl.mutant_safety_faults, 0);
    assert!(!ctrl.killed);

    let json = format_barrier_verification_json(&report);
    let parsed = parse_strict_json(&json).expect("valid strict verification JSON");
    assert!(parsed.as_object().is_ok());
    assert!(json.contains("\"all_baselines_sound\":true"));
    assert!(json.contains("\"mutants_tested\":6"));
    assert!(json.contains("\"mutants_killed\":6"));
    assert!(json.contains("\"kill_rate_bps\":10000"));
}

#[test]
fn omit_global_delete_is_safety_equivalent_across_16_sound_cells_yet_observationally_distinct() {
    let report = run_barrier_verification().expect("barrier verification must succeed");
    assert_eq!(report.global_delete_probe.sound_cells_tested, 16);
    assert_eq!(report.global_delete_probe.safety_faults, 0);
    assert!(report.global_delete_probe.observational_divergence_observed);
    assert!(report
        .global_delete_probe
        .first_observational_divergence_step
        .is_some());
}

#[test]
fn default_barrier_mutation_none_preserves_canonical_digests() {
    let spec = build_preset(PresetId::LostObjectUaf);
    let summary = run_raw_tape(&spec.tape, spec.default_policy, 0).expect("run lost-object-uaf");
    assert_eq!(summary.vm.barrier_mutation(), BarrierMutation::None);
    assert_eq!(
        summary.final_digest_hex(),
        "3d8dd21df0a7d129cd9452b4307c6c403d90f41e81c0bee09bb417d83f247304"
    );
}
