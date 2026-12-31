use std::collections::BTreeMap;

use crate::arena::{
    AllocMarkColor, InitialSlotSpec, ObjRef, MAX_FIBERS_CAPACITY, NUM_FIBER_REGS, NUM_GLOBALS,
};
use crate::classifier::ClassifiedFault;
use crate::counterfactual::{
    resimulate_for_policy_with_mutation, run_raw_tape_with_mutation, ActorSlot, ExecutionSummary,
    ScheduleTape,
};
use crate::json::{serialize_json, JsonValue};
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::presets::{build_preset, PresetId};
use crate::vm::{BarrierMutation, LegalMutatorOp};

pub const DIJKSTRA_IU_POLICY: CollectorPolicy = CollectorPolicy {
    barrier: HeapBarrierKind::DijkstraInsert,
    root_scan: RootScanMode::AtomicAllStacksStw,
    mark_term_rescan_stacks: true,
    alloc_color_during_mark: AllocMarkColor::White,
};

pub const YUASA_SATB_POLICY: CollectorPolicy = CollectorPolicy {
    barrier: HeapBarrierKind::YuasaDelete,
    root_scan: RootScanMode::AtomicAllStacksStw,
    mark_term_rescan_stacks: false,
    alloc_color_during_mark: AllocMarkColor::Black,
};

pub const GO18_HYBRID_POLICY: CollectorPolicy = CollectorPolicy {
    barrier: HeapBarrierKind::Go18HybridConditional,
    root_scan: RootScanMode::IncrementalPerFiberSafepoint,
    mark_term_rescan_stacks: false,
    alloc_color_during_mark: AllocMarkColor::Black,
};

pub const HYBRID_UNCONDITIONAL_POLICY: CollectorPolicy = CollectorPolicy {
    barrier: HeapBarrierKind::HybridUnconditional,
    root_scan: RootScanMode::IncrementalPerFiberSafepoint,
    mark_term_rescan_stacks: false,
    alloc_color_during_mark: AllocMarkColor::Black,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComparativeBarrierOutcome {
    pub workload_name: &'static str,
    pub family_name: &'static str,
    pub policy: CollectorPolicy,
    pub safety_faults: usize,
    pub precision_faults: usize,
    pub total_steps: u32,
    pub stw_collector_ops: u32,
    pub tricolor_barrier_checks: u32,
    pub tricolor_barrier_shades: u32,
    pub cycle_1_floating_garbage_count: usize,
    pub final_digest_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutantKillRecord {
    pub mutant: BarrierMutation,
    pub target_family: &'static str,
    pub witness_name: &'static str,
    pub killed: bool,
    pub baseline_safety_faults: usize,
    pub mutant_safety_faults: usize,
    pub first_behavioral_divergence_step: Option<u32>,
    pub first_fault_step: Option<u32>,
    pub first_fault_kind: Option<&'static str>,
    pub lost_object_alloc_seq: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalDeleteProbeReport {
    pub sound_cells_tested: usize,
    pub safety_faults: usize,
    pub observational_divergence_observed: bool,
    pub first_observational_divergence_step: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarrierVerificationReport {
    pub all_baselines_sound: bool,
    pub comparative_outcomes: Vec<ComparativeBarrierOutcome>,
    pub mutants_tested: usize,
    pub mutants_killed: usize,
    pub kill_rate_bps: u32,
    pub records: Vec<MutantKillRecord>,
    pub generational_alias_mutant_record: MutantKillRecord,
    pub global_delete_probe: GlobalDeleteProbeReport,
}

impl BarrierVerificationReport {
    pub fn is_green(&self) -> bool {
        self.all_baselines_sound
            && self.mutants_tested == BarrierMutation::ALL_SAFETY_KILLABLE_MUTANTS.len()
            && self.mutants_killed == self.mutants_tested
            && self.records.len() == self.mutants_tested
            && self.records.iter().all(|r| {
                r.killed
                    && r.first_behavioral_divergence_step.is_some()
                    && r.first_fault_step.is_some()
                    && r.lost_object_alloc_seq.is_some()
            })
            && self.generational_alias_mutant_record.killed
            && self
                .generational_alias_mutant_record
                .first_behavioral_divergence_step
                .is_some()
            && self
                .generational_alias_mutant_record
                .first_fault_step
                .is_some()
            && self
                .generational_alias_mutant_record
                .lost_object_alloc_seq
                .is_some()
            && self.global_delete_probe.sound_cells_tested == 16
            && self.global_delete_probe.safety_faults == 0
            && self.global_delete_probe.observational_divergence_observed
    }
}

const fn obj(slot: u16, epoch: u32) -> ObjRef {
    ObjRef { slot, epoch }
}

/// Minimal deterministic tape where live `C(2,1)` moves from `B.f0` into black-root global `G1`
/// during marking and `B.f0` + stack registers are cleared. Under `DijkstraInsert` this exercises
/// the `StoreGlobal` insert write barrier; omitting `StoreGlobal` insert shading sweeps live `C`.
pub fn global_insert_hide_tape() -> ScheduleTape {
    let mut initial_globals = [None; NUM_GLOBALS];
    initial_globals[0] = Some(obj(1, 1)); // G0 -> B(1,1)

    let m0 = vec![
        LegalMutatorOp::PollSafepoint { fiber: 0 },
        LegalMutatorOp::LoadGlobal {
            fiber: 0,
            dst_reg: 0,
            global_idx: 0,
        },
        LegalMutatorOp::LoadField {
            fiber: 0,
            dst_reg: 1,
            obj_reg: 0,
            field_idx: 0,
        },
        LegalMutatorOp::StoreGlobal {
            fiber: 0,
            global_idx: 1,
            src_reg: Some(1),
        },
        LegalMutatorOp::StoreField {
            fiber: 0,
            obj_reg: 0,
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
    ];

    use ActorSlot::{Collector as C, Mutator};
    let m = Mutator { fiber: 0 };
    // Native schedule for DijkstraInsert (AtomicAllStacksStw, rescan=true, White):
    // t=1 Request(MarkStart), t=2 M0 Poll (park), t=3 ScanGlobals, t=4 ScanAllStacks,
    // t=5..10 M0 moves C into G1, drops B.f0 and regs -> Idle,
    // t=11 Pop(B), t=12 Pop(C), t=13 Request(MarkTerm)->MarkTermStw,
    // t=14 RescanFiber(0), t=15 MarkTermFinish, t=16..18 Sweep(0..2) -> Idle.
    let actor_slots = vec![C, m, C, C, m, m, m, m, m, m, C, C, C, C, C, C, C, C];

    ScheduleTape {
        total_slots: 3,
        active_fibers: 1,
        generational: None,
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
                fields: [Some(obj(2, 1)), None, None, None],
            },
            InitialSlotSpec {
                slot: 2,
                epoch: 1,
                alloc_seq: 2,
                label_id: 2,
                fields: [None, None, None, None],
            },
        ],
        initial_globals,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![m0],
        actor_slots,
    }
}

/// Deterministic global-overwrite witness where `M0` copies White `C` from `G0->A->B->C` into
/// `G1` during marking and immediately overwrites `G1 := None` while `C` is still White.
/// Used to verify `OmitGlobalDelete` is safety-equivalent across all 16 sound cells yet
/// observationally distinct on untagged `TRICOLOR_STATE_V1` digests under `YuasaDelete`.
pub fn global_delete_probe_tape() -> ScheduleTape {
    let mut initial_globals = [None; NUM_GLOBALS];
    initial_globals[0] = Some(obj(0, 1)); // G0 -> A(0,1) -> B(1,1) -> C(2,1)

    let m0 = vec![
        LegalMutatorOp::PollSafepoint { fiber: 0 },
        LegalMutatorOp::LoadGlobal {
            fiber: 0,
            dst_reg: 0,
            global_idx: 0,
        },
        LegalMutatorOp::LoadField {
            fiber: 0,
            dst_reg: 1,
            obj_reg: 0,
            field_idx: 0,
        },
        LegalMutatorOp::LoadField {
            fiber: 0,
            dst_reg: 2,
            obj_reg: 1,
            field_idx: 0,
        },
        LegalMutatorOp::StoreGlobal {
            fiber: 0,
            global_idx: 1,
            src_reg: Some(2),
        },
        LegalMutatorOp::StoreGlobal {
            fiber: 0,
            global_idx: 1,
            src_reg: None,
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

    use ActorSlot::{Collector as C, Mutator};
    let m = Mutator { fiber: 0 };
    let actor_slots = vec![
        C, m, C, C, m, m, m, m, m, m, m, m, C, C, C, C, m, C, C, C, C,
    ];

    ScheduleTape {
        total_slots: 3,
        active_fibers: 1,
        generational: None,
        initial_slots: vec![
            InitialSlotSpec {
                slot: 0,
                epoch: 1,
                alloc_seq: 0,
                label_id: 0,
                fields: [Some(obj(1, 1)), None, None, None],
            },
            InitialSlotSpec {
                slot: 1,
                epoch: 1,
                alloc_seq: 1,
                label_id: 1,
                fields: [Some(obj(2, 1)), None, None, None],
            },
            InitialSlotSpec {
                slot: 2,
                epoch: 1,
                alloc_seq: 2,
                label_id: 2,
                fields: [None, None, None, None],
            },
        ],
        initial_globals,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![m0],
        actor_slots,
    }
}

fn first_untagged_digest_divergence(
    baseline: &ExecutionSummary,
    mutant: &ExecutionSummary,
) -> Option<u32> {
    let common = baseline.steps.len().min(mutant.steps.len());
    for idx in 0..common {
        if baseline.steps[idx].state_digest_hex != mutant.steps[idx].state_digest_hex {
            return Some(baseline.steps[idx].step_index);
        }
    }
    if baseline.steps.len() != mutant.steps.len() {
        return Some(common as u32);
    }
    None
}

fn fault_kind_and_alloc_seq(fault: &ClassifiedFault) -> (&'static str, Option<u32>) {
    match fault {
        ClassifiedFault::SweptLiveObject { alloc_seq, .. } => ("SweptLiveObject", Some(*alloc_seq)),
        ClassifiedFault::StaleUnforwardedRef { alloc_seq, .. } => {
            ("StaleUnforwardedRef", Some(*alloc_seq))
        }
        ClassifiedFault::UntrackedInvalidReference { .. } => ("UntrackedInvalidReference", None),
    }
}

pub fn summarize_mutant_pair(
    mutant: BarrierMutation,
    target_family: &'static str,
    witness_name: &'static str,
    baseline: &ExecutionSummary,
    mutated: &ExecutionSummary,
) -> MutantKillRecord {
    let baseline_safety_faults = baseline.detected_safety_faults.len();
    let mutant_safety_faults = mutated.detected_safety_faults.len();
    let killed = baseline_safety_faults == 0 && mutant_safety_faults >= 1;
    let first_behavioral_divergence_step = first_untagged_digest_divergence(baseline, mutated);
    let first_fault_step = mutated
        .steps
        .iter()
        .find(|s| !s.newly_classified_faults.is_empty())
        .map(|s| s.step_index);
    let (first_fault_kind, lost_object_alloc_seq) = mutated
        .detected_safety_faults
        .first()
        .map(fault_kind_and_alloc_seq)
        .map_or((None, None), |(k, seq)| (Some(k), seq));

    MutantKillRecord {
        mutant,
        target_family,
        witness_name,
        killed,
        baseline_safety_faults,
        mutant_safety_faults,
        first_behavioral_divergence_step,
        first_fault_step,
        first_fault_kind,
        lost_object_alloc_seq,
    }
}

fn outcome_from_summary(
    workload_name: &'static str,
    family_name: &'static str,
    policy: CollectorPolicy,
    summary: &ExecutionSummary,
) -> ComparativeBarrierOutcome {
    let counters = summary.vm.counters();
    ComparativeBarrierOutcome {
        workload_name,
        family_name,
        policy,
        safety_faults: summary.detected_safety_faults.len(),
        precision_faults: summary.precision_faults.len(),
        total_steps: summary.total_steps(),
        stw_collector_ops: counters.stw_collector_ops,
        tricolor_barrier_checks: counters.tricolor_barrier_checks,
        tricolor_barrier_shades: counters.tricolor_barrier_shades,
        cycle_1_floating_garbage_count: summary.cycle_1_floating_seqs.len(),
        final_digest_hex: summary.final_digest_hex(),
    }
}

/// Runs the comparative barrier verification across canonical sound barrier families,
/// all 6 safety-killable single-site barrier-omission mutants, the generational alias mutant,
/// and the 16-cell `OmitGlobalDelete` safety-equivalence probe.
pub fn run_barrier_verification() -> Result<BarrierVerificationReport, String> {
    let t1 = build_preset(PresetId::LostObjectUaf);
    let t2 = build_preset(PresetId::FloatingGarbageSatbVsIu);
    let t3b = build_preset(PresetId::StackHideDropDijkstra);
    let alloc_black = build_preset(PresetId::AllocWhiteIntoBlackHeap);
    let global_insert_tape = global_insert_hide_tape();
    let gen_sole = build_preset(PresetId::NurseryCardDropSoleRefSound);
    let gen_alias = build_preset(PresetId::NurseryCardUnforwardedAliasSound);

    let sound_families: [(&'static str, CollectorPolicy); 4] = [
        ("DijkstraInsert-IU", DIJKSTRA_IU_POLICY),
        ("YuasaDelete-SATB", YUASA_SATB_POLICY),
        ("Go18HybridConditional", GO18_HYBRID_POLICY),
        ("HybridUnconditional", HYBRID_UNCONDITIONAL_POLICY),
    ];

    let mut comparative_outcomes = Vec::new();
    let shared_workloads: [(&'static str, &ScheduleTape, CollectorPolicy); 5] = [
        ("lost-object-uaf", &t1.tape, t1.default_policy),
        ("floating-garbage-satb-vs-iu", &t2.tape, t2.default_policy),
        ("stack-hide-drop-dijkstra", &t3b.tape, t3b.default_policy),
        (
            "alloc-white-into-black-heap",
            &alloc_black.tape,
            alloc_black.default_policy,
        ),
        (
            "global-insert-hide",
            &global_insert_tape,
            DIJKSTRA_IU_POLICY,
        ),
    ];

    for &(w_name, tape, ref_pol) in &shared_workloads {
        for &(fam_name, target_pol) in &sound_families {
            let (summary, _) = resimulate_for_policy_with_mutation(
                tape,
                Some(ref_pol),
                target_pol,
                true,
                BarrierMutation::None,
            )?;
            comparative_outcomes.push(outcome_from_summary(w_name, fam_name, target_pol, &summary));
        }
    }

    // Generational card-marking sound baselines
    let gen_sole_base = run_raw_tape_with_mutation(
        &gen_sole.tape,
        gen_sole.default_policy,
        0,
        BarrierMutation::None,
    )?;
    comparative_outcomes.push(outcome_from_summary(
        "nursery-card-table",
        "GenerationalCardMark",
        gen_sole.default_policy,
        &gen_sole_base,
    ));

    let gen_alias_base = run_raw_tape_with_mutation(
        &gen_alias.tape,
        gen_alias.default_policy,
        0,
        BarrierMutation::None,
    )?;
    comparative_outcomes.push(outcome_from_summary(
        "nursery-card-unforwarded-alias-sound",
        "GenerationalCardMark",
        gen_alias.default_policy,
        &gen_alias_base,
    ));

    let all_baselines_sound = comparative_outcomes
        .iter()
        .all(|o| o.safety_faults == 0 && o.precision_faults == 0);

    // 6 safety-killable single-site mutants
    let mut records = Vec::with_capacity(BarrierMutation::ALL_SAFETY_KILLABLE_MUTANTS.len());

    // 1. OmitHeapFieldInsert -> DijkstraInsert on adapted lost-object-uaf
    {
        let (base, _) = resimulate_for_policy_with_mutation(
            &t1.tape,
            Some(t1.default_policy),
            DIJKSTRA_IU_POLICY,
            true,
            BarrierMutation::None,
        )?;
        let (mutated, _) = resimulate_for_policy_with_mutation(
            &t1.tape,
            Some(t1.default_policy),
            DIJKSTRA_IU_POLICY,
            true,
            BarrierMutation::OmitHeapFieldInsert,
        )?;
        records.push(summarize_mutant_pair(
            BarrierMutation::OmitHeapFieldInsert,
            "DijkstraInsert-IU",
            "lost-object-uaf",
            &base,
            &mutated,
        ));
    }

    // 2. OmitHeapFieldDelete -> YuasaDelete on adapted lost-object-uaf
    {
        let (base, _) = resimulate_for_policy_with_mutation(
            &t1.tape,
            Some(t1.default_policy),
            YUASA_SATB_POLICY,
            true,
            BarrierMutation::None,
        )?;
        let (mutated, _) = resimulate_for_policy_with_mutation(
            &t1.tape,
            Some(t1.default_policy),
            YUASA_SATB_POLICY,
            true,
            BarrierMutation::OmitHeapFieldDelete,
        )?;
        records.push(summarize_mutant_pair(
            BarrierMutation::OmitHeapFieldDelete,
            "YuasaDelete-SATB",
            "lost-object-uaf",
            &base,
            &mutated,
        ));
    }

    // 3. OmitGlobalInsert -> DijkstraInsert on global-insert-hide
    {
        let base = run_raw_tape_with_mutation(
            &global_insert_tape,
            DIJKSTRA_IU_POLICY,
            0,
            BarrierMutation::None,
        )?;
        let mutated = run_raw_tape_with_mutation(
            &global_insert_tape,
            DIJKSTRA_IU_POLICY,
            0,
            BarrierMutation::OmitGlobalInsert,
        )?;
        records.push(summarize_mutant_pair(
            BarrierMutation::OmitGlobalInsert,
            "DijkstraInsert-IU",
            "global-insert-hide",
            &base,
            &mutated,
        ));
    }

    // 4. OmitUnscannedFiberConditional -> Go18HybridConditional on adapted stack-hide-drop-dijkstra
    {
        let (base, _) = resimulate_for_policy_with_mutation(
            &t3b.tape,
            Some(t3b.default_policy),
            GO18_HYBRID_POLICY,
            true,
            BarrierMutation::None,
        )?;
        let (mutated, _) = resimulate_for_policy_with_mutation(
            &t3b.tape,
            Some(t3b.default_policy),
            GO18_HYBRID_POLICY,
            true,
            BarrierMutation::OmitUnscannedFiberConditional,
        )?;
        records.push(summarize_mutant_pair(
            BarrierMutation::OmitUnscannedFiberConditional,
            "Go18HybridConditional",
            "stack-hide-drop-dijkstra",
            &base,
            &mutated,
        ));
    }

    // 5. OmitBlackAllocDuringMark -> YuasaDelete on alloc-white-into-black-heap
    {
        let base = run_raw_tape_with_mutation(
            &alloc_black.tape,
            YUASA_SATB_POLICY,
            0,
            BarrierMutation::None,
        )?;
        let mutated = run_raw_tape_with_mutation(
            &alloc_black.tape,
            YUASA_SATB_POLICY,
            0,
            BarrierMutation::OmitBlackAllocDuringMark,
        )?;
        records.push(summarize_mutant_pair(
            BarrierMutation::OmitBlackAllocDuringMark,
            "YuasaDelete-SATB",
            "alloc-white-into-black-heap",
            &base,
            &mutated,
        ));
    }

    // 6. OmitOldGenCardMark -> Generational card-marking on nursery-card-table & alias witness
    {
        let mutated_sole = run_raw_tape_with_mutation(
            &gen_sole.tape,
            gen_sole.default_policy,
            0,
            BarrierMutation::OmitOldGenCardMark,
        )?;
        records.push(summarize_mutant_pair(
            BarrierMutation::OmitOldGenCardMark,
            "GenerationalCardMark",
            "nursery-card-table",
            &gen_sole_base,
            &mutated_sole,
        ));
    }

    let mutated_alias = run_raw_tape_with_mutation(
        &gen_alias.tape,
        gen_alias.default_policy,
        0,
        BarrierMutation::OmitOldGenCardMark,
    )?;
    let generational_alias_mutant_record = summarize_mutant_pair(
        BarrierMutation::OmitOldGenCardMark,
        "GenerationalCardMark",
        "nursery-card-unforwarded-alias-sound",
        &gen_alias_base,
        &mutated_alias,
    );

    // 7th probe: OmitGlobalDelete safety-equivalence across all 16 sound cells + observational divergence
    let probe_tape = global_delete_probe_tape();
    let sound_cells: Vec<CollectorPolicy> = CollectorPolicy::all_40_cells()
        .into_iter()
        .filter(CollectorPolicy::is_sound)
        .collect();
    let mut probe_safety_faults = 0usize;
    for &cell in &sound_cells {
        let (mutated_cell, _) = resimulate_for_policy_with_mutation(
            &probe_tape,
            Some(YUASA_SATB_POLICY),
            cell,
            true,
            BarrierMutation::OmitGlobalDelete,
        )?;
        probe_safety_faults += mutated_cell.detected_safety_faults.len();
    }
    let yuasa_probe_base =
        run_raw_tape_with_mutation(&probe_tape, YUASA_SATB_POLICY, 0, BarrierMutation::None)?;
    let yuasa_probe_mut = run_raw_tape_with_mutation(
        &probe_tape,
        YUASA_SATB_POLICY,
        0,
        BarrierMutation::OmitGlobalDelete,
    )?;
    let first_observational_divergence_step =
        first_untagged_digest_divergence(&yuasa_probe_base, &yuasa_probe_mut);
    let global_delete_probe = GlobalDeleteProbeReport {
        sound_cells_tested: sound_cells.len(),
        safety_faults: probe_safety_faults,
        observational_divergence_observed: first_observational_divergence_step.is_some(),
        first_observational_divergence_step,
    };

    let mutants_tested = records.len();
    let mutants_killed = records.iter().filter(|r| r.killed).count();
    let kill_rate_bps = (mutants_killed * 10_000)
        .checked_div(mutants_tested)
        .unwrap_or(0) as u32;

    Ok(BarrierVerificationReport {
        all_baselines_sound,
        comparative_outcomes,
        mutants_tested,
        mutants_killed,
        kill_rate_bps,
        records,
        generational_alias_mutant_record,
        global_delete_probe,
    })
}

fn encode_mutant_record_json(rec: &MutantKillRecord) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "mutant".into(),
        JsonValue::Str(rec.mutant.as_str().to_string()),
    );
    m.insert(
        "target_family".into(),
        JsonValue::Str(rec.target_family.to_string()),
    );
    m.insert(
        "witness_name".into(),
        JsonValue::Str(rec.witness_name.to_string()),
    );
    m.insert("killed".into(), JsonValue::Bool(rec.killed));
    m.insert(
        "baseline_safety_faults".into(),
        JsonValue::Int(rec.baseline_safety_faults as i64),
    );
    m.insert(
        "mutant_safety_faults".into(),
        JsonValue::Int(rec.mutant_safety_faults as i64),
    );
    m.insert(
        "first_behavioral_divergence_step".into(),
        rec.first_behavioral_divergence_step
            .map_or(JsonValue::Null, |v| JsonValue::Int(i64::from(v))),
    );
    m.insert(
        "first_fault_step".into(),
        rec.first_fault_step
            .map_or(JsonValue::Null, |v| JsonValue::Int(i64::from(v))),
    );
    m.insert(
        "first_fault_kind".into(),
        rec.first_fault_kind
            .map_or(JsonValue::Null, |s| JsonValue::Str(s.to_string())),
    );
    m.insert(
        "lost_object_alloc_seq".into(),
        rec.lost_object_alloc_seq
            .map_or(JsonValue::Null, |v| JsonValue::Int(i64::from(v))),
    );
    JsonValue::Object(m)
}

pub fn format_barrier_verification_json(report: &BarrierVerificationReport) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "all_baselines_sound".into(),
        JsonValue::Bool(report.all_baselines_sound),
    );
    root.insert(
        "mutants_tested".into(),
        JsonValue::Int(report.mutants_tested as i64),
    );
    root.insert(
        "mutants_killed".into(),
        JsonValue::Int(report.mutants_killed as i64),
    );
    root.insert(
        "kill_rate_bps".into(),
        JsonValue::Int(i64::from(report.kill_rate_bps)),
    );
    root.insert("is_green".into(), JsonValue::Bool(report.is_green()));

    let outcomes_json: Vec<JsonValue> = report
        .comparative_outcomes
        .iter()
        .map(|o| {
            let mut m = BTreeMap::new();
            m.insert(
                "workload_name".into(),
                JsonValue::Str(o.workload_name.to_string()),
            );
            m.insert(
                "family_name".into(),
                JsonValue::Str(o.family_name.to_string()),
            );
            m.insert(
                "barrier".into(),
                JsonValue::Str(o.policy.barrier.as_str().to_string()),
            );
            m.insert(
                "safety_faults".into(),
                JsonValue::Int(o.safety_faults as i64),
            );
            m.insert(
                "precision_faults".into(),
                JsonValue::Int(o.precision_faults as i64),
            );
            m.insert(
                "total_steps".into(),
                JsonValue::Int(i64::from(o.total_steps)),
            );
            m.insert(
                "stw_collector_ops".into(),
                JsonValue::Int(i64::from(o.stw_collector_ops)),
            );
            m.insert(
                "tricolor_barrier_checks".into(),
                JsonValue::Int(i64::from(o.tricolor_barrier_checks)),
            );
            m.insert(
                "tricolor_barrier_shades".into(),
                JsonValue::Int(i64::from(o.tricolor_barrier_shades)),
            );
            m.insert(
                "cycle_1_floating_garbage_count".into(),
                JsonValue::Int(o.cycle_1_floating_garbage_count as i64),
            );
            m.insert(
                "final_digest_hex".into(),
                JsonValue::Str(o.final_digest_hex.clone()),
            );
            JsonValue::Object(m)
        })
        .collect();
    root.insert(
        "comparative_outcomes".into(),
        JsonValue::Array(outcomes_json),
    );

    let records_json: Vec<JsonValue> = report
        .records
        .iter()
        .map(encode_mutant_record_json)
        .collect();
    root.insert("records".into(), JsonValue::Array(records_json));
    root.insert(
        "generational_alias_mutant_record".into(),
        encode_mutant_record_json(&report.generational_alias_mutant_record),
    );

    let mut probe = BTreeMap::new();
    probe.insert(
        "sound_cells_tested".into(),
        JsonValue::Int(report.global_delete_probe.sound_cells_tested as i64),
    );
    probe.insert(
        "safety_faults".into(),
        JsonValue::Int(report.global_delete_probe.safety_faults as i64),
    );
    probe.insert(
        "observational_divergence_observed".into(),
        JsonValue::Bool(report.global_delete_probe.observational_divergence_observed),
    );
    probe.insert(
        "first_observational_divergence_step".into(),
        report
            .global_delete_probe
            .first_observational_divergence_step
            .map_or(JsonValue::Null, |v| JsonValue::Int(i64::from(v))),
    );
    root.insert("global_delete_probe".into(), JsonValue::Object(probe));

    serialize_json(&JsonValue::Object(root))
}
