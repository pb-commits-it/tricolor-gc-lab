#![forbid(unsafe_code)]

use tricolor_core::arena::{
    AllocMarkColor, EdgeSrc, GenerationalConfig, InitialSlotSpec, ObjRef, MAX_FIBERS_CAPACITY,
    NUM_FIBER_REGS, NUM_GLOBALS,
};
use tricolor_core::blake3::blake3_digest_to_hex_bytes;
use tricolor_core::counterfactual::{
    resimulate_for_policy, run_raw_tape, ActorSlot, ExecutionSummary, ScheduleTape,
};
use tricolor_core::fixed::bank::{
    bank_frame_count, bank_logical_bytes_used, bank_logical_count, bank_phys_count,
    bank_read_frame, bank_read_logical, bank_read_phys, bank_role, bank_set_valid,
    logical_is_nepotism_at_step, logical_shade_at_step, BankRole,
};
use tricolor_core::fixed::engine::{FixedEngine, DEFAULT_HISTORY_BYTE_BUDGET};
use tricolor_core::fixed::layout::*;
use tricolor_core::fixed::vm_lane::{
    eval_oracle_and_monitor_from_frame, reconstruct_frame_precision_faults,
    reconstruct_newly_classified_at_step,
};
use tricolor_core::json::{parse_strict_json, serialize_json, JsonValue};
use tricolor_core::monitor::{CardCoverageStatus, PrecisionFault, StrongStatus, WeakStatus};
use tricolor_core::policy::{CellSoundness, CollectorPolicy, HeapBarrierKind, RootScanMode};
use tricolor_core::presets::{build_preset, PresetId};
use tricolor_core::replay::{SimError, SimSession};
use tricolor_core::rng::SplitMix64;
use tricolor_core::step_projection::{
    project_step, CycleEndProjection, FactLevel, ProjectedSafetyFault, SafetyFaultCause,
    StepProjectionInput, MAX_PROJECTED_FACTS,
};
use tricolor_core::vm::{
    CollectorOp, CollectorPhase, CollectorWarning, ExecutedOp, LegalMutatorOp, ShadeCause,
};

struct TestHarness {
    managed: Box<[u8]>,
    engine: FixedEngine,
}

impl TestHarness {
    fn new() -> Self {
        Self {
            managed: vec![0u8; MANAGED_BYTES].into_boxed_slice(),
            engine: FixedEngine::new(),
        }
    }

    fn run<R>(&mut self, f: impl FnOnce(&mut FixedEngine, &mut LinearSpans<'_>) -> R) -> R {
        let (mut spans, _ingress) =
            LinearSpans::split_managed(&mut self.managed).expect("exact managed bytes");
        f(&mut self.engine, &mut spans)
    }

    fn last_json(&mut self) -> JsonValue {
        let raw = self.run(|eng, spans| eng.last_output_slice(spans).to_vec());
        let s = String::from_utf8(raw).expect("valid utf8");
        parse_strict_json(&s).unwrap_or_else(|e| panic!("invalid JSON {e}: {s}"))
    }

    fn last_bytes(&mut self) -> Vec<u8> {
        self.run(|eng, spans| eng.last_output_slice(spans).to_vec())
    }

    fn export_full_json(&mut self, handle: u32) -> String {
        let mut out = Vec::new();
        let mut off = 0usize;
        loop {
            let (rc, chunk, total) = self.run(|eng, spans| {
                let rc = eng.export_replay_json_chunk(spans, handle, off, 65_536);
                (
                    rc,
                    eng.last_output_slice(spans).to_vec(),
                    eng.last_stream_total,
                )
            });
            assert_eq!(rc, 1, "chunked export failed at offset {off}");
            out.extend_from_slice(&chunk);
            off += chunk.len();
            if off >= total || chunk.is_empty() {
                assert_eq!(out.len(), total);
                break;
            }
        }
        String::from_utf8(out).expect("utf8 export")
    }
}

fn json_session_id(v: &JsonValue) -> u32 {
    v.as_object()
        .unwrap()
        .get("session_id")
        .unwrap()
        .as_i64()
        .unwrap() as u32
}

fn json_data(v: &JsonValue) -> &std::collections::BTreeMap<String, JsonValue> {
    v.as_object()
        .unwrap()
        .get("data")
        .unwrap()
        .as_object()
        .unwrap()
}

fn make_max_64_slot_4096_step_tape(
    generational: bool,
    variant: u8,
) -> (CollectorPolicy, ScheduleTape) {
    // 64 occupied chain-reachable slots (0 -> 1 -> ... -> 63), G0 -> slot 0,
    // 4,096 scheduled steps (4,097 frames), two fibers, cyclic & shared refs, dormant program tail!
    let mut initial_slots = Vec::with_capacity(64);
    for s in 0..64u16 {
        let next_s = if s + 1 < 64 {
            Some(ObjRef {
                slot: s + 1,
                epoch: 1,
            })
        } else {
            // Back-edge cycle to slot 0!
            Some(ObjRef { slot: 0, epoch: 1 })
        };
        let shared = if variant == 1 && s > 0 {
            Some(ObjRef { slot: 0, epoch: 1 })
        } else {
            None
        };
        initial_slots.push(InitialSlotSpec {
            slot: s,
            epoch: 1,
            alloc_seq: u32::from(s) * 10 + u32::from(variant),
            label_id: s,
            fields: [next_s, shared, None, None],
        });
    }
    let mut initial_globals = [None; NUM_GLOBALS];
    initial_globals[0] = Some(ObjRef { slot: 0, epoch: 1 });
    if variant == 1 {
        initial_globals[1] = Some(ObjRef { slot: 32, epoch: 1 });
    }

    let mut prog0 = Vec::with_capacity(4096);
    let mut prog1 = Vec::with_capacity(4096);
    for i in 0..4096usize {
        if i % 8 == 0 {
            prog0.push(LegalMutatorOp::PollSafepoint { fiber: 0 });
            prog1.push(LegalMutatorOp::PollSafepoint { fiber: 1 });
        } else if i % 8 == 1 {
            prog0.push(LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 0,
                global_idx: 0,
            });
            prog1.push(LegalMutatorOp::LoadGlobal {
                fiber: 1,
                dst_reg: 0,
                global_idx: 0,
            });
        } else {
            prog0.push(LegalMutatorOp::ComputeStep { fiber: 0 });
            prog1.push(LegalMutatorOp::ComputeStep { fiber: 1 });
        }
    }

    // Build 4,096 legal scheduled actor steps interleaving M0, M1, and full major GC cycles!
    // Use an unsound non-generational policy (`None`) when `!generational` so all default badges run!
    let mut actor_slots = Vec::with_capacity(4096);
    // Run one full cycle first (MarkStart -> ScanGlobals -> ScanStacks -> 64 PopMarkGray -> MarkTerm -> Finish -> 64 SweepSlot)
    // followed by alternating M0/M1 compute & poll steps up to exactly 4,096 steps!
    actor_slots.push(ActorSlot::Collector); // Req(MarkStart)
    actor_slots.push(ActorSlot::Mutator { fiber: 0 }); // Poll -> Park
    actor_slots.push(ActorSlot::Mutator { fiber: 1 }); // Poll -> Park
    actor_slots.push(ActorSlot::Collector); // ScanGlobalsStw
    actor_slots.push(ActorSlot::Collector); // ScanAllStacksStw -> Marking (unparks both)
    for _ in 0..64 {
        actor_slots.push(ActorSlot::Collector); // PopMarkGray(0..63)
    }
    actor_slots.push(ActorSlot::Collector); // Req(MarkTerm)
    for _ in 0..8 {
        actor_slots.push(ActorSlot::Mutator { fiber: 0 }); // 7 ops + Poll -> Park
    }
    for _ in 0..8 {
        actor_slots.push(ActorSlot::Mutator { fiber: 1 }); // 7 ops + Poll -> Park
    }
    actor_slots.push(ActorSlot::Collector); // MarkTermFinishStw -> Sweep
    for _ in 0..64 {
        actor_slots.push(ActorSlot::Collector); // SweepSlot(0..63) -> Idle
    }
    // Fill remaining steps up to 4,096 with alternating M0/M1 steps (leaving dormant suffix in both programs!)
    let mut toggle = 0u8;
    while actor_slots.len() < 4096 {
        actor_slots.push(ActorSlot::Mutator { fiber: toggle });
        toggle ^= 1;
    }

    let policy = if generational {
        CollectorPolicy {
            barrier: HeapBarrierKind::Go18HybridConditional,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: false,
            alloc_color_during_mark: AllocMarkColor::Black,
        }
    } else {
        CollectorPolicy {
            barrier: HeapBarrierKind::None,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: false,
            alloc_color_during_mark: AllocMarkColor::Black,
        }
    };

    let tape = ScheduleTape {
        total_slots: 64,
        active_fibers: 2,
        generational: if generational {
            Some(GenerationalConfig {
                nursery_slots: 8,
                card_shift: 2,
                promotion_age: 1,
                card_barrier_enabled: true,
            })
        } else {
            None
        },
        initial_slots,
        initial_globals,
        initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
        fiber_programs: vec![prog0, prog1],
        actor_slots,
    };
    (policy, tape)
}

#[test]
fn all_19_presets_parity_witness_paths_fork_no_future_leak_and_shade_attribution() {
    let mut h = TestHarness::new();

    // 1. Exact step-by-step parity with native `SimSession` across ALL 19 presets!
    for preset in PresetId::ALL {
        let native = SimSession::load_preset_for_ui(preset, None).expect("native preset");
        let slug = preset.as_slug();
        let rc = h.run(|eng, spans| eng.load_preset(spans, slug.as_bytes(), b"", true, false));
        assert_eq!(rc, 1, "fixed load_preset failed for {slug}");
        let v = h.last_json();
        let sid = json_session_id(&v);
        let d = json_data(&v);
        assert_eq!(
            d.get("step_index").unwrap().as_i64().unwrap() as usize,
            native.cursor(),
            "cursor mismatch for {slug}"
        );
        assert_eq!(
            d.get("total_steps").unwrap().as_i64().unwrap() as usize,
            native.steps().len() - 1,
            "total_steps mismatch for {slug}"
        );

        // Verify EVERY frame's BLAKE3-256 digest, oracle_safe, strong/weak/card invariants, and witness path!
        for (step_idx, nat_snap) in native.steps().iter().enumerate() {
            let rc_s = h.run(|eng, spans| eng.scrub_to(spans, sid, step_idx as u32));
            assert_eq!(rc_s, 1);
            let sv = h.last_json();
            let sd = json_data(&sv);
            assert_eq!(
                sd.get("state_digest_hex").unwrap().as_str().unwrap(),
                nat_snap.state_digest_hex,
                "digest mismatch on {slug} step {step_idx}"
            );
            let inv = sd.get("invariants").unwrap().as_object().unwrap();
            assert_eq!(
                inv.get("oracle_safe").unwrap().as_bool().unwrap(),
                nat_snap.oracle.is_safe(),
                "oracle_safe mismatch on {slug} step {step_idx}"
            );
            assert_eq!(
                inv.get("strong").unwrap().as_str().unwrap(),
                nat_snap.invariants.strong_status.as_str(),
                "strong mismatch on {slug} step {step_idx}"
            );
            assert_eq!(
                inv.get("weak").unwrap().as_str().unwrap(),
                nat_snap.invariants.weak_status.as_str(),
                "weak mismatch on {slug} step {step_idx}"
            );
            assert_eq!(
                inv.get("card_coverage").unwrap().as_str().unwrap(),
                nat_snap.invariants.card_coverage_status.as_str(),
                "card_coverage mismatch on {slug} step {step_idx}"
            );

            // Independently verify reconstructed witness path for every bad edge!
            for (bi, nat_bad) in nat_snap.oracle.bad_reachable_refs.iter().enumerate() {
                let rc_w =
                    h.run(|eng, spans| eng.witness_path(spans, sid, step_idx as u32, bi as u32));
                assert_eq!(rc_w, 1);
                let wv = h.last_json();
                let wd = json_data(&wv);
                let wpath = wd.get("witness_path").unwrap().as_array().unwrap();
                assert_eq!(
                    wpath.len(),
                    nat_bad.witness_path.len(),
                    "witness path length mismatch on {slug} t={step_idx} edge {bi}"
                );
                for (ei, nat_e) in nat_bad.witness_path.iter().enumerate() {
                    let eo = wpath[ei].as_object().unwrap();
                    match *nat_e {
                        EdgeSrc::Global(idx) => {
                            assert_eq!(eo.get("kind").unwrap().as_str().unwrap(), "Global");
                            assert_eq!(eo.get("index").unwrap().as_i64().unwrap(), i64::from(idx));
                        }
                        EdgeSrc::FiberReg { fiber, reg } => {
                            assert_eq!(eo.get("kind").unwrap().as_str().unwrap(), "FiberReg");
                            assert_eq!(
                                eo.get("fiber").unwrap().as_i64().unwrap(),
                                i64::from(fiber)
                            );
                            assert_eq!(eo.get("reg").unwrap().as_i64().unwrap(), i64::from(reg));
                        }
                        EdgeSrc::HeapField { obj, field } => {
                            assert_eq!(eo.get("kind").unwrap().as_str().unwrap(), "HeapField");
                            assert_eq!(
                                eo.get("field").unwrap().as_i64().unwrap(),
                                i64::from(field)
                            );
                            let oo = eo.get("obj").unwrap().as_object().unwrap();
                            assert_eq!(
                                oo.get("slot").unwrap().as_i64().unwrap(),
                                i64::from(obj.slot)
                            );
                            assert_eq!(
                                oo.get("epoch").unwrap().as_i64().unwrap(),
                                i64::from(obj.epoch)
                            );
                        }
                    }
                }
            }
        }

        // Verify public replay JSON export is byte-identical to native `SimSession::export_replay_json()`!
        let fixed_export = h.export_full_json(sid);
        assert_eq!(
            fixed_export,
            native.export_replay_json(),
            "replay JSON export mismatch on {slug}"
        );
        assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid)), 1);
    }

    // 2. Fork No-Future-Leak Test:
    // Load `cyclic-garbage-epoch-aba` (slot 1 swept at t=11, reallocated with epoch=2 at t=14, new logical seq=4).
    // Fork at t=6 with a ComputeStep -> confirm abandoned future physical ID `(1, 2)`, logical seq=4,
    // and post-t=6 audit events DO NOT exist in the forked bank!
    let rc =
        h.run(|eng, spans| eng.load_preset(spans, b"cyclic-garbage-epoch-aba", b"", true, false));
    assert_eq!(rc, 1);
    let sid = json_session_id(&h.last_json());
    let (phys_before, log_before) = h.run(|_eng, spans| {
        (
            bank_phys_count(spans.banks[0]),
            bank_logical_count(spans.banks[0]),
        )
    });
    assert!(phys_before >= 5 && log_before >= 5);

    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid, 6)), 1);
    let edit_op = br#"{"op":"ComputeStep","fiber":0}"#;
    assert_eq!(h.run(|eng, spans| eng.apply_edit(spans, sid, edit_op)), 1);
    let fork_tel = h.run(|eng, spans| eng.telemetry(spans));
    let fork_bank = fork_tel.primary_bank as usize;
    h.run(|_eng, spans| {
        let b = &spans.banks[fork_bank];
        assert_eq!(bank_frame_count(b), 8); // t=0..=7
                                            // Only the 4 initial logical objects (seqs 0..=3) should exist; seq=4 from abandoned t=14 MUST be gone!
        assert_eq!(bank_logical_count(b), 4);
        assert_eq!(bank_phys_count(b), 4);
        for pid in 1..=bank_phys_count(b) {
            let pr = bank_read_phys(b, pid);
            assert!(pr.first_seen_step <= 7);
            assert!(
                pr.retired_step == STEP_SENTINEL_NONE || pr.retired_step <= 7,
                "leaked future retirement step {}",
                pr.retired_step
            );
            assert!(
                pr.first_fault_step == STEP_SENTINEL_NONE || pr.first_fault_step <= 7,
                "leaked future fault step"
            );
        }
    });
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid)), 1);

    // 3. Multi-Cycle Shade Attribution & Timed Nepotism Intervals:
    // `nursery-defer-capacity-nepotism` (`F4c`): NepY(seq=2) enters nepotism at t=9 and exits nepotism at Major Sweep end (t=31).
    let rc_f4c = h.run(|eng, spans| {
        eng.load_preset(spans, b"nursery-defer-capacity-nepotism", b"", true, false)
    });
    assert_eq!(rc_f4c, 1);
    let sid_f4c = json_session_id(&h.last_json());
    let f4c_bank = h.run(|eng, spans| eng.telemetry(spans).primary_bank as usize);
    h.run(|_eng, spans| {
        let b = &spans.banks[f4c_bank];
        let nep_lid = (1..=bank_logical_count(b))
            .find(|&l| bank_read_logical(b, l).alloc_seq == 2)
            .expect("NepY seq 2");
        let lrec = bank_read_logical(b, nep_lid);
        assert!(!logical_is_nepotism_at_step(lrec, 8));
        assert!(logical_is_nepotism_at_step(lrec, 9));
        assert!(logical_is_nepotism_at_step(lrec, 20));
        assert!(!logical_is_nepotism_at_step(lrec, 31));
        assert!(!logical_is_nepotism_at_step(lrec, 32));
        // LiveOld (seq=0) first-ever shade is RootScan at t=12: must NOT appear before t=12, MUST appear at t>=12!
        let live_lid = (1..=bank_logical_count(b))
            .find(|&l| bank_read_logical(b, l).alloc_seq == 0)
            .expect("LiveOld seq 0");
        let live_rec = bank_read_logical(b, live_lid);
        assert!(logical_shade_at_step(live_rec, 11).is_none());
        assert!(logical_shade_at_step(live_rec, 12).is_some());
    });
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_f4c)), 1);

    // 4. Exact 100-step ledger accounting reconciliation including frame zero!
    let mut t5_tape = tricolor_core::presets::build_preset(PresetId::SafepointTtspPolled).tape;
    t5_tape.actor_slots.clear();
    t5_tape.fiber_programs[0] = (0..100)
        .map(|_| LegalMutatorOp::ComputeStep { fiber: 0 })
        .collect();
    let pol = CollectorPolicy {
        barrier: HeapBarrierKind::Go18HybridConditional,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let s0 = SimSession::from_tape_with_budget(t5_tape, pol, true, DEFAULT_HISTORY_BYTE_BUDGET)
        .expect("empty 100-op tape");
    let raw0 = s0.export_replay_json();
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(spans, raw0.as_bytes(), true, false)),
        1
    );
    let sid100 = json_session_id(&h.last_json());
    let b100 = h.run(|eng, spans| eng.telemetry(spans).primary_bank as usize);
    // Frame 0 exact accounting:
    let bytes_f0 = h.run(|_eng, spans| bank_logical_bytes_used(spans.banks[b100]));
    assert_eq!(
        bytes_f0,
        (FRAME_BYTES as u64)
            + 2 * (BANK_PHYS_STRIDE as u64)
            + 2 * (BANK_LOGICAL_STRIDE as u64)
            + 100 * (PROG_OP_STRIDE as u64)
    );
    for step_k in 1..=100u64 {
        assert_eq!(h.run(|eng, spans| eng.step_mutator(spans, sid100, 0)), 1);
        let used = h.run(|_eng, spans| bank_logical_bytes_used(spans.banks[b100]));
        assert_eq!(
            used,
            bytes_f0 + step_k * (FRAME_BYTES as u64 + 2),
            "exact ledger delta mismatch at step {step_k}"
        );
    }
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid100)), 1);
}

#[test]
fn reduced_128_unit_refusal_sparse_seq_stale_refs_and_4_bank_coexistence() {
    let mut h = TestHarness::new();

    // 1. Exact 128-unit reduced-budget control:
    // Frame size = 1,664 B -> define 1 unit = 1,664 B (plus small fixed metadata).
    // Build a 63-step (64-frame) primary, 23-step (24-frame) comparison, then stage a 39-step (40-frame) fits
    // and a 40-step (41-frame) refuses with `HistoryByteBudgetExceeded` WITHOUT mutating primary or comparison!
    let make_compute_json = |steps: usize| -> String {
        let mut tape = tricolor_core::presets::build_preset(PresetId::SafepointTtspPolled).tape;
        tape.fiber_programs[0] = (0..steps)
            .map(|_| LegalMutatorOp::ComputeStep { fiber: 0 })
            .collect();
        tape.actor_slots = (0..steps)
            .map(|_| ActorSlot::Mutator { fiber: 0 })
            .collect();
        let pol = CollectorPolicy {
            barrier: HeapBarrierKind::Go18HybridConditional,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: false,
            alloc_color_during_mark: AllocMarkColor::Black,
        };
        SimSession::from_tape_with_budget(tape, pol, true, DEFAULT_HISTORY_BYTE_BUDGET)
            .unwrap()
            .export_replay_json()
    };

    let j64 = make_compute_json(63); // 64 frames
    let j24 = make_compute_json(23); // 24 frames
    let j40 = make_compute_json(39); // 40 frames
    let j41 = make_compute_json(40); // 41 frames

    // Measure exact bytes for 64 + 24 + 40 = 128 frames (plus their tiny table tails):
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(spans, j64.as_bytes(), true, false)),
        1
    );
    let h_p = json_session_id(&h.last_json());
    let b_p = h.run(|eng, spans| eng.telemetry(spans).primary_bank as usize);
    let bytes_64 = h.run(|_eng, spans| bank_logical_bytes_used(spans.banks[b_p]));
    let orig_p_digest = h.run(|_eng, spans| bank_read_frame(spans.banks[b_p], 63).unwrap().digest);

    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(spans, j24.as_bytes(), true, true)),
        1
    );
    let h_c = json_session_id(&h.last_json());
    let b_c = h.run(|eng, spans| eng.telemetry(spans).compare_bank as usize);
    let bytes_24 = h.run(|_eng, spans| bank_logical_bytes_used(spans.banks[b_c]));
    let orig_c_digest = h.run(|_eng, spans| bank_read_frame(spans.banks[b_c], 23).unwrap().digest);

    // Exact 40-frame staged size = 40*1664 + 2*32 + 2*32 + 39*16 + 39*2 = 67,390 B
    let bytes_40: u64 = 40 * (FRAME_BYTES as u64) + 128 + 39 * 16 + 39 * 2;
    let exact_128_unit_budget = bytes_64 + bytes_24 + bytes_40;
    h.engine
        .set_history_byte_budget_for_test(exact_128_unit_budget);

    // Staged 40-frame replacement FITS (64 + 24 + 40 = 128 units exact!)
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 101)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(spans, j40.as_bytes(), true, false)),
        1
    );
    let tel_fit = h.run(|eng, spans| eng.telemetry(spans));
    assert!(
        tel_fit.primary_bank >= 0 && tel_fit.compare_bank >= 0 && tel_fit.pending_primary_bank >= 0
    );
    assert_eq!(h.run(|eng, spans| eng.tx_abort(spans, 101)), 1);

    // Staged 41-frame replacement REFUSES (64 + 24 + 41 = 129 > 128 units) WITHOUT changing old pair!
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 102)), 1);
    let rc_refuse = h.run(|eng, spans| eng.load_replay_json(spans, j41.as_bytes(), true, false));
    assert_eq!(rc_refuse, 0);
    let err_v = h.last_json();
    assert_eq!(
        err_v
            .as_object()
            .unwrap()
            .get("error_kind")
            .unwrap()
            .as_str()
            .unwrap(),
        "HistoryByteBudgetExceeded"
    );
    assert_eq!(h.run(|eng, spans| eng.tx_abort(spans, 102)), 1);

    // Old primary & comparison banks are 100% unchanged!
    assert_eq!(
        h.run(|_eng, spans| bank_read_frame(spans.banks[b_p], 63).unwrap().digest),
        orig_p_digest
    );
    assert_eq!(
        h.run(|_eng, spans| bank_read_frame(spans.banks[b_c], 23).unwrap().digest),
        orig_c_digest
    );
    h.engine
        .set_history_byte_budget_for_test(DEFAULT_HISTORY_BYTE_BUDGET);
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, h_c)), 1);
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, h_p)), 1);

    // 2. Sparse u32 alloc_seq (`1_000_000_000`), high epoch (`500_000_000`), initially stale
    // never-occupied reference, and TC-CP2 binary 32-byte digest recovery!
    let sparse_json = r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":4,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":500000000,"alloc_seq":1000000000,"label_id":0,"fields":[{"slot":3,"epoch":777},null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":500000000}}],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"ComputeStep","fiber":0}]],"actor_slots":["M0"]}"#;
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(spans, sparse_json.as_bytes(), true, false)),
        1
    );
    let sid_sp = json_session_id(&h.last_json());
    // Scrub to t=0: verify initial never-occupied ref (3, 777) is invalid, NOT swept!
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_sp, 0)), 1);
    let sp0 = h.last_json();
    let sp0_why = json_data(&sp0).get("why_line").unwrap().as_str().unwrap();
    assert!(
        sp0_why.contains("invalid reference") && sp0_why.contains("never-occupied"),
        "expected invalid never-occupied wording, got: {sp0_why}"
    );
    assert!(!sp0_why.to_lowercase().contains("swept"));

    // Scrub to t=1 (`ComputeStep`): target (3, 777) was ALREADY invalid at frame 0, so it MUST
    // be presented as a persistent invalid reference with NO level-2 new SAFETY FAULT badge or
    // assertive alert, while leaving the classifier's first_fault_step == 1 untouched!
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_sp, 1)), 1);
    let sp1 = h.last_json();
    let sp1_data = json_data(&sp1);
    let sp1_proj = sp1_data.get("projection").unwrap().as_object().unwrap();
    assert_eq!(
        sp1_proj.get("headline_level").unwrap().as_i64().unwrap(),
        FactLevel::OperationDetail.as_u8() as i64
    );
    assert_eq!(sp1_proj.get("fault_badge").unwrap(), &JsonValue::Null);
    assert_eq!(sp1_proj.get("assertive_alert").unwrap(), &JsonValue::Null);
    let sp1_why = sp1_data.get("why_line").unwrap().as_str().unwrap();
    assert!(
        sp1_why.contains("persistent invalid reference") && sp1_why.contains("(3, ep 777)"),
        "t=1 persistent invalid ref wording mismatch: {sp1_why}"
    );
    assert!(!sp1_why.contains("verified safe"));
    let sp1_facts = sp1_proj.get("facts").unwrap().as_array().unwrap();
    for f in sp1_facts {
        let sum = f
            .as_object()
            .unwrap()
            .get("summary")
            .unwrap()
            .as_str()
            .unwrap();
        assert!(!sum.contains("SAFETY FAULT"), "unexpected level-2: {sum}");
        assert!(!sum.contains("verified safe"), "contradiction: {sum}");
        assert!(
            !sum.contains("0 safety faults"),
            "contradiction in t=1 facts: {sum}"
        );
    }
    assert!(!sp1_data
        .get("invariants")
        .unwrap()
        .as_object()
        .unwrap()
        .get("oracle_safe")
        .unwrap()
        .as_bool()
        .unwrap());
    // Classifier still records first_fault_step == 1 (exact baseline parity!)
    let sp_tel = h.run(|eng, spans| eng.telemetry(spans));
    let sp_bank = sp_tel.primary_bank as usize;
    let sp_f1_new = h.run(|_eng, spans| {
        bank_read_frame(spans.banks[sp_bank], 1)
            .unwrap()
            .newly_classified_count
    });
    assert_eq!(sp_f1_new, 1, "classifier step must remain unaltered at t=1");

    // Export TC-CP2 binary side record (`286,752 B`), corrupt 1 digest byte -> verify restore FAILS CLOSED!
    assert_eq!(h.run(|eng, spans| eng.cp2_export_side(spans, sid_sp)), 1);
    let cp2_good = h.last_bytes();
    assert_eq!(cp2_good.len(), CP2_SIDE_BYTES);
    let mut cp2_bad = cp2_good.clone();
    let dig_off = CP2_SIDE_INIT_BYTES + CP2_SIDE_PROGS_BYTES + CP2_SIDE_ACTORS_BYTES;
    cp2_bad[dig_off] ^= 0xFF;
    assert_eq!(
        h.run(|eng, spans| eng.cp2_restore_side(spans, &cp2_bad, true)),
        0
    );
    assert_eq!(
        h.last_json()
            .as_object()
            .unwrap()
            .get("error_kind")
            .unwrap()
            .as_str()
            .unwrap(),
        "InvalidReplaySchema"
    );

    // Good TC-CP2 restores with identical sparse seq, epoch, and digests!
    assert_eq!(
        h.run(|eng, spans| eng.cp2_restore_side(spans, &cp2_good, true)),
        1
    );
    let sid_sp2 = json_session_id(&h.last_json());
    assert_eq!(h.export_full_json(sid_sp2), h.export_full_json(sid_sp));
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_sp2)), 1);
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_sp)), 1);
}

#[test]
fn combined_maximum_64_slots_4096_steps_4_bank_coexistence_and_cp2_restore() {
    let mut h = TestHarness::new();

    // Build two independently valid combined-maximum timelines:
    // 64 occupied chain-reachable slots, 4,096 steps (4,097 frames), 2 fibers, max 4,096-op dormant programs!
    let (pol_a, tape_a) = make_max_64_slot_4096_step_tape(false, 0);
    let (pol_b, tape_b) = make_max_64_slot_4096_step_tape(false, 1);
    let (pol_gen, tape_gen) = make_max_64_slot_4096_step_tape(true, 0);

    // NOTE (proof of NO internal round-trip dependence on 256 KiB public JSON cap!):
    // Two 4,096-entry fiber programs serialize to ~400+ KiB JSON, exceeding the 256 KiB public import cap,
    // yet TC-CP2 binary checkpoint (286,752 B per side) + streaming chunked export handle them effortlessly!
    let encode_cp2_from_tape = |pol: CollectorPolicy, tape: &ScheduleTape| -> Vec<u8> {
        let mut h_tmp = TestHarness::new();
        // Populate bank 0 directly via bank_init_header + tape write + simulate, then export TC-CP2!
        let cp2 = h_tmp.run(|eng, spans| {
            let b = &mut spans.banks[0];
            tricolor_core::fixed::bank::bank_init_header(
                b,
                BankRole::Primary,
                1,
                1,
                None,
                pol,
                tape.total_slots,
                tape.active_fibers,
                true,
            )
            .unwrap();
            let mut init = tricolor_core::fixed::bank::InitialTapeHeader {
                total_slots: tape.total_slots,
                active_fibers: tape.active_fibers,
                policy: pol,
                generational: tape.generational,
                initial_slot_count: tape.initial_slots.len() as u16,
                initial_globals: tape.initial_globals,
                initial_fiber_regs: tape.initial_fiber_regs,
                ..Default::default()
            };
            for (i, sp) in tape.initial_slots.iter().enumerate() {
                init.initial_slots[i] = *sp;
            }
            for (i, op) in tape.fiber_programs[0].iter().enumerate() {
                tricolor_core::fixed::bank::encode_mutator_op_16(
                    b,
                    BANK_OFF_PROG0 + i * PROG_OP_STRIDE,
                    *op,
                )
                .unwrap();
            }
            for (i, op) in tape.fiber_programs[1].iter().enumerate() {
                tricolor_core::fixed::bank::encode_mutator_op_16(
                    b,
                    BANK_OFF_PROG1 + i * PROG_OP_STRIDE,
                    *op,
                )
                .unwrap();
            }
            for (i, act) in tape.actor_slots.iter().enumerate() {
                tricolor_core::fixed::bank::encode_actor_2(b, BANK_OFF_ACTORS + i * 2, *act)
                    .unwrap();
            }
            write_u16(
                b,
                tricolor_core::fixed::bank::BHDR_OFF_PROG0_LEN,
                tape.fiber_programs[0].len() as u16,
            )
            .unwrap();
            write_u16(
                b,
                tricolor_core::fixed::bank::BHDR_OFF_PROG1_LEN,
                tape.fiber_programs[1].len() as u16,
            )
            .unwrap();
            write_u16(
                b,
                tricolor_core::fixed::bank::BHDR_OFF_UNLOCKED0,
                tape.fiber_programs[0].len() as u16,
            )
            .unwrap();
            write_u16(
                b,
                tricolor_core::fixed::bank::BHDR_OFF_UNLOCKED1,
                tape.fiber_programs[1].len() as u16,
            )
            .unwrap();
            write_u16(
                b,
                tricolor_core::fixed::bank::BHDR_OFF_ACTOR_LEN,
                tape.actor_slots.len() as u16,
            )
            .unwrap();
            tricolor_core::fixed::bank::encode_initial_state_16k(
                &mut b[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
                &init,
                tape.fiber_programs[0].len() as u32,
                tape.fiber_programs[1].len() as u32,
                tape.actor_slots.len() as u32,
                (tape.actor_slots.len() + 1) as u32,
                PRESET_ID_CUSTOM,
                tape.actor_slots.len() as u32,
                1,
            )
            .unwrap();
            let _ = tricolor_core::fixed::vm_lane::simulate_tape_into_bank(
                b,
                pol,
                spans.work.vm_a,
                spans.work.oracle_mon,
                &mut eng.high_water,
                DEFAULT_HISTORY_BYTE_BUDGET,
                false,
            )
            .unwrap();
            tricolor_core::fixed::bank::bank_set_valid(b, true).unwrap();
            let mut out = vec![0u8; CP2_SIDE_BYTES];
            tricolor_core::fixed::bank::bank_export_cp2_side(b, &mut out).unwrap();
            out
        });
        cp2
    };

    let cp2_a = encode_cp2_from_tape(pol_a, &tape_a);
    let cp2_b = encode_cp2_from_tape(pol_b, &tape_b);
    let cp2_gen = encode_cp2_from_tape(pol_gen, &tape_gen);

    // Step 1: Load 4,097-frame unsound primary A + open 4,097-frame Yuasa comparison simultaneously!
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 1)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.cp2_restore_side(spans, &cp2_a, false)),
        1
    );
    let h_prim_a = json_session_id(&h.last_json());
    let yuasa_json = br#"{"barrier":"YuasaDelete","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"}"#;
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, h_prim_a, yuasa_json)),
        1
    );
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 1)), 1);
    let tel1 = h.run(|eng, spans| eng.telemetry(spans));
    assert_eq!(tel1.bank_frames[tel1.primary_bank as usize], 4097);
    assert_eq!(tel1.bank_frames[tel1.compare_bank as usize], 4097);

    // Step 2: Verify stepping past 4,096 yields ORIGINAL `BoundsExceeded`, NEVER `HistoryByteBudgetExceeded`!
    let rc_past_max = h.run(|eng, spans| eng.step_mutator(spans, tel1.primary_handle, 0));
    assert_eq!(rc_past_max, 0);
    assert_eq!(
        h.last_json()
            .as_object()
            .unwrap()
            .get("error_kind")
            .unwrap()
            .as_str()
            .unwrap(),
        "BoundsExceeded"
    );

    // Step 3: At middle cursor (t=2048), perform policy change that preserves a full 4,096-step legal timeline
    // with comparison OPEN -> ALL 4 BANKS COEXIST simultaneously!
    assert_eq!(
        h.run(|eng, spans| eng.scrub_to(spans, tel1.primary_handle, 2048)),
        1
    );
    let go18_json = br#"{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"}"#;
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 2)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.change_policy(spans, tel1.primary_handle, go18_json)),
        1
    );
    let h_new_p = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, h_new_p, yuasa_json)),
        1
    );
    // PROVE ALL 4 BANKS SIMULTANEOUSLY OCCUPIED BEFORE COMMIT!
    let tel_peak = h.run(|eng, spans| eng.telemetry(spans));
    assert!(tel_peak.primary_bank >= 0);
    assert!(tel_peak.compare_bank >= 0);
    assert!(tel_peak.pending_primary_bank >= 0);
    assert!(tel_peak.pending_compare_bank >= 0);
    let unique_banks: std::collections::BTreeSet<i8> = [
        tel_peak.primary_bank,
        tel_peak.compare_bank,
        tel_peak.pending_primary_bank,
        tel_peak.pending_compare_bank,
    ]
    .into_iter()
    .collect();
    assert_eq!(
        unique_banks.len(),
        4,
        "all 4 banks must coexist simultaneously at peak!"
    );
    for (b, &frames) in tel_peak.bank_frames.iter().enumerate() {
        assert!(frames >= 4000, "bank {b} frames={frames}");
    }
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 2)), 1);

    // Step 4: Reload full 4,097-frame A + compare, then perform early legal edit at t=200 verifying exact prefix & shortened suffix!
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 3)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.cp2_restore_side(spans, &cp2_a, false)),
        1
    );
    let hp3 = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, hp3, yuasa_json)),
        1
    );
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 3)), 1);

    let tel3 = h.run(|eng, spans| eng.telemetry(spans));
    assert_eq!(
        h.run(|eng, spans| eng.scrub_to(spans, tel3.primary_handle, 200)),
        1
    );
    let prefix_200_digest = json_data(&h.last_json())
        .get("state_digest_hex")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 4)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.apply_edit(
            spans,
            tel3.primary_handle,
            br#"{"op":"ComputeStep","fiber":0}"#
        )),
        1
    );
    let hp4 = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, hp4, yuasa_json)),
        1
    );
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 4)), 1);

    let tel4 = h.run(|eng, spans| eng.telemetry(spans));
    assert_eq!(tel4.bank_frames[tel4.primary_bank as usize], 202); // 0..=201
    assert_eq!(
        h.run(|eng, spans| eng.scrub_to(spans, tel4.primary_handle, 200)),
        1
    );
    assert_eq!(
        json_data(&h.last_json())
            .get("state_digest_hex")
            .unwrap()
            .as_str()
            .unwrap(),
        prefix_200_digest
    );

    // Step 5: Reload full A, replace with independently valid full-size B (4,097 frames) + compare,
    // export via chunked streaming (>256 KiB valid edited export!), checkpoint & restore BOTH sides!
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 5)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.cp2_restore_side(spans, &cp2_a, false)),
        1
    );
    let hp5 = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, hp5, yuasa_json)),
        1
    );
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 5)), 1);

    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 6)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.cp2_restore_side(spans, &cp2_b, false)),
        1
    );
    let hp6 = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, hp6, yuasa_json)),
        1
    );
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 6)), 1);

    let tel6 = h.run(|eng, spans| eng.telemetry(spans));
    let exported_b = h.export_full_json(tel6.primary_handle);
    assert!(
        exported_b.len() > 262_144,
        "full 4096-op dual-program export exceeds 256 KiB and streams cleanly: {} B",
        exported_b.len()
    );

    // Checkpoint both sides & restore into a brand-new engine generation!
    assert_eq!(
        h.run(|eng, spans| eng.cp2_export_side(spans, tel6.primary_handle)),
        1
    );
    let saved_p = h.last_bytes();
    assert_eq!(
        h.run(|eng, spans| eng.cp2_export_side(spans, tel6.compare_handle)),
        1
    );
    let saved_c = h.last_bytes();

    let mut h_fresh = TestHarness::new();
    h_fresh.engine.set_generation(2);
    assert_eq!(h_fresh.run(|eng, spans| eng.tx_begin(spans, 1)), 1);
    assert_eq!(
        h_fresh.run(|eng, spans| eng.cp2_restore_side(spans, &saved_p, false)),
        1
    );
    assert_eq!(
        h_fresh.run(|eng, spans| eng.cp2_restore_side(spans, &saved_c, true)),
        1
    );
    assert_eq!(h_fresh.run(|eng, spans| eng.tx_commit(spans, 1)), 1);
    let tel_f = h_fresh.run(|eng, spans| eng.telemetry(spans));
    assert_eq!(h_fresh.export_full_json(tel_f.primary_handle), exported_b);

    // Step 6: Generational 64-slot 4,097-frame maximum + comparison closed!
    assert_eq!(h_fresh.run(|eng, spans| eng.tx_begin(spans, 2)), 1);
    assert_eq!(
        h_fresh.run(|eng, spans| eng.cp2_restore_side(spans, &cp2_gen, false)),
        1
    );
    assert_eq!(h_fresh.engine.tx_mark_drop_compare(2), 1);
    assert_eq!(h_fresh.run(|eng, spans| eng.tx_commit(spans, 2)), 1);
    let tel_g = h_fresh.run(|eng, spans| eng.telemetry(spans));
    assert_eq!(tel_g.bank_frames[tel_g.primary_bank as usize], 4097);
    assert_eq!(tel_g.compare_bank, -1);

    // Verify ALL runtime-measured high-water marks are > 0, strictly within W & I ledger
    // ceilings, AND genuinely scale with workload (4097-frame combined-max peaks > small preset peaks)!
    let mut h_small = TestHarness::new();
    assert_eq!(h_small.run(|eng, spans| eng.tx_begin(spans, 1)), 1);
    assert_eq!(
        h_small.run(|eng, spans| eng.load_preset(spans, b"lost-object-uaf", b"", true, false)),
        1
    );
    assert_eq!(h_small.run(|eng, spans| eng.tx_commit(spans, 1)), 1);
    let tel_small = h_small.run(|eng, spans| eng.telemetry(spans));

    println!(
        "MEASURED_HIGH_WATER_SMALL: decode={} vm_a={} vm_b={} oracle_mon={} align_cmp={} views_export={} recovery={} tx_ctrl={} ingress={} resp={} stream={} error={}",
        tel_small.high_water.decode_peak,
        tel_small.high_water.vm_a_peak,
        tel_small.high_water.vm_b_peak,
        tel_small.high_water.oracle_mon_peak,
        tel_small.high_water.align_cmp_peak,
        tel_small.high_water.views_export_peak,
        tel_small.high_water.recovery_peak,
        tel_small.high_water.tx_ctrl_peak,
        tel_small.high_water.ingress_peak,
        tel_small.high_water.resp_peak,
        tel_small.high_water.stream_peak,
        tel_small.high_water.error_peak,
    );
    println!(
        "MEASURED_HIGH_WATER_MAX_64x4097: decode={} vm_a={} vm_b={} oracle_mon={} align_cmp={} views_export={} recovery={} tx_ctrl={} ingress={} resp={} stream={} error={}",
        tel_peak.high_water.decode_peak,
        tel_peak.high_water.vm_a_peak,
        tel_peak.high_water.vm_b_peak,
        tel_peak.high_water.oracle_mon_peak,
        tel_peak.high_water.align_cmp_peak,
        tel_peak.high_water.views_export_peak,
        tel_peak.high_water.recovery_peak,
        tel_peak.high_water.tx_ctrl_peak,
        tel_peak.high_water.ingress_peak,
        tel_peak.high_water.resp_peak,
        tel_peak.high_water.stream_peak,
        tel_peak.high_water.error_peak,
    );

    assert!(tel_peak.high_water.decode_peak > 0);
    assert!(tel_peak.high_water.vm_a_peak > 0);
    assert!(tel_peak.high_water.vm_b_peak > 0);
    assert!(tel_peak.high_water.oracle_mon_peak > 0);
    assert!(tel_peak.high_water.align_cmp_peak > 0);
    assert!(tel_peak.high_water.views_export_peak > 0);
    assert!(tel_peak.high_water.recovery_peak > 0);
    assert!(tel_peak.high_water.tx_ctrl_peak > 0);
    assert!(tel_peak.high_water.resp_peak > 0);

    assert!(
        tel_peak.high_water.vm_a_peak > tel_small.high_water.vm_a_peak,
        "vm_a_peak must scale with workload: max={} vs small={}",
        tel_peak.high_water.vm_a_peak,
        tel_small.high_water.vm_a_peak
    );
    assert!(
        tel_peak.high_water.vm_b_peak > tel_small.high_water.vm_b_peak,
        "vm_b_peak must scale with workload: max={} vs small={}",
        tel_peak.high_water.vm_b_peak,
        tel_small.high_water.vm_b_peak
    );
    assert!(
        tel_peak.high_water.oracle_mon_peak > tel_small.high_water.oracle_mon_peak,
        "oracle_mon_peak must scale with workload: max={} vs small={}",
        tel_peak.high_water.oracle_mon_peak,
        tel_small.high_water.oracle_mon_peak
    );
    assert!(
        tel_peak.high_water.align_cmp_peak > tel_small.high_water.align_cmp_peak,
        "align_cmp_peak must scale with workload: max={} vs small={}",
        tel_peak.high_water.align_cmp_peak,
        tel_small.high_water.align_cmp_peak
    );
    assert!(
        tel_peak.high_water.tx_ctrl_peak > tel_small.high_water.tx_ctrl_peak,
        "tx_ctrl_peak must reflect actual journaled entries: 4-bank={} vs 1-bank={}",
        tel_peak.high_water.tx_ctrl_peak,
        tel_small.high_water.tx_ctrl_peak
    );

    assert!((tel_peak.high_water.decode_peak as usize) <= W_DECODE_BYTES);
    assert!((tel_peak.high_water.vm_a_peak as usize) <= W_VM_LANE_BYTES);
    assert!((tel_peak.high_water.vm_b_peak as usize) <= W_VM_LANE_BYTES);
    assert!((tel_peak.high_water.oracle_mon_peak as usize) <= W_ORACLE_MON_BYTES);
    assert!((tel_peak.high_water.align_cmp_peak as usize) <= W_ALIGN_CMP_BYTES);
    assert!((tel_peak.high_water.views_export_peak as usize) <= W_VIEWS_EXPORT_BYTES);
    assert!((tel_peak.high_water.recovery_peak as usize) <= W_RECOVERY_BYTES);
    assert!((tel_peak.high_water.tx_ctrl_peak as usize) <= W_TX_CTRL_BYTES);
    assert!((tel_peak.high_water.resp_peak as usize) <= I_RESP_BYTES);
    assert!((tel_peak.high_water.error_peak as usize) <= I_ERROR_BYTES);
}

#[test]
fn unified_projection_every_surface_and_positive_assertions() {
    let mut h = TestHarness::new();

    // Nursery collection (1): F4a card OFF at t=9/9 — nursery collection, 0 promoted, 0 old scanned, live slot 0 reclaimed;
    // NEVER calls it a sweep or predicts a future read!
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"nursery-card-drop-sole-ref", b"", true, false)),
        1
    );
    let f4a_off = h.last_json();
    let sid_f4a = json_session_id(&f4a_off);
    let d_off = json_data(&f4a_off);
    let why_off = d_off.get("why_line").unwrap().as_str().unwrap();
    let proj_off = d_off.get("projection").unwrap().as_object().unwrap();
    let badge_off = proj_off.get("fault_badge").unwrap().as_str().unwrap();
    let assert_off = proj_off.get("assertive_alert").unwrap().as_str().unwrap();
    let slot0_off = d_off.get("slots").unwrap().as_array().unwrap()[0]
        .as_object()
        .unwrap();
    assert!(
        why_off.contains("nursery collection"),
        "F4a off why: {why_off}"
    );
    assert!(
        why_off.contains("promoted 0"),
        "F4a off promoted 0: {why_off}"
    );
    assert!(
        why_off.contains("scanned 0 old slot"),
        "F4a off 0 old scanned: {why_off}"
    );
    assert!(
        why_off.contains("slot (0, ep 1)"),
        "F4a off slot 0: {why_off}"
    );
    assert!(
        !why_off.to_lowercase().contains("sweep"),
        "F4a off must not say sweep: {why_off}"
    );
    assert!(
        !why_off.to_lowercase().contains("fails later"),
        "F4a off must not predict read: {why_off}"
    );
    assert!(badge_off.contains("nursery collection") && !badge_off.contains("SweptLiveObject"));
    assert_eq!(assert_off, badge_off);
    assert_eq!(
        slot0_off.get("fault_kind").unwrap().as_str().unwrap(),
        "NURSERY_RECLAIMED_LIVE"
    );
    assert_eq!(
        slot0_off.get("fault_label").unwrap().as_str().unwrap(),
        "live object reclaimed by nursery collection"
    );
    // Assert FULL `projection.facts` list on F4a card OFF t=9 (zero contradiction strings, no "with forwarding"!)
    let assert_full_facts_no_contradictions =
        |data: &std::collections::BTreeMap<String, JsonValue>,
         label: &str,
         forbid_forwarding: bool| {
            let facts = data
                .get("projection")
                .unwrap()
                .as_object()
                .unwrap()
                .get("facts")
                .unwrap()
                .as_array()
                .unwrap();
            assert!(
                !facts.is_empty(),
                "{label}: projection.facts must be non-empty"
            );
            for f in facts {
                let sum = f
                    .as_object()
                    .unwrap()
                    .get("summary")
                    .unwrap()
                    .as_str()
                    .unwrap();
                assert!(
                    !sum.contains("0 safety faults observed"),
                    "{label}: contradictory '0 safety faults observed' in fact: {sum}"
                );
                assert!(
                    !sum.contains("0 safety or precision faults"),
                    "{label}: contradictory '0 safety or precision faults' in fact: {sum}"
                );
                assert!(
                    !sum.contains("verified safe"),
                    "{label}: contradictory 'verified safe' in fact: {sum}"
                );
                if forbid_forwarding {
                    assert!(
                        !sum.contains("with forwarding"),
                        "{label}: false 'with forwarding' when promoted==0: {sum}"
                    );
                }
            }
        };

    assert_full_facts_no_contradictions(d_off, "F4a card OFF t=9", true);
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_f4a)), 1);

    // Nursery collection (2): F4a card ON at t=9/9 — promotion and forwarding, 4 old slots scanned, zero invented fault!
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"nursery-card-table", b"", true, false)),
        1
    );
    let f4a_on = h.last_json();
    let sid_f4a_on = json_session_id(&f4a_on);
    let d_on = json_data(&f4a_on);
    let why_on = d_on.get("why_line").unwrap().as_str().unwrap();
    let inv_on = d_on.get("invariants").unwrap().as_object().unwrap();
    assert!(
        why_on.contains("promoted 1")
            && why_on.contains("forwarding")
            && why_on.contains("4 dirty-card OldGen slot")
    );
    assert!(!inv_on.get("has_fault").unwrap().as_bool().unwrap());
    assert_eq!(inv_on.get("assertive_alert").unwrap(), &JsonValue::Null);
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_f4a_on)), 1);

    // F1 t=10 (heap link cleared), t=18 (SweepSlot live swept, no failed access yet), t=21 (checked read failed)
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"lost-object-uaf", b"", true, false)),
        1
    );
    let f1_10 = h.last_json();
    let sid_f1 = json_session_id(&f1_10);
    let why_10 = json_data(&f1_10).get("why_line").unwrap().as_str().unwrap();
    assert!(why_10.contains("clearing heap link B.f0") && why_10.contains("last Gray path"));

    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_f1, 18)), 1);
    let f1_18 = h.last_json();
    let d_18 = json_data(&f1_18);
    let why_18 = d_18.get("why_line").unwrap().as_str().unwrap();
    assert!(
        why_18.contains("Live object swept")
            && why_18.contains("SweepSlot(2)")
            && why_18.contains("no failed mutator access observed yet")
    );
    assert!(!why_18.contains("fails later"));
    let s2_18 = d_18.get("slots").unwrap().as_array().unwrap()[2]
        .as_object()
        .unwrap();
    assert_eq!(
        s2_18.get("fault_kind").unwrap().as_str().unwrap(),
        "SWEPT_LIVE_TARGET"
    );
    assert_eq!(
        s2_18.get("fault_label").unwrap().as_str().unwrap(),
        "live object swept"
    );
    assert_full_facts_no_contradictions(d_18, "F1 t=18", false);

    // F1 t=19 cycle summary MUST reflect recorded cycle safety fault + persistent invalid ref,
    // NEVER claiming "0 safety or precision faults"!
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_f1, 19)), 1);
    let f1_19 = h.last_json();
    let d_19 = json_data(&f1_19);
    let why_19 = d_19.get("why_line").unwrap().as_str().unwrap();
    assert!(
        why_19.contains("Major cycle 1 complete")
            && why_19.contains("1 safety fault")
            && why_19.contains("1 persistent invalid reference"),
        "F1 t=19 cycle summary must report safety fault & persistent bad ref: {why_19}"
    );
    assert_full_facts_no_contradictions(d_19, "F1 t=19", false);
    let facts_19 = d_19
        .get("projection")
        .unwrap()
        .as_object()
        .unwrap()
        .get("facts")
        .unwrap()
        .as_array()
        .unwrap();
    assert!(
        facts_19.iter().any(|f| f
            .as_object()
            .unwrap()
            .get("kind")
            .unwrap()
            .as_str()
            .unwrap()
            == "CycleSummary")
            && facts_19.iter().any(|f| f
                .as_object()
                .unwrap()
                .get("kind")
                .unwrap()
                .as_str()
                .unwrap()
                == "OperationDetail"),
        "F1 t=19 must retain both CycleSummary and persistent OperationDetail facts"
    );

    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_f1, 21)), 1);
    let f1_21 = h.last_json();
    let d_21 = json_data(&f1_21);
    let why_21 = d_21.get("why_line").unwrap().as_str().unwrap();
    assert!(
        why_21.contains("Observed checked read failed")
            && why_21.contains("LoadField")
            && why_21.contains("UseAfterFree")
    );
    let s2_21 = d_21.get("slots").unwrap().as_array().unwrap()[2]
        .as_object()
        .unwrap();
    assert_eq!(
        s2_21.get("fault_kind").unwrap().as_str().unwrap(),
        "UAF_READ_FAULT"
    );
    assert_eq!(
        s2_21.get("fault_label").unwrap().as_str().unwrap(),
        "UAF read failed"
    );
    // Coexisting secondary fact for persistent invalid ref!
    let facts_21 = d_21
        .get("projection")
        .unwrap()
        .as_object()
        .unwrap()
        .get("facts")
        .unwrap()
        .as_array()
        .unwrap();
    assert!(facts_21.iter().any(|f| f
        .as_object()
        .unwrap()
        .get("kind")
        .unwrap()
        .as_str()
        .unwrap()
        == "VmUseAfterFreeRead"));
    assert!(facts_21.iter().any(|f| f
        .as_object()
        .unwrap()
        .get("kind")
        .unwrap()
        .as_str()
        .unwrap()
        == "PersistentInvalidReference"));
    assert_full_facts_no_contradictions(d_21, "F1 t=21", false);

    // Compare failed read (t=21) with a capability-legal stale `StoreField` edit after F1 t=20!
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_f1, 20)), 1);
    let stale_store = br#"{"op":"StoreField","fiber":0,"obj_reg":2,"field_idx":0,"val_reg":null}"#;
    assert_eq!(
        h.run(|eng, spans| eng.apply_edit(spans, sid_f1, stale_store)),
        1
    );
    let f1_write = h.last_json();
    let d_w = json_data(&f1_write);
    let why_w = d_w.get("why_line").unwrap().as_str().unwrap();
    assert!(
        why_w.contains("Observed checked write failed")
            && why_w.contains("StoreField")
            && why_w.contains("UseAfterFree")
    );
    assert!(!why_w.contains("checked read"));
    let s2_w = d_w.get("slots").unwrap().as_array().unwrap()[2]
        .as_object()
        .unwrap();
    assert_eq!(
        s2_w.get("fault_kind").unwrap().as_str().unwrap(),
        "UAF_WRITE_FAULT"
    );
    assert_eq!(
        s2_w.get("fault_label").unwrap().as_str().unwrap(),
        "UAF write failed"
    );
    assert_full_facts_no_contradictions(d_w, "F1 stale StoreField write", false);
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_f1)), 1);

    // F3b t=8 — root protection lost, NOT a heap link clear!
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"stack-hide-drop-dijkstra", b"", true, false)),
        1
    );
    let sid_f3b = json_session_id(&h.last_json());
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_f3b, 8)), 1);
    let why_f3b8 = json_data(&h.last_json())
        .get("why_line")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert!(why_f3b8.contains("root protection was lost") && why_f3b8.contains("M1.r0"));
    assert!(!why_f3b8.contains("heap link"));
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_f3b)), 1);

    // F5 t=18 starvation warning — positive assertion + NO assertive chatter!
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"safepoint-ttsp-loop", b"", true, false)),
        1
    );
    let sid_f5 = json_session_id(&h.last_json());
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_f5, 18)), 1);
    let d_f5 = h.last_json();
    let f5_data = json_data(&d_f5);
    assert!(f5_data
        .get("why_line")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("Safepoint starvation warning"));
    assert_eq!(
        f5_data
            .get("invariants")
            .unwrap()
            .as_object()
            .unwrap()
            .get("assertive_alert")
            .unwrap(),
        &JsonValue::Null
    );
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_f5)), 1);

    // Precision fault precedence over starvation/card/weak/strong/cycle summary & NO assertive chatter!
    let pf_arr = [PrecisionFault::OverRetainedGarbage {
        target: ObjRef { slot: 1, epoch: 1 },
        alloc_seq: 1,
        cycle: 1,
    }];
    let p_proj = project_step(&StepProjectionInput {
        step_index: 10,
        policy: CollectorPolicy {
            barrier: HeapBarrierKind::Go18HybridConditional,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: false,
            alloc_color_during_mark: AllocMarkColor::Black,
        },
        executed_op: ExecutedOp::Collector(CollectorOp::SweepSlot { slot: 1 }),
        phase: CollectorPhase::Idle,
        fiber_fault: None,
        newly_classified: &[],
        persistent_bad_ref_count: 0,
        first_persistent_bad_target: None,
        precision_faults: &pf_arr,
        warning: Some(CollectorWarning::SafepointStarvation {
            fiber: 0,
            wait_ops: 20,
        }),
        card_coverage: CardCoverageStatus::Breach,
        missing_dirty_cards: &[0],
        strong_status: StrongStatus::NotApplicable,
        weak_status: WeakStatus::NotApplicable,
        weak_cause: None,
        cycle_end: Some(CycleEndProjection {
            cycle: 1,
            retained_count: 2,
            floating_count: 1,
            safety_fault_count: 0,
            precision_fault_count: 1,
        }),
    });
    assert_eq!(p_proj.headline_level, FactLevel::PrecisionFault);
    assert!(p_proj.has_fault_badge);
    assert!(
        !p_proj.has_assertive_alert,
        "precision fault must not fire assertive chatter"
    );
    for f in &p_proj.facts[..p_proj.fact_count] {
        let sum = f.summary.as_str();
        assert!(
            !sum.contains("0 safety or precision faults"),
            "contradiction: {sum}"
        );
        assert!(!sum.contains("verified safe"), "contradiction: {sum}");
    }

    // PopMarkGray with persistent bad ref must NOT claim "verified safe"!
    let pmg_proj = project_step(&StepProjectionInput {
        step_index: 15,
        policy: CollectorPolicy {
            barrier: HeapBarrierKind::None,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: false,
            alloc_color_during_mark: AllocMarkColor::Black,
        },
        executed_op: ExecutedOp::Collector(CollectorOp::PopMarkGray {
            popped: ObjRef { slot: 0, epoch: 1 },
        }),
        phase: CollectorPhase::Marking,
        fiber_fault: None,
        newly_classified: &[],
        persistent_bad_ref_count: 1,
        first_persistent_bad_target: Some((
            ObjRef { slot: 2, epoch: 1 },
            SafetyFaultCause::MajorSweep,
        )),
        precision_faults: &[],
        warning: None,
        card_coverage: CardCoverageStatus::NotApplicable,
        missing_dirty_cards: &[],
        strong_status: StrongStatus::Ok,
        weak_status: WeakStatus::Ok,
        weak_cause: None,
        cycle_end: None,
    });
    for f in &pmg_proj.facts[..pmg_proj.fact_count] {
        assert!(
            !f.summary.as_str().contains("verified safe"),
            "PopMarkGray with fault must not say verified safe: {}",
            f.summary.as_str()
        );
    }

    // Verify full fact/target emission without silent 16-fact or 64-target truncation!
    // 1. Live 64-slot generational trace reclaiming 20 nursery objects simultaneously at a single MinorScavenge!
    {
        let mut init_slots_s = Vec::new();
        let mut init_globals_s = Vec::new();
        // 20 nursery slots (0..20) referenced by 20 OldGen slots (24..44); roots G0..G4 chain all 20 OldGen slots!
        for i in 0..20u16 {
            init_slots_s.push(format!(
                r#"{{"slot":{i},"epoch":1,"alloc_seq":{i},"label_id":{i},"fields":[null,null,null,null]}}"#
            ));
        }
        for i in 0..20u16 {
            let old_s = 24 + i;
            let seq = 20 + i;
            let next_f = if i + 1 < 20 {
                format!(r#"{{"slot":{},"epoch":1}}"#, 24 + i + 1)
            } else {
                "null".to_string()
            };
            init_slots_s.push(format!(
                r#"{{"slot":{old_s},"epoch":1,"alloc_seq":{seq},"label_id":{seq},"fields":[{{"slot":{i},"epoch":1}},{next_f},null,null]}}"#
            ));
        }
        init_globals_s.push(r#"{"index":0,"target":{"slot":24,"epoch":1}}"#.to_string());
        let big_fault_json = format!(
            r#"{{"schema_version":1,"policy":{{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"}},"arena":{{"total_slots":64,"active_fibers":1,"generational":{{"nursery_slots":24,"card_shift":2,"promotion_age":1,"card_barrier_enabled":false}},"initial_slots":[{}],"initial_globals":[{}],"initial_fiber_regs":[]}},"fiber_programs":[[]],"actor_slots":["C:MinorScavenge","C"]}}"#,
            init_slots_s.join(","),
            init_globals_s.join(",")
        );
        assert_eq!(
            h.run(|eng, spans| eng.load_replay_json(spans, big_fault_json.as_bytes(), true, false)),
            1
        );
        let j20 = h.last_json();
        let sid_20 = json_session_id(&j20);
        let d20 = json_data(&j20);
        let facts20 = d20
            .get("projection")
            .unwrap()
            .as_object()
            .unwrap()
            .get("facts")
            .unwrap()
            .as_array()
            .unwrap();
        let l2_cnt = facts20
            .iter()
            .filter(|f| f.as_object().unwrap().get("level").unwrap().as_i64().ok() == Some(2))
            .count();
        assert_eq!(
            l2_cnt, 20,
            "all 20 simultaneous newly classified nursery faults must appear without 16-fact truncation"
        );
        assert_full_facts_no_contradictions(d20, "20-fault MinorScavenge", true);
        assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_20)), 1);
    }
    // 2. Direct >64 simultaneous newly classified targets + >MAX_PROJECTED_FACTS explicit overflow summary!
    {
        let mut many = Vec::new();
        for i in 0..80u16 {
            many.push(ProjectedSafetyFault {
                target: ObjRef {
                    slot: i % 64,
                    epoch: 100 + u32::from(i),
                },
                alloc_seq: None,
                freed_at_step: None,
                bad_edge_src: EdgeSrc::Global((i % 8) as u8),
                cause: SafetyFaultCause::UntrackedInvalid,
                ordinal: i,
            });
        }
        let proj80 = project_step(&StepProjectionInput {
            step_index: 5,
            policy: CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            executed_op: ExecutedOp::Collector(CollectorOp::SweepSlot { slot: 0 }),
            phase: CollectorPhase::Idle,
            fiber_fault: None,
            newly_classified: &many,
            persistent_bad_ref_count: 80,
            first_persistent_bad_target: Some((
                ObjRef {
                    slot: 0,
                    epoch: 100,
                },
                SafetyFaultCause::UntrackedInvalid,
            )),
            precision_faults: &[],
            warning: None,
            card_coverage: CardCoverageStatus::NotApplicable,
            missing_dirty_cards: &[],
            strong_status: StrongStatus::NotApplicable,
            weak_status: WeakStatus::NotApplicable,
            weak_cause: None,
            cycle_end: None,
        });
        assert_eq!(proj80.fact_count, 81, "80 level-2 facts + 1 level-9 fact");
        assert!(proj80.facts[..proj80.fact_count]
            .iter()
            .all(|f| !f.summary.as_str().contains("verified safe")));

        // Synthetic >512 facts MUST emit an explicit `OverflowSummary` ("N more") fact, never silent drop!
        let mut huge = Vec::new();
        for i in 0..(MAX_PROJECTED_FACTS as u16 + 10) {
            huge.push(ProjectedSafetyFault {
                target: ObjRef {
                    slot: i % 64,
                    epoch: 200 + u32::from(i),
                },
                alloc_seq: None,
                freed_at_step: None,
                bad_edge_src: EdgeSrc::Global((i % 8) as u8),
                cause: SafetyFaultCause::UntrackedInvalid,
                ordinal: i,
            });
        }
        let proj_ov = project_step(&StepProjectionInput {
            step_index: 5,
            policy: CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            executed_op: ExecutedOp::Collector(CollectorOp::SweepSlot { slot: 0 }),
            phase: CollectorPhase::Idle,
            fiber_fault: None,
            newly_classified: &huge,
            persistent_bad_ref_count: huge.len() as u16,
            first_persistent_bad_target: None,
            precision_faults: &[],
            warning: None,
            card_coverage: CardCoverageStatus::NotApplicable,
            missing_dirty_cards: &[],
            strong_status: StrongStatus::NotApplicable,
            weak_status: WeakStatus::NotApplicable,
            weak_cause: None,
            cycle_end: None,
        });
        assert_eq!(proj_ov.fact_count, MAX_PROJECTED_FACTS);
        let last = &proj_ov.facts[MAX_PROJECTED_FACTS - 1];
        assert_eq!(last.kind, "OverflowSummary");
        assert!(last
            .summary
            .as_str()
            .contains("more observed fact(s) omitted"));
    }

    // F12 t=8 (unprotected white object held by scanned register M0.r1, no clear & no permanent-loss prediction),
    // marked at t=12 without inventing a fault, and no weak-status claim outside active monitor phases (t=17 Sweep)!
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"mark-term-abort-stw", b"", true, false)),
        1
    );
    let sid_f12 = json_session_id(&h.last_json());
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_f12, 8)), 1);
    let why_f12_8 = json_data(&h.last_json())
        .get("why_line")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        why_f12_8.contains("held by already-scanned register M0.r1"),
        "F12 t=8: {why_f12_8}"
    );
    assert!(!why_f12_8.contains("clearing") && !why_f12_8.contains("never visits"));

    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_f12, 12)), 1);
    let f12_12 = h.last_json();
    let d12 = json_data(&f12_12);
    assert!(d12
        .get("why_line")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("PopMarkGray"));
    assert!(!d12
        .get("invariants")
        .unwrap()
        .as_object()
        .unwrap()
        .get("has_fault")
        .unwrap()
        .as_bool()
        .unwrap());

    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid_f12, 17)), 1);
    let f12_17 = h.last_json();
    let inv17 = json_data(&f12_17)
        .get("invariants")
        .unwrap()
        .as_object()
        .unwrap();
    assert_eq!(
        inv17.get("weak").unwrap().as_str().unwrap(),
        "NotApplicable"
    );
    assert_eq!(
        inv17.get("strong").unwrap().as_str().unwrap(),
        "NotApplicable"
    );
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid_f12)), 1);

    let _ = serialize_json(&JsonValue::Null);
}

#[test]
fn counterfactual_badges_survive_step_along_recorded_future() {
    let mut h = TestHarness::new();
    // Load default preset T1 in UI mode (opens at t=10/21 with >= 2 inline counterfactual Δ badges)
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 1)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"lost-object-uaf", b"", true, false)),
        1
    );
    let init_json = h.last_json();
    let init_badges = json_data(&init_json)
        .get("counterfactual_badges")
        .unwrap()
        .as_array()
        .unwrap()
        .to_vec();
    assert!(
        init_badges.len() >= 2,
        "T1 at t=10 must have >= 2 default counterfactual badges, got {init_badges:?}"
    );
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 1)), 1);
    let h1 = h.run(|eng, spans| eng.telemetry(spans)).primary_handle;

    // Step along recorded future inside a serial transaction (exact shipped store path when pressing `s`!)
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 2)), 1);
    assert_eq!(h.run(|eng, spans| eng.step_scheduled(spans, h1)), 1);
    let step11_json = h.last_json();
    assert_eq!(
        json_data(&step11_json)
            .get("step_index")
            .unwrap()
            .as_i64()
            .unwrap(),
        11
    );
    let step11_badges = json_data(&step11_json)
        .get("counterfactual_badges")
        .unwrap()
        .as_array()
        .unwrap()
        .to_vec();
    assert_eq!(
        step11_badges, init_badges,
        "stepping along recorded future must preserve default counterfactual badges"
    );
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 2)), 1);
    let h2 = h.run(|eng, spans| eng.telemetry(spans)).primary_handle;

    // Scrub back to t=10 and verify inline Δ badges are STILL intact!
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, h2, 10)), 1);
    let back10_json = h.last_json();
    let back10_badges = json_data(&back10_json)
        .get("counterfactual_badges")
        .unwrap()
        .as_array()
        .unwrap()
        .to_vec();
    assert_eq!(
        back10_badges, init_badges,
        "scrubbing back to t=10 after stepping must retain all counterfactual badges"
    );

    // Step via explicit matching actors along recorded future: M0 at t=10->11, then Collector at t=11->12!
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 3)), 1);
    assert_eq!(h.run(|eng, spans| eng.step_mutator(spans, h2, 0)), 1);
    let step_m_json = h.last_json();
    let step_m_badges = json_data(&step_m_json)
        .get("counterfactual_badges")
        .unwrap()
        .as_array()
        .unwrap()
        .to_vec();
    assert_eq!(step_m_badges, init_badges);
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 3)), 1);
    let h3 = h.run(|eng, spans| eng.telemetry(spans)).primary_handle;

    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 4)), 1);
    assert_eq!(h.run(|eng, spans| eng.step_collector(spans, h3)), 1);
    let step_c_json = h.last_json();
    let step_c_badges = json_data(&step_c_json)
        .get("counterfactual_badges")
        .unwrap()
        .as_array()
        .unwrap()
        .to_vec();
    assert_eq!(step_c_badges, init_badges);
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 4)), 1);
}

#[test]
fn fixed_engine_transaction_atomicity_and_bounds() {
    let mut h = TestHarness::new();
    let yuasa_json = br#"{"barrier":"YuasaDelete","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"}"#;
    let dijkstra_json = br#"{"barrier":"DijkstraInsert","root_scan":"AtomicAllStacksStw","rescan":true,"alloc_color_during_mark":"White"}"#;

    // Establish committed Primary + Comparison pair
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 1)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"lost-object-uaf", b"", true, false)),
        1
    );
    let hp0_staged = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, hp0_staged, yuasa_json)),
        1
    );
    assert_eq!(h.run(|eng, spans| eng.tx_commit(spans, 1)), 1);
    let tel0 = h.run(|eng, spans| eng.telemetry(spans));
    let hp0 = tel0.primary_handle;
    let hc0 = tel0.compare_handle;
    let bp0 = tel0.primary_bank;
    let bc0 = tel0.compare_bank;

    // `tx_commit` MUST validate ALL pending banks before mutating ANY published/pending role!
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 2)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(
            spans,
            b"floating-garbage-satb-vs-iu",
            b"",
            true,
            false
        )),
        1
    );
    let hp1_staged = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, hp1_staged, dijkstra_json)),
        1
    );
    let tel_before_commit = h.run(|eng, spans| eng.telemetry(spans));
    let b_pending_c = tel_before_commit.pending_compare_bank as usize;
    let b_pending_p = tel_before_commit.pending_primary_bank as usize;
    // Invalidate pending comparison bank to simulate partial corruption
    h.run(|_eng, spans| bank_set_valid(spans.banks[b_pending_c], false).unwrap());
    assert_eq!(
        h.run(|eng, spans| eng.tx_commit(spans, 2)),
        0,
        "tx_commit must reject invalid pending comparison"
    );
    // Old primary AND old comparison MUST remain 100% live and unmutated, pending primary NOT promoted!
    let tel_after_fail = h.run(|eng, spans| eng.telemetry(spans));
    assert!(tel_after_fail.tx_active);
    assert_eq!(tel_after_fail.primary_bank, bp0);
    assert_eq!(tel_after_fail.primary_handle, hp0);
    assert_eq!(tel_after_fail.compare_bank, bc0);
    assert_eq!(tel_after_fail.compare_handle, hc0);
    assert_eq!(tel_after_fail.pending_primary_bank, b_pending_p as i8);
    assert_eq!(
        h.run(|_eng, spans| bank_role(spans.banks[bp0 as usize])),
        BankRole::Primary
    );
    assert_eq!(
        h.run(|_eng, spans| bank_role(spans.banks[b_pending_p])),
        BankRole::PendingPrimary
    );
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, hp0, 10)), 1);
    assert_eq!(h.run(|eng, spans| eng.tx_abort(spans, 2)), 1);

    // Failed staging into an already-registered pending bank MUST cleanly unregister `pending_*_bank/handle`!
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 3)), 1);
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"lost-object-uaf", b"", true, false)),
        1
    );
    let hp_first = json_session_id(&h.last_json());
    // Now fail a second staging into PendingPrimary (invalid JSON) -> MUST unregister hp_first & free bank!
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(spans, b"{invalid json", true, false)),
        0
    );
    let tel_b52 = h.run(|eng, spans| eng.telemetry(spans));
    assert_eq!(tel_b52.pending_primary_bank, -1);
    assert_eq!(
        h.run(|eng, spans| eng.scrub_to(spans, hp_first, 0)),
        0,
        "failed staging must make dirty scratch handle unaddressable"
    );
    assert_eq!(h.run(|eng, spans| eng.tx_abort(spans, 3)), 1);

    // Staging onto a pending handle (`src == dst`) returns a typed error (NEVER panics!),
    // and staging from a pending comparison resolves role as Comparison (NEVER steals PendingPrimary!).
    assert_eq!(h.run(|eng, spans| eng.tx_begin(spans, 4)), 1);
    // Stage ONLY a pending comparison first (`pending_primary_bank == -1`, `pending_compare_bank >= 0`)!
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, hp0, dijkstra_json)),
        1
    );
    let h_pend_cmp = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.telemetry(spans))
            .pending_primary_bank,
        -1
    );
    // Calling `change_policy`, `step_scheduled`, `apply_edit`, and `open_or_stage_compare`
    // on `h_pend_cmp` must resolve it as Comparison (so `dst == src`), return typed Execution error,
    // NEVER panic, and NEVER allocate `pending_primary_bank`!
    assert_eq!(
        h.run(|eng, spans| eng.change_policy(spans, h_pend_cmp, yuasa_json)),
        0
    );
    assert_eq!(
        h.last_json()
            .as_object()
            .unwrap()
            .get("error_kind")
            .unwrap()
            .as_str()
            .unwrap(),
        "Execution"
    );
    assert_eq!(
        h.run(|eng, spans| eng.telemetry(spans))
            .pending_primary_bank,
        -1,
        "pending comparison must NOT be rebuilt into pending_primary slot"
    );
    assert_eq!(h.run(|eng, spans| eng.step_scheduled(spans, h_pend_cmp)), 0);
    assert_eq!(
        h.run(|eng, spans| eng.apply_edit(spans, h_pend_cmp, br#"{"op":"ComputeStep","fiber":0}"#)),
        0
    );
    assert_eq!(
        h.run(|eng, spans| eng.open_or_stage_compare(spans, h_pend_cmp, yuasa_json)),
        0
    );
    assert_eq!(
        h.run(|eng, spans| eng.telemetry(spans))
            .pending_primary_bank,
        -1
    );
    // Also test non-aliasing on a pending primary handle directly (cursor-advance, change_policy, fork/edit)
    assert_eq!(
        h.run(|eng, spans| eng.load_preset(spans, b"lost-object-uaf", b"", true, false)),
        1
    );
    let h_pend_prim = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.change_policy(spans, h_pend_prim, yuasa_json)),
        0
    );
    assert_eq!(
        h.run(|eng, spans| eng.step_scheduled(spans, h_pend_prim)),
        0
    );
    assert_eq!(
        h.run(|eng, spans| eng.apply_edit(
            spans,
            h_pend_prim,
            br#"{"op":"ComputeStep","fiber":0}"#
        )),
        0
    );
    assert_eq!(h.run(|eng, spans| eng.tx_abort(spans, 4)), 1);

    // Bound EVERY frame read (`witness_path`, `bank_read_frame`) by published `FRAME_COUNT`!
    // Load 22-frame T1 (has bad ref at t=18), free both published handles, recycle bank 0 with a 2-frame
    // trace, then ask for `witness_path(short_h, 18, 0)` -> MUST fail with `BoundsExceeded`!
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, hc0)), 1);
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, hp0)), 1);
    // Verify bank 0 had T1's t=18 frame bytes left behind in its recycled slab, then load 2-frame trace into bank 0!
    let short_json = r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":1}}],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"ComputeStep","fiber":0}]],"actor_slots":["M0"]}"#;
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(spans, short_json.as_bytes(), true, false)),
        1
    );
    let h_short = json_session_id(&h.last_json());
    let b_short = h.run(|eng, spans| eng.telemetry(spans)).primary_bank as usize;
    assert_eq!(b_short, bp0 as usize, "expected recycled bank index");
    assert_eq!(
        h.run(|eng, spans| eng.witness_path(spans, h_short, 18, 0)),
        0,
        "witness_path past published FRAME_COUNT must fail"
    );
    assert_eq!(
        h.last_json()
            .as_object()
            .unwrap()
            .get("error_kind")
            .unwrap()
            .as_str()
            .unwrap(),
        "BoundsExceeded"
    );
    assert!(
        h.run(|_eng, spans| bank_read_frame(spans.banks[b_short], 18))
            .is_err(),
        "bank_read_frame past published FRAME_COUNT must return Err"
    );
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, h_short)), 1);
}

#[test]
fn duplicate_alloc_seq_after_64th_initial_slot_error_category_parity() {
    // Construct exact `total_slots: 66`, 66 initial slots, slot 65 reusing slot 64's `alloc_seq`!
    let build_66_json = |dup_at_65: bool| -> String {
        let mut slots = Vec::with_capacity(66);
        for i in 0..66u16 {
            let seq = if dup_at_65 && i == 65 { 64 } else { i };
            slots.push(format!(
                r#"{{"slot":{i},"epoch":1,"alloc_seq":{seq},"label_id":{i},"fields":[null,null,null,null]}}"#
            ));
        }
        format!(
            r#"{{"schema_version":1,"policy":{{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"}},"arena":{{"total_slots":66,"active_fibers":1,"initial_slots":[{}],"initial_globals":[],"initial_fiber_regs":[]}},"fiber_programs":[[]],"actor_slots":[]}}"#,
            slots.join(",")
        )
    };

    let dup_json = build_66_json(true);
    let baseline_err = SimSession::load_replay_json(&dup_json, true)
        .expect_err("baseline must reject duplicate alloc_seq at slot 65");
    assert!(
        matches!(baseline_err, SimError::InvalidReplaySchema(_)),
        "expected baseline InvalidReplaySchema, got {baseline_err:?}"
    );

    let mut h = TestHarness::new();
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(spans, dup_json.as_bytes(), true, false)),
        0
    );
    assert_eq!(
        h.last_json()
            .as_object()
            .unwrap()
            .get("error_kind")
            .unwrap()
            .as_str()
            .unwrap(),
        "InvalidReplaySchema",
        "duplicate alloc_seq at slot 65 MUST map to InvalidReplaySchema (matching baseline!)"
    );

    // Control: 66 distinct alloc_seq values MUST still map to `BoundsExceeded` (64 visual cap) in BOTH!
    let distinct_json = build_66_json(false);
    let base_dist = SimSession::load_replay_json(&distinct_json, true)
        .expect_err("baseline must reject total_slots=66 under visual cap");
    assert!(matches!(base_dist, SimError::BoundsExceeded(_)));
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(spans, distinct_json.as_bytes(), true, false)),
        0
    );
    assert_eq!(
        h.last_json()
            .as_object()
            .unwrap()
            .get("error_kind")
            .unwrap()
            .as_str()
            .unwrap(),
        "BoundsExceeded"
    );
}

#[test]
fn fixed_engine_differential_corpus_and_fuzzer_parity() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    let mut h = TestHarness::new();

    // Helper: decode policy JSON object from fixture
    let parse_pol = |v: &JsonValue| -> CollectorPolicy {
        let m = v.as_object().unwrap();
        let barrier = match m.get("barrier").unwrap().as_str().unwrap() {
            "None" => HeapBarrierKind::None,
            "DijkstraInsert" => HeapBarrierKind::DijkstraInsert,
            "YuasaDelete" => HeapBarrierKind::YuasaDelete,
            "HybridUnconditional" => HeapBarrierKind::HybridUnconditional,
            "Go18HybridConditional" => HeapBarrierKind::Go18HybridConditional,
            other => panic!("unknown barrier {other}"),
        };
        let root_scan = match m.get("root_scan").unwrap().as_str().unwrap() {
            "AtomicAllStacksStw" => RootScanMode::AtomicAllStacksStw,
            "IncrementalPerFiberSafepoint" => RootScanMode::IncrementalPerFiberSafepoint,
            other => panic!("unknown root_scan {other}"),
        };
        let mark_term_rescan_stacks = m.get("rescan").unwrap().as_bool().unwrap();
        let alloc_color_during_mark =
            match m.get("alloc_color_during_mark").unwrap().as_str().unwrap() {
                "White" => AllocMarkColor::White,
                "Black" => AllocMarkColor::Black,
                other => panic!("unknown alloc_color {other}"),
            };
        CollectorPolicy {
            barrier,
            root_scan,
            mark_term_rescan_stacks,
            alloc_color_during_mark,
        }
    };

    let encode_pol_val = |pol: CollectorPolicy| -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "alloc_color_during_mark".into(),
            JsonValue::Str(
                match pol.alloc_color_during_mark {
                    AllocMarkColor::White => "White",
                    AllocMarkColor::Black => "Black",
                }
                .into(),
            ),
        );
        m.insert(
            "barrier".into(),
            JsonValue::Str(pol.barrier.as_str().into()),
        );
        m.insert(
            "rescan".into(),
            JsonValue::Bool(pol.mark_term_rescan_stacks),
        );
        m.insert(
            "root_scan".into(),
            JsonValue::Str(pol.root_scan.as_str().into()),
        );
        JsonValue::Object(m)
    };

    let build_replay_json_from_parts = |arena: &JsonValue,
                                        progs: &JsonValue,
                                        actors: &JsonValue,
                                        pol: CollectorPolicy|
     -> String {
        let mut m = BTreeMap::new();
        m.insert("schema_version".into(), JsonValue::Int(1));
        m.insert("policy".into(), encode_pol_val(pol));
        m.insert("arena".into(), arena.clone());
        m.insert("fiber_programs".into(), progs.clone());
        m.insert("actor_slots".into(), actors.clone());
        serialize_json(&JsonValue::Object(m))
    };

    let build_replay_json_from_tape = |tape: &ScheduleTape, pol: CollectorPolicy| -> String {
        SimSession::from_tape_with_budget(tape.clone(), pol, false, DEFAULT_HISTORY_BYTE_BUDGET)
            .unwrap()
            .export_replay_json()
    };

    let digest_to_hex = |d: &[u8; 32]| -> String {
        String::from_utf8(blake3_digest_to_hex_bytes(d).to_vec()).unwrap()
    };

    // Helper: compare a loaded FixedEngine bank step-for-step against a native ExecutionSummary!
    let assert_bank_matches_native_run =
        |h: &mut TestHarness, bank_idx: usize, native: &ExecutionSummary, label: &str| {
            let fc = h.run(|_eng, spans| bank_frame_count(spans.banks[bank_idx]));
            assert_eq!(
                fc,
                native.steps.len(),
                "{label}: frame_count mismatch (fixed={fc}, native={})",
                native.steps.len()
            );

            let mut fixed_total_safety = 0usize;
            let mut fixed_total_precision = 0usize;
            for (step_i, nat_step) in native.steps.iter().enumerate() {
                let (df, fixed_newly_n, fixed_prec, fixed_retained_seqs, fixed_floating_seqs) = h
                    .run(|_eng, spans| {
                        let bank = &*spans.banks[bank_idx];
                        let df = bank_read_frame(bank, step_i).unwrap();
                        let mut hw_tmp = SpanHighWater::default();
                        let sum = eval_oracle_and_monitor_from_frame(
                            &df,
                            |pid| bank_read_phys(bank, pid).obj_ref(),
                            spans.work.oracle_mon,
                            &mut hw_tmp,
                        );
                        let mut newly_buf = [ProjectedSafetyFault {
                            target: ObjRef { slot: 0, epoch: 1 },
                            alloc_seq: None,
                            freed_at_step: None,
                            bad_edge_src: EdgeSrc::Global(0),
                            cause: SafetyFaultCause::UntrackedInvalid,
                            ordinal: 0,
                        }; MAX_SOURCE_EDGES];
                        let newly_n = reconstruct_newly_classified_at_step(
                            bank,
                            step_i as u16,
                            spans.work.oracle_mon,
                            sum.bad_count,
                            false,
                            &mut newly_buf,
                        );
                        let mut prec_buf = [PrecisionFault::OverRetainedGarbage {
                            target: ObjRef { slot: 0, epoch: 1 },
                            alloc_seq: 0,
                            cycle: 0,
                        }; MAX_PRECISION_REASONS];
                        let prec_n = reconstruct_frame_precision_faults(bank, &df, &mut prec_buf);
                        let mut ret_seqs = Vec::new();
                        let mut flt_seqs = Vec::new();
                        if (df.transition_flags & TFLAG_CYCLE_END_PRESENT) != 0 {
                            for ord in 0..usize::from(df.retained_count).min(MAX_SLOTS) {
                                let pid = df.retained_phys_ids[ord];
                                let prec = bank_read_phys(bank, pid);
                                let lrec = bank_read_logical(bank, prec.logical_id);
                                ret_seqs.push(lrec.alloc_seq);
                                if (df.masks[2] & (1u64 << ord)) != 0 {
                                    flt_seqs.push(lrec.alloc_seq);
                                }
                            }
                        }
                        (df, newly_n, prec_buf[..prec_n].to_vec(), ret_seqs, flt_seqs)
                    });

                // Per-step BLAKE3-256 digest parity
                assert_eq!(
                    digest_to_hex(&df.digest),
                    nat_step.state_digest_hex,
                    "{label} step {step_i}: digest mismatch"
                );
                // Faults, warnings, STW / abort / TTSP / barrier / generational counters
                assert_eq!(
                    df.fiber_fault, nat_step.fiber_fault,
                    "{label} step {step_i}: fiber_fault"
                );
                assert_eq!(
                    df.warning,
                    nat_step.warnings.first().copied(),
                    "{label} step {step_i}: warning"
                );
                assert_eq!(
                    df.counters.stw_collector_ops, nat_step.counters.stw_collector_ops,
                    "{label} step {step_i}: stw_collector_ops"
                );
                assert_eq!(
                    df.counters.last_completed_cycle_stw_ops,
                    nat_step.counters.last_completed_cycle_stw_ops,
                    "{label} step {step_i}: last_completed_cycle_stw_ops"
                );
                assert_eq!(
                    df.counters.max_contiguous_stw_ops, nat_step.counters.max_contiguous_stw_ops,
                    "{label} step {step_i}: max_contiguous_stw_ops"
                );
                assert_eq!(
                    df.counters.mark_term_aborts, nat_step.counters.mark_term_aborts,
                    "{label} step {step_i}: mark_term_aborts"
                );
                assert_eq!(
                    df.counters.ttsp_last_fiber_mutator_ops,
                    nat_step.counters.ttsp_last_fiber_mutator_ops,
                    "{label} step {step_i}: ttsp_last_fiber_mutator_ops"
                );
                assert_eq!(
                    df.counters.max_ttsp_mutator_ops, nat_step.counters.max_ttsp_mutator_ops,
                    "{label} step {step_i}: max_ttsp_mutator_ops"
                );
                assert_eq!(
                    df.counters.tricolor_barrier_shades, nat_step.counters.tricolor_barrier_shades,
                    "{label} step {step_i}: tricolor_barrier_shades"
                );
                assert_eq!(
                    df.counters.minor_scavenges, nat_step.counters.minor_scavenges,
                    "{label} step {step_i}: minor_scavenges"
                );
                assert_eq!(
                    df.pre_sweep_live_hit, nat_step.pre_sweep_live_hit,
                    "{label} step {step_i}: pre_sweep_live_hit"
                );
                assert_eq!(
                    df.minor_scavenge_deferred, nat_step.minor_scavenge_deferred,
                    "{label} step {step_i}: minor_scavenge_deferred"
                );
                assert_eq!(
                    fixed_newly_n,
                    nat_step.newly_classified_faults.len(),
                    "{label} step {step_i}: newly_classified count mismatch"
                );
                fixed_total_safety += fixed_newly_n;
                fixed_total_precision += fixed_prec.len();

                // Cycle-end retained, floating, and precision fault parity
                if let Some(ref nce) = nat_step.cycle_end {
                    assert_ne!(
                        df.transition_flags & TFLAG_CYCLE_END_PRESENT,
                        0,
                        "{label} step {step_i}: missing cycle_end flag"
                    );
                    let nat_ret: Vec<u32> = nce.retained.iter().map(|&(_, seq)| seq).collect();
                    let nat_flt: Vec<u32> =
                        nce.floating_garbage.iter().map(|&(_, seq)| seq).collect();
                    assert_eq!(
                        fixed_retained_seqs, nat_ret,
                        "{label} step {step_i}: retained sequences mismatch"
                    );
                    assert_eq!(
                        fixed_floating_seqs, nat_flt,
                        "{label} step {step_i}: floating sequences mismatch"
                    );
                    assert_eq!(
                        fixed_prec, nce.precision_faults,
                        "{label} step {step_i}: precision faults mismatch"
                    );
                } else {
                    assert_eq!(
                        df.transition_flags & TFLAG_CYCLE_END_PRESENT,
                        0,
                        "{label} step {step_i}: unexpected cycle_end flag"
                    );
                }
            }
            assert_eq!(
                fixed_total_safety,
                native.detected_safety_faults.len(),
                "{label}: total safety fault count mismatch"
            );
            assert_eq!(
                fixed_total_precision,
                native.precision_faults.len(),
                "{label}: total precision fault count mismatch"
            );

            // Shade causes parity across every logical object!
            let fixed_shades: BTreeMap<u32, ShadeCause> = h.run(|_eng, spans| {
                let bank = &*spans.banks[bank_idx];
                let lc = bank_logical_count(bank);
                let mut m = BTreeMap::new();
                for lid in 1..=lc {
                    let lr = bank_read_logical(bank, lid);
                    if let Some(sc) = lr.first_shade {
                        m.insert(lr.alloc_seq, sc);
                    }
                }
                m
            });
            assert_eq!(
                &fixed_shades,
                native.vm.shade_causes(),
                "{label}: logical first_shade causes mismatch"
            );
        };

    // ---------- Part A: ALL 17 corpus fixtures (all 53 policy runs & 5 counterfactuals) on FixedEngine ----------
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let mut entries: Vec<_> = std::fs::read_dir(&fixtures_dir)
        .expect("read fixtures dir")
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    entries.sort_by_key(|e| e.file_name());
    let json_files: Vec<_> = entries
        .into_iter()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    assert_eq!(
        json_files.len(),
        17,
        "expected all 17 official corpus fixtures"
    );

    let mut total_policy_runs = 0usize;
    let mut total_counterfactuals = 0usize;
    let mut unsound_cells_caught: BTreeSet<CollectorPolicy> = BTreeSet::new();

    for entry in &json_files {
        let fname = entry.file_name().to_string_lossy().into_owned();
        let raw = std::fs::read_to_string(entry.path()).unwrap();
        let val = parse_strict_json(&raw).unwrap();
        let root = val.as_object().unwrap();
        let fixture_id = root
            .get("fixture_id")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        let arena_v = root.get("arena").unwrap();
        let progs_v = root.get("fiber_programs").unwrap();
        let actors_v = root.get("actor_slots").unwrap();
        let primary_obj = root.get("primary_run").unwrap().as_object().unwrap();
        let primary_pol = parse_pol(primary_obj.get("policy").unwrap());

        // Decode primary tape via SimSession to run native reference
        let primary_replay_json =
            build_replay_json_from_parts(arena_v, progs_v, actors_v, primary_pol);
        let base_sess = SimSession::load_replay_json(&primary_replay_json, false).unwrap();
        let base_tape = base_sess.tape().clone();

        // Collect all run expectations: primary_run + policy_matrix_checks
        let mut all_runs: Vec<(usize, &BTreeMap<String, JsonValue>)> = vec![(0, primary_obj)];
        for (idx, pm_val) in root
            .get("policy_matrix_checks")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            all_runs.push((idx + 1, pm_val.as_object().unwrap()));
        }

        for (r_idx, run_obj) in all_runs {
            total_policy_runs += 1;
            let run_pol = parse_pol(run_obj.get("policy").unwrap());
            let run_mode = run_obj.get("run_mode").unwrap().as_str().unwrap();
            let extra_q = run_obj
                .get("extra_quiescent_cycles")
                .unwrap()
                .as_i64()
                .unwrap() as u8;
            let exp_digest = run_obj
                .get("expected_final_digest_hex")
                .unwrap()
                .as_str()
                .unwrap();
            let exp_safety = run_obj
                .get("expected_safety_fault_count")
                .unwrap()
                .as_i64()
                .unwrap() as usize;
            let exp_prec = run_obj
                .get("expected_precision_fault_count")
                .unwrap()
                .as_i64()
                .unwrap() as usize;

            // Honor optional `card_barrier_override` on generational policy_matrix_checks (F4a/F4b!)
            let mut effective_arena_v = arena_v.clone();
            let mut effective_tape = base_tape.clone();
            if let Some(cb_ov) = run_obj.get("card_barrier_override") {
                if let Ok(ov_bool) = cb_ov.as_bool() {
                    if let Some(ref mut gc) = effective_tape.generational {
                        gc.card_barrier_enabled = ov_bool;
                    }
                    if let JsonValue::Object(ref mut am) = effective_arena_v {
                        if let Some(JsonValue::Object(ref mut gm)) = am.get_mut("generational") {
                            gm.insert("card_barrier_enabled".into(), JsonValue::Bool(ov_bool));
                        }
                    }
                }
            }

            // Run native reference (exact same mode as `replay.rs::verify_run_expectations`)
            let native_exec = if run_mode == "Adapted" && run_pol != primary_pol {
                let (adapted, _) =
                    resimulate_for_policy(&effective_tape, Some(primary_pol), run_pol, true)
                        .unwrap();
                if extra_q > 0 {
                    let mut adapted_tape = effective_tape.clone();
                    adapted_tape.actor_slots = adapted.executed_actor_slots;
                    run_raw_tape(&adapted_tape, run_pol, extra_q).unwrap()
                } else {
                    adapted
                }
            } else {
                run_raw_tape(&effective_tape, run_pol, extra_q).unwrap()
            };

            // Run through shipped `FixedEngine`!
            let load_handle = if run_mode == "Adapted" && run_pol != primary_pol {
                let eff_prim_json = build_replay_json_from_parts(
                    &effective_arena_v,
                    progs_v,
                    actors_v,
                    primary_pol,
                );
                assert_eq!(
                    h.run(|eng, spans| eng.load_replay_json(
                        spans,
                        eff_prim_json.as_bytes(),
                        false,
                        false
                    )),
                    1,
                    "{fixture_id} run {r_idx}: load primary failed"
                );
                let h_p = json_session_id(&h.last_json());
                let pol_json = serialize_json(&encode_pol_val(run_pol));
                assert_eq!(
                    h.run(|eng, spans| eng.change_policy(spans, h_p, pol_json.as_bytes())),
                    1,
                    "{fixture_id} run {r_idx}: change_policy failed"
                );
                h_p
            } else {
                let r_json =
                    build_replay_json_from_parts(&effective_arena_v, progs_v, actors_v, run_pol);
                assert_eq!(
                    h.run(|eng, spans| eng.load_replay_json(
                        spans,
                        r_json.as_bytes(),
                        false,
                        false
                    )),
                    1,
                    "{fixture_id} run {r_idx}: load raw_tape failed"
                );
                json_session_id(&h.last_json())
            };

            // Execute any `extra_quiescent_cycles` on `FixedEngine` (matching `run_raw_tape`!)
            for _ in 0..extra_q {
                assert_eq!(
                    h.run(|eng, spans| eng.step_collector(spans, load_handle)),
                    1
                );
                loop {
                    let cur_phase = json_data(&h.last_json())
                        .get("phase")
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .to_string();
                    if cur_phase == "Idle" {
                        break;
                    }
                    assert_eq!(
                        h.run(|eng, spans| eng.step_collector(spans, load_handle)),
                        1
                    );
                }
            }

            let b_idx = h.run(|eng, spans| eng.telemetry(spans)).primary_bank as usize;
            let label = format!("{fixture_id} ({fname}) run#{r_idx} {run_mode}");
            assert_bank_matches_native_run(&mut h, b_idx, &native_exec, &label);

            // Explicitly verify against the fixture's PINNED GOLDEN digest & fault counts!
            let last_f = h.run(|_eng, spans| {
                let fc = bank_frame_count(spans.banks[b_idx]);
                bank_read_frame(spans.banks[b_idx], fc - 1).unwrap()
            });
            assert_eq!(
                digest_to_hex(&last_f.digest),
                exp_digest,
                "{label}: FixedEngine final digest != pinned golden!"
            );
            assert_eq!(native_exec.detected_safety_faults.len(), exp_safety);
            assert_eq!(native_exec.precision_faults.len(), exp_prec);
            if base_tape.generational.is_none() && exp_safety > 0 {
                unsound_cells_caught.insert(run_pol);
            }
            assert_eq!(h.run(|eng, spans| eng.free_session(spans, load_handle)), 1);
        }

        // Sub-runs (e.g., `bounds-and-malformed-input.json` / multi-sub-run fixtures)
        if let Some(sub_val) = root.get("sub_runs") {
            for (s_idx, item) in sub_val.as_array().unwrap().iter().enumerate() {
                total_policy_runs += 1;
                let s_obj = item.as_object().unwrap();
                let s_run = s_obj.get("run_expectation").unwrap().as_object().unwrap();
                let s_pol = parse_pol(s_run.get("policy").unwrap());
                let exp_digest = s_run
                    .get("expected_final_digest_hex")
                    .unwrap()
                    .as_str()
                    .unwrap();
                let s_json = build_replay_json_from_parts(
                    s_obj.get("arena").unwrap(),
                    s_obj.get("fiber_programs").unwrap(),
                    s_obj.get("actor_slots").unwrap(),
                    s_pol,
                );
                let s_base = SimSession::load_replay_json(&s_json, false).unwrap();
                let extra_q = s_run
                    .get("extra_quiescent_cycles")
                    .unwrap()
                    .as_i64()
                    .unwrap() as u8;
                let native_exec = run_raw_tape(s_base.tape(), s_pol, extra_q).unwrap();

                assert_eq!(
                    h.run(|eng, spans| eng.load_replay_json(
                        spans,
                        s_json.as_bytes(),
                        false,
                        false
                    )),
                    1
                );
                let sh = json_session_id(&h.last_json());
                for _ in 0..extra_q {
                    assert_eq!(h.run(|eng, spans| eng.step_collector(spans, sh)), 1);
                    while json_data(&h.last_json())
                        .get("phase")
                        .unwrap()
                        .as_str()
                        .unwrap()
                        != "Idle"
                    {
                        assert_eq!(h.run(|eng, spans| eng.step_collector(spans, sh)), 1);
                    }
                }
                let b_idx = h.run(|eng, spans| eng.telemetry(spans)).primary_bank as usize;
                let label = format!("{fixture_id} sub_run#{s_idx}");
                assert_bank_matches_native_run(&mut h, b_idx, &native_exec, &label);
                let last_f = h.run(|_eng, spans| {
                    let fc = bank_frame_count(spans.banks[b_idx]);
                    bank_read_frame(spans.banks[b_idx], fc - 1).unwrap()
                });
                assert_eq!(digest_to_hex(&last_f.digest), exp_digest);
                assert_eq!(h.run(|eng, spans| eng.free_session(spans, sh)), 1);
            }
        }

        // All counterfactual_checks through `FixedEngine::compare_counterfactual`!
        for (cf_idx, cf_val) in root
            .get("counterfactual_checks")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            total_counterfactuals += 1;
            let cf_obj = cf_val.as_object().unwrap();
            let cf_prim_pol = parse_pol(cf_obj.get("primary_policy").unwrap());
            let cf_alt_pol = parse_pol(cf_obj.get("alt_policy").unwrap());

            assert_eq!(
                h.run(|eng, spans| eng.load_replay_json(
                    spans,
                    primary_replay_json.as_bytes(),
                    false,
                    false
                )),
                1
            );
            let h_cf = json_session_id(&h.last_json());
            if cf_prim_pol != primary_pol {
                let p_json = serialize_json(&encode_pol_val(cf_prim_pol));
                assert_eq!(
                    h.run(|eng, spans| eng.change_policy(spans, h_cf, p_json.as_bytes())),
                    1
                );
            }
            let alt_json = serialize_json(&encode_pol_val(cf_alt_pol));
            assert_eq!(
                h.run(|eng, spans| eng.compare_counterfactual(spans, h_cf, alt_json.as_bytes())),
                1
            );
            let cf_resp = h.last_json();
            let cf_data = json_data(&cf_resp);

            // Verify every expected object delta (alloc_seq, outcome, shade_cause) against pinned golden!
            let exp_deltas = cf_obj
                .get("expected_object_deltas")
                .unwrap()
                .as_array()
                .unwrap();
            let act_deltas = cf_data.get("object_deltas").unwrap().as_array().unwrap();
            assert_eq!(
                act_deltas.len(),
                exp_deltas.len(),
                "{fixture_id} cf#{cf_idx}: delta count mismatch"
            );
            for (act_v, exp_v) in act_deltas.iter().zip(exp_deltas.iter()) {
                let ao = act_v.as_object().unwrap();
                let eo = exp_v.as_object().unwrap();
                assert_eq!(ao.get("alloc_seq"), eo.get("alloc_seq"));
                assert_eq!(ao.get("outcome"), eo.get("outcome"));
                let exp_ck = eo.get("cause_kind").unwrap().as_str().unwrap();
                assert_eq!(ao.get("cause").unwrap().as_str().unwrap(), exp_ck);
                if exp_ck == "DijkstraHalf" || exp_ck == "YuasaHalf" {
                    assert_eq!(ao.get("fiber"), eo.get("fiber"));
                    assert_eq!(ao.get("op_idx"), eo.get("op_idx"));
                }
            }

            // Verify expected_first_divergence against pinned golden!
            let exp_div = cf_obj.get("expected_first_divergence").unwrap();
            let act_div = cf_data.get("first_divergence").unwrap();
            assert_eq!(
                act_div, exp_div,
                "{fixture_id} cf#{cf_idx}: first_divergence mismatch"
            );

            // Verify change_policy digest parity when required!
            if cf_obj
                .get("verify_resimulate_digest_parity")
                .unwrap()
                .as_bool()
                .unwrap()
            {
                let diff_alt_digest = cf_data
                    .get("alt_final_digest_hex")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string();
                assert_eq!(
                    h.run(|eng, spans| eng.change_policy(spans, h_cf, alt_json.as_bytes())),
                    1
                );
                let switched_digest = json_data(&h.last_json())
                    .get("state_digest_hex")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string();
                assert_eq!(
                    switched_digest, diff_alt_digest,
                    "{fixture_id} cf#{cf_idx}: change_policy digest != compare_counterfactual alt_final_digest"
                );
            }

            assert_eq!(h.run(|eng, spans| eng.free_session(spans, h_cf)), 1);
        }
    }

    assert_eq!(
        total_policy_runs, 53,
        "must verify all 53 corpus policy runs on FixedEngine"
    );
    assert_eq!(
        total_counterfactuals, 5,
        "must verify all 5 corpus counterfactuals on FixedEngine"
    );
    assert_eq!(
        unsound_cells_caught.len(),
        24,
        "corpus must exercise all 24 unsound cells on FixedEngine"
    );

    // ---------- Part B: ALL 24 unsound negative-control cells + fuzzer schedules on FixedEngine ----------
    let all_cells = CollectorPolicy::all_40_cells();
    let sound_cells: Vec<CollectorPolicy> =
        all_cells.iter().copied().filter(|c| c.is_sound()).collect();
    let unsound_cells: Vec<_> = all_cells
        .iter()
        .filter_map(|&c| match c.classify() {
            CellSoundness::Unsound { witness } => Some((c, witness)),
            CellSoundness::Sound => None,
        })
        .collect();
    assert_eq!(sound_cells.len(), 16);
    assert_eq!(unsound_cells.len(), 24);

    // 1. All 24 unsound negative-control cells through `FixedEngine::load_preset`
    let mut fixed_neg_caught = 0usize;
    for &(unsound_pol, witness) in &unsound_cells {
        let preset_id = PresetId::for_witness(witness);
        let spec = build_preset(preset_id);
        let native_exec = if unsound_pol == spec.default_policy {
            run_raw_tape(&spec.tape, unsound_pol, 0).unwrap()
        } else {
            resimulate_for_policy(&spec.tape, Some(spec.default_policy), unsound_pol, true)
                .unwrap()
                .0
        };
        let pol_json = serialize_json(&encode_pol_val(unsound_pol));
        assert_eq!(
            h.run(|eng, spans| eng.load_preset(
                spans,
                preset_id.as_slug().as_bytes(),
                pol_json.as_bytes(),
                false,
                false
            )),
            1
        );
        let sid = json_session_id(&h.last_json());
        let b_idx = h.run(|eng, spans| eng.telemetry(spans)).primary_bank as usize;
        assert_bank_matches_native_run(
            &mut h,
            b_idx,
            &native_exec,
            &format!("unsound-neg-ctrl {:?} {:?}", witness, unsound_pol),
        );
        if !native_exec.detected_safety_faults.is_empty() {
            fixed_neg_caught += 1;
        }
        assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid)), 1);
    }
    assert_eq!(
        fixed_neg_caught, 24,
        "FixedEngine must catch 24/24 unsound negative controls"
    );

    // 2. Deterministic non-generational & generational fuzzer schedules across ALL 16 sound cells
    //    (including 2-fiber schedules, multi-cycle runs, OOM schedules, and F4a/F4b card-off negative controls)!
    let mut rng = SplitMix64::new(0x5EED_2026_u64);
    for (idx, &sound_pol) in sound_cells.iter().enumerate() {
        for rep in 0..4u32 {
            let force_oom = rep == 3 && idx < 4;
            let total_slots = if force_oom {
                4u16
            } else {
                8 + (rng.next_bounded(16) as u16)
            };
            let active_fibers: u8 = if !force_oom && (idx + rep as usize).is_multiple_of(2) {
                2
            } else {
                1
            };
            let init_occ = if force_oom { 2u16 } else { 4u16 };
            let mut initial_slots = Vec::new();
            for s in 0..init_occ {
                let mut fields = [None; 4];
                if s + 1 < init_occ {
                    fields[0] = Some(ObjRef {
                        slot: s + 1,
                        epoch: 1,
                    });
                }
                initial_slots.push(InitialSlotSpec {
                    slot: s,
                    epoch: 1,
                    alloc_seq: u32::from(s),
                    label_id: s,
                    fields,
                });
            }
            let mut initial_globals = [None; NUM_GLOBALS];
            initial_globals[0] = Some(ObjRef { slot: 0, epoch: 1 });
            initial_globals[1] = Some(ObjRef { slot: 1, epoch: 1 });
            let mut initial_fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
            for (f, regs) in initial_fiber_regs
                .iter_mut()
                .enumerate()
                .take(usize::from(active_fibers))
            {
                regs[0] = Some(ObjRef {
                    slot: (f as u16) % init_occ,
                    epoch: 1,
                });
            }
            let mut fiber_programs = Vec::new();
            for f in 0..active_fibers {
                let mut prog = Vec::new();
                if force_oom {
                    for k in 0..6u16 {
                        let dst = (k % 4) as u8;
                        prog.push(LegalMutatorOp::Alloc {
                            fiber: f,
                            dst_reg: dst,
                            label_id: 40 + k,
                        });
                        prog.push(LegalMutatorOp::StoreGlobal {
                            fiber: f,
                            global_idx: (k % 6) as u8,
                            src_reg: Some(dst),
                        });
                    }
                } else {
                    for k in 0..10u32 {
                        if k > 0 && k % 3 == 0 {
                            prog.push(LegalMutatorOp::PollSafepoint { fiber: f });
                        }
                        match rng.next_bounded(5) {
                            0 => prog.push(LegalMutatorOp::Alloc {
                                fiber: f,
                                dst_reg: 1,
                                label_id: 50 + (k as u16),
                            }),
                            1 => prog.push(LegalMutatorOp::LoadGlobal {
                                fiber: f,
                                dst_reg: 0,
                                global_idx: (rng.next_bounded(2)) as u8,
                            }),
                            2 => prog.push(LegalMutatorOp::StoreField {
                                fiber: f,
                                obj_reg: 0,
                                field_idx: (rng.next_bounded(4)) as u8,
                                val_reg: if rng.next_bounded(2) == 0 {
                                    Some(1)
                                } else {
                                    None
                                },
                            }),
                            3 => prog.push(LegalMutatorOp::StoreGlobal {
                                fiber: f,
                                global_idx: 2 + (rng.next_bounded(4)) as u8,
                                src_reg: if rng.next_bounded(2) == 0 {
                                    Some(0)
                                } else {
                                    None
                                },
                            }),
                            _ => prog.push(LegalMutatorOp::ComputeStep { fiber: f }),
                        }
                    }
                }
                fiber_programs.push(prog);
            }

            // Drive native VM with randomized legal interleaving to produce a complete multi-cycle schedule tape
            let mut draft_tape = ScheduleTape {
                total_slots,
                active_fibers,
                initial_slots,
                initial_globals,
                initial_fiber_regs,
                fiber_programs,
                actor_slots: Vec::new(),
                generational: None,
            };
            let mut vm = draft_tape.build_vm(sound_pol).unwrap();
            let mut target_cycles = 0u32;
            for _ in 0..384 {
                let mut candidates = Vec::new();
                if vm.can_step_collector() {
                    candidates.push(ActorSlot::Collector);
                }
                for f in 0..active_fibers {
                    if vm.can_step_mutator(f) {
                        candidates.push(ActorSlot::Mutator { fiber: f });
                    }
                }
                if candidates.is_empty() {
                    break;
                }
                let pick = candidates[rng.next_bounded(candidates.len() as u32) as usize];
                let snap = match pick {
                    ActorSlot::Collector => vm.step_collector().unwrap(),
                    ActorSlot::Mutator { fiber } => vm.step_mutator(fiber).unwrap(),
                    _ => unreachable!(),
                };
                draft_tape.actor_slots.push(pick);
                if snap.cycle_end.is_some() {
                    target_cycles += 1;
                    if target_cycles >= 2 && (0..active_fibers).all(|f| !vm.can_step_mutator(f)) {
                        break;
                    }
                }
            }
            let native_exec = run_raw_tape(&draft_tape, sound_pol, 0).unwrap();
            assert_eq!(native_exec.detected_safety_faults.len(), 0);
            assert_eq!(native_exec.precision_faults.len(), 0);

            let replay_json = build_replay_json_from_tape(&draft_tape, sound_pol);
            assert_eq!(
                h.run(|eng, spans| eng.load_replay_json(
                    spans,
                    replay_json.as_bytes(),
                    true,
                    false
                )),
                1
            );
            let sid = json_session_id(&h.last_json());
            let b_idx = h.run(|eng, spans| eng.telemetry(spans)).primary_bank as usize;
            assert_bank_matches_native_run(
                &mut h,
                b_idx,
                &native_exec,
                &format!("fuzz-sound cell#{idx} rep#{rep}"),
            );
            assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid)), 1);
        }

        // Generational schedule across every one of the 16 sound cells (card_barrier_enabled = true)!
        let gen_cfg = GenerationalConfig {
            nursery_slots: 4,
            card_shift: 2,
            promotion_age: 1,
            card_barrier_enabled: true,
        };
        let mut gen_tape = ScheduleTape {
            total_slots: 12,
            active_fibers: 1,
            initial_slots: vec![
                InitialSlotSpec {
                    slot: 4,
                    epoch: 1,
                    alloc_seq: 0,
                    label_id: 10,
                    fields: [None; 4],
                },
                InitialSlotSpec {
                    slot: 5,
                    epoch: 1,
                    alloc_seq: 1,
                    label_id: 11,
                    fields: [None; 4],
                },
            ],
            initial_globals: {
                let mut g = [None; NUM_GLOBALS];
                g[0] = Some(ObjRef { slot: 4, epoch: 1 });
                g[1] = Some(ObjRef { slot: 5, epoch: 1 });
                g
            },
            initial_fiber_regs: {
                let mut r = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
                r[0][0] = Some(ObjRef { slot: 4, epoch: 1 });
                r
            },
            fiber_programs: vec![vec![
                LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 1,
                    label_id: 20,
                },
                LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 2,
                    label_id: 21,
                },
                LegalMutatorOp::StoreField {
                    fiber: 0,
                    obj_reg: 1,
                    field_idx: 0,
                    val_reg: Some(2),
                },
                LegalMutatorOp::StoreField {
                    fiber: 0,
                    obj_reg: 0,
                    field_idx: 0,
                    val_reg: Some(1),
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
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
            ]],
            actor_slots: Vec::new(),
            generational: Some(gen_cfg),
        };
        let mut gvm = gen_tape.build_vm(sound_pol).unwrap();
        let mut minor_done = false;
        let mut major_done = false;
        for step_k in 0..256 {
            let act = if !minor_done && step_k == 6 {
                ActorSlot::CollectorRequestMinor
            } else if gvm.can_step_mutator(0) && (step_k < 6 || rng.next_bounded(2) == 0) {
                ActorSlot::Mutator { fiber: 0 }
            } else if gvm.can_step_collector() {
                ActorSlot::Collector
            } else if gvm.can_step_mutator(0) {
                ActorSlot::Mutator { fiber: 0 }
            } else {
                break;
            };
            let snap = match act {
                ActorSlot::Collector => gvm.step_collector().unwrap(),
                ActorSlot::CollectorRequestMinor => gvm.step_collector_request_minor().unwrap(),
                ActorSlot::Mutator { fiber } => gvm.step_mutator(fiber).unwrap(),
                _ => unreachable!(),
            };
            gen_tape.actor_slots.push(act);
            if matches!(
                snap.executed_op,
                ExecutedOp::Collector(CollectorOp::MinorScavenge { .. })
            ) {
                minor_done = true;
            }
            if snap.cycle_end.is_some() {
                major_done = true;
                if minor_done {
                    break;
                }
            }
        }
        assert!(
            minor_done && major_done,
            "generational schedule must complete minor + major"
        );
        let gen_native = run_raw_tape(&gen_tape, sound_pol, 0).unwrap();
        assert_eq!(gen_native.detected_safety_faults.len(), 0);
        assert_eq!(gen_native.precision_faults.len(), 0);

        let gen_json = build_replay_json_from_tape(&gen_tape, sound_pol);
        assert_eq!(
            h.run(|eng, spans| eng.load_replay_json(spans, gen_json.as_bytes(), true, false)),
            1
        );
        let gsid = json_session_id(&h.last_json());
        let gb = h.run(|eng, spans| eng.telemetry(spans)).primary_bank as usize;
        assert_bank_matches_native_run(
            &mut h,
            gb,
            &gen_native,
            &format!("fuzz-generational cell#{idx}"),
        );
        assert_eq!(h.run(|eng, spans| eng.free_session(spans, gsid)), 1);
    }

    // 3. Generational card-off negative controls (F4a & F4b) on FixedEngine
    for &neg_preset in &[
        PresetId::NurseryCardDropSoleRef,
        PresetId::NurseryCardUnforwardedAlias,
    ] {
        let spec = build_preset(neg_preset);
        let nat = run_raw_tape(&spec.tape, spec.default_policy, 0).unwrap();
        assert!(!nat.detected_safety_faults.is_empty());
        assert_eq!(
            h.run(|eng, spans| eng.load_preset(
                spans,
                neg_preset.as_slug().as_bytes(),
                b"",
                true,
                false
            )),
            1
        );
        let sid = json_session_id(&h.last_json());
        let b_idx = h.run(|eng, spans| eng.telemetry(spans)).primary_bank as usize;
        assert_bank_matches_native_run(
            &mut h,
            b_idx,
            &nat,
            &format!("fuzz-gen-neg-ctrl {:?}", neg_preset),
        );
        assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid)), 1);
    }
}

#[test]
fn frame0_dangling_cleared_then_reused_announces_later_swept_live_fault() {
    // Replay: frame 0 has dangling (3, ep 1) in slot 0 field 0;
    // step 1 clears that field; a later Alloc during marking creates a real live
    // object (3, ep 1) in M0.r1; SweepSlot(3) sweeps it while live at t=17.
    let reused_dangling_json = r#"{"actor_slots":["M0","C","M0","C","C","M0","M0","C","C","C","C","M0","C","C","C","C","C","C","M0","C","C","C","C","C","C","M0","C","C","C","C","C"],"arena":{"active_fibers":1,"initial_fiber_regs":[{"fiber":0,"reg":0,"target":{"epoch":1,"slot":0}}],"initial_globals":[{"index":0,"target":{"epoch":1,"slot":0}},{"index":1,"target":{"epoch":1,"slot":1}},{"index":2,"target":{"epoch":1,"slot":2}}],"initial_slots":[{"alloc_seq":0,"epoch":1,"fields":[{"epoch":1,"slot":3},null,null,null],"label_id":0,"slot":0},{"alloc_seq":1,"epoch":1,"fields":[null,null,null,null],"label_id":1,"slot":1},{"alloc_seq":2,"epoch":1,"fields":[null,null,null,null],"label_id":2,"slot":2}],"total_slots":4},"fiber_programs":[[{"fiber":0,"field_idx":0,"obj_reg":0,"op":"StoreField","val_reg":null},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"dst_reg":1,"fiber":0,"label_id":9,"op":"Alloc"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"}]],"policy":{"alloc_color_during_mark":"White","barrier":"None","rescan":false,"root_scan":"AtomicAllStacksStw"},"schema_version":1}"#;

    let mut h = TestHarness::new();
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(
            spans,
            reused_dangling_json.as_bytes(),
            true,
            false
        )),
        1
    );
    let sid = json_session_id(&h.last_json());
    let mut native = SimSession::load_replay_json(reused_dangling_json, true)
        .expect("native load reused-slot replay");

    // Step 1 clears the dangling reference: both engines agree on clean state at t=1.
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid, 1)), 1);
    let fixed_t1_json = h.last_json();
    let fixed_t1 = json_data(&fixed_t1_json);
    native.scrub_to(1);
    let native_t1_val = parse_strict_json(&native.active_step_view_json(None)).unwrap();
    let native_t1 = native_t1_val.as_object().unwrap();
    assert_eq!(fixed_t1.get("projection"), native_t1.get("projection"));
    assert!(!fixed_t1
        .get("invariants")
        .unwrap()
        .as_object()
        .unwrap()
        .get("has_fault")
        .unwrap()
        .as_bool()
        .unwrap());

    // Step 17 sweeps the newly allocated live (3, ep 1): BOTH FixedEngine and native MUST
    // announce the level-2 "Live object swept" fault with non-null fault_badge & assertive_alert.
    assert_eq!(h.run(|eng, spans| eng.scrub_to(spans, sid, 17)), 1);
    let fixed_t17_json = h.last_json();
    let fixed_t17 = json_data(&fixed_t17_json);
    native.scrub_to(17);
    let native_t17_val = parse_strict_json(&native.active_step_view_json(None)).unwrap();
    let native_t17 = native_t17_val.as_object().unwrap();

    let assert_reused_slot_t17 = |data: &std::collections::BTreeMap<String, JsonValue>,
                                  engine: &str| {
        assert_eq!(
            data.get("step_index").unwrap().as_i64().unwrap(),
            17,
            "{engine}: expected step 17"
        );
        let inv = data.get("invariants").unwrap().as_object().unwrap();
        assert!(
            inv.get("has_fault").unwrap().as_bool().unwrap(),
            "{engine}: invariants.has_fault must be true at t=17"
        );
        assert!(
            !inv.get("oracle_safe").unwrap().as_bool().unwrap(),
            "{engine}: invariants.oracle_safe must be false at t=17"
        );

        let proj = data.get("projection").unwrap().as_object().unwrap();
        assert_eq!(
            proj.get("headline_level").unwrap().as_i64().unwrap(),
            i64::from(FactLevel::SafetyViolation.as_u8()),
            "{engine}: t=17 must carry level-2 headline"
        );
        let headline = proj.get("headline").unwrap().as_str().unwrap();
        assert!(
            headline.contains("Live object swept") && headline.contains("(3, ep 1)"),
            "{engine}: expected Live object swept headline for (3, ep 1), got: {headline}"
        );
        let badge = proj
            .get("fault_badge")
            .unwrap()
            .as_str()
            .unwrap_or_else(|_| panic!("{engine}: fault_badge must be non-null at t=17"));
        assert!(
            badge.contains("SAFETY FAULT")
                && badge.contains("live object swept")
                && badge.contains("(3, ep 1)"),
            "{engine}: unexpected fault_badge at t=17: {badge}"
        );
        let alert = proj
            .get("assertive_alert")
            .unwrap()
            .as_str()
            .unwrap_or_else(|_| panic!("{engine}: assertive_alert must be non-null at t=17"));
        assert!(
            alert.contains("SAFETY FAULT")
                && alert.contains("live object swept")
                && alert.contains("(3, ep 1)"),
            "{engine}: unexpected assertive_alert at t=17: {alert}"
        );

        let facts = proj.get("facts").unwrap().as_array().unwrap();
        let has_level2_swept = facts.iter().any(|f| {
            let fo = f.as_object().unwrap();
            fo.get("level").unwrap().as_i64().unwrap()
                == i64::from(FactLevel::SafetyViolation.as_u8())
                && fo.get("kind").unwrap().as_str().unwrap() == "SafetySweptLive"
                && fo
                    .get("summary")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .contains("Live object swept")
                && fo
                    .get("summary")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .contains("(3, ep 1)")
        });
        assert!(
            has_level2_swept,
            "{engine}: expected level-2 SafetySweptLive 'Live object swept' fact at t=17, got: {facts:?}"
        );
        for f in facts {
            let sum = f
                .as_object()
                .unwrap()
                .get("summary")
                .unwrap()
                .as_str()
                .unwrap();
            assert!(
                !sum.contains("persistent invalid reference to swept slot"),
                "{engine}: t=17 must not misclassify newly swept live object as persistent: {sum}"
            );
            assert!(
                !sum.contains("verified safe") && !sum.contains("0 safety faults observed"),
                "{engine}: contradictory fact at t=17: {sum}"
            );
        }
    };

    assert_reused_slot_t17(fixed_t17, "FixedEngine");
    assert_reused_slot_t17(native_t17, "native SimSession");
    assert_eq!(
        fixed_t17.get("projection"),
        native_t17.get("projection"),
        "FixedEngine and native SimSession projections must agree 100% at t=17"
    );
    assert_eq!(h.run(|eng, spans| eng.free_session(spans, sid)), 1);

    // Control: A frame-0 dangling reference that remains reachable at t=1 MUST still
    // be suppressed from level-2 announcements (null badge & alert) in BOTH FixedEngine and native!
    let dangling_control_json = r#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":4,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[{"slot":3,"epoch":777},null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":1}}],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"ComputeStep","fiber":0}]],"actor_slots":["M0"]}"#;
    assert_eq!(
        h.run(|eng, spans| eng.load_replay_json(
            spans,
            dangling_control_json.as_bytes(),
            true,
            false
        )),
        1
    );
    let sid_dangling_control = json_session_id(&h.last_json());
    assert_eq!(
        h.run(|eng, spans| eng.scrub_to(spans, sid_dangling_control, 1)),
        1
    );
    let fixed_dangling_control_json = h.last_json();
    let fixed_dangling_control = json_data(&fixed_dangling_control_json);
    let mut native_dangling_control =
        SimSession::load_replay_json(dangling_control_json, true).unwrap();
    native_dangling_control.scrub_to(1);
    let native_dangling_control_val =
        parse_strict_json(&native_dangling_control.active_step_view_json(None)).unwrap();
    let native_dangling_control_data = native_dangling_control_val.as_object().unwrap();

    for (data, engine) in [
        (fixed_dangling_control, "FixedEngine"),
        (native_dangling_control_data, "native"),
    ] {
        let proj = data.get("projection").unwrap().as_object().unwrap();
        assert_eq!(
            proj.get("headline_level").unwrap().as_i64().unwrap(),
            i64::from(FactLevel::OperationDetail.as_u8()),
            "{engine}: control t=1 headline_level must remain OperationDetail"
        );
        assert_eq!(
            proj.get("fault_badge").unwrap(),
            &JsonValue::Null,
            "{engine}: control t=1 fault_badge must remain null"
        );
        assert_eq!(
            proj.get("assertive_alert").unwrap(),
            &JsonValue::Null,
            "{engine}: control t=1 assertive_alert must remain null"
        );
        assert!(
            proj.get("headline")
                .unwrap()
                .as_str()
                .unwrap()
                .contains("persistent invalid reference"),
            "{engine}: control t=1 headline must remain persistent invalid reference"
        );
    }
    assert_eq!(
        fixed_dangling_control.get("projection"),
        native_dangling_control_data.get("projection"),
        "FixedEngine and native control t=1 projections must agree 100%"
    );
    assert_eq!(
        h.run(|eng, spans| eng.free_session(spans, sid_dangling_control)),
        1
    );
}
