#![forbid(unsafe_code)]

use tricolor_core::arena::{AllocMarkColor, ObjRef};
use tricolor_core::json::parse_strict_json;
use tricolor_core::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use tricolor_core::presets::PresetId;
use tricolor_core::replay::{cells_catalog_json, SimError, SimSession, MAX_HISTORY_BYTES};
use tricolor_core::vm::LegalMutatorOp;

#[test]
fn session_interactive_stepping_fork_edit_and_view_json_at_t10() {
    let mut session = SimSession::load_preset_for_ui(PresetId::LostObjectUaf, None)
        .expect("load T1 for visual UI");
    // T1 opens graph-first at step t = 10.
    assert_eq!(session.cursor(), 10);
    assert_eq!(session.steps().len(), 22); // steps 0..=21

    let snap_10_json = session.active_step_view_json(None);
    let parsed_10 = parse_strict_json(&snap_10_json).expect("valid step 10 JSON");
    let root_10 = parsed_10.as_object().expect("obj");
    assert_eq!(
        root_10.get("step_index").and_then(|v| v.as_i64().ok()),
        Some(10)
    );
    assert_eq!(
        root_10.get("stage_mode").and_then(|v| v.as_str().ok()),
        Some("graph")
    );
    let why_10 = root_10
        .get("why_line")
        .and_then(|v| v.as_str().ok())
        .expect("why_line");
    assert!(!why_10.is_empty());

    // Scrub back to step 6 (`M0` Running) and apply a capability-legal mutator edit -> forks future!
    session.scrub_to(6);
    assert_eq!(session.cursor(), 6);
    let edited = session
        .apply_legal_mutator_edit(LegalMutatorOp::ComputeStep { fiber: 0 })
        .expect("legal edit at t=6 must fork cleanly")
        .clone();
    assert_eq!(edited.step_index, 7);
    assert_eq!(
        session.steps().len(),
        8,
        "future steps > 6 must be truncated on fork"
    );

    // Export forked session to JSON & base64url and verify exact per-step BLAKE3-256 reload parity!
    let expected_digest = edited.state_digest_hex;
    let exported_b64 = session.export_replay_base64url().expect("b64 export");
    let reloaded = SimSession::load_replay_base64url(&exported_b64, true).expect("reload forked");
    assert_eq!(reloaded.steps().len(), session.steps().len());
    for idx in 0..session.steps().len() {
        assert_eq!(
            reloaded.steps()[idx].state_digest_hex,
            session.steps()[idx].state_digest_hex,
            "per-step forked reload mismatch at step {idx}"
        );
    }
    assert_eq!(reloaded.active_snapshot().state_digest_hex, expected_digest);

    // Step scheduled forward without panic.
    let stepped = session.step_scheduled().expect("step scheduled");
    assert_eq!(stepped.step_index, 8);
}

#[test]
fn t4_address_strip_park_reasons_history_cap_and_40_cell_catalog() {
    // 1. T4 generational preset emits `stage_mode == "address_strip"` with Nursery + Card metadata!
    let t4 = SimSession::load_preset_for_ui(PresetId::NurseryCardDropSoleRefSound, None)
        .expect("load T4 sound");
    let t4_val = parse_strict_json(&t4.active_step_view_json(None)).expect("parse T4 JSON");
    let t4_obj = t4_val.as_object().expect("obj");
    assert_eq!(
        t4_obj.get("stage_mode").and_then(|v| v.as_str().ok()),
        Some("address_strip")
    );
    assert!(t4_obj.get("generational_view").is_some());

    // 2. Disabled control reasons at parked safepoint (`T1` step 2: `M0` parked for `MarkStart`)!
    let mut t1 = SimSession::load_preset_for_ui(PresetId::LostObjectUaf, None).expect("T1");
    t1.scrub_to(2);
    let s2_val = parse_strict_json(&t1.active_step_view_json(None)).expect("parse s2");
    let m_ctrls = s2_val
        .as_object()
        .ok()
        .and_then(|o| o.get("mutator_controls"))
        .and_then(|v| v.as_array().ok())
        .expect("mutator_controls");
    let m0_ctrl = m_ctrls[0].as_object().expect("m0 ctrl");
    assert_eq!(
        m0_ctrl.get("enabled").and_then(|v| v.as_bool().ok()),
        Some(false)
    );
    assert!(m0_ctrl
        .get("reason")
        .and_then(|v| v.as_str().ok())
        .is_some_and(|r| r.contains("parked") && r.contains("MarkStart")));

    // 3. Step-by-step history budget fails closed when stepping would exceed resident budget!
    let pol = CollectorPolicy {
        barrier: HeapBarrierKind::Go18HybridConditional,
        root_scan: RootScanMode::AtomicAllStacksStw,
        mark_term_rescan_stacks: false,
        alloc_color_during_mark: AllocMarkColor::Black,
    };
    let mut empty_tape = tricolor_core::presets::build_preset(PresetId::SafepointTtspPolled).tape;
    empty_tape.actor_slots.clear();
    let init_resident_bytes =
        SimSession::from_tape_with_budget(empty_tape.clone(), pol, true, MAX_HISTORY_BYTES)
            .expect("probe initial resident bytes")
            .history_bytes_used();
    assert!(init_resident_bytes > 960);
    let mut tiny_budget_session =
        SimSession::from_tape_with_budget(empty_tape, pol, true, init_resident_bytes + 64)
            .expect("initial step fits in one-step resident budget");
    let step_err = tiny_budget_session
        .step_mutator(0)
        .expect_err("stepping past one-step resident budget must fail closed");
    assert!(matches!(
        step_err,
        SimError::HistoryByteBudgetExceeded { .. }
    ));
    assert_eq!(tiny_budget_session.steps().len(), 1);
    let _ = MAX_HISTORY_BYTES;
    let _ = ObjRef { slot: 0, epoch: 1 };

    // 4. 40-cell catalog lists 16 SOUND and 24 UNSOUND cells with witness IDs!
    let cat_val = parse_strict_json(&cells_catalog_json()).expect("parse 40-cell catalog");
    let cells = cat_val.as_array().expect("40 cells array");
    assert_eq!(cells.len(), 40);
    let sound_n = cells
        .iter()
        .filter(|c| {
            c.as_object()
                .ok()
                .and_then(|o| o.get("sound"))
                .and_then(|v| v.as_bool().ok())
                == Some(true)
        })
        .count();
    assert_eq!(sound_n, 16);
}
