#![forbid(unsafe_code)]

use std::path::Path;

use tricolor_core::bench::{
    format_bench_report_json, format_v02_bench_suite_json, run_host_benchmark, run_v02_bench_suite,
    BenchConfig, V02BenchSuiteConfig,
};
use tricolor_core::json::parse_strict_json;
use tricolor_core::presets::PresetId;
use tricolor_core::replay::SimSession;

#[test]
fn track_b_benchmark_is_reproducible_and_strictly_excluded_from_ui_view() {
    let cfg = BenchConfig {
        preset: PresetId::NurseryCardDropSoleRefSound,
        batches: 5,
        steps_per_batch: 200,
        warmup_steps: 50,
    };
    let report = run_host_benchmark(&cfg).expect("benchmark must succeed");
    assert_eq!(report.batches, 5);
    assert_eq!(report.steps_per_batch, 200);
    assert_eq!(report.total_timed_steps, 1_000);
    assert!(report.vm_step_ns_per_op.min_ns > 0.0);
    assert!(report.vm_step_ns_per_op.min_ns <= report.vm_step_ns_per_op.median_ns);
    assert!(report.vm_step_ns_per_op.median_ns <= report.vm_step_ns_per_op.p95_ns);
    assert!(report.vm_step_ns_per_op.iqr_ns >= 0.0);
    assert!(report.oracle_ns_per_visited_edge.median_ns > 0.0);

    let bench_json = format_bench_report_json(&report);
    assert!(bench_json.contains("\"measured_sim_perf\""));
    assert!(bench_json.contains("\"vm_step_ns_per_op\""));
    assert!(bench_json.contains("\"oracle_ns_per_visited_edge\""));

    // Strict Track A vs Track B separation: UI snapshot JSON never contains Track B host timings!
    let ui_session = SimSession::load_preset_for_ui(PresetId::NurseryCardDropSoleRefSound, None)
        .expect("UI session");
    let ui_json = ui_session.active_step_view_json(None);
    let parsed_ui = parse_strict_json(&ui_json).expect("strict UI JSON");
    assert!(parsed_ui.as_object().is_ok());
    assert!(!ui_json.contains("measured_sim_perf"));
    assert!(!ui_json.contains("vm_step_ns_per_op"));
    assert!(!ui_json.contains("oracle_ns_per_visited_edge"));
}

#[test]
fn v02_benchmark_suite_reports_sound_track_a_and_track_b_without_ui_leakage() {
    let cfg = V02BenchSuiteConfig {
        batches: 3,
        steps_per_batch: 150,
        warmup_steps: 30,
    };
    let suite = run_v02_bench_suite(&cfg).expect("v02 bench suite must succeed");
    assert!(suite.all_sound);
    assert_eq!(suite.track_b_workloads.len(), 3);
    assert_eq!(suite.track_a_pacing_mmu.len(), 3);
    assert!(suite.card_shift_3_old_slots_scanned > suite.card_shift_2_old_slots_scanned);

    for workload in &suite.track_b_workloads {
        assert!(workload.vm_step_ns_per_op.median_ns > 0.0);
        assert!(workload.oracle_ns_per_visited_edge.median_ns > 0.0);
    }
    for strat in &suite.track_a_pacing_mmu {
        assert_eq!(strat.safety_faults, 0);
        assert_eq!(strat.precision_faults, 0);
        assert!(strat.total_steps > 0);
    }

    let json = format_v02_bench_suite_json(&suite);
    assert!(json.contains("\"suite\":\"v02\""));
    assert!(json.contains("\"all_sound\":true"));
    assert!(json.contains("\"track_b_host_throughput\""));
    assert!(json.contains("\"track_a_deterministic_pacing_mmu\""));

    // Confirm UI views still strictly exclude all Track B host throughput fields.
    let ui_session = SimSession::load_preset_for_ui(PresetId::LostObjectUaf, None).expect("UI");
    let ui_json = ui_session.active_step_view_json(None);
    assert!(!ui_json.contains("track_b_host_throughput"));
    assert!(!ui_json.contains("vm_step_ns_per_op"));
    assert!(!ui_json.contains("oracle_ns_per_visited_edge"));
}

#[test]
fn portable_scripts_exist_and_no_github_dir_exists() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(!root.join(".github").exists());
    for rel in [
        "scripts/verify.sh",
        "scripts/clean-clone-check.sh",
        "scripts/audit-online.sh",
    ] {
        let p = root.join(rel);
        assert!(p.is_file(), "missing portable script {rel}");
    }
}
