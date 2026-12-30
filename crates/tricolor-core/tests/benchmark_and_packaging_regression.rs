#![forbid(unsafe_code)]

use std::path::Path;

use tricolor_core::bench::{format_bench_report_json, run_host_benchmark, BenchConfig};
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
