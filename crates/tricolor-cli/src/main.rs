#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::ExitCode;

use tricolor_core::arena::AllocMarkColor;
use tricolor_core::barrier_verifier::{format_barrier_verification_json, run_barrier_verification};
use tricolor_core::bench::{format_bench_report_json, run_host_benchmark, BenchConfig};
use tricolor_core::counterfactual::compare_counterfactual;
use tricolor_core::fuzz::{
    format_fuzz_report_json, format_generational_fuzz_report_json, run_fuzz_suite,
    run_generational_fuzz_suite, FuzzConfig, GenerationalFuzzConfig,
};
use tricolor_core::pacer::{
    compare_pacing_strategies, format_pacing_comparison_json, format_pacing_report_json,
    run_paced_simulation, PacingStrategy, PacingWorkloadConfig,
};
use tricolor_core::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use tricolor_core::presets::{build_preset, PresetId};
use tricolor_core::replay::{
    format_corpus_summary_json, format_run_report_detailed_json, run_preset_session,
    verify_corpus_dir, verify_official_corpus_dir, SimSession,
};

fn usage() -> &'static str {
    "Usage:\n  \
     tricolor-cli run --preset <id> [--barrier <none|dijkstra|yuasa|hybrid-unconditional|go18-hybrid>] \
     [--root-scan <atomic|incremental>] [--rescan <true|false>] [--alloc-color <white|black>] \
     [--include-steps] [--compare-barrier <barrier>] [--compare-root-scan <atomic|incremental>] \
     [--compare-rescan <true|false>] [--compare-alloc-color <white|black>] [--json]\n  \
     tricolor-cli verify-corpus --fixtures-dir <dir> [--generic] [--json]\n  \
     tricolor-cli verify-barriers [--json]\n  \
     tricolor-cli pace [--seed <u64|0xhex>] [--strategy <stw-batch|fixed|assist|compare>] \
     [--card-shift <2|3>] [--total-slots <n>] [--nursery-slots <n>] [--mutator-ops <n>] \
     [--max-steps <n>] [--barrier <none|dijkstra|yuasa|hybrid-unconditional|go18-hybrid>] [--json]\n  \
     tricolor-cli fuzz [--generational] [--seed <u64|0xhex>] [--completed-schedules <n>] [--negative-controls] \
     [--max-slots <n>] [--max-steps <n>] [--retain-failures-dir <dir>] [--json]\n  \
     tricolor-cli bench [--preset <id>] [--batches <n>] [--steps-per-batch <n>] [--warmup-steps <n>] [--json]\n"
}

fn parse_barrier(raw: &str) -> Result<HeapBarrierKind, String> {
    match raw {
        "none" | "None" => Ok(HeapBarrierKind::None),
        "dijkstra" | "DijkstraInsert" => Ok(HeapBarrierKind::DijkstraInsert),
        "yuasa" | "YuasaDelete" => Ok(HeapBarrierKind::YuasaDelete),
        "hybrid-unconditional" | "HybridUnconditional" => Ok(HeapBarrierKind::HybridUnconditional),
        "go18-hybrid" | "Go18HybridConditional" => Ok(HeapBarrierKind::Go18HybridConditional),
        other => Err(format!("unknown --barrier value: {other}")),
    }
}

fn parse_root_scan(raw: &str) -> Result<RootScanMode, String> {
    match raw {
        "atomic" | "AtomicAllStacksStw" => Ok(RootScanMode::AtomicAllStacksStw),
        "incremental" | "IncrementalPerFiberSafepoint" => {
            Ok(RootScanMode::IncrementalPerFiberSafepoint)
        }
        other => Err(format!("unknown --root-scan value: {other}")),
    }
}

fn parse_bool(flag: &str, raw: &str) -> Result<bool, String> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("invalid boolean for {flag}: {other}")),
    }
}

fn parse_alloc_color(raw: &str) -> Result<AllocMarkColor, String> {
    match raw {
        "white" | "White" => Ok(AllocMarkColor::White),
        "black" | "Black" => Ok(AllocMarkColor::Black),
        other => Err(format!("unknown --alloc-color value: {other}")),
    }
}

fn run_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut preset_raw: Option<String> = None;
    let mut barrier_override: Option<HeapBarrierKind> = None;
    let mut root_scan_override: Option<RootScanMode> = None;
    let mut rescan_override: Option<bool> = None;
    let mut alloc_color_override: Option<AllocMarkColor> = None;
    let mut include_steps = false;
    let mut compare_barrier: Option<HeapBarrierKind> = None;
    let mut compare_root_scan: Option<RootScanMode> = None;
    let mut compare_rescan: Option<bool> = None;
    let mut compare_alloc_color: Option<AllocMarkColor> = None;
    let mut json_out = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--preset" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --preset".to_string())?;
                preset_raw = Some(val.clone());
            }
            "--barrier" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --barrier".to_string())?;
                barrier_override = Some(parse_barrier(val)?);
            }
            "--root-scan" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --root-scan".to_string())?;
                root_scan_override = Some(parse_root_scan(val)?);
            }
            "--rescan" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --rescan".to_string())?;
                rescan_override = Some(parse_bool("--rescan", val)?);
            }
            "--alloc-color" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --alloc-color".to_string())?;
                alloc_color_override = Some(parse_alloc_color(val)?);
            }
            "--include-steps" => {
                include_steps = true;
            }
            "--compare-barrier" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --compare-barrier".to_string())?;
                compare_barrier = Some(parse_barrier(val)?);
            }
            "--compare-root-scan" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --compare-root-scan".to_string())?;
                compare_root_scan = Some(parse_root_scan(val)?);
            }
            "--compare-rescan" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --compare-rescan".to_string())?;
                compare_rescan = Some(parse_bool("--compare-rescan", val)?);
            }
            "--compare-alloc-color" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --compare-alloc-color".to_string())?;
                compare_alloc_color = Some(parse_alloc_color(val)?);
            }
            "--json" => {
                json_out = true;
            }
            other => return Err(format!("unexpected argument to `run`: {other}")),
        }
        idx += 1;
    }

    let preset_name = preset_raw.ok_or_else(|| "--preset <id> is required".to_string())?;
    let preset_id = PresetId::from_slug(&preset_name)
        .ok_or_else(|| format!("unknown preset `{preset_name}`"))?;
    let spec = build_preset(preset_id);

    let policy = CollectorPolicy {
        barrier: barrier_override.unwrap_or(spec.default_policy.barrier),
        root_scan: root_scan_override.unwrap_or(spec.default_policy.root_scan),
        mark_term_rescan_stacks: rescan_override
            .unwrap_or(spec.default_policy.mark_term_rescan_stacks),
        alloc_color_during_mark: alloc_color_override
            .unwrap_or(spec.default_policy.alloc_color_during_mark),
    };

    let report = run_preset_session(preset_id, Some(policy))
        .map_err(|err| format!("simulation error: {err}"))?;

    let cf_diff = if let Some(alt_b) = compare_barrier {
        let session = SimSession::load_preset(preset_id, Some(policy))
            .map_err(|err| format!("session error: {err}"))?;
        let alt_policy = CollectorPolicy {
            barrier: alt_b,
            root_scan: compare_root_scan.unwrap_or(policy.root_scan),
            mark_term_rescan_stacks: compare_rescan.unwrap_or(policy.mark_term_rescan_stacks),
            alloc_color_during_mark: compare_alloc_color.unwrap_or(policy.alloc_color_during_mark),
        };
        Some(
            compare_counterfactual(session.tape(), policy, alt_policy)
                .map_err(|err| format!("counterfactual error: {err}"))?,
        )
    } else {
        None
    };

    if json_out {
        println!(
            "{}",
            format_run_report_detailed_json(&report, include_steps, cf_diff.as_ref())
        );
    } else {
        println!(
            "preset={} steps={} safety_faults={} precision_faults={} final_digest={}",
            preset_id.as_slug(),
            report.total_steps,
            report.detected_safety_faults.len(),
            report.precision_faults.len(),
            report.final_digest_hex
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn verify_corpus_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut fixtures_dir: Option<String> = None;
    let mut generic_mode = false;
    let mut json_out = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--fixtures-dir" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --fixtures-dir".to_string())?;
                fixtures_dir = Some(val.clone());
            }
            "--generic" => {
                generic_mode = true;
            }
            "--json" => {
                json_out = true;
            }
            other => return Err(format!("unexpected argument to `verify-corpus`: {other}")),
        }
        idx += 1;
    }

    let dir_str = fixtures_dir.ok_or_else(|| "--fixtures-dir <dir> is required".to_string())?;
    let dir_path = Path::new(&dir_str);
    if !dir_path.is_dir() {
        return Err(format!("fixtures directory does not exist: {dir_str}"));
    }

    let summary = if generic_mode {
        verify_corpus_dir(dir_path)
    } else {
        verify_official_corpus_dir(dir_path)
    }
    .map_err(|err| format!("corpus error: {err}"))?;

    if json_out {
        println!("{}", format_corpus_summary_json(&summary));
    } else {
        for item in &summary.results {
            if item.passed {
                println!("PASS {} ({})", item.fixture_id, item.file_name);
            } else {
                println!(
                    "FAIL {} ({}): {}",
                    item.fixture_id,
                    item.file_name,
                    item.failure_reason.as_deref().unwrap_or("unknown failure")
                );
            }
        }
        println!(
            "corpus summary: {}/{} passed ({} policy runs, {} counterfactuals, {} unsound cells)",
            summary.passed_count,
            summary.total_count,
            summary.policy_runs_verified,
            summary.counterfactual_checks_verified,
            summary.distinct_unsound_cells_verified
        );
    }

    if summary.passed_count == summary.total_count && summary.total_count > 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn verify_barriers_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut json_out = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json_out = true,
            other => return Err(format!("unexpected argument to `verify-barriers`: {other}")),
        }
    }

    let report =
        run_barrier_verification().map_err(|err| format!("barrier verify error: {err}"))?;
    if json_out {
        println!("{}", format_barrier_verification_json(&report));
    } else {
        println!(
            "verify-barriers baselines_sound={} mutants_killed={}/{} kill_rate_bps={} global_delete_probe_faults={}",
            report.all_baselines_sound,
            report.mutants_killed,
            report.mutants_tested,
            report.kill_rate_bps,
            report.global_delete_probe.safety_faults,
        );
    }

    if report.is_green() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn default_policy_for_barrier(barrier: HeapBarrierKind) -> CollectorPolicy {
    match barrier {
        HeapBarrierKind::DijkstraInsert => CollectorPolicy {
            barrier,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: true,
            alloc_color_during_mark: AllocMarkColor::White,
        },
        HeapBarrierKind::None
        | HeapBarrierKind::YuasaDelete
        | HeapBarrierKind::HybridUnconditional
        | HeapBarrierKind::Go18HybridConditional => CollectorPolicy {
            barrier,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: false,
            alloc_color_during_mark: AllocMarkColor::Black,
        },
    }
}

fn pace_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut cfg = PacingWorkloadConfig::default();
    let mut strategy_raw = "compare".to_string();
    let mut json_out = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--seed" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --seed".to_string())?;
                cfg.seed = parse_u64_seed(val)?;
            }
            "--strategy" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --strategy".to_string())?;
                strategy_raw = val.clone();
            }
            "--card-shift" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --card-shift".to_string())?;
                cfg.card_shift = val
                    .parse::<u8>()
                    .map_err(|_| format!("invalid --card-shift: {val}"))?;
            }
            "--total-slots" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --total-slots".to_string())?;
                cfg.total_slots = val
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --total-slots: {val}"))?;
            }
            "--nursery-slots" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --nursery-slots".to_string())?;
                cfg.nursery_slots = val
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --nursery-slots: {val}"))?;
            }
            "--mutator-ops" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --mutator-ops".to_string())?;
                cfg.target_mutator_ops = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --mutator-ops: {val}"))?;
            }
            "--max-steps" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --max-steps".to_string())?;
                cfg.max_steps = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-steps: {val}"))?;
            }
            "--barrier" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --barrier".to_string())?;
                cfg.policy = default_policy_for_barrier(parse_barrier(val)?);
            }
            "--json" => {
                json_out = true;
            }
            other => return Err(format!("unexpected argument to `pace`: {other}")),
        }
        idx += 1;
    }

    match strategy_raw.as_str() {
        "compare" => {
            cfg.validate()?;
            let cmp = compare_pacing_strategies(&cfg)?;
            if json_out {
                println!("{}", format_pacing_comparison_json(&cmp));
            } else {
                println!(
                    "pace compare seed=0x{:016x} stw_burst={} assist_burst={} shift2_scanned={} shift3_scanned={} is_green={}",
                    cmp.seed,
                    cmp.stw_batch.max_contiguous_gc_burst_ops,
                    cmp.proportional_assist.max_contiguous_gc_burst_ops,
                    cmp.card_shift_2.old_slots_scanned,
                    cmp.card_shift_3.old_slots_scanned,
                    cmp.is_green(),
                );
            }
            if cmp.is_green() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        "stw-batch" | "fixed" | "assist" => {
            cfg.strategy = match strategy_raw.as_str() {
                "stw-batch" => PacingStrategy::default_stw_batch(),
                "fixed" => PacingStrategy::default_fixed_interleave(),
                _ => PacingStrategy::default_proportional_assist(),
            };
            cfg.validate()?;
            let rep = run_paced_simulation(&cfg)?;
            if json_out {
                println!("{}", format_pacing_report_json(&rep));
            } else {
                println!(
                    "pace strategy={} stop={} steps={} mutator_ops={} major={} minor={} burst={} safety_faults={} precision_faults={}",
                    rep.strategy_name,
                    rep.stop_reason.as_str(),
                    rep.total_steps,
                    rep.mutator_ops_completed,
                    rep.major_cycles_completed,
                    rep.minor_scavenges_completed,
                    rep.max_contiguous_gc_burst_ops,
                    rep.safety_faults,
                    rep.precision_faults,
                );
            }
            if rep.is_sound_green() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        other => Err(format!("unknown --strategy value: {other}")),
    }
}

fn parse_u64_seed(raw: &str) -> Result<u64, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex seed: {raw}"))
    } else {
        raw.parse::<u64>()
            .map_err(|_| format!("invalid integer seed: {raw}"))
    }
}

fn fuzz_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut generational = false;
    let mut seed: u64 = 0x5EED_2026;
    let mut completed_schedules: u32 = 10_000;
    let mut negative_controls = false;
    let mut max_slots: u16 = 32;
    let mut max_steps: u32 = 512;
    let mut retain_dir: Option<String> = None;
    let mut json_out = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--generational" => {
                generational = true;
            }
            "--seed" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --seed".to_string())?;
                seed = parse_u64_seed(val)?;
            }
            "--completed-schedules" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --completed-schedules".to_string())?;
                completed_schedules = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --completed-schedules: {val}"))?;
            }
            "--negative-controls" => {
                negative_controls = true;
            }
            "--max-slots" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --max-slots".to_string())?;
                max_slots = val
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --max-slots: {val}"))?;
            }
            "--max-steps" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --max-steps".to_string())?;
                max_steps = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-steps: {val}"))?;
            }
            "--retain-failures-dir" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --retain-failures-dir".to_string())?;
                retain_dir = Some(val.clone());
            }
            "--json" => {
                json_out = true;
            }
            other => return Err(format!("unexpected argument to `fuzz`: {other}")),
        }
        idx += 1;
    }

    if generational {
        let gcfg = GenerationalFuzzConfig {
            seed,
            completed_cycles: completed_schedules,
            max_steps: max_steps.max(600),
        };
        let report =
            run_generational_fuzz_suite(&gcfg).map_err(|err| format!("fuzz error: {err}"))?;
        if json_out {
            println!("{}", format_generational_fuzz_report_json(&report));
        } else {
            println!(
                "generational-fuzz seed=0x{:016x} cycles={} minor={} major={} deferred={} transitive={} incomplete={} safety_faults={} precision_faults={}",
                report.seed,
                report.completed_generational_cycles,
                report.minor_scavenges_completed,
                report.major_cycles_completed,
                report.deferred_minors_observed,
                report.transitive_promotions_observed,
                report.incomplete_schedules,
                report.safety_faults,
                report.precision_faults,
            );
        }
        return if report.is_green(&gcfg) {
            Ok(ExitCode::SUCCESS)
        } else {
            Ok(ExitCode::from(1))
        };
    }

    let cfg = FuzzConfig {
        seed,
        completed_schedules,
        negative_controls,
        max_slots,
        max_steps,
    };
    let report = run_fuzz_suite(&cfg, retain_dir.as_deref().map(Path::new))
        .map_err(|err| format!("fuzz error: {err}"))?;

    if json_out {
        println!("{}", format_fuzz_report_json(&report));
    } else {
        println!(
            "fuzz seed=0x{:016x} completed={} cycles={} oom={} timeout={} incomplete={} safety_faults={} precision_faults={} neg_controls={}/{}",
            report.seed,
            report.completed_sweep_schedules,
            report.total_completed_major_cycles,
            report.oom_schedules,
            report.timeout_schedules,
            report.incomplete_schedules,
            report.sound_safety_faults,
            report.sound_precision_faults,
            report.negative_controls_caught,
            report.negative_controls_tested,
        );
    }

    if report.is_green(&cfg) {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn bench_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut preset_raw = "nursery-card-table".to_string();
    let mut batches: u32 = 30;
    let mut steps_per_batch: u32 = 5_000;
    let mut warmup_steps: u32 = 500;
    let mut json_out = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--preset" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --preset".to_string())?;
                preset_raw = val.clone();
            }
            "--batches" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --batches".to_string())?;
                batches = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --batches: {val}"))?;
            }
            "--steps-per-batch" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --steps-per-batch".to_string())?;
                steps_per_batch = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --steps-per-batch: {val}"))?;
            }
            "--warmup-steps" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --warmup-steps".to_string())?;
                warmup_steps = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --warmup-steps: {val}"))?;
            }
            "--json" => {
                json_out = true;
            }
            other => return Err(format!("unexpected argument to `bench`: {other}")),
        }
        idx += 1;
    }

    let preset =
        PresetId::from_slug(&preset_raw).ok_or_else(|| format!("unknown preset `{preset_raw}`"))?;
    let cfg = BenchConfig {
        preset,
        batches,
        steps_per_batch,
        warmup_steps,
    };
    let report = run_host_benchmark(&cfg).map_err(|err| format!("bench error: {err}"))?;

    if json_out {
        println!("{}", format_bench_report_json(&report));
    } else {
        println!(
            "bench preset={} batches={} steps_per_batch={} median_step_ns={:.2} median_oracle_edge_ns={:.2}",
            report.preset_slug,
            report.batches,
            report.steps_per_batch,
            report.vm_step_ns_per_op.median_ns,
            report.oracle_ns_per_visited_edge.median_ns,
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(subcmd) = args.first().map(String::as_str) else {
        eprintln!("{}", usage());
        return ExitCode::from(2);
    };

    let outcome = match subcmd {
        "run" => run_cmd(&args[1..]),
        "verify-corpus" => verify_corpus_cmd(&args[1..]),
        "verify-barriers" => verify_barriers_cmd(&args[1..]),
        "pace" => pace_cmd(&args[1..]),
        "fuzz" => fuzz_cmd(&args[1..]),
        "bench" => bench_cmd(&args[1..]),
        "--help" | "-h" | "help" => {
            print!("{}", usage());
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown subcommand `{other}`\n{}", usage())),
    };

    match outcome {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_flag_parsers_accept_canonical_and_slug_forms() {
        assert_eq!(parse_barrier("none"), Ok(HeapBarrierKind::None));
        assert_eq!(parse_barrier("yuasa"), Ok(HeapBarrierKind::YuasaDelete));
        assert_eq!(
            parse_barrier("go18-hybrid"),
            Ok(HeapBarrierKind::Go18HybridConditional)
        );
        assert!(parse_barrier("invalid").is_err());
        assert_eq!(
            parse_root_scan("atomic"),
            Ok(RootScanMode::AtomicAllStacksStw)
        );
        assert_eq!(
            parse_root_scan("incremental"),
            Ok(RootScanMode::IncrementalPerFiberSafepoint)
        );
        assert_eq!(parse_alloc_color("white"), Ok(AllocMarkColor::White));
        assert_eq!(parse_alloc_color("Black"), Ok(AllocMarkColor::Black));
    }

    #[test]
    fn cli_run_cmd_executes_preset_and_counterfactual_comparison() {
        let args = vec![
            "--preset".to_string(),
            "lost-object-uaf".to_string(),
            "--barrier".to_string(),
            "none".to_string(),
            "--include-steps".to_string(),
            "--compare-barrier".to_string(),
            "yuasa".to_string(),
            "--json".to_string(),
        ];
        assert_eq!(run_cmd(&args), Ok(ExitCode::SUCCESS));
    }

    #[test]
    fn cli_verify_corpus_succeeds_on_official_fixtures_and_rejects_missing_dir() {
        let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
        let args = vec![
            "--fixtures-dir".to_string(),
            fixtures_dir.to_string_lossy().into_owned(),
            "--json".to_string(),
        ];
        assert_eq!(verify_corpus_cmd(&args), Ok(ExitCode::SUCCESS));
        assert!(verify_corpus_cmd(&["--fixtures-dir".into(), "/nonexistent/dir".into()]).is_err());
    }

    #[test]
    fn cli_bench_cmd_runs_and_emits_track_b_json() {
        let args = vec![
            "--preset".into(),
            "nursery-card-table".into(),
            "--batches".into(),
            "3".into(),
            "--steps-per-batch".into(),
            "100".into(),
            "--warmup-steps".into(),
            "20".into(),
            "--json".into(),
        ];
        assert_eq!(bench_cmd(&args), Ok(ExitCode::SUCCESS));
    }

    #[test]
    fn cli_verify_barriers_cmd_succeeds_and_rejects_unknown_flag() {
        assert_eq!(
            verify_barriers_cmd(&["--json".into()]),
            Ok(ExitCode::SUCCESS)
        );
        assert!(verify_barriers_cmd(&["--bogus".into()]).is_err());
    }

    #[test]
    fn cli_pace_cmd_compares_strategies_and_rejects_invalid_bounds() {
        let args = vec![
            "--strategy".into(),
            "compare".into(),
            "--seed".into(),
            "0x5EED2026".into(),
            "--json".into(),
        ];
        assert_eq!(pace_cmd(&args), Ok(ExitCode::SUCCESS));
        assert!(pace_cmd(&["--mutator-ops".into(), "4097".into()]).is_err());
        assert!(pace_cmd(&["--card-shift".into(), "4".into()]).is_err());
    }
}
