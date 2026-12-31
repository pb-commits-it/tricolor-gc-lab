#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use tricolor_core::arena::AllocMarkColor;
use tricolor_core::barrier_verifier::{format_barrier_verification_json, run_barrier_verification};
use tricolor_core::bench::{
    format_bench_report_json, format_v02_bench_suite_json, run_host_benchmark, run_v02_bench_suite,
    BenchConfig, V02BenchSuiteConfig,
};
use tricolor_core::counterfactual::{compare_counterfactual, resimulate_for_policy};
use tricolor_core::fuzz::{
    format_fuzz_report_json, format_generational_fuzz_report_json, run_fuzz_suite,
    run_generational_fuzz_suite, FuzzConfig, GenerationalFuzzConfig,
};
use tricolor_core::invariant_verifier::{
    format_invariant_certificate_json, format_single_run_invariants_json,
    run_invariant_certificate, verify_preset_invariants, DEFAULT_EXHAUSTIVE_DEPTH,
};
use tricolor_core::json::{serialize_json, JsonValue};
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
use tricolor_core::stress_fuzz::{
    format_stress_fuzz_report_json, run_stress_fuzz_suite, StressFuzzConfig,
};
use tricolor_core::trace_analyzer::{
    analyze_tape_latency, export_heap_graph_trace, format_tail_latency_report_json,
    format_trace_replay_report_json, parse_and_replay_trace_v2_json,
    serialize_trace_v2_json_bounded, MAX_TRACE_V2_BYTES,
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
     tricolor-cli trace export --preset <id> [--barrier <...>] [--out <path>] [--json]\n  \
     tricolor-cli trace replay --in <path> [--expect-root <64-lowercase-hex>] [--json]\n  \
     tricolor-cli trace analyze --preset <id> [--barrier <...>] [--windows <csv>] [--json]\n  \
     tricolor-cli verify-invariants [--seed <u64|0xhex>] [--schedules-per-cell <n>] \
     [--exhaustive-depth <n>] [--preset <id>] [--barrier <...>] [--root-scan <...>] \
     [--rescan <true|false>] [--alloc-color <white|black>] [--json]\n  \
     tricolor-cli stress [--seed <u64|0xhex>] [--iterations <n>] [--negative-controls] [--json]\n  \
     tricolor-cli fuzz [--generational] [--seed <u64|0xhex>] [--completed-schedules <n>] [--negative-controls] \
     [--max-slots <n>] [--max-steps <n>] [--retain-failures-dir <dir>] [--json]\n  \
     tricolor-cli bench [--preset <id>] [--suite <v02>] [--batches <n>] [--steps-per-batch <n>] [--warmup-steps <n>] [--json]\n"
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

fn resolve_preset_and_policy(
    preset_slug: &str,
    barrier_override: Option<HeapBarrierKind>,
) -> Result<(tricolor_core::counterfactual::ScheduleTape, CollectorPolicy), String> {
    let preset_id = PresetId::from_slug(preset_slug)
        .ok_or_else(|| format!("unknown preset `{preset_slug}`"))?;
    let spec = build_preset(preset_id);
    let target_policy = match barrier_override {
        Some(b) => default_policy_for_barrier(b),
        None => spec.default_policy,
    };
    let tape = if target_policy == spec.default_policy {
        spec.tape
    } else {
        let (adapted, _) =
            resimulate_for_policy(&spec.tape, Some(spec.default_policy), target_policy, true)?;
        let mut adapted_tape = spec.tape;
        adapted_tape.actor_slots = adapted.executed_actor_slots;
        adapted_tape
    };
    Ok((tape, target_policy))
}

fn parse_windows_csv(raw: &str) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return Err(format!("empty window entry in --windows `{raw}`"));
        }
        let w = trimmed
            .parse::<u32>()
            .map_err(|_| format!("invalid window integer `{trimmed}` in --windows"))?;
        out.push(w);
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
enum TraceFileReadError {
    Io(String),
    Rejected(String),
}

fn format_trace_replay_error_json(msg: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert("verified".into(), JsonValue::Bool(false));
    m.insert("error".into(), JsonValue::Str(msg.to_string()));
    serialize_json(&JsonValue::Object(m))
}

fn check_opened_regular_file_identity(
    path: &Path,
    pre_meta: &fs::Metadata,
    post_meta: &fs::Metadata,
) -> Result<(), TraceFileReadError> {
    if !post_meta.is_file() {
        return Err(TraceFileReadError::Rejected(format!(
            "trace input `{}` is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_meta.dev() != post_meta.dev() || pre_meta.ino() != post_meta.ino() {
            return Err(TraceFileReadError::Rejected(format!(
                "trace input `{}` changed identity between metadata check and open",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;
    Ok(())
}

fn read_bounded_utf8<R: Read>(reader: R, max_bytes: usize) -> Result<String, TraceFileReadError> {
    let cap_plus_one = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    let bytes_read = reader
        .take(cap_plus_one)
        .read_to_end(&mut buf)
        .map_err(|e| TraceFileReadError::Io(format!("failed reading trace input: {e}")))?;
    if bytes_read > max_bytes || buf.len() > max_bytes {
        return Err(TraceFileReadError::Rejected(format!(
            "trace input exceeds {max_bytes}-byte cap"
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| TraceFileReadError::Rejected(format!("trace input is not valid UTF-8: {e}")))
}

#[cfg(unix)]
const fn unix_nonblocking_open_flags() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
        )
    ))]
    {
        // Linux generic <asm-generic/fcntl.h>: O_NONBLOCK | O_NOCTTY
        0x800 | 0x100
    }
    #[cfg(target_os = "macos")]
    {
        // macOS <sys/fcntl.h>: O_NONBLOCK | O_NOCTTY
        0x0004 | 0x20000
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
            )
        ),
        target_os = "macos"
    )))]
    {
        0
    }
}

fn open_trace_file_nonblocking(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_nonblocking_open_flags());
    }
    opts.open(path)
}

fn read_regular_trace_file_with_hook<F>(
    path: &Path,
    max_bytes: usize,
    after_pre_stat: F,
) -> Result<String, TraceFileReadError>
where
    F: FnOnce() -> Result<(), TraceFileReadError>,
{
    let pre_meta = fs::metadata(path).map_err(|e| {
        TraceFileReadError::Io(format!(
            "failed inspecting trace file `{}`: {e}",
            path.display()
        ))
    })?;
    if !pre_meta.is_file() {
        return Err(TraceFileReadError::Rejected(format!(
            "trace input `{}` is not a regular file",
            path.display()
        )));
    }

    after_pre_stat()?;

    let file = open_trace_file_nonblocking(path).map_err(|e| {
        TraceFileReadError::Io(format!(
            "failed opening trace file `{}`: {e}",
            path.display()
        ))
    })?;
    let post_meta = file.metadata().map_err(|e| {
        TraceFileReadError::Io(format!(
            "failed inspecting opened trace file `{}`: {e}",
            path.display()
        ))
    })?;
    check_opened_regular_file_identity(path, &pre_meta, &post_meta)?;

    read_bounded_utf8(file, max_bytes)
}

#[cfg(test)]
fn read_regular_trace_file(path: &Path, max_bytes: usize) -> Result<String, TraceFileReadError> {
    read_regular_trace_file_with_hook(path, max_bytes, || Ok(()))
}

fn trace_replay_path_with_hook<F>(
    path: &Path,
    expect_root: Option<&str>,
    json_out: bool,
    after_pre_stat: F,
) -> Result<ExitCode, String>
where
    F: FnOnce() -> Result<(), TraceFileReadError>,
{
    let raw = match read_regular_trace_file_with_hook(path, MAX_TRACE_V2_BYTES, after_pre_stat) {
        Ok(raw) => raw,
        Err(TraceFileReadError::Io(msg)) => return Err(msg),
        Err(TraceFileReadError::Rejected(msg)) => {
            if json_out {
                println!("{}", format_trace_replay_error_json(&msg));
            } else {
                eprintln!("trace replay failed: {msg}");
            }
            return Ok(ExitCode::from(1));
        }
    };

    match parse_and_replay_trace_v2_json(&raw, expect_root) {
        Ok(report) => {
            if json_out {
                println!("{}", format_trace_replay_report_json(&report));
            } else {
                println!(
                    "trace replay verified={} steps={} root={}",
                    report.verified, report.steps_verified, report.trace_root_digest_hex
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            let msg = err.to_string();
            if json_out {
                println!("{}", format_trace_replay_error_json(&msg));
            } else {
                eprintln!("trace replay failed: {msg}");
            }
            Ok(ExitCode::from(1))
        }
    }
}

fn trace_cmd(args: &[String]) -> Result<ExitCode, String> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err("missing trace action (`export`, `replay`, or `analyze`)".to_string());
    };
    let rest = &args[1..];
    match action {
        "export" => {
            let mut preset_raw: Option<String> = None;
            let mut barrier_override: Option<HeapBarrierKind> = None;
            let mut out_path: Option<String> = None;
            let mut json_out = false;

            let mut idx = 0;
            while idx < rest.len() {
                match rest[idx].as_str() {
                    "--preset" => {
                        idx += 1;
                        let val = rest
                            .get(idx)
                            .ok_or_else(|| "missing value for --preset".to_string())?;
                        preset_raw = Some(val.clone());
                    }
                    "--barrier" => {
                        idx += 1;
                        let val = rest
                            .get(idx)
                            .ok_or_else(|| "missing value for --barrier".to_string())?;
                        barrier_override = Some(parse_barrier(val)?);
                    }
                    "--out" => {
                        idx += 1;
                        let val = rest
                            .get(idx)
                            .ok_or_else(|| "missing value for --out".to_string())?;
                        out_path = Some(val.clone());
                    }
                    "--json" => json_out = true,
                    other => return Err(format!("unexpected argument to `trace export`: {other}")),
                }
                idx += 1;
            }

            let preset_slug = preset_raw.ok_or_else(|| "--preset <id> is required".to_string())?;
            let (tape, policy) = resolve_preset_and_policy(&preset_slug, barrier_override)?;
            let trace = export_heap_graph_trace(&tape, policy)?;
            let payload = serialize_trace_v2_json_bounded(&trace)?;

            if let Some(ref path) = out_path {
                fs::write(path, &payload)
                    .map_err(|e| format!("failed writing trace to `{path}`: {e}"))?;
                if json_out {
                    println!(
                        "{{\"out\":\"{}\",\"bytes\":{},\"steps\":{},\"trace_root_digest_hex\":\"{}\"}}",
                        path.replace('\\', "\\\\").replace('"', "\\\""),
                        payload.len(),
                        trace.steps.len(),
                        trace.trace_root_digest_hex
                    );
                } else {
                    println!(
                        "trace export out={} bytes={} steps={} root={}",
                        path,
                        payload.len(),
                        trace.steps.len(),
                        trace.trace_root_digest_hex
                    );
                }
            } else {
                println!("{payload}");
            }
            Ok(ExitCode::SUCCESS)
        }
        "replay" => {
            let mut in_path: Option<String> = None;
            let mut expect_root: Option<String> = None;
            let mut json_out = false;

            let mut idx = 0;
            while idx < rest.len() {
                match rest[idx].as_str() {
                    "--in" => {
                        idx += 1;
                        let val = rest
                            .get(idx)
                            .ok_or_else(|| "missing value for --in".to_string())?;
                        in_path = Some(val.clone());
                    }
                    "--expect-root" => {
                        idx += 1;
                        let val = rest
                            .get(idx)
                            .ok_or_else(|| "missing value for --expect-root".to_string())?;
                        expect_root = Some(val.clone());
                    }
                    "--json" => json_out = true,
                    other => return Err(format!("unexpected argument to `trace replay`: {other}")),
                }
                idx += 1;
            }

            let path = in_path.ok_or_else(|| "--in <path> is required".to_string())?;
            trace_replay_path_with_hook(Path::new(&path), expect_root.as_deref(), json_out, || {
                Ok(())
            })
        }
        "analyze" => {
            let mut preset_raw: Option<String> = None;
            let mut barrier_override: Option<HeapBarrierKind> = None;
            let mut windows: Vec<u32> = vec![4, 8, 16, 32, 64];
            let mut json_out = false;

            let mut idx = 0;
            while idx < rest.len() {
                match rest[idx].as_str() {
                    "--preset" => {
                        idx += 1;
                        let val = rest
                            .get(idx)
                            .ok_or_else(|| "missing value for --preset".to_string())?;
                        preset_raw = Some(val.clone());
                    }
                    "--barrier" => {
                        idx += 1;
                        let val = rest
                            .get(idx)
                            .ok_or_else(|| "missing value for --barrier".to_string())?;
                        barrier_override = Some(parse_barrier(val)?);
                    }
                    "--windows" => {
                        idx += 1;
                        let val = rest
                            .get(idx)
                            .ok_or_else(|| "missing value for --windows".to_string())?;
                        windows = parse_windows_csv(val)?;
                    }
                    "--json" => json_out = true,
                    other => {
                        return Err(format!("unexpected argument to `trace analyze`: {other}"))
                    }
                }
                idx += 1;
            }

            let preset_slug = preset_raw.ok_or_else(|| "--preset <id> is required".to_string())?;
            let (tape, policy) = resolve_preset_and_policy(&preset_slug, barrier_override)?;
            let report = analyze_tape_latency(&tape, policy, &windows)?;
            if json_out {
                println!("{}", format_tail_latency_report_json(&report));
            } else {
                println!(
                    "trace analyze preset={} steps={} mutator_ops={} stw_ops={} pause_max={} ttsp_max={}",
                    preset_slug,
                    report.total_steps,
                    report.productive_mutator_ops,
                    report.total_stw_ops,
                    report.pause_max_ops,
                    report.ttsp_max_ops,
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!(
            "unknown trace action `{other}` (expected `export`, `replay`, or `analyze`)"
        )),
    }
}

fn verify_invariants_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut seed: u64 = 0x5EED_2026;
    let mut schedules_per_cell: u32 = 32;
    let mut exhaustive_depth: u8 = DEFAULT_EXHAUSTIVE_DEPTH;
    let mut preset_raw: Option<String> = None;
    let mut barrier_override: Option<HeapBarrierKind> = None;
    let mut root_scan_override: Option<RootScanMode> = None;
    let mut rescan_override: Option<bool> = None;
    let mut alloc_color_override: Option<AllocMarkColor> = None;
    let mut json_out = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--seed" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --seed".to_string())?;
                seed = parse_u64_seed(val)?;
            }
            "--schedules-per-cell" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --schedules-per-cell".to_string())?;
                schedules_per_cell = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --schedules-per-cell: {val}"))?;
            }
            "--exhaustive-depth" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --exhaustive-depth".to_string())?;
                exhaustive_depth = val
                    .parse::<u8>()
                    .map_err(|_| format!("invalid --exhaustive-depth: {val}"))?;
            }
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
            "--json" => json_out = true,
            other => {
                return Err(format!(
                    "unexpected argument to `verify-invariants`: {other}"
                ))
            }
        }
        idx += 1;
    }

    if let Some(preset_slug) = preset_raw {
        let preset_id = PresetId::from_slug(&preset_slug)
            .ok_or_else(|| format!("unknown preset `{preset_slug}`"))?;
        let spec = build_preset(preset_id);
        let base_pol = match barrier_override {
            Some(b) => default_policy_for_barrier(b),
            None => spec.default_policy,
        };
        let target_policy = CollectorPolicy {
            barrier: barrier_override.unwrap_or(base_pol.barrier),
            root_scan: root_scan_override.unwrap_or(base_pol.root_scan),
            mark_term_rescan_stacks: rescan_override.unwrap_or(base_pol.mark_term_rescan_stacks),
            alloc_color_during_mark: alloc_color_override
                .unwrap_or(base_pol.alloc_color_during_mark),
        };
        let rep = verify_preset_invariants(
            preset_id,
            Some(target_policy),
            tricolor_core::vm::BarrierMutation::None,
        )?;
        if json_out {
            println!("{}", format_single_run_invariants_json(&rep));
        } else {
            println!(
                "verify-invariants preset={} steps={} violations={} is_green={}",
                preset_slug,
                rep.total_steps,
                rep.violations.len(),
                rep.is_green(),
            );
        }
        return if rep.is_green() {
            Ok(ExitCode::SUCCESS)
        } else {
            Ok(ExitCode::from(1))
        };
    }

    let cert = run_invariant_certificate(seed, schedules_per_cell, exhaustive_depth)?;
    if json_out {
        println!("{}", format_invariant_certificate_json(&cert));
    } else {
        println!(
            "verify-invariants scope={} exhaustive_sound_violations={} exhaustive_unsound_falsified={} sound_cells={}/16 sound_violations={} gen_violations={} unsound_falsified={}/24 digest={}",
            cert.verification_scope,
            cert.exhaustive.exhaustive_sound_violations,
            cert.exhaustive.exhaustive_unsound_falsified,
            cert.sampled.sound_cells_verified,
            cert.sampled.sound_violations,
            cert.sampled.generational_violations,
            cert.sampled.unsound_cells_falsified,
            cert.certificate_digest_hex,
        );
    }

    if cert.is_green() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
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
    let mut suite_raw: Option<String> = None;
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
            "--suite" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --suite".to_string())?;
                suite_raw = Some(val.clone());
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

    if let Some(suite) = suite_raw {
        if suite != "v02" {
            return Err(format!("unknown --suite value `{suite}` (expected `v02`)"));
        }
        let cfg = V02BenchSuiteConfig {
            batches,
            steps_per_batch,
            warmup_steps,
        };
        let report = run_v02_bench_suite(&cfg).map_err(|err| format!("bench v02 error: {err}"))?;
        if json_out {
            println!("{}", format_v02_bench_suite_json(&report));
        } else {
            println!(
                "bench suite=v02 all_sound={} workloads={} strategies={} shift2_scanned={} shift3_scanned={}",
                report.all_sound,
                report.track_b_workloads.len(),
                report.track_a_pacing_mmu.len(),
                report.card_shift_2_old_slots_scanned,
                report.card_shift_3_old_slots_scanned,
            );
        }
        return if report.all_sound {
            Ok(ExitCode::SUCCESS)
        } else {
            Ok(ExitCode::from(1))
        };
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

fn stress_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut cfg = StressFuzzConfig {
        seed: 0x5EED_2026,
        iterations: 128,
        negative_controls: false,
    };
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
            "--iterations" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --iterations".to_string())?;
                cfg.iterations = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --iterations: {val}"))?;
            }
            "--negative-controls" => {
                cfg.negative_controls = true;
            }
            "--json" => {
                json_out = true;
            }
            other => return Err(format!("unexpected argument to `stress`: {other}")),
        }
        idx += 1;
    }

    let report = run_stress_fuzz_suite(&cfg)?;
    if json_out {
        println!("{}", format_stress_fuzz_report_json(&report, &cfg));
    } else {
        println!(
            "stress seed=0x{:016x} iterations={} is_green={} weak_mark={} weak_wait={} queued_across={} finalizers={} neg_controls={}/{}",
            report.seed,
            report.iterations,
            report.is_green(&cfg),
            report.weak_upgrades_in_marking,
            report.weak_upgrades_in_waiting_mark_term,
            report.queued_across_cycle_starts,
            report.finalizers_executed,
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
        "trace" => trace_cmd(&args[1..]),
        "verify-invariants" => verify_invariants_cmd(&args[1..]),
        "stress" => stress_cmd(&args[1..]),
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

    #[test]
    fn cli_trace_export_replay_and_analyze_roundtrip_with_expect_root() {
        let tmp_dir =
            std::env::temp_dir().join(format!("tricolor-cli-trace-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let trace_path = tmp_dir.join("t1.trace.json");
        let path_str = trace_path.to_string_lossy().into_owned();

        let export_args = vec![
            "export".into(),
            "--preset".into(),
            "lost-object-uaf".into(),
            "--barrier".into(),
            "dijkstra".into(),
            "--out".into(),
            path_str.clone(),
            "--json".into(),
        ];
        assert_eq!(trace_cmd(&export_args), Ok(ExitCode::SUCCESS));

        let raw = fs::read_to_string(&trace_path).expect("read exported trace");
        let rep = parse_and_replay_trace_v2_json(&raw, None).expect("verify exported trace");

        let replay_ok = vec![
            "replay".into(),
            "--in".into(),
            path_str.clone(),
            "--expect-root".into(),
            rep.trace_root_digest_hex,
            "--json".into(),
        ];
        assert_eq!(trace_cmd(&replay_ok), Ok(ExitCode::SUCCESS));

        let replay_bad = vec![
            "replay".into(),
            "--in".into(),
            path_str,
            "--expect-root".into(),
            "0".repeat(64),
            "--json".into(),
        ];
        assert_eq!(trace_cmd(&replay_bad), Ok(ExitCode::from(1)));

        let analyze_ok = vec![
            "analyze".into(),
            "--preset".into(),
            "lost-object-uaf".into(),
            "--windows".into(),
            "4,8,16".into(),
            "--json".into(),
        ];
        assert_eq!(trace_cmd(&analyze_ok), Ok(ExitCode::SUCCESS));
        assert!(trace_cmd(&[
            "analyze".into(),
            "--preset".into(),
            "lost-object-uaf".into(),
            "--windows".into(),
            "0".into(),
        ])
        .is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_trace_replay_rejects_non_regular_files_identity_swap_and_unbounded_reads() {
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let tmp_dir =
            std::env::temp_dir().join(format!("tricolor-cli-trace-nonreg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let _guard = TempDirGuard(tmp_dir.clone());

        // Directory rejected immediately before open
        let dir_str = tmp_dir.to_string_lossy().into_owned();
        assert!(matches!(
            read_regular_trace_file(&tmp_dir, MAX_TRACE_V2_BYTES),
            Err(TraceFileReadError::Rejected(ref msg)) if msg.contains("not a regular file")
        ));
        assert_eq!(
            trace_cmd(&["replay".into(), "--in".into(), dir_str, "--json".into()]),
            Ok(ExitCode::from(1))
        );

        // Oversized regular file (4 MiB + 1) fails closed via bounded Read::take
        let oversized_path = tmp_dir.join("oversized.trace.json");
        fs::write(&oversized_path, vec![b' '; MAX_TRACE_V2_BYTES + 1])
            .expect("write oversized regular file");
        assert!(matches!(
            read_regular_trace_file(&oversized_path, MAX_TRACE_V2_BYTES),
            Err(TraceFileReadError::Rejected(ref msg)) if msg.contains("exceeds")
        ));
        assert_eq!(
            trace_cmd(&[
                "replay".into(),
                "--in".into(),
                oversized_path.to_string_lossy().into_owned(),
                "--json".into(),
            ]),
            Ok(ExitCode::from(1))
        );

        // Exact 4 MiB boundary is accepted; unbounded stream stops at 4 MiB + 1
        let exact = read_bounded_utf8(
            std::io::Cursor::new(vec![b'a'; MAX_TRACE_V2_BYTES]),
            MAX_TRACE_V2_BYTES,
        )
        .expect("exact 4 MiB must fit within cap");
        assert_eq!(exact.len(), MAX_TRACE_V2_BYTES);
        assert!(matches!(
            read_bounded_utf8(std::io::repeat(b'a'), MAX_TRACE_V2_BYTES),
            Err(TraceFileReadError::Rejected(ref msg)) if msg.contains("exceeds")
        ));

        #[cfg(unix)]
        {
            // Character device /dev/zero rejected immediately pre-open and bounded on direct read
            let dev_zero = Path::new("/dev/zero");
            assert!(dev_zero.exists(), "/dev/zero must exist on Unix");
            assert!(matches!(
                read_regular_trace_file(dev_zero, MAX_TRACE_V2_BYTES),
                Err(TraceFileReadError::Rejected(ref msg)) if msg.contains("not a regular file")
            ));
            assert_eq!(
                trace_cmd(&[
                    "replay".into(),
                    "--in".into(),
                    "/dev/zero".into(),
                    "--json".into(),
                ]),
                Ok(ExitCode::from(1))
            );
            let dev_zero_file = fs::File::open(dev_zero).expect("open /dev/zero");
            assert!(matches!(
                read_bounded_utf8(dev_zero_file, MAX_TRACE_V2_BYTES),
                Err(TraceFileReadError::Rejected(ref msg)) if msg.contains("exceeds")
            ));

            // FIFO rejected immediately pre-open without opening or blocking
            let fifo_path = tmp_dir.join("input.fifo");
            let mkfifo_status = std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                .expect("invoke mkfifo");
            assert!(mkfifo_status.success(), "mkfifo must succeed");
            assert!(matches!(
                read_regular_trace_file(&fifo_path, MAX_TRACE_V2_BYTES),
                Err(TraceFileReadError::Rejected(ref msg)) if msg.contains("not a regular file")
            ));
            assert_eq!(
                trace_cmd(&[
                    "replay".into(),
                    "--in".into(),
                    fifo_path.to_string_lossy().into_owned(),
                    "--json".into(),
                ]),
                Ok(ExitCode::from(1))
            );

            // Post-open non-regular metadata and (dev, ino) identity mismatch rejected cleanly
            let file_a = tmp_dir.join("a.json");
            let file_b = tmp_dir.join("b.json");
            fs::write(&file_a, "{}").expect("write a.json");
            fs::write(&file_b, "{}").expect("write b.json");
            let pre_a = fs::metadata(&file_a).expect("stat a.json");
            let post_dev_zero = fs::File::open(dev_zero)
                .expect("open /dev/zero for metadata")
                .metadata()
                .expect("fstat /dev/zero");
            assert!(matches!(
                check_opened_regular_file_identity(&file_a, &pre_a, &post_dev_zero),
                Err(TraceFileReadError::Rejected(ref msg)) if msg.contains("not a regular file")
            ));
            let post_b = fs::File::open(&file_b)
                .expect("open b.json")
                .metadata()
                .expect("fstat b.json");
            assert!(matches!(
                check_opened_regular_file_identity(&file_a, &pre_a, &post_b),
                Err(TraceFileReadError::Rejected(ref msg)) if msg.contains("changed identity")
            ));
        }

        let err_json = format_trace_replay_error_json("quote \" and newline \n check");
        assert!(tricolor_core::json::parse_strict_json(&err_json).is_ok());
        assert!(err_json.contains("\"verified\":false"));
    }

    #[cfg(unix)]
    #[test]
    fn cli_trace_replay_nonblocking_open_fails_closed_on_post_stat_fifo_swap() {
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[cfg(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86",
                    target_arch = "x86_64",
                    target_arch = "arm",
                    target_arch = "aarch64",
                    target_arch = "riscv32",
                    target_arch = "riscv64",
                    target_arch = "powerpc",
                    target_arch = "powerpc64",
                )
            ),
            target_os = "macos"
        ))]
        assert_ne!(unix_nonblocking_open_flags(), 0);

        let tmp_dir = std::env::temp_dir().join(format!(
            "tricolor-cli-trace-fifo-swap-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let _guard = TempDirGuard(tmp_dir.clone());

        // 1. Direct nonblocking open of a real FIFO with no writer returns immediately
        let standalone_fifo = tmp_dir.join("standalone.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&standalone_fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo standalone.fifo must succeed");
        let opened_fifo =
            open_trace_file_nonblocking(&standalone_fifo).expect("nonblocking open of FIFO");
        assert!(
            !opened_fifo.metadata().expect("fstat FIFO").is_file(),
            "opened FIFO must not report is_file()"
        );
        drop(opened_fifo);

        // 2. Regular file swapped to a writerless FIFO between pre-open stat and open
        //    returns immediately and fails closed in read_regular_trace_file_with_hook
        let swap_path = tmp_dir.join("swapped.trace.json");
        fs::write(&swap_path, "{}").expect("write initial regular file");
        let err = read_regular_trace_file_with_hook(&swap_path, MAX_TRACE_V2_BYTES, || {
            fs::remove_file(&swap_path).map_err(|e| TraceFileReadError::Io(e.to_string()))?;
            let mk = std::process::Command::new("mkfifo")
                .arg(&swap_path)
                .status()
                .map_err(|e| TraceFileReadError::Io(e.to_string()))?;
            if !mk.success() {
                return Err(TraceFileReadError::Io("mkfifo failed".to_string()));
            }
            Ok(())
        });
        assert!(matches!(
            err,
            Err(TraceFileReadError::Rejected(ref msg)) if msg.contains("not a regular file")
        ));

        // 3. Full trace replay path returns exit code 1 immediately on post-stat FIFO swap
        let cli_swap_path = tmp_dir.join("cli-swapped.trace.json");
        fs::write(&cli_swap_path, "{}").expect("write initial regular file for CLI replay");
        let rc = trace_replay_path_with_hook(&cli_swap_path, None, true, || {
            fs::remove_file(&cli_swap_path).map_err(|e| TraceFileReadError::Io(e.to_string()))?;
            let mk = std::process::Command::new("mkfifo")
                .arg(&cli_swap_path)
                .status()
                .map_err(|e| TraceFileReadError::Io(e.to_string()))?;
            if !mk.success() {
                return Err(TraceFileReadError::Io("mkfifo failed".to_string()));
            }
            Ok(())
        });
        assert_eq!(rc, Ok(ExitCode::from(1)));

        // 4. Regular file swapped to a distinct regular file after pre-open stat returns exit code 1
        let ino_swap_path = tmp_dir.join("ino-swapped.trace.json");
        let replacement_path = tmp_dir.join("replacement.trace.json");
        fs::write(&ino_swap_path, "{}").expect("write initial regular file");
        fs::write(&replacement_path, "{}").expect("write replacement regular file");
        let rc_ino = trace_replay_path_with_hook(&ino_swap_path, None, true, || {
            fs::rename(&replacement_path, &ino_swap_path)
                .map_err(|e| TraceFileReadError::Io(e.to_string()))?;
            Ok(())
        });
        assert_eq!(rc_ino, Ok(ExitCode::from(1)));
    }

    #[test]
    fn cli_verify_invariants_matrix_and_preset_modes() {
        let matrix_args = vec![
            "--seed".into(),
            "0x5EED2026".into(),
            "--schedules-per-cell".into(),
            "4".into(),
            "--exhaustive-depth".into(),
            DEFAULT_EXHAUSTIVE_DEPTH.to_string(),
            "--json".into(),
        ];
        assert_eq!(verify_invariants_cmd(&matrix_args), Ok(ExitCode::SUCCESS));

        let preset_fail = vec![
            "--preset".into(),
            "lost-object-uaf".into(),
            "--barrier".into(),
            "none".into(),
            "--json".into(),
        ];
        assert_eq!(verify_invariants_cmd(&preset_fail), Ok(ExitCode::from(1)));

        let preset_pass = vec![
            "--preset".into(),
            "lost-object-uaf".into(),
            "--barrier".into(),
            "yuasa".into(),
            "--json".into(),
        ];
        assert_eq!(verify_invariants_cmd(&preset_pass), Ok(ExitCode::SUCCESS));
    }

    #[test]
    fn cli_stress_cmd_runs_all_profiles_and_negative_controls() {
        let args = vec![
            "--seed".into(),
            "0x5EED2026".into(),
            "--iterations".into(),
            "8".into(),
            "--negative-controls".into(),
            "--json".into(),
        ];
        assert_eq!(stress_cmd(&args), Ok(ExitCode::SUCCESS));
        assert!(stress_cmd(&["--iterations".into(), "0".into()]).is_err());
    }

    #[test]
    fn cli_bench_suite_v02_runs_and_rejects_unknown_suite() {
        let args = vec![
            "--suite".into(),
            "v02".into(),
            "--batches".into(),
            "3".into(),
            "--steps-per-batch".into(),
            "100".into(),
            "--warmup-steps".into(),
            "20".into(),
            "--json".into(),
        ];
        assert_eq!(bench_cmd(&args), Ok(ExitCode::SUCCESS));
        assert!(bench_cmd(&["--suite".into(), "unknown".into()]).is_err());
    }
}
