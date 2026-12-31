use std::fs;
use std::process::Command;
use std::time::Instant;

use crate::arena::{PureHeapView, SlotState, NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS};
use crate::counterfactual::{ActorSlot, ScheduleTape};
use crate::oracle::SafetyOracle;
use crate::pacer::{compare_pacing_strategies, PacingWorkloadConfig};
use crate::policy::CollectorPolicy;
use crate::presets::{build_preset, PresetId};
use crate::trace_analyzer::analyze_tape_latency;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BenchConfig {
    pub preset: PresetId,
    pub batches: u32,
    pub steps_per_batch: u32,
    pub warmup_steps: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DistributionStats {
    pub min_ns: f64,
    pub median_ns: f64,
    pub iqr_ns: f64,
    pub p95_ns: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BenchEnvironment {
    pub cpu_model: String,
    pub os_kernel: String,
    pub rustc_version: String,
    pub cpu_governor: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BenchReport {
    pub preset_slug: String,
    pub batches: u32,
    pub steps_per_batch: u32,
    pub warmup_steps: u32,
    pub total_timed_steps: u64,
    pub vm_step_ns_per_op: DistributionStats,
    pub oracle_ns_per_visited_edge: DistributionStats,
    pub environment: BenchEnvironment,
}

fn compute_distribution(mut samples: Vec<f64>) -> DistributionStats {
    if samples.is_empty() {
        return DistributionStats {
            min_ns: 0.0,
            median_ns: 0.0,
            iqr_ns: 0.0,
            p95_ns: 0.0,
        };
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let n = samples.len();
    let min_ns = samples[0];
    let median_ns = if n % 2 == 1 {
        samples[n / 2]
    } else {
        0.5 * (samples[n / 2 - 1] + samples[n / 2])
    };
    let q1 = samples[(n.saturating_sub(1)) / 4];
    let q3 = samples[((n.saturating_sub(1)) * 3) / 4];
    let iqr_ns = (q3 - q1).max(0.0);
    let p95_idx = ((n.saturating_sub(1)) * 95) / 100;
    let p95_ns = samples[p95_idx];
    DistributionStats {
        min_ns,
        median_ns,
        iqr_ns,
        p95_ns,
    }
}

fn detect_cpu_model() -> String {
    if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
        for line in cpuinfo.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim() == "model name" {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
        }
    }
    std::env::consts::ARCH.to_string()
}

fn detect_os_kernel() -> String {
    if let Ok(out) = Command::new("uname").arg("-sr").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn detect_rustc_version() -> String {
    if let Ok(out) = Command::new("rustc").arg("-V").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "rustc (offline)".to_string()
}

fn detect_cpu_governor() -> String {
    let gov_path = "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor";
    if let Ok(raw) = fs::read_to_string(gov_path) {
        let s = raw.trim();
        if !s.is_empty() {
            return s.to_string();
        }
    }
    "unavailable".to_string()
}

fn count_visited_edges_in_vm(vm: &crate::vm::Vm) -> u64 {
    let mut edges = 0u64;
    for g in vm.globals().iter().take(NUM_GLOBALS) {
        if g.is_some() {
            edges += 1;
        }
    }
    for f in vm.fibers().iter().take(usize::from(vm.active_fibers())) {
        for r in f.regs.iter().take(NUM_FIBER_REGS) {
            if r.is_some() {
                edges += 1;
            }
        }
    }
    for st in vm.arena().slots() {
        if let SlotState::Occupied { fields, .. } = *st {
            for fv in fields.iter().take(NUM_OBJECT_FIELDS) {
                if fv.is_some() {
                    edges += 1;
                }
            }
        }
    }
    edges.max(1)
}

/// Executes the CLI-only Track B host simulator benchmark (`N` batches after warmup) on any
/// replayable `ScheduleTape` and `CollectorPolicy`. Strictly excluded from WASM and browser UI views.
pub fn run_host_benchmark_on_tape(
    label: &str,
    tape: &ScheduleTape,
    policy: CollectorPolicy,
    batches: u32,
    steps_per_batch: u32,
    warmup_steps: u32,
) -> Result<BenchReport, String> {
    if batches == 0 || steps_per_batch == 0 {
        return Err("batches and steps_per_batch must both be >= 1".into());
    }
    if tape.actor_slots.is_empty() {
        return Err("benchmark tape must have at least one actor slot".into());
    }

    let mut vm = tape.build_vm(policy)?;
    let mut slot_cursor = 0usize;

    let step_once = |vm_ref: &mut crate::vm::Vm, cursor: &mut usize| -> Result<(), String> {
        if *cursor >= tape.actor_slots.len() {
            *vm_ref = tape.build_vm(policy)?;
            *cursor = 0;
        }
        let actor = tape.actor_slots[*cursor];
        *cursor += 1;
        let res = match actor {
            ActorSlot::Collector => vm_ref.step_collector(),
            ActorSlot::CollectorRequestMinor => vm_ref.step_collector_request_minor(),
            ActorSlot::Mutator { fiber } => vm_ref.step_mutator(fiber),
            ActorSlot::EditMutator { fiber } => vm_ref.step_edit_mutator(fiber),
        };
        if res.is_err() {
            *vm_ref = tape.build_vm(policy)?;
            *cursor = 0;
        }
        Ok(())
    };

    for _ in 0..warmup_steps {
        step_once(&mut vm, &mut slot_cursor)?;
    }

    let mut batch_step_ns = Vec::with_capacity(batches as usize);
    let mut batch_oracle_edge_ns = Vec::with_capacity(batches as usize);

    for _ in 0..batches {
        let t0 = Instant::now();
        for _ in 0..steps_per_batch {
            step_once(&mut vm, &mut slot_cursor)?;
        }
        let elapsed_step_ns = t0.elapsed().as_secs_f64() * 1_000_000_000.0;
        batch_step_ns.push(elapsed_step_ns / f64::from(steps_per_batch));

        let regs = [vm.fibers()[0].regs, vm.fibers()[1].regs];
        let view = PureHeapView {
            globals: vm.globals(),
            fiber_regs: &regs,
            active_fibers: vm.active_fibers(),
            slots: vm.arena().pure_slots(),
        };
        let edges_per_call = count_visited_edges_in_vm(&vm);
        let oracle_iters = steps_per_batch.clamp(50, 1000);
        let t_or = Instant::now();
        let mut live_acc = 0usize;
        for _ in 0..oracle_iters {
            let rep = SafetyOracle::check_step_safety(&view);
            live_acc = live_acc.wrapping_add(rep.live_valid.len());
        }
        std::hint::black_box(live_acc);
        let elapsed_or_ns = t_or.elapsed().as_secs_f64() * 1_000_000_000.0;
        let total_edges = (u64::from(oracle_iters) * edges_per_call) as f64;
        batch_oracle_edge_ns.push(elapsed_or_ns / total_edges);
    }

    Ok(BenchReport {
        preset_slug: label.to_string(),
        batches,
        steps_per_batch,
        warmup_steps,
        total_timed_steps: u64::from(batches) * u64::from(steps_per_batch),
        vm_step_ns_per_op: compute_distribution(batch_step_ns),
        oracle_ns_per_visited_edge: compute_distribution(batch_oracle_edge_ns),
        environment: BenchEnvironment {
            cpu_model: detect_cpu_model(),
            os_kernel: detect_os_kernel(),
            rustc_version: detect_rustc_version(),
            cpu_governor: detect_cpu_governor(),
        },
    })
}

/// Executes the CLI-only Track B host simulator benchmark (`N` batches after warmup).
/// Strictly excluded from WASM and browser UI views.
pub fn run_host_benchmark(cfg: &BenchConfig) -> Result<BenchReport, String> {
    let spec = build_preset(cfg.preset);
    run_host_benchmark_on_tape(
        cfg.preset.as_slug(),
        &spec.tape,
        spec.default_policy,
        cfg.batches,
        cfg.steps_per_batch,
        cfg.warmup_steps,
    )
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn fmt_dist(d: DistributionStats) -> String {
    format!(
        "{{\"min_ns\":{:.2},\"median_ns\":{:.2},\"iqr_ns\":{:.2},\"p95_ns\":{:.2}}}",
        d.min_ns, d.median_ns, d.iqr_ns, d.p95_ns
    )
}

pub fn format_bench_report_json(report: &BenchReport) -> String {
    format!(
        "{{\"scope\":\"cli_only_host_simulator_throughput\",\"preset\":\"{}\",\"batches\":{},\"steps_per_batch\":{},\"warmup_steps\":{},\"total_timed_steps\":{},\"environment\":{{\"cpu_model\":\"{}\",\"os_kernel\":\"{}\",\"rustc_version\":\"{}\",\"cpu_governor\":\"{}\"}},\"measured_sim_perf\":{{\"vm_step_ns_per_op\":{},\"oracle_ns_per_visited_edge\":{}}}}}",
        json_escape(&report.preset_slug),
        report.batches,
        report.steps_per_batch,
        report.warmup_steps,
        report.total_timed_steps,
        json_escape(&report.environment.cpu_model),
        json_escape(&report.environment.os_kernel),
        json_escape(&report.environment.rustc_version),
        json_escape(&report.environment.cpu_governor),
        fmt_dist(report.vm_step_ns_per_op),
        fmt_dist(report.oracle_ns_per_visited_edge),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V02BenchSuiteConfig {
    pub batches: u32,
    pub steps_per_batch: u32,
    pub warmup_steps: u32,
}

impl Default for V02BenchSuiteConfig {
    fn default() -> Self {
        Self {
            batches: 10,
            steps_per_batch: 1_000,
            warmup_steps: 200,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacedStrategyTrackASummary {
    pub strategy_name: &'static str,
    pub total_steps: u32,
    pub mutator_ops_completed: u32,
    pub major_cycles_completed: u32,
    pub minor_scavenges_completed: u32,
    pub max_contiguous_gc_burst_ops: u32,
    pub pause_p50_ops: u32,
    pub pause_p95_ops: u32,
    pub pause_p99_ops: u32,
    pub pause_max_ops: u32,
    pub mmu_w4_min_bps: u32,
    pub mmu_w8_min_bps: u32,
    pub mmu_w16_min_bps: u32,
    pub mmu_w32_min_bps: u32,
    pub safety_faults: usize,
    pub precision_faults: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct V02BenchSuiteReport {
    pub batches: u32,
    pub steps_per_batch: u32,
    pub warmup_steps: u32,
    pub environment: BenchEnvironment,
    pub track_b_workloads: Vec<BenchReport>,
    pub track_a_pacing_mmu: Vec<PacedStrategyTrackASummary>,
    pub card_shift_2_old_slots_scanned: u32,
    pub card_shift_3_old_slots_scanned: u32,
    pub card_shift_2_false_sharing_bps: u32,
    pub card_shift_3_false_sharing_bps: u32,
    pub all_sound: bool,
}

/// Runs the extended v0.2 Track A + Track B benchmark matrix:
/// - Track B host throughput on `nursery-card-table`, `lost-object-uaf`, and a deterministic
///   32-slot generational `ProportionalAssist` paced tape (`pacer.rs`).
/// - Track A deterministic STW pause quantiles and single-CPU step-interleaving MMU
///   (`W in {4, 8, 16, 32}`) across all 3 pacing strategies (`trace_analyzer.rs`).
pub fn run_v02_bench_suite(cfg: &V02BenchSuiteConfig) -> Result<V02BenchSuiteReport, String> {
    if cfg.batches == 0 || cfg.steps_per_batch == 0 {
        return Err("batches and steps_per_batch must both be >= 1".into());
    }
    let pace_cfg = PacingWorkloadConfig::default();
    let pace_cmp = compare_pacing_strategies(&pace_cfg)?;

    let nursery_rep = run_host_benchmark(&BenchConfig {
        preset: PresetId::NurseryCardDropSoleRefSound,
        batches: cfg.batches,
        steps_per_batch: cfg.steps_per_batch,
        warmup_steps: cfg.warmup_steps,
    })?;
    let lost_obj_rep = run_host_benchmark(&BenchConfig {
        preset: PresetId::LostObjectUaf,
        batches: cfg.batches,
        steps_per_batch: cfg.steps_per_batch,
        warmup_steps: cfg.warmup_steps,
    })?;
    let paced_rep = run_host_benchmark_on_tape(
        "generational-paced-assist-32",
        &pace_cmp.proportional_assist.generated_tape,
        pace_cfg.policy,
        cfg.batches,
        cfg.steps_per_batch,
        cfg.warmup_steps,
    )?;

    let mmu_windows = [4u32, 8, 16, 32];
    let mut track_a_pacing_mmu = Vec::with_capacity(3);
    for strat_rep in [
        &pace_cmp.stw_batch,
        &pace_cmp.fixed_interleave,
        &pace_cmp.proportional_assist,
    ] {
        let lat = analyze_tape_latency(&strat_rep.generated_tape, pace_cfg.policy, &mmu_windows)?;
        track_a_pacing_mmu.push(PacedStrategyTrackASummary {
            strategy_name: strat_rep.strategy_name,
            total_steps: strat_rep.total_steps,
            mutator_ops_completed: strat_rep.mutator_ops_completed,
            major_cycles_completed: strat_rep.major_cycles_completed,
            minor_scavenges_completed: strat_rep.minor_scavenges_completed,
            max_contiguous_gc_burst_ops: strat_rep.max_contiguous_gc_burst_ops,
            pause_p50_ops: lat.pause_p50_ops,
            pause_p95_ops: lat.pause_p95_ops,
            pause_p99_ops: lat.pause_p99_ops,
            pause_max_ops: lat.pause_max_ops,
            mmu_w4_min_bps: lat.mmu_curve[0].min_mutator_util_bps,
            mmu_w8_min_bps: lat.mmu_curve[1].min_mutator_util_bps,
            mmu_w16_min_bps: lat.mmu_curve[2].min_mutator_util_bps,
            mmu_w32_min_bps: lat.mmu_curve[3].min_mutator_util_bps,
            safety_faults: strat_rep.safety_faults,
            precision_faults: strat_rep.precision_faults,
        });
    }

    let all_sound = pace_cmp.is_green()
        && track_a_pacing_mmu
            .iter()
            .all(|s| s.safety_faults == 0 && s.precision_faults == 0);

    Ok(V02BenchSuiteReport {
        batches: cfg.batches,
        steps_per_batch: cfg.steps_per_batch,
        warmup_steps: cfg.warmup_steps,
        environment: nursery_rep.environment.clone(),
        track_b_workloads: vec![nursery_rep, lost_obj_rep, paced_rep],
        track_a_pacing_mmu,
        card_shift_2_old_slots_scanned: pace_cmp.card_shift_2.old_slots_scanned,
        card_shift_3_old_slots_scanned: pace_cmp.card_shift_3.old_slots_scanned,
        card_shift_2_false_sharing_bps: pace_cmp.card_shift_2.card_false_sharing_bps,
        card_shift_3_false_sharing_bps: pace_cmp.card_shift_3.card_false_sharing_bps,
        all_sound,
    })
}

pub fn format_v02_bench_suite_json(report: &V02BenchSuiteReport) -> String {
    let track_b_items: Vec<String> = report
        .track_b_workloads
        .iter()
        .map(|w| {
            format!(
                "{{\"workload\":\"{}\",\"total_timed_steps\":{},\"vm_step_ns_per_op\":{},\"oracle_ns_per_visited_edge\":{}}}",
                json_escape(&w.preset_slug),
                w.total_timed_steps,
                fmt_dist(w.vm_step_ns_per_op),
                fmt_dist(w.oracle_ns_per_visited_edge),
            )
        })
        .collect();
    let track_a_items: Vec<String> = report
        .track_a_pacing_mmu
        .iter()
        .map(|s| {
            format!(
                "{{\"strategy\":\"{}\",\"total_steps\":{},\"mutator_ops_completed\":{},\"major_cycles_completed\":{},\"minor_scavenges_completed\":{},\"max_contiguous_gc_burst_ops\":{},\"pause_p50_ops\":{},\"pause_p95_ops\":{},\"pause_p99_ops\":{},\"pause_max_ops\":{},\"mmu_w4_min_bps\":{},\"mmu_w8_min_bps\":{},\"mmu_w16_min_bps\":{},\"mmu_w32_min_bps\":{},\"safety_faults\":{},\"precision_faults\":{}}}",
                json_escape(s.strategy_name),
                s.total_steps,
                s.mutator_ops_completed,
                s.major_cycles_completed,
                s.minor_scavenges_completed,
                s.max_contiguous_gc_burst_ops,
                s.pause_p50_ops,
                s.pause_p95_ops,
                s.pause_p99_ops,
                s.pause_max_ops,
                s.mmu_w4_min_bps,
                s.mmu_w8_min_bps,
                s.mmu_w16_min_bps,
                s.mmu_w32_min_bps,
                s.safety_faults,
                s.precision_faults,
            )
        })
        .collect();
    format!(
        "{{\"scope\":\"cli_only_v02_host_throughput_and_deterministic_pause_mmu\",\"suite\":\"v02\",\"all_sound\":{},\"batches\":{},\"steps_per_batch\":{},\"warmup_steps\":{},\"environment\":{{\"cpu_model\":\"{}\",\"os_kernel\":\"{}\",\"rustc_version\":\"{}\",\"cpu_governor\":\"{}\"}},\"track_b_host_throughput\":[{}],\"track_a_deterministic_pacing_mmu\":[{}],\"card_shift_comparison\":{{\"card_shift_2_old_slots_scanned\":{},\"card_shift_3_old_slots_scanned\":{},\"card_shift_2_false_sharing_bps\":{},\"card_shift_3_false_sharing_bps\":{}}}}}",
        report.all_sound,
        report.batches,
        report.steps_per_batch,
        report.warmup_steps,
        json_escape(&report.environment.cpu_model),
        json_escape(&report.environment.os_kernel),
        json_escape(&report.environment.rustc_version),
        json_escape(&report.environment.cpu_governor),
        track_b_items.join(","),
        track_a_items.join(","),
        report.card_shift_2_old_slots_scanned,
        report.card_shift_3_old_slots_scanned,
        report.card_shift_2_false_sharing_bps,
        report.card_shift_3_false_sharing_bps,
    )
}
