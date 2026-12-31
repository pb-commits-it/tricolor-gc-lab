use std::collections::BTreeMap;
use std::fmt;

use crate::arena::{SlotState, TriColor, NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS};
use crate::blake3::{blake3_256, blake3_digest_to_hex_bytes};
use crate::counterfactual::{ActorSlot, ScheduleTape, MAX_ADAPTED_STEPS};
use crate::json::{
    check_allowed_fields, parse_strict_json_with_max_bytes, req_field, req_u16, req_u32, req_u8,
    serialize_json, JsonError, JsonValue,
};
use crate::pacer::nearest_rank_quantile;
use crate::policy::CollectorPolicy;
use crate::replay::{
    decode_policy_json, decode_schedule_components, encode_actor_slots_json,
    encode_fiber_programs_json, encode_policy_json, encode_tape_arena_json,
};
use crate::vm::{CollectorOp, CollectorPhase, ExecutedOp, StepSnapshot, Vm};

pub const TRACE_V2_SCHEMA_VERSION: u32 = 2;
pub const MAX_TRACE_V2_BYTES: usize = 4_194_304;
pub const MAX_MMU_WINDOWS: usize = 32;

const CHAIN_V2_INIT_PREFIX: &[u8] = b"TRICOLOR_TRACE_CHAIN_V2_INIT\0";
const CHAIN_V2_STEP_PREFIX: &[u8] = b"TRICOLOR_TRACE_CHAIN_V2_STEP\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphNodeSnapshot {
    pub slot: u16,
    pub epoch: u32,
    pub alloc_seq: u32,
    pub color: TriColor,
    pub in_nursery: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GraphEdgeSrc {
    Global { index: u8 },
    FiberReg { fiber: u8, reg: u8 },
    HeapField { slot: u16, field: u8 },
}

impl GraphEdgeSrc {
    pub const fn sort_key(self) -> (u8, u16, u8) {
        match self {
            Self::Global { index } => (0, index as u16, 0),
            Self::FiberReg { fiber, reg } => (1, fiber as u16, reg),
            Self::HeapField { slot, field } => (2, slot, field),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraphEdgeSnapshot {
    pub src: GraphEdgeSrc,
    pub target_slot: u16,
    pub target_epoch: u32,
}

impl GraphEdgeSnapshot {
    pub const fn sort_key(self) -> (u8, u16, u8, u16, u32) {
        let (tag, a, b) = self.src.sort_key();
        (tag, a, b, self.target_slot, self.target_epoch)
    }
}

impl Ord for GraphEdgeSnapshot {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for GraphEdgeSnapshot {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceStepRecordV2 {
    pub step_index: u32,
    pub cycle_index: u32,
    pub phase: String,
    pub executed_op: String,
    pub state_digest_hex: String,
    pub nodes: Vec<GraphNodeSnapshot>,
    pub edges: Vec<GraphEdgeSnapshot>,
    pub chain_digest_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeapGraphTraceV2 {
    pub schema_version: u32,
    pub policy: CollectorPolicy,
    pub tape: ScheduleTape,
    pub trace_root_digest_hex: String,
    pub steps: Vec<TraceStepRecordV2>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceReplayMismatch {
    SchemaVersionMismatch {
        expected: u32,
        actual: u32,
    },
    StepCountMismatch {
        expected: usize,
        actual: usize,
    },
    StepMetadataMismatch {
        step: u32,
        detail: String,
    },
    StateDigestMismatch {
        step: u32,
        expected: String,
        actual: String,
    },
    GraphNodeMismatch {
        step: u32,
    },
    GraphEdgeMismatch {
        step: u32,
    },
    ChainDigestMismatch {
        step: u32,
        expected: String,
        actual: String,
    },
    RootDigestMismatch {
        expected: String,
        actual: String,
    },
    ExpectedRootMismatch {
        expected: String,
        actual: String,
    },
    NonCanonicalBytes,
}

impl fmt::Display for TraceReplayMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SchemaVersionMismatch { expected, actual } => {
                write!(
                    f,
                    "schema_version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::StepCountMismatch { expected, actual } => {
                write!(f, "step count mismatch: expected {expected}, got {actual}")
            }
            Self::StepMetadataMismatch { step, detail } => {
                write!(f, "step {step} metadata mismatch: {detail}")
            }
            Self::StateDigestMismatch {
                step,
                expected,
                actual,
            } => write!(
                f,
                "step {step} state_digest_hex mismatch: declared {expected}, recomputed {actual}"
            ),
            Self::GraphNodeMismatch { step } => {
                write!(f, "step {step} heap graph nodes mismatch")
            }
            Self::GraphEdgeMismatch { step } => {
                write!(f, "step {step} heap graph edges mismatch")
            }
            Self::ChainDigestMismatch {
                step,
                expected,
                actual,
            } => write!(
                f,
                "step {step} chain_digest_hex mismatch: declared {expected}, recomputed {actual}"
            ),
            Self::RootDigestMismatch { expected, actual } => write!(
                f,
                "trace_root_digest_hex mismatch: declared {expected}, recomputed {actual}"
            ),
            Self::ExpectedRootMismatch { expected, actual } => write!(
                f,
                "expected root digest mismatch: --expect-root {expected} != recomputed {actual}"
            ),
            Self::NonCanonicalBytes => {
                write!(
                    f,
                    "trace JSON bytes are not canonical (whitespace, case, or key order differs)"
                )
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceReplayError {
    ByteCapExceeded { actual: usize, max: usize },
    ParseOrSchema(String),
    Execution(String),
    Mismatch(TraceReplayMismatch),
}

impl fmt::Display for TraceReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ByteCapExceeded { actual, max } => {
                write!(f, "trace length {actual} exceeds {max}-byte cap")
            }
            Self::ParseOrSchema(msg) => write!(f, "parse/schema error: {msg}"),
            Self::Execution(msg) => write!(f, "replay execution error: {msg}"),
            Self::Mismatch(m) => write!(f, "trace replay mismatch: {m}"),
        }
    }
}

impl From<JsonError> for TraceReplayError {
    fn from(err: JsonError) -> Self {
        match err {
            JsonError::ByteBudgetExceeded { actual, max } => Self::ByteCapExceeded { actual, max },
            other => Self::ParseOrSchema(other.to_string()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceReplayReport {
    pub verified: bool,
    pub steps_verified: usize,
    pub trace_root_digest_hex: String,
    pub expected_root_matched: Option<bool>,
    pub final_state_digest_hex: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseKind {
    MarkStartStw,
    MarkTermStw,
    MinorScavengeStw,
    MixedStw,
}

impl PauseKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MarkStartStw => "MarkStartStw",
            Self::MarkTermStw => "MarkTermStw",
            Self::MinorScavengeStw => "MinorScavengeStw",
            Self::MixedStw => "MixedStw",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PauseWindow {
    pub start_step: u32,
    pub end_step: u32,
    pub duration_ops: u32,
    pub kind: PauseKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmuPoint {
    pub requested_window_ops: u32,
    pub effective_window_ops: u32,
    pub clamped: bool,
    pub min_mutator_util_bps: u32,
    pub mean_mutator_util_bps: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailLatencyReport {
    pub total_steps: u32,
    pub productive_mutator_ops: u32,
    pub parked_mutator_ops: u32,
    pub collector_ops: u32,
    pub total_stw_ops: u32,
    pub pause_windows: Vec<PauseWindow>,
    pub pause_min_ops: u32,
    pub pause_p50_ops: u32,
    pub pause_p90_ops: u32,
    pub pause_p95_ops: u32,
    pub pause_p99_ops: u32,
    pub pause_max_ops: u32,
    pub ttsp_samples: Vec<u32>,
    pub ttsp_p50_ops: u32,
    pub ttsp_p95_ops: u32,
    pub ttsp_max_ops: u32,
    pub mmu_curve: Vec<MmuPoint>,
}

fn phase_canonical_str(phase: CollectorPhase) -> String {
    match phase {
        CollectorPhase::Idle => "Idle".to_string(),
        CollectorPhase::WaitingForMarkStart => "WaitingForMarkStart".to_string(),
        CollectorPhase::MarkStartStw => "MarkStartStw".to_string(),
        CollectorPhase::Marking => "Marking".to_string(),
        CollectorPhase::WaitingForMarkTerm => "WaitingForMarkTerm".to_string(),
        CollectorPhase::MarkTermStw => "MarkTermStw".to_string(),
        CollectorPhase::Sweep { cursor } => format!("Sweep({cursor})"),
        CollectorPhase::WaitingForMinorScavenge => "WaitingForMinorScavenge".to_string(),
        CollectorPhase::MinorScavengeStw => "MinorScavengeStw".to_string(),
    }
}

fn color_as_str(color: TriColor) -> &'static str {
    match color {
        TriColor::White => "White",
        TriColor::Gray => "Gray",
        TriColor::Black => "Black",
    }
}

fn parse_color_str(s: &str) -> Result<TriColor, JsonError> {
    match s {
        "White" => Ok(TriColor::White),
        "Gray" => Ok(TriColor::Gray),
        "Black" => Ok(TriColor::Black),
        other => Err(JsonError::RangeError {
            field: "color".into(),
            detail: format!("unknown TriColor `{other}`"),
        }),
    }
}

pub fn is_valid_lowercase_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn digest_to_hex_string(digest: &[u8; 32]) -> String {
    let bytes = blake3_digest_to_hex_bytes(digest);
    String::from_utf8(bytes.to_vec()).expect("ASCII hex is valid UTF-8")
}

/// Extracts canonical ascending-order nodes and edges directly from `vm`.
pub fn extract_canonical_graph(vm: &Vm) -> (Vec<GraphNodeSnapshot>, Vec<GraphEdgeSnapshot>) {
    let nursery_slots = vm
        .arena()
        .generational_config()
        .map_or(0u16, |g| g.nursery_slots);

    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    for (g_idx, maybe_ref) in vm.globals().iter().enumerate().take(NUM_GLOBALS) {
        if let Some(target) = *maybe_ref {
            edges.push(GraphEdgeSnapshot {
                src: GraphEdgeSrc::Global { index: g_idx as u8 },
                target_slot: target.slot,
                target_epoch: target.epoch,
            });
        }
    }

    for (f_idx, fiber) in vm
        .fibers()
        .iter()
        .enumerate()
        .take(usize::from(vm.active_fibers()))
    {
        for (r_idx, maybe_ref) in fiber.regs.iter().enumerate().take(NUM_FIBER_REGS) {
            if let Some(target) = *maybe_ref {
                edges.push(GraphEdgeSnapshot {
                    src: GraphEdgeSrc::FiberReg {
                        fiber: f_idx as u8,
                        reg: r_idx as u8,
                    },
                    target_slot: target.slot,
                    target_epoch: target.epoch,
                });
            }
        }
    }

    for (slot_idx, slot_state) in vm.arena().slots().iter().enumerate() {
        if let SlotState::Occupied {
            epoch,
            alloc_seq,
            color,
            fields,
            ..
        } = *slot_state
        {
            let slot = slot_idx as u16;
            nodes.push(GraphNodeSnapshot {
                slot,
                epoch,
                alloc_seq,
                color,
                in_nursery: slot < nursery_slots,
            });
            for (k_idx, maybe_target) in fields.iter().enumerate().take(NUM_OBJECT_FIELDS) {
                if let Some(target) = *maybe_target {
                    edges.push(GraphEdgeSnapshot {
                        src: GraphEdgeSrc::HeapField {
                            slot,
                            field: k_idx as u8,
                        },
                        target_slot: target.slot,
                        target_epoch: target.epoch,
                    });
                }
            }
        }
    }

    nodes.sort_unstable();
    edges.sort_unstable();
    (nodes, edges)
}

/// Encodes `(nodes, edges)` into fixed-width little-endian canonical bytes.
pub fn graph_canonical_bytes(nodes: &[GraphNodeSnapshot], edges: &[GraphEdgeSnapshot]) -> Vec<u8> {
    let mut sorted_nodes = nodes.to_vec();
    sorted_nodes.sort_unstable();
    let mut sorted_edges = edges.to_vec();
    sorted_edges.sort_unstable();

    let mut out = Vec::with_capacity(4 + sorted_nodes.len() * 12 + sorted_edges.len() * 10);
    out.extend_from_slice(&(sorted_nodes.len() as u16).to_le_bytes());
    for n in &sorted_nodes {
        out.extend_from_slice(&n.slot.to_le_bytes());
        out.extend_from_slice(&n.epoch.to_le_bytes());
        out.extend_from_slice(&n.alloc_seq.to_le_bytes());
        out.push(n.color as u8);
        out.push(u8::from(n.in_nursery));
    }
    out.extend_from_slice(&(sorted_edges.len() as u16).to_le_bytes());
    for e in &sorted_edges {
        let (tag, a, b) = e.src.sort_key();
        out.push(tag);
        out.extend_from_slice(&a.to_le_bytes());
        out.push(b);
        out.extend_from_slice(&e.target_slot.to_le_bytes());
        out.extend_from_slice(&e.target_epoch.to_le_bytes());
    }
    out
}

/// Canonical UTF-8 JSON bytes committing to the full embedded `(policy, tape)` header
/// (including every arena field, fiber instruction, and actor slot).
fn canonical_policy_and_tape_header_bytes(policy: CollectorPolicy, tape: &ScheduleTape) -> Vec<u8> {
    let mut m = BTreeMap::new();
    m.insert("policy".into(), encode_policy_json(policy));
    m.insert("arena".into(), encode_tape_arena_json(tape));
    m.insert(
        "fiber_programs".into(),
        encode_fiber_programs_json(&tape.fiber_programs),
    );
    m.insert(
        "actor_slots".into(),
        encode_actor_slots_json(&tape.actor_slots),
    );
    serialize_json(&JsonValue::Object(m)).into_bytes()
}

fn compute_chain_init_digest(
    header_bytes: &[u8],
    state_digest_0_hex: &str,
    graph_bytes_0: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        CHAIN_V2_INIT_PREFIX.len()
            + 4
            + header_bytes.len()
            + 4
            + state_digest_0_hex.len()
            + graph_bytes_0.len(),
    );
    buf.extend_from_slice(CHAIN_V2_INIT_PREFIX);
    buf.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(header_bytes);
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(state_digest_0_hex.as_bytes());
    buf.extend_from_slice(graph_bytes_0);
    blake3_256(&buf)
}

fn compute_chain_step_digest(
    prev_chain: &[u8; 32],
    step_index: u32,
    state_digest_hex: &str,
    graph_bytes: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        CHAIN_V2_STEP_PREFIX.len() + 32 + 4 + state_digest_hex.len() + graph_bytes.len(),
    );
    buf.extend_from_slice(CHAIN_V2_STEP_PREFIX);
    buf.extend_from_slice(prev_chain);
    buf.extend_from_slice(&step_index.to_le_bytes());
    buf.extend_from_slice(state_digest_hex.as_bytes());
    buf.extend_from_slice(graph_bytes);
    blake3_256(&buf)
}

fn step_vm_actor(vm: &mut Vm, actor: ActorSlot) -> Result<StepSnapshot, String> {
    match actor {
        ActorSlot::Collector => vm.step_collector(),
        ActorSlot::CollectorRequestMinor => vm.step_collector_request_minor(),
        ActorSlot::Mutator { fiber } => vm.step_mutator(fiber),
        ActorSlot::EditMutator { fiber } => vm.step_edit_mutator(fiber),
    }
}

/// Executes `tape` under `policy` and exports a hash-chained canonical `HeapGraphTraceV2`.
pub fn export_heap_graph_trace(
    tape: &ScheduleTape,
    policy: CollectorPolicy,
) -> Result<HeapGraphTraceV2, String> {
    if tape.actor_slots.len() > MAX_ADAPTED_STEPS as usize {
        return Err(format!(
            "actor_slots length {} exceeds MAX_ADAPTED_STEPS ({MAX_ADAPTED_STEPS})",
            tape.actor_slots.len()
        ));
    }
    let mut vm = tape.build_vm(policy)?;
    let header_bytes = canonical_policy_and_tape_header_bytes(policy, tape);

    let mut steps = Vec::with_capacity(tape.actor_slots.len() + 1);
    let init_snap = vm.initial_snapshot();
    let (init_nodes, init_edges) = extract_canonical_graph(&vm);
    let init_graph_bytes = graph_canonical_bytes(&init_nodes, &init_edges);
    let mut chain_bytes = compute_chain_init_digest(
        &header_bytes,
        &init_snap.state_digest_hex,
        &init_graph_bytes,
    );
    steps.push(TraceStepRecordV2 {
        step_index: 0,
        cycle_index: init_snap.cycle_index,
        phase: phase_canonical_str(init_snap.phase),
        executed_op: init_snap.executed_op.short_tag().to_string(),
        state_digest_hex: init_snap.state_digest_hex,
        nodes: init_nodes,
        edges: init_edges,
        chain_digest_hex: digest_to_hex_string(&chain_bytes),
    });

    for &actor in &tape.actor_slots {
        let snap = step_vm_actor(&mut vm, actor)?;
        let (nodes, edges) = extract_canonical_graph(&vm);
        let graph_bytes = graph_canonical_bytes(&nodes, &edges);
        chain_bytes = compute_chain_step_digest(
            &chain_bytes,
            snap.step_index,
            &snap.state_digest_hex,
            &graph_bytes,
        );
        steps.push(TraceStepRecordV2 {
            step_index: snap.step_index,
            cycle_index: snap.cycle_index,
            phase: phase_canonical_str(snap.phase),
            executed_op: snap.executed_op.short_tag().to_string(),
            state_digest_hex: snap.state_digest_hex,
            nodes,
            edges,
            chain_digest_hex: digest_to_hex_string(&chain_bytes),
        });
    }

    let trace_root_digest_hex = digest_to_hex_string(&chain_bytes);
    Ok(HeapGraphTraceV2 {
        schema_version: TRACE_V2_SCHEMA_VERSION,
        policy,
        tape: tape.clone(),
        trace_root_digest_hex,
        steps,
    })
}

fn encode_node_json(n: &GraphNodeSnapshot) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("slot".into(), JsonValue::Int(i64::from(n.slot)));
    m.insert("epoch".into(), JsonValue::Int(i64::from(n.epoch)));
    m.insert("alloc_seq".into(), JsonValue::Int(i64::from(n.alloc_seq)));
    m.insert("color".into(), JsonValue::Str(color_as_str(n.color).into()));
    m.insert("in_nursery".into(), JsonValue::Bool(n.in_nursery));
    JsonValue::Object(m)
}

fn encode_edge_json(e: &GraphEdgeSnapshot) -> JsonValue {
    let mut m = BTreeMap::new();
    match e.src {
        GraphEdgeSrc::Global { index } => {
            m.insert("src_kind".into(), JsonValue::Str("Global".into()));
            m.insert("src_a".into(), JsonValue::Int(i64::from(index)));
            m.insert("src_b".into(), JsonValue::Int(0));
        }
        GraphEdgeSrc::FiberReg { fiber, reg } => {
            m.insert("src_kind".into(), JsonValue::Str("FiberReg".into()));
            m.insert("src_a".into(), JsonValue::Int(i64::from(fiber)));
            m.insert("src_b".into(), JsonValue::Int(i64::from(reg)));
        }
        GraphEdgeSrc::HeapField { slot, field } => {
            m.insert("src_kind".into(), JsonValue::Str("HeapField".into()));
            m.insert("src_a".into(), JsonValue::Int(i64::from(slot)));
            m.insert("src_b".into(), JsonValue::Int(i64::from(field)));
        }
    }
    m.insert(
        "target_slot".into(),
        JsonValue::Int(i64::from(e.target_slot)),
    );
    m.insert(
        "target_epoch".into(),
        JsonValue::Int(i64::from(e.target_epoch)),
    );
    JsonValue::Object(m)
}

fn encode_step_v2_json(s: &TraceStepRecordV2) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("step_index".into(), JsonValue::Int(i64::from(s.step_index)));
    m.insert(
        "cycle_index".into(),
        JsonValue::Int(i64::from(s.cycle_index)),
    );
    m.insert("phase".into(), JsonValue::Str(s.phase.clone()));
    m.insert("executed_op".into(), JsonValue::Str(s.executed_op.clone()));
    m.insert(
        "state_digest_hex".into(),
        JsonValue::Str(s.state_digest_hex.clone()),
    );
    m.insert(
        "nodes".into(),
        JsonValue::Array(s.nodes.iter().map(encode_node_json).collect()),
    );
    m.insert(
        "edges".into(),
        JsonValue::Array(s.edges.iter().map(encode_edge_json).collect()),
    );
    m.insert(
        "chain_digest_hex".into(),
        JsonValue::Str(s.chain_digest_hex.clone()),
    );
    JsonValue::Object(m)
}

/// Serializes `trace` into canonical deterministic JSON and fails closed if `out.len() > MAX_TRACE_V2_BYTES`.
pub fn serialize_trace_v2_json_bounded(trace: &HeapGraphTraceV2) -> Result<String, String> {
    let mut root = BTreeMap::new();
    root.insert(
        "schema_version".into(),
        JsonValue::Int(i64::from(trace.schema_version)),
    );
    root.insert("policy".into(), encode_policy_json(trace.policy));
    root.insert("arena".into(), encode_tape_arena_json(&trace.tape));
    root.insert(
        "fiber_programs".into(),
        encode_fiber_programs_json(&trace.tape.fiber_programs),
    );
    root.insert(
        "actor_slots".into(),
        encode_actor_slots_json(&trace.tape.actor_slots),
    );
    root.insert(
        "trace_root_digest_hex".into(),
        JsonValue::Str(trace.trace_root_digest_hex.clone()),
    );
    root.insert(
        "steps".into(),
        JsonValue::Array(trace.steps.iter().map(encode_step_v2_json).collect()),
    );

    let out = serialize_json(&JsonValue::Object(root));
    if out.len() > MAX_TRACE_V2_BYTES {
        return Err(format!(
            "serialized TRICOLOR_TRACE_V2 JSON ({} bytes) exceeds {MAX_TRACE_V2_BYTES}-byte cap",
            out.len()
        ));
    }
    Ok(out)
}

fn decode_node_json(val: &JsonValue) -> Result<GraphNodeSnapshot, JsonError> {
    let obj = val.as_object()?;
    check_allowed_fields(obj, &["slot", "epoch", "alloc_seq", "color", "in_nursery"])?;
    Ok(GraphNodeSnapshot {
        slot: req_u16(obj, "slot")?,
        epoch: req_u32(obj, "epoch")?,
        alloc_seq: req_u32(obj, "alloc_seq")?,
        color: parse_color_str(req_field(obj, "color")?.as_str()?)?,
        in_nursery: req_field(obj, "in_nursery")?.as_bool()?,
    })
}

fn decode_edge_json(val: &JsonValue) -> Result<GraphEdgeSnapshot, JsonError> {
    let obj = val.as_object()?;
    check_allowed_fields(
        obj,
        &["src_kind", "src_a", "src_b", "target_slot", "target_epoch"],
    )?;
    let kind = req_field(obj, "src_kind")?.as_str()?;
    let src_a = req_u16(obj, "src_a")?;
    let src_b = req_u8(obj, "src_b")?;
    let src = match kind {
        "Global" => {
            if src_b != 0 || src_a > u16::from(u8::MAX) {
                return Err(JsonError::RangeError {
                    field: "src_a".into(),
                    detail: "invalid Global edge source".into(),
                });
            }
            GraphEdgeSrc::Global { index: src_a as u8 }
        }
        "FiberReg" => {
            if src_a > u16::from(u8::MAX) {
                return Err(JsonError::RangeError {
                    field: "src_a".into(),
                    detail: "invalid FiberReg fiber index".into(),
                });
            }
            GraphEdgeSrc::FiberReg {
                fiber: src_a as u8,
                reg: src_b,
            }
        }
        "HeapField" => GraphEdgeSrc::HeapField {
            slot: src_a,
            field: src_b,
        },
        other => {
            return Err(JsonError::RangeError {
                field: "src_kind".into(),
                detail: format!("unknown edge src_kind `{other}`"),
            });
        }
    };
    Ok(GraphEdgeSnapshot {
        src,
        target_slot: req_u16(obj, "target_slot")?,
        target_epoch: req_u32(obj, "target_epoch")?,
    })
}

fn decode_step_v2_json(val: &JsonValue) -> Result<TraceStepRecordV2, JsonError> {
    let obj = val.as_object()?;
    check_allowed_fields(
        obj,
        &[
            "step_index",
            "cycle_index",
            "phase",
            "executed_op",
            "state_digest_hex",
            "nodes",
            "edges",
            "chain_digest_hex",
        ],
    )?;
    let mut nodes = Vec::new();
    for nv in req_field(obj, "nodes")?.as_array()? {
        nodes.push(decode_node_json(nv)?);
    }
    let mut edges = Vec::new();
    for ev in req_field(obj, "edges")?.as_array()? {
        edges.push(decode_edge_json(ev)?);
    }
    Ok(TraceStepRecordV2 {
        step_index: req_u32(obj, "step_index")?,
        cycle_index: req_u32(obj, "cycle_index")?,
        phase: req_field(obj, "phase")?.as_str()?.to_string(),
        executed_op: req_field(obj, "executed_op")?.as_str()?.to_string(),
        state_digest_hex: req_field(obj, "state_digest_hex")?.as_str()?.to_string(),
        nodes,
        edges,
        chain_digest_hex: req_field(obj, "chain_digest_hex")?.as_str()?.to_string(),
    })
}

/// Parses and step-by-step verifies a canonical `TRICOLOR_TRACE_V2` JSON document.
///
/// Honest threat model: because the BLAKE3-256 hash chain is unkeyed and re-derived from the
/// trace's embedded `(policy, tape)`, verifying without `expected_root` proves internal
/// self-consistency between the embedded `(policy, tape)` and every step snapshot/graph/chain
/// digest; anchoring against an out-of-band root digest requires passing `expected_root`.
pub fn parse_and_replay_trace_v2_json(
    raw_json: &str,
    expected_root: Option<&str>,
) -> Result<TraceReplayReport, TraceReplayError> {
    if raw_json.len() > MAX_TRACE_V2_BYTES {
        return Err(TraceReplayError::ByteCapExceeded {
            actual: raw_json.len(),
            max: MAX_TRACE_V2_BYTES,
        });
    }
    if let Some(exp) = expected_root {
        if !is_valid_lowercase_hex64(exp) {
            return Err(TraceReplayError::ParseOrSchema(format!(
                "expected root must be 64 lowercase hex characters, got `{exp}`"
            )));
        }
    }

    let val = parse_strict_json_with_max_bytes(raw_json, MAX_TRACE_V2_BYTES)?;
    let root_obj = val.as_object()?;
    check_allowed_fields(
        root_obj,
        &[
            "schema_version",
            "policy",
            "arena",
            "fiber_programs",
            "actor_slots",
            "trace_root_digest_hex",
            "steps",
        ],
    )?;

    let schema_version = req_u32(root_obj, "schema_version")?;
    if schema_version != TRACE_V2_SCHEMA_VERSION {
        return Err(TraceReplayError::Mismatch(
            TraceReplayMismatch::SchemaVersionMismatch {
                expected: TRACE_V2_SCHEMA_VERSION,
                actual: schema_version,
            },
        ));
    }

    let policy = decode_policy_json(req_field(root_obj, "policy")?)?;
    let tape = decode_schedule_components(
        req_field(root_obj, "arena")?,
        req_field(root_obj, "fiber_programs")?,
        req_field(root_obj, "actor_slots")?,
    )?;
    let declared_root = req_field(root_obj, "trace_root_digest_hex")?
        .as_str()?
        .to_string();
    let raw_steps = req_field(root_obj, "steps")?.as_array()?;

    // Bound replay work strictly by input size BEFORE stepping the VM.
    let expected_step_count = tape.actor_slots.len() + 1;
    if raw_steps.len() != expected_step_count || raw_steps.len() > (MAX_ADAPTED_STEPS as usize) + 1
    {
        return Err(TraceReplayError::Mismatch(
            TraceReplayMismatch::StepCountMismatch {
                expected: expected_step_count,
                actual: raw_steps.len(),
            },
        ));
    }

    let mut declared_steps = Vec::with_capacity(raw_steps.len());
    for sv in raw_steps {
        declared_steps.push(decode_step_v2_json(sv)?);
    }

    let mut vm = tape.build_vm(policy).map_err(TraceReplayError::Execution)?;
    let header_bytes = canonical_policy_and_tape_header_bytes(policy, &tape);
    let mut recomputed_steps = Vec::with_capacity(expected_step_count);

    // Step 0 verification
    let init_snap = vm.initial_snapshot();
    let (init_nodes, init_edges) = extract_canonical_graph(&vm);
    let init_graph_bytes = graph_canonical_bytes(&init_nodes, &init_edges);
    let mut chain_bytes = compute_chain_init_digest(
        &header_bytes,
        &init_snap.state_digest_hex,
        &init_graph_bytes,
    );
    let rec0 = TraceStepRecordV2 {
        step_index: 0,
        cycle_index: init_snap.cycle_index,
        phase: phase_canonical_str(init_snap.phase),
        executed_op: init_snap.executed_op.short_tag().to_string(),
        state_digest_hex: init_snap.state_digest_hex,
        nodes: init_nodes,
        edges: init_edges,
        chain_digest_hex: digest_to_hex_string(&chain_bytes),
    };
    verify_step_record(&declared_steps[0], &rec0)?;
    recomputed_steps.push(rec0);

    // Step-by-step verification for t = 1..=N, aborting immediately on first mismatch.
    for (idx, &actor) in tape.actor_slots.iter().enumerate() {
        let snap = step_vm_actor(&mut vm, actor).map_err(TraceReplayError::Execution)?;
        let (nodes, edges) = extract_canonical_graph(&vm);
        let graph_bytes = graph_canonical_bytes(&nodes, &edges);
        chain_bytes = compute_chain_step_digest(
            &chain_bytes,
            snap.step_index,
            &snap.state_digest_hex,
            &graph_bytes,
        );
        let rec = TraceStepRecordV2 {
            step_index: snap.step_index,
            cycle_index: snap.cycle_index,
            phase: phase_canonical_str(snap.phase),
            executed_op: snap.executed_op.short_tag().to_string(),
            state_digest_hex: snap.state_digest_hex,
            nodes,
            edges,
            chain_digest_hex: digest_to_hex_string(&chain_bytes),
        };
        verify_step_record(&declared_steps[idx + 1], &rec)?;
        recomputed_steps.push(rec);
    }

    let recomputed_root = digest_to_hex_string(&chain_bytes);
    if declared_root != recomputed_root {
        return Err(TraceReplayError::Mismatch(
            TraceReplayMismatch::RootDigestMismatch {
                expected: declared_root,
                actual: recomputed_root,
            },
        ));
    }

    let expected_root_matched = if let Some(exp) = expected_root {
        if recomputed_root != exp {
            return Err(TraceReplayError::Mismatch(
                TraceReplayMismatch::ExpectedRootMismatch {
                    expected: exp.to_string(),
                    actual: recomputed_root,
                },
            ));
        }
        Some(true)
    } else {
        None
    };

    let final_state_digest_hex = recomputed_steps
        .last()
        .map(|s| s.state_digest_hex.clone())
        .unwrap_or_default();
    let recomputed_trace = HeapGraphTraceV2 {
        schema_version: TRACE_V2_SCHEMA_VERSION,
        policy,
        tape,
        trace_root_digest_hex: recomputed_root.clone(),
        steps: recomputed_steps,
    };

    let canonical =
        serialize_trace_v2_json_bounded(&recomputed_trace).map_err(TraceReplayError::Execution)?;
    if raw_json.as_bytes() != canonical.as_bytes() {
        return Err(TraceReplayError::Mismatch(
            TraceReplayMismatch::NonCanonicalBytes,
        ));
    }

    Ok(TraceReplayReport {
        verified: true,
        steps_verified: expected_step_count,
        trace_root_digest_hex: recomputed_root,
        expected_root_matched,
        final_state_digest_hex,
    })
}

fn verify_step_record(
    declared: &TraceStepRecordV2,
    recomputed: &TraceStepRecordV2,
) -> Result<(), TraceReplayError> {
    let step = recomputed.step_index;
    if declared.step_index != recomputed.step_index
        || declared.cycle_index != recomputed.cycle_index
        || declared.phase != recomputed.phase
        || declared.executed_op != recomputed.executed_op
    {
        return Err(TraceReplayError::Mismatch(
            TraceReplayMismatch::StepMetadataMismatch {
                step,
                detail: format!(
                    "declared (step={}, cycle={}, phase={}, op={}) != recomputed (step={}, cycle={}, phase={}, op={})",
                    declared.step_index,
                    declared.cycle_index,
                    declared.phase,
                    declared.executed_op,
                    recomputed.step_index,
                    recomputed.cycle_index,
                    recomputed.phase,
                    recomputed.executed_op
                ),
            },
        ));
    }
    if declared.state_digest_hex != recomputed.state_digest_hex {
        return Err(TraceReplayError::Mismatch(
            TraceReplayMismatch::StateDigestMismatch {
                step,
                expected: declared.state_digest_hex.clone(),
                actual: recomputed.state_digest_hex.clone(),
            },
        ));
    }
    if declared.nodes != recomputed.nodes {
        return Err(TraceReplayError::Mismatch(
            TraceReplayMismatch::GraphNodeMismatch { step },
        ));
    }
    if declared.edges != recomputed.edges {
        return Err(TraceReplayError::Mismatch(
            TraceReplayMismatch::GraphEdgeMismatch { step },
        ));
    }
    if declared.chain_digest_hex != recomputed.chain_digest_hex {
        return Err(TraceReplayError::Mismatch(
            TraceReplayMismatch::ChainDigestMismatch {
                step,
                expected: declared.chain_digest_hex.clone(),
                actual: recomputed.chain_digest_hex.clone(),
            },
        ));
    }
    Ok(())
}

/// Deterministic Graphviz DOT snapshot renderer for step `step` of `trace`.
pub fn export_step_dot(trace: &HeapGraphTraceV2, step: u32) -> Result<String, String> {
    let Some(rec) = trace.steps.get(step as usize) else {
        return Err(format!(
            "step {step} out of bounds for trace with {} step records",
            trace.steps.len()
        ));
    };

    let mut out = String::new();
    out.push_str(&format!("digraph tricolor_step_{} {{\n", rec.step_index));
    out.push_str("  rankdir=LR;\n");
    out.push_str(&format!(
        "  label=\"step={} cycle={} phase={} op={}\";\n",
        rec.step_index, rec.cycle_index, rec.phase, rec.executed_op
    ));

    // Emit heap object nodes in ascending slot order
    for n in &rec.nodes {
        let gen_tag = if n.in_nursery { "N" } else { "O" };
        out.push_str(&format!(
            "  \"slot_{}\" [shape=box, label=\"slot={} ep={} seq={} {} {}\"];\n",
            n.slot,
            n.slot,
            n.epoch,
            n.alloc_seq,
            color_as_str(n.color),
            gen_tag
        ));
    }

    // Emit root nodes & directed edges in canonical sorted order
    let mut emitted_roots = std::collections::BTreeSet::new();
    for e in &rec.edges {
        let (src_id, edge_label) = match e.src {
            GraphEdgeSrc::Global { index } => {
                let id = format!("root_G{index}");
                if emitted_roots.insert(id.clone()) {
                    out.push_str(&format!(
                        "  \"{id}\" [shape=diamond, label=\"G{index}\"];\n"
                    ));
                }
                (id, format!("G{index}"))
            }
            GraphEdgeSrc::FiberReg { fiber, reg } => {
                let id = format!("root_M{fiber}_r{reg}");
                if emitted_roots.insert(id.clone()) {
                    out.push_str(&format!(
                        "  \"{id}\" [shape=diamond, label=\"M{fiber}.r{reg}\"];\n"
                    ));
                }
                (id, format!("M{fiber}.r{reg}"))
            }
            GraphEdgeSrc::HeapField { slot, field } => {
                (format!("slot_{slot}"), format!("f{field}"))
            }
        };
        out.push_str(&format!(
            "  \"{src_id}\" -> \"slot_{}\" [label=\"{edge_label} (ep={})\"];\n",
            e.target_slot, e.target_epoch
        ));
    }

    out.push_str("}\n");
    Ok(out)
}

fn validate_mmu_windows(windows: &[u32]) -> Result<(), String> {
    if windows.is_empty() {
        return Err("MMU windows list must not be empty".to_string());
    }
    if windows.len() > MAX_MMU_WINDOWS {
        return Err(format!(
            "MMU windows count {} exceeds MAX_MMU_WINDOWS ({MAX_MMU_WINDOWS})",
            windows.len()
        ));
    }
    for &w in windows {
        if w == 0 || w > MAX_ADAPTED_STEPS {
            return Err(format!(
                "MMU window {w} outside valid range 1..={MAX_ADAPTED_STEPS}"
            ));
        }
    }
    Ok(())
}

fn classify_stw_op(op: CollectorOp) -> Option<PauseKind> {
    match op {
        CollectorOp::ScanGlobalsStw | CollectorOp::ScanAllStacksStw => {
            Some(PauseKind::MarkStartStw)
        }
        CollectorOp::RescanFiberStw { .. }
        | CollectorOp::MarkTermDrainPop { .. }
        | CollectorOp::MarkTermAbortStw
        | CollectorOp::MarkTermFinishStw => Some(PauseKind::MarkTermStw),
        CollectorOp::MinorScavenge { .. } => Some(PauseKind::MinorScavengeStw),
        _ => None,
    }
}

fn merge_pause_kind(cur: PauseKind, next: PauseKind) -> PauseKind {
    if cur == next {
        cur
    } else {
        PauseKind::MixedStw
    }
}

fn all_targeted_fibers_at_safepoint(vm: &Vm) -> bool {
    let Some(target) = vm.safepoint_requested() else {
        return false;
    };
    for f_idx in 0..usize::from(vm.active_fibers()) {
        let f = f_idx as u8;
        if target.targets_fiber(f).is_some() && !vm.fibers()[f_idx].state.is_at_safepoint() {
            return false;
        }
    }
    true
}

fn build_latency_report(
    steps: &[StepSnapshot],
    ttsp_samples: Vec<u32>,
    windows: &[u32],
) -> Result<TailLatencyReport, String> {
    validate_mmu_windows(windows)?;

    let exec_steps = if steps.is_empty() { &[] } else { &steps[1..] };
    let total_steps = exec_steps.len() as u32;

    let mut productive_mutator_ops = 0u32;
    let mut parked_mutator_ops = 0u32;
    let mut collector_ops = 0u32;
    let mut total_stw_ops = 0u32;

    let mut pause_windows: Vec<PauseWindow> = Vec::new();
    let mut cur_pause: Option<(u32, u32, PauseKind)> = None;

    // Prefix sums of productive mutator steps (excluding parked_without_advancing).
    let mut mut_prefix: Vec<u32> = Vec::with_capacity(exec_steps.len() + 1);
    mut_prefix.push(0);

    for snap in exec_steps {
        let is_productive_mut = match snap.executed_op {
            ExecutedOp::Mutator {
                parked_without_advancing: false,
                ..
            } => {
                productive_mutator_ops += 1;
                if let Some((s, e, k)) = cur_pause.take() {
                    pause_windows.push(PauseWindow {
                        start_step: s,
                        end_step: e,
                        duration_ops: e - s + 1,
                        kind: k,
                    });
                }
                true
            }
            ExecutedOp::Mutator {
                parked_without_advancing: true,
                ..
            } => {
                parked_mutator_ops += 1;
                if let Some((s, e, k)) = cur_pause.take() {
                    pause_windows.push(PauseWindow {
                        start_step: s,
                        end_step: e,
                        duration_ops: e - s + 1,
                        kind: k,
                    });
                }
                false
            }
            ExecutedOp::Collector(c_op) => {
                collector_ops += 1;
                if let Some(kind) = classify_stw_op(c_op) {
                    total_stw_ops += 1;
                    cur_pause = match cur_pause {
                        Some((s, _, prev_k)) => {
                            Some((s, snap.step_index, merge_pause_kind(prev_k, kind)))
                        }
                        None => Some((snap.step_index, snap.step_index, kind)),
                    };
                } else if let Some((s, e, k)) = cur_pause.take() {
                    pause_windows.push(PauseWindow {
                        start_step: s,
                        end_step: e,
                        duration_ops: e - s + 1,
                        kind: k,
                    });
                }
                false
            }
            ExecutedOp::Initial => false,
        };
        let last = *mut_prefix.last().unwrap_or(&0);
        mut_prefix.push(last + u32::from(is_productive_mut));
    }

    if let Some((s, e, k)) = cur_pause.take() {
        pause_windows.push(PauseWindow {
            start_step: s,
            end_step: e,
            duration_ops: e - s + 1,
            kind: k,
        });
    }

    let durations: Vec<u32> = pause_windows.iter().map(|w| w.duration_ops).collect();
    let pause_min_ops = durations.iter().copied().min().unwrap_or(0);
    let pause_p50_ops = nearest_rank_quantile(&durations, 50);
    let pause_p90_ops = nearest_rank_quantile(&durations, 90);
    let pause_p95_ops = nearest_rank_quantile(&durations, 95);
    let pause_p99_ops = nearest_rank_quantile(&durations, 99);
    let pause_max_ops = durations.iter().copied().max().unwrap_or(0);

    let ttsp_p50_ops = nearest_rank_quantile(&ttsp_samples, 50);
    let ttsp_p95_ops = nearest_rank_quantile(&ttsp_samples, 95);
    let ttsp_max_ops = ttsp_samples.iter().copied().max().unwrap_or(0);

    let mut mmu_curve = Vec::with_capacity(windows.len());
    for &req_w in windows {
        if total_steps == 0 {
            mmu_curve.push(MmuPoint {
                requested_window_ops: req_w,
                effective_window_ops: 0,
                clamped: true,
                min_mutator_util_bps: 0,
                mean_mutator_util_bps: 0,
            });
            continue;
        }
        let clamped = req_w > total_steps;
        let eff = req_w.min(total_steps);
        let eff_usize = eff as usize;
        let n_usize = total_steps as usize;
        let num_windows = n_usize - eff_usize + 1;

        let mut min_bps = u32::MAX;
        let mut sum_bps: u64 = 0;
        for start in 0..num_windows {
            let mut_in_win = mut_prefix[start + eff_usize] - mut_prefix[start];
            let util_bps = ((u64::from(mut_in_win) * 10_000) / u64::from(eff)) as u32;
            if util_bps < min_bps {
                min_bps = util_bps;
            }
            sum_bps += u64::from(util_bps);
        }
        let mean_bps = (sum_bps / (num_windows as u64)) as u32;
        mmu_curve.push(MmuPoint {
            requested_window_ops: req_w,
            effective_window_ops: eff,
            clamped,
            min_mutator_util_bps: min_bps,
            mean_mutator_util_bps: mean_bps,
        });
    }

    Ok(TailLatencyReport {
        total_steps,
        productive_mutator_ops,
        parked_mutator_ops,
        collector_ops,
        total_stw_ops,
        pause_windows,
        pause_min_ops,
        pause_p50_ops,
        pause_p90_ops,
        pause_p95_ops,
        pause_p99_ops,
        pause_max_ops,
        ttsp_samples,
        ttsp_p50_ops,
        ttsp_p95_ops,
        ttsp_max_ops,
        mmu_curve,
    })
}

/// Executes `tape` under `policy` and computes exact STW pause quantiles, transition-driven
/// TTSP samples, and the single-CPU step-interleaving MMU curve across `windows`.
pub fn analyze_tape_latency(
    tape: &ScheduleTape,
    policy: CollectorPolicy,
    windows: &[u32],
) -> Result<TailLatencyReport, String> {
    validate_mmu_windows(windows)?;
    let mut vm = tape.build_vm(policy)?;
    let mut steps = Vec::with_capacity(tape.actor_slots.len() + 1);
    steps.push(vm.initial_snapshot());

    let mut ttsp_samples = Vec::new();
    for &actor in &tape.actor_slots {
        let prev_req_count = vm.counters().safepoint_requests;
        let was_waiting =
            vm.safepoint_requested().is_some() && !all_targeted_fibers_at_safepoint(&vm);

        let snap = step_vm_actor(&mut vm, actor)?;

        let new_req = vm.counters().safepoint_requests > prev_req_count;
        let now_all_at_sp =
            vm.safepoint_requested().is_some() && all_targeted_fibers_at_safepoint(&vm);

        if (was_waiting && (now_all_at_sp || vm.safepoint_requested().is_none()))
            || (new_req && now_all_at_sp)
        {
            ttsp_samples.push(vm.counters().ttsp_last_fiber_mutator_ops);
        }
        steps.push(snap);
    }

    build_latency_report(&steps, ttsp_samples, windows)
}

/// Analyzes STW pause quantiles and single-CPU step-interleaving MMU directly from an existing
/// slice of `StepSnapshot`s (step 0 = `Initial`, steps `1..=N` = executed ops).
pub fn analyze_steps_latency(
    steps: &[StepSnapshot],
    windows: &[u32],
) -> Result<TailLatencyReport, String> {
    let mut ttsp_samples = Vec::new();
    for pair in steps.windows(2) {
        let prev = &pair[0];
        let cur = &pair[1];
        let entered_stw = matches!(
            prev.phase,
            CollectorPhase::WaitingForMarkStart
                | CollectorPhase::WaitingForMarkTerm
                | CollectorPhase::WaitingForMinorScavenge
        ) && matches!(
            cur.phase,
            CollectorPhase::MarkStartStw
                | CollectorPhase::MarkTermStw
                | CollectorPhase::MinorScavengeStw
        );
        let immediate_req_at_sp = cur.counters.safepoint_requests
            > prev.counters.safepoint_requests
            && matches!(
                cur.phase,
                CollectorPhase::MarkTermStw | CollectorPhase::MinorScavengeStw
            );
        if entered_stw || immediate_req_at_sp {
            ttsp_samples.push(cur.counters.ttsp_last_fiber_mutator_ops);
        }
    }
    build_latency_report(steps, ttsp_samples, windows)
}

pub fn format_trace_replay_report_json(report: &TraceReplayReport) -> String {
    let mut m = BTreeMap::new();
    m.insert("verified".into(), JsonValue::Bool(report.verified));
    m.insert(
        "steps_verified".into(),
        JsonValue::Int(report.steps_verified as i64),
    );
    m.insert(
        "trace_root_digest_hex".into(),
        JsonValue::Str(report.trace_root_digest_hex.clone()),
    );
    m.insert(
        "expected_root_matched".into(),
        report
            .expected_root_matched
            .map_or(JsonValue::Null, JsonValue::Bool),
    );
    m.insert(
        "final_state_digest_hex".into(),
        JsonValue::Str(report.final_state_digest_hex.clone()),
    );
    serialize_json(&JsonValue::Object(m))
}

pub fn encode_tail_latency_report_json(report: &TailLatencyReport) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "mmu_model".into(),
        JsonValue::Str("single_cpu_step_interleaving_mmu".into()),
    );
    m.insert(
        "total_steps".into(),
        JsonValue::Int(i64::from(report.total_steps)),
    );
    m.insert(
        "productive_mutator_ops".into(),
        JsonValue::Int(i64::from(report.productive_mutator_ops)),
    );
    m.insert(
        "parked_mutator_ops".into(),
        JsonValue::Int(i64::from(report.parked_mutator_ops)),
    );
    m.insert(
        "collector_ops".into(),
        JsonValue::Int(i64::from(report.collector_ops)),
    );
    m.insert(
        "total_stw_ops".into(),
        JsonValue::Int(i64::from(report.total_stw_ops)),
    );
    m.insert(
        "pause_min_ops".into(),
        JsonValue::Int(i64::from(report.pause_min_ops)),
    );
    m.insert(
        "pause_p50_ops".into(),
        JsonValue::Int(i64::from(report.pause_p50_ops)),
    );
    m.insert(
        "pause_p90_ops".into(),
        JsonValue::Int(i64::from(report.pause_p90_ops)),
    );
    m.insert(
        "pause_p95_ops".into(),
        JsonValue::Int(i64::from(report.pause_p95_ops)),
    );
    m.insert(
        "pause_p99_ops".into(),
        JsonValue::Int(i64::from(report.pause_p99_ops)),
    );
    m.insert(
        "pause_max_ops".into(),
        JsonValue::Int(i64::from(report.pause_max_ops)),
    );
    m.insert(
        "ttsp_sample_count".into(),
        JsonValue::Int(report.ttsp_samples.len() as i64),
    );
    m.insert(
        "ttsp_p50_ops".into(),
        JsonValue::Int(i64::from(report.ttsp_p50_ops)),
    );
    m.insert(
        "ttsp_p95_ops".into(),
        JsonValue::Int(i64::from(report.ttsp_p95_ops)),
    );
    m.insert(
        "ttsp_max_ops".into(),
        JsonValue::Int(i64::from(report.ttsp_max_ops)),
    );

    let pw_arr: Vec<JsonValue> = report
        .pause_windows
        .iter()
        .map(|w| {
            let mut wm = BTreeMap::new();
            wm.insert("start_step".into(), JsonValue::Int(i64::from(w.start_step)));
            wm.insert("end_step".into(), JsonValue::Int(i64::from(w.end_step)));
            wm.insert(
                "duration_ops".into(),
                JsonValue::Int(i64::from(w.duration_ops)),
            );
            wm.insert("kind".into(), JsonValue::Str(w.kind.as_str().into()));
            JsonValue::Object(wm)
        })
        .collect();
    m.insert("pause_windows".into(), JsonValue::Array(pw_arr));

    let mmu_arr: Vec<JsonValue> = report
        .mmu_curve
        .iter()
        .map(|pt| {
            let mut pm = BTreeMap::new();
            pm.insert(
                "requested_window_ops".into(),
                JsonValue::Int(i64::from(pt.requested_window_ops)),
            );
            pm.insert(
                "effective_window_ops".into(),
                JsonValue::Int(i64::from(pt.effective_window_ops)),
            );
            pm.insert("clamped".into(), JsonValue::Bool(pt.clamped));
            pm.insert(
                "min_mutator_util_bps".into(),
                JsonValue::Int(i64::from(pt.min_mutator_util_bps)),
            );
            pm.insert(
                "mean_mutator_util_bps".into(),
                JsonValue::Int(i64::from(pt.mean_mutator_util_bps)),
            );
            JsonValue::Object(pm)
        })
        .collect();
    m.insert("mmu_curve".into(), JsonValue::Array(mmu_arr));

    JsonValue::Object(m)
}

pub fn format_tail_latency_report_json(report: &TailLatencyReport) -> String {
    serialize_json(&encode_tail_latency_report_json(report))
}
