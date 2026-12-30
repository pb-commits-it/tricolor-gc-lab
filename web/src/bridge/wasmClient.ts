/**
 * Generation-scoped, module-owned fixed I/O span WebAssembly bridge.
 *
 * - Zero `wasm_alloc` / `wasm_free` trusting JS lengths: writes strictly into fixed 1 MiB `I_INGRESS`
 *   and reads strictly from fixed module-owned `I` response/error pages.
 * - Every call carries an explicit generation token validated both in JS and in Rust/WASM.
 * - On any WebAssembly trap, immediately retires the instance and drops every reference (`raw = null`);
 *   no path may ever call a dead instance.
 * - Sanitized closed error strings only: never exposes raw imports, edit ops, or exception values.
 */

import { CP2_SIDE_BYTES } from "./checkpoint";

export type BarrierKind =
  | "None"
  | "DijkstraInsert"
  | "YuasaDelete"
  | "HybridUnconditional"
  | "Go18HybridConditional";

export type RootScanMode =
  | "AtomicAllStacksStw"
  | "IncrementalPerFiberSafepoint";

export type AllocMarkColor = "White" | "Black";

export interface CollectorPolicy {
  barrier: BarrierKind;
  root_scan: RootScanMode;
  rescan: boolean;
  alloc_color_during_mark: AllocMarkColor;
  sound?: boolean;
  witness?: string | null;
}

export interface CellCatalogEntry {
  barrier: BarrierKind;
  root_scan: RootScanMode;
  rescan: boolean;
  alloc_color_during_mark: AllocMarkColor;
  sound: boolean;
  witness: string | null;
  label: string;
}

export interface LabeledRef {
  slot: number;
  epoch: number;
  label: string;
}

export interface EdgeSrcView {
  kind: "Global" | "FiberReg" | "HeapField";
  index?: number;
  fiber?: number;
  reg?: number;
  obj?: { slot: number; epoch: number };
  field?: number;
}

export interface PointerEdgeView {
  src: EdgeSrcView;
  target: { slot: number; epoch: number };
}

export interface VisibleGlobalView {
  index: number;
  name: string;
  root_color: "GrayRoot" | "BlackRoot";
  target: LabeledRef | null;
}

export interface FiberRegView {
  reg: number;
  name: string;
  target: LabeledRef | null;
}

export interface FiberView {
  fiber: number;
  pc: number;
  prog_len: number;
  wait_ops: number;
  scan_state: "Unscanned" | "ScannedOnce";
  root_color: "GrayRoot" | "BlackRoot";
  state: "Running" | "Parked" | "Idle" | "Faulted";
  can_edit?: boolean;
  regs: FiberRegView[];
}

export interface ControlStatusView {
  fiber?: number;
  enabled: boolean;
  reason: string;
}

export interface SlotView {
  slot: number;
  generation: "Unified" | "Nursery" | "OldGen";
  card_index: number | null;
  occupied: boolean;
  next_epoch?: number;
  epoch?: number;
  alloc_seq?: number;
  label?: string;
  color?: "White" | "Gray" | "Black";
  worklist_rank?: number | null;
  live_valid?: boolean;
  garbage_tag?: string | null;
  fault_kind: string | null;
  fault_label?: string | null;
  fields?: (LabeledRef | null)[];
}

export interface CardView {
  card_index: number;
  start_slot: number;
  end_slot: number;
  state: "Clean" | "Dirty";
  missing_dirty: boolean;
}

export interface GenerationalView {
  nursery_slots: number;
  card_shift: number;
  card_width: number;
  card_barrier_enabled: boolean;
  minor_scavenge_deferred: boolean;
  cards: CardView[];
}

export interface ProjectedFactView {
  level: number;
  kind: string;
  ordinal: number;
  summary: string;
}

export interface StepProjectionView {
  headline_level: number;
  headline: string;
  header: string;
  fault_badge: string | null;
  assertive_alert: string | null;
  polite_summary: string;
  facts: ProjectedFactView[];
}

export interface InvariantsView {
  strong: "NotApplicable" | "Ok" | "Breach";
  strong_breach_edges: PointerEdgeView[];
  weak: "NotApplicable" | "Ok" | "Fatal";
  fatal_unguarded_edges: PointerEdgeView[];
  card_coverage: "NotApplicable" | "Ok" | "Breach";
  missing_dirty_cards: number[];
  oracle_safe: boolean;
  bad_reachable_refs: PointerEdgeView[];
  has_fault: boolean;
  fault_banner: string | null;
  assertive_alert?: string | null;
}

export interface TapeWindowRow {
  step: number;
  actor: string;
  tag: string;
  detail: string;
  current: boolean;
  alert: boolean;
}

export interface ModeledVmCostView {
  stw_collector_ops_per_cycle: number;
  max_contiguous_stw_ops: number;
  stw_collector_ops: number;
  mark_term_aborts: number;
  ttsp_last_fiber_mutator_ops: number;
  max_ttsp_mutator_ops: number;
  poll_safepoint_ops: number;
  total_mutator_ops: number;
  parked_steps_m0: number;
  active_steps_m0: number;
  parked_steps_m1: number;
  active_steps_m1: number;
  tricolor_barrier_checks: number;
  tricolor_barrier_shades: number;
  mutator_heap_global_stores: number;
  card_barrier_writes: number;
  cards_dirtied_transitions: number;
  mutator_oldgen_field_stores: number;
  old_slots_scanned_in_dirty_cards: number;
  dirty_card_slots_with_young_ref: number;
  total_old_gen_slots: number;
  minor_scavenges: number;
  last_scavenge_promoted_count: number;
  floating_garbage_count: number;
  pre_sweep_occupied_count: number;
}

export interface CounterfactualBadgeView {
  alt_barrier: string;
  alloc_seq: number;
  outcome: "SavedInAlt" | "LostInAlt";
  text: string;
  first_divergence: string | null;
}

export interface SeveredEdgeView {
  src_slot: number;
  src_epoch: number;
  src_label: string;
  field: number;
  old_target: LabeledRef;
  lost_last_gray_path: boolean;
}

export interface StepSnapshot {
  preset_id: string;
  total_steps: number;
  step_index: number;
  cycle_index: number;
  history_bytes_used: number;
  history_byte_budget: number;
  stage_mode: "graph" | "address_strip";
  show_ttsp_strip: boolean;
  policy: CollectorPolicy & { sound: boolean; witness: string | null };
  phase: string;
  sweep_cursor: number | null;
  executed_op: { actor: string; tag: string; detail: string };
  why_line: string;
  projection?: StepProjectionView;
  state_digest_hex: string;
  visible_globals: VisibleGlobalView[];
  fibers: FiberView[];
  mutator_controls: ControlStatusView[];
  collector_control: ControlStatusView;
  slots: SlotView[];
  severed_edges: SeveredEdgeView[];
  generational_view: GenerationalView | null;
  invariants: InvariantsView;
  tape_window: TapeWindowRow[];
  milestones: number[];
  modeled_vm_cost: ModeledVmCostView;
  counterfactual_badges: CounterfactualBadgeView[];
}

export type LegalMutatorOp =
  | { op: "Alloc"; fiber: number; dst_reg: number; label_id: number }
  | { op: "LoadGlobal"; fiber: number; dst_reg: number; global_idx: number }
  | { op: "StoreGlobal"; fiber: number; global_idx: number; src_reg: number | null }
  | { op: "LoadField"; fiber: number; dst_reg: number; obj_reg: number; field_idx: number }
  | { op: "StoreField"; fiber: number; obj_reg: number; field_idx: number; val_reg: number | null }
  | { op: "ClearReg"; fiber: number; dst_reg: number }
  | { op: "ComputeStep"; fiber: number }
  | { op: "PollSafepoint"; fiber: number };

export interface CounterfactualDiff {
  alt_final_digest_hex: string;
  alt_safety_fault_count: number;
  alt_precision_fault_count: number;
  object_deltas: Array<{
    alloc_seq: number;
    outcome: "SavedInAlt" | "LostInAlt";
    cause?: string;
    fiber?: number;
    op_idx?: number;
    step?: number;
  }>;
  first_divergence: { kind: string; fiber: number; op_idx: number } | null;
}

export interface WasmLayoutAudit {
  ok: boolean;
  memory_pages: number;
  usable_pages: number;
  max_pages: number;
  heap_base: number;
  stack_bytes: number;
  s_pages: [number, number];
  h_pages: [number, number];
  w_pages: [number, number];
  i_pages: [number, number];
  g_pages: [number, number];
  disjoint_s_h: boolean;
}

export interface WasmBankStats {
  ok: boolean;
  generation: number;
  tx_active: boolean;
  tx_token: number;
  primary_bank: number;
  compare_bank: number;
  pending_primary_bank: number;
  pending_compare_bank: number;
  primary_handle: number;
  compare_handle: number;
  bank_roles: [number, number, number, number];
  bank_frames: [number, number, number, number];
  bank_bytes_used: [number, number, number, number];
  bank_phys_counts: [number, number, number, number];
  bank_logical_counts: [number, number, number, number];
  bank_audit_counts: [number, number, number, number];
  history_byte_budget: number;
  high_water: {
    decode: number;
    vm_a: number;
    vm_b: number;
    oracle_mon: number;
    align_cmp: number;
    views_export: number;
    recovery: number;
    tx_ctrl: number;
    ingress: number;
    resp: number;
    stream: number;
    error: number;
  };
}

export interface SimError {
  error_kind:
    | "BoundsExceeded"
    | "HistoryByteBudgetExceeded"
    | "InvalidReplaySchema"
    | "Execution"
    | "WasmInitError"
    | "RuntimeFault"
    | "StaleGeneration";
  message: string;
  trapped?: boolean;
}

export type Result<T, E = SimError> =
  | { ok: true; value: T }
  | { ok: false; error: E };

export interface RawWasmExports {
  memory: WebAssembly.Memory;
  wasm_history_byte_cap(): number;
  wasm_ingress_ptr(): number;
  wasm_ingress_cap(): number;
  wasm_last_output_ptr(): number;
  wasm_last_output_len(): number;
  wasm_last_stream_total(): number;
  wasm_set_generation(gen: number): number;
  wasm_get_generation(): number;
  wasm_layout_audit(): number;
  wasm_bank_stats(): number;
  wasm_cells_catalog(): number;
  wasm_tx_begin(gen: number, txToken: number): number;
  wasm_tx_commit(gen: number, txToken: number): number;
  wasm_tx_abort(gen: number, txToken: number): number;
  wasm_tx_drop_compare(gen: number, txToken: number): number;
  wasm_session_free(gen: number, id: number): number;
  wasm_session_load_preset(
    gen: number,
    presetOff: number,
    presetLen: number,
    polOff: number,
    polLen: number,
    uiMode: number,
    isCompare: number,
  ): number;
  wasm_session_load_replay_json(gen: number, off: number, len: number, isCompare: number): number;
  wasm_session_load_replay_b64(gen: number, off: number, len: number, isCompare: number): number;
  wasm_session_open_compare(gen: number, srcId: number, polOff: number, polLen: number): number;
  wasm_session_step_mutator(gen: number, id: number, fiber: number): number;
  wasm_session_step_collector(gen: number, id: number): number;
  wasm_session_step_scheduled(gen: number, id: number): number;
  wasm_session_scrub_to(gen: number, id: number, stepIndex: number): number;
  wasm_session_apply_edit(gen: number, id: number, off: number, len: number): number;
  wasm_session_change_policy(gen: number, id: number, off: number, len: number): number;
  wasm_session_compare_counterfactual(gen: number, id: number, off: number, len: number): number;
  wasm_session_witness_path(gen: number, id: number, stepIndex: number, badEdgeIdx: number): number;
  wasm_session_export_json_chunk(
    gen: number,
    id: number,
    byteOffset: number,
    maxChunk: number,
  ): number;
  wasm_session_export_b64(gen: number, id: number): number;
  wasm_cp2_export_side(gen: number, id: number): number;
  wasm_cp2_restore_side(gen: number, off: number, len: number, isCompare: number): number;
}

export interface WasmEngineInitOptions {
  /** Optional wrapper around instantiated exports (used in host unit tests to exercise fault recovery with the real release .wasm). */
  wrapExports?: (raw: RawWasmExports, generation: number) => RawWasmExports;
}

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8");

function sanitizeErrorKind(k: unknown): SimError["error_kind"] {
  switch (k) {
    case "BoundsExceeded":
    case "HistoryByteBudgetExceeded":
    case "InvalidReplaySchema":
    case "Execution":
    case "WasmInitError":
    case "RuntimeFault":
    case "StaleGeneration":
      return k;
    default:
      return "Execution";
  }
}

export class WasmEngine {
  private raw: RawWasmExports | null;
  private readonly module: WebAssembly.Module;
  private readonly wrapExports?: (raw: RawWasmExports, generation: number) => RawWasmExports;
  private generation = 1;
  private generationCount = 1;
  private retired = false;
  private ingressPtr = 0;
  private ingressCap = 1_048_576;
  private staleCallRejections = 0;
  private deadCallAttempts = 0;

  private constructor(
    module: WebAssembly.Module,
    raw: RawWasmExports,
    wrapExports?: (raw: RawWasmExports, generation: number) => RawWasmExports,
  ) {
    this.module = module;
    this.wrapExports = wrapExports;
    this.raw = wrapExports ? wrapExports(raw, 1) : raw;
    this.bindInstanceMeta(1);
  }

  private bindInstanceMeta(gen: number): void {
    if (!this.raw) return;
    this.raw.wasm_set_generation(gen);
    this.ingressPtr = this.raw.wasm_ingress_ptr() >>> 0;
    this.ingressCap = this.raw.wasm_ingress_cap() >>> 0;
  }

  static async initFromBytes(
    bytes: BufferSource,
    opts?: WasmEngineInitOptions,
  ): Promise<WasmEngine> {
    const copy =
      bytes instanceof Uint8Array
        ? new Uint8Array(bytes)
        : bytes instanceof ArrayBuffer
          ? new Uint8Array(bytes.slice(0))
          : new Uint8Array(
              bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
            );
    const mod = await WebAssembly.compile(copy as unknown as BufferSource);
    const inst = await WebAssembly.instantiate(mod, {});
    return new WasmEngine(mod, inst.exports as unknown as RawWasmExports, opts?.wrapExports);
  }

  static async initFromUrl(
    url = "./tricolor_wasm.wasm",
    opts?: WasmEngineInitOptions,
  ): Promise<WasmEngine> {
    const resp = await fetch(url);
    if (!resp.ok) {
      throw new Error(`Failed loading WASM module (${resp.status})`);
    }
    const buf = await resp.arrayBuffer();
    return WasmEngine.initFromBytes(buf, opts);
  }

  getGeneration(): number {
    return this.generation;
  }

  getGenerationCount(): number {
    return this.generationCount;
  }

  isRetired(): boolean {
    return this.retired || this.raw === null;
  }

  getStaleCallRejections(): number {
    return this.staleCallRejections;
  }

  getDeadCallAttempts(): number {
    return this.deadCallAttempts;
  }

  /** Host-observed linear memory byteLength (`62,914,560` B = 960 fixed pages). */
  memoryByteLength(): number {
    return this.raw ? this.raw.memory.buffer.byteLength : 0;
  }

  /** Retires the current instance immediately and drops all references to it (never calls dead exports). */
  retireCurrentGeneration(): void {
    this.retired = true;
    this.raw = null;
    this.ingressPtr = 0;
  }

  /**
   * Instantiates one brand-new generation from the compiled `WebAssembly.Module`.
   * Caller (`LabStore`) enforces the recovery latch (`at most one fresh generation per fault`).
   */
  respawnFreshGeneration(): Result<number> {
    this.retireCurrentGeneration();
    const nextGen = this.generation + 1;
    try {
      const inst = new WebAssembly.Instance(this.module, {});
      const raw = inst.exports as unknown as RawWasmExports;
      this.generation = nextGen;
      this.generationCount += 1;
      this.retired = false;
      this.raw = this.wrapExports ? this.wrapExports(raw, nextGen) : raw;
      this.bindInstanceMeta(nextGen);
      return { ok: true, value: nextGen };
    } catch {
      this.retireCurrentGeneration();
      return {
        ok: false,
        error: {
          error_kind: "RuntimeFault",
          message: "Failed instantiating fresh WebAssembly generation.",
          trapped: true,
        },
      };
    }
  }

  private ensureActive(expectedGen?: number): Result<RawWasmExports> {
    if (this.retired || !this.raw) {
      this.deadCallAttempts += 1;
      return {
        ok: false,
        error: {
          error_kind: "StaleGeneration",
          message: "Retired engine generation cannot execute commands.",
        },
      };
    }
    if (expectedGen !== undefined && expectedGen !== this.generation) {
      this.staleCallRejections += 1;
      return {
        ok: false,
        error: {
          error_kind: "StaleGeneration",
          message: "Stale generation handle rejected.",
        },
      };
    }
    return { ok: true, value: this.raw };
  }

  private handleTrap(): SimError {
    // Immediately invalidate generation & drop dead instance reference!
    // Never leak raw exception values or user data.
    this.retireCurrentGeneration();
    return {
      error_kind: "RuntimeFault",
      message: "WebAssembly runtime fault detected; generation retired.",
      trapped: true,
    };
  }

  private writeIngressBytes(raw: RawWasmExports, bytes: Uint8Array, offset = 0): Result<void> {
    if (offset < 0 || offset + bytes.byteLength > this.ingressCap) {
      return {
        ok: false,
        error: {
          error_kind: "BoundsExceeded",
          message: "Input payload exceeds 1 MiB fixed FFI ingress span.",
        },
      };
    }
    if (bytes.byteLength > 0) {
      new Uint8Array(raw.memory.buffer, this.ingressPtr + offset, bytes.byteLength).set(bytes);
    }
    return { ok: true, value: undefined };
  }

  private readLastBytes(raw: RawWasmExports): Uint8Array {
    const ptr = raw.wasm_last_output_ptr() >>> 0;
    const len = raw.wasm_last_output_len() >>> 0;
    return new Uint8Array(raw.memory.buffer, ptr, len);
  }

  readLastJson<T>(
    raw: RawWasmExports,
  ): Result<{ ok: true; session_id?: number; data?: T; value?: string } | ({ ok: false } & SimError)> {
    try {
      const view = this.readLastBytes(raw);
      const text = dec.decode(view);
      return { ok: true, value: JSON.parse(text) };
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
  }

  historyByteCap(): number {
    const r = this.ensureActive();
    if (!r.ok) return 33_554_432;
    try {
      return r.value.wasm_history_byte_cap() >>> 0;
    } catch {
      this.handleTrap();
      return 33_554_432;
    }
  }

  layoutAudit(): Result<WasmLayoutAudit> {
    const r = this.ensureActive();
    if (!r.ok) return r;
    try {
      r.value.wasm_layout_audit();
      const view = this.readLastBytes(r.value);
      return { ok: true, value: JSON.parse(dec.decode(view)) as WasmLayoutAudit };
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
  }

  bankStats(): Result<WasmBankStats> {
    const r = this.ensureActive();
    if (!r.ok) return r;
    try {
      r.value.wasm_bank_stats();
      const view = this.readLastBytes(r.value);
      return { ok: true, value: JSON.parse(dec.decode(view)) as WasmBankStats };
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
  }

  cellsCatalog(): CellCatalogEntry[] {
    const r = this.ensureActive();
    if (!r.ok) throw new Error(r.error.message);
    try {
      r.value.wasm_cells_catalog();
    } catch {
      this.handleTrap();
      throw new Error("WASM runtime fault loading 40-cell catalog");
    }
    const parsed = this.readLastJson<CellCatalogEntry[]>(r.value);
    if (!parsed.ok || !parsed.value.ok || !parsed.value.data) {
      throw new Error("Failed loading 40-cell catalog from WASM");
    }
    return parsed.value.data;
  }

  // ---------- Transactional Control ----------

  txBegin(txToken: number, expectedGen = this.generation): Result<void> {
    const r = this.ensureActive(expectedGen);
    if (!r.ok) return r;
    try {
      const rc = r.value.wasm_tx_begin(expectedGen, txToken);
      if (rc !== 1) {
        const parsed = this.readLastJson<never>(r.value);
        if (!parsed.ok) return parsed;
        return {
          ok: false,
          error: parsed.value.ok
            ? { error_kind: "Execution", message: "Transaction begin rejected." }
            : {
                error_kind: sanitizeErrorKind(parsed.value.error_kind),
                message: parsed.value.message,
              },
        };
      }
      return { ok: true, value: undefined };
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
  }

  txCommit(
    txToken: number,
    expectedGen = this.generation,
  ): Result<{ primaryHandle: number; compareHandle: number }> {
    const r = this.ensureActive(expectedGen);
    if (!r.ok) return r;
    try {
      const rc = r.value.wasm_tx_commit(expectedGen, txToken);
      if (rc !== 1) {
        const parsed = this.readLastJson<never>(r.value);
        if (!parsed.ok) return parsed;
        return {
          ok: false,
          error: parsed.value.ok
            ? { error_kind: "Execution", message: "Transaction commit failed." }
            : {
                error_kind: sanitizeErrorKind(parsed.value.error_kind),
                message: parsed.value.message,
              },
        };
      }
      const view = this.readLastBytes(r.value);
      const obj = JSON.parse(dec.decode(view)) as {
        primary_handle: number;
        compare_handle: number;
      };
      return {
        ok: true,
        value: {
          primaryHandle: obj.primary_handle >>> 0,
          compareHandle: obj.compare_handle >>> 0,
        },
      };
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
  }

  txAbort(txToken: number, expectedGen = this.generation): void {
    const r = this.ensureActive(expectedGen);
    if (!r.ok) return;
    try {
      r.value.wasm_tx_abort(expectedGen, txToken);
    } catch {
      this.handleTrap();
    }
  }

  txDropCompare(txToken: number, expectedGen = this.generation): Result<void> {
    const r = this.ensureActive(expectedGen);
    if (!r.ok) return r;
    try {
      r.value.wasm_tx_drop_compare(expectedGen, txToken);
      return { ok: true, value: undefined };
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
  }

  // ---------- Session Constructors (Compatible with Standalone & Transactional Modes) ----------

  createPresetSession(
    presetId: string,
    policyOverride?: CollectorPolicy,
    uiMode = true,
    isCompare = false,
  ): Result<WasmSimSession> {
    const gen = this.generation;
    const r = this.ensureActive(gen);
    if (!r.ok) return r;

    const pBytes = enc.encode(presetId);
    const polStr = policyOverride
      ? JSON.stringify({
          barrier: policyOverride.barrier,
          root_scan: policyOverride.root_scan,
          rescan: policyOverride.rescan,
          alloc_color_during_mark: policyOverride.alloc_color_during_mark,
        })
      : "";
    const polBytes = enc.encode(polStr);

    const w1 = this.writeIngressBytes(r.value, pBytes, 0);
    if (!w1.ok) return w1;
    const w2 = this.writeIngressBytes(r.value, polBytes, pBytes.byteLength);
    if (!w2.ok) return w2;

    try {
      r.value.wasm_session_load_preset(
        gen,
        0,
        pBytes.byteLength,
        pBytes.byteLength,
        polBytes.byteLength,
        uiMode ? 1 : 0,
        isCompare ? 1 : 0,
      );
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
    return this.parseNewSession(r.value, gen);
  }

  loadReplayJson(rawJson: string, isCompare = false): Result<WasmSimSession> {
    const rawBytes = enc.encode(rawJson);
    if (rawBytes.byteLength > 262_144) {
      return {
        ok: false,
        error: {
          error_kind: "BoundsExceeded",
          message: `JSON payload (${rawBytes.byteLength} bytes) exceeds 256 KiB cap`,
        },
      };
    }
    const gen = this.generation;
    const r = this.ensureActive(gen);
    if (!r.ok) return r;
    const w = this.writeIngressBytes(r.value, rawBytes, 0);
    if (!w.ok) return w;
    try {
      r.value.wasm_session_load_replay_json(gen, 0, rawBytes.byteLength, isCompare ? 1 : 0);
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
    return this.parseNewSession(r.value, gen);
  }

  loadReplayBase64Url(encodedHash: string, isCompare = false): Result<WasmSimSession> {
    const trimmed = encodedHash.startsWith("#trace=") ? encodedHash.slice(7) : encodedHash;
    if (trimmed.length > 16_384) {
      return {
        ok: false,
        error: {
          error_kind: "BoundsExceeded",
          message: `#trace= base64url (${trimmed.length} chars) exceeds 16,384-char pre-decode cap`,
        },
      };
    }
    const gen = this.generation;
    const r = this.ensureActive(gen);
    if (!r.ok) return r;
    const rawBytes = enc.encode(trimmed);
    const w = this.writeIngressBytes(r.value, rawBytes, 0);
    if (!w.ok) return w;
    try {
      r.value.wasm_session_load_replay_b64(gen, 0, rawBytes.byteLength, isCompare ? 1 : 0);
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
    return this.parseNewSession(r.value, gen);
  }

  openCompareFromSession(
    srcSession: WasmSimSession,
    altPolicy: CollectorPolicy,
  ): Result<WasmSimSession> {
    const gen = srcSession.getGeneration();
    const r = this.ensureActive(gen);
    if (!r.ok) return r;
    const polBytes = enc.encode(
      JSON.stringify({
        barrier: altPolicy.barrier,
        root_scan: altPolicy.root_scan,
        rescan: altPolicy.rescan,
        alloc_color_during_mark: altPolicy.alloc_color_during_mark,
      }),
    );
    const w = this.writeIngressBytes(r.value, polBytes, 0);
    if (!w.ok) return w;
    try {
      r.value.wasm_session_open_compare(gen, srcSession.getHandleId(), 0, polBytes.byteLength);
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
    return this.parseNewSession(r.value, gen);
  }

  /** Restores one 286,752-byte TC-CP2 binary side record directly into WASM. */
  restoreCp2Side(sideBytes: Uint8Array, isCompare: boolean): Result<WasmSimSession> {
    if (sideBytes.byteLength !== CP2_SIDE_BYTES) {
      return {
        ok: false,
        error: { error_kind: "InvalidReplaySchema", message: "Invalid checkpoint side size." },
      };
    }
    const gen = this.generation;
    const r = this.ensureActive(gen);
    if (!r.ok) return r;
    const w = this.writeIngressBytes(r.value, sideBytes, 0);
    if (!w.ok) return w;
    try {
      r.value.wasm_cp2_restore_side(gen, 0, CP2_SIDE_BYTES, isCompare ? 1 : 0);
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
    return this.parseNewSession(r.value, gen);
  }

  /** Exports one session's 286,752-byte TC-CP2 side record as a direct view over `I_COMMITTED_RESP` (caller copies immediately into host slot). */
  exportCp2SideView(session: WasmSimSession): Result<Uint8Array> {
    const gen = session.getGeneration();
    const r = this.ensureActive(gen);
    if (!r.ok) return r;
    try {
      const rc = r.value.wasm_cp2_export_side(gen, session.getHandleId());
      if (rc !== 1) {
        const parsed = this.readLastJson<never>(r.value);
        if (!parsed.ok) return parsed;
        return {
          ok: false,
          error: parsed.value.ok
            ? { error_kind: "Execution", message: "Checkpoint side export failed." }
            : {
                error_kind: sanitizeErrorKind(parsed.value.error_kind),
                message: parsed.value.message,
              },
        };
      }
      const view = this.readLastBytes(r.value);
      if (view.byteLength !== CP2_SIDE_BYTES) {
        return {
          ok: false,
          error: { error_kind: "Execution", message: "Unexpected checkpoint side byte length." },
        };
      }
      return { ok: true, value: view };
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
  }

  /** Internal helper for `WasmSimSession` calls (always enforces active generation + trap containment). */
  callSessionExport(
    gen: number,
    fn: (raw: RawWasmExports) => number,
    ingressBytes?: Uint8Array,
  ): Result<RawWasmExports> {
    const r = this.ensureActive(gen);
    if (!r.ok) return r;
    if (ingressBytes) {
      const w = this.writeIngressBytes(r.value, ingressBytes, 0);
      if (!w.ok) return w;
    }
    try {
      fn(r.value);
      return { ok: true, value: r.value };
    } catch {
      return { ok: false, error: this.handleTrap() };
    }
  }

  readRawOutputSlice(raw: RawWasmExports): { bytes: Uint8Array; streamTotal: number } {
    return {
      bytes: this.readLastBytes(raw),
      streamTotal: raw.wasm_last_stream_total() >>> 0,
    };
  }

  private parseNewSession(raw: RawWasmExports, gen: number): Result<WasmSimSession> {
    const parsed = this.readLastJson<StepSnapshot>(raw);
    if (!parsed.ok) return parsed;
    const body = parsed.value;
    if (!body.ok || !body.data || typeof body.session_id !== "number") {
      return {
        ok: false,
        error: body.ok
          ? { error_kind: "Execution", message: "Empty WASM response." }
          : {
              error_kind: sanitizeErrorKind(body.error_kind),
              message: body.message,
            },
      };
    }
    return {
      ok: true,
      value: new WasmSimSession(this, gen, body.session_id >>> 0, body.data),
    };
  }
}

export class WasmSimSession {
  private readonly engine: WasmEngine;
  private readonly generation: number;
  private sessionId: number;
  private current: StepSnapshot;
  private disposed = false;

  constructor(
    engine: WasmEngine,
    generation: number,
    sessionId: number,
    initial: StepSnapshot,
  ) {
    this.engine = engine;
    this.generation = generation;
    this.sessionId = sessionId;
    this.current = initial;
  }

  getGeneration(): number {
    return this.generation;
  }

  getHandleId(): number {
    return this.sessionId;
  }

  isAlive(): boolean {
    return !this.disposed && this.sessionId !== 0 && !this.engine.isRetired() && this.engine.getGeneration() === this.generation;
  }

  snapshot(): StepSnapshot {
    return this.current;
  }

  /** Marks handle locally retired WITHOUT calling a dead or wrong-generation WASM instance! */
  invalidateLocal(): void {
    this.disposed = true;
    this.sessionId = 0;
  }

  dispose(): void {
    if (this.disposed || this.sessionId === 0) return;
    const sid = this.sessionId;
    this.disposed = true;
    this.sessionId = 0;
    // Never touch a dead or retired generation!
    if (this.engine.isRetired() || this.engine.getGeneration() !== this.generation) {
      return;
    }
    void this.engine.callSessionExport(this.generation, (raw) =>
      raw.wasm_session_free(this.generation, sid),
    );
  }

  stepMutator(fiberIdx: 0 | 1): Result<StepSnapshot> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const call = this.engine.callSessionExport(this.generation, (raw) =>
      raw.wasm_session_step_mutator(this.generation, sid, fiberIdx),
    );
    if (!call.ok) return call;
    return this.consumeStepResult(call.value);
  }

  stepCollector(): Result<StepSnapshot> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const call = this.engine.callSessionExport(this.generation, (raw) =>
      raw.wasm_session_step_collector(this.generation, sid),
    );
    if (!call.ok) return call;
    return this.consumeStepResult(call.value);
  }

  stepScheduled(): Result<StepSnapshot> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const call = this.engine.callSessionExport(this.generation, (raw) =>
      raw.wasm_session_step_scheduled(this.generation, sid),
    );
    if (!call.ok) return call;
    return this.consumeStepResult(call.value);
  }

  scrubToResult(stepIndex: number): Result<StepSnapshot> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const target = Math.max(0, Math.floor(stepIndex));
    const call = this.engine.callSessionExport(this.generation, (raw) =>
      raw.wasm_session_scrub_to(this.generation, sid, target),
    );
    if (!call.ok) return call;
    return this.consumeStepResult(call.value);
  }

  scrubTo(stepIndex: number): StepSnapshot {
    const res = this.scrubToResult(stepIndex);
    return res.ok ? res.value : this.current;
  }

  applyLegalMutatorEdit(op: LegalMutatorOp): Result<StepSnapshot> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const rawBytes = enc.encode(JSON.stringify(op));
    const call = this.engine.callSessionExport(
      this.generation,
      (raw) => raw.wasm_session_apply_edit(this.generation, sid, 0, rawBytes.byteLength),
      rawBytes,
    );
    if (!call.ok) return call;
    return this.consumeStepResult(call.value);
  }

  changePolicyAndResimulate(newPolicy: CollectorPolicy): Result<StepSnapshot> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const rawBytes = enc.encode(
      JSON.stringify({
        barrier: newPolicy.barrier,
        root_scan: newPolicy.root_scan,
        rescan: newPolicy.rescan,
        alloc_color_during_mark: newPolicy.alloc_color_during_mark,
      }),
    );
    const call = this.engine.callSessionExport(
      this.generation,
      (raw) => raw.wasm_session_change_policy(this.generation, sid, 0, rawBytes.byteLength),
      rawBytes,
    );
    if (!call.ok) return call;
    return this.consumeStepResult(call.value);
  }

  /** Transactional staging variant returning a new `WasmSimSession` for the pending handle without mutating `this`. */
  stagePolicyChange(newPolicy: CollectorPolicy): Result<WasmSimSession> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const rawBytes = enc.encode(
      JSON.stringify({
        barrier: newPolicy.barrier,
        root_scan: newPolicy.root_scan,
        rescan: newPolicy.rescan,
        alloc_color_during_mark: newPolicy.alloc_color_during_mark,
      }),
    );
    const call = this.engine.callSessionExport(
      this.generation,
      (raw) => raw.wasm_session_change_policy(this.generation, sid, 0, rawBytes.byteLength),
      rawBytes,
    );
    if (!call.ok) return call;
    return this.consumePendingSessionResult(call.value);
  }

  stageLegalEdit(op: LegalMutatorOp): Result<WasmSimSession> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const rawBytes = enc.encode(JSON.stringify(op));
    const call = this.engine.callSessionExport(
      this.generation,
      (raw) => raw.wasm_session_apply_edit(this.generation, sid, 0, rawBytes.byteLength),
      rawBytes,
    );
    if (!call.ok) return call;
    return this.consumePendingSessionResult(call.value);
  }

  stageStepMutator(fiberIdx: 0 | 1): Result<WasmSimSession> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const call = this.engine.callSessionExport(this.generation, (raw) =>
      raw.wasm_session_step_mutator(this.generation, sid, fiberIdx),
    );
    if (!call.ok) return call;
    return this.consumePendingSessionResult(call.value);
  }

  stageStepCollector(): Result<WasmSimSession> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const call = this.engine.callSessionExport(this.generation, (raw) =>
      raw.wasm_session_step_collector(this.generation, sid),
    );
    if (!call.ok) return call;
    return this.consumePendingSessionResult(call.value);
  }

  stageStepScheduled(): Result<WasmSimSession> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const call = this.engine.callSessionExport(this.generation, (raw) =>
      raw.wasm_session_step_scheduled(this.generation, sid),
    );
    if (!call.ok) return call;
    return this.consumePendingSessionResult(call.value);
  }

  compareCounterfactual(altPolicy: CollectorPolicy): Result<CounterfactualDiff> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const rawBytes = enc.encode(
      JSON.stringify({
        barrier: altPolicy.barrier,
        root_scan: altPolicy.root_scan,
        rescan: altPolicy.rescan,
        alloc_color_during_mark: altPolicy.alloc_color_during_mark,
      }),
    );
    const call = this.engine.callSessionExport(
      this.generation,
      (raw) =>
        raw.wasm_session_compare_counterfactual(this.generation, sid, 0, rawBytes.byteLength),
      rawBytes,
    );
    if (!call.ok) return call;
    const parsed = this.engine.readLastJson<CounterfactualDiff>(call.value);
    if (!parsed.ok) return parsed;
    const body = parsed.value;
    if (!body.ok || !body.data) {
      return {
        ok: false,
        error: body.ok
          ? { error_kind: "Execution", message: "Empty counterfactual diff." }
          : { error_kind: sanitizeErrorKind(body.error_kind), message: body.message },
      };
    }
    return { ok: true, value: body.data };
  }

  /** Segmented streaming replay JSON export — supports arbitrarily large valid edited traces! */
  exportReplayJsonResult(): Result<string> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const chunks: string[] = [];
    let offset = 0;
    const CHUNK = 524_288;
    for (let iter = 0; iter < 64; iter++) {
      let rc = 0;
      const call = this.engine.callSessionExport(this.generation, (raw) => {
        rc = raw.wasm_session_export_json_chunk(this.generation, sid, offset, CHUNK);
        return rc;
      });
      if (!call.ok) return call;
      if (rc !== 1) {
        const parsed = this.engine.readLastJson<never>(call.value);
        if (!parsed.ok) return parsed;
        return {
          ok: false,
          error: parsed.value.ok
            ? { error_kind: "Execution", message: "Replay JSON export failed." }
            : {
                error_kind: sanitizeErrorKind(parsed.value.error_kind),
                message: parsed.value.message,
              },
        };
      }
      const { bytes, streamTotal } = this.engine.readRawOutputSlice(call.value);
      chunks.push(dec.decode(bytes));
      offset += bytes.byteLength;
      if (offset >= streamTotal || bytes.byteLength === 0) {
        return { ok: true, value: chunks.join("") };
      }
    }
    return {
      ok: false,
      error: { error_kind: "BoundsExceeded", message: "Export exceeded maximum segment count." },
    };
  }

  exportReplayJson(): string {
    const res = this.exportReplayJsonResult();
    if (!res.ok) {
      throw new Error(res.error.message);
    }
    return res.value;
  }

  exportReplayBase64Url(stillMotion: boolean): Result<string> {
    if (this.disposed || this.sessionId === 0) {
      return { ok: false, error: { error_kind: "StaleGeneration", message: "Disposed handle." } };
    }
    const sid = this.sessionId;
    const call = this.engine.callSessionExport(this.generation, (raw) =>
      raw.wasm_session_export_b64(this.generation, sid),
    );
    if (!call.ok) return call;
    const parsed = this.engine.readLastJson<never>(call.value);
    if (!parsed.ok) return parsed;
    const body = parsed.value;
    if (!body.ok || typeof body.value !== "string") {
      return {
        ok: false,
        error: body.ok
          ? { error_kind: "Execution", message: "Missing base64url export payload." }
          : { error_kind: sanitizeErrorKind(body.error_kind), message: body.message },
      };
    }
    const prefix = stillMotion ? "?still=1#trace=" : "#trace=";
    return { ok: true, value: `${prefix}${body.value}` };
  }

  private consumeStepResult(raw: RawWasmExports): Result<StepSnapshot> {
    const parsed = this.engine.readLastJson<StepSnapshot>(raw);
    if (!parsed.ok) return parsed;
    const body = parsed.value;
    if (!body.ok || !body.data) {
      return {
        ok: false,
        error: body.ok
          ? { error_kind: "Execution", message: "Empty step snapshot." }
          : { error_kind: sanitizeErrorKind(body.error_kind), message: body.message },
      };
    }
    this.current = body.data;
    return { ok: true, value: body.data };
  }

  private consumePendingSessionResult(raw: RawWasmExports): Result<WasmSimSession> {
    const parsed = this.engine.readLastJson<StepSnapshot>(raw);
    if (!parsed.ok) return parsed;
    const body = parsed.value;
    if (!body.ok || !body.data || typeof body.session_id !== "number") {
      return {
        ok: false,
        error: body.ok
          ? { error_kind: "Execution", message: "Empty staged snapshot." }
          : { error_kind: sanitizeErrorKind(body.error_kind), message: body.message },
      };
    }
    return {
      ok: true,
      value: new WasmSimSession(this.engine, this.generation, body.session_id >>> 0, body.data),
    };
  }
}
