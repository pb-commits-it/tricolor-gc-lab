import { TwoSlotHostCheckpoint } from "../bridge/checkpoint";
import {
  BarrierKind,
  CellCatalogEntry,
  CollectorPolicy,
  LegalMutatorOp,
  Result,
  SimError,
  StepSnapshot,
  WasmEngine,
  WasmSimSession,
} from "../bridge/wasmClient";

export interface PresetOption {
  slug: string;
  code: string;
  title: string;
}

export const PRESET_OPTIONS: PresetOption[] = [
  { slug: "lost-object-uaf", code: "T1 · F1", title: "Lost Object UAF (None vs Barriers)" },
  { slug: "floating-garbage-satb-vs-iu", code: "T2 · F2", title: "Floating Garbage (SATB vs IU)" },
  { slug: "stack-hide-drop-yuasa", code: "T3a · F3a", title: "Stack Hide — Drop Yuasa" },
  { slug: "stack-hide-drop-dijkstra", code: "T3b · F3b", title: "2-Fiber GrayRoot — Drop Dijkstra" },
  { slug: "stack-hide-drop-dijkstra-rescan", code: "T3b · F3c", title: "2-Fiber Yuasa + Terminal Rescan" },
  { slug: "nursery-card-table", code: "T4 · F4a+", title: "Nursery & Dirty Card Table (Sound)" },
  { slug: "nursery-card-drop-sole-ref", code: "T4 · F4a-", title: "Nursery Card Off — Swept Young" },
  { slug: "nursery-card-unforwarded-alias", code: "T4 · F4b-", title: "Nursery Card Off — Stale Alias" },
  { slug: "nursery-defer-capacity-nepotism", code: "F4c", title: "Deferred Minor & Nepotism" },
  { slug: "safepoint-ttsp-loop", code: "T5 · F5", title: "Safepoint Starvation (TTSP = 20)" },
  { slug: "safepoint-ttsp-polled", code: "T5+", title: "Polled Loop (TTSP = 4)" },
  { slug: "mark-term-abort-stw", code: "F12", title: "MarkTermAbortStw (rescan=false)" },
  { slug: "mid-sweep-transient-drop", code: "F9", title: "Mid-Sweep Transient Drop" },
  { slug: "concurrent-sweep-alloc", code: "F7", title: "Concurrent Sweep Cursor Alloc" },
  { slug: "cyclic-garbage-epoch-aba", code: "F6", title: "Cyclic Garbage & Epoch ABA" },
];

const BARRIER_CYCLE: BarrierKind[] = [
  "None",
  "DijkstraInsert",
  "YuasaDelete",
  "HybridUnconditional",
  "Go18HybridConditional",
];

export type SpeedSetting = 0.25 | 1 | 4;

export interface StoppedRecoveryState {
  reason: string;
  canExportLastGood: boolean;
  canRestorePrimaryWithoutCompare: boolean;
  lastVerifiedPreset: string | null;
  lastVerifiedStep: number | null;
  lastVerifiedDigestPrefix: string | null;
}

export interface AppState {
  theme: "light" | "dark";
  stillMotion: boolean;
  grayscaleProbe: boolean;
  fillStrip: boolean;
  shortcutsEnabled: boolean;
  unlockAll40Cells: boolean;
  dualCompareOpen: boolean;
  helpPopoverOpen: boolean;
  tableModalOpen: boolean;
  selectedNodeKey: string | null;
  editTargetSlot: { slot: number; epoch: number; label: string } | null;
  autoplay: boolean;
  speed: SpeedSetting;
  diagnosticError: SimError | null;
  statusBanner: string | null;
  politeAnnouncement: string;
  politeSeq: number;
  assertiveAnnouncement: string;
  assertiveSeq: number;
  snapshot: StepSnapshot;
  compareSnapshot: StepSnapshot | null;
  cellsCatalog: CellCatalogEntry[];
  stoppedState: StoppedRecoveryState | null;
  generation: number;
  publicationCount: number;
}

interface PublishedDescriptor {
  generation: number;
  txToken: number;
  primary: WasmSimSession;
  compare: WasmSimSession | null;
  comparePolicy: CollectorPolicy | null;
  tapeEpoch: number;
}

export interface LabStoreBootstrapOptions {
  theme: "light" | "dark";
  stillMotion: boolean;
  grayscaleProbe: boolean;
  fillStrip: boolean;
  initialPreset?: string;
  initialHash?: string;
  initialStep?: number | null;
  onPostPublishCleanup?: (txToken: number) => void;
}

function defaultComparePolicyFor(curPol: CollectorPolicy): CollectorPolicy {
  return curPol.barrier === "YuasaDelete"
    ? {
        barrier: "DijkstraInsert",
        root_scan: "AtomicAllStacksStw",
        rescan: true,
        alloc_color_during_mark: "White",
      }
    : {
        barrier: "YuasaDelete",
        root_scan: "AtomicAllStacksStw",
        rescan: false,
        alloc_color_during_mark: "Black",
      };
}

function assertSnapshotMatchesCheckpointView(
  rebuilt: StepSnapshot,
  expected: StepSnapshot | null,
): boolean {
  if (!expected) return true;
  if (rebuilt.preset_id !== expected.preset_id) return false;
  if (rebuilt.step_index !== expected.step_index) return false;
  if (rebuilt.total_steps !== expected.total_steps) return false;
  if (rebuilt.state_digest_hex !== expected.state_digest_hex) return false;
  if (rebuilt.show_ttsp_strip !== expected.show_ttsp_strip) return false;
  if (rebuilt.visible_globals.length !== expected.visible_globals.length) return false;
  if (rebuilt.why_line !== expected.why_line) return false;
  return true;
}

function isTrapError(err: SimError): boolean {
  return Boolean(err.trapped) || err.error_kind === "RuntimeFault";
}

function sanitizedDiagnostic(err: SimError): SimError {
  // Never echo raw user imports, edit ops, or raw exception messages.
  switch (err.error_kind) {
    case "BoundsExceeded":
    case "HistoryByteBudgetExceeded":
    case "InvalidReplaySchema":
    case "Execution":
      return { error_kind: err.error_kind, message: err.message };
    case "RuntimeFault":
      return {
        error_kind: "RuntimeFault",
        message: "Runtime fault detected; isolated failed engine generation.",
        trapped: true,
      };
    case "StaleGeneration":
      return {
        error_kind: "StaleGeneration",
        message: "Superseded command ignored after engine generation change.",
      };
    default:
      return {
        error_kind: "WasmInitError",
        message: "Engine initialization failed.",
      };
  }
}

/**
 * Transactional, generation-scoped state controller with bounded 2-slot TC-CP2 host checkpoints
 * and single-latch fail-closed recovery.
 *
 * Undo policy: keeps zero extra undo history stack so host memory stays strictly bounded
 * to two 1 MiB TC-CP2 slots; direct scrub navigates committed frames in O(1) and rejected commands
 * leave the entire committed history, cursor, future, comparison, and selection untouched.
 */
export class LabStore {
  private readonly engine: WasmEngine;
  private readonly checkpoint = new TwoSlotHostCheckpoint();
  private published: PublishedDescriptor | null = null;
  private state: AppState;
  private listeners: Array<(s: AppState) => void> = [];
  private timerId: ReturnType<typeof setInterval> | null = null;
  private txSeq = 0;
  private tapeEpochSeq = 0;
  private activeTxInFlight = false;
  private recoveryLatchArmed = false;
  private lastRecoveryWasCompareFault = false;
  private readonly onPostPublishCleanup?: (txToken: number) => void;

  private constructor(
    engine: WasmEngine,
    initial: PublishedDescriptor | null,
    initialSnap: StepSnapshot,
    catalog: CellCatalogEntry[],
    opts: {
      theme: "light" | "dark";
      stillMotion: boolean;
      grayscaleProbe: boolean;
      fillStrip: boolean;
      diagnosticError: SimError | null;
      statusBanner: string | null;
      stoppedState: StoppedRecoveryState | null;
      onPostPublishCleanup?: (txToken: number) => void;
    },
  ) {
    this.engine = engine;
    this.published = initial;
    this.onPostPublishCleanup = opts.onPostPublishCleanup;
    const assertiveInit = this.extractAssertiveAlert(initialSnap);
    this.state = {
      theme: opts.theme,
      stillMotion: opts.stillMotion,
      grayscaleProbe: opts.grayscaleProbe,
      fillStrip: opts.fillStrip,
      shortcutsEnabled: true,
      unlockAll40Cells: false,
      dualCompareOpen: Boolean(initial?.compare),
      helpPopoverOpen: false,
      tableModalOpen: false,
      selectedNodeKey: this.defaultNodeKey(initialSnap),
      editTargetSlot: null,
      autoplay: false,
      speed: 1,
      diagnosticError: opts.diagnosticError,
      statusBanner: opts.statusBanner,
      politeAnnouncement:
        initialSnap.projection?.polite_summary ??
        `Loaded ${initialSnap.preset_id} at step ${initialSnap.step_index} of ${initialSnap.total_steps}. ${initialSnap.why_line}`,
      politeSeq: 1,
      assertiveAnnouncement: assertiveInit ?? "",
      assertiveSeq: assertiveInit ? 1 : 0,
      snapshot: initialSnap,
      compareSnapshot: initial?.compare ? initial.compare.snapshot() : null,
      cellsCatalog: catalog,
      stoppedState: opts.stoppedState,
      generation: engine.getGeneration(),
      publicationCount: initial ? 1 : 0,
    };
  }

  /**
   * Headless & browser bootstrap supporting controlled startup fault recovery:
   * if initial `#trace=` or preset load traps, retires the dead instance, sets the recovery latch,
   * spawns ONE fresh generation, discards triggering input, and attempts safe preset `lost-object-uaf` ONCE.
   */
  static bootstrapWithOptions(engine: WasmEngine, opts: LabStoreBootstrapOptions): LabStore {
    let diagnosticError: SimError | null = null;
    let statusBanner: string | null = null;
    let latchArmedOnStart = false;
    let primary: WasmSimSession | null = null;
    let catalog: CellCatalogEntry[] = [];

    const loadCatalogSafe = (): CellCatalogEntry[] => {
      try {
        return engine.cellsCatalog();
      } catch {
        return [];
      }
    };

    const attemptLoad = (
      fn: () => Result<WasmSimSession>,
    ): Result<WasmSimSession> => {
      const tx = engine.txBegin(1);
      if (!tx.ok) return tx;
      const res = fn();
      if (!res.ok) {
        if (!isTrapError(res.error)) {
          engine.txAbort(1);
        }
        return res;
      }
      const cm = engine.txCommit(1);
      if (!cm.ok) return cm;
      return res;
    };

    // 1. Try initial `#trace=` hash if present
    if (opts.initialHash && opts.initialHash.startsWith("#trace=")) {
      const loaded = attemptLoad(() => engine.loadReplayBase64Url(opts.initialHash!));
      if (loaded.ok) {
        primary = loaded.value;
      } else if (isTrapError(loaded.error)) {
        diagnosticError = sanitizedDiagnostic(loaded.error);
        latchArmedOnStart = true;
        const fresh = engine.respawnFreshGeneration();
        if (fresh.ok) {
          statusBanner =
            "Startup runtime fault cleared; discarded triggering input and loaded safe default preset.";
          const safeRes = attemptLoad(() =>
            engine.createPresetSession("lost-object-uaf", undefined, true),
          );
          if (safeRes.ok) {
            primary = safeRes.value;
          } else {
            diagnosticError = sanitizedDiagnostic(safeRes.error);
          }
        }
      } else {
        diagnosticError = sanitizedDiagnostic(loaded.error);
      }
    }

    // 2. Otherwise load requested preset (or safe fallback)
    if (!primary && !latchArmedOnStart) {
      const slug = opts.initialPreset ?? "lost-object-uaf";
      const created = attemptLoad(() => engine.createPresetSession(slug, undefined, true));
      if (created.ok) {
        primary = created.value;
      } else if (isTrapError(created.error)) {
        diagnosticError = sanitizedDiagnostic(created.error);
        latchArmedOnStart = true;
        const fresh = engine.respawnFreshGeneration();
        if (fresh.ok) {
          statusBanner =
            "Startup runtime fault cleared; loaded safe default preset.";
          const safeRes = attemptLoad(() =>
            engine.createPresetSession("lost-object-uaf", undefined, true),
          );
          if (safeRes.ok) {
            primary = safeRes.value;
          } else {
            diagnosticError = sanitizedDiagnostic(safeRes.error);
          }
        }
      } else {
        diagnosticError = diagnosticError ?? sanitizedDiagnostic(created.error);
        const fb = attemptLoad(() =>
          engine.createPresetSession("lost-object-uaf", undefined, true),
        );
        if (fb.ok) {
          primary = fb.value;
        } else if (isTrapError(fb.error)) {
          latchArmedOnStart = true;
          const fresh = engine.respawnFreshGeneration();
          if (fresh.ok) {
            const safeRes = attemptLoad(() =>
              engine.createPresetSession("lost-object-uaf", undefined, true),
            );
            if (safeRes.ok) {
              primary = safeRes.value;
            }
          }
        }
      }
    }

    // 3. Apply optional `?step=` query param (strictly inside trap guard!)
    if (primary && opts.initialStep !== undefined && opts.initialStep !== null) {
      const sr = primary.scrubToResult(opts.initialStep);
      if (!sr.ok && isTrapError(sr.error)) {
        primary.invalidateLocal();
        primary = null;
        diagnosticError = sanitizedDiagnostic(sr.error);
        if (!latchArmedOnStart) {
          latchArmedOnStart = true;
          const fresh = engine.respawnFreshGeneration();
          if (fresh.ok) {
            statusBanner = "Startup read fault cleared; loaded safe default preset.";
            const safeRes = attemptLoad(() =>
              engine.createPresetSession("lost-object-uaf", undefined, true),
            );
            if (safeRes.ok) {
              primary = safeRes.value;
            }
          }
        }
      }
    }

    if (primary) {
      catalog = loadCatalogSafe();
      const snap = primary.snapshot();
      const desc: PublishedDescriptor = {
        generation: engine.getGeneration(),
        txToken: 1,
        primary,
        compare: null,
        comparePolicy: null,
        tapeEpoch: 1,
      };
      const store = new LabStore(engine, desc, snap, catalog, {
        theme: opts.theme,
        stillMotion: opts.stillMotion,
        grayscaleProbe: opts.grayscaleProbe,
        fillStrip: opts.fillStrip,
        diagnosticError,
        statusBanner,
        stoppedState: null,
        onPostPublishCleanup: opts.onPostPublishCleanup,
      });
      store.txSeq = 1;
      store.tapeEpochSeq = 1;
      store.recoveryLatchArmed = latchArmedOnStart;
      // Stage, verify & publish initial committed TC-CP2 host checkpoint!
      const sideRes = engine.exportCp2SideView(primary);
      if (sideRes.ok) {
        let stagedOk = false;
        try {
          store.checkpoint.stageFull({
            generation: desc.generation,
            txToken: desc.txToken,
            dualCompareOpen: false,
            stillMotion: opts.stillMotion,
            unlockAll40Cells: false,
            selectedNodeKey: store.state.selectedNodeKey,
            statusNotice: statusBanner,
            comparePolicy: null,
            primarySideSource: sideRes.value,
            compareSideSource: null,
            primarySnapshot: snap,
            compareSnapshot: null,
            tapeEpoch: 1,
          });
          stagedOk =
            store.checkpoint.verifyPending() !== null && store.checkpoint.publishPendingSlot();
        } catch {
          stagedOk = false;
        }
        if (!stagedOk) {
          store.enterStoppedState("Startup checkpoint verification failed.");
        }
      } else if (isTrapError(sideRes.error)) {
        store.handleRuntimeTrap("startup checkpoint", false);
      } else {
        store.enterStoppedState("Startup checkpoint export failed.");
      }
      return store;
    }

    // Both initial attempt and single recovery attempt failed -> clean accessible Stopped State!
    engine.retireCurrentGeneration();
    const emptySnap = makeEmptyStoppedPlaceholderSnapshot();
    const store = new LabStore(engine, null, emptySnap, [], {
      theme: opts.theme,
      stillMotion: opts.stillMotion,
      grayscaleProbe: opts.grayscaleProbe,
      fillStrip: opts.fillStrip,
      diagnosticError: diagnosticError ?? {
        error_kind: "RuntimeFault",
        message: "Engine stopped after repeated startup faults.",
        trapped: true,
      },
      statusBanner: null,
      stoppedState: {
        reason:
          "Simulator stopped after a startup runtime fault could not be recovered in one fresh generation.",
        canExportLastGood: false,
        canRestorePrimaryWithoutCompare: false,
        lastVerifiedPreset: null,
        lastVerifiedStep: null,
        lastVerifiedDigestPrefix: null,
      },
      onPostPublishCleanup: opts.onPostPublishCleanup,
    });
    store.recoveryLatchArmed = true;
    return store;
  }

  static bootstrap(engine: WasmEngine): LabStore {
    const params = new URLSearchParams(window.location.search);
    const reducedMedia = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const stillParam = params.get("still") === "1";
    const stillMotion = reducedMedia || stillParam;
    const grayscaleProbe = params.get("grayscale") === "1";
    const fillStrip = params.get("fillstrip") === "1";

    let savedTheme: string | null = null;
    try {
      savedTheme = window.localStorage.getItem("tricolor-theme");
    } catch {
      savedTheme = null;
    }
    const urlTheme = params.get("theme");
    const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const theme: "light" | "dark" =
      urlTheme === "dark" || urlTheme === "light"
        ? urlTheme
        : savedTheme === "dark" || savedTheme === "light"
          ? savedTheme
          : prefersDark
            ? "dark"
            : "light";

    const stepParam = params.get("step");
    const initialStep = stepParam !== null && /^\d+$/.test(stepParam) ? Number(stepParam) : null;

    const yParam = params.get("y");
    if (yParam !== null && /^\d+$/.test(yParam)) {
      const targetY = Number(yParam);
      requestAnimationFrame(() => window.scrollTo(0, targetY));
    }

    return LabStore.bootstrapWithOptions(engine, {
      theme,
      stillMotion,
      grayscaleProbe,
      fillStrip,
      initialPreset: params.get("preset") ?? "lost-object-uaf",
      initialHash: window.location.hash,
      initialStep,
    });
  }

  getState(): AppState {
    return this.state;
  }

  getEngine(): WasmEngine {
    return this.engine;
  }

  getHostCheckpoint(): TwoSlotHostCheckpoint {
    return this.checkpoint;
  }

  getRecoveryLatchArmed(): boolean {
    return this.recoveryLatchArmed;
  }

  getLastCommittedToken(): number {
    return this.published?.txToken ?? 0;
  }

  subscribe(fn: (s: AppState) => void): () => void {
    this.listeners.push(fn);
    return () => {
      this.listeners = this.listeners.filter((x) => x !== fn);
    };
  }

  private emit(): void {
    for (const fn of this.listeners) {
      fn(this.state);
    }
  }

  private extractAssertiveAlert(snap: StepSnapshot): string | null {
    // Assertive announcements ONLY for safety or VM faults.
    if (snap.projection) {
      return snap.projection.assertive_alert;
    }
    if (snap.invariants.assertive_alert !== undefined) {
      return snap.invariants.assertive_alert;
    }
    return null;
  }

  private defaultNodeKey(snap: StepSnapshot): string | null {
    const faultSlot = snap.slots.find((s) => s.fault_kind !== null);
    if (faultSlot) {
      return `${faultSlot.slot}:${faultSlot.occupied ? (faultSlot.epoch ?? 1) : 0}`;
    }
    if (snap.generational_view) {
      const dirtyCard = snap.generational_view.cards.find(
        (c) => c.state === "Dirty" || c.missing_dirty,
      );
      if (dirtyCard) {
        const cardSlot = snap.slots.find(
          (s) => s.card_index === dirtyCard.card_index && s.occupied,
        );
        if (cardSlot && cardSlot.epoch !== undefined) {
          return `${cardSlot.slot}:${cardSlot.epoch}`;
        }
      }
    }
    const firstOcc = snap.slots.find((s) => s.occupied && s.epoch !== undefined);
    if (firstOcc && firstOcc.epoch !== undefined) {
      return `${firstOcc.slot}:${firstOcc.epoch}`;
    }
    return snap.slots.length > 0 ? `${snap.slots[0].slot}:0` : null;
  }

  private reconcileSelectedKey(snap: StepSnapshot): string | null {
    if (!this.state.selectedNodeKey) {
      return this.defaultNodeKey(snap);
    }
    const curSlot = Number(this.state.selectedNodeKey.split(":")[0]);
    const match = snap.slots.find((s) => s.slot === curSlot);
    if (match) {
      const ep = match.occupied ? (match.epoch ?? 1) : 0;
      return `${match.slot}:${ep}`;
    }
    return this.defaultNodeKey(snap);
  }

  private announceManualStep(snap: StepSnapshot): void {
    this.state.politeSeq += 1;
    this.state.politeAnnouncement =
      snap.projection?.polite_summary ??
      `Step ${snap.step_index} (${snap.executed_op.detail}). ${snap.why_line}`;
    const alert = this.extractAssertiveAlert(snap);
    if (alert) {
      this.state.assertiveSeq += 1;
      this.state.assertiveAnnouncement = alert;
    }
  }

  // ---------- Transactional Executor ----------

  /**
   * Executes one serial explicit user transaction strictly in the inactive pending bank pair,
   * validates both active views + TC-CP2 checkpoint BEFORE commit, publishes ONE atomic host
   * descriptor, and rearms the recovery latch ONLY after successful commit & readback!
   */
  private executeUserTransaction(
    label: string,
    opts: {
      wantCompare: boolean;
      statusNotice: string | null;
      resetSelection?: boolean;
      buildPrimary: (cur: PublishedDescriptor) => Result<WasmSimSession>;
    },
  ): boolean {
    if (this.state.stoppedState || !this.published || this.activeTxInFlight) {
      return false;
    }
    this.stopAutoplay(false);
    const cur = this.published;
    const gen = cur.generation;
    if (gen !== this.engine.getGeneration() || this.engine.isRetired()) {
      return false;
    }

    const txToken = ++this.txSeq;
    this.activeTxInFlight = true;
    let compareFaultStage = false;

    try {
      const bRes = this.engine.txBegin(txToken, gen);
      if (!bRes.ok) {
        if (isTrapError(bRes.error)) {
          this.handleRuntimeTrap(label, false);
        } else {
          this.state.diagnosticError = sanitizedDiagnostic(bRes.error);
          this.emit();
        }
        return false;
      }

      // 1. Build pending primary strictly in inactive bank (live pair stays untouched!)
      const pRes = opts.buildPrimary(cur);
      if (!pRes.ok) {
        if (isTrapError(pRes.error)) {
          this.handleRuntimeTrap(label, false);
        } else {
          this.engine.txAbort(txToken, gen);
          this.state.diagnosticError = sanitizedDiagnostic(pRes.error);
          this.emit();
        }
        return false;
      }
      const pendingPrimary = pRes.value;
      const pSnap = pendingPrimary.snapshot();

      // 2. Build pending comparison in the second inactive bank if comparison is open!
      let pendingCompare: WasmSimSession | null = null;
      let pendingComparePolicy: CollectorPolicy | null = null;
      let cSnap: StepSnapshot | null = null;

      if (opts.wantCompare) {
        compareFaultStage = true;
        pendingComparePolicy = defaultComparePolicyFor(pSnap.policy);
        const cRes = this.engine.openCompareFromSession(pendingPrimary, pendingComparePolicy);
        if (!cRes.ok) {
          if (isTrapError(cRes.error)) {
            this.handleRuntimeTrap(`${label} (comparison)`, true);
          } else {
            this.engine.txAbort(txToken, gen);
            this.state.diagnosticError = sanitizedDiagnostic(cRes.error);
            this.emit();
          }
          return false;
        }
        pendingCompare = cRes.value;
        cSnap = pendingCompare.snapshot();
        compareFaultStage = false;
      } else if (cur.compare) {
        const dropRes = this.engine.txDropCompare(txToken, gen);
        if (!dropRes.ok) {
          if (isTrapError(dropRes.error)) {
            this.handleRuntimeTrap(label, false);
          } else {
            this.engine.txAbort(txToken, gen);
            this.state.diagnosticError = sanitizedDiagnostic(dropRes.error);
            this.emit();
          }
          return false;
        }
      }

      // 3. Stage complete TC-CP2 binary checkpoint into host `pending` 1 MiB slot BEFORE commit!
      const pSideRes = this.engine.exportCp2SideView(pendingPrimary);
      if (!pSideRes.ok) {
        if (isTrapError(pSideRes.error)) {
          this.handleRuntimeTrap(`${label} (checkpoint primary)`, false);
        } else {
          this.engine.txAbort(txToken, gen);
          this.state.diagnosticError = sanitizedDiagnostic(pSideRes.error);
          this.emit();
        }
        return false;
      }
      // Copy primary side into host pending slot BEFORE exporting compare side (both share `I_COMMITTED_RESP`!)
      const pSideCopy = new Uint8Array(pSideRes.value);
      let cSideView: Uint8Array | null = null;
      if (pendingCompare) {
        compareFaultStage = true;
        const cSideRes = this.engine.exportCp2SideView(pendingCompare);
        if (!cSideRes.ok) {
          if (isTrapError(cSideRes.error)) {
            this.handleRuntimeTrap(`${label} (checkpoint comparison)`, true);
          } else {
            this.engine.txAbort(txToken, gen);
            this.state.diagnosticError = sanitizedDiagnostic(cSideRes.error);
            this.emit();
          }
          return false;
        }
        cSideView = cSideRes.value;
        compareFaultStage = false;
      }

      const nextSelectedKey = opts.resetSelection
        ? this.defaultNodeKey(pSnap)
        : this.reconcileSelectedKey(pSnap);
      const nextTapeEpoch = ++this.tapeEpochSeq;

      this.checkpoint.stageFull({
        generation: gen,
        txToken,
        dualCompareOpen: opts.wantCompare && pendingCompare !== null,
        stillMotion: this.state.stillMotion,
        unlockAll40Cells: this.state.unlockAll40Cells,
        selectedNodeKey: nextSelectedKey,
        statusNotice: opts.statusNotice,
        comparePolicy: pendingComparePolicy,
        primarySideSource: pSideCopy,
        compareSideSource: cSideView,
        primarySnapshot: pSnap,
        compareSnapshot: cSnap,
        tapeEpoch: nextTapeEpoch,
      });

      // Verify pending checkpoint cryptographically BEFORE committing WASM bank roles!
      if (!this.checkpoint.verifyPending()) {
        this.engine.txAbort(txToken, gen);
        this.state.diagnosticError = {
          error_kind: "Execution",
          message: "Pending checkpoint verification failed; transaction aborted.",
        };
        this.emit();
        return false;
      }

      // 4. Commit bank role swap in WASM!
      const commitRes = this.engine.txCommit(txToken, gen);
      if (!commitRes.ok) {
        if (isTrapError(commitRes.error)) {
          this.handleRuntimeTrap(`${label} (commit)`, compareFaultStage);
        } else {
          this.engine.txAbort(txToken, gen);
          this.state.diagnosticError = sanitizedDiagnostic(commitRes.error);
          this.emit();
        }
        return false;
      }

      // 5. SINGLE ATOMIC HOST DESCRIPTOR PUBLICATION:
      // Refuse publication if pending checkpoint fails verification.
      if (!this.checkpoint.publishPendingSlot()) {
        this.enterStoppedState("Pending checkpoint publication failed verification.");
        return false;
      }
      const prevPrimary = cur.primary;
      const prevCompare = cur.compare;
      this.published = {
        generation: gen,
        txToken,
        primary: pendingPrimary,
        compare: pendingCompare,
        comparePolicy: pendingComparePolicy,
        tapeEpoch: nextTapeEpoch,
      };
      this.state.publicationCount += 1;

      // Mark retired local JS handles inert (banks were already freed atomically by `wasm_tx_commit`)!
      prevPrimary.invalidateLocal();
      prevCompare?.invalidateLocal();

      // Update reactive UI state from validated committed snapshots
      this.state.snapshot = pSnap;
      this.state.compareSnapshot = cSnap;
      this.state.dualCompareOpen = opts.wantCompare && pendingCompare !== null;
      this.state.selectedNodeKey = nextSelectedKey;
      this.state.diagnosticError = null;
      this.state.statusBanner = opts.statusNotice;
      this.state.editTargetSlot = null;
      this.state.generation = gen;
      this.announceManualStep(pSnap);

      // 6. Post-publish cleanup / readback boundary (a trap here MUST keep the NEW checkpoint!).
      if (this.onPostPublishCleanup) {
        try {
          this.onPostPublishCleanup(txToken);
        } catch {
          this.engine.retireCurrentGeneration();
          this.activeTxInFlight = false;
          this.handleRuntimeTrap(`${label} (post-publish cleanup)`, false);
          return false;
        }
      }

      // Rearm recovery latch ONLY after explicit non-recovery user transaction committed + readback completed!
      this.recoveryLatchArmed = false;
      this.lastRecoveryWasCompareFault = false;
      this.emit();
      return true;
    } finally {
      this.activeTxInFlight = false;
    }
  }

  // ---------- Trap Recovery & Repeat Latch ----------

  private handleRuntimeTrap(context: string, wasCompareFault: boolean): void {
    // 1. Immediately pause playback, invalidate generation, all handles, pending input, timers, callbacks!
    this.stopAutoplay(false);
    if (this.published) {
      this.published.primary.invalidateLocal();
      this.published.compare?.invalidateLocal();
      this.published = null;
    }
    this.engine.retireCurrentGeneration();
    this.activeTxInFlight = false;
    this.state.editTargetSlot = null;

    if (wasCompareFault) {
      this.lastRecoveryWasCompareFault = true;
    }

    // 2. Enforce Repeat Rule: at most ONE fresh generation per recovery latch!
    if (this.recoveryLatchArmed) {
      this.enterStoppedState(
        `Repeated runtime fault during ${context} before a new explicit user transaction completed.`,
      );
      return;
    }

    // Set recovery latch BEFORE attempting restoration!
    this.recoveryLatchArmed = true;

    // 3. Verify committed host TC-CP2 checkpoint before spawning fresh generation
    const verified = this.checkpoint.verifyCommitted();

    const fresh = this.engine.respawnFreshGeneration();
    if (!fresh.ok) {
      this.enterStoppedState("Unable to instantiate fresh WebAssembly generation.");
      return;
    }
    const newGen = fresh.value;
    this.state.generation = newGen;

    // No valid prior checkpoint -> discard triggering input and attempt safe default preset ONCE!
    if (!verified) {
      const txToken = ++this.txSeq;
      const bRes = this.engine.txBegin(txToken, newGen);
      if (!bRes.ok) {
        this.enterStoppedState("Recovery transaction failed with no valid prior checkpoint.");
        return;
      }
      const pRes = this.engine.createPresetSession("lost-object-uaf", undefined, true);
      if (!pRes.ok) {
        this.enterStoppedState("Safe fallback preset failed during recovery.");
        return;
      }
      const cRes = this.engine.txCommit(txToken, newGen);
      if (!cRes.ok) {
        this.enterStoppedState("Safe fallback commit failed during recovery.");
        return;
      }
      const snap = pRes.value.snapshot();
      this.published = {
        generation: newGen,
        txToken,
        primary: pRes.value,
        compare: null,
        comparePolicy: null,
        tapeEpoch: ++this.tapeEpochSeq,
      };
      this.state.snapshot = snap;
      this.state.compareSnapshot = null;
      this.state.dualCompareOpen = false;
      this.state.selectedNodeKey = this.defaultNodeKey(snap);
      this.state.diagnosticError = {
        error_kind: "RuntimeFault",
        message: "Runtime fault detected; recovered safe default preset in a fresh generation.",
      };
      this.state.statusBanner = "Recovered safe default preset.";
      this.state.stoppedState = null;
      this.emit();
      return;
    }

    // 4. Restore committed PRIMARY first — NEVER reissuing the failing command!
    const txToken = ++this.txSeq;
    const bRes = this.engine.txBegin(txToken, newGen);
    if (!bRes.ok) {
      this.enterStoppedState("Fresh generation faulted starting recovery transaction.");
      return;
    }

    const primRes = this.engine.restoreCp2Side(verified.primarySide, false);
    if (!primRes.ok) {
      this.enterStoppedState(
        isTrapError(primRes.error)
          ? "Persistent runtime fault during primary checkpoint restore."
          : "Primary checkpoint verification failed (digest or schema divergence).",
      );
      return;
    }
    const restoredPrimary = primRes.value;

    // Explicit active-view readback check (catches persistent readback faults).
    const readbackPrim = restoredPrimary.scrubToResult(verified.meta.primaryCursor);
    if (!readbackPrim.ok) {
      this.enterStoppedState("Persistent readback fault verifying restored primary active view.");
      return;
    }
    const pSnap = readbackPrim.value;
    if (!assertSnapshotMatchesCheckpointView(pSnap, verified.primaryViewFallback)) {
      this.enterStoppedState("Restored primary active view diverged from committed checkpoint.");
      return;
    }

    // 5. If comparison was committed & open, rebind secondary from its OWN committed TC-CP2 tape!
    let restoredCompare: WasmSimSession | null = null;
    let cSnap: StepSnapshot | null = null;
    let secondaryUnavailableMsg: string | null = null;

    if (verified.meta.dualCompareOpen && verified.compareSide) {
      const cmpRes = this.engine.restoreCp2Side(verified.compareSide, true);
      if (!cmpRes.ok) {
        if (isTrapError(cmpRes.error)) {
          // Persistent comparison trap during secondary restore -> stop cleanly and offer primary-only restore!
          this.lastRecoveryWasCompareFault = true;
          this.enterStoppedState(
            "Comparison pane faulted again during secondary restore; primary record remains exportable or restorable alone.",
          );
          return;
        }
        // Normal secondary validation error: retain usable primary and keep committed compare record!
        secondaryUnavailableMsg =
          "Recovered primary session; comparison pane unavailable after secondary validation error.";
      } else {
        const rbCmp = cmpRes.value.scrubToResult(verified.meta.compareCursor);
        if (!rbCmp.ok) {
          if (isTrapError(rbCmp.error)) {
            this.lastRecoveryWasCompareFault = true;
            this.enterStoppedState(
              "Persistent readback fault verifying restored comparison view.",
            );
            return;
          }
          secondaryUnavailableMsg =
            "Recovered primary session; comparison view readback returned a validation error.";
        } else if (!assertSnapshotMatchesCheckpointView(rbCmp.value, verified.compareViewFallback)) {
          secondaryUnavailableMsg =
            "Recovered primary session; comparison active view diverged and was detached.";
        } else {
          restoredCompare = cmpRes.value;
          cSnap = rbCmp.value;
        }
      }
    }

    const commitRes = this.engine.txCommit(txToken, newGen);
    if (!commitRes.ok) {
      this.enterStoppedState("Failed committing recovered generation.");
      return;
    }

    // Publish recovered generation (note: recoveryLatchArmed STAYS TRUE until next explicit user tx commits!)
    this.published = {
      generation: newGen,
      txToken,
      primary: restoredPrimary,
      compare: restoredCompare,
      comparePolicy: restoredCompare ? verified.meta.comparePolicy : null,
      tapeEpoch: ++this.tapeEpochSeq,
    };
    this.state.snapshot = pSnap;
    this.state.compareSnapshot = cSnap;
    this.state.dualCompareOpen = restoredCompare !== null;
    this.state.selectedNodeKey =
      verified.meta.selectedNodeKey ?? this.defaultNodeKey(pSnap);
    this.state.stillMotion = verified.meta.stillMotion;
    this.state.unlockAll40Cells = verified.meta.unlockAll40Cells;
    this.state.stoppedState = null;
    this.state.diagnosticError = {
      error_kind: "RuntimeFault",
      message:
        secondaryUnavailableMsg ??
        `Recovered last verified state in fresh generation #${newGen} after runtime fault.`,
    };
    this.state.statusBanner =
      secondaryUnavailableMsg ??
      verified.meta.statusNotice ??
      `Recovered committed session at t=${pSnap.step_index}/${pSnap.total_steps}.`;
    this.state.politeSeq += 1;
    this.state.politeAnnouncement = this.state.diagnosticError.message;
    this.emit();
  }

  private enterStoppedState(reason: string): void {
    this.stopAutoplay(false);
    if (this.published) {
      this.published.primary.invalidateLocal();
      this.published.compare?.invalidateLocal();
      this.published = null;
    }
    this.engine.retireCurrentGeneration();
    this.activeTxInFlight = false;

    const verified = this.checkpoint.verifyCommitted();
    const canExport = verified !== null;
    const canRestorePrimaryAlone =
      canExport && (this.lastRecoveryWasCompareFault || Boolean(verified?.meta.dualCompareOpen));

    this.state.stoppedState = {
      reason,
      canExportLastGood: canExport,
      canRestorePrimaryWithoutCompare: canRestorePrimaryAlone,
      lastVerifiedPreset: verified?.primaryViewFallback?.preset_id ?? null,
      lastVerifiedStep: verified ? verified.meta.primaryCursor : null,
      lastVerifiedDigestPrefix: verified?.primaryViewFallback
        ? verified.primaryViewFallback.state_digest_hex.slice(0, 12)
        : null,
    };
    this.state.diagnosticError = {
      error_kind: "RuntimeFault",
      message: reason,
      trapped: true,
    };
    this.state.statusBanner = null;
    this.state.helpPopoverOpen = false;
    this.state.tableModalOpen = false;
    this.state.editTargetSlot = null;
    this.state.assertiveSeq += 1;
    this.state.assertiveAnnouncement = `Simulator stopped: ${reason}`;
    this.emit();
  }

  // ---------- Stopped-State Explicit User Actions ----------

  /** Rebuilds byte-identical public replay JSON directly from committed host TC-CP2 without calling retired WASM. */
  exportLastVerifiedFromStoppedState(): string | null {
    const json = this.checkpoint.exportCommittedPrimaryPublicJson();
    if (!json) {
      this.state.statusBanner = "No verified host checkpoint is available to export.";
      this.emit();
      return null;
    }
    if (typeof document !== "undefined" && typeof URL !== "undefined" && URL.createObjectURL) {
      try {
        const blob = new Blob([json], { type: "application/json" });
        const dlUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = dlUrl;
        a.download = `tricolor-recovered-t${this.state.stoppedState?.lastVerifiedStep ?? 0}.json`;
        a.click();
        URL.revokeObjectURL(dlUrl);
      } catch {
        // Headless unit tests consume the returned JSON string directly
      }
    }
    this.state.statusBanner = "Exported byte-identical replay JSON from verified host checkpoint.";
    this.emit();
    return json;
  }

  /** Deliberate user action in stopped state to restore ONLY the verified primary without comparison. */
  restorePrimaryWithoutComparison(): boolean {
    if (!this.state.stoppedState) return false;
    const verified = this.checkpoint.verifyCommitted();
    if (!verified) {
      this.state.statusBanner = "Verified primary checkpoint is unavailable.";
      this.emit();
      return false;
    }

    const fresh = this.engine.respawnFreshGeneration();
    if (!fresh.ok) {
      this.enterStoppedState("Unable to instantiate fresh generation to restore primary.");
      return false;
    }
    const newGen = fresh.value;
    const txToken = ++this.txSeq;
    const bRes = this.engine.txBegin(txToken, newGen);
    if (!bRes.ok) {
      this.enterStoppedState("Failed beginning primary-only restore transaction.");
      return false;
    }
    const primRes = this.engine.restoreCp2Side(verified.primarySide, false);
    if (!primRes.ok) {
      if (!isTrapError(primRes.error)) {
        this.engine.txAbort(txToken, newGen);
      }
      this.enterStoppedState("Primary-only restore failed.");
      return false;
    }
    const rb = primRes.value.scrubToResult(verified.meta.primaryCursor);
    if (!rb.ok || !assertSnapshotMatchesCheckpointView(rb.value, verified.primaryViewFallback)) {
      if (rb.ok || !isTrapError(rb.error)) {
        this.engine.txAbort(txToken, newGen);
      }
      this.enterStoppedState("Primary-only active-view verification failed.");
      return false;
    }

    // Export, stage, and verify the new checkpoint BEFORE committing or clearing `stoppedState`!
    const pSnap = rb.value;
    const nextEpoch = ++this.tapeEpochSeq;
    const sideView = this.engine.exportCp2SideView(primRes.value);
    if (!sideView.ok) {
      if (!isTrapError(sideView.error)) {
        this.engine.txAbort(txToken, newGen);
      }
      this.enterStoppedState(
        "Primary-only checkpoint export failed; last verified checkpoint preserved.",
      );
      return false;
    }
    try {
      this.checkpoint.stageFull({
        generation: newGen,
        txToken,
        dualCompareOpen: false,
        stillMotion: verified.meta.stillMotion,
        unlockAll40Cells: verified.meta.unlockAll40Cells,
        selectedNodeKey: verified.meta.selectedNodeKey ?? this.defaultNodeKey(pSnap),
        statusNotice: "Restored primary session without comparison.",
        comparePolicy: null,
        primarySideSource: sideView.value,
        compareSideSource: null,
        primarySnapshot: pSnap,
        compareSnapshot: null,
        tapeEpoch: nextEpoch,
      });
    } catch {
      this.engine.txAbort(txToken, newGen);
      this.enterStoppedState(
        "Primary-only checkpoint staging failed; last verified checkpoint preserved.",
      );
      return false;
    }
    if (!this.checkpoint.verifyPending()) {
      this.engine.txAbort(txToken, newGen);
      this.enterStoppedState(
        "Primary-only checkpoint verification failed; last verified checkpoint preserved.",
      );
      return false;
    }

    const cRes = this.engine.txCommit(txToken, newGen);
    if (!cRes.ok) {
      if (!isTrapError(cRes.error)) {
        this.engine.txAbort(txToken, newGen);
      }
      this.enterStoppedState("Primary-only commit failed; last verified checkpoint preserved.");
      return false;
    }

    if (!this.checkpoint.publishPendingSlot()) {
      this.enterStoppedState(
        "Primary-only checkpoint publication failed; last verified checkpoint preserved.",
      );
      return false;
    }

    this.published = {
      generation: newGen,
      txToken,
      primary: primRes.value,
      compare: null,
      comparePolicy: null,
      tapeEpoch: nextEpoch,
    };
    this.state.snapshot = pSnap;
    this.state.compareSnapshot = null;
    this.state.dualCompareOpen = false;
    this.state.selectedNodeKey = verified.meta.selectedNodeKey ?? this.defaultNodeKey(pSnap);
    this.state.stoppedState = null;
    this.state.diagnosticError = null;
    this.state.statusBanner = "Restored primary session without comparison.";
    this.state.generation = newGen;
    this.state.publicationCount += 1;
    // Primary-only restoration does NOT rearm the recovery latch!
    this.lastRecoveryWasCompareFault = false;
    this.announceManualStep(pSnap);
    this.emit();
    return true;
  }

  /** Deliberate user safe reset to default preset (never a loop; preserves last good checkpoint on failure). */
  deliberateSafeReset(): boolean {
    if (!this.state.stoppedState) {
      this.resetCurrent();
      return !this.state.stoppedState;
    }
    const fresh = this.engine.respawnFreshGeneration();
    if (!fresh.ok) {
      this.enterStoppedState("Safe reset failed to instantiate a fresh WebAssembly generation.");
      return false;
    }
    const newGen = fresh.value;
    const txToken = ++this.txSeq;
    const bRes = this.engine.txBegin(txToken, newGen);
    if (!bRes.ok) {
      this.enterStoppedState("Safe reset transaction failed; last verified checkpoint preserved.");
      return false;
    }
    const pRes = this.engine.createPresetSession("lost-object-uaf", undefined, true);
    if (!pRes.ok) {
      if (!isTrapError(pRes.error)) {
        this.engine.txAbort(txToken, newGen);
      }
      this.enterStoppedState("Safe reset could not load default preset; last verified checkpoint preserved.");
      return false;
    }
    const rb = pRes.value.scrubToResult(pRes.value.snapshot().step_index);
    if (!rb.ok) {
      if (!isTrapError(rb.error)) {
        this.engine.txAbort(txToken, newGen);
      }
      this.enterStoppedState("Safe reset readback failed; last verified checkpoint preserved.");
      return false;
    }
    let catalog = this.state.cellsCatalog;
    if (catalog.length === 0) {
      try {
        catalog = this.engine.cellsCatalog();
      } catch {
        this.enterStoppedState("Safe reset catalog readback failed.");
        return false;
      }
      if (this.engine.isRetired()) {
        this.enterStoppedState("Safe reset catalog readback faulted; last verified checkpoint preserved.");
        return false;
      }
    }

    // Export, stage, and verify checkpoint BEFORE committing or clearing `stoppedState`!
    const pSnap = rb.value;
    const nextEpoch = ++this.tapeEpochSeq;
    const sideView = this.engine.exportCp2SideView(pRes.value);
    if (!sideView.ok) {
      if (!isTrapError(sideView.error)) {
        this.engine.txAbort(txToken, newGen);
      }
      this.enterStoppedState(
        "Safe reset checkpoint export failed; last verified checkpoint preserved.",
      );
      return false;
    }
    try {
      this.checkpoint.stageFull({
        generation: newGen,
        txToken,
        dualCompareOpen: false,
        stillMotion: this.state.stillMotion,
        unlockAll40Cells: false,
        selectedNodeKey: this.defaultNodeKey(pSnap),
        statusNotice: "Safe reset complete; loaded default preset.",
        comparePolicy: null,
        primarySideSource: sideView.value,
        compareSideSource: null,
        primarySnapshot: pSnap,
        compareSnapshot: null,
        tapeEpoch: nextEpoch,
      });
    } catch {
      this.engine.txAbort(txToken, newGen);
      this.enterStoppedState(
        "Safe reset checkpoint staging failed; last verified checkpoint preserved.",
      );
      return false;
    }
    if (!this.checkpoint.verifyPending()) {
      this.engine.txAbort(txToken, newGen);
      this.enterStoppedState(
        "Safe reset checkpoint verification failed; last verified checkpoint preserved.",
      );
      return false;
    }

    const cRes = this.engine.txCommit(txToken, newGen);
    if (!cRes.ok) {
      if (!isTrapError(cRes.error)) {
        this.engine.txAbort(txToken, newGen);
      }
      this.enterStoppedState("Safe reset commit failed; last verified checkpoint preserved.");
      return false;
    }

    if (!this.checkpoint.publishPendingSlot()) {
      this.enterStoppedState(
        "Safe reset checkpoint publication failed; last verified checkpoint preserved.",
      );
      return false;
    }

    this.published = {
      generation: newGen,
      txToken,
      primary: pRes.value,
      compare: null,
      comparePolicy: null,
      tapeEpoch: nextEpoch,
    };
    this.state.cellsCatalog = catalog;
    this.state.snapshot = pSnap;
    this.state.compareSnapshot = null;
    this.state.dualCompareOpen = false;
    this.state.unlockAll40Cells = false;
    this.state.selectedNodeKey = this.defaultNodeKey(pSnap);
    this.state.stoppedState = null;
    this.state.diagnosticError = null;
    this.state.statusBanner = "Safe reset complete; loaded default preset.";
    this.state.generation = newGen;
    this.state.publicationCount += 1;
    this.recoveryLatchArmed = false;
    this.lastRecoveryWasCompareFault = false;
    this.announceManualStep(pSnap);
    this.emit();
    return true;
  }

  // ---------- UI Settings & Pure View Actions ----------

  setTheme(theme: "light" | "dark"): void {
    this.state.theme = theme;
    try {
      window.localStorage.setItem("tricolor-theme", theme);
    } catch {
      // ignore storage restriction
    }
    this.emit();
  }

  toggleTheme(): void {
    this.setTheme(this.state.theme === "light" ? "dark" : "light");
  }

  setShortcutsEnabled(on: boolean): void {
    this.state.shortcutsEnabled = on;
    this.emit();
  }

  setUnlockAll40Cells(on: boolean): void {
    this.state.unlockAll40Cells = on;
    this.emit();
  }

  setHelpPopoverOpen(open: boolean): void {
    if (this.state.stoppedState) return;
    this.state.helpPopoverOpen = open;
    this.emit();
  }

  setTableModalOpen(open: boolean): void {
    if (this.state.stoppedState) return;
    this.state.tableModalOpen = open;
    this.emit();
  }

  selectNode(key: string): void {
    if (this.state.stoppedState) return;
    this.state.selectedNodeKey = key;
    this.emit();
  }

  openEditForNode(slot: number, epoch: number, label: string): void {
    if (this.state.stoppedState) return;
    this.stopAutoplay(false);
    this.state.editTargetSlot = { slot, epoch, label };
    this.emit();
  }

  closeEditModal(): void {
    this.state.editTargetSlot = null;
    this.emit();
  }

  clearDiagnostic(): void {
    this.state.diagnosticError = null;
    this.state.statusBanner = null;
    this.emit();
  }

  notifyDisabledAction(reason: string): void {
    this.state.statusBanner = reason;
    this.emit();
  }

  // ---------- Transactional State-Mutating Commands ----------

  toggleDualCompare(): void {
    if (this.state.stoppedState || !this.published || this.activeTxInFlight) return;
    const nextOpen = !this.state.dualCompareOpen;
    this.stopAutoplay(false);
    const cur = this.published;
    const gen = cur.generation;
    if (gen !== this.engine.getGeneration() || this.engine.isRetired()) {
      return;
    }

    const txToken = ++this.txSeq;
    this.activeTxInFlight = true;
    try {
      if (!nextOpen) {
        // Close comparison cleanly in a transaction without rebuilding primary
        const bRes = this.engine.txBegin(txToken, gen);
        if (!bRes.ok) {
          if (isTrapError(bRes.error)) {
            this.handleRuntimeTrap("close compare", false);
          } else {
            this.state.diagnosticError = sanitizedDiagnostic(bRes.error);
            this.emit();
          }
          return;
        }
        const dRes = this.engine.txDropCompare(txToken, gen);
        if (!dRes.ok) {
          if (isTrapError(dRes.error)) {
            this.handleRuntimeTrap("close compare", false);
          } else {
            this.engine.txAbort(txToken, gen);
            this.state.diagnosticError = sanitizedDiagnostic(dRes.error);
            this.emit();
          }
          return;
        }
        const pSide = this.engine.exportCp2SideView(cur.primary);
        if (!pSide.ok) {
          if (isTrapError(pSide.error)) {
            this.handleRuntimeTrap("close compare checkpoint", false);
          } else {
            this.engine.txAbort(txToken, gen);
            this.state.diagnosticError = sanitizedDiagnostic(pSide.error);
            this.emit();
          }
          return;
        }
        const nextEpoch = ++this.tapeEpochSeq;
        this.checkpoint.stageFull({
          generation: gen,
          txToken,
          dualCompareOpen: false,
          stillMotion: this.state.stillMotion,
          unlockAll40Cells: this.state.unlockAll40Cells,
          selectedNodeKey: this.state.selectedNodeKey,
          statusNotice: null,
          comparePolicy: null,
          primarySideSource: pSide.value,
          compareSideSource: null,
          primarySnapshot: this.state.snapshot,
          compareSnapshot: null,
          tapeEpoch: nextEpoch,
        });
        if (!this.checkpoint.verifyPending()) {
          this.engine.txAbort(txToken, gen);
          this.state.diagnosticError = {
            error_kind: "Execution",
            message: "Pending checkpoint verification failed closing comparison pane.",
          };
          this.emit();
          return;
        }
        const cRes = this.engine.txCommit(txToken, gen);
        if (!cRes.ok) {
          if (isTrapError(cRes.error)) {
            this.handleRuntimeTrap("close compare commit", false);
          } else {
            this.engine.txAbort(txToken, gen);
            this.state.diagnosticError = sanitizedDiagnostic(cRes.error);
            this.emit();
          }
          return;
        }
        if (!this.checkpoint.publishPendingSlot()) {
          this.enterStoppedState("Pending checkpoint publication failed closing comparison pane.");
          return;
        }
        const oldCmp = cur.compare;
        this.published = {
          ...cur,
          txToken,
          compare: null,
          comparePolicy: null,
          tapeEpoch: nextEpoch,
        };
        oldCmp?.invalidateLocal();
        this.state.dualCompareOpen = false;
        this.state.compareSnapshot = null;
        this.state.diagnosticError = null;
        this.state.publicationCount += 1;
        this.recoveryLatchArmed = false;
        this.emit();
        return;
      }

      // Open comparison in `PendingComparison` bank while keeping live primary intact!
      const bRes = this.engine.txBegin(txToken, gen);
      if (!bRes.ok) {
        if (isTrapError(bRes.error)) {
          this.handleRuntimeTrap("open compare", true);
        } else {
          this.state.diagnosticError = sanitizedDiagnostic(bRes.error);
          this.emit();
        }
        return;
      }
      const altPol = defaultComparePolicyFor(this.state.snapshot.policy);
      const cRes = this.engine.openCompareFromSession(cur.primary, altPol);
      if (!cRes.ok) {
        if (isTrapError(cRes.error)) {
          this.handleRuntimeTrap("open compare", true);
        } else {
          this.engine.txAbort(txToken, gen);
          this.state.diagnosticError = sanitizedDiagnostic(cRes.error);
          this.emit();
        }
        return;
      }
      const pendingCmp = cRes.value;
      const pSideRes = this.engine.exportCp2SideView(cur.primary);
      if (!pSideRes.ok) {
        if (isTrapError(pSideRes.error)) {
          this.handleRuntimeTrap("open compare checkpoint", true);
        } else {
          this.engine.txAbort(txToken, gen);
          this.state.diagnosticError = sanitizedDiagnostic(pSideRes.error);
          this.emit();
        }
        return;
      }
      const pSideCopy = new Uint8Array(pSideRes.value);
      const cSideRes = this.engine.exportCp2SideView(pendingCmp);
      if (!cSideRes.ok) {
        if (isTrapError(cSideRes.error)) {
          this.handleRuntimeTrap("open compare checkpoint", true);
        } else {
          this.engine.txAbort(txToken, gen);
          this.state.diagnosticError = sanitizedDiagnostic(cSideRes.error);
          this.emit();
        }
        return;
      }
      const nextEpoch = ++this.tapeEpochSeq;
      this.checkpoint.stageFull({
        generation: gen,
        txToken,
        dualCompareOpen: true,
        stillMotion: this.state.stillMotion,
        unlockAll40Cells: this.state.unlockAll40Cells,
        selectedNodeKey: this.state.selectedNodeKey,
        statusNotice: null,
        comparePolicy: altPol,
        primarySideSource: pSideCopy,
        compareSideSource: cSideRes.value,
        primarySnapshot: this.state.snapshot,
        compareSnapshot: pendingCmp.snapshot(),
        tapeEpoch: nextEpoch,
      });
      if (!this.checkpoint.verifyPending()) {
        this.engine.txAbort(txToken, gen);
        this.state.diagnosticError = {
          error_kind: "Execution",
          message: "Pending checkpoint verification failed opening comparison pane.",
        };
        this.emit();
        return;
      }
      const commitRes = this.engine.txCommit(txToken, gen);
      if (!commitRes.ok) {
        if (isTrapError(commitRes.error)) {
          this.handleRuntimeTrap("open compare commit", true);
        } else {
          this.engine.txAbort(txToken, gen);
          this.state.diagnosticError = sanitizedDiagnostic(commitRes.error);
          this.emit();
        }
        return;
      }
      if (!this.checkpoint.publishPendingSlot()) {
        this.enterStoppedState("Pending checkpoint publication failed opening comparison pane.");
        return;
      }
      const oldCmp = cur.compare;
      this.published = {
        ...cur,
        txToken,
        compare: pendingCmp,
        comparePolicy: altPol,
        tapeEpoch: nextEpoch,
      };
      oldCmp?.invalidateLocal();
      this.state.dualCompareOpen = true;
      this.state.compareSnapshot = pendingCmp.snapshot();
      this.state.diagnosticError = null;
      this.state.publicationCount += 1;
      this.recoveryLatchArmed = false;
      this.lastRecoveryWasCompareFault = false;
      this.emit();
    } finally {
      this.activeTxInFlight = false;
    }
  }

  loadPreset(presetSlug: string): void {
    this.executeUserTransaction("load preset", {
      wantCompare: this.state.dualCompareOpen,
      statusNotice: null,
      resetSelection: true,
      buildPrimary: () => this.engine.createPresetSession(presetSlug, undefined, true),
    });
  }

  resetCurrent(): void {
    if (this.state.stoppedState) return;
    const slug = this.state.snapshot.preset_id;
    if (slug && slug !== "custom") {
      this.loadPreset(slug);
    } else {
      this.scrubTo(0, true);
    }
  }

  /**
   * Direct O(1) indexed scrub (`bank_base + 1664 * step`, ZERO prefix replay, bounded cursor-delta checkpoint!).
   * Explicitly rearms the recovery latch ONLY on explicit manual user scrub (`fromAutoplay === false`).
   */
  scrubTo(stepIndex: number, announce = true, fromAutoplay = false): void {
    if (this.state.stoppedState || !this.published) return;
    if (!fromAutoplay) {
      this.stopAutoplay(false);
    }
    const cur = this.published;
    const gen = cur.generation;
    if (gen !== this.engine.getGeneration() || this.engine.isRetired()) {
      return;
    }

    const pRes = cur.primary.scrubToResult(stepIndex);
    if (!pRes.ok) {
      if (isTrapError(pRes.error)) {
        this.handleRuntimeTrap("scrub", false);
      } else {
        this.state.diagnosticError = sanitizedDiagnostic(pRes.error);
        this.emit();
      }
      return;
    }
    const pSnap = pRes.value;

    let cSnap: StepSnapshot | null = null;
    if (cur.compare && this.state.dualCompareOpen) {
      const cTarget = Math.min(pSnap.step_index, cur.compare.snapshot().total_steps);
      const cRes = cur.compare.scrubToResult(cTarget);
      if (!cRes.ok) {
        if (isTrapError(cRes.error)) {
          this.handleRuntimeTrap("compare scrub", true);
          return;
        }
      } else {
        cSnap = cRes.value;
      }
    }

    const nextSel = this.reconcileSelectedKey(pSnap);
    const txToken = ++this.txSeq;
    const stagedDelta = this.checkpoint.stageCursorDelta({
      generation: gen,
      txToken,
      primarySnapshot: pSnap,
      compareSnapshot: cSnap,
      selectedNodeKey: nextSel,
      statusNotice: this.state.statusBanner,
      dualCompareOpen: this.state.dualCompareOpen && cur.compare !== null,
      stillMotion: this.state.stillMotion,
      unlockAll40Cells: this.state.unlockAll40Cells,
      comparePolicy: cur.comparePolicy,
      tapeEpoch: cur.tapeEpoch,
    });
    if (stagedDelta) {
      // `publishPendingSlot()` runs `verifyPending()` before flipping the committed slot.
      this.checkpoint.publishPendingSlot();
    }
    this.published = { ...cur, txToken };
    this.state.snapshot = pSnap;
    this.state.compareSnapshot = cSnap;
    this.state.editTargetSlot = null;
    this.state.selectedNodeKey = nextSel;
    this.state.publicationCount += 1;

    // Automatic playback NEVER rearms the recovery latch!
    if (!fromAutoplay) {
      this.recoveryLatchArmed = false;
      this.lastRecoveryWasCompareFault = false;
    }

    if (announce) {
      this.announceManualStep(pSnap);
    } else if (fromAutoplay) {
      const alert = this.extractAssertiveAlert(pSnap);
      if (alert) {
        this.state.assertiveSeq += 1;
        this.state.assertiveAnnouncement = alert;
      }
    }
    this.emit();
  }

  stepMutator(fiberIdx: 0 | 1): void {
    this.executeUserTransaction("step mutator", {
      wantCompare: this.state.dualCompareOpen,
      statusNotice: null,
      buildPrimary: (cur) => cur.primary.stageStepMutator(fiberIdx),
    });
  }

  stepCollector(): void {
    this.executeUserTransaction("step collector", {
      wantCompare: this.state.dualCompareOpen,
      statusNotice: null,
      buildPrimary: (cur) => cur.primary.stageStepCollector(),
    });
  }

  stepScheduled(): void {
    this.executeUserTransaction("step scheduled", {
      wantCompare: this.state.dualCompareOpen,
      statusNotice: null,
      buildPrimary: (cur) => cur.primary.stageStepScheduled(),
    });
  }

  applyLegalEdit(op: LegalMutatorOp): void {
    this.executeUserTransaction("apply legal edit", {
      wantCompare: this.state.dualCompareOpen,
      statusNotice: `Forked schedule via legal ${op.op}`,
      buildPrimary: (cur) => cur.primary.stageLegalEdit(op),
    });
  }

  changePolicy(newPolicy: CollectorPolicy): void {
    this.executeUserTransaction("change policy", {
      wantCompare: this.state.dualCompareOpen,
      statusNotice: null,
      buildPrimary: (cur) => cur.primary.stagePolicyChange(newPolicy),
    });
  }

  cycleBarrierAndResimulate(): void {
    if (this.state.stoppedState) return;
    const cur = this.state.snapshot.policy;
    const idx = BARRIER_CYCLE.indexOf(cur.barrier);
    const nextB = BARRIER_CYCLE[(idx + 1) % BARRIER_CYCLE.length];
    const nextPol: CollectorPolicy = this.state.unlockAll40Cells
      ? {
          barrier: nextB,
          root_scan: cur.root_scan,
          rescan: cur.rescan,
          alloc_color_during_mark: cur.alloc_color_during_mark,
        }
      : this.curatedPolicyForBarrier(nextB);
    this.changePolicy(nextPol);
  }

  private curatedPolicyForBarrier(barrier: BarrierKind): CollectorPolicy {
    switch (barrier) {
      case "None":
        return {
          barrier: "None",
          root_scan: "AtomicAllStacksStw",
          rescan: false,
          alloc_color_during_mark: "Black",
        };
      case "DijkstraInsert":
        return {
          barrier: "DijkstraInsert",
          root_scan: "AtomicAllStacksStw",
          rescan: true,
          alloc_color_during_mark: "White",
        };
      case "YuasaDelete":
        return {
          barrier: "YuasaDelete",
          root_scan: "AtomicAllStacksStw",
          rescan: false,
          alloc_color_during_mark: "Black",
        };
      case "HybridUnconditional":
        return {
          barrier: "HybridUnconditional",
          root_scan: "IncrementalPerFiberSafepoint",
          rescan: false,
          alloc_color_during_mark: "Black",
        };
      case "Go18HybridConditional":
        return {
          barrier: "Go18HybridConditional",
          root_scan: "IncrementalPerFiberSafepoint",
          rescan: false,
          alloc_color_during_mark: "Black",
        };
    }
  }

  setSpeed(speed: SpeedSetting): void {
    this.state.speed = speed;
    if (this.state.autoplay) {
      this.restartAutoplayTimer();
    }
    this.emit();
  }

  toggleAutoplay(): void {
    if (this.state.stoppedState || !this.published) return;
    if (this.state.autoplay) {
      this.stopAutoplay(true);
      this.emit();
      return;
    }
    if (this.state.snapshot.step_index >= this.state.snapshot.total_steps) {
      this.scrubTo(0, false, true);
      if (this.state.stoppedState) return;
    }
    this.state.autoplay = true;
    this.state.politeSeq += 1;
    this.state.politeAnnouncement = `Autoplay started at ${this.state.speed}x from step ${this.state.snapshot.step_index}.`;
    this.restartAutoplayTimer();
    this.emit();
  }

  private restartAutoplayTimer(): void {
    if (this.timerId !== null) {
      clearInterval(this.timerId);
    }
    const boundGen = this.published?.generation ?? this.engine.getGeneration();
    const boundTapeEpoch = this.tapeEpochSeq;
    const intervalMs = Math.round(360 / this.state.speed);
    this.timerId = setInterval(() => {
      // Recheck generation and timeline epoch before every timer tick!
      if (
        !this.state.autoplay ||
        this.state.stoppedState ||
        !this.published ||
        this.published.generation !== boundGen ||
        this.engine.getGeneration() !== boundGen ||
        this.tapeEpochSeq !== boundTapeEpoch ||
        this.engine.isRetired()
      ) {
        this.stopAutoplay(false);
        return;
      }
      if (this.state.snapshot.step_index < this.state.snapshot.total_steps) {
        this.scrubTo(this.state.snapshot.step_index + 1, false, true);
        if (
          !this.state.stoppedState &&
          this.state.snapshot.step_index >= this.state.snapshot.total_steps
        ) {
          this.stopAutoplay(true);
          this.emit();
        }
      } else {
        this.stopAutoplay(true);
        this.emit();
      }
    }, intervalMs);
  }

  stopAutoplay(announceEnd: boolean): void {
    const wasPlaying = this.state.autoplay;
    if (this.timerId !== null) {
      clearInterval(this.timerId);
      this.timerId = null;
    }
    this.state.autoplay = false;
    if (wasPlaying && announceEnd) {
      this.state.politeSeq += 1;
      this.state.politeAnnouncement = `Autoplay stopped at step ${this.state.snapshot.step_index}. ${this.state.snapshot.why_line}`;
    }
  }

  /** Exports current session replay JSON (returns `null` if stopped or trapped; recovers on trap). */
  exportCurrentReplayJson(): string | null {
    if (this.state.stoppedState) {
      return this.exportLastVerifiedFromStoppedState();
    }
    if (!this.published) return null;
    const res = this.published.primary.exportReplayJsonResult();
    if (!res.ok) {
      if (isTrapError(res.error)) {
        this.handleRuntimeTrap("export replay JSON", false);
      } else {
        this.state.diagnosticError = sanitizedDiagnostic(res.error);
        this.emit();
      }
      return null;
    }
    return res.value;
  }

  exportShareUrlOrFallbackDownload(): string | null {
    if (this.state.stoppedState) {
      return this.exportLastVerifiedFromStoppedState();
    }
    if (!this.published) return null;
    const b64 = this.published.primary.exportReplayBase64Url(this.state.stillMotion);
    if (b64.ok) {
      if (typeof window !== "undefined") {
        const base = `${window.location.origin}${window.location.pathname}`;
        const share = `${base}${b64.value}`;
        window.history.replaceState(null, "", b64.value);
        try {
          void navigator.clipboard?.writeText?.(share);
        } catch {
          // ignore clipboard permission errors
        }
        this.state.statusBanner = `Updated address bar with replay URL (${b64.value.length} chars) · digest ${this.state.snapshot.state_digest_hex.slice(0, 12)}`;
        this.emit();
        return share;
      }
      return b64.value;
    }
    if (isTrapError(b64.error)) {
      this.handleRuntimeTrap("export share URL", false);
      return null;
    }
    // Fallback to streaming JSON download when `#trace=` exceeds 16,384 chars!
    const rawJson = this.exportCurrentReplayJson();
    if (!rawJson) return null;
    if (typeof document !== "undefined" && typeof URL !== "undefined" && URL.createObjectURL) {
      const blob = new Blob([rawJson], { type: "application/json" });
      const dlUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = dlUrl;
      a.download = `tricolor-replay-t${this.state.snapshot.step_index}.json`;
      a.click();
      URL.revokeObjectURL(dlUrl);
    }
    this.state.statusBanner =
      "#trace= exceeded 16 KiB cap; downloaded deterministic JSON bundle instead.";
    this.emit();
    return rawJson;
  }

  importReplayJsonText(rawText: string, expectedGen?: number, expectedToken?: number): boolean {
    // Recheck BOTH generation and transaction token if invoked across an async boundary!
    if (
      this.state.stoppedState ||
      !this.published ||
      (expectedGen !== undefined && this.published.generation !== expectedGen) ||
      (expectedToken !== undefined && this.published.txToken !== expectedToken)
    ) {
      return false;
    }
    return this.executeUserTransaction("import JSON", {
      wantCompare: this.state.dualCompareOpen,
      statusNotice: "Imported deterministic JSON replay bundle.",
      resetSelection: true,
      buildPrimary: () => this.engine.loadReplayJson(rawText),
    });
  }

  /** Async file reader honoring generation + transaction token recheck after `await`. */
  async importReplayFileAsync(readText: () => Promise<string>): Promise<boolean> {
    if (this.state.stoppedState || !this.published) return false;
    const boundGen = this.published.generation;
    const boundToken = this.published.txToken;
    let text: string;
    try {
      text = await readText();
    } catch {
      return false;
    }
    // Recheck BOTH generation AND transaction token after the async boundary!
    if (
      this.state.stoppedState ||
      !this.published ||
      this.published.generation !== boundGen ||
      this.published.txToken !== boundToken ||
      this.engine.getGeneration() !== boundGen ||
      this.engine.isRetired()
    ) {
      return false;
    }
    this.state.helpPopoverOpen = false;
    return this.importReplayJsonText(text, boundGen, boundToken);
  }

  importTraceHash(rawHash: string, expectedGen?: number, expectedToken?: number): boolean {
    if (
      this.state.stoppedState ||
      !this.published ||
      (expectedGen !== undefined && this.published.generation !== expectedGen) ||
      (expectedToken !== undefined && this.published.txToken !== expectedToken)
    ) {
      return false;
    }
    return this.executeUserTransaction("import trace hash", {
      wantCompare: this.state.dualCompareOpen,
      statusNotice: null,
      resetSelection: true,
      buildPrimary: () => this.engine.loadReplayBase64Url(rawHash),
    });
  }
}

function makeEmptyStoppedPlaceholderSnapshot(): StepSnapshot {
  return {
    preset_id: "stopped",
    total_steps: 0,
    step_index: 0,
    cycle_index: 0,
    history_bytes_used: 0,
    history_byte_budget: 33_554_432,
    stage_mode: "graph",
    show_ttsp_strip: false,
    policy: {
      barrier: "None",
      root_scan: "AtomicAllStacksStw",
      rescan: false,
      alloc_color_during_mark: "Black",
      sound: false,
      witness: null,
    },
    phase: "Idle",
    sweep_cursor: null,
    executed_op: { actor: "Initial", tag: "Stopped", detail: "Stopped" },
    why_line: "Simulator stopped.",
    state_digest_hex: "0".repeat(64),
    visible_globals: [],
    fibers: [],
    mutator_controls: [],
    collector_control: { enabled: false, reason: "Simulator stopped" },
    slots: [],
    severed_edges: [],
    generational_view: null,
    invariants: {
      strong: "NotApplicable",
      strong_breach_edges: [],
      weak: "NotApplicable",
      fatal_unguarded_edges: [],
      card_coverage: "NotApplicable",
      missing_dirty_cards: [],
      oracle_safe: true,
      bad_reachable_refs: [],
      has_fault: false,
      fault_banner: null,
      assertive_alert: null,
    },
    tape_window: [],
    milestones: [0],
    modeled_vm_cost: {
      stw_collector_ops_per_cycle: 0,
      max_contiguous_stw_ops: 0,
      stw_collector_ops: 0,
      mark_term_aborts: 0,
      ttsp_last_fiber_mutator_ops: 0,
      max_ttsp_mutator_ops: 0,
      poll_safepoint_ops: 0,
      total_mutator_ops: 0,
      parked_steps_m0: 0,
      active_steps_m0: 0,
      parked_steps_m1: 0,
      active_steps_m1: 0,
      tricolor_barrier_checks: 0,
      tricolor_barrier_shades: 0,
      mutator_heap_global_stores: 0,
      card_barrier_writes: 0,
      cards_dirtied_transitions: 0,
      mutator_oldgen_field_stores: 0,
      old_slots_scanned_in_dirty_cards: 0,
      dirty_card_slots_with_young_ref: 0,
      total_old_gen_slots: 0,
      minor_scavenges: 0,
      last_scavenge_promoted_count: 0,
      floating_garbage_count: 0,
      pre_sweep_occupied_count: 0,
    },
    counterfactual_badges: [],
  };
}
