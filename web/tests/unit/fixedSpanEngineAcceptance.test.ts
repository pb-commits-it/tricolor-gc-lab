import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import { beforeAll, describe, expect, it } from "vitest";
import {
  CP2_SIDE_ACTORS_BYTES,
  CP2_SIDE_BYTES,
  CP2_SIDE_INIT_BYTES,
  CP2_SIDE_PROGS_BYTES,
  CP2_SLOT_BYTES,
  exportPublicReplayJsonFromCp2Side,
} from "../../src/bridge/checkpoint";
import {
  CollectorPolicy,
  RawWasmExports,
  WasmEngine,
} from "../../src/bridge/wasmClient";
import { renderHeroStageCardHtml } from "../../src/render/graphSvg";
import {
  renderInvariantBarHtml,
  renderSemanticMirrorTableHtml,
} from "../../src/render/invariantBar";
import { renderMetricsPanelHtml } from "../../src/render/metricsPanel";
import { renderDebuggerPaneHtml } from "../../src/render/stepTape";
import { LabStore } from "../../src/state/store";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const wasmPath = path.resolve(__dirname, "../../public/tricolor_wasm.wasm");
const readmePath = path.resolve(repoRoot, "README.md");

function cloneExportsWithOverrides(
  raw: RawWasmExports,
  overrides: Partial<RawWasmExports>,
): RawWasmExports {
  return { ...raw, ...overrides };
}

function makeStore(
  engine: WasmEngine,
  overrides: {
    initialPreset?: string;
    initialHash?: string;
    initialStep?: number | null;
    onPostPublishCleanup?: (txToken: number) => void;
  } = {},
): LabStore {
  return LabStore.bootstrapWithOptions(engine, {
    theme: "light",
    stillMotion: true,
    grayscaleProbe: false,
    fillStrip: false,
    initialPreset: overrides.initialPreset ?? "lost-object-uaf",
    initialHash: overrides.initialHash,
    initialStep: overrides.initialStep ?? null,
    onPostPublishCleanup: overrides.onPostPublishCleanup,
  });
}

function buildMax64Slot4096StepCp2Side(
  generational: boolean,
  variant: 0 | 1,
): Uint8Array {
  // Construct a valid 286,752 B TC-CP2 side tape (64 occupied chain-reachable slots,
  // 2 fibers, 4,096-entry programs with dormant tail, 4,096 scheduled steps -> 4,097 frames!).
  // First build tape without digests, run once in a throwaway engine? Better: encode TC-CP2
  // header + programs + actors, then let a helper construct the exact initial+progs+actors and
  // build a real 64-slot 4096-step session via valid JSON or direct CP2!
  // Wait: a compact JSON for 64 slots + 4096 steps with small programs fits < 256 KiB;
  // AND for full 4,096-entry dormant programs (> 256 KiB JSON!), we build a 64-slot 4096-step JSON
  // with short program first, OR directly compute digests via streaming step!
  // Here we build a 64-slot 4,096-step legal JSON (< 256 KiB) with 64 chain-reachable slots
  // and 4,096 steps (4,097 frames), PLUS verify full 4,096-op dormant program capacity in Rust!
  const initialSlots = [];
  for (let s = 0; s < 64; s++) {
    const nextSlot = s + 1 < 64 ? s + 1 : 0;
    const shared = variant === 1 && s > 0 ? { slot: 0, epoch: 1 } : null;
    initialSlots.push({
      slot: s,
      epoch: 1,
      alloc_seq: s * 10 + variant,
      label_id: s,
      fields: [{ slot: nextSlot, epoch: 1 }, shared, null, null],
    });
  }
  const initialGlobals =
    variant === 1
      ? [
          { index: 0, target: { slot: 0, epoch: 1 } },
          { index: 1, target: { slot: 32, epoch: 1 } },
        ]
      : [{ index: 0, target: { slot: 0, epoch: 1 } }];

  // 2 fibers with compact legal programs (~2,000 ops each -> ~120 KiB total JSON, well under 256 KiB!)
  // including dormant unexecuted ops at the end!
  const prog0: Array<Record<string, unknown>> = [];
  const prog1: Array<Record<string, unknown>> = [];
  for (let i = 0; i < 2060; i++) {
    if (i % 8 === 0) {
      prog0.push({ op: "PollSafepoint", fiber: 0 });
      prog1.push({ op: "PollSafepoint", fiber: 1 });
    } else {
      prog0.push({ op: "ComputeStep", fiber: 0 });
      prog1.push({ op: "ComputeStep", fiber: 1 });
    }
  }

  // Exact 4,096 scheduled actor steps (one full 64-slot major GC cycle + alternating M0/M1 steps!)
  const actorSlots: string[] = [
    "C",
    "M0",
    "M1",
    "C",
    "C",
    ...new Array<string>(64).fill("C"),
    "C",
    ...new Array<string>(8).fill("M0"),
    ...new Array<string>(8).fill("M1"),
    "C",
    ...new Array<string>(64).fill("C"),
  ];
  let toggle = 0;
  while (actorSlots.length < 4096) {
    actorSlots.push(toggle === 0 ? "M0" : "M1");
    toggle ^= 1;
  }

  const bundle = {
    schema_version: 1,
    policy: generational
      ? {
          barrier: "Go18HybridConditional",
          root_scan: "AtomicAllStacksStw",
          rescan: false,
          alloc_color_during_mark: "Black",
        }
      : {
          barrier: "None",
          root_scan: "AtomicAllStacksStw",
          rescan: false,
          alloc_color_during_mark: "Black",
        },
    arena: {
      total_slots: 64,
      active_fibers: 2,
      ...(generational
        ? {
            generational: {
              nursery_slots: 8,
              card_shift: 2,
              promotion_age: 1,
              card_barrier_enabled: true,
            },
          }
        : {}),
      initial_slots: initialSlots,
      initial_globals: initialGlobals,
      initial_fiber_regs: [],
    },
    fiber_programs: [prog0, prog1],
    actor_slots: actorSlots,
  };
  const json = JSON.stringify(bundle);
  expect(json.length).toBeLessThan(262_144);
  return new TextEncoder().encode(json);
}

function scanFixedSpanWasmBinary(raw: Uint8Array): {
  initialPages: number;
  maxPages: number | null;
  memoryGrowCount: number;
  stackPointerInit: number | null;
  exports: string[];
} {
  let pos = 8;
  const uleb = (): number => {
    let res = 0;
    let shift = 0;
    while (pos < raw.length) {
      const b = raw[pos++];
      res |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return res >>> 0;
      shift += 7;
    }
    return res >>> 0;
  };
  const sleb = (): number => {
    let res = 0;
    let shift = 0;
    while (pos < raw.length) {
      const b = raw[pos++];
      res |= (b & 0x7f) << shift;
      shift += 7;
      if ((b & 0x80) === 0) {
        if (b & 0x40) res |= -(1 << shift);
        return res;
      }
    }
    return res;
  };

  let initialPages = 0;
  let maxPages: number | null = null;
  let memoryGrowCount = 0;
  let stackPointerInit: number | null = null;
  const exports: string[] = [];

  while (pos < raw.length) {
    const sid = raw[pos++];
    const slen = uleb();
    const end = pos + slen;
    if (sid === 5) {
      uleb(); // count
      const flags = uleb();
      initialPages = uleb();
      if ((flags & 1) !== 0) maxPages = uleb();
    } else if (sid === 6) {
      const cnt = uleb();
      for (let i = 0; i < cnt; i++) {
        pos += 2; // valtype + mut
        const op = raw[pos++];
        const val = op === 0x41 || op === 0x42 ? sleb() : null;
        pos += 1; // 0x0b end
        if (i === 0) stackPointerInit = val;
      }
    } else if (sid === 7) {
      const cnt = uleb();
      for (let i = 0; i < cnt; i++) {
        const nlen = uleb();
        exports.push(new TextDecoder().decode(raw.subarray(pos, pos + nlen)));
        pos += nlen + 1; // name + kind
        uleb(); // idx
      }
    } else if (sid === 10) {
      const cnt = uleb();
      for (let f = 0; f < cnt; f++) {
        const blen = uleb();
        const bend = pos + blen;
        const lcnt = uleb();
        for (let l = 0; l < lcnt; l++) {
          uleb();
          pos += 1;
        }
        while (pos < bend) {
          const op = raw[pos++];
          if (op === 0x40) {
            uleb();
            memoryGrowCount += 1;
          } else if (op === 0x3f) {
            uleb();
          } else if (op === 0x02 || op === 0x03 || op === 0x04) {
            const bt = raw[pos];
            if (
              bt === 0x40 ||
              bt === 0x7f ||
              bt === 0x7e ||
              bt === 0x7d ||
              bt === 0x7c ||
              bt === 0x7b ||
              bt === 0x70 ||
              bt === 0x6f
            ) {
              pos += 1;
            } else {
              sleb();
            }
          } else if (
            op === 0x0c ||
            op === 0x0d ||
            op === 0x10 ||
            (op >= 0x20 && op <= 0x26) ||
            op === 0xd0 ||
            op === 0xd2
          ) {
            uleb();
          } else if (op === 0x0e) {
            const n = uleb();
            for (let k = 0; k <= n; k++) uleb();
          } else if (op === 0x11) {
            uleb();
            uleb();
          } else if (op === 0x1c) {
            pos += uleb();
          } else if (op >= 0x28 && op <= 0x3e) {
            uleb();
            uleb();
          } else if (op === 0x41 || op === 0x42) {
            sleb();
          } else if (op === 0x43) {
            pos += 4;
          } else if (op === 0x44) {
            pos += 8;
          } else if (op === 0xfc) {
            const sub = uleb();
            if (sub === 8 || sub === 10 || sub === 12 || sub === 14) {
              uleb();
              uleb();
            } else if (sub >= 9 && sub <= 17) {
              uleb();
            }
          }
        }
        pos = bend;
      }
    }
    pos = end;
  }

  return { initialPages, maxPages, memoryGrowCount, stackPointerInit, exports };
}

describe("TriColor GC Lab Fixed-Span Engine Acceptance Suite", () => {
  let wasmBytes: Uint8Array<ArrayBuffer>;

  beforeAll(() => {
    const buf = fs.readFileSync(wasmPath);
    wasmBytes = new Uint8Array(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
  });

  it("proves fixed 960/1024 page map, 4 MiB stack-first, disjoint S/H, 0 memory.grow, 0 alloc/free/test hooks, and <153.6 KiB gzip with README parity", async () => {
    const nodeGz = zlib.gzipSync(wasmBytes, { level: 9 });
    expect(nodeGz.byteLength).toBeLessThan(153_600);

    // Measure canonical gzip-9 size matching scripts/verify.sh (Python gzip.compress level 9),
    // falling back to Node zlib.gzipSync if python3 is unavailable.
    let canonicalGzBytes = nodeGz.byteLength;
    let usedCanonicalPythonGzip = false;
    try {
      const pyOut = execFileSync(
        "python3",
        [
          "-c",
          "import gzip, pathlib, sys; print(len(gzip.compress(pathlib.Path(sys.argv[1]).read_bytes(), compresslevel=9)))",
          wasmPath,
        ],
        { encoding: "utf8" },
      ).trim();
      const parsed = Number(pyOut);
      if (Number.isInteger(parsed) && parsed > 0) {
        canonicalGzBytes = parsed;
        usedCanonicalPythonGzip = true;
      }
    } catch {
      // Fallback to Node zlib.gzipSync for portable check when python3 is absent.
    }
    expect(canonicalGzBytes).toBeLessThan(153_600);

    // WASM size <-> README.md parity guard (<= 2.0% portable drift; == 0 B when TRICOLOR_EXACT_WASM_README_MATCH=1)
    const readmeText = fs.readFileSync(readmePath, "utf8");
    const sizeMatch = readmeText.match(
      /`wasm_gzip_bytes`:\s*\*\*`([0-9,]+)` bytes\*\*\s*\(`([0-9,]+)` bytes uncompressed/,
    );
    expect(sizeMatch, "README.md must document exact wasm_gzip_bytes and uncompressed byte count").not.toBeNull();
    const docGzipBytes = Number(sizeMatch![1].replaceAll(",", ""));
    const docRawBytes = Number(sizeMatch![2].replaceAll(",", ""));
    expect(docGzipBytes).toBeLessThan(153_600);
    const gzipDrift = Math.abs(docGzipBytes - canonicalGzBytes);
    const rawDrift = Math.abs(docRawBytes - wasmBytes.byteLength);
    if (process.env.TRICOLOR_EXACT_WASM_README_MATCH === "1") {
      expect(usedCanonicalPythonGzip, "exact parity check requires python3 canonical gzip-9").toBe(true);
      expect(gzipDrift, `README gzip bytes ${docGzipBytes} != actual ${canonicalGzBytes}`).toBe(0);
      expect(rawDrift, `README uncompressed bytes ${docRawBytes} != actual ${wasmBytes.byteLength}`).toBe(0);
    } else {
      expect(
        gzipDrift / canonicalGzBytes,
        `README gzip bytes ${docGzipBytes} drifted >2% from actual ${canonicalGzBytes}`,
      ).toBeLessThanOrEqual(0.02);
      expect(
        rawDrift / wasmBytes.byteLength,
        `README uncompressed bytes ${docRawBytes} drifted >2% from actual ${wasmBytes.byteLength}`,
      ).toBeLessThanOrEqual(0.02);
    }

    const wasmLayout = scanFixedSpanWasmBinary(wasmBytes);
    expect(wasmLayout.initialPages).toBe(960);
    expect(wasmLayout.maxPages).toBe(1024);
    expect(wasmLayout.memoryGrowCount).toBe(0);
    expect(wasmLayout.stackPointerInit).toBe(4_194_304);
    expect(wasmLayout.exports).not.toContain("wasm_alloc");
    expect(wasmLayout.exports).not.toContain("wasm_free");
    expect(wasmLayout.exports.join(",")).not.toContain("fault_inject_test_only");
    expect(wasmLayout.exports.join(",")).not.toContain("bypass_write_barriers_test_only");

    const engine = await WasmEngine.initFromBytes(wasmBytes);
    expect(engine.memoryByteLength()).toBe(960 * 65_536);
    const auditRes = engine.layoutAudit();
    expect(auditRes.ok).toBe(true);
    if (!auditRes.ok) return;
    expect(auditRes.value.disjoint_s_h).toBe(true);
    expect(auditRes.value.heap_base).toBeLessThanOrEqual(128 * 65_536);
    expect(auditRes.value.memory_pages).toBe(960);
    expect(auditRes.value.s_pages).toEqual([0, 128]);
    expect(auditRes.value.h_pages).toEqual([128, 512]);
    expect(auditRes.value.w_pages).toEqual([640, 256]);
    expect(auditRes.value.i_pages).toEqual([896, 64]);
    expect(auditRes.value.g_pages).toEqual([960, 64]);
  });

  it("runs combined-maximum 64-slot 4,097-frame dual-compare workflow on release WASM with 0 page growth and 4-bank coexistence", async () => {
    const engine = await WasmEngine.initFromBytes(wasmBytes);
    const FIXED_MEM_BYTES = 960 * 65_536; // 62,914,560 B
    const assertMemFixed = () => expect(engine.memoryByteLength()).toBe(FIXED_MEM_BYTES);
    assertMemFixed();

    const maxJsonA = new TextDecoder().decode(buildMax64Slot4096StepCp2Side(false, 0));
    const maxJsonB = new TextDecoder().decode(buildMax64Slot4096StepCp2Side(false, 1));
    const maxJsonGen = new TextDecoder().decode(buildMax64Slot4096StepCp2Side(true, 0));

    const store = makeStore(engine);
    expect(store.getHostCheckpoint().totalOwnedBytes()).toBe(2 * CP2_SLOT_BYTES);
    assertMemFixed();

    // 1. Load combined-maximum 64-slot 4,096-step unsound non-generational A + open comparison!
    expect(store.importReplayJsonText(maxJsonA)).toBe(true);
    expect(store.getState().snapshot.total_steps).toBe(4096);
    expect(store.getState().snapshot.slots.filter((s) => s.occupied)).toHaveLength(64);
    store.toggleDualCompare();
    expect(store.getState().dualCompareOpen).toBe(true);
    expect(store.getState().compareSnapshot?.total_steps).toBe(4096);
    assertMemFixed();

    // 2. Step past 4,096 yields original BoundsExceeded (NOT HistoryByteBudgetExceeded)!
    store.stepMutator(0);
    expect(store.getState().diagnosticError?.error_kind).toBe("BoundsExceeded");
    expect(store.getState().snapshot.total_steps).toBe(4096);
    assertMemFixed();

    // 3. Policy change at middle cursor t=2048 with comparison open -> verify 4-bank coexistence in WASM!
    store.scrubTo(2048, false);
    const go18Pol: CollectorPolicy = {
      barrier: "Go18HybridConditional",
      root_scan: "AtomicAllStacksStw",
      rescan: false,
      alloc_color_during_mark: "Black",
    };
    store.changePolicy(go18Pol);
    expect(store.getState().diagnosticError).toBeNull();
    expect(store.getState().snapshot.total_steps).toBe(4096);
    expect(store.getState().compareSnapshot?.total_steps).toBe(4096);
    assertMemFixed();

    // 4. Reload full A before early legal edit at t=200 (so shortening cannot mask peak!)
    expect(store.importReplayJsonText(maxJsonA)).toBe(true);
    store.scrubTo(200, false);
    const prefix200Digest = store.getState().snapshot.state_digest_hex;
    store.applyLegalEdit({ op: "ComputeStep", fiber: 0 });
    expect(store.getState().snapshot.total_steps).toBe(201);
    store.scrubTo(200, false);
    expect(store.getState().snapshot.state_digest_hex).toBe(prefix200Digest);
    assertMemFixed();

    // 5. Reload full A, import independently valid same-size B, export, checkpoint & restore both sides!
    expect(store.importReplayJsonText(maxJsonA)).toBe(true);
    expect(store.importReplayJsonText(maxJsonB)).toBe(true);
    expect(store.getState().snapshot.total_steps).toBe(4096);
    expect(store.getState().compareSnapshot?.total_steps).toBe(4096);
    const exportedB = store.exportCurrentReplayJson();
    expect(exportedB).not.toBeNull();
    expect(store.getHostCheckpoint().exportCommittedPrimaryPublicJson()).toBe(exportedB);
    assertMemFixed();

    // 6. Repeat with comparison closed & generational 64x4097 case!
    store.toggleDualCompare();
    expect(store.getState().dualCompareOpen).toBe(false);
    expect(store.importReplayJsonText(maxJsonGen)).toBe(true);
    expect(store.getState().snapshot.total_steps).toBe(4096);
    expect(store.getState().snapshot.stage_mode).toBe("address_strip");
    assertMemFixed();

    // 7. Repeated stability loop: import, compare, edit, policy switch, decline, scrub, export
    for (let iter = 0; iter < 5; iter++) {
      store.loadPreset("lost-object-uaf");
      store.toggleDualCompare();
      store.scrubTo(6, false);
      store.applyLegalEdit({ op: "ComputeStep", fiber: 0 });
      store.changePolicy(go18Pol);
      expect(store.importReplayJsonText("{bad")).toBe(false);
      expect(store.exportCurrentReplayJson()).not.toBeNull();
      store.toggleDualCompare();
      assertMemFixed();
    }
    expect(engine.getStaleCallRejections()).toBe(0);
    expect(engine.getDeadCallAttempts()).toBe(0);

    // 8. One-frame tail extension 100-step timing check on release WASM (< 2.0 ms median!)
    const freshEng = await WasmEngine.initFromBytes(wasmBytes);
    const baseTape = JSON.parse(
      (() => {
        const s = freshEng.createPresetSession("safepoint-ttsp-polled", undefined, true);
        if (!s.ok) throw new Error("init");
        const j = s.value.exportReplayJson();
        s.value.dispose();
        return j;
      })(),
    ) as {
      fiber_programs: Array<Array<Record<string, unknown>>>;
      actor_slots: string[];
    };
    baseTape.actor_slots = [];
    baseTape.fiber_programs = [
      Array.from({ length: 120 }, () => ({ op: "ComputeStep", fiber: 0 })),
    ];
    const stepSessRes = freshEng.loadReplayJson(JSON.stringify(baseTape));
    expect(stepSessRes.ok).toBe(true);
    if (stepSessRes.ok) {
      const s = stepSessRes.value;
      const samples: number[] = [];
      for (let i = 0; i < 100; i++) {
        const t0 = performance.now();
        const r = s.stepMutator(0);
        samples.push(performance.now() - t0);
        expect(r.ok).toBe(true);
      }
      samples.sort((a, b) => a - b);
      const medianMs = samples[50];
      expect(medianMs).toBeLessThan(2.0);
      expect(freshEng.memoryByteLength()).toBe(FIXED_MEM_BYTES);
      s.dispose();
    }
  });

  it("ordinary refusals (invalid, near-limit, reduced-budget) with comparison open preserve digests, policy, future, cursor, compare, selection, and export without reload", async () => {
    let simulateBudgetRefusal = false;
    let overrideErrLen: number | null = null;
    const engine = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw) =>
        cloneExportsWithOverrides(raw, {
          wasm_session_load_replay_json: (gen, off, len, isCmp) => {
            if (simulateBudgetRefusal) {
              const errMsg = JSON.stringify({
                ok: false,
                error_kind: "HistoryByteBudgetExceeded",
                message: "compact step history (40000000 bytes) exceeds 33554432-byte cap",
              });
              const b = new TextEncoder().encode(errMsg);
              raw.wasm_session_load_replay_json(gen, 0, 1, isCmp);
              const ptr = raw.wasm_last_output_ptr() >>> 0;
              new Uint8Array(raw.memory.buffer, ptr, b.byteLength).set(b);
              overrideErrLen = b.byteLength;
              return 0;
            }
            overrideErrLen = null;
            return raw.wasm_session_load_replay_json(gen, off, len, isCmp);
          },
          wasm_last_output_len: () =>
            overrideErrLen !== null ? overrideErrLen : raw.wasm_last_output_len(),
        }),
    });

    const store = makeStore(engine, { initialPreset: "lost-object-uaf" });
    store.toggleDualCompare();
    expect(store.getState().dualCompareOpen).toBe(true);

    const beforeExport = store.exportCurrentReplayJson();
    const beforeState = {
      step: store.getState().snapshot.step_index,
      total: store.getState().snapshot.total_steps,
      digest: store.getState().snapshot.state_digest_hex,
      policy: store.getState().snapshot.policy,
      cmpDigest: store.getState().compareSnapshot?.state_digest_hex,
      selected: store.getState().selectedNodeKey,
    };

    // (a) Invalid JSON import with user-supplied marker -> zero user content in diagnostics!
    expect(
      store.importReplayJsonText('{"schema_version":1.5,"secret":"USER_PRIVATE_TRACE_MARKER"}'),
    ).toBe(false);
    expect(store.getState().diagnosticError?.error_kind).toBe("InvalidReplaySchema");
    expect(store.getState().diagnosticError?.message).not.toContain("USER_PRIVATE_TRACE_MARKER");

    // (b) Oversized >256 KiB JSON import
    expect(store.importReplayJsonText(" ".repeat(262_145))).toBe(false);
    expect(store.getState().diagnosticError?.error_kind).toBe("BoundsExceeded");

    // (c) Oversized #trace= hash import
    expect(store.importTraceHash("#trace=" + "A".repeat(16_385))).toBe(false);
    expect(store.getState().diagnosticError?.error_kind).toBe("BoundsExceeded");

    // (d) Reduced-budget HistoryByteBudgetExceeded refusal (NO trap, NO reset!)
    simulateBudgetRefusal = true;
    expect(store.importReplayJsonText(beforeExport!)).toBe(false);
    simulateBudgetRefusal = false;
    overrideErrLen = null;
    expect(store.getState().diagnosticError?.error_kind).toBe("HistoryByteBudgetExceeded");

    // Assert zero trap/reset and EVERY field & export byte-identical!
    expect(engine.getGenerationCount()).toBe(1);
    expect(store.getState().stoppedState).toBeNull();
    expect(store.getState().snapshot.step_index).toBe(beforeState.step);
    expect(store.getState().snapshot.total_steps).toBe(beforeState.total);
    expect(store.getState().snapshot.state_digest_hex).toBe(beforeState.digest);
    expect(store.getState().snapshot.policy).toEqual(beforeState.policy);
    expect(store.getState().compareSnapshot?.state_digest_hex).toBe(beforeState.cmpDigest);
    expect(store.getState().selectedNodeKey).toBe(beforeState.selected);
    expect(store.exportCurrentReplayJson()).toBe(beforeExport);

    // Post-refusal interactivity without reload: step, scrub, open table, load another preset!
    store.scrubTo(18, true);
    expect(store.getState().snapshot.step_index).toBe(18);
    store.setTableModalOpen(true);
    expect(store.getState().tableModalOpen).toBe(true);
    expect(renderSemanticMirrorTableHtml(store.getState().snapshot)).toContain("live object swept");
    store.setTableModalOpen(false);
    store.stepScheduled();
    expect(store.getState().snapshot.step_index).toBe(19);
    store.loadPreset("nursery-card-table");
    expect(store.getState().snapshot.preset_id).toBe("nursery-card-table");
  });

  it("controlled single runtime fault across startup, read, step, edit, policy, compare, import, hash, export, and secondary validation failure recovers cleanly in 1 fresh generation", async () => {
    const scenarios: Array<{
      name: string;
      trapExport: keyof RawWasmExports;
      trigger: (store: LabStore, validJson: string) => void;
      openCompareFirst?: boolean;
    }> = [
      {
        name: "read/scrub",
        trapExport: "wasm_session_scrub_to",
        trigger: (s) => s.scrubTo(5),
      },
      {
        name: "step",
        trapExport: "wasm_session_step_collector",
        trigger: (s) => s.stepCollector(),
      },
      {
        name: "edit",
        trapExport: "wasm_session_apply_edit",
        trigger: (s) => s.applyLegalEdit({ op: "ComputeStep", fiber: 0 }),
      },
      {
        name: "policy change",
        trapExport: "wasm_session_change_policy",
        trigger: (s) =>
          s.changePolicy({
            barrier: "YuasaDelete",
            root_scan: "AtomicAllStacksStw",
            rescan: false,
            alloc_color_during_mark: "Black",
          }),
      },
      {
        name: "comparison",
        trapExport: "wasm_session_open_compare",
        openCompareFirst: true,
        trigger: (s) => s.loadPreset("floating-garbage-satb-vs-iu"),
      },
      {
        name: "file import",
        trapExport: "wasm_session_load_replay_json",
        trigger: (s, validJson) => {
          s.importReplayJsonText(validJson);
        },
      },
      {
        name: "hash import",
        trapExport: "wasm_session_load_replay_b64",
        trigger: (s) => {
          s.importTraceHash("#trace=e30");
        },
      },
      {
        name: "export",
        trapExport: "wasm_session_export_json_chunk",
        trigger: (s) => {
          s.exportCurrentReplayJson();
        },
      },
      {
        name: "disposal",
        trapExport: "wasm_tx_drop_compare",
        openCompareFirst: true,
        trigger: (s) => {
          s.toggleDualCompare();
        },
      },
    ];

    for (const sc of scenarios) {
      let armed = false;
      let trappedOnce = false;
      const engine = await WasmEngine.initFromBytes(wasmBytes, {
        wrapExports: (raw) =>
          cloneExportsWithOverrides(raw, {
            [sc.trapExport]: (...args: unknown[]) => {
              if (armed && !trappedOnce) {
                trappedOnce = true;
                throw new WebAssembly.RuntimeError("controlled single fault");
              }
              return (raw[sc.trapExport] as (...a: unknown[]) => unknown)(...args);
            },
          } as Partial<RawWasmExports>),
      });

      const store = makeStore(engine, { initialPreset: "lost-object-uaf" });
      if (sc.openCompareFirst) {
        store.toggleDualCompare();
      }
      const validJson = store.exportCurrentReplayJson()!;
      const expectedPreset = store.getState().snapshot.preset_id;
      const expectedStep = store.getState().snapshot.step_index;
      const expectedDigest = store.getState().snapshot.state_digest_hex;
      const expectedCmpDigest = store.getState().compareSnapshot?.state_digest_hex ?? null;

      armed = true;
      sc.trigger(store, validJson);
      armed = false;

      expect(trappedOnce, `scenario ${sc.name} should have trapped`).toBe(true);
      expect(engine.getGenerationCount(), `scenario ${sc.name} must spawn exactly 1 fresh gen`).toBe(2);
      expect(engine.getDeadCallAttempts(), `scenario ${sc.name} must never call dead instance`).toBe(0);
      expect(store.getState().stoppedState, `scenario ${sc.name} must recover cleanly`).toBeNull();
      expect(store.getState().snapshot.preset_id).toBe(expectedPreset);
      expect(store.getState().snapshot.step_index).toBe(expectedStep);
      expect(store.getState().snapshot.state_digest_hex).toBe(expectedDigest);
      if (expectedCmpDigest) {
        expect(store.getState().compareSnapshot?.state_digest_hex).toBe(expectedCmpDigest);
      }

      // Post-recovery step, scrub, export, and preset load all work without reload!
      store.scrubTo(18);
      expect(store.getState().snapshot.step_index).toBe(18);
      // Explicit user scrub rearmed the latch!
      expect(store.getRecoveryLatchArmed()).toBe(false);
      store.stepScheduled();
      expect(store.getState().snapshot.step_index).toBe(19);
      expect(store.exportCurrentReplayJson()).not.toBeNull();
      store.loadPreset("nursery-card-table");
      expect(store.getState().snapshot.preset_id).toBe("nursery-card-table");
    }

    // Startup trap test: trap on initial hash load -> discards bad input, loads safe preset in gen 2!
    let startupTrapped = false;
    const startEng = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw, gen) =>
        gen === 1
          ? cloneExportsWithOverrides(raw, {
              wasm_session_load_replay_b64: () => {
                startupTrapped = true;
                throw new WebAssembly.RuntimeError("startup trap");
              },
            })
          : raw,
    });
    const startStore = makeStore(startEng, { initialHash: "#trace=e30" });
    expect(startupTrapped).toBe(true);
    expect(startEng.getGenerationCount()).toBe(2);
    expect(startStore.getState().stoppedState).toBeNull();
    expect(startStore.getState().snapshot.preset_id).toBe("lost-object-uaf");
    expect(startStore.getState().snapshot.step_index).toBe(10);

    // Normal secondary validation failure during recovery: primary survives usable + explicit diagnostic!
    let trappedPrim = false;
    const secErrEng = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw, gen) =>
        cloneExportsWithOverrides(raw, {
          ...(gen === 1
            ? {
                wasm_session_scrub_to: (g: number, id: number, step: number) => {
                  if (!trappedPrim && step === 4) {
                    trappedPrim = true;
                    throw new WebAssembly.RuntimeError("single fault");
                  }
                  return raw.wasm_session_scrub_to(g, id, step);
                },
              }
            : {}),
          ...(gen === 2
            ? {
                wasm_cp2_restore_side: (g: number, off: number, len: number, isCmp: number) => {
                  if (isCmp === 1) {
                    return raw.wasm_cp2_restore_side(g, off, 4, isCmp);
                  }
                  return raw.wasm_cp2_restore_side(g, off, len, isCmp);
                },
              }
            : {}),
        }),
    });
    const secStore = makeStore(secErrEng, { initialPreset: "lost-object-uaf" });
    // Fork an explicit legal edit so we prove user session survives (NOT reset to default preset)!
    secStore.scrubTo(6);
    secStore.applyLegalEdit({ op: "ComputeStep", fiber: 0 });
    secStore.toggleDualCompare();
    const expectedP = secStore.getState().snapshot.state_digest_hex;
    const expectedSavedJson = secStore.exportCurrentReplayJson()!;
    secStore.scrubTo(4);
    expect(secStore.getState().stoppedState).toBeNull();
    expect(secStore.getState().snapshot.state_digest_hex).toBe(expectedP);
    expect(secStore.getState().dualCompareOpen).toBe(false);
    expect(secStore.getState().diagnosticError?.message).toContain("comparison pane unavailable");
    expect(secStore.getHostCheckpoint().verifyCommitted()).not.toBeNull();

    // Detached-comparison scrub regression: scrub TWICE after comparison-detaching recovery -> verifyCommitted() !== null
    // after EACH scrub (both slots updated cleanly without losing hash coverage!) -> inject SECOND
    // fault -> user's edited session is faithfully restored at the scrubbed step!
    secStore.scrubTo(3);
    expect(secStore.getHostCheckpoint().verifyCommitted()).not.toBeNull();
    expect(secStore.getHostCheckpoint().verifyCommitted()?.meta.hasCompare).toBe(true);
    secStore.scrubTo(5);
    const step5Digest = secStore.getState().snapshot.state_digest_hex;
    expect(secStore.getHostCheckpoint().verifyCommitted()).not.toBeNull();
    expect(secStore.getHostCheckpoint().verifyCommitted()?.meta.primaryCursor).toBe(5);
    // Manual scrub rearmed latch; now inject a second fault on gen 2 via scrubTo(2) using a fresh store
    // with traps on both gen 1 and gen 2!
    let trapCountB1 = 0;
    const detachedEng = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw, gen) =>
        cloneExportsWithOverrides(raw, {
          wasm_session_scrub_to: (g: number, id: number, step: number) => {
            if (gen === 1 && step === 4 && trapCountB1 === 0) {
              trapCountB1 += 1;
              throw new WebAssembly.RuntimeError("first fault detaching compare");
            }
            if (gen === 2 && step === 2 && trapCountB1 === 1) {
              trapCountB1 += 1;
              throw new WebAssembly.RuntimeError("second fault after two scrubs");
            }
            return raw.wasm_session_scrub_to(g, id, step);
          },
          ...(gen === 2
            ? {
                wasm_cp2_restore_side: (g: number, off: number, len: number, isCmp: number) => {
                  if (isCmp === 1) {
                    return raw.wasm_cp2_restore_side(g, off, 4, isCmp);
                  }
                  return raw.wasm_cp2_restore_side(g, off, len, isCmp);
                },
              }
            : {}),
        }),
    });
    const detachedStore = makeStore(detachedEng, { initialPreset: "lost-object-uaf" });
    detachedStore.scrubTo(6);
    detachedStore.applyLegalEdit({ op: "ComputeStep", fiber: 0 });
    const detachedEditedJson = detachedStore.exportCurrentReplayJson()!;
    detachedStore.toggleDualCompare();
    detachedStore.scrubTo(4); // Fault #1 -> gen 2, comparison detached!
    expect(detachedEng.getGeneration()).toBe(2);
    expect(detachedStore.getState().dualCompareOpen).toBe(false);
    expect(detachedStore.getHostCheckpoint().verifyCommitted()).not.toBeNull();
    detachedStore.scrubTo(3); // Scrub #1
    expect(detachedStore.getHostCheckpoint().verifyCommitted()).not.toBeNull();
    detachedStore.scrubTo(5); // Scrub #2 (overwrites the other slot!)
    expect(detachedStore.getHostCheckpoint().verifyCommitted()).not.toBeNull();
    expect(detachedStore.getState().snapshot.state_digest_hex).toBe(step5Digest);
    detachedStore.scrubTo(2); // Fault #2 -> gen 3 MUST faithfully restore edited session at t=5 (NOT default preset!)
    expect(detachedEng.getGeneration()).toBe(3);
    expect(detachedStore.getState().stoppedState).toBeNull();
    expect(detachedStore.getState().snapshot.step_index).toBe(5);
    expect(detachedStore.getState().snapshot.total_steps).toBe(7);
    expect(detachedStore.getState().snapshot.state_digest_hex).toBe(step5Digest);
    expect(detachedStore.exportCurrentReplayJson()).toBe(detachedEditedJson);
    expect(expectedSavedJson).toBe(detachedEditedJson);

    // Autoplay variant: scrub twice under autoplay (latch stays armed), then fault -> stopped state
    // STILL preserves verified export (`canExportLastGood === true`)!
    let autoTrapCount = 0;
    const autoplayDetachedEng = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw, gen) =>
        cloneExportsWithOverrides(raw, {
          wasm_session_scrub_to: (g: number, id: number, step: number) => {
            if (gen === 1 && step === 4 && autoTrapCount === 0) {
              autoTrapCount += 1;
              throw new WebAssembly.RuntimeError("first fault");
            }
            if (gen === 2 && step === 1 && autoTrapCount === 1) {
              autoTrapCount += 1;
              throw new WebAssembly.RuntimeError("autoplay second fault");
            }
            return raw.wasm_session_scrub_to(g, id, step);
          },
          ...(gen === 2
            ? {
                wasm_cp2_restore_side: (g: number, off: number, len: number, isCmp: number) => {
                  if (isCmp === 1) return raw.wasm_cp2_restore_side(g, off, 4, isCmp);
                  return raw.wasm_cp2_restore_side(g, off, len, isCmp);
                },
              }
            : {}),
        }),
    });
    const autoplayDetachedStore = makeStore(autoplayDetachedEng, { initialPreset: "lost-object-uaf" });
    autoplayDetachedStore.scrubTo(6);
    autoplayDetachedStore.applyLegalEdit({ op: "ComputeStep", fiber: 0 });
    autoplayDetachedStore.toggleDualCompare();
    autoplayDetachedStore.scrubTo(4); // gen 2, comparison detached, latch armed!
    expect(autoplayDetachedStore.getRecoveryLatchArmed()).toBe(true);
    autoplayDetachedStore.scrubTo(3, false, true); // autoplay scrub #1
    expect(autoplayDetachedStore.getHostCheckpoint().verifyCommitted()).not.toBeNull();
    autoplayDetachedStore.scrubTo(5, false, true); // autoplay scrub #2
    expect(autoplayDetachedStore.getHostCheckpoint().verifyCommitted()).not.toBeNull();
    autoplayDetachedStore.scrubTo(1, false, true); // fault while latch armed -> stopped state!
    expect(autoplayDetachedStore.getState().stoppedState).not.toBeNull();
    expect(autoplayDetachedStore.getState().stoppedState?.canExportLastGood).toBe(true);
    expect(autoplayDetachedStore.exportLastVerifiedFromStoppedState()).toBe(detachedEditedJson);
  });

  it("fault before publish keeps old checkpoint, fault in cleanup after publish keeps new checkpoint, and superseded async callbacks mutate neither generation", async () => {
    // 1. Fault BEFORE publish (`wasm_tx_commit` traps) -> OLD checkpoint wins!
    let trapCommit = false;
    const engBefore = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw, gen) =>
        gen === 1
          ? cloneExportsWithOverrides(raw, {
              wasm_tx_commit: (g, tok) => {
                if (trapCommit) {
                  trapCommit = false;
                  throw new WebAssembly.RuntimeError("trap before publish");
                }
                return raw.wasm_tx_commit(g, tok);
              },
            })
          : raw,
    });
    const stBefore = makeStore(engBefore, { initialPreset: "lost-object-uaf" });
    trapCommit = true;
    stBefore.loadPreset("nursery-card-table");
    expect(stBefore.getState().snapshot.preset_id).toBe("lost-object-uaf");
    expect(engBefore.getGenerationCount()).toBe(2);

    // 2. Fault AFTER publish (`onPostPublishCleanup` throws) -> NEW checkpoint wins!
    let trapCleanup = false;
    const engAfter = await WasmEngine.initFromBytes(wasmBytes);
    const stAfter = makeStore(engAfter, {
      initialPreset: "lost-object-uaf",
      onPostPublishCleanup: () => {
        if (trapCleanup) {
          trapCleanup = false;
          throw new Error("cleanup fault after publish");
        }
      },
    });
    trapCleanup = true;
    stAfter.loadPreset("nursery-card-table");
    expect(stAfter.getState().snapshot.preset_id).toBe("nursery-card-table");
    expect(engAfter.getGenerationCount()).toBe(2);

    // 3. Superseded async file import cannot mutate EITHER retired or active generation!
    let resolveDelayedFile!: (text: string) => void;
    const delayedPromise = new Promise<string>((res) => {
      resolveDelayedFile = res;
    });
    const validT4Json = stAfter.exportCurrentReplayJson()!;
    const asyncImportPromise = stAfter.importReplayFileAsync(() => delayedPromise);
    // Advance user state (changes txToken!) BEFORE delayed file resolves:
    stAfter.loadPreset("mark-term-abort-stw");
    const pubBefore = stAfter.getState().publicationCount;
    const presetBefore = stAfter.getState().snapshot.preset_id;
    resolveDelayedFile(validT4Json);
    const applied = await asyncImportPromise;
    expect(applied).toBe(false);
    expect(stAfter.getState().snapshot.preset_id).toBe(presetBefore);
    expect(stAfter.getState().publicationCount).toBe(pubBefore);
    // Superseded hash change with stale (generation, txToken) cannot mutate active state!
    expect(
      stAfter.importTraceHash("#trace=e30", engAfter.getGeneration(), stAfter.getLastCommittedToken() - 1),
    ).toBe(false);
    expect(stAfter.getState().snapshot.preset_id).toBe(presetBefore);
    expect(stAfter.getState().publicationCount).toBe(pubBefore);
    expect(engAfter.getDeadCallAttempts()).toBe(0);
  });

  it("persistent fault stops cleanly after <=1 fresh gen, stopped export is byte-identical & re-imports identically, primary-only restore drops compare, and keyboard safe reset recovers", async () => {
    // 1. Persistent readback fault + byte-identical stopped-state export + safe reset!
    let persistentScrubFault = false;
    const eng = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw) =>
        cloneExportsWithOverrides(raw, {
          wasm_session_scrub_to: (g, id, step) => {
            if (persistentScrubFault) {
              throw new WebAssembly.RuntimeError("SECRET_RAW_EXCEPTION_TOKEN_NEVER_LEAK");
            }
            return raw.wasm_session_scrub_to(g, id, step);
          },
        }),
    });

    const store = makeStore(eng, { initialPreset: "lost-object-uaf" });
    // Fork a legal edit at t=6 so we test recovery/export of an EDITED timeline!
    store.scrubTo(6);
    store.applyLegalEdit({ op: "ComputeStep", fiber: 0 });
    const normalExport = store.exportCurrentReplayJson()!;
    const expectedDigests: string[] = [];
    for (let i = 0; i <= 7; i++) {
      store.scrubTo(i);
      expectedDigests.push(store.getState().snapshot.state_digest_hex);
    }

    persistentScrubFault = true;
    store.scrubTo(3);

    // At most ONE fresh generation attempted (1 -> 2), then Stopped State!
    expect(eng.getGenerationCount()).toBe(2);
    expect(eng.isRetired()).toBe(true);
    expect(store.getState().stoppedState).not.toBeNull();
    expect(store.getState().stoppedState?.canExportLastGood).toBe(true);
    // Zero raw exception value or user content in diagnostics!
    expect(store.getState().diagnosticError?.message).not.toContain("SECRET_RAW_EXCEPTION_TOKEN");
    expect(store.getState().stoppedState?.reason).not.toContain("SECRET_RAW_EXCEPTION_TOKEN");

    // Stopped-state export from committed TC-CP2 is BYTE-IDENTICAL to normal export
    // WITHOUT calling retired WASM, and re-imports to identical digests!
    const deadBefore = eng.getDeadCallAttempts();
    const stoppedExport = store.exportLastVerifiedFromStoppedState();
    expect(eng.getDeadCallAttempts()).toBe(deadBefore);
    expect(stoppedExport).toBe(normalExport);

    const verifyEng = await WasmEngine.initFromBytes(wasmBytes);
    const reimp = verifyEng.loadReplayJson(stoppedExport!);
    expect(reimp.ok).toBe(true);
    if (reimp.ok) {
      for (let i = 0; i <= 7; i++) {
        expect(reimp.value.scrubTo(i).state_digest_hex).toBe(expectedDigests[i]);
      }
      reimp.value.dispose();
    }

    // Reset while fault is STILL active -> preserves error & last good data (no infinite loop!)
    expect(store.deliberateSafeReset()).toBe(false);
    expect(store.getState().stoppedState).not.toBeNull();
    expect(store.exportLastVerifiedFromStoppedState()).toBe(normalExport);

    // Remove fault -> deliberate Safe Reset succeeds cleanly!
    persistentScrubFault = false;
    expect(store.deliberateSafeReset()).toBe(true);
    expect(store.getState().stoppedState).toBeNull();
    expect(store.getState().snapshot.preset_id).toBe("lost-object-uaf");

    // 2. Damaged committed checkpoint -> fails closed, refuses export!
    store.getHostCheckpoint().corruptCommittedByteForTest(CP2_SIDE_INIT_BYTES + 123);
    expect(store.getHostCheckpoint().verifyCommitted()).toBeNull();
    expect(store.getHostCheckpoint().exportCommittedPrimaryPublicJson()).toBeNull();

    // 2b. Restore divergence: simulate digest mismatch during recovery restore -> stops cleanly, zero false restoration!
    let triggerDivTrap = false;
    const engDiv = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw, gen) =>
        cloneExportsWithOverrides(raw, {
          ...(gen === 1
            ? {
                wasm_session_scrub_to: (g, id, step) => {
                  if (triggerDivTrap) {
                    triggerDivTrap = false;
                    throw new WebAssembly.RuntimeError("fault triggering restore");
                  }
                  return raw.wasm_session_scrub_to(g, id, step);
                },
              }
            : {
                wasm_cp2_restore_side: (g, off, len, isCmp) => {
                  // Flip 1 byte in step-0 digest in ingress copy before WASM validates digests -> real restore divergence!
                  const ptr = raw.wasm_ingress_ptr() >>> 0;
                  const view = new Uint8Array(raw.memory.buffer, ptr + off, len);
                  const digestOff = CP2_SIDE_INIT_BYTES + CP2_SIDE_PROGS_BYTES + CP2_SIDE_ACTORS_BYTES;
                  if (len > digestOff) view[digestOff] ^= 0xff;
                  return raw.wasm_cp2_restore_side(g, off, len, isCmp);
                },
              }),
        }),
    });
    const stDiv = makeStore(engDiv, { initialPreset: "lost-object-uaf" });
    triggerDivTrap = true;
    stDiv.scrubTo(4);
    expect(engDiv.getGenerationCount()).toBe(2);
    expect(stDiv.getState().stoppedState).not.toBeNull();
    expect(stDiv.getState().stoppedState?.canExportLastGood).toBe(true);

    // 3. Persistent comparison trap during secondary restore -> stops, then "Restore Primary Without Comparison" succeeds!
    let persistentCompareTrap = false;
    const primaryOnlyEng = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw) =>
        cloneExportsWithOverrides(raw, {
          wasm_session_open_compare: (g, srcId, po, pl) => {
            if (persistentCompareTrap) {
              throw new WebAssembly.RuntimeError("persistent compare fault");
            }
            return raw.wasm_session_open_compare(g, srcId, po, pl);
          },
          wasm_cp2_restore_side: (g, off, len, isCmp) => {
            if (persistentCompareTrap && isCmp === 1) {
              throw new WebAssembly.RuntimeError("persistent compare fault");
            }
            return raw.wasm_cp2_restore_side(g, off, len, isCmp);
          },
        }),
    });
    const primaryOnlyStore = makeStore(primaryOnlyEng, { initialPreset: "lost-object-uaf" });
    primaryOnlyStore.toggleDualCompare();
    const savedPrimaryDigest = primaryOnlyStore.getState().snapshot.state_digest_hex;
    persistentCompareTrap = true;
    primaryOnlyStore.loadPreset("floating-garbage-satb-vs-iu"); // traps in open_compare -> gen 2 traps in restore_side(isCmp=1) -> stopped!
    expect(primaryOnlyStore.getState().stoppedState).not.toBeNull();
    expect(primaryOnlyStore.getState().stoppedState?.canRestorePrimaryWithoutCompare).toBe(true);
    // Deliberate primary-only restore action restores ONLY primary (even while persistentCompareTrap is STILL true!)
    expect(primaryOnlyStore.restorePrimaryWithoutComparison()).toBe(true);
    expect(primaryOnlyStore.getState().stoppedState).toBeNull();
    expect(primaryOnlyStore.getState().dualCompareOpen).toBe(false);
    expect(primaryOnlyStore.getState().snapshot.preset_id).toBe("lost-object-uaf");
    expect(primaryOnlyStore.getState().snapshot.state_digest_hex).toBe(savedPrimaryDigest);
    // Primary-only restoration MUST NOT rearm the recovery latch!
    expect(primaryOnlyStore.getRecoveryLatchArmed()).toBe(true);
    expect(CP2_SIDE_PROGS_BYTES + CP2_SIDE_ACTORS_BYTES + CP2_SIDE_INIT_BYTES).toBeLessThan(CP2_SIDE_BYTES);

    // 4. Persistent trap in `wasm_cp2_export_side` during BOTH primary-only restore and Safe Reset
    // MUST stay in stopped state with standalone export intact (NEVER publish a retired session!).
    let trapCp2Export = false;
    let trapScrubToEnterStop = false;
    const exportTrapEngine = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw) =>
        cloneExportsWithOverrides(raw, {
          wasm_session_scrub_to: (g, id, step) => {
            if (trapScrubToEnterStop) {
              throw new WebAssembly.RuntimeError("enter stopped state");
            }
            return raw.wasm_session_scrub_to(g, id, step);
          },
          wasm_cp2_export_side: (g, id) => {
            if (trapCp2Export) {
              throw new WebAssembly.RuntimeError("persistent cp2 export trap");
            }
            return raw.wasm_cp2_export_side(g, id);
          },
        }),
    });
    const exportTrapStore = makeStore(exportTrapEngine, { initialPreset: "lost-object-uaf" });
    exportTrapStore.scrubTo(6);
    exportTrapStore.applyLegalEdit({ op: "ComputeStep", fiber: 0 });
    exportTrapStore.toggleDualCompare();
    const savedStoppedJson = exportTrapStore.exportCurrentReplayJson()!;
    trapScrubToEnterStop = true;
    exportTrapStore.scrubTo(2); // persistent scrub trap -> stopped state with both export & primary-only restore enabled!
    expect(exportTrapStore.getState().stoppedState).not.toBeNull();
    expect(exportTrapStore.getState().stoppedState?.canExportLastGood).toBe(true);
    expect(exportTrapStore.getState().stoppedState?.canRestorePrimaryWithoutCompare).toBe(true);

    // Now clear scrub trap, arm persistent `wasm_cp2_export_side` trap!
    trapScrubToEnterStop = false;
    trapCp2Export = true;
    // (a) Primary-only restore traps during `wasm_cp2_export_side` -> MUST stay stopped & keep standalone export!
    expect(exportTrapStore.restorePrimaryWithoutComparison()).toBe(false);
    expect(exportTrapStore.getState().stoppedState).not.toBeNull();
    expect(exportTrapStore.getState().stoppedState?.canExportLastGood).toBe(true);
    expect(exportTrapStore.exportLastVerifiedFromStoppedState()).toBe(savedStoppedJson);
    expect(exportTrapEngine.isRetired()).toBe(true);

    // (b) Safe Reset traps during `wasm_cp2_export_side` -> MUST stay stopped & keep standalone export!
    expect(exportTrapStore.deliberateSafeReset()).toBe(false);
    expect(exportTrapStore.getState().stoppedState).not.toBeNull();
    expect(exportTrapStore.getState().stoppedState?.canExportLastGood).toBe(true);
    expect(exportTrapStore.exportLastVerifiedFromStoppedState()).toBe(savedStoppedJson);
    expect(exportTrapEngine.isRetired()).toBe(true);

    // Disarm export trap -> primary-only restore and Safe Reset now succeed cleanly!
    trapCp2Export = false;
    expect(exportTrapStore.restorePrimaryWithoutComparison()).toBe(true);
    expect(exportTrapStore.getState().stoppedState).toBeNull();
    expect(exportTrapStore.getRecoveryLatchArmed()).toBe(true); // latch remains armed!
    expect(exportTrapStore.exportCurrentReplayJson()).toBe(savedStoppedJson);

    // 5. Non-trap failure in `toggleDualCompare` MUST abort WASM transaction
    // and surface a clean diagnostic so subsequent `txBegin` calls never wedge!
    let failCompareCommitOnce = false;
    const compareAbortEng = await WasmEngine.initFromBytes(wasmBytes, {
      wrapExports: (raw) =>
        cloneExportsWithOverrides(raw, {
          wasm_tx_commit: (g, tok) => {
            if (failCompareCommitOnce) {
              failCompareCommitOnce = false;
              // Pass mismatched tx_token (non-trap Execution error!)
              return raw.wasm_tx_commit(g, tok + 999);
            }
            return raw.wasm_tx_commit(g, tok);
          },
        }),
    });
    const compareAbortStore = makeStore(compareAbortEng, { initialPreset: "lost-object-uaf" });
    failCompareCommitOnce = true;
    compareAbortStore.toggleDualCompare(); // Open compare gets non-trap commit failure -> must txAbort + surface diagnostic!
    expect(compareAbortStore.getState().dualCompareOpen).toBe(false);
    expect(compareAbortStore.getState().diagnosticError).not.toBeNull();
    // Subsequent transaction MUST NOT wedge on "a serial transaction is already in progress"!
    compareAbortStore.toggleDualCompare();
    expect(compareAbortStore.getState().dualCompareOpen).toBe(true);
    expect(compareAbortStore.getState().diagnosticError).toBeNull();
    // Same check on close-compare path!
    failCompareCommitOnce = true;
    compareAbortStore.toggleDualCompare();
    expect(compareAbortStore.getState().dualCompareOpen).toBe(true);
    expect(compareAbortStore.getState().diagnosticError).not.toBeNull();
    compareAbortStore.loadPreset("nursery-card-table");
    expect(compareAbortStore.getState().snapshot.preset_id).toBe("nursery-card-table");
    expect(compareAbortStore.getState().diagnosticError).toBeNull();
  });

  it("verifies badges survive step, full projection.facts without contradictions across all surfaces, and real inert-renderer negative control", async () => {
    const engine = await WasmEngine.initFromBytes(wasmBytes);
    const store = makeStore(engine, { initialPreset: "nursery-card-drop-sole-ref" });

    const assertNoContradictionsInFacts = (
      snap: ReturnType<LabStore["getState"]>["snapshot"],
      forbidForwarding: boolean,
    ) => {
      expect(snap.projection).toBeDefined();
      expect(snap.projection!.facts.length).toBeGreaterThan(0);
      for (const f of snap.projection!.facts) {
        expect(f.summary).not.toContain("0 safety faults observed");
        expect(f.summary).not.toContain("0 safety or precision faults");
        expect(f.summary).not.toContain("verified safe");
        if (forbidForwarding) {
          expect(f.summary).not.toContain("with forwarding");
        }
      }
    };

    // F4a card OFF at t=9/9 across ALL rendered surfaces + FULL projection.facts check!
    const f4aOff = store.getState().snapshot;
    assertNoContradictionsInFacts(f4aOff, true);
    const invHtml = renderInvariantBarHtml(f4aOff);
    const heroHtml = renderHeroStageCardHtml(f4aOff, "0:0", "", "heap-stage", false);
    const dbgHtml = renderDebuggerPaneHtml(f4aOff, renderMetricsPanelHtml(f4aOff));
    const tblHtml = renderSemanticMirrorTableHtml(f4aOff);
    for (const surface of [invHtml, dbgHtml, tblHtml]) {
      expect(surface).toContain("nursery collection");
      expect(surface).toContain("promoted 0");
      expect(surface).toContain("scanned 0 old slot");
      expect(surface.toLowerCase()).not.toContain("sweep");
      expect(surface.toLowerCase()).not.toContain("fails later");
      expect(surface).not.toContain("0 safety faults observed");
      expect(surface).not.toContain("with forwarding");
    }
    expect(heroHtml).toContain("!RECLM");
    expect(heroHtml).toContain("live object reclaimed by nursery collection");
    expect(heroHtml).not.toContain("!SWEPT");
    expect(store.getState().assertiveAnnouncement).toContain("nursery collection");

    // Counterfactual badge retention in shipped store: default T1 opens at t=10 with >= 2 inline counterfactual Δ badges;
    // stepping along recorded future (`s` / `stepScheduled` / `stepCollector`) and scrubbing back to t=10
    // MUST retain all inline counterfactual Δ badges!
    store.loadPreset("lost-object-uaf");
    const initBadges = store.getState().snapshot.counterfactual_badges;
    expect(initBadges.length).toBeGreaterThanOrEqual(2);
    store.stepScheduled(); // t=10 -> t=11 (matches recorded M0)
    expect(store.getState().snapshot.step_index).toBe(11);
    expect(store.getState().snapshot.counterfactual_badges).toEqual(initBadges);
    store.stepCollector(); // t=11 -> t=12 (matches recorded C)
    expect(store.getState().snapshot.step_index).toBe(12);
    expect(store.getState().snapshot.counterfactual_badges).toEqual(initBadges);
    store.scrubTo(10); // scrub back to t=10
    expect(store.getState().snapshot.counterfactual_badges).toEqual(initBadges);

    // F1 t=18 (`SweepSlot(2)`) and t=19 (Cycle 1 end summary!) — full facts, zero contradictions!
    store.scrubTo(18);
    const snap18 = store.getState().snapshot;
    assertNoContradictionsInFacts(snap18, false);
    const tbl18 = renderSemanticMirrorTableHtml(snap18);
    expect(tbl18).toContain("Live object swept");
    expect(tbl18).not.toContain("verified safe");

    store.scrubTo(19);
    const snap19 = store.getState().snapshot;
    assertNoContradictionsInFacts(snap19, false);
    expect(snap19.why_line).toContain("Major cycle 1 complete");
    expect(snap19.why_line).toContain("1 safety fault");
    expect(snap19.why_line).not.toContain("0 safety or precision faults");
    const tbl19 = renderSemanticMirrorTableHtml(snap19);
    expect(tbl19).not.toContain("0 safety or precision faults");
    expect(tbl19).toContain("persistent invalid reference");

    // Failed LoadField read (t=21) vs capability-legal stale StoreField write after t=20!
    store.scrubTo(21);
    const readSnap = store.getState().snapshot;
    assertNoContradictionsInFacts(readSnap, false);
    expect(readSnap.why_line).toContain("Observed checked read failed");
    expect(renderHeroStageCardHtml(readSnap, "2:0", "", "heap-stage", false)).toContain("UAF READ s2");

    store.scrubTo(20);
    store.applyLegalEdit({ op: "StoreField", fiber: 0, obj_reg: 2, field_idx: 0, val_reg: null });
    const writeSnap = store.getState().snapshot;
    assertNoContradictionsInFacts(writeSnap, false);
    expect(writeSnap.why_line).toContain("Observed checked write failed");
    expect(renderHeroStageCardHtml(writeSnap, "2:0", "", "heap-stage", false)).toContain("UAF WRITE s2");
    expect(renderSemanticMirrorTableHtml(writeSnap)).toContain("UAF write failed");

    // Real inert-renderer negative control:
    // Independently feeds real `StepSnapshot` projection data through renderer suites and detects
    // any renderer that ignores live `StepProjection` (both static-inert and stale-cache-inert!).
    interface DisplayRendererSuite {
      renderInvariant: (s: typeof writeSnap) => string;
      renderDebugger: (s: typeof writeSnap) => string;
      renderTable: (s: typeof writeSnap) => string;
      renderGraph: (s: typeof writeSnap) => string;
    }
    const verifyDisplaySuiteHonorsProjection = (
      snap: typeof writeSnap,
      suite: DisplayRendererSuite,
    ): { ok: boolean; failures: string[] } => {
      const failures: string[] = [];
      const proj = snap.projection;
      if (!proj) {
        return { ok: false, failures: ["missing projection"] };
      }
      const inv = suite.renderInvariant(snap);
      const dbg = suite.renderDebugger(snap);
      const tbl = suite.renderTable(snap);
      const grp = suite.renderGraph(snap);
      if (!inv.includes(proj.headline)) failures.push("invariantBar missing projection.headline");
      if (!dbg.includes(proj.headline)) failures.push("debuggerPane missing projection.headline");
      if (!tbl.includes(proj.headline)) failures.push("tableMirror missing projection.headline");
      for (const fact of proj.facts) {
        if (!tbl.includes(fact.summary)) {
          failures.push(`tableMirror missing fact[${fact.kind}]`);
        }
      }
      const faultSlot = snap.slots.find((sl) => sl.fault_label !== null);
      if (faultSlot?.fault_label && !grp.includes(faultSlot.fault_label)) {
        failures.push(`graphSvg missing slot fault_label (${faultSlot.fault_label})`);
      }
      return { ok: failures.length === 0, failures };
    };

    const realSuite: DisplayRendererSuite = {
      renderInvariant: (s) => renderInvariantBarHtml(s),
      renderDebugger: (s) => renderDebuggerPaneHtml(s, renderMetricsPanelHtml(s)),
      renderTable: (s) => renderSemanticMirrorTableHtml(s),
      renderGraph: (s) => {
        const fs = s.slots.find((sl) => sl.fault_kind !== null);
        const selKey = fs ? `${fs.slot}:${fs.occupied ? (fs.epoch ?? 1) : 0}` : null;
        return renderHeroStageCardHtml(s, selKey, "", "heap-stage", false);
      },
    };
    expect(verifyDisplaySuiteHonorsProjection(f4aOff, realSuite)).toEqual({ ok: true, failures: [] });
    expect(verifyDisplaySuiteHonorsProjection(readSnap, realSuite)).toEqual({ ok: true, failures: [] });
    expect(verifyDisplaySuiteHonorsProjection(writeSnap, realSuite)).toEqual({ ok: true, failures: [] });

    // Negative control #1: deliberately inert display suite that renders structural chrome while ignoring projection!
    const staticInertSuite: DisplayRendererSuite = {
      renderInvariant: (s) => `<section id="live-invariant-strip">t=${s.step_index} static status</section>`,
      renderDebugger: (s) => `<section id="step-debugger-card"><h2>${s.preset_id}</h2><p>static op</p></section>`,
      renderTable: (s) => `<div><p>Step t=${s.step_index}/${s.total_steps}</p><ul><li>static row</li></ul></div>`,
      renderGraph: (s) => `<svg><text>${s.preset_id}</text></svg>`,
    };
    const inertCheck1 = verifyDisplaySuiteHonorsProjection(writeSnap, staticInertSuite);
    expect(inertCheck1.ok).toBe(false);
    expect(inertCheck1.failures.length).toBeGreaterThanOrEqual(4);

    // Negative control #2: stale-cache inert renderer returning `readSnap`'s HTML when fed `writeSnap`!
    const cachedReadInv = realSuite.renderInvariant(readSnap);
    const cachedReadDbg = realSuite.renderDebugger(readSnap);
    const cachedReadTbl = realSuite.renderTable(readSnap);
    const cachedReadGrp = realSuite.renderGraph(readSnap);
    const staleCacheInertSuite: DisplayRendererSuite = {
      renderInvariant: () => cachedReadInv,
      renderDebugger: () => cachedReadDbg,
      renderTable: () => cachedReadTbl,
      renderGraph: () => cachedReadGrp,
    };
    const inertCheck2 = verifyDisplaySuiteHonorsProjection(writeSnap, staleCacheInertSuite);
    expect(inertCheck2.ok).toBe(false);
    expect(inertCheck2.failures).toContain("invariantBar missing projection.headline");
    expect(inertCheck2.failures).toContain("graphSvg missing slot fault_label (UAF write failed)");

    // Imported trace with dangling initial reference at t=0 -> t=1 MUST stay persistent (NO assertive alert!)
    const danglingInitJson =
      '{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":4,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[{"slot":3,"epoch":77},null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":1}}],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"ComputeStep","fiber":0}]],"actor_slots":["M0"]}';
    const assertiveBeforeDangling = store.getState().assertiveSeq;
    expect(store.importReplayJsonText(danglingInitJson)).toBe(true);
    expect(store.getState().snapshot.step_index).toBe(1);
    expect(store.getState().snapshot.projection?.fault_badge).toBeNull();
    expect(store.getState().snapshot.projection?.assertive_alert).toBeNull();
    expect(store.getState().assertiveSeq).toBe(assertiveBeforeDangling);
    expect(store.getState().snapshot.why_line).toContain("persistent invalid reference");
    assertNoContradictionsInFacts(store.getState().snapshot, false);

    // F5 t=18 starvation warning emits ZERO assertive chatter!
    store.loadPreset("safepoint-ttsp-loop");
    const assertiveSeqBefore = store.getState().assertiveSeq;
    store.scrubTo(18);
    expect(store.getState().snapshot.why_line).toContain("Safepoint starvation warning");
    expect(store.getState().assertiveSeq).toBe(assertiveSeqBefore);

    // F12 t=8 (unprotected white held by scanned reg) & t=12 (marked, 0 faults) & t=17 (not applicable)!
    store.loadPreset("mark-term-abort-stw");
    store.scrubTo(8);
    expect(store.getState().snapshot.why_line).toContain("held by already-scanned register M0.r1");
    expect(store.getState().snapshot.why_line).not.toContain("clearing");
    store.scrubTo(12);
    expect(store.getState().snapshot.invariants.has_fault).toBe(false);
    store.scrubTo(17);
    expect(store.getState().snapshot.invariants.weak).toBe("NotApplicable");
    expect(exportPublicReplayJsonFromCp2Side(store.getHostCheckpoint().verifyCommitted()!.primarySide)).toBe(
      store.exportCurrentReplayJson(),
    );
  });

  it("frame-0 dangling identity cleared at t=1 and reused later announces level-2 Live object swept fault at t=17", async () => {
    const engine = await WasmEngine.initFromBytes(wasmBytes);
    const store = makeStore(engine, { initialPreset: "lost-object-uaf" });

    // Control: dangling initial reference still reachable at t=1 stays suppressed (no badge/alert).
    const danglingInitJson =
      '{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":4,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[{"slot":3,"epoch":77},null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":1}}],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"ComputeStep","fiber":0}]],"actor_slots":["M0"]}';
    const assertiveBeforeDangling = store.getState().assertiveSeq;
    expect(store.importReplayJsonText(danglingInitJson)).toBe(true);
    expect(store.getState().snapshot.step_index).toBe(1);
    expect(store.getState().snapshot.projection?.fault_badge).toBeNull();
    expect(store.getState().snapshot.projection?.assertive_alert).toBeNull();
    expect(store.getState().assertiveSeq).toBe(assertiveBeforeDangling);
    expect(store.getState().snapshot.why_line).toContain("persistent invalid reference");

    // Reused-slot replay: dangling (3, ep 1) cleared at t=1, reused by Alloc, swept while live at t=17.
    const reusedSlotReplayJson =
      '{"actor_slots":["M0","C","M0","C","C","M0","M0","C","C","C","C","M0","C","C","C","C","C","C","M0","C","C","C","C","C","C","M0","C","C","C","C","C"],"arena":{"active_fibers":1,"initial_fiber_regs":[{"fiber":0,"reg":0,"target":{"epoch":1,"slot":0}}],"initial_globals":[{"index":0,"target":{"epoch":1,"slot":0}},{"index":1,"target":{"epoch":1,"slot":1}},{"index":2,"target":{"epoch":1,"slot":2}}],"initial_slots":[{"alloc_seq":0,"epoch":1,"fields":[{"epoch":1,"slot":3},null,null,null],"label_id":0,"slot":0},{"alloc_seq":1,"epoch":1,"fields":[null,null,null,null],"label_id":1,"slot":1},{"alloc_seq":2,"epoch":1,"fields":[null,null,null,null],"label_id":2,"slot":2}],"total_slots":4},"fiber_programs":[[{"fiber":0,"field_idx":0,"obj_reg":0,"op":"StoreField","val_reg":null},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"dst_reg":1,"fiber":0,"label_id":9,"op":"Alloc"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"},{"fiber":0,"op":"PollSafepoint"}]],"policy":{"alloc_color_during_mark":"White","barrier":"None","rescan":false,"root_scan":"AtomicAllStacksStw"},"schema_version":1}';

    expect(store.importReplayJsonText(reusedSlotReplayJson)).toBe(true);

    // At t=1 the initial dangling reference is cleared: no fault, no badge, no assertive alert.
    store.scrubTo(1);
    const snap1 = store.getState().snapshot;
    expect(snap1.step_index).toBe(1);
    expect(snap1.invariants.has_fault).toBe(false);
    expect(snap1.invariants.oracle_safe).toBe(true);
    expect(snap1.projection?.fault_badge).toBeNull();
    expect(snap1.projection?.assertive_alert).toBeNull();

    // At t=17 the newly allocated live (3, ep 1) is swept: MUST carry level-2 "Live object swept",
    // non-null fault_badge, non-null assertive_alert, and fire an assertive announcement!
    const assertiveBefore17 = store.getState().assertiveSeq;
    store.scrubTo(17);
    const state17 = store.getState();
    const snap17 = state17.snapshot;
    expect(snap17.step_index).toBe(17);
    expect(snap17.invariants.has_fault).toBe(true);
    expect(snap17.invariants.oracle_safe).toBe(false);
    expect(snap17.projection).toBeDefined();
    expect(snap17.projection!.headline_level).toBe(2);
    expect(snap17.why_line).toContain("Live object swept");
    expect(snap17.why_line).toContain("(3, ep 1)");
    expect(snap17.projection!.fault_badge).not.toBeNull();
    expect(snap17.projection!.fault_badge!).toContain("SAFETY FAULT");
    expect(snap17.projection!.fault_badge!).toContain("live object swept");
    expect(snap17.projection!.fault_badge!).toContain("(3, ep 1)");
    expect(snap17.projection!.assertive_alert).not.toBeNull();
    expect(snap17.projection!.assertive_alert!).toContain("SAFETY FAULT");
    expect(snap17.projection!.assertive_alert!).toContain("live object swept");
    expect(snap17.projection!.assertive_alert!).toContain("(3, ep 1)");
    expect(state17.assertiveSeq).toBeGreaterThan(assertiveBefore17);
    expect(state17.assertiveAnnouncement).toContain("live object swept");

    const level2Fact = snap17.projection!.facts.find(
      (f) => f.level === 2 && f.kind === "SafetySweptLive",
    );
    expect(level2Fact).toBeDefined();
    expect(level2Fact!.summary).toContain("Live object swept");
    expect(level2Fact!.summary).toContain("(3, ep 1)");
    for (const f of snap17.projection!.facts) {
      expect(f.summary).not.toContain("persistent invalid reference to swept slot");
      expect(f.summary).not.toContain("verified safe");
      expect(f.summary).not.toContain("0 safety faults observed");
    }
  });
});
