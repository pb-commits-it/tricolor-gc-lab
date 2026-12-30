import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { WasmEngine } from "../../src/bridge/wasmClient";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const wasmPath = path.resolve(__dirname, "../../public/tricolor_wasm.wasm");

function resolveCliBinary(): string {
  const targetDir = process.env.CARGO_TARGET_DIR
    ? path.resolve(process.env.CARGO_TARGET_DIR)
    : path.join(repoRoot, "target");
  const releaseBin = path.join(targetDir, "release", "tricolor-cli");
  if (fs.existsSync(releaseBin)) {
    return releaseBin;
  }
  const debugBin = path.join(targetDir, "debug", "tricolor-cli");
  if (fs.existsSync(debugBin)) {
    return debugBin;
  }
  throw new Error(`tricolor-cli binary not found under ${targetDir}`);
}

function readWasmMaxMemoryPages(wasmBytes: Uint8Array): number | null {
  // Parse WebAssembly binary section id 5 (Memory section) to confirm <= 1024 pages (64 MiB).
  let offset = 8; // skip \0asm + version
  const readVarUint = (): number => {
    let result = 0;
    let shift = 0;
    while (offset < wasmBytes.length) {
      const byte = wasmBytes[offset++];
      result |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) break;
      shift += 7;
    }
    return result >>> 0;
  };
  while (offset < wasmBytes.length) {
    const sectionId = wasmBytes[offset++];
    const sectionLen = readVarUint();
    const sectionEnd = offset + sectionLen;
    if (sectionId === 5) {
      const count = readVarUint();
      if (count >= 1) {
        const flags = readVarUint();
        readVarUint(); // initial pages
        if ((flags & 0x01) !== 0) {
          return readVarUint();
        }
      }
      return null;
    }
    offset = sectionEnd;
  }
  return null;
}

describe("tricolor-wasm 32-bit FFI, 32 MiB cap, F8 bounds, and CLI BLAKE3 parity", () => {
  let engine: WasmEngine;
  let wasmBytes: Buffer;
  let cliBin: string;

  beforeAll(async () => {
    wasmBytes = fs.readFileSync(wasmPath);
    engine = await WasmEngine.initFromBytes(new Uint8Array(wasmBytes));
    cliBin = resolveCliBinary();
  });

  it("enforces 32 MiB history cap and <= 64 MiB WASM linear memory max", () => {
    expect(engine.historyByteCap()).toBe(33_554_432);
    const maxPages = readWasmMaxMemoryPages(wasmBytes);
    expect(maxPages).not.toBeNull();
    expect(maxPages!).toBeLessThanOrEqual(1024); // 1024 * 64 KiB = 64 MiB

    const catalog = engine.cellsCatalog();
    expect(catalog).toHaveLength(40);
    expect(catalog.filter((c) => c.sound)).toHaveLength(16);
    expect(catalog.filter((c) => !c.sound)).toHaveLength(24);
  });

  it("opens T1 LostObjectUaf at default opening t=10 with live weak-breach state and inline Δ badges", () => {
    const res = engine.createPresetSession("lost-object-uaf", undefined, true);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const sess = res.value;
    try {
      const snap = sess.snapshot();
      expect(snap.step_index).toBe(10);
      expect(snap.total_steps).toBe(21);
      expect(snap.stage_mode).toBe("graph");
      expect(snap.invariants.strong).toBe("Breach");
      expect(snap.invariants.weak).toBe("Fatal");
      expect(snap.invariants.oracle_safe).toBe(true);
      expect(snap.counterfactual_badges.length).toBeGreaterThanOrEqual(2);
      expect(
        snap.counterfactual_badges.some((b) =>
          b.text.includes("Yuasa half at M0#5"),
        ),
      ).toBe(true);
      expect(
        snap.counterfactual_badges.some((b) =>
          b.text.includes("Dijkstra half at M0#4"),
        ),
      ).toBe(true);
    } finally {
      sess.dispose();
    }
  });

  it("matches 64-bit native tricolor-cli BLAKE3-256 digests at every step across canonical presets", () => {
    const presets = [
      "lost-object-uaf",
      "floating-garbage-satb-vs-iu",
      "stack-hide-drop-yuasa",
      "stack-hide-drop-dijkstra",
      "stack-hide-drop-dijkstra-rescan",
      "nursery-card-table",
      "nursery-card-drop-sole-ref",
      "nursery-card-unforwarded-alias",
      "nursery-defer-capacity-nepotism",
      "safepoint-ttsp-loop",
      "mark-term-abort-stw",
      "mid-sweep-transient-drop",
      "concurrent-sweep-alloc",
      "cyclic-garbage-epoch-aba",
    ];

    for (const slug of presets) {
      const cliOut = execFileSync(
        cliBin,
        ["run", "--preset", slug, "--include-steps", "--json"],
        { encoding: "utf-8" },
      );
      const cliReport = JSON.parse(cliOut) as {
        total_steps: number;
        final_digest_hex: string;
        steps: Array<{ step: number; state_digest_hex: string }>;
      };

      const wasmRes = engine.createPresetSession(slug, undefined, false);
      expect(wasmRes.ok).toBe(true);
      if (!wasmRes.ok) continue;
      const sess = wasmRes.value;
      try {
        expect(sess.snapshot().total_steps).toBe(cliReport.total_steps);
        expect(sess.snapshot().state_digest_hex).toBe(cliReport.final_digest_hex);

        for (const cliStep of cliReport.steps) {
          const scrubbed = sess.scrubTo(cliStep.step);
          expect(scrubbed.state_digest_hex).toBe(cliStep.state_digest_hex);
        }
      } finally {
        sess.dispose();
      }
    }
  });

  it("preserves BLAKE3 parity across changePolicyAndResimulate, #trace= base64url, and F11 counterfactuals", () => {
    const res = engine.createPresetSession("lost-object-uaf", undefined, true);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const sess = res.value;
    try {
      const yuasaPol = {
        barrier: "YuasaDelete" as const,
        root_scan: "AtomicAllStacksStw" as const,
        rescan: false,
        alloc_color_during_mark: "Black" as const,
      };
      const diffRes = sess.compareCounterfactual(yuasaPol);
      expect(diffRes.ok).toBe(true);
      if (!diffRes.ok) return;
      expect(diffRes.value.object_deltas).toEqual([
        {
          alloc_seq: 2,
          cause: "YuasaHalf",
          fiber: 0,
          op_idx: 5,
          outcome: "SavedInAlt",
          step: 10,
        },
      ]);
      expect(diffRes.value.first_divergence).toEqual({
        fiber: 0,
        kind: "MutatorFaultHalt",
        op_idx: 9,
      });

      // Scrub to end then switch policy -> matches fresh CLI Yuasa digest!
      sess.scrubTo(21);
      const switched = sess.changePolicyAndResimulate(yuasaPol);
      expect(switched.ok).toBe(true);
      if (!switched.ok) return;
      expect(switched.value.state_digest_hex).toBe(
        diffRes.value.alt_final_digest_hex,
      );

      // Export with stillMotion=true -> preserves `?still=1#trace=` and roundtrips identically!
      const b64Res = sess.exportReplayBase64Url(true);
      expect(b64Res.ok).toBe(true);
      if (!b64Res.ok) return;
      expect(b64Res.value.startsWith("?still=1#trace=")).toBe(true);

      const hashPart = b64Res.value.slice("?still=1".length);
      const reloaded = engine.loadReplayBase64Url(hashPart);
      expect(reloaded.ok).toBe(true);
      if (reloaded.ok) {
        expect(reloaded.value.snapshot().state_digest_hex).toBe(
          switched.value.state_digest_hex,
        );
        reloaded.value.dispose();
      }
    } finally {
      sess.dispose();
    }
  });

  it("fails closed on all F8 oversized and malformed inputs without throwing", () => {
    expect(engine.loadReplayBase64Url("A".repeat(16_385)).ok).toBe(false);
    expect(engine.loadReplayJson(" ".repeat(262_145)).ok).toBe(false);
    expect(
      engine.loadReplayJson(`${"[".repeat(18)}0${"]".repeat(18)}`).ok,
    ).toBe(false);
    expect(
      engine.loadReplayJson('{"schema_version":1,"schema_version":1}').ok,
    ).toBe(false);
    expect(engine.loadReplayJson('{"schema_version":1.5}').ok).toBe(false);
    expect(
      engine.loadReplayJson('{"schema_version":1,"unknown_extra":true}').ok,
    ).toBe(false);
    expect(
      engine.loadReplayJson(
        '{"schema_version":1,"policy":{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":12,"active_fibers":1,"generational":{"nursery_slots":3,"card_shift":2,"promotion_age":1,"card_barrier_enabled":true},"initial_slots":[],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[]}',
      ).ok,
    ).toBe(false);
    expect(
      engine.loadReplayJson(
        '{"schema_version":1,"policy":{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":12,"active_fibers":1,"generational":{"nursery_slots":4,"card_shift":2,"promotion_age":2,"card_barrier_enabled":true},"initial_slots":[],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[]}',
      ).ok,
    ).toBe(false);

    // Malformed payloads: duplicate alloc_seq, exhausted alloc_seq & epoch, and <=256 KiB 60k actor_slots:
    // all fail closed in WASM without trapping, and subsequent preset session creation succeeds in the SAME engine!
    const dupAllocSeq =
      '{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]},{"slot":1,"epoch":1,"alloc_seq":0,"label_id":1,"fields":[null,null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":1}},{"index":1,"target":{"slot":1,"epoch":1}}],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":["C","C","C","C"]}';
    const rDup = engine.loadReplayJson(dupAllocSeq);
    expect(rDup.ok).toBe(false);
    if (!rDup.ok) expect(rDup.error.error_kind).toBe("InvalidReplaySchema");

    const maxSeqGen =
      '{"schema_version":1,"policy":{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":8,"active_fibers":1,"generational":{"nursery_slots":4,"card_shift":2,"promotion_age":1,"card_barrier_enabled":true},"initial_slots":[{"slot":4,"epoch":1,"alloc_seq":4294967295,"label_id":10,"fields":[null,null,null,null]}],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"Alloc","fiber":0,"dst_reg":0,"label_id":9}]],"actor_slots":["M0"]}';
    const rMaxSeq = engine.loadReplayJson(maxSeqGen);
    expect(rMaxSeq.ok).toBe(false);
    if (!rMaxSeq.ok) expect(rMaxSeq.error.error_kind).toBe("BoundsExceeded");

    const maxEpoch =
      '{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":4294967295,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]}],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[]}';
    expect(engine.loadReplayJson(maxEpoch).ok).toBe(false);

    const sixtyKActors = new Array(60_000).fill('"C"').join(",");
    const longTape = `{"schema_version":1,"policy":{"barrier":"YuasaDelete","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":4,"active_fibers":1,"initial_slots":[],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":[${sixtyKActors}]}`;
    expect(longTape.length).toBeLessThan(262_144);
    const rLong = engine.loadReplayJson(longTape);
    expect(rLong.ok).toBe(false);
    if (!rLong.ok) expect(rLong.error.error_kind).toBe("BoundsExceeded");

    // Verify engine remains healthy after all malformed inputs!
    const postCheck = engine.createPresetSession("lost-object-uaf", undefined, true);
    expect(postCheck.ok).toBe(true);
    if (postCheck.ok) postCheck.value.dispose();
  });

  it("enforces per-step edit/reload/resimulate parity and non-destructive step/edit rejection in WASM", () => {
    // Witness 1: T3b (`stack-hide-drop-dijkstra`) has M0 Idle across t=0..16; edit `PollSafepoint` at t=16,
    // then verify prefix digests 0..=16, JSON/base64url reload digests 0..=17, and policy resimulation!
    const t3bRes = engine.createPresetSession("stack-hide-drop-dijkstra", undefined, true);
    expect(t3bRes.ok).toBe(true);
    if (!t3bRes.ok) return;
    const t3b = t3bRes.value;
    try {
      const origDigests: string[] = [];
      for (let i = 0; i <= 16; i++) {
        origDigests.push(t3b.scrubTo(i).state_digest_hex);
      }
      t3b.scrubTo(16);
      const editRes = t3b.applyLegalMutatorEdit({ op: "PollSafepoint", fiber: 0 });
      expect(editRes.ok).toBe(true);
      expect(t3b.snapshot().total_steps).toBe(17);

      const postEditDigests: string[] = [];
      for (let i = 0; i <= 17; i++) {
        postEditDigests.push(t3b.scrubTo(i).state_digest_hex);
      }
      expect(postEditDigests.slice(0, 17)).toEqual(origDigests);

      const reloaded = engine.loadReplayJson(t3b.exportReplayJson());
      expect(reloaded.ok).toBe(true);
      if (reloaded.ok) {
        for (let i = 0; i <= 17; i++) {
          expect(reloaded.value.scrubTo(i).state_digest_hex).toBe(postEditDigests[i]);
        }
        reloaded.value.dispose();
      }

      const samePol = t3b.changePolicyAndResimulate(t3b.snapshot().policy);
      expect(samePol.ok).toBe(true);
      for (let i = 0; i <= 17; i++) {
        expect(t3b.scrubTo(i).state_digest_hex).toBe(postEditDigests[i]);
      }
    } finally {
      t3b.dispose();
    }

    // Witness 2 (non-destructive rejection): T1 (`lost-object-uaf`) rejected steps/edits keep all 22 steps intact;
    // mid-trace edit at t=6 preserves prefix digests 0..=6 and per-step reload digests 0..=7!
    const t1Res = engine.createPresetSession("lost-object-uaf", undefined, true);
    expect(t1Res.ok).toBe(true);
    if (!t1Res.ok) return;
    const t1 = t1Res.value;
    try {
      const fullBefore: string[] = [];
      for (let i = 0; i <= 21; i++) {
        fullBefore.push(t1.scrubTo(i).state_digest_hex);
      }
      t1.scrubTo(10);
      expect(t1.stepMutator(1).ok).toBe(false);
      expect(t1.snapshot().total_steps).toBe(21);

      t1.scrubTo(3); // MarkStartStw, M0 Parked
      expect(t1.applyLegalMutatorEdit({ op: "ComputeStep", fiber: 0 }).ok).toBe(false);
      expect(t1.snapshot().total_steps).toBe(21);
      for (let i = 0; i <= 21; i++) {
        expect(t1.scrubTo(i).state_digest_hex).toBe(fullBefore[i]);
      }

      t1.scrubTo(6);
      const forkEdit = t1.applyLegalMutatorEdit({ op: "ComputeStep", fiber: 0 });
      expect(forkEdit.ok).toBe(true);
      expect(t1.snapshot().total_steps).toBe(7);
      for (let i = 0; i <= 6; i++) {
        expect(t1.scrubTo(i).state_digest_hex).toBe(fullBefore[i]);
      }
      const b64 = t1.exportReplayBase64Url(false);
      expect(b64.ok).toBe(true);
      if (b64.ok) {
        const rel = engine.loadReplayBase64Url(b64.value);
        expect(rel.ok).toBe(true);
        if (rel.ok) {
          for (let i = 0; i <= 7; i++) {
            expect(rel.value.scrubTo(i).state_digest_hex).toBe(t1.scrubTo(i).state_digest_hex);
          }
          rel.value.dispose();
        }
      }
    } finally {
      t1.dispose();
    }
  });
});
