/**
 * Private bounded two-slot host checkpoint (`TC-CP2`).
 *
 * Strictly owns EXACTLY TWO 1 MiB (`1,048,576 B`) `Uint8Array` slots outside WASM linear memory
 * (committed and pending — no third full copy, no persistence to storage/disk/network).
 *
 * Integrity uses two-level Merkle BLAKE3-256:
 * - `tapeBodyHash` (`HDR_OFF_TAPE_HASH`, 32 B): covers both 286,752 B side tapes (excluding only
 *   the mutable 4-byte cursor fields at `side + 40`, which are bound explicitly in the header!).
 * - `headerHash` (`HDR_OFF_HASH`, 32 B): covers `header[0..320]` (including `tapeBodyHash`, both
 *   cursors, lengths, flags, selections, policies) + `primaryView[0..pViewLen]` + `compareView[0..cViewLen]`.
 *
 * On `stageFull`: computes both hashes. On `stageCursorDelta` (scrub/playback): reuses the cached
 * `tapeBodyHash` (zero recopy or rehash of unchanged 573 KiB tape/digest bodies).
 * On `verifyCommitted`: cryptographically verifies BOTH `tapeBodyHash` over the full side tapes
 * AND `headerHash` over header + active views + zero reserved bytes!
 */

import type { CollectorPolicy, StepSnapshot } from "./wasmClient";

export const CP2_SLOT_BYTES = 1_048_576; // 1 MiB exact
export const CP2_HEADER_BYTES = 8_192;
export const CP2_SIDE_INIT_BYTES = 16_384;
export const CP2_SIDE_PROGS_BYTES = 2 * 4_096 * 16; // 131,072 B
export const CP2_SIDE_ACTORS_BYTES = 4_096 * 2; // 8,192 B
export const CP2_SIDE_DIGESTS_BYTES = 4_097 * 32; // 131,104 B
export const CP2_SIDE_BYTES =
  CP2_SIDE_INIT_BYTES + CP2_SIDE_PROGS_BYTES + CP2_SIDE_ACTORS_BYTES + CP2_SIDE_DIGESTS_BYTES; // 286,752 B
export const CP2_PRIMARY_SIDE_OFF = CP2_HEADER_BYTES; // 8,192
export const CP2_COMPARE_SIDE_OFF = CP2_HEADER_BYTES + CP2_SIDE_BYTES; // 294,944
export const CP2_DUAL_RECORD_BYTES = CP2_HEADER_BYTES + 2 * CP2_SIDE_BYTES; // 581,696 B
export const CP2_VIEW_FALLBACK_MAX = 131_072; // 128 KiB per side
export const CP2_PRIMARY_VIEW_OFF = CP2_DUAL_RECORD_BYTES; // 581,696
export const CP2_COMPARE_VIEW_OFF = CP2_PRIMARY_VIEW_OFF + CP2_VIEW_FALLBACK_MAX; // 712,768

const CP2_MAGIC = 0x54435032; // "TCP2"
const CP2_VERSION = 2;

const HDR_OFF_MAGIC = 0;
const HDR_OFF_VERSION = 4;
const HDR_OFF_FLAGS = 8;
const HDR_OFF_GENERATION = 12;
const HDR_OFF_TX_TOKEN = 16;
const HDR_OFF_PRIMARY_CURSOR = 20;
const HDR_OFF_COMPARE_CURSOR = 24;
const HDR_OFF_PRIMARY_PRESET = 28;
const HDR_OFF_COMPARE_PRESET = 32;
const HDR_OFF_PRIMARY_VIEW_LEN = 36;
const HDR_OFF_COMPARE_VIEW_LEN = 40;
const HDR_OFF_SEL_LEN = 44;
const HDR_OFF_SEL_BYTES = 48; // 64 B
const HDR_OFF_COMPARE_POLICY = 112;
const HDR_OFF_NOTICE_LEN = 116;
const HDR_OFF_NOTICE_BYTES = 120; // 128 B
const HDR_OFF_HASH = 256; // 32 B BLAKE3-256 (header + views + tapeBodyHash)
const HDR_OFF_TAPE_HASH = 288; // 32 B BLAKE3-256 (primarySide + compareSide)
const HDR_HASHED_LEN = 320;
const HDR_OFF_RESERVED_TAIL = 320; // 320..8192 strictly zero

const FLAG_HAS_PRIMARY = 1 << 0;
const FLAG_HAS_COMPARE = 1 << 1;
const FLAG_DUAL_COMPARE_OPEN = 1 << 2;
const FLAG_STILL_MOTION = 1 << 3;
const FLAG_UNLOCK_40 = 1 << 4;

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8");

// ---------- Zero-Allocation Synchronous Pure-TS Streaming BLAKE3-256 ----------

const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

// Module-level reusable scratch buffers (zero GC churn per block!)
const _st = new Uint32Array(16);
const _m = new Uint32Array(16);
const _mtmp = new Uint32Array(16);
const _words = new Uint32Array(16);
const _padded = new Uint8Array(64);
const _paddedDv = new DataView(_padded.buffer);
const _parentWords = new Uint32Array(16);
const _cvStack = new Uint32Array(54 * 8);
const _chunkBuf = new Uint8Array(1024);

function b3G(ia: number, ib: number, ic: number, id: number, mx: number, my: number): void {
  let a = (_st[ia] + _st[ib] + mx) >>> 0;
  let d = _st[id] ^ a;
  d = ((d >>> 16) | (d << 16)) >>> 0;
  let c = (_st[ic] + d) >>> 0;
  let b = _st[ib] ^ c;
  b = ((b >>> 12) | (b << 20)) >>> 0;
  a = (a + b + my) >>> 0;
  d ^= a;
  d = ((d >>> 8) | (d << 24)) >>> 0;
  c = (c + d) >>> 0;
  b ^= c;
  b = ((b >>> 7) | (b << 25)) >>> 0;
  _st[ia] = a;
  _st[ib] = b;
  _st[ic] = c;
  _st[id] = d;
}

function b3CompressInto(
  cv: Uint32Array,
  cvOff: number,
  blockWords: Uint32Array,
  counter: number,
  blockLen: number,
  flags: number,
  outWords: Uint32Array,
  outOff: number,
): void {
  for (let i = 0; i < 8; i++) _st[i] = cv[cvOff + i];
  _st[8] = B3_IV[0];
  _st[9] = B3_IV[1];
  _st[10] = B3_IV[2];
  _st[11] = B3_IV[3];
  _st[12] = counter >>> 0;
  _st[13] = Math.floor(counter / 0x1_0000_0000) >>> 0;
  _st[14] = blockLen >>> 0;
  _st[15] = flags >>> 0;

  for (let i = 0; i < 16; i++) _m[i] = blockWords[i];
  for (let r = 0; r < 7; r++) {
    b3G(0, 4, 8, 12, _m[0], _m[1]);
    b3G(1, 5, 9, 13, _m[2], _m[3]);
    b3G(2, 6, 10, 14, _m[4], _m[5]);
    b3G(3, 7, 11, 15, _m[6], _m[7]);
    b3G(0, 5, 10, 15, _m[8], _m[9]);
    b3G(1, 6, 11, 12, _m[10], _m[11]);
    b3G(2, 7, 8, 13, _m[12], _m[13]);
    b3G(3, 4, 9, 14, _m[14], _m[15]);
    if (r < 6) {
      for (let i = 0; i < 16; i++) _mtmp[i] = _m[B3_PERM[i]];
      for (let i = 0; i < 16; i++) _m[i] = _mtmp[i];
    }
  }
  for (let i = 0; i < 8; i++) {
    outWords[outOff + i] = (_st[i] ^ _st[i + 8]) >>> 0;
  }
}

const _chunkCv = new Uint32Array(8);
const _lastWords = new Uint32Array(16);

function b3ChunkFinish(
  buf: Uint8Array,
  start: number,
  len: number,
  counter: number,
): { blockLen: number; flags: number } {
  _chunkCv.set(B3_IV);
  if (len === 0) {
    _lastWords.fill(0);
    return { blockLen: 0, flags: 3 };
  }
  const numBlocks = Math.ceil(len / 64);
  const chunkDv = new DataView(buf.buffer, buf.byteOffset + start, len);
  for (let b = 0; b < numBlocks; b++) {
    const relOff = b * 64;
    const bLen = Math.min(64, len - relOff);
    if (bLen === 64) {
      for (let i = 0; i < 16; i++) _words[i] = chunkDv.getUint32(relOff + i * 4, true);
    } else {
      _padded.fill(0);
      _padded.set(buf.subarray(start + relOff, start + relOff + bLen), 0);
      for (let i = 0; i < 16; i++) _words[i] = _paddedDv.getUint32(i * 4, true);
    }
    let flags = 0;
    if (b === 0) flags |= 1;
    if (b === numBlocks - 1) {
      flags |= 2;
      _lastWords.set(_words);
      return { blockLen: bLen, flags };
    }
    b3CompressInto(_chunkCv, 0, _words, counter, bLen, flags, _chunkCv, 0);
  }
  return { blockLen: 0, flags: 3 };
}

class StreamingBlake3 {
  private stackLen = 0;
  private chunkLen = 0;
  private chunkCounter = 0;

  reset(): void {
    this.stackLen = 0;
    this.chunkLen = 0;
    this.chunkCounter = 0;
  }

  private pushCv(newCv: Uint32Array): void {
    let tc = this.chunkCounter;
    while ((tc & 1) === 0) {
      this.stackLen -= 1;
      const leftOff = this.stackLen * 8;
      for (let i = 0; i < 8; i++) _parentWords[i] = _cvStack[leftOff + i];
      for (let i = 0; i < 8; i++) _parentWords[8 + i] = newCv[i];
      b3CompressInto(B3_IV, 0, _parentWords, 0, 64, 4, newCv, 0);
      tc >>>= 1;
    }
    const dstOff = this.stackLen * 8;
    for (let i = 0; i < 8; i++) _cvStack[dstOff + i] = newCv[i];
    this.stackLen += 1;
  }

  update(bytes: Uint8Array, start = 0, len = bytes.byteLength - start): void {
    let pos = start;
    const end = start + len;
    while (pos < end) {
      if (this.chunkLen === 1024) {
        const meta = b3ChunkFinish(_chunkBuf, 0, 1024, this.chunkCounter);
        b3CompressInto(_chunkCv, 0, _lastWords, this.chunkCounter, meta.blockLen, meta.flags, _chunkCv, 0);
        this.chunkCounter += 1;
        this.pushCv(_chunkCv);
        this.chunkLen = 0;
      }
      // Fast aligned full-chunk path directly from source without extra copy
      if (this.chunkLen === 0 && end - pos > 1024) {
        const meta = b3ChunkFinish(bytes, pos, 1024, this.chunkCounter);
        b3CompressInto(_chunkCv, 0, _lastWords, this.chunkCounter, meta.blockLen, meta.flags, _chunkCv, 0);
        this.chunkCounter += 1;
        this.pushCv(_chunkCv);
        pos += 1024;
        continue;
      }
      const take = Math.min(1024 - this.chunkLen, end - pos);
      _chunkBuf.set(bytes.subarray(pos, pos + take), this.chunkLen);
      this.chunkLen += take;
      pos += take;
    }
  }

  finalize(): Uint8Array {
    let meta = b3ChunkFinish(_chunkBuf, 0, this.chunkLen, this.chunkCounter);
    let curCounter = this.chunkCounter;
    let sp = this.stackLen;
    while (sp > 0) {
      b3CompressInto(_chunkCv, 0, _lastWords, curCounter, meta.blockLen, meta.flags, _chunkCv, 0);
      sp -= 1;
      const leftOff = sp * 8;
      for (let i = 0; i < 8; i++) _lastWords[i] = _cvStack[leftOff + i];
      for (let i = 0; i < 8; i++) _lastWords[8 + i] = _chunkCv[i];
      _chunkCv.set(B3_IV);
      curCounter = 0;
      meta = { blockLen: 64, flags: 4 };
    }
    const rootOut = new Uint32Array(8);
    b3CompressInto(_chunkCv, 0, _lastWords, 0, meta.blockLen, meta.flags | 8, rootOut, 0);
    const digest = new Uint8Array(32);
    const dv = new DataView(digest.buffer);
    for (let i = 0; i < 8; i++) dv.setUint32(i * 4, rootOut[i], true);
    return digest;
  }
}

const _hasher = new StreamingBlake3();

/** Hashes both 286,752 B side tapes (excluding only the mutable 4-byte cursor fields at side+40). */
function computeTapeBodyHash(slot: Uint8Array, hasCompare: boolean): Uint8Array {
  _hasher.reset();
  // Primary side [0..40) + [44..CP2_SIDE_BYTES)
  _hasher.update(slot, CP2_PRIMARY_SIDE_OFF, 40);
  _hasher.update(slot, CP2_PRIMARY_SIDE_OFF + 44, CP2_SIDE_BYTES - 44);
  if (hasCompare) {
    _hasher.update(slot, CP2_COMPARE_SIDE_OFF, 40);
    _hasher.update(slot, CP2_COMPARE_SIDE_OFF + 44, CP2_SIDE_BYTES - 44);
  }
  return _hasher.finalize();
}

/** Hashes header[0..256] + zero[32] + header[288..320] (which binds tapeBodyHash!) + active views. */
const ZERO_32 = new Uint8Array(32);
function computeHeaderAndViewsHash(
  slot: Uint8Array,
  pViewLen: number,
  cViewLen: number,
): Uint8Array {
  _hasher.reset();
  _hasher.update(slot, 0, HDR_OFF_HASH);
  _hasher.update(ZERO_32, 0, 32);
  _hasher.update(slot, HDR_OFF_TAPE_HASH, HDR_HASHED_LEN - HDR_OFF_TAPE_HASH);
  if (pViewLen > 0) {
    _hasher.update(slot, CP2_PRIMARY_VIEW_OFF, pViewLen);
  }
  if (cViewLen > 0) {
    _hasher.update(slot, CP2_COMPARE_VIEW_OFF, cViewLen);
  }
  return _hasher.finalize();
}

// ---------- Policy Packing Helpers ----------

function packPolicy(p: CollectorPolicy): number {
  const bMap: Record<string, number> = {
    None: 0,
    DijkstraInsert: 1,
    YuasaDelete: 2,
    HybridUnconditional: 3,
    Go18HybridConditional: 4,
  };
  const b = bMap[p.barrier] ?? 0;
  const rs = p.root_scan === "IncrementalPerFiberSafepoint" ? 1 : 0;
  const rc = p.rescan ? 1 : 0;
  const ac = p.alloc_color_during_mark === "Black" ? 1 : 0;
  return (b | (rs << 8) | (rc << 16) | (ac << 24)) >>> 0;
}

function unpackPolicy(packed: number): CollectorPolicy {
  const barriers = [
    "None",
    "DijkstraInsert",
    "YuasaDelete",
    "HybridUnconditional",
    "Go18HybridConditional",
  ] as const;
  return {
    barrier: barriers[packed & 0xff] ?? "None",
    root_scan:
      ((packed >>> 8) & 0xff) === 1
        ? "IncrementalPerFiberSafepoint"
        : "AtomicAllStacksStw",
    rescan: ((packed >>> 16) & 0xff) !== 0,
    alloc_color_during_mark: ((packed >>> 24) & 0xff) === 1 ? "Black" : "White",
  };
}

// ---------- Standalone Host-Only Public Replay JSON Export from TC-CP2 Side ----------

function encodeObjRefSorted(slot: number, epoch: number): string {
  return `{"epoch":${epoch},"slot":${slot}}`;
}

function decodeOptRef8(dv: DataView, off: number): { slot: number; epoch: number } | null {
  const tag = dv.getUint8(off);
  if (tag === 0) {
    for (let i = 1; i < 8; i++) {
      if (dv.getUint8(off + i) !== 0) {
        throw new Error("corrupt CP2 null ref padding");
      }
    }
    return null;
  }
  if (tag !== 1 || dv.getUint8(off + 1) !== 0) {
    throw new Error("corrupt CP2 ref tag");
  }
  return {
    slot: dv.getUint16(off + 2, true),
    epoch: dv.getUint32(off + 4, true),
  };
}

function decodeMutatorOp16ToSortedJson(dv: DataView, off: number): string {
  const tag = dv.getUint8(off);
  const fiber = dv.getUint8(off + 1);
  const a = dv.getUint8(off + 2);
  const b = dv.getUint8(off + 3);
  const c = dv.getUint8(off + 4);
  const optPresent = dv.getUint8(off + 5) !== 0;
  const labelId = dv.getUint16(off + 6, true);
  switch (tag) {
    case 0:
      return `{"dst_reg":${a},"fiber":${fiber},"label_id":${labelId},"op":"Alloc"}`;
    case 1:
      return `{"dst_reg":${a},"fiber":${fiber},"global_idx":${b},"op":"LoadGlobal"}`;
    case 2:
      return `{"fiber":${fiber},"global_idx":${a},"op":"StoreGlobal","src_reg":${optPresent ? c : "null"}}`;
    case 3:
      return `{"dst_reg":${a},"fiber":${fiber},"field_idx":${b},"obj_reg":${c},"op":"LoadField"}`;
    case 4:
      return `{"fiber":${fiber},"field_idx":${b},"obj_reg":${a},"op":"StoreField","val_reg":${optPresent ? c : "null"}}`;
    case 5:
      return `{"dst_reg":${a},"fiber":${fiber},"op":"ClearReg"}`;
    case 6:
      return `{"fiber":${fiber},"op":"ComputeStep"}`;
    case 7:
      return `{"fiber":${fiber},"op":"PollSafepoint"}`;
    default:
      throw new Error("corrupt CP2 mutator op tag");
  }
}

/**
 * Reconstructs the EXACT public `TRICOLOR_STATE_V1` replay JSON strictly from a verified
 * 286,752-byte TC-CP2 binary side record. Byte-identical to normal WASM export!
 */
export function exportPublicReplayJsonFromCp2Side(side: Uint8Array): string {
  if (side.byteLength !== CP2_SIDE_BYTES) {
    throw new Error("invalid TC-CP2 side length");
  }
  const dv = new DataView(side.buffer, side.byteOffset, side.byteLength);
  if (dv.getUint8(0) !== 1) {
    throw new Error("TC-CP2 side not marked present");
  }
  const activeFibers = dv.getUint8(1);
  const totalSlots = dv.getUint16(2, true);
  const policy = unpackPolicy(dv.getUint32(4, true));
  const hasGen = dv.getUint8(8) === 1;
  const genCardShift = dv.getUint8(9);
  const genPromAge = dv.getUint8(10);
  const genCardBarrier = dv.getUint8(11) !== 0;
  const genNurserySlots = dv.getUint16(12, true);

  const slotCount = dv.getUint32(16, true);
  const prog0Len = dv.getUint32(20, true);
  const prog1Len = dv.getUint32(24, true);
  const actorLen = dv.getUint32(28, true);

  if (slotCount > 64 || prog0Len > 4096 || prog1Len > 4096 || actorLen > 4096) {
    throw new Error("TC-CP2 side counts out of bounds");
  }

  const parts: string[] = [];

  parts.push('{"actor_slots":[');
  const actOff = CP2_SIDE_INIT_BYTES + CP2_SIDE_PROGS_BYTES;
  for (let i = 0; i < actorLen; i++) {
    if (i > 0) parts.push(",");
    const k = dv.getUint8(actOff + i * 2);
    const f = dv.getUint8(actOff + i * 2 + 1);
    if (k === 0) parts.push('"C"');
    else if (k === 1) parts.push('"C:MinorScavenge"');
    else if (k === 2) parts.push(`"M${f}"`);
    else if (k === 3) parts.push(`"E${f}"`);
    else throw new Error("corrupt CP2 actor tag");
  }

  parts.push(`],"arena":{"active_fibers":${activeFibers}`);
  if (hasGen) {
    parts.push(
      `,"generational":{"card_barrier_enabled":${String(genCardBarrier)},"card_shift":${genCardShift},"nursery_slots":${genNurserySlots},"promotion_age":${genPromAge}}`,
    );
  }

  parts.push(',"initial_fiber_regs":[');
  let firstFr = true;
  for (let f = 0; f < activeFibers; f++) {
    for (let r = 0; r < 4; r++) {
      const ref = decodeOptRef8(dv, 3136 + (8 + f * 4 + r) * 8);
      if (ref) {
        if (!firstFr) parts.push(",");
        firstFr = false;
        parts.push(`{"fiber":${f},"reg":${r},"target":${encodeObjRefSorted(ref.slot, ref.epoch)}}`);
      }
    }
  }

  parts.push('],"initial_globals":[');
  let firstG = true;
  for (let g = 0; g < 8; g++) {
    const ref = decodeOptRef8(dv, 3136 + g * 8);
    if (ref) {
      if (!firstG) parts.push(",");
      firstG = false;
      parts.push(`{"index":${g},"target":${encodeObjRefSorted(ref.slot, ref.epoch)}}`);
    }
  }

  parts.push('],"initial_slots":[');
  for (let i = 0; i < slotCount; i++) {
    if (i > 0) parts.push(",");
    const base = 64 + i * 48;
    const slot = dv.getUint16(base, true);
    const labelId = dv.getUint16(base + 2, true);
    const epoch = dv.getUint32(base + 4, true);
    const allocSeq = dv.getUint32(base + 8, true);
    const fStrs: string[] = [];
    for (let k = 0; k < 4; k++) {
      const fr = decodeOptRef8(dv, base + 16 + k * 8);
      fStrs.push(fr ? encodeObjRefSorted(fr.slot, fr.epoch) : "null");
    }
    parts.push(
      `{"alloc_seq":${allocSeq},"epoch":${epoch},"fields":[${fStrs.join(",")}],"label_id":${labelId},"slot":${slot}}`,
    );
  }
  parts.push(`],"total_slots":${totalSlots}},"fiber_programs":[`);

  const progLens = [prog0Len, prog1Len];
  const progOffs = [CP2_SIDE_INIT_BYTES, CP2_SIDE_INIT_BYTES + 4096 * 16];
  for (let f = 0; f < activeFibers; f++) {
    if (f > 0) parts.push(",");
    parts.push("[");
    const pl = progLens[f];
    const po = progOffs[f];
    for (let oi = 0; oi < pl; oi++) {
      if (oi > 0) parts.push(",");
      parts.push(decodeMutatorOp16ToSortedJson(dv, po + oi * 16));
    }
    parts.push("]");
  }

  parts.push(
    `],"policy":{"alloc_color_during_mark":"${policy.alloc_color_during_mark}","barrier":"${policy.barrier}","rescan":${String(policy.rescan)},"root_scan":"${policy.root_scan}"},"schema_version":1}`,
  );
  return parts.join("");
}

// ---------- Two-Slot Host Checkpoint Controller (2 × 1 MiB, Zero Third Copy!) ----------

export interface CheckpointMeta {
  generation: number;
  txToken: number;
  dualCompareOpen: boolean;
  hasPrimary: boolean;
  hasCompare: boolean;
  stillMotion: boolean;
  unlockAll40Cells: boolean;
  primaryCursor: number;
  compareCursor: number;
  primaryPresetId: number;
  comparePresetId: number;
  comparePolicy: CollectorPolicy | null;
  selectedNodeKey: string | null;
  statusNotice: string | null;
}

export interface StageCheckpointInput {
  generation: number;
  txToken: number;
  dualCompareOpen: boolean;
  stillMotion: boolean;
  unlockAll40Cells: boolean;
  selectedNodeKey: string | null;
  statusNotice: string | null;
  comparePolicy: CollectorPolicy | null;
  primarySideSource: Uint8Array;
  compareSideSource: Uint8Array | null;
  primarySnapshot: StepSnapshot;
  compareSnapshot: StepSnapshot | null;
  tapeEpoch: number;
}

export interface VerifiedCheckpointData {
  meta: CheckpointMeta;
  primarySide: Uint8Array;
  compareSide: Uint8Array | null;
  primaryViewFallback: StepSnapshot | null;
  compareViewFallback: StepSnapshot | null;
}

export class TwoSlotHostCheckpoint {
  private readonly slots: [Uint8Array, Uint8Array] = [
    new Uint8Array(CP2_SLOT_BYTES),
    new Uint8Array(CP2_SLOT_BYTES),
  ];
  private committedIdx: 0 | 1 = 0;
  private hasCommitted = false;
  private slotTapeEpoch: [number, number] = [-1, -1];
  private slotVerifiedTapeEpoch: [number, number] = [-1, -1];
  private slotVerifiedHasCompare: [boolean, boolean] = [false, false];
  private readonly slotVerifiedTapeHash: [Uint8Array, Uint8Array] = [
    new Uint8Array(32),
    new Uint8Array(32),
  ];

  totalOwnedBytes(): number {
    return this.slots[0].byteLength + this.slots[1].byteLength;
  }

  private pendingIdx(): 0 | 1 {
    return this.committedIdx === 0 ? 1 : 0;
  }

  stageFull(input: StageCheckpointInput): void {
    if (input.primarySideSource.byteLength !== CP2_SIDE_BYTES) {
      throw new Error("primary CP2 side length invalid");
    }
    if (input.compareSideSource && input.compareSideSource.byteLength !== CP2_SIDE_BYTES) {
      throw new Error("compare CP2 side length invalid");
    }
    const pIdx = this.pendingIdx();
    const slot = this.slots[pIdx];

    slot.fill(0, 0, CP2_HEADER_BYTES);
    slot.set(input.primarySideSource, CP2_PRIMARY_SIDE_OFF);
    const hasCompare = input.compareSideSource !== null;
    if (input.compareSideSource) {
      slot.set(input.compareSideSource, CP2_COMPARE_SIDE_OFF);
    } else {
      slot.fill(0, CP2_COMPARE_SIDE_OFF, CP2_COMPARE_SIDE_OFF + CP2_SIDE_BYTES);
    }

    const tapeBodyHash = computeTapeBodyHash(slot, hasCompare);

    const pViewLen = this.writeBoundedViewFallback(
      slot,
      CP2_PRIMARY_VIEW_OFF,
      input.primarySnapshot,
    );
    const cViewLen = input.compareSnapshot
      ? this.writeBoundedViewFallback(slot, CP2_COMPARE_VIEW_OFF, input.compareSnapshot)
      : 0;

    const pDv = new DataView(slot.buffer, slot.byteOffset + CP2_PRIMARY_SIDE_OFF, 64);
    const cDv = new DataView(slot.buffer, slot.byteOffset + CP2_COMPARE_SIDE_OFF, 64);

    this.writeHeaderAndSeal(slot, tapeBodyHash, {
      generation: input.generation,
      txToken: input.txToken,
      dualCompareOpen: input.dualCompareOpen,
      hasPrimary: true,
      hasCompare,
      stillMotion: input.stillMotion,
      unlockAll40Cells: input.unlockAll40Cells,
      primaryCursor: input.primarySnapshot.step_index,
      compareCursor: input.compareSnapshot ? input.compareSnapshot.step_index : 0,
      primaryPresetId: pDv.getUint32(36, true),
      comparePresetId: hasCompare ? cDv.getUint32(36, true) : 0xffff,
      comparePolicy: input.comparePolicy,
      selectedNodeKey: input.selectedNodeKey,
      statusNotice: input.statusNotice,
      primaryViewLen: pViewLen,
      compareViewLen: cViewLen,
    });
    this.slotTapeEpoch[pIdx] = input.tapeEpoch;
    this.slotVerifiedTapeEpoch[pIdx] = -1;
  }

  /**
   * Bounded O(view) cursor-delta checkpoint update:
   * reuses `tapeBodyHash` from the committed header so unchanged 573 KiB history & digest bytes
   * are neither recopied (once both slots hold `tapeEpoch`) nor rehashed on scrub/playback!
   */
  stageCursorDelta(opts: {
    generation: number;
    txToken: number;
    primarySnapshot: StepSnapshot;
    compareSnapshot: StepSnapshot | null;
    selectedNodeKey: string | null;
    statusNotice: string | null;
    dualCompareOpen: boolean;
    stillMotion: boolean;
    unlockAll40Cells: boolean;
    comparePolicy: CollectorPolicy | null;
    tapeEpoch: number;
  }): boolean {
    if (!this.hasCommitted) return false;
    const cIdx = this.committedIdx;
    const pIdx = this.pendingIdx();
    const src = this.slots[cIdx];
    const dst = this.slots[pIdx];
    const srcDv = new DataView(src.buffer, src.byteOffset, src.byteLength);

    if (
      srcDv.getUint32(HDR_OFF_MAGIC, true) !== CP2_MAGIC ||
      srcDv.getUint32(HDR_OFF_VERSION, true) !== CP2_VERSION
    ) {
      return false;
    }
    const srcFlags = srcDv.getUint32(HDR_OFF_FLAGS, true);
    const srcHasCompare = (srcFlags & FLAG_HAS_COMPARE) !== 0;

    if (this.slotTapeEpoch[pIdx] !== opts.tapeEpoch) {
      dst.set(src.subarray(CP2_PRIMARY_SIDE_OFF, CP2_DUAL_RECORD_BYTES), CP2_PRIMARY_SIDE_OFF);
      this.slotTapeEpoch[pIdx] = opts.tapeEpoch;
      this.slotVerifiedTapeEpoch[pIdx] = -1;
    }

    const dstDv = new DataView(dst.buffer, dst.byteOffset, dst.byteLength);
    dstDv.setUint32(CP2_PRIMARY_SIDE_OFF + 40, opts.primarySnapshot.step_index >>> 0, true);

    // Derive hash coverage strictly from the copied record's actual flag & side marker so
    // `FLAG_HAS_COMPARE` and hashed bytes always match (preserving the last good comparison record
    // when secondary validation detached comparison).
    const hasCompare = srcHasCompare && dstDv.getUint8(CP2_COMPARE_SIDE_OFF) === 1;
    let compareCursor = 0;
    let cViewLen = 0;
    let effectiveComparePolicy: CollectorPolicy | null = null;

    if (hasCompare) {
      const srcPolPacked = srcDv.getUint32(HDR_OFF_COMPARE_POLICY, true);
      const srcComparePolicy = srcPolPacked !== 0xffffffff ? unpackPolicy(srcPolPacked) : null;
      if (opts.compareSnapshot) {
        compareCursor = opts.compareSnapshot.step_index;
        dstDv.setUint32(CP2_COMPARE_SIDE_OFF + 40, compareCursor >>> 0, true);
        cViewLen = this.writeBoundedViewFallback(dst, CP2_COMPARE_VIEW_OFF, opts.compareSnapshot);
        effectiveComparePolicy = opts.comparePolicy ?? srcComparePolicy;
      } else {
        // Comparison is detached/unavailable in live view; preserve the last good comparison record & view.
        compareCursor = srcDv.getUint32(HDR_OFF_COMPARE_CURSOR, true);
        const srcCViewLen = srcDv.getUint32(HDR_OFF_COMPARE_VIEW_LEN, true);
        if (srcCViewLen > CP2_VIEW_FALLBACK_MAX) {
          return false;
        }
        if (srcCViewLen > 0) {
          dst.set(
            src.subarray(CP2_COMPARE_VIEW_OFF, CP2_COMPARE_VIEW_OFF + srcCViewLen),
            CP2_COMPARE_VIEW_OFF,
          );
        }
        cViewLen = srcCViewLen;
        effectiveComparePolicy = srcComparePolicy;
      }
    }

    const pViewLen = this.writeBoundedViewFallback(dst, CP2_PRIMARY_VIEW_OFF, opts.primarySnapshot);

    // Reuse committed slot's tapeBodyHash when coverage matches, or recompute whenever coverage changes.
    const coverageChanged = hasCompare !== srcHasCompare;
    if (coverageChanged) {
      this.slotVerifiedTapeEpoch[pIdx] = -1;
    }
    const tapeBodyHash = !coverageChanged
      ? src.subarray(HDR_OFF_TAPE_HASH, HDR_OFF_TAPE_HASH + 32)
      : computeTapeBodyHash(dst, hasCompare);

    dst.fill(0, 0, CP2_HEADER_BYTES);
    this.writeHeaderAndSeal(dst, tapeBodyHash, {
      generation: opts.generation,
      txToken: opts.txToken,
      dualCompareOpen: opts.dualCompareOpen && hasCompare,
      hasPrimary: true,
      hasCompare,
      stillMotion: opts.stillMotion,
      unlockAll40Cells: opts.unlockAll40Cells,
      primaryCursor: opts.primarySnapshot.step_index,
      compareCursor,
      primaryPresetId: dstDv.getUint32(CP2_PRIMARY_SIDE_OFF + 36, true),
      comparePresetId: hasCompare ? dstDv.getUint32(CP2_COMPARE_SIDE_OFF + 36, true) : 0xffff,
      comparePolicy: effectiveComparePolicy,
      selectedNodeKey: opts.selectedNodeKey,
      statusNotice: opts.statusNotice,
      primaryViewLen: pViewLen,
      compareViewLen: cViewLen,
    });
    return true;
  }

  /**
   * Cryptographically verifies the pending slot before publication.
   * Runs full `tapeBodyHash` verification whenever the slot's tape body or `hasCompare` coverage
   * has not yet been verified for the current `tapeEpoch`, and ALWAYS verifies header invariants,
   * side-marker agreement, `headerHash` over header + active views, and view fallback integrity.
   */
  verifyPending(): VerifiedCheckpointData | null {
    const pIdx = this.pendingIdx();
    const slot = this.slots[pIdx];
    const dv = new DataView(slot.buffer, slot.byteOffset, slot.byteLength);
    const hasCompare = (dv.getUint32(HDR_OFF_FLAGS, true) & FLAG_HAS_COMPARE) !== 0;
    let tapeAlreadyVerified =
      this.slotVerifiedTapeEpoch[pIdx] >= 0 &&
      this.slotVerifiedTapeEpoch[pIdx] === this.slotTapeEpoch[pIdx] &&
      this.slotVerifiedHasCompare[pIdx] === hasCompare;
    if (tapeAlreadyVerified) {
      const cached = this.slotVerifiedTapeHash[pIdx];
      for (let i = 0; i < 32; i++) {
        if (slot[HDR_OFF_TAPE_HASH + i] !== cached[i]) {
          tapeAlreadyVerified = false;
          break;
        }
      }
    }
    const res = this.verifySlot(slot, !tapeAlreadyVerified);
    if (res && !tapeAlreadyVerified) {
      this.slotVerifiedTapeEpoch[pIdx] = this.slotTapeEpoch[pIdx];
      this.slotVerifiedHasCompare[pIdx] = res.meta.hasCompare;
      this.slotVerifiedTapeHash[pIdx].set(
        slot.subarray(HDR_OFF_TAPE_HASH, HDR_OFF_TAPE_HASH + 32),
      );
    }
    return res;
  }

  /** Publishes the pending slot ONLY if it passes cryptographic verification. */
  publishPendingSlot(): boolean {
    if (!this.verifyPending()) {
      return false;
    }
    this.committedIdx = this.pendingIdx();
    this.hasCommitted = true;
    return true;
  }

  verifyCommitted(): VerifiedCheckpointData | null {
    if (!this.hasCommitted) return null;
    // Always run full uncached cryptographic verification on committed slot (recovery, export, tamper tests).
    return this.verifySlot(this.slots[this.committedIdx], true);
  }

  private verifySlot(slot: Uint8Array, verifyTapeBody: boolean): VerifiedCheckpointData | null {
    const dv = new DataView(slot.buffer, slot.byteOffset, slot.byteLength);
    if (dv.getUint32(HDR_OFF_MAGIC, true) !== CP2_MAGIC) return null;
    if (dv.getUint32(HDR_OFF_VERSION, true) !== CP2_VERSION) return null;

    for (let i = HDR_OFF_RESERVED_TAIL; i < CP2_HEADER_BYTES; i++) {
      if (slot[i] !== 0) return null;
    }

    const flags = dv.getUint32(HDR_OFF_FLAGS, true);
    const hasPrimary = (flags & FLAG_HAS_PRIMARY) !== 0;
    const hasCompare = (flags & FLAG_HAS_COMPARE) !== 0;
    if (!hasPrimary) return null;
    if (dv.getUint8(CP2_PRIMARY_SIDE_OFF) !== 1) return null;
    if (hasCompare && dv.getUint8(CP2_COMPARE_SIDE_OFF) !== 1) return null;

    const pViewLen = dv.getUint32(HDR_OFF_PRIMARY_VIEW_LEN, true);
    const cViewLen = dv.getUint32(HDR_OFF_COMPARE_VIEW_LEN, true);
    const selLen = dv.getUint32(HDR_OFF_SEL_LEN, true);
    const noticeLen = dv.getUint32(HDR_OFF_NOTICE_LEN, true);
    if (
      pViewLen > CP2_VIEW_FALLBACK_MAX ||
      cViewLen > CP2_VIEW_FALLBACK_MAX ||
      selLen > 64 ||
      noticeLen > 128
    ) {
      return null;
    }

    // 1. Verify full 32-byte BLAKE3-256 over immutable tape bodies (primary + compare)
    if (verifyTapeBody) {
      const actualTapeHash = computeTapeBodyHash(slot, hasCompare);
      for (let i = 0; i < 32; i++) {
        if (actualTapeHash[i] !== slot[HDR_OFF_TAPE_HASH + i]) {
          return null;
        }
      }
    }

    // 2. Verify full 32-byte BLAKE3-256 over header + tapeBodyHash + active views
    const actualHdrHash = computeHeaderAndViewsHash(slot, pViewLen, cViewLen);
    for (let i = 0; i < 32; i++) {
      if (actualHdrHash[i] !== slot[HDR_OFF_HASH + i]) {
        return null;
      }
    }

    const selectedNodeKey =
      selLen > 0 ? dec.decode(slot.subarray(HDR_OFF_SEL_BYTES, HDR_OFF_SEL_BYTES + selLen)) : null;
    const statusNotice =
      noticeLen > 0
        ? dec.decode(slot.subarray(HDR_OFF_NOTICE_BYTES, HDR_OFF_NOTICE_BYTES + noticeLen))
        : null;
    const cmpPolPacked = dv.getUint32(HDR_OFF_COMPARE_POLICY, true);

    let primaryViewFallback: StepSnapshot | null = null;
    let compareViewFallback: StepSnapshot | null = null;
    try {
      if (pViewLen > 0) {
        primaryViewFallback = JSON.parse(
          dec.decode(slot.subarray(CP2_PRIMARY_VIEW_OFF, CP2_PRIMARY_VIEW_OFF + pViewLen)),
        ) as StepSnapshot;
      }
      if (hasCompare && cViewLen > 0) {
        compareViewFallback = JSON.parse(
          dec.decode(slot.subarray(CP2_COMPARE_VIEW_OFF, CP2_COMPARE_VIEW_OFF + cViewLen)),
        ) as StepSnapshot;
      }
    } catch {
      return null;
    }

    return {
      meta: {
        generation: dv.getUint32(HDR_OFF_GENERATION, true),
        txToken: dv.getUint32(HDR_OFF_TX_TOKEN, true),
        dualCompareOpen: (flags & FLAG_DUAL_COMPARE_OPEN) !== 0,
        hasPrimary,
        hasCompare,
        stillMotion: (flags & FLAG_STILL_MOTION) !== 0,
        unlockAll40Cells: (flags & FLAG_UNLOCK_40) !== 0,
        primaryCursor: dv.getUint32(HDR_OFF_PRIMARY_CURSOR, true),
        compareCursor: dv.getUint32(HDR_OFF_COMPARE_CURSOR, true),
        primaryPresetId: dv.getUint32(HDR_OFF_PRIMARY_PRESET, true),
        comparePresetId: dv.getUint32(HDR_OFF_COMPARE_PRESET, true),
        comparePolicy: cmpPolPacked !== 0xffffffff ? unpackPolicy(cmpPolPacked) : null,
        selectedNodeKey,
        statusNotice,
      },
      primarySide: slot.subarray(CP2_PRIMARY_SIDE_OFF, CP2_PRIMARY_SIDE_OFF + CP2_SIDE_BYTES),
      compareSide: hasCompare
        ? slot.subarray(CP2_COMPARE_SIDE_OFF, CP2_COMPARE_SIDE_OFF + CP2_SIDE_BYTES)
        : null,
      primaryViewFallback,
      compareViewFallback,
    };
  }

  exportCommittedPrimaryPublicJson(): string | null {
    const verified = this.verifyCommitted();
    if (!verified) return null;
    try {
      return exportPublicReplayJsonFromCp2Side(verified.primarySide);
    } catch {
      return null;
    }
  }

  corruptCommittedByteForTest(byteOffset: number): void {
    const slot = this.slots[this.committedIdx];
    if (byteOffset >= 0 && byteOffset < slot.byteLength) {
      slot[byteOffset] ^= 0xff;
    }
  }

  private writeBoundedViewFallback(slot: Uint8Array, offset: number, snap: StepSnapshot): number {
    const json = JSON.stringify(snap);
    const res = enc.encodeInto(json, slot.subarray(offset, offset + CP2_VIEW_FALLBACK_MAX));
    if (res.read < json.length) {
      const compact = JSON.stringify({
        ...snap,
        slots: snap.slots.slice(0, 64),
        counterfactual_badges: snap.counterfactual_badges.slice(0, 16),
      });
      const r2 = enc.encodeInto(compact, slot.subarray(offset, offset + CP2_VIEW_FALLBACK_MAX));
      return r2.read === compact.length ? r2.written : 0;
    }
    return res.written;
  }

  private writeHeaderAndSeal(
    slot: Uint8Array,
    tapeBodyHash: Uint8Array,
    h: {
      generation: number;
      txToken: number;
      dualCompareOpen: boolean;
      hasPrimary: boolean;
      hasCompare: boolean;
      stillMotion: boolean;
      unlockAll40Cells: boolean;
      primaryCursor: number;
      compareCursor: number;
      primaryPresetId: number;
      comparePresetId: number;
      comparePolicy: CollectorPolicy | null;
      selectedNodeKey: string | null;
      statusNotice: string | null;
      primaryViewLen: number;
      compareViewLen: number;
    },
  ): void {
    const dv = new DataView(slot.buffer, slot.byteOffset, slot.byteLength);
    dv.setUint32(HDR_OFF_MAGIC, CP2_MAGIC, true);
    dv.setUint32(HDR_OFF_VERSION, CP2_VERSION, true);
    const flags =
      (h.hasPrimary ? FLAG_HAS_PRIMARY : 0) |
      (h.hasCompare ? FLAG_HAS_COMPARE : 0) |
      (h.dualCompareOpen ? FLAG_DUAL_COMPARE_OPEN : 0) |
      (h.stillMotion ? FLAG_STILL_MOTION : 0) |
      (h.unlockAll40Cells ? FLAG_UNLOCK_40 : 0);
    dv.setUint32(HDR_OFF_FLAGS, flags >>> 0, true);
    dv.setUint32(HDR_OFF_GENERATION, h.generation >>> 0, true);
    dv.setUint32(HDR_OFF_TX_TOKEN, h.txToken >>> 0, true);
    dv.setUint32(HDR_OFF_PRIMARY_CURSOR, h.primaryCursor >>> 0, true);
    dv.setUint32(HDR_OFF_COMPARE_CURSOR, h.compareCursor >>> 0, true);
    dv.setUint32(HDR_OFF_PRIMARY_PRESET, h.primaryPresetId >>> 0, true);
    dv.setUint32(HDR_OFF_COMPARE_PRESET, h.comparePresetId >>> 0, true);
    dv.setUint32(HDR_OFF_PRIMARY_VIEW_LEN, h.primaryViewLen >>> 0, true);
    dv.setUint32(HDR_OFF_COMPARE_VIEW_LEN, h.compareViewLen >>> 0, true);

    if (h.selectedNodeKey) {
      const r = enc.encodeInto(
        h.selectedNodeKey,
        slot.subarray(HDR_OFF_SEL_BYTES, HDR_OFF_SEL_BYTES + 64),
      );
      dv.setUint32(HDR_OFF_SEL_LEN, r.written >>> 0, true);
    } else {
      dv.setUint32(HDR_OFF_SEL_LEN, 0, true);
    }

    dv.setUint32(
      HDR_OFF_COMPARE_POLICY,
      h.comparePolicy ? packPolicy(h.comparePolicy) : 0xffffffff,
      true,
    );

    if (h.statusNotice) {
      const r = enc.encodeInto(
        h.statusNotice,
        slot.subarray(HDR_OFF_NOTICE_BYTES, HDR_OFF_NOTICE_BYTES + 128),
      );
      dv.setUint32(HDR_OFF_NOTICE_LEN, r.written >>> 0, true);
    } else {
      dv.setUint32(HDR_OFF_NOTICE_LEN, 0, true);
    }

    slot.set(tapeBodyHash, HDR_OFF_TAPE_HASH);
    const hdrHash = computeHeaderAndViewsHash(slot, h.primaryViewLen, h.compareViewLen);
    slot.set(hdrHash, HDR_OFF_HASH);
  }
}
