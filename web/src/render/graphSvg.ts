import { PointerEdgeView, SlotView, StepSnapshot } from "../bridge/wasmClient";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function isAlertEdge(
  snap: StepSnapshot,
  srcKind: "Global" | "FiberReg" | "HeapField",
  srcKey: { index?: number; fiber?: number; reg?: number; slot?: number; epoch?: number; field?: number },
  targetSlot: number,
  targetEpoch: number,
): boolean {
  const matchEdge = (e: PointerEdgeView): boolean => {
    if (e.target.slot !== targetSlot || e.target.epoch !== targetEpoch) {
      return false;
    }
    if (e.src.kind !== srcKind) {
      return false;
    }
    if (srcKind === "Global") {
      return e.src.index === srcKey.index;
    }
    if (srcKind === "FiberReg") {
      return e.src.fiber === srcKey.fiber && e.src.reg === srcKey.reg;
    }
    return (
      e.src.obj?.slot === srcKey.slot &&
      e.src.obj?.epoch === srcKey.epoch &&
      e.src.field === srcKey.field
    );
  };
  return (
    snap.invariants.fatal_unguarded_edges.some(matchEdge) ||
    snap.invariants.strong_breach_edges.some(matchEdge) ||
    snap.invariants.bad_reachable_refs.some(matchEdge)
  );
}

function sawtoothPoints(cx: number, cy: number, rInner: number, rOuter: number, teeth = 16): string {
  const pts: string[] = [];
  const total = teeth * 2;
  for (let i = 0; i < total; i++) {
    const angle = (Math.PI * 2 * i) / total;
    const r = i % 2 === 0 ? rOuter : rInner;
    pts.push(`${(cx + Math.cos(angle) * r).toFixed(1)},${(cy + Math.sin(angle) * r).toFixed(1)}`);
  }
  return pts.join(" ");
}

function svgSharedDefs(): string {
  return `
    <defs>
      <pattern id="gray-hatch" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <rect width="8" height="8" fill="var(--surface)" />
        <line x1="0" y1="0" x2="0" y2="8" stroke="var(--cyanotype)" stroke-width="2.4" />
      </pattern>
      <pattern id="dirty-card-dots" width="7" height="7" patternUnits="userSpaceOnUse">
        <rect width="7" height="7" fill="var(--surface)" />
        <circle cx="2" cy="2" r="1.25" fill="var(--cyanotype)" />
        <circle cx="5.5" cy="5.5" r="1.25" fill="var(--cyanotype)" />
      </pattern>
      <marker id="arrow-std" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
        <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--cyanotype)" />
      </marker>
      <marker id="arrow-alert" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7.2" markerHeight="7.2" orient="auto-start-reverse">
        <path d="M 0 1 L 9.5 5 L 0 9 z" fill="var(--vermilion)" />
      </marker>
    </defs>
  `;
}

function freeFaultBadge(faultKind: string | null, slot: number, compact: boolean): string {
  switch (faultKind) {
    case "UAF_READ_FAULT":
    case "UAF_DEREF_FAULT":
      return compact ? `▲ !UAF RD s${slot}` : `▲ [! UAF READ s${slot}]`;
    case "UAF_WRITE_FAULT":
      return compact ? `▲ !UAF WR s${slot}` : `▲ [! UAF WRITE s${slot}]`;
    case "UAF_ACCESS_FAULT":
      return compact ? `▲ !UAF s${slot}` : `▲ [! UAF ACCESS s${slot}]`;
    case "NURSERY_RECLAIMED_LIVE":
      return compact ? `▲ !RECLM s${slot}` : `▲ [! RECLAIMED s${slot}]`;
    case "RECLAIMED_LIVE_TARGET":
      return compact ? `▲ !RECLM s${slot}` : `▲ [! RECLAIMED s${slot}]`;
    case "STALE_UNFORWARDED_REF":
      return compact ? `▲ !STALE s${slot}` : `▲ [! STALE REF s${slot}]`;
    case "INVALID_REF_TARGET":
      return compact ? `▲ !INVAL s${slot}` : `▲ [! INVALID REF s${slot}]`;
    default:
      return compact ? `▲ !SWEPT s${slot}` : `▲ [! SWEPT LIVE s${slot}]`;
  }
}

function stripFreeFaultText(faultKind: string | null, hasFault: boolean): string {
  if (!hasFault) return "free";
  switch (faultKind) {
    case "UAF_READ_FAULT":
    case "UAF_DEREF_FAULT":
      return "!UAF RD";
    case "UAF_WRITE_FAULT":
      return "!UAF WR";
    case "NURSERY_RECLAIMED_LIVE":
    case "RECLAIMED_LIVE_TARGET":
      return "!RECLM";
    case "STALE_UNFORWARDED_REF":
      return "!STALE";
    case "INVALID_REF_TARGET":
      return "!INVAL";
    default:
      return "!SWEPT";
  }
}

function renderRankGraphSvg(
  snap: StepSnapshot,
  selectedNodeKey: string | null,
  compactMobile: boolean,
): string {
  const vw = compactMobile ? 374 : 760;
  const vh = compactMobile ? 192 : 376;
  const nodeR = compactMobile ? 22 : 34;

  const rootItems: Array<{
    id: string;
    label: string;
    sub: string;
    isGrayRoot: boolean;
    y: number;
    target: { slot: number; epoch: number; label: string } | null;
    kind: "Global" | "FiberReg";
    gIdx?: number;
    fiber?: number;
    reg?: number;
  }> = [];

  for (const g of snap.visible_globals) {
    rootItems.push({
      id: `G${g.index}`,
      label: g.name,
      sub: compactMobile
        ? g.root_color === "GrayRoot"
          ? "◐G"
          : "●B"
        : g.root_color === "GrayRoot"
          ? "◐G-root"
          : "●B-root",
      isGrayRoot: g.root_color === "GrayRoot",
      y: 0,
      target: g.target,
      kind: "Global",
      gIdx: g.index,
    });
  }
  for (const f of snap.fibers) {
    for (const r of f.regs) {
      // On compact mobile, show non-null regs plus at least r0..r2 on active fiber so root stack stays legible >= 10px
      if (compactMobile && r.target === null && r.reg > 1 && rootItems.length >= 5) {
        continue;
      }
      rootItems.push({
        id: `M${f.fiber}.${r.name}`,
        label: `M${f.fiber}.${r.name}`,
        sub: compactMobile
          ? f.root_color === "GrayRoot"
            ? "◐G"
            : "●B"
          : f.root_color === "GrayRoot"
            ? "◐G-stk"
            : "●B-stk",
        isGrayRoot: f.root_color === "GrayRoot",
        y: 0,
        target: r.target,
        kind: "FiberReg",
        fiber: f.fiber,
        reg: r.reg,
      });
    }
  }

  const rootCount = Math.max(1, rootItems.length);
  const rootTop = compactMobile ? 30 : 44;
  const rootBottom = compactMobile ? vh - 16 : vh - 32;
  const rootSpan = Math.max(1, rootBottom - rootTop);
  rootItems.forEach((item, i) => {
    item.y = rootCount === 1 ? vh / 2 : rootTop + (rootSpan * i) / (rootCount - 1);
  });

  const visibleSlots: SlotView[] = snap.slots.filter(
    (s) =>
      s.occupied ||
      s.fault_kind !== null ||
      (!compactMobile && snap.preset_id === "concurrent-sweep-alloc"),
  );
  if (visibleSlots.length === 0 && snap.slots.length > 0) {
    visibleSlots.push(snap.slots[0]);
  }

  const slotPos = new Map<number, { x: number; y: number }>();
  const slotByIdx = new Map<number, SlotView>();
  visibleSlots.forEach((s) => slotByIdx.set(s.slot, s));

  if (visibleSlots.length === 3) {
    // Triangle layout (e.g. T1 `A, B, C`): `B` sits cleanly above `A -> C` so `A.f0 -> C`
    // runs unobstructed across the baseline and `B.f0 ✕-> C` sits cleanly on the upper-right diagonal!
    if (compactMobile) {
      slotPos.set(visibleSlots[0].slot, { x: 174, y: 122 });
      slotPos.set(visibleSlots[1].slot, { x: 250, y: 48 });
      slotPos.set(visibleSlots[2].slot, { x: 326, y: 122 });
    } else {
      slotPos.set(visibleSlots[0].slot, { x: 304, y: 234 });
      slotPos.set(visibleSlots[1].slot, { x: 478, y: 98 });
      slotPos.set(visibleSlots[2].slot, { x: 646, y: 234 });
    }
  } else {
    const cols =
      visibleSlots.length <= 3
        ? visibleSlots.length
        : Math.min(3, Math.ceil(visibleSlots.length / 2));
    const rows = Math.max(1, Math.ceil(visibleSlots.length / Math.max(1, cols)));
    const xStart = compactMobile ? 174 : 305;
    const xEnd = compactMobile ? 330 : 655;
    const yStart = compactMobile ? 58 : 96;
    const yEnd = compactMobile ? 144 : 286;
    visibleSlots.forEach((s, idx) => {
      const col = idx % Math.max(1, cols);
      const row = Math.floor(idx / Math.max(1, cols));
      const x =
        cols <= 1 ? (xStart + xEnd) / 2 : xStart + ((xEnd - xStart) * col) / (cols - 1);
      const y = rows <= 1 ? vh * 0.54 : yStart + ((yEnd - yStart) * row) / (rows - 1);
      slotPos.set(s.slot, { x, y });
    });
  }

  const rootBoxX = compactMobile ? 6 : 18;
  const rootBoxW = compactMobile ? 96 : 130;
  const rootBoxH = compactMobile ? 23 : 29;
  const rootEdgeX = rootBoxX + rootBoxW;

  const edgesSvg: string[] = [];

  // 1. Root -> Heap edges
  for (const rt of rootItems) {
    if (!rt.target) continue;
    const dst = slotPos.get(rt.target.slot);
    if (!dst) continue;
    const dstSlot = slotByIdx.get(rt.target.slot);
    const dstPad = dstSlot?.fault_kind ? nodeR + (compactMobile ? 10 : 13) : nodeR + 4;
    const alert = isAlertEdge(
      snap,
      rt.kind,
      { index: rt.gIdx, fiber: rt.fiber, reg: rt.reg },
      rt.target.slot,
      rt.target.epoch,
    );
    const x1 = rootEdgeX;
    const y1 = rt.y;
    const dx = dst.x - x1;
    const dy = dst.y - y1;
    const dist = Math.hypot(dx, dy) || 1;
    const x2 = dst.x - (dx / dist) * dstPad;
    const y2 = dst.y - (dy / dist) * dstPad;
    const cx1 = (x1 + x2) / 2;
    const dash = rt.kind === "FiberReg" ? `stroke-dasharray="5 3"` : "";
    const stroke = alert ? "var(--vermilion)" : "var(--cyanotype)";
    const sw = alert ? "2.4" : "1.7";
    const marker = alert ? "url(#arrow-alert)" : "url(#arrow-std)";
    edgesSvg.push(
      `<path class="ptr-edge ${alert ? "is-alert-edge" : ""}" data-edge-kind="root" d="M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${cx1.toFixed(1)} ${y1.toFixed(1)}, ${cx1.toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}" fill="none" stroke="${stroke}" stroke-width="${sw}" ${dash} marker-end="${marker}" />`,
    );
  }

  // 2. State-derived severed heap edges (`B.f0 ✕-> C` at t=10)
  for (const sev of snap.severed_edges ?? []) {
    const src = slotPos.get(sev.src_slot);
    const dst = slotPos.get(sev.old_target.slot);
    if (!src || !dst || sev.src_slot === sev.old_target.slot) continue;
    const dstSlot = slotByIdx.get(sev.old_target.slot);
    const dstPad = dstSlot?.fault_kind ? nodeR + (compactMobile ? 10 : 13) : nodeR + 4;
    const dx = dst.x - src.x;
    const dy = dst.y - src.y;
    const dist = Math.hypot(dx, dy) || 1;
    const ux = dx / dist;
    const uy = dy / dist;
    const x1 = src.x + ux * (nodeR + 3);
    const y1 = src.y + uy * (nodeR + 3);
    const midX = (x1 + dst.x) / 2 + uy * (compactMobile ? 12 : 18);
    const midY = (y1 + dst.y) / 2 - ux * (compactMobile ? 12 : 18);
    const tdx = dst.x - midX;
    const tdy = dst.y - midY;
    const tdist = Math.hypot(tdx, tdy) || 1;
    const x2 = dst.x - (tdx / tdist) * dstPad;
    const y2 = dst.y - (tdy / tdist) * dstPad;
    const lx = 0.25 * x1 + 0.5 * midX + 0.25 * x2;
    const ly = 0.25 * y1 + 0.5 * midY + 0.25 * y2;
    const pillText = compactMobile
      ? `${sev.src_label}.f${sev.field}✕`
      : sev.lost_last_gray_path
        ? `${sev.src_label}.f${sev.field} ✕-> ${sev.old_target.label} (last Gray path)`
        : `${sev.src_label}.f${sev.field} := null`;
    const pillW = compactMobile ? 46 : Math.max(84, pillText.length * 6.3 + 12);
    edgesSvg.push(
      `<g class="severed-edge-group" data-severed="${esc(`${sev.src_label}.f${sev.field}->${sev.old_target.label}`)}">
        <path class="severed-edge" d="M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${midX.toFixed(1)} ${midY.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}" fill="none" stroke="var(--vermilion)" stroke-width="1.9" stroke-dasharray="4 3" marker-end="url(#arrow-alert)" />
        <rect x="${(lx - pillW / 2).toFixed(1)}" y="${(ly - 9).toFixed(1)}" width="${pillW.toFixed(1)}" height="17" rx="3" fill="var(--fault-plate)" stroke="var(--vermilion)" stroke-width="1.3" />
        <text x="${lx.toFixed(1)}" y="${(ly + 3).toFixed(1)}" font-size="${compactMobile ? "9.5" : "10"}" font-weight="600" text-anchor="middle">${esc(pillText)}</text>
      </g>`,
    );
  }

  // 3. Active HeapField -> Heap edges (with tangent-aligned outer clearance so arrowheads never clip into halos!)
  for (const s of visibleSlots) {
    if (!s.occupied || !s.fields || s.epoch === undefined) continue;
    const src = slotPos.get(s.slot);
    if (!src) continue;
    s.fields.forEach((target, fIdx) => {
      if (!target) return;
      const dst = slotPos.get(target.slot);
      if (!dst) return;
      const dstSlot = slotByIdx.get(target.slot);
      const dstPad = dstSlot?.fault_kind ? nodeR + (compactMobile ? 10 : 13) : nodeR + 4;
      const alert = isAlertEdge(
        snap,
        "HeapField",
        { slot: s.slot, epoch: s.epoch, field: fIdx },
        target.slot,
        target.epoch,
      );
      const stroke = alert ? "var(--vermilion)" : "var(--cyanotype)";
      const sw = alert ? "2.7" : "1.9";
      const marker = alert ? "url(#arrow-alert)" : "url(#arrow-std)";
      if (s.slot === target.slot) {
        const x = src.x;
        const y = src.y - nodeR;
        edgesSvg.push(
          `<path class="ptr-edge" data-edge="${esc(`${s.label ?? s.slot}.f${fIdx}->${target.label}`)}" d="M ${x - 10} ${y} C ${x - 24} ${y - 30}, ${x + 24} ${y - 30}, ${x + 10} ${y}" fill="none" stroke="${stroke}" stroke-width="${sw}" marker-end="${marker}" />`,
        );
      } else {
        const dx = dst.x - src.x;
        const dy = dst.y - src.y;
        const dist = Math.hypot(dx, dy) || 1;
        const ux = dx / dist;
        const uy = dy / dist;
        const curveBulge = compactMobile ? 14 : 22;
        const x1 = src.x + ux * (nodeR + 2);
        const y1 = src.y + uy * (nodeR + 2);
        const midX = (src.x + dst.x) / 2 - uy * curveBulge;
        const midY = (src.y + dst.y) / 2 + ux * curveBulge;
        const tdx = dst.x - midX;
        const tdy = dst.y - midY;
        const tdist = Math.hypot(tdx, tdy) || 1;
        const x2 = dst.x - (tdx / tdist) * dstPad;
        const y2 = dst.y - (tdy / tdist) * dstPad;
        edgesSvg.push(
          `<path class="ptr-edge ${alert ? "is-alert-edge" : ""}" data-edge="${esc(`${s.label ?? s.slot}.f${fIdx}->${target.label}`)}" data-arrow-end="${x2.toFixed(1)},${y2.toFixed(1)}" d="M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${midX.toFixed(1)} ${midY.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}" fill="none" stroke="${stroke}" stroke-width="${sw}" marker-end="${marker}" />`,
        );
        const lx = 0.25 * x1 + 0.5 * midX + 0.25 * x2;
        const ly = 0.25 * y1 + 0.5 * midY + 0.25 * y2;
        edgesSvg.push(
          `<rect x="${(lx - 13).toFixed(1)}" y="${(ly - 8).toFixed(1)}" width="26" height="15" rx="3" fill="var(--surface)" stroke="var(--rule)" stroke-width="0.9" />`,
          `<text x="${lx.toFixed(1)}" y="${(ly + 3).toFixed(1)}" font-size="${compactMobile ? "9.5" : "10"}" text-anchor="middle">.f${fIdx}</text>`,
        );
      }
    });
  }

  const rootsSvg = rootItems
    .map((rt) => {
      const dash = rt.isGrayRoot ? `stroke-dasharray="4 2"` : "";
      const borderCol = rt.isGrayRoot ? "var(--cyanotype)" : "var(--ink)";
      const textY = compactMobile ? 15.5 : 19;
      return `
        <g transform="translate(${rootBoxX}, ${(rt.y - rootBoxH / 2).toFixed(1)})">
          <rect width="${rootBoxW}" height="${rootBoxH}" rx="3" fill="var(--surface)" stroke="${borderCol}" stroke-width="1.5" ${dash} />
          <text x="6" y="${textY}" font-size="${compactMobile ? "10" : "11.5"}" font-weight="600">${esc(rt.label)}</text>
          <text x="${rootBoxW - 5}" y="${textY}" font-size="${compactMobile ? "9.5" : "9.8"}" text-anchor="end" fill="var(--muted)">${esc(rt.sub)}</text>
        </g>
      `;
    })
    .join("");

  const nodesSvg = visibleSlots
    .map((s) => {
      const pos = slotPos.get(s.slot) ?? { x: vw * 0.6, y: vh / 2 };
      const epoch = s.occupied ? (s.epoch ?? 1) : 0;
      const nodeKey = `${s.slot}:${epoch}`;
      const isSelected = selectedNodeKey === nodeKey;
      const tabIdx = isSelected ? "0" : "-1";
      const label = s.occupied ? (s.label ?? `S${s.slot}`) : `free`;

      if (!s.occupied) {
        const hasFault = s.fault_kind !== null;
        const fBadge = freeFaultBadge(s.fault_kind, s.slot, compactMobile);
        const bw = compactMobile ? 84 : 122;
        const crossR = compactMobile ? 9 : 12;
        return `
          <g class="stage-node-group ${isSelected ? "is-selected" : ""}" data-node-key="${esc(nodeKey)}" data-slot="${s.slot}" data-epoch="0" data-label="${esc(label)}" data-state="FREE" data-fault-kind="${esc(s.fault_kind ?? "")}" tabindex="${tabIdx}" role="button">
            <circle class="focus-ring" cx="${pos.x}" cy="${pos.y}" r="${nodeR + 9}" />
            ${hasFault ? `<polygon class="fault-halo" points="${sawtoothPoints(pos.x, pos.y, nodeR + 3, nodeR + 8)}" fill="none" stroke="var(--vermilion)" stroke-width="2" />` : ""}
            <circle class="node-shape" data-color="Free" cx="${pos.x}" cy="${pos.y}" r="${nodeR - 2}" fill="var(--bg)" stroke="${hasFault ? "var(--vermilion)" : "var(--rule)"}" stroke-width="${hasFault ? "2.5" : "1.4"}" stroke-dasharray="3 3" />
            ${
              hasFault
                ? `<line x1="${pos.x - crossR}" y1="${pos.y - crossR}" x2="${pos.x + crossR}" y2="${pos.y + crossR}" stroke="var(--vermilion)" stroke-width="2.4" />
                   <line x1="${pos.x + crossR}" y1="${pos.y - crossR}" x2="${pos.x - crossR}" y2="${pos.y + crossR}" stroke="var(--vermilion)" stroke-width="2.4" />
                   <rect x="${pos.x - bw / 2}" y="${pos.y + nodeR + 3}" width="${bw}" height="18" rx="3" fill="var(--fault-plate)" stroke="var(--vermilion)" stroke-width="1.8" />
                   <text x="${pos.x}" y="${pos.y + nodeR + 15}" font-size="${compactMobile ? "9.5" : "10.2"}" font-weight="600" text-anchor="middle">${esc(fBadge)}</text>`
                : `<text x="${pos.x}" y="${pos.y + 4}" font-size="${compactMobile ? "10" : "11"}" text-anchor="middle" fill="var(--muted)">s${s.slot}:free</text>`
            }
          </g>
        `;
      }

      const color = s.color ?? "White";
      const isWhite = color === "White";
      const isGray = color === "Gray";
      const isBlack = color === "Black";
      const hasFault = s.fault_kind !== null;

      const fill = isBlack
        ? "var(--ink)"
        : isGray
          ? "url(#gray-hatch)"
          : "var(--surface)";
      const stroke = hasFault
        ? "var(--vermilion)"
        : isGray
          ? "var(--cyanotype)"
          : "var(--ink)";
      const dash = isWhite ? `stroke-dasharray="5 3"` : "";
      const strokeW = hasFault ? "3.2" : isBlack ? "3.6" : isGray ? "2.6" : "1.9";
      const badgeText = compactMobile
        ? isWhite
          ? "○W"
          : isGray
            ? `◐G#${s.worklist_rank ?? 1}`
            : "●B"
        : isWhite
          ? "○ [W]"
          : isGray
            ? `◐ [G #${s.worklist_rank ?? 1}]`
            : "● [B]";

      const garbageKind = s.garbage_tag?.startsWith("FLOAT")
        ? "FLOAT"
        : s.garbage_tag?.startsWith("NEPOTISM")
          ? "NEPOTISM"
          : s.garbage_tag
            ? "UNREACHABLE"
            : "";

      const extraTag = hasFault
        ? compactMobile
          ? `▲ !${s.fault_kind === "WEAK_FATAL" ? "BREACH" : s.fault_kind === "ABA_EPOCH_MISMATCH" ? "ABA" : "STRONG"}`
          : `▲ [! ${s.fault_kind === "WEAK_FATAL" ? "WEAK LOST" : s.fault_kind === "ABA_EPOCH_MISMATCH" ? "ABA EPOCH" : "B->W BREACH"}]`
        : s.garbage_tag
          ? compactMobile
            ? garbageKind === "FLOAT"
              ? "◇FLOAT"
              : garbageKind === "NEPOTISM"
                ? "◇NEP"
                : "unreach"
            : s.garbage_tag.startsWith("FLOAT") || s.garbage_tag.startsWith("NEPOTISM")
              ? `◇ ${s.garbage_tag}`
              : s.garbage_tag
          : null;

      const nameW = compactMobile ? 34 : 48;
      const nameH = compactMobile ? 15 : 19;
      const badgeW = compactMobile ? 38 : 56;
      const badgeH = compactMobile ? 14 : 16;
      const tagW = compactMobile ? 74 : 134;

      return `
        <g class="stage-node-group ${isSelected ? "is-selected" : ""}" data-node-key="${esc(nodeKey)}" data-slot="${s.slot}" data-epoch="${epoch}" data-label="${esc(label)}" data-state="${esc(color)}" data-garbage-kind="${esc(garbageKind)}" data-fault-kind="${esc(s.fault_kind ?? "")}" tabindex="${tabIdx}" role="button">
          <circle class="focus-ring" cx="${pos.x}" cy="${pos.y}" r="${nodeR + 9}" />
          ${hasFault ? `<polygon class="fault-halo" points="${sawtoothPoints(pos.x, pos.y, nodeR + 4, nodeR + 9)}" fill="none" stroke="var(--vermilion)" stroke-width="2" />` : ""}
          <circle class="node-shape" data-color="${esc(color)}" cx="${pos.x}" cy="${pos.y}" r="${nodeR}" fill="${fill}" stroke="${stroke}" stroke-width="${strokeW}" ${dash} />
          ${isGray ? `<circle class="gray-inner-ring" cx="${pos.x}" cy="${pos.y}" r="${nodeR - 4}" fill="none" stroke="var(--cyanotype)" stroke-width="1.4" />` : ""}
          ${isBlack ? `<circle class="black-core-ring" cx="${pos.x}" cy="${pos.y}" r="${nodeR - 4.5}" fill="none" stroke="var(--ink)" stroke-width="1.6" stroke-dasharray="2 3" />` : ""}
          <rect x="${pos.x - nameW / 2}" y="${pos.y - (compactMobile ? 13 : 16)}" width="${nameW}" height="${nameH}" rx="3" fill="var(--surface)" stroke="var(--rule)" stroke-width="0.9" />
          <text x="${pos.x}" y="${pos.y - (compactMobile ? 2 : 2)}" font-size="${compactMobile ? "11" : "13.5"}" font-weight="600" text-anchor="middle">${esc(label)}</text>
          <rect x="${pos.x - badgeW / 2}" y="${pos.y + (compactMobile ? 3 : 5)}" width="${badgeW}" height="${badgeH}" rx="3" fill="var(--surface)" stroke="var(--rule)" stroke-width="0.9" />
          <text x="${pos.x}" y="${pos.y + (compactMobile ? 13 : 16)}" font-size="${compactMobile ? "9.5" : "10"}" font-weight="600" text-anchor="middle">${esc(badgeText)}</text>
          ${
            !compactMobile
              ? `<text x="${pos.x}" y="${pos.y + nodeR + 14}" font-size="10" text-anchor="middle" fill="var(--muted)">(s${s.slot}, ep${epoch})</text>`
              : ""
          }
          ${
            extraTag
              ? `<rect x="${pos.x - tagW / 2}" y="${pos.y + nodeR + (compactMobile ? 5 : 20)}" width="${tagW}" height="17" rx="3" fill="${hasFault ? "var(--fault-plate)" : "var(--surface)"}" stroke="${hasFault ? "var(--vermilion)" : "var(--rule)"}" stroke-width="${hasFault ? "1.9" : "1"}" />
                 <text x="${pos.x}" y="${pos.y + nodeR + (compactMobile ? 16.5 : 31.5)}" font-size="${compactMobile ? "9.5" : "9.8"}" font-weight="600" text-anchor="middle">${esc(extraTag)}</text>`
              : ""
          }
        </g>
      `;
    })
    .join("");

  const divX = compactMobile ? 112 : 168;
  return `
    <svg class="stage-svg" viewBox="0 0 ${vw} ${vh}" role="group" aria-label="Tri-color pointer graph at step ${snap.step_index}">
      ${svgSharedDefs()}
      <line x1="${divX}" y1="12" x2="${divX}" y2="${vh - 10}" stroke="var(--rule)" stroke-dasharray="4 4" stroke-width="1" />
      <text x="${divX / 2}" y="16" font-size="${compactMobile ? "9.5" : "10.5"}" text-anchor="middle" fill="var(--muted)">ROOTS</text>
      <text x="${(divX + vw) / 2}" y="16" font-size="${compactMobile ? "9.5" : "10.5"}" text-anchor="middle" fill="var(--muted)">${compactMobile ? "SLOT ARENA" : "MODELED SLOT ARENA (1 OP / STEP)"}</text>
      ${edgesSvg.join("\n")}
      ${rootsSvg}
      ${nodesSvg}
    </svg>
  `;
}

function renderGenerationalStripSvg(
  snap: StepSnapshot,
  selectedNodeKey: string | null,
  compactMobile: boolean,
): string {
  const gv = snap.generational_view!;

  if (compactMobile) {
    // 2-tier 374x228 mobile reflow (`1:1` CSS px mapping at 374px stage width -> >= 9.5px crisp text!)
    const vw = 374;
    const vh = 228;
    const padX = 8;
    const usableW = vw - padX * 2;
    const nNurs = Math.max(1, gv.nursery_slots);
    const nOld = Math.max(1, snap.slots.length - gv.nursery_slots);
    const gap = 3;

    const nursCellW = (usableW - gap * (nNurs - 1)) / nNurs;
    const nursHdrY = 20;
    const nursCellY = 44;
    const nursCellH = 48;

    const oldCellW = (usableW - gap * (nOld - 1)) / nOld;
    const oldHdrY = 114;
    const oldCellY = 140;
    const oldCellH = 54;

    const slotCenter = (slot: number): { x: number; yTop: number; yBottom: number } => {
      if (slot < gv.nursery_slots) {
        return {
          x: padX + slot * (nursCellW + gap) + nursCellW / 2,
          yTop: nursCellY,
          yBottom: nursCellY + nursCellH,
        };
      }
      const oldIdx = slot - gv.nursery_slots;
      return {
        x: padX + oldIdx * (oldCellW + gap) + oldCellW / 2,
        yTop: oldCellY,
        yBottom: oldCellY + oldCellH,
      };
    };

    const headersSvg: string[] = [];
    headersSvg.push(`
      <g transform="translate(${padX}, ${nursHdrY})">
        <rect width="${usableW}" height="21" fill="var(--surface)" stroke="var(--ink)" stroke-width="1.4" stroke-dasharray="4 3" />
        <text x="${(usableW / 2).toFixed(1)}" y="14.5" font-size="10" font-weight="600" text-anchor="middle">NURSERY [0..${gv.nursery_slots - 1}] · CARD BARRIER=${gv.card_barrier_enabled ? "ON" : "OFF"}</text>
      </g>
    `);

    for (const card of gv.cards) {
      const oldStart = card.start_slot - gv.nursery_slots;
      const count = card.end_slot - card.start_slot;
      const startX = padX + oldStart * (oldCellW + gap);
      const cwPx = count * oldCellW + Math.max(0, count - 1) * gap;
      const isDirty = card.state === "Dirty";
      const fill = isDirty ? "url(#dirty-card-dots)" : "var(--surface)";
      const border = card.missing_dirty
        ? "var(--vermilion)"
        : isDirty
          ? "var(--cyanotype)"
          : "var(--rule)";
      const tag = card.missing_dirty
        ? `C${card.card_index}:CLEAN [!MISS]`
        : isDirty
          ? `C${card.card_index}:DIRTY*`
          : `C${card.card_index}:CLEAN`;
      const pillW = Math.min(cwPx - 8, 124);
      headersSvg.push(`
        <g class="card-header-cell" data-card="${card.card_index}" data-card-state="${esc(card.state)}" transform="translate(${startX.toFixed(1)}, ${oldHdrY})">
          <rect class="card-header-bg" width="${cwPx.toFixed(1)}" height="23" fill="${fill}" stroke="${border}" stroke-width="${isDirty || card.missing_dirty ? "2" : "1.2"}" />
          ${isDirty ? `<rect class="card-dirty-topbar" x="0" y="0" width="${cwPx.toFixed(1)}" height="4.5" fill="var(--cyanotype)" /><g class="card-dirty-dots-group"><circle cx="7" cy="12" r="1.6" fill="var(--cyanotype)" /><circle cx="${(cwPx - 7).toFixed(1)}" cy="12" r="1.6" fill="var(--cyanotype)" /></g>` : ""}
          ${card.missing_dirty ? `<rect class="card-miss-topbar" x="0" y="0" width="${cwPx.toFixed(1)}" height="4.5" fill="var(--vermilion)" />` : ""}
          <rect x="${((cwPx - pillW) / 2).toFixed(1)}" y="4.5" width="${pillW.toFixed(1)}" height="15" rx="2" fill="var(--surface)" stroke="var(--rule)" stroke-width="0.8" />
          <text x="${(cwPx / 2).toFixed(1)}" y="15.5" font-size="9.8" font-weight="600" text-anchor="middle">${esc(tag)}</text>
        </g>
      `);
    }

    const arcsSvg: string[] = [];
    for (const s of snap.slots) {
      if (!s.occupied || !s.fields || s.epoch === undefined) continue;
      s.fields.forEach((t, fIdx) => {
        if (!t) return;
        const p1 = slotCenter(s.slot);
        const p2 = slotCenter(t.slot);
        const alert = isAlertEdge(
          snap,
          "HeapField",
          { slot: s.slot, epoch: s.epoch, field: fIdx },
          t.slot,
          t.epoch,
        );
        const stroke = alert ? "var(--vermilion)" : "var(--cyanotype)";
        const marker = alert ? "url(#arrow-alert)" : "url(#arrow-std)";
        if (s.slot >= gv.nursery_slots && t.slot < gv.nursery_slots) {
          const yStart = oldHdrY - 1;
          const yEnd = p2.yBottom + 3;
          const midY = (yStart + yEnd) / 2;
          arcsSvg.push(
            `<path class="ptr-edge ${alert ? "is-alert-edge" : ""}" d="M ${p1.x.toFixed(1)} ${yStart} C ${p1.x.toFixed(1)} ${midY.toFixed(1)}, ${p2.x.toFixed(1)} ${midY.toFixed(1)}, ${p2.x.toFixed(1)} ${yEnd}" fill="none" stroke="${stroke}" stroke-width="${alert ? "2.4" : "1.8"}" marker-end="${marker}" />`,
          );
        } else {
          const yAnchor = s.slot < gv.nursery_slots ? nursHdrY - 1 : oldHdrY - 1;
          const peak = yAnchor - 12;
          arcsSvg.push(
            `<path class="ptr-edge ${alert ? "is-alert-edge" : ""}" d="M ${p1.x.toFixed(1)} ${yAnchor} Q ${((p1.x + p2.x) / 2).toFixed(1)} ${peak} ${p2.x.toFixed(1)} ${yAnchor}" fill="none" stroke="${stroke}" stroke-width="${alert ? "2.4" : "1.8"}" marker-end="${marker}" />`,
          );
        }
      });
    }

    const cellsSvg = snap.slots
      .map((s) => {
        const isNurs = s.slot < gv.nursery_slots;
        const cw = isNurs ? nursCellW : oldCellW;
        const cyTop = isNurs ? nursCellY : oldCellY;
        const ch = isNurs ? nursCellH : oldCellH;
        const pt = slotCenter(s.slot);
        const x = pt.x - cw / 2;
        const epoch = s.occupied ? (s.epoch ?? 1) : 0;
        const nodeKey = `${s.slot}:${epoch}`;
        const isSelected = selectedNodeKey === nodeKey;
        const tabIdx = isSelected ? "0" : "-1";
        const hasFault = s.fault_kind !== null;

        if (!s.occupied) {
          const fTxt = stripFreeFaultText(s.fault_kind, hasFault);
          return `
            <g class="stage-node-group ${isSelected ? "is-selected" : ""}" data-node-key="${esc(nodeKey)}" data-slot="${s.slot}" data-epoch="0" data-label="free" data-state="FREE" data-fault-kind="${esc(s.fault_kind ?? "")}" tabindex="${tabIdx}" role="button">
              <rect class="focus-ring" x="${(x - 1.5).toFixed(1)}" y="${cyTop - 1.5}" width="${(cw + 3).toFixed(1)}" height="${ch + 3}" />
              ${hasFault ? `<polygon class="fault-halo" points="${(x - 2).toFixed(1)},${cyTop - 2} ${(x + cw + 2).toFixed(1)},${cyTop - 2} ${(x + cw + 2).toFixed(1)},${cyTop + ch + 2} ${(x - 2).toFixed(1)},${cyTop + ch + 2}" fill="none" stroke="var(--vermilion)" stroke-width="2" stroke-dasharray="3 2" />` : ""}
              <rect class="node-shape" data-color="Free" x="${x.toFixed(1)}" y="${cyTop}" width="${cw.toFixed(1)}" height="${ch}" fill="${hasFault ? "var(--fault-plate)" : "var(--bg)"}" stroke="${hasFault ? "var(--vermilion)" : "var(--rule)"}" stroke-width="${hasFault ? "2.2" : "1"}" stroke-dasharray="3 2" />
              <text x="${pt.x.toFixed(1)}" y="${cyTop + 17}" font-size="9.5" text-anchor="middle" fill="var(--muted)">[${s.slot}]</text>
              <text x="${pt.x.toFixed(1)}" y="${cyTop + 34}" font-size="9.5" font-weight="${hasFault ? "600" : "400"}" text-anchor="middle">${esc(fTxt)}</text>
            </g>
          `;
        }

        const color = s.color ?? "White";
        const fill =
          color === "Black"
            ? "var(--ink)"
            : color === "Gray"
              ? "url(#gray-hatch)"
              : "var(--surface)";
        const isNep = Boolean(s.garbage_tag?.startsWith("NEPOTISM"));
        const garbageKind = isNep
          ? "NEPOTISM"
          : s.garbage_tag?.startsWith("FLOAT")
            ? "FLOAT"
            : "";
        const badge = isNep ? "◇NEP" : color === "Black" ? "●B" : color === "Gray" ? `◐G#${s.worklist_rank ?? 1}` : "○W";
        const shortLbl = (s.label ?? `s${s.slot}`).slice(0, isNurs ? 7 : 4);

        return `
          <g class="stage-node-group ${isSelected ? "is-selected" : ""}" data-node-key="${esc(nodeKey)}" data-slot="${s.slot}" data-epoch="${epoch}" data-label="${esc(s.label ?? "")}" data-state="${esc(color)}" data-garbage-kind="${esc(garbageKind)}" data-fault-kind="${esc(s.fault_kind ?? "")}" tabindex="${tabIdx}" role="button">
            <rect class="focus-ring" x="${(x - 1.5).toFixed(1)}" y="${cyTop - 1.5}" width="${(cw + 3).toFixed(1)}" height="${ch + 3}" />
            <rect class="node-shape" data-color="${esc(color)}" x="${x.toFixed(1)}" y="${cyTop}" width="${cw.toFixed(1)}" height="${ch}" fill="${fill}" stroke="${hasFault ? "var(--vermilion)" : color === "Gray" ? "var(--cyanotype)" : "var(--ink)"}" stroke-width="${hasFault ? "2.6" : color === "Black" ? "3.2" : "1.7"}" ${color === "White" ? 'stroke-dasharray="4 2"' : ""} />
            ${color === "Gray" ? `<rect class="gray-inner-ring" x="${(x + 2.5).toFixed(1)}" y="${cyTop + 2.5}" width="${(cw - 5).toFixed(1)}" height="${ch - 5}" fill="none" stroke="var(--cyanotype)" stroke-width="1.2" />` : ""}
            ${color === "Black" ? `<rect class="black-core-ring" x="${(x + 3).toFixed(1)}" y="${cyTop + 3}" width="${(cw - 6).toFixed(1)}" height="${ch - 6}" fill="none" stroke="var(--ink)" stroke-width="1.3" stroke-dasharray="2 2" />` : ""}
            <rect x="${(pt.x - cw * 0.44).toFixed(1)}" y="${cyTop + 5}" width="${(cw * 0.88).toFixed(1)}" height="16" rx="2" fill="var(--surface)" stroke="var(--rule)" stroke-width="0.7" />
            <text x="${pt.x.toFixed(1)}" y="${cyTop + 16}" font-size="9.8" font-weight="600" text-anchor="middle">${esc(shortLbl)}</text>
            <rect x="${(pt.x - cw * 0.44).toFixed(1)}" y="${cyTop + 25}" width="${(cw * 0.88).toFixed(1)}" height="15" rx="2" fill="${isNep ? "var(--fault-plate)" : "var(--surface)"}" stroke="${isNep ? "var(--vermilion)" : "var(--rule)"}" stroke-width="0.8" />
            <text x="${pt.x.toFixed(1)}" y="${cyTop + 35.5}" font-size="9.2" font-weight="600" text-anchor="middle">${esc(badge)}</text>
          </g>
        `;
      })
      .join("");

    const regText = snap.fibers
      .flatMap((f) =>
        f.regs
          .filter((r) => r.target !== null)
          .map((r) => `M${f.fiber}.${r.name}->${r.target!.label}(s${r.target!.slot})`),
      )
      .join(" · ");

    return `
      <svg class="stage-svg" viewBox="0 0 ${vw} ${vh}" role="group" aria-label="Generational nursery and card-table address strip at step ${snap.step_index}">
        ${svgSharedDefs()}
        <text x="${vw / 2}" y="13" font-size="9.5" text-anchor="middle" fill="var(--muted)">CARD SHIFT=${gv.card_shift} (${gv.card_width} SLOTS/CARD)</text>
        ${headersSvg.join("\n")}
        ${cellsSvg}
        ${arcsSvg.join("\n")}
        <rect x="8" y="200" width="${vw - 16}" height="22" rx="3" fill="var(--surface)" stroke="var(--rule)" />
        <text x="14" y="214.5" font-size="9.5">Regs: ${esc(regText || "all null")}${gv.minor_scavenge_deferred ? " · [MINOR DEFERRED]" : ""}</text>
      </svg>
    `;
  }

  // Desktop wide contiguous address strip (`760x376`)
  const vw = 760;
  const vh = 376;
  const nSlots = snap.slots.length;
  const marginX = 24;
  const cellGap = 4;
  const cellW = Math.max(38, (vw - marginX * 2 - cellGap * (nSlots - 1)) / nSlots);
  const stripY = 178;
  const cellH = 104;

  const slotX = (slot: number): number => marginX + slot * (cellW + cellGap) + cellW / 2;

  const headersSvg: string[] = [];
  const nursW = gv.nursery_slots * cellW + (gv.nursery_slots - 1) * cellGap;
  headersSvg.push(`
    <g transform="translate(${marginX}, ${stripY - 38})">
      <rect width="${nursW.toFixed(1)}" height="28" fill="var(--surface)" stroke="var(--ink)" stroke-width="1.5" stroke-dasharray="4 3" />
      <text x="${(nursW / 2).toFixed(1)}" y="18" font-size="11" font-weight="600" text-anchor="middle">NURSERY [0..${gv.nursery_slots - 1}]</text>
    </g>
  `);

  for (const card of gv.cards) {
    const startX = marginX + card.start_slot * (cellW + cellGap);
    const count = card.end_slot - card.start_slot;
    const cwPx = count * cellW + (count - 1) * cellGap;
    const isDirty = card.state === "Dirty";
    const fill = isDirty ? "url(#dirty-card-dots)" : "var(--surface)";
    const border = card.missing_dirty
      ? "var(--vermilion)"
      : isDirty
        ? "var(--cyanotype)"
        : "var(--rule)";
    const tag = card.missing_dirty
      ? `C${card.card_index}:CLEAN [!MISS]`
      : isDirty
        ? `C${card.card_index}:DIRTY*`
        : `C${card.card_index}:CLEAN`;
    headersSvg.push(`
      <g class="card-header-cell" data-card="${card.card_index}" data-card-state="${esc(card.state)}" transform="translate(${startX.toFixed(1)}, ${stripY - 38})">
        <rect class="card-header-bg" width="${cwPx.toFixed(1)}" height="28" fill="${fill}" stroke="${border}" stroke-width="${isDirty || card.missing_dirty ? "2" : "1.2"}" />
        ${isDirty ? `<rect class="card-dirty-topbar" x="0" y="0" width="${cwPx.toFixed(1)}" height="4.5" fill="var(--cyanotype)" /><g class="card-dirty-dots-group"><circle cx="9" cy="15" r="1.8" fill="var(--cyanotype)" /><circle cx="16" cy="15" r="1.8" fill="var(--cyanotype)" /><circle cx="${(cwPx - 9).toFixed(1)}" cy="15" r="1.8" fill="var(--cyanotype)" /></g>` : ""}
        ${card.missing_dirty ? `<rect class="card-miss-topbar" x="0" y="0" width="${cwPx.toFixed(1)}" height="4.5" fill="var(--vermilion)" />` : ""}
        <rect x="${(cwPx / 2 - 58).toFixed(1)}" y="6" width="116" height="17" rx="2" fill="var(--surface)" stroke="var(--rule)" stroke-width="0.8" />
        <text x="${(cwPx / 2).toFixed(1)}" y="18" font-size="10.2" font-weight="600" text-anchor="middle">${esc(tag)}</text>
      </g>
    `);
  }

  const arcsSvg: string[] = [];
  for (const s of snap.slots) {
    if (!s.occupied || !s.fields || s.epoch === undefined) continue;
    s.fields.forEach((t, fIdx) => {
      if (!t) return;
      const x1 = slotX(s.slot);
      const x2 = slotX(t.slot);
      const alert = isAlertEdge(
        snap,
        "HeapField",
        { slot: s.slot, epoch: s.epoch, field: fIdx },
        t.slot,
        t.epoch,
      );
      const span = Math.abs(x2 - x1);
      const peakY = Math.max(32, stripY - 54 - span * 0.22);
      const stroke = alert ? "var(--vermilion)" : "var(--cyanotype)";
      arcsSvg.push(
        `<path class="ptr-edge ${alert ? "is-alert-edge" : ""}" d="M ${x1.toFixed(1)} ${stripY - 40} Q ${((x1 + x2) / 2).toFixed(1)} ${peakY.toFixed(1)} ${x2.toFixed(1)} ${stripY - 40}" fill="none" stroke="${stroke}" stroke-width="${alert ? "2.6" : "1.9"}" marker-end="${alert ? "url(#arrow-alert)" : "url(#arrow-std)"}" />`,
      );
    });
  }

  const cellsSvg = snap.slots
    .map((s) => {
      const cx = slotX(s.slot);
      const x = cx - cellW / 2;
      const epoch = s.occupied ? (s.epoch ?? 1) : 0;
      const nodeKey = `${s.slot}:${epoch}`;
      const isSelected = selectedNodeKey === nodeKey;
      const tabIdx = isSelected ? "0" : "-1";
      const hasFault = s.fault_kind !== null;

      if (!s.occupied) {
        const fTxt = stripFreeFaultText(s.fault_kind, hasFault);
        return `
          <g class="stage-node-group ${isSelected ? "is-selected" : ""}" data-node-key="${esc(nodeKey)}" data-slot="${s.slot}" data-epoch="0" data-label="free" data-state="FREE" data-fault-kind="${esc(s.fault_kind ?? "")}" tabindex="${tabIdx}" role="button">
            <rect class="focus-ring" x="${(x - 2).toFixed(1)}" y="${stripY - 2}" width="${(cellW + 4).toFixed(1)}" height="${cellH + 4}" />
            ${hasFault ? `<polygon class="fault-halo" points="${(x - 3).toFixed(1)},${stripY - 3} ${(x + cellW + 3).toFixed(1)},${stripY - 3} ${(x + cellW + 3).toFixed(1)},${stripY + cellH + 3} ${(x - 3).toFixed(1)},${stripY + cellH + 3}" fill="none" stroke="var(--vermilion)" stroke-width="2" stroke-dasharray="3 2" />` : ""}
            <rect class="node-shape" data-color="Free" x="${x.toFixed(1)}" y="${stripY}" width="${cellW.toFixed(1)}" height="${cellH}" fill="${hasFault ? "var(--fault-plate)" : "var(--bg)"}" stroke="${hasFault ? "var(--vermilion)" : "var(--rule)"}" stroke-width="${hasFault ? "2.5" : "1"}" stroke-dasharray="3 3" />
            <text x="${cx.toFixed(1)}" y="${stripY + 20}" font-size="10" text-anchor="middle" fill="var(--muted)">[${s.slot}]</text>
            <text x="${cx.toFixed(1)}" y="${stripY + 56}" font-size="10" font-weight="${hasFault ? "600" : "400"}" text-anchor="middle">${esc(fTxt)}</text>
          </g>
        `;
      }

      const color = s.color ?? "White";
      const fill =
        color === "Black"
          ? "var(--ink)"
          : color === "Gray"
            ? "url(#gray-hatch)"
            : "var(--surface)";
      const badge = color === "Black" ? "●B" : color === "Gray" ? `◐G#${s.worklist_rank ?? 1}` : "○W";
      const isNep = Boolean(s.garbage_tag?.startsWith("NEPOTISM"));
      const garbageKind = isNep
        ? "NEPOTISM"
        : s.garbage_tag?.startsWith("FLOAT")
          ? "FLOAT"
          : "";

      return `
        <g class="stage-node-group ${isSelected ? "is-selected" : ""}" data-node-key="${esc(nodeKey)}" data-slot="${s.slot}" data-epoch="${epoch}" data-label="${esc(s.label ?? "")}" data-state="${esc(color)}" data-garbage-kind="${esc(garbageKind)}" data-fault-kind="${esc(s.fault_kind ?? "")}" tabindex="${tabIdx}" role="button">
          <rect class="focus-ring" x="${(x - 2).toFixed(1)}" y="${stripY - 2}" width="${(cellW + 4).toFixed(1)}" height="${cellH + 4}" />
          <rect class="node-shape" data-color="${esc(color)}" x="${x.toFixed(1)}" y="${stripY}" width="${cellW.toFixed(1)}" height="${cellH}" fill="${fill}" stroke="${hasFault ? "var(--vermilion)" : color === "Gray" ? "var(--cyanotype)" : "var(--ink)"}" stroke-width="${hasFault ? "2.6" : color === "Black" ? "3.4" : "1.7"}" ${color === "White" ? 'stroke-dasharray="4 2"' : ""} />
          ${color === "Gray" ? `<rect class="gray-inner-ring" x="${(x + 3).toFixed(1)}" y="${stripY + 3}" width="${(cellW - 6).toFixed(1)}" height="${cellH - 6}" fill="none" stroke="var(--cyanotype)" stroke-width="1.3" />` : ""}
          ${color === "Black" ? `<rect class="black-core-ring" x="${(x + 3.5).toFixed(1)}" y="${stripY + 3.5}" width="${(cellW - 7).toFixed(1)}" height="${cellH - 7}" fill="none" stroke="var(--ink)" stroke-width="1.5" stroke-dasharray="2 3" />` : ""}
          <rect x="${(cx - cellW * 0.44).toFixed(1)}" y="${stripY + 8}" width="${(cellW * 0.88).toFixed(1)}" height="18" rx="2" fill="var(--surface)" stroke="var(--rule)" stroke-width="0.8" />
          <text x="${cx.toFixed(1)}" y="${stripY + 20}" font-size="10.2" font-weight="600" text-anchor="middle">${esc(s.label ?? "")}</text>
          <rect x="${(cx - cellW * 0.42).toFixed(1)}" y="${stripY + 34}" width="${(cellW * 0.84).toFixed(1)}" height="16" rx="2" fill="var(--surface)" stroke="var(--rule)" stroke-width="0.8" />
          <text x="${cx.toFixed(1)}" y="${stripY + 45}" font-size="9.6" font-weight="600" text-anchor="middle">${esc(badge)}</text>
          <rect x="${(cx - cellW * 0.42).toFixed(1)}" y="${stripY + 56}" width="${(cellW * 0.84).toFixed(1)}" height="16" rx="2" fill="var(--surface)" />
          <text x="${cx.toFixed(1)}" y="${stripY + 67}" font-size="9.2" text-anchor="middle" fill="var(--muted)">s${s.slot}·e${epoch}</text>
          ${
            isNep
              ? `<rect x="${(cx - 26).toFixed(1)}" y="${stripY + 78}" width="52" height="16" rx="2" fill="var(--fault-plate)" stroke="var(--vermilion)" stroke-width="1.4" />
                 <text x="${cx.toFixed(1)}" y="${stripY + 89}" font-size="9" font-weight="600" text-anchor="middle">◇NEP</text>`
              : ""
          }
        </g>
      `;
    })
    .join("");

  const regText = snap.fibers
    .flatMap((f) =>
      f.regs
        .filter((r) => r.target !== null)
        .map((r) => `M${f.fiber}.${r.name}->${r.target!.label}(s${r.target!.slot},e${r.target!.epoch})`),
    )
    .join(" · ");

  return `
    <svg class="stage-svg" viewBox="0 0 ${vw} ${vh}" role="group" aria-label="Generational nursery and card-table address strip at step ${snap.step_index}">
      ${svgSharedDefs()}
      <text x="${vw / 2}" y="22" font-size="11" text-anchor="middle" fill="var(--muted)">CONTIGUOUS ADDRESS &amp; CARD-TABLE STRIP · CARD SHIFT = ${gv.card_shift} (${gv.card_width} SLOTS / CARD) · BARRIER = ${gv.card_barrier_enabled ? "ON" : "OFF"}</text>
      ${arcsSvg.join("\n")}
      ${headersSvg.join("\n")}
      ${cellsSvg}
      <rect x="24" y="304" width="${vw - 48}" height="30" rx="3" fill="var(--surface)" stroke="var(--rule)" />
      <text x="36" y="323" font-size="11">Active Fiber Regs: ${esc(regText || "all null")} ${gv.minor_scavenge_deferred ? " · [MINOR SCAVENGE DEFERRED UNTIL MAJOR IDLE]" : ""}</text>
    </svg>
  `;
}

function renderSelectedInspectorHtml(snap: StepSnapshot, selectedNodeKey: string | null): string {
  const targetSlotNum = selectedNodeKey ? Number(selectedNodeKey.split(":")[0]) : 0;
  const slotObj =
    snap.slots.find((s) => s.slot === targetSlotNum) ?? snap.slots[0] ?? null;
  if (!slotObj) return "";

  const cardInfo = (() => {
    if (!snap.generational_view) return "";
    if (slotObj.card_index === null) return " · Nursery";
    const c = snap.generational_view.cards.find((x) => x.card_index === slotObj.card_index);
    if (!c) return ` · Card ${slotObj.card_index}`;
    return ` · Card ${c.card_index}:${c.state === "Dirty" ? "DIRTY*" : c.missing_dirty ? "CLEAN [!MISS]" : "CLEAN"}`;
  })();

  let summary = "";
  if (!slotObj.occupied) {
    const fDesc = slotObj.fault_label
      ? ` · [! ${slotObj.fault_label}]`
      : slotObj.fault_kind
        ? ` · [! ${slotObj.fault_kind}]`
        : "";
    summary = `Selected s${slotObj.slot}${cardInfo}: Free (next ep ${slotObj.next_epoch ?? 1})${fDesc}`;
  } else {
    const edges = (slotObj.fields ?? [])
      .map((f, idx) => (f ? `f${idx}->${f.label}(s${f.slot},e${f.epoch})` : null))
      .filter(Boolean)
      .join(", ");
    const rank = slotObj.worklist_rank ? ` #${slotObj.worklist_rank}` : "";
    const status = slotObj.fault_kind
      ? slotObj.fault_label
        ? ` · [! ${slotObj.fault_kind}: ${slotObj.fault_label}]`
        : ` · [! ${slotObj.fault_kind}]`
      : slotObj.garbage_tag
        ? ` · ${slotObj.garbage_tag}`
        : slotObj.live_valid
          ? " · live"
          : "";
    summary = `Selected ${slotObj.label ?? `s${slotObj.slot}`} (s${slotObj.slot}, ep ${slotObj.epoch})${cardInfo}: ${slotObj.color ?? "White"}${rank}${status} · fields: ${edges || "none"}`;
  }

  const anyEditable = snap.fibers.some((f) =>
    f.can_edit !== undefined
      ? f.can_edit
      : f.state === "Running" || (f.state === "Idle" && snap.phase === "Idle"),
  );

  return `
    <div class="node-inspector-bar mono" id="selected-node-inspector" tabindex="0" role="region" aria-label="Selected slot and card detail">
      <span class="inspector-text">${esc(summary)}</span>
      <button type="button" class="hdr-btn inspector-edit-btn" id="btn-inspector-edit" data-action="open-selected-edit" ${anyEditable ? "" : "disabled"} aria-label="Open capability-legal fiber edit menu">Edit…</button>
    </div>
  `;
}

export function renderHeroStageCardHtml(
  snap: StepSnapshot,
  selectedNodeKey: string | null,
  titlePrefix = "",
  stageId = "heap-stage",
  compactMobile = false,
): string {
  const isPrimaryStage = stageId === "heap-stage";
  const pol = snap.policy;
  const cellBadge = pol.sound
    ? "SOUND"
    : compactMobile
      ? `UNSOUND·${pol.witness ?? "?"}`
      : `UNSOUND · witness ${pol.witness ?? "?"}`;
  const svgHtml =
    snap.stage_mode === "address_strip" && snap.generational_view
      ? renderGenerationalStripSvg(snap, selectedNodeKey, compactMobile)
      : renderRankGraphSvg(snap, selectedNodeKey, compactMobile);

  const deltaHtml =
    snap.counterfactual_badges.length > 0
      ? `<div class="delta-strip" aria-label="Counterfactual barrier rescue alignment">
          <strong class="mono">Δ Counterfactual:</strong>
          ${snap.counterfactual_badges
            .map(
              (b) =>
                `<span class="delta-badge">seq #${b.alloc_seq}: ${esc(b.text)}${!compactMobile && b.first_divergence ? ` (${esc(b.first_divergence)})` : ""}</span>`,
            )
            .join("")}
        </div>`
      : "";

  const inspectorHtml = isPrimaryStage
    ? renderSelectedInspectorHtml(snap, selectedNodeKey)
    : "";

  const topbarLeft = compactMobile
    ? `<strong>${esc(titlePrefix)}${esc(pol.barrier)}</strong> · ${pol.root_scan === "AtomicAllStacksStw" ? "Atomic" : "Incr"} · r=${pol.rescan ? "1" : "0"} · ${pol.alloc_color_during_mark === "Black" ? "B" : "W"}`
    : `<strong>${esc(titlePrefix)}${esc(pol.barrier)}</strong> · ${pol.root_scan === "AtomicAllStacksStw" ? "AtomicSTW" : "IncrFiber"} · rescan=${String(pol.rescan)} · alloc=${esc(pol.alloc_color_during_mark)}`;

  return `
    <section class="hero-card" id="${esc(stageId)}" aria-label="${esc(titlePrefix || "Live heap graph stage")}">
      <div class="stage-topbar">
        <span class="mono stage-topbar-policy">${topbarLeft}</span>
        <span class="stage-topbar-right">
          <span class="mono">[${esc(cellBadge)}] · t=${snap.step_index}/${snap.total_steps}</span>
          ${
            isPrimaryStage
              ? `<button type="button" class="hdr-btn stage-table-btn" id="btn-table-mirror" data-action="open-mirror-table" aria-label="Open accessible semantic heap and card table mirror">${compactMobile ? "Table" : "Table Mirror"}</button>`
              : ""
          }
        </span>
      </div>
      <div class="stage-canvas-wrap">
        ${svgHtml}
      </div>
      ${inspectorHtml}
      ${deltaHtml}
      <div class="stage-legend">
        <div class="legend-items mono">
          <span>○ [W] White (dashed)</span>
          <span>◐ [G #q] Gray (45° hatch + 2x ring)</span>
          <span>● [B] Black (heavy ring)</span>
          <span>▲ [! SWEPT / BREACH / UAF]</span>
          ${snap.stage_mode === "address_strip" ? "<span>[::] DIRTY* Card (dot grid + bar)</span>" : ""}
        </div>
      </div>
    </section>
  `;
}
