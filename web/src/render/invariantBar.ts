import { StepSnapshot } from "../bridge/wasmClient";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderInvariantBarHtml(snap: StepSnapshot): string {
  const inv = snap.invariants;

  const strongFault = inv.strong === "Breach";
  const strongVal =
    inv.strong === "NotApplicable"
      ? "N/A (Idle)"
      : inv.strong === "Ok"
        ? "OK"
        : `BREACH (${inv.strong_breach_edges.length})`;

  const weakFault = inv.weak === "Fatal";
  const weakVal =
    inv.weak === "NotApplicable"
      ? "N/A"
      : inv.weak === "Ok"
        ? strongFault
          ? "Protected"
          : "OK"
        : `FATAL (${inv.fatal_unguarded_edges.length})`;

  const isGen = snap.stage_mode === "address_strip";
  const thirdKicker = isGen ? "Cards" : "Phase";
  const thirdFault = isGen && inv.card_coverage === "Breach";
  const thirdVal = isGen
    ? inv.card_coverage === "Breach"
      ? `BREACH C${inv.missing_dirty_cards.join(",")}`
      : "Covered"
    : snap.sweep_cursor !== null
      ? `Sweep(${snap.sweep_cursor})`
      : snap.phase;

  const oracleFault = !inv.oracle_safe;
  const oracleVal = inv.oracle_safe
    ? `SAFE (${snap.slots.filter((s) => s.occupied && s.live_valid).length} live)`
    : `BAD REF (${inv.bad_reachable_refs.length})`;

  const whyText = snap.projection?.headline ?? snap.why_line;
  const whyFault = inv.has_fault || weakFault || thirdFault;

  return `
    <section class="invariant-strip" id="live-invariant-strip" aria-label="Live tri-color and safety oracle verdicts">
      <div class="inv-pill ${strongFault ? "is-fault" : ""}" data-inv="strong">
        <span class="inv-kicker">Strong</span>
        <span class="mono">${esc(strongVal)}</span>
      </div>
      <div class="inv-pill ${weakFault ? "is-fault" : ""}" data-inv="weak">
        <span class="inv-kicker">Weak</span>
        <span class="mono">${esc(weakVal)}</span>
      </div>
      <div class="inv-pill ${thirdFault ? "is-fault" : ""}" data-inv="third">
        <span class="inv-kicker">${esc(thirdKicker)}</span>
        <span class="mono">${esc(thirdVal)}</span>
      </div>
      <div class="inv-pill ${oracleFault ? "is-fault" : ""}" data-inv="oracle">
        <span class="inv-kicker">Oracle</span>
        <span class="mono">${esc(oracleVal)}</span>
      </div>
      <div class="why-banner ${whyFault ? "is-fault" : ""}" id="why-banner" title="${esc(whyText)}">
        <span>${esc(whyText)}</span>
      </div>
    </section>
  `;
}

export function renderSemanticMirrorTableHtml(snap: StepSnapshot): string {
  const rootRows = [
    ...snap.visible_globals.map(
      (g) => `
      <tr>
        <td class="mono">${esc(g.name)}</td>
        <td class="mono">${esc(g.root_color)}</td>
        <td class="mono">${g.target ? `${esc(g.target.label)} (${g.target.slot}, ep ${g.target.epoch})` : "null"}</td>
      </tr>`,
    ),
    ...snap.fibers.flatMap((f) =>
      f.regs.map(
        (r) => `
        <tr>
          <td class="mono">M${f.fiber}.${esc(r.name)} (${esc(f.state)})</td>
          <td class="mono">${esc(f.root_color)} / ${esc(f.scan_state)}</td>
          <td class="mono">${r.target ? `${esc(r.target.label)} (${r.target.slot}, ep ${r.target.epoch})` : "null"}</td>
        </tr>`,
      ),
    ),
  ].join("");

  const slotRows = snap.slots
    .map((s) => {
      if (!s.occupied) {
        const freeStatus = s.fault_label ?? s.fault_kind ?? "—";
        return `
          <tr>
            <td class="mono">Slot ${s.slot} (${esc(s.generation)})</td>
            <td class="mono">Free (next ep ${s.next_epoch ?? 1})</td>
            <td class="mono">—</td>
            <td class="mono">${esc(freeStatus)}</td>
          </tr>`;
      }
      const edges = (s.fields ?? [])
        .map((f, idx) => (f ? `f${idx}->${f.label}(${f.slot},${f.epoch})` : null))
        .filter(Boolean)
        .join(", ");
      const rank = s.worklist_rank ? ` #${s.worklist_rank}` : "";
      const occStatus = s.fault_label ?? s.garbage_tag ?? s.fault_kind ?? "live";
      return `
        <tr>
          <td class="mono">Slot ${s.slot}: ${esc(s.label ?? "?")} (ep ${s.epoch}, seq #${s.alloc_seq})</td>
          <td class="mono">${esc(s.color ?? "White")}${esc(rank)}</td>
          <td class="mono">${esc(edges || "none")}</td>
          <td class="mono">${esc(occStatus)}</td>
        </tr>`;
    })
    .join("");

  const cardSection = snap.generational_view
    ? `<h4>Generational Card Table (shift=${snap.generational_view.card_shift}, width=${snap.generational_view.card_width} slots)</h4>
       <table class="mirror-table" aria-label="Semantic card table">
         <thead><tr><th>Card</th><th>Slot Range</th><th>Card State</th><th>Coverage</th></tr></thead>
         <tbody>
           ${snap.generational_view.cards
             .map(
               (c) => `
               <tr>
                 <td class="mono">Card ${c.card_index}</td>
                 <td class="mono">[${c.start_slot}..${c.end_slot - 1}]</td>
                 <td class="mono">${esc(c.state)}${c.state === "Dirty" ? " (DIRTY*)" : ""}</td>
                 <td class="mono">${c.missing_dirty ? "MISSING DIRTY (!)" : "OK"}</td>
               </tr>`,
             )
             .join("")}
         </tbody>
       </table>`
    : "";

  const severedSection =
    snap.severed_edges && snap.severed_edges.length > 0
      ? `<p class="mono">Cleared at t=${snap.step_index}: ${snap.severed_edges
          .map(
            (se) =>
              `${esc(se.src_label)}.f${se.field} ✕-> ${esc(se.old_target.label)}(${se.old_target.slot}, ep ${se.old_target.epoch})${se.lost_last_gray_path ? " [last Gray path removed]" : ""}`,
          )
          .join("; ")}</p>`
      : "";

  const headlineText = snap.projection?.headline ?? snap.why_line;
  const faultBadgeText = snap.projection?.fault_badge ?? snap.invariants.fault_banner;
  const factsHtml =
    snap.projection && snap.projection.facts.length > 0
      ? `<ul class="mono modal-shortcut-list" aria-label="Observed step facts">${snap.projection.facts
          .map((f) => `<li><strong>[${esc(f.kind)}]</strong> ${esc(f.summary)}</li>`)
          .join("")}</ul>`
      : "";

  return `
    <div>
      <p class="mono">Step t=${snap.step_index}/${snap.total_steps} · ${esc(snap.projection?.header ?? snap.executed_op.detail)} · Phase ${esc(snap.phase)} · BLAKE3-256: ${esc(snap.state_digest_hex)}</p>
      <p class="mono" data-testid="table-projection-headline"><strong>Account:</strong> ${esc(headlineText)}${faultBadgeText ? ` · <strong>[${esc(faultBadgeText)}]</strong>` : ""}</p>
      ${factsHtml}
      ${severedSection}
      <h4>Roots</h4>
      <table class="mirror-table" aria-label="Semantic root table">
        <thead><tr><th>Root</th><th>Root State</th><th>Target</th></tr></thead>
        <tbody>${rootRows}</tbody>
      </table>
      ${cardSection}
      <h4>Arena Slots</h4>
      <table class="mirror-table" aria-label="Semantic heap slot table">
        <thead><tr><th>Slot &amp; Identity</th><th>Tri-Color</th><th>Outgoing Fields</th><th>Status / Tag</th></tr></thead>
        <tbody>${slotRows}</tbody>
      </table>
    </div>
  `;
}
