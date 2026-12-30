import { StepSnapshot } from "../bridge/wasmClient";

export function renderMetricsPanelHtml(snap: StepSnapshot): string {
  const m = snap.modeled_vm_cost;
  const isGen = snap.stage_mode === "address_strip";

  const pollDensity =
    m.total_mutator_ops > 0
      ? `${m.poll_safepoint_ops} / ${m.total_mutator_ops}`
      : "0 / 0";
  const pausedShareM0 =
    m.active_steps_m0 > 0
      ? `${m.parked_steps_m0} / ${m.active_steps_m0}`
      : "0 / 0";
  const wbRatio = `${m.tricolor_barrier_shades} shades / ${m.mutator_heap_global_stores} stores (${m.tricolor_barrier_checks} checks)`;

  const cardAmp =
    m.total_old_gen_slots > 0
      ? `${m.old_slots_scanned_in_dirty_cards} / ${m.total_old_gen_slots} slots`
      : "N/A";
  const falseShareNum = Math.max(
    0,
    m.old_slots_scanned_in_dirty_cards - m.dirty_card_slots_with_young_ref,
  );
  const cardFalseShare =
    m.old_slots_scanned_in_dirty_cards > 0
      ? `(${m.old_slots_scanned_in_dirty_cards} - ${m.dirty_card_slots_with_young_ref}) / ${m.old_slots_scanned_in_dirty_cards} (${falseShareNum}/${m.old_slots_scanned_in_dirty_cards})`
      : "0 / 0";

  const floatRatio =
    m.pre_sweep_occupied_count > 0
      ? `${m.floating_garbage_count} / ${m.pre_sweep_occupied_count}`
      : `${m.floating_garbage_count} / —`;

  return `
    <div class="metrics-panel" id="modeled-metrics-panel" aria-label="Deterministic modeled VM cost counters">
      <div class="metric-tile" data-metric="stw_ops">
        <span class="m-label">STW Collector Ops / Cyc</span>
        <span class="m-val">${m.stw_collector_ops_per_cycle} ops (max window ${m.max_contiguous_stw_ops})</span>
      </div>
      <div class="metric-tile" data-metric="ttsp">
        <span class="m-label">TTSP / Fiber Pause Share</span>
        <span class="m-val">TTSP ${m.ttsp_last_fiber_mutator_ops} · M0 ${pausedShareM0}</span>
      </div>
      <div class="metric-tile" data-metric="wb_cost">
        <span class="m-label">Tri-Color Barrier / Stores</span>
        <span class="m-val">${wbRatio}</span>
      </div>
      ${
        isGen
          ? `<div class="metric-tile" data-metric="card_overhead">
              <span class="m-label">Card Scan Amp &amp; False Share</span>
              <span class="m-val">${cardAmp} · FS ${cardFalseShare}</span>
            </div>`
          : `<div class="metric-tile" data-metric="floating_poll">
              <span class="m-label">Floating F(c) · Poll Density</span>
              <span class="m-val">F=${floatRatio} · Poll ${pollDensity}</span>
            </div>`
      }
    </div>
  `;
}
