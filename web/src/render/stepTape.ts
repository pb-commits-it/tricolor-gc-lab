import { LegalMutatorOp, StepSnapshot } from "../bridge/wasmClient";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderDebuggerPaneHtml(snap: StepSnapshot, metricsHtml: string): string {
  const m0Ctrl = snap.mutator_controls[0] ?? { enabled: false, reason: "M0 inactive" };
  const m1Ctrl = snap.mutator_controls[1] ?? null;
  const cCtrl = snap.collector_control;

  const lanesHtml = snap.tape_window
    .map(
      (row) => `
      <div class="lane-row ${row.current ? "is-current" : ""}">
        <span class="mono">t=${row.step}</span>
        <span class="mono">${esc(row.actor)}</span>
        <span class="mono">${esc(row.detail)}</span>
      </div>`,
    )
    .join("");

  const ttspHtml = snap.show_ttsp_strip
    ? (() => {
        const curWait = snap.modeled_vm_cost.max_ttsp_mutator_ops;
        const pctUnpolled = Math.min(100, Math.round((20 / 24) * 100));
        const pctPolled = Math.round((4 / 24) * 100);
        const pctWarn = Math.round((16 / 24) * 100);
        return `
          <div class="ttsp-bar-box" aria-label="Time-to-safepoint comparison">
            <div class="mono"><strong>TTSP Handshake Latency:</strong> observed = ${curWait} ops · warn threshold = 16 ops</div>
            <svg viewBox="0 0 320 42" width="100%" height="42" role="img" aria-label="Unpolled loop 20 ops vs polled loop 4 ops">
              <rect x="64" y="5" width="${pctUnpolled * 2.2}" height="12" fill="var(--vermilion)" />
              <text x="2" y="14" font-size="9.5" fill="var(--ink)">Unpolled</text>
              <text x="${68 + pctUnpolled * 2.2}" y="14" font-size="9.5" fill="var(--ink)">20 ops (!)</text>
              <rect x="64" y="23" width="${pctPolled * 2.2}" height="12" fill="var(--cyanotype)" />
              <text x="2" y="32" font-size="9.5" fill="var(--ink)">Polled/4</text>
              <text x="${68 + pctPolled * 2.2}" y="32" font-size="9.5" fill="var(--ink)">4 ops (OK)</text>
              <line x1="${64 + pctWarn * 2.2}" y1="2" x2="${64 + pctWarn * 2.2}" y2="39" stroke="var(--ink)" stroke-dasharray="2 2" />
            </svg>
          </div>
        `;
      })()
    : "";

  const opHeader = snap.projection?.header ?? snap.executed_op.detail;
  const whyInline = snap.projection?.headline ?? snap.why_line;

  return `
    <aside class="debugger-card" id="step-debugger-card" aria-label="Step debugger and modeled VM cost">
      <div class="active-step-box">
        <div class="mono step-kicker-line">
          STEP t=${snap.step_index} · ${esc(snap.executed_op.actor)} · ${esc(snap.executed_op.tag)}
        </div>
        <h2 class="serif-title">${esc(opHeader)}</h2>
        <div class="mobile-why-inline">${esc(whyInline)}</div>
      </div>
      <div class="step-lanes" aria-label="Step execution tape">
        ${lanesHtml}
      </div>
      <div class="actor-step-bar">
        <div class="actor-btn-wrap">
          <button type="button" id="btn-step-m0" data-action="step-m0" ${m0Ctrl.enabled ? "" : "disabled"} title="${esc(m0Ctrl.reason)}">
            M0 +1
          </button>
          <span class="park-reason" data-testid="m0-reason">${esc(m0Ctrl.reason)}</span>
        </div>
        ${
          m1Ctrl
            ? `<div class="actor-btn-wrap">
                <button type="button" id="btn-step-m1" data-action="step-m1" ${m1Ctrl.enabled ? "" : "disabled"} title="${esc(m1Ctrl.reason)}">
                  M1 +1
                </button>
                <span class="park-reason" data-testid="m1-reason">${esc(m1Ctrl.reason)}</span>
              </div>`
            : ""
        }
        <div class="actor-btn-wrap">
          <button type="button" id="btn-step-c" data-action="step-c" ${cCtrl.enabled ? "" : "disabled"} title="${esc(cCtrl.reason)}">
            C +1
          </button>
          <span class="park-reason" data-testid="c-reason">${esc(cCtrl.reason)}</span>
        </div>
        ${
          m1Ctrl
            ? `<div class="actor-btn-wrap">
                <button type="button" data-action="open-legal-edit">Fork Legal Op…</button>
                <span class="park-reason">Capability-safe edit</span>
              </div>`
            : ""
        }
      </div>
      ${ttspHtml}
      ${metricsHtml}
    </aside>
  `;
}

export function buildCapabilityLegalOps(snap: StepSnapshot): Array<{ label: string; op: LegalMutatorOp }> {
  const out: Array<{ label: string; op: LegalMutatorOp }> = [];
  for (const f of snap.fibers) {
    const allowed =
      f.can_edit !== undefined
        ? f.can_edit
        : f.state === "Running" || (f.state === "Idle" && snap.phase === "Idle");
    if (!allowed) continue;
    const fb = f.fiber;
    out.push({
      label: `M${fb}: PollSafepoint (cooperative handshake)`,
      op: { op: "PollSafepoint", fiber: fb },
    });
    out.push({
      label: `M${fb}: ComputeStep (1 modeled CPU op)`,
      op: { op: "ComputeStep", fiber: fb },
    });
    out.push({
      label: `M${fb}: Alloc -> r0 (new capability in arena)`,
      op: { op: "Alloc", fiber: fb, dst_reg: 0, label_id: 9 },
    });
    for (const g of snap.visible_globals) {
      if (g.target) {
        out.push({
          label: `M${fb}: LoadGlobal r0 := ${g.name} (${g.target.label})`,
          op: { op: "LoadGlobal", fiber: fb, dst_reg: 0, global_idx: g.index },
        });
      }
    }
    const nonNullRegs = f.regs.filter((r) => r.target !== null);
    for (const rObj of nonNullRegs) {
      out.push({
        label: `M${fb}: LoadField r2 := ${rObj.name}.f0 (from ${rObj.target!.label})`,
        op: { op: "LoadField", fiber: fb, dst_reg: 2, obj_reg: rObj.reg, field_idx: 0 },
      });
      out.push({
        label: `M${fb}: StoreField ${rObj.name}.f0 := null (detach child)`,
        op: { op: "StoreField", fiber: fb, obj_reg: rObj.reg, field_idx: 0, val_reg: null },
      });
      for (const rVal of nonNullRegs) {
        if (rVal.reg !== rObj.reg) {
          out.push({
            label: `M${fb}: StoreField ${rObj.name}.f0 := ${rVal.name} (${rVal.target!.label})`,
            op: {
              op: "StoreField",
              fiber: fb,
              obj_reg: rObj.reg,
              field_idx: 0,
              val_reg: rVal.reg,
            },
          });
        }
      }
      out.push({
        label: `M${fb}: ClearReg ${rObj.name} := null`,
        op: { op: "ClearReg", fiber: fb, dst_reg: rObj.reg },
      });
    }
  }
  return out.slice(0, 10);
}
