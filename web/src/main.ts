import {
  AllocMarkColor,
  BarrierKind,
  LegalMutatorOp,
  RootScanMode,
  WasmEngine,
} from "./bridge/wasmClient";
import { renderHeroStageCardHtml } from "./render/graphSvg";
import {
  renderInvariantBarHtml,
  renderSemanticMirrorTableHtml,
} from "./render/invariantBar";
import { renderMetricsPanelHtml } from "./render/metricsPanel";
import {
  buildCapabilityLegalOps,
  renderDebuggerPaneHtml,
} from "./render/stepTape";
import {
  AppState,
  LabStore,
  PRESET_OPTIONS,
  SpeedSetting,
} from "./state/store";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function brandMarkSvg(): string {
  return `
    <svg class="brand-mark" viewBox="0 0 60 24" aria-hidden="true">
      <circle cx="10" cy="12" r="7" fill="var(--surface)" stroke="var(--ink)" stroke-width="1.6" stroke-dasharray="3 2" />
      <circle cx="30" cy="12" r="7" fill="var(--wash)" stroke="var(--cyanotype)" stroke-width="2" />
      <circle cx="50" cy="12" r="7" fill="var(--ink)" stroke="var(--ink)" stroke-width="1.6" />
    </svg>
  `;
}

function mountApp(store: LabStore): void {
  const rootEl = document.getElementById("app");
  if (!rootEl) return;

  // Persistent ARIA live regions outside replaced innerHTML so screen readers receive exact deltas without re-mount chatter!
  const shellContainer = document.createElement("div");
  const politeEl = document.createElement("div");
  politeEl.id = "aria-polite-region";
  politeEl.className = "sr-only";
  politeEl.setAttribute("aria-live", "polite");
  politeEl.setAttribute("aria-atomic", "true");

  const assertiveEl = document.createElement("div");
  assertiveEl.id = "aria-assertive-region";
  assertiveEl.className = "sr-only";
  assertiveEl.setAttribute("aria-live", "assertive");
  assertiveEl.setAttribute("aria-atomic", "true");

  const fileInput = document.createElement("input");
  fileInput.type = "file";
  fileInput.accept = "application/json,.json";
  fileInput.className = "sr-only";
  fileInput.id = "json-file-input";
  fileInput.setAttribute("aria-label", "Import deterministic JSON replay file");

  rootEl.replaceChildren(shellContainer, politeEl, assertiveEl, fileInput);

  let lastPoliteSeq = -1;
  let lastAssertiveSeq = -1;
  let lastShellKey = "";
  let cachedLegalOps: LegalMutatorOp[] = [];
  let wasModalOpen = false;
  let modalReturnTarget: { id?: string; nodeKey?: string } | null = null;

  const recordModalOpener = (el: HTMLElement | null): void => {
    if (!el) return;
    const nk = el.getAttribute("data-node-key");
    if (nk) {
      modalReturnTarget = { nodeKey: nk };
    } else if (el.id) {
      modalReturnTarget = { id: el.id };
    }
  };

  const render = (state: AppState): void => {
    document.documentElement.dataset.theme = state.theme;
    document.documentElement.dataset.still = state.stillMotion ? "1" : "0";
    if (state.grayscaleProbe) {
      document.documentElement.dataset.grayscaleProbe = "1";
    }
    if (state.fillStrip) {
      document.documentElement.dataset.fillStrip = "1";
    }

    if (state.politeSeq !== lastPoliteSeq) {
      lastPoliteSeq = state.politeSeq;
      politeEl.textContent = state.politeAnnouncement;
    }
    if (state.assertiveSeq !== lastAssertiveSeq) {
      lastAssertiveSeq = state.assertiveSeq;
      assertiveEl.textContent = state.assertiveAnnouncement;
    }

    const activeId = (document.activeElement as HTMLElement | null)?.id ?? null;
    const activeNodeKey =
      (document.activeElement as HTMLElement | null)?.getAttribute("data-node-key") ?? null;

    if (state.stoppedState) {
      lastShellKey = "";
      const stp = state.stoppedState;
      const metaLine =
        stp.lastVerifiedPreset !== null && stp.lastVerifiedStep !== null
          ? `Last verified checkpoint: preset ${stp.lastVerifiedPreset} at t=${stp.lastVerifiedStep} (digest ${stp.lastVerifiedDigestPrefix ?? "—"})`
          : "No verified prior host checkpoint is available.";
      shellContainer.innerHTML = `
        <main class="stopped-recovery-shell" data-testid="stopped-recovery-view">
          <section class="stopped-recovery-card" role="region" aria-labelledby="stopped-title">
            <div class="brand-group">
              ${brandMarkSvg()}
              <h1 id="stopped-title" class="brand-title serif-title">TriColor GC Lab · Simulator Stopped</h1>
            </div>
            <div class="stopped-alert-box" id="stopped-diagnostic" role="alert" tabindex="0" data-testid="stopped-diagnostic">
              <strong>[RuntimeFault]</strong> ${esc(stp.reason)}
            </div>
            <p class="mono stopped-meta">${esc(metaLine)}</p>
            ${
              state.statusBanner
                ? `<p class="mono stopped-notice" role="status">${esc(state.statusBanner)}</p>`
                : ""
            }
            <div class="stopped-actions">
              ${
                stp.canExportLastGood
                  ? `<button type="button" id="btn-stopped-export" data-action="stopped-export">Export Last Verified Session (JSON)</button>`
                  : ""
              }
              ${
                stp.canRestorePrimaryWithoutCompare
                  ? `<button type="button" id="btn-stopped-restore-primary" data-action="stopped-restore-primary">Restore Primary Without Comparison</button>`
                  : ""
              }
              <button type="button" id="btn-stopped-safe-reset" data-action="stopped-safe-reset">Safe Reset to Default Preset</button>
            </div>
          </section>
        </main>
      `;
      if (activeId && document.getElementById(activeId)) {
        document.getElementById(activeId)?.focus();
      } else {
        document.getElementById("stopped-diagnostic")?.focus();
      }
      return;
    }

    const snap = state.snapshot;
    const pol = snap.policy;
    const compactMobile = window.innerWidth <= 820;

    const metricsHtml = renderMetricsPanelHtml(snap);
    const heroHtml = renderHeroStageCardHtml(
      snap,
      state.selectedNodeKey,
      "",
      "heap-stage",
      compactMobile,
    );
    const compareHtml =
      state.dualCompareOpen && state.compareSnapshot
        ? renderHeroStageCardHtml(
            state.compareSnapshot,
            null,
            "Alt · ",
            "heap-stage-compare",
            compactMobile,
          )
        : "";
    const debuggerHtml = renderDebuggerPaneHtml(snap, metricsHtml);

    const modalOpenNow = Boolean(
      state.editTargetSlot || state.helpPopoverOpen || state.tableModalOpen,
    );
    const hasOverlay = Boolean(
      modalOpenNow || state.diagnosticError || state.statusBanner,
    );
    const shellKey = `${snap.preset_id}|${pol.barrier}|${pol.root_scan}|${String(pol.rescan)}|${pol.alloc_color_during_mark}|${state.theme}|${String(state.unlockAll40Cells)}|${String(state.dualCompareOpen)}|${snap.total_steps}|${state.speed}|${window.innerWidth >= 1440}|${compactMobile}`;

    if (!hasOverlay && !wasModalOpen && shellKey === lastShellKey) {
      const invEl = shellContainer.querySelector("#live-invariant-strip");
      const wsEl = shellContainer.querySelector("#main-workspace");
      const scrubInput = shellContainer.querySelector<HTMLInputElement>("#timeline-scrubber");
      const scrubLbl = shellContainer.querySelector<HTMLElement>('label[for="timeline-scrubber"]');
      if (invEl && wsEl && scrubInput) {
        invEl.outerHTML = renderInvariantBarHtml(snap);
        wsEl.innerHTML = `${heroHtml}${compareHtml}${debuggerHtml}`;
        scrubInput.max = String(snap.total_steps);
        scrubInput.value = String(snap.step_index);
        if (scrubLbl) {
          scrubLbl.textContent = `t=${snap.step_index}/${snap.total_steps}`;
        }
        const prevBtn = shellContainer.querySelector<HTMLButtonElement>("#btn-prev");
        if (prevBtn) prevBtn.disabled = snap.step_index === 0;
        const nextBtn = shellContainer.querySelector<HTMLButtonElement>("#btn-next");
        if (nextBtn) nextBtn.disabled = snap.step_index >= snap.total_steps;
        const mobM = shellContainer.querySelector<HTMLButtonElement>("#btn-mobile-m");
        if (mobM) mobM.disabled = !snap.mutator_controls[0]?.enabled;
        const mobC = shellContainer.querySelector<HTMLButtonElement>("#btn-mobile-c");
        if (mobC) mobC.disabled = !snap.collector_control.enabled;
        const playBtn = shellContainer.querySelector<HTMLButtonElement>("#btn-play");
        if (playBtn) {
          playBtn.setAttribute("aria-pressed", state.autoplay ? "true" : "false");
          playBtn.setAttribute("aria-label", state.autoplay ? "Pause playback" : "Play trace");
          playBtn.textContent = state.autoplay ? "Pause" : "Play";
        }
        shellContainer.querySelectorAll<HTMLButtonElement>("[data-scrub]").forEach((btn) => {
          btn.setAttribute(
            "aria-pressed",
            Number(btn.getAttribute("data-scrub")) === snap.step_index ? "true" : "false",
          );
        });
        if (activeNodeKey) {
          shellContainer
            .querySelector<HTMLElement>(`[data-node-key="${CSS.escape(activeNodeKey)}"]`)
            ?.focus();
        }
        return;
      }
    }
    lastShellKey = hasOverlay ? "" : shellKey;

    const presetOptsHtml = PRESET_OPTIONS.map(
      (p) =>
        `<option value="${esc(p.slug)}" ${snap.preset_id === p.slug ? "selected" : ""}>${esc(p.code)} · ${esc(p.title)}</option>`,
    ).join("");

    const cellSelectHtml = state.unlockAll40Cells
      ? `<select id="cell-40-select" aria-label="All 40 policy cells">
          ${state.cellsCatalog
            .map((c, i) => {
              const sel =
                c.barrier === pol.barrier &&
                c.root_scan === pol.root_scan &&
                c.rescan === pol.rescan &&
                c.alloc_color_during_mark === pol.alloc_color_during_mark;
              return `<option value="${i}" ${sel ? "selected" : ""}>${esc(c.barrier)} | ${c.root_scan === "AtomicAllStacksStw" ? "Atomic" : "Incr"} | r=${String(c.rescan)} | ${esc(c.alloc_color_during_mark)} (${esc(c.label)})</option>`;
            })
            .join("")}
        </select>`
      : `<select id="barrier-select" aria-label="Write barrier policy">
          ${(["None", "DijkstraInsert", "YuasaDelete", "HybridUnconditional", "Go18HybridConditional"] as BarrierKind[])
            .map(
              (b) =>
                `<option value="${b}" ${pol.barrier === b ? "selected" : ""}>Barrier: ${b}</option>`,
            )
            .join("")}
        </select>`;

    const milestoneBtns = snap.milestones
      .map(
        (m) =>
          `<button type="button" data-scrub="${m}" aria-pressed="${snap.step_index === m ? "true" : "false"}" aria-label="t${m} jump to step ${m}">t${m}</button>`,
      )
      .join("");

    const diagHtml = state.diagnosticError
      ? `<div class="diagnostic-banner" role="status" data-testid="diagnostic-banner">
          <span><strong>[${esc(state.diagnosticError.error_kind)}]</strong> ${esc(state.diagnosticError.message)}</span>
          <button type="button" data-action="dismiss-diag" aria-label="Dismiss diagnostic">Dismiss</button>
        </div>`
      : state.statusBanner
        ? `<div class="diagnostic-banner is-notice" role="status">
            <span>${esc(state.statusBanner)}</span>
            <button type="button" data-action="dismiss-diag" aria-label="Dismiss notice">OK</button>
          </div>`
        : "";

    let modalHtml = "";
    if (state.editTargetSlot) {
      const legalItems = buildCapabilityLegalOps(snap);
      cachedLegalOps = legalItems.map((x) => x.op);
      modalHtml = `
        <div class="modal-backdrop" data-action="backdrop-close">
          <div class="modal-panel" role="dialog" aria-modal="true" aria-labelledby="edit-modal-title">
            <h3 id="edit-modal-title" class="serif-title">Capability-Legal Fiber Edit (focused ${esc(state.editTargetSlot.label)} s${state.editTargetSlot.slot})</h3>
            <p class="modal-subtext">
              Arbitrary slot injection is forbidden. Select an instruction using references currently held in fiber registers or globals (forks schedule if t &lt; ${snap.total_steps}):
            </p>
            <div class="legal-op-list">
              ${
                legalItems.length > 0
                  ? legalItems
                      .map(
                        (item, idx) =>
                          `<button type="button" data-legal-op-idx="${idx}">${esc(item.label)}</button>`,
                      )
                      .join("")
                  : `<p class="mono">All fibers are Parked or Faulted at t=${snap.step_index}; step Collector or scrub earlier to fork.</p>`
              }
            </div>
            <div class="modal-actions-end">
              <button type="button" data-action="close-modal">Close</button>
            </div>
          </div>
        </div>
      `;
    } else if (state.helpPopoverOpen) {
      modalHtml = `
        <div class="modal-backdrop" data-action="backdrop-close">
          <div class="modal-panel" role="dialog" aria-modal="true" aria-labelledby="help-modal-title">
            <h3 id="help-modal-title" class="serif-title">Keyboard Controls &amp; Policy Matrix</h3>
            <div class="modal-setting-row">
              <span><strong>Single-Key Shortcuts (WCAG 2.1.4):</strong></span>
              <button type="button" id="toggle-shortcuts-btn" data-action="toggle-shortcuts" aria-pressed="${state.shortcutsEnabled ? "true" : "false"}">
                Shortcuts: ${state.shortcutsEnabled ? "On" : "Off"}
              </button>
            </div>
            <div class="modal-setting-row">
              <span><strong>Break-It / All 40 Policy Cells:</strong></span>
              <button type="button" id="toggle-40cells-btn" data-action="toggle-40cells" aria-pressed="${state.unlockAll40Cells ? "true" : "false"}">
                All 40 Cells: ${state.unlockAll40Cells ? "Unlocked" : "Curated"}
              </button>
            </div>
            <ul class="mono modal-shortcut-list">
              <li>Space: Play / Pause · [ / ]: Scrub -1 / +1 · s: Scheduled step</li>
              <li>m / Shift+M: Step M0 / M1 · c: Step Collector · b: Cycle barrier</li>
              <li>p: Append legal PollSafepoint · r: Reset preset</li>
              <li>Arrow keys inside #heap-stage: Roving node focus (Enter opens legal fiber edit)</li>
              <li>ArrowLeft/Right inside #timeline-scrubber: Scrub timeline</li>
            </ul>
            <div class="modal-actions-between">
              <button type="button" data-action="import-json">Import JSON…</button>
              <button type="button" data-action="close-modal">Close</button>
            </div>
          </div>
        </div>
      `;
    } else if (state.tableModalOpen) {
      modalHtml = `
        <div class="modal-backdrop" data-action="backdrop-close">
          <div class="modal-panel" role="dialog" aria-modal="true" aria-labelledby="mirror-modal-title">
            <h3 id="mirror-modal-title" class="serif-title">Accessible Semantic Heap &amp; Root Table Mirror</h3>
            ${renderSemanticMirrorTableHtml(snap)}
            <div class="modal-actions-end">
              <button type="button" data-action="close-modal">Close</button>
            </div>
          </div>
        </div>
      `;
    }

    shellContainer.innerHTML = `
      ${diagHtml}
      <div class="lab-shell">
        <header class="lab-header">
          <div class="brand-group">
            ${brandMarkSvg()}
            <h1 class="brand-title serif-title">TriColor GC Lab</h1>
          </div>
          <div class="header-controls">
            <select id="preset-select" aria-label="Canonical trace preset">
              ${presetOptsHtml}
            </select>
            ${cellSelectHtml}
            <button type="button" class="hdr-btn hide-mobile" id="btn-40cells" data-action="toggle-40cells" aria-pressed="${state.unlockAll40Cells ? "true" : "false"}">
              40-Cell
            </button>
            ${
              window.innerWidth >= 1440
                ? `<button type="button" class="hdr-btn hide-compact" id="btn-dual-compare" data-action="toggle-compare" aria-pressed="${state.dualCompareOpen ? "true" : "false"}">Compare</button>`
                : ""
            }
            <button type="button" class="hdr-btn hide-mobile" id="btn-share" data-action="share-trace">Share</button>
            <button type="button" class="hdr-btn" id="btn-theme" data-action="toggle-theme" aria-label="${state.theme === "light" ? "Night dark theme" : "Bone light theme"}">
              ${state.theme === "light" ? "Night" : "Bone"}
            </button>
            <button type="button" class="hdr-btn" id="btn-help" data-action="open-help" aria-label="Shortcuts and settings">?</button>
          </div>
        </header>

        ${renderInvariantBarHtml(snap)}

        <main class="lab-workspace ${state.dualCompareOpen && state.compareSnapshot ? "dual-compare" : ""}" id="main-workspace">
          ${heroHtml}
          ${compareHtml}
          ${debuggerHtml}
        </main>

        <nav class="lab-footer" aria-label="Timeline transport and step scrubber">
          <div class="transport-btns">
            <button type="button" id="btn-reset" data-action="scrub-start" title="Jump to step 0">|&lt;</button>
            <button type="button" id="btn-prev" data-action="scrub-prev" title="Previous step" ${snap.step_index === 0 ? "disabled" : ""}>&lt;</button>
            <button type="button" class="hide-desktop-dup" id="btn-mobile-m" data-action="step-m0" ${snap.mutator_controls[0]?.enabled ? "" : "disabled"} aria-label="M+1 step mutator M0">M+1</button>
            <button type="button" class="hide-desktop-dup" id="btn-mobile-c" data-action="step-c" ${snap.collector_control.enabled ? "" : "disabled"} aria-label="C+1 step collector">C+1</button>
            <button type="button" id="btn-play" data-action="toggle-play" aria-pressed="${state.autoplay ? "true" : "false"}" aria-label="${state.autoplay ? "Pause playback" : "Play trace"}">
              ${state.autoplay ? "Pause" : "Play"}
            </button>
            <button type="button" class="hide-mobile" id="btn-next" data-action="scrub-next" title="Next step" ${snap.step_index >= snap.total_steps ? "disabled" : ""}>&gt;</button>
          </div>
          <div class="scrubber-wrap">
            <label for="timeline-scrubber" class="mono hide-mobile">t=${snap.step_index}/${snap.total_steps}</label>
            <input
              id="timeline-scrubber"
              type="range"
              min="0"
              max="${snap.total_steps}"
              value="${snap.step_index}"
              aria-label="Timeline step scrubber"
            />
            <select id="speed-select" class="hdr-btn hide-mobile" aria-label="Playback speed">
              ${([0.25, 1, 4] as SpeedSetting[])
                .map(
                  (sp) =>
                    `<option value="${sp}" ${state.speed === sp ? "selected" : ""}>${sp}x</option>`,
                )
                .join("")}
            </select>
          </div>
          <div class="milestone-pills">
            ${milestoneBtns}
          </div>
        </nav>
      </div>
      ${modalHtml}
    `;

    // Manage modal initial focus, focus return on close, or roving node/control focus restoration
    if (modalOpenNow && !wasModalOpen) {
      wasModalOpen = true;
      const firstModalCtrl = shellContainer.querySelector<HTMLElement>(
        '.modal-panel button:not(:disabled), .modal-panel [href], .modal-panel input, .modal-panel select, .modal-panel [tabindex]:not([tabindex="-1"])',
      );
      firstModalCtrl?.focus();
    } else if (!modalOpenNow && wasModalOpen) {
      wasModalOpen = false;
      const ret = modalReturnTarget;
      modalReturnTarget = null;
      if (ret?.nodeKey) {
        shellContainer
          .querySelector<HTMLElement>(`#heap-stage [data-node-key="${CSS.escape(ret.nodeKey)}"]`)
          ?.focus();
      } else if (ret?.id) {
        document.getElementById(ret.id)?.focus();
      }
    } else {
      wasModalOpen = modalOpenNow;
      if (!modalOpenNow) {
        if (activeNodeKey) {
          shellContainer
            .querySelector<HTMLElement>(`[data-node-key="${CSS.escape(activeNodeKey)}"]`)
            ?.focus();
        } else if (activeId) {
          document.getElementById(activeId)?.focus();
        }
      } else if (activeId) {
        document.getElementById(activeId)?.focus();
      }
    }
  };

  store.subscribe(render);
  render(store.getState());

  window.addEventListener("resize", () => {
    render(store.getState());
  });

  // Event delegation for clicks & changes
  shellContainer.addEventListener("click", (ev) => {
    const target = (ev.target as HTMLElement | null)?.closest<HTMLElement>(
      "button, [data-node-key], [data-action]",
    );
    if (!target) return;

    const scrubAttr = target.getAttribute("data-scrub");
    if (scrubAttr !== null) {
      store.scrubTo(Number(scrubAttr), true);
      return;
    }

    const legalIdxAttr = target.getAttribute("data-legal-op-idx");
    if (legalIdxAttr !== null) {
      const op = cachedLegalOps[Number(legalIdxAttr)];
      if (op) store.applyLegalEdit(op);
      return;
    }

    const nodeKey = target.getAttribute("data-node-key");
    if (nodeKey) {
      store.selectNode(nodeKey);
      shellContainer
        .querySelector<HTMLElement>(`#heap-stage [data-node-key="${CSS.escape(nodeKey)}"]`)
        ?.focus();
      return;
    }

    const action = target.getAttribute("data-action");
    switch (action) {
      case "toggle-theme":
        store.toggleTheme();
        break;
      case "toggle-shortcuts":
        store.setShortcutsEnabled(!store.getState().shortcutsEnabled);
        break;
      case "toggle-40cells":
        store.setUnlockAll40Cells(!store.getState().unlockAll40Cells);
        break;
      case "toggle-compare":
        store.toggleDualCompare();
        break;
      case "open-help":
        recordModalOpener(target);
        store.setHelpPopoverOpen(true);
        break;
      case "open-mirror-table":
        recordModalOpener(target);
        store.setTableModalOpen(true);
        break;
      case "open-selected-edit": {
        recordModalOpener(target);
        const curState = store.getState();
        const selSlot = curState.selectedNodeKey
          ? Number(curState.selectedNodeKey.split(":")[0])
          : 0;
        const slotInfo =
          curState.snapshot.slots.find((s) => s.slot === selSlot) ??
          curState.snapshot.slots[0];
        store.openEditForNode(
          slotInfo?.slot ?? 0,
          slotInfo?.occupied ? (slotInfo.epoch ?? 1) : 0,
          slotInfo?.occupied ? (slotInfo.label ?? `s${slotInfo.slot}`) : "free",
        );
        break;
      }
      case "open-legal-edit":
        recordModalOpener(target);
        store.openEditForNode(0, 1, "Heap");
        break;
      case "close-modal":
        store.closeEditModal();
        store.setHelpPopoverOpen(false);
        store.setTableModalOpen(false);
        break;
      case "backdrop-close":
        if (ev.target === target) {
          store.closeEditModal();
          store.setHelpPopoverOpen(false);
          store.setTableModalOpen(false);
        }
        break;
      case "dismiss-diag":
        store.clearDiagnostic();
        break;
      case "step-m0":
        store.stepMutator(0);
        break;
      case "step-m1":
        store.stepMutator(1);
        break;
      case "step-c":
        store.stepCollector();
        break;
      case "scrub-start":
        store.scrubTo(0, true);
        break;
      case "scrub-prev":
        store.scrubTo(Math.max(0, store.getState().snapshot.step_index - 1), true);
        break;
      case "scrub-next":
        store.scrubTo(
          Math.min(
            store.getState().snapshot.total_steps,
            store.getState().snapshot.step_index + 1,
          ),
          true,
        );
        break;
      case "toggle-play":
        store.toggleAutoplay();
        break;
      case "share-trace":
        store.exportShareUrlOrFallbackDownload();
        break;
      case "import-json":
        fileInput.click();
        break;
      case "stopped-export":
        store.exportLastVerifiedFromStoppedState();
        break;
      case "stopped-restore-primary":
        store.restorePrimaryWithoutComparison();
        break;
      case "stopped-safe-reset":
        store.deliberateSafeReset();
        break;
    }
  });

  shellContainer.addEventListener("change", (ev) => {
    const el = ev.target as HTMLSelectElement | HTMLInputElement;
    if (el.id === "preset-select") {
      store.loadPreset(el.value);
    } else if (el.id === "barrier-select") {
      const b = el.value as BarrierKind;
      const cur = store.getState().snapshot.policy;
      if (b === "DijkstraInsert") {
        store.changePolicy({
          barrier: b,
          root_scan: "AtomicAllStacksStw",
          rescan: true,
          alloc_color_during_mark: "White",
        });
      } else if (b === "None") {
        store.changePolicy({
          barrier: "None",
          root_scan: "AtomicAllStacksStw",
          rescan: false,
          alloc_color_during_mark: "Black",
        });
      } else {
        store.changePolicy({
          barrier: b,
          root_scan: cur.root_scan,
          rescan: false,
          alloc_color_during_mark: "Black",
        });
      }
    } else if (el.id === "cell-40-select") {
      const entry = store.getState().cellsCatalog[Number(el.value)];
      if (entry) {
        store.changePolicy({
          barrier: entry.barrier,
          root_scan: entry.root_scan as RootScanMode,
          rescan: entry.rescan,
          alloc_color_during_mark: entry.alloc_color_during_mark as AllocMarkColor,
        });
      }
    } else if (el.id === "timeline-scrubber") {
      store.scrubTo(Number(el.value), true);
    } else if (el.id === "speed-select") {
      store.setSpeed(Number(el.value) as SpeedSetting);
    }
  });

  shellContainer.addEventListener("input", (ev) => {
    const el = ev.target as HTMLInputElement;
    if (el.id === "timeline-scrubber") {
      // Quiet preview during drag; polite ARIA fires on `change` release.
      store.scrubTo(Number(el.value), false);
    }
  });

  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    if (file.size > 262_144) {
      store.importReplayJsonText(" ".repeat(262_145));
      fileInput.value = "";
      return;
    }
    void store.importReplayFileAsync(() => file.text()).finally(() => {
      fileInput.value = "";
    });
  });

  window.addEventListener("hashchange", () => {
    if (window.location.hash.startsWith("#trace=")) {
      const gen = store.getEngine().getGeneration();
      const tok = store.getLastCommittedToken();
      store.importTraceHash(window.location.hash, gen, tok);
    }
  });

  // Focus-scoped Arrow keys + WCAG 2.1.4 toggleable single-character shortcuts
  window.addEventListener("keydown", (ev) => {
    const st = store.getState();
    if (st.stoppedState) {
      return;
    }
    const active = document.activeElement as HTMLElement | null;
    const inDialog = Boolean(active?.closest("[role='dialog']"));
    const inFormTag =
      active?.tagName === "INPUT" ||
      active?.tagName === "SELECT" ||
      active?.tagName === "TEXTAREA";

    const anyModalOpen = Boolean(
      st.editTargetSlot || st.helpPopoverOpen || st.tableModalOpen,
    );

    if (anyModalOpen && ev.key === "Tab") {
      const focusables = Array.from(
        shellContainer.querySelectorAll<HTMLElement>(
          '.modal-panel button:not(:disabled), .modal-panel [href], .modal-panel input, .modal-panel select, .modal-panel [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (focusables.length > 0) {
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (ev.shiftKey) {
          if (!active || !active.closest(".modal-panel") || active === first) {
            ev.preventDefault();
            last.focus();
          }
        } else if (!active || !active.closest(".modal-panel") || active === last) {
          ev.preventDefault();
          first.focus();
        }
      }
      return;
    }

    if (ev.key === "Escape" && anyModalOpen) {
      ev.preventDefault();
      store.closeEditModal();
      store.setHelpPopoverOpen(false);
      store.setTableModalOpen(false);
      return;
    }

    // Strictly focus-scoped roving node focus inside `#heap-stage`.
    if (active?.closest("#heap-stage")) {
      const nodes = Array.from(
        shellContainer.querySelectorAll<HTMLElement>("#heap-stage [data-node-key]"),
      );
      if (
        nodes.length > 0 &&
        (ev.key === "ArrowRight" ||
          ev.key === "ArrowDown" ||
          ev.key === "ArrowLeft" ||
          ev.key === "ArrowUp")
      ) {
        ev.preventDefault();
        const curIdx = Math.max(
          0,
          nodes.findIndex((n) => n.getAttribute("data-node-key") === st.selectedNodeKey),
        );
        const delta = ev.key === "ArrowRight" || ev.key === "ArrowDown" ? 1 : -1;
        const nextNode = nodes[(curIdx + delta + nodes.length) % nodes.length];
        const nk = nextNode.getAttribute("data-node-key");
        if (nk) {
          store.selectNode(nk);
          shellContainer
            .querySelector<HTMLElement>(`#heap-stage [data-node-key="${CSS.escape(nk)}"]`)
            ?.focus();
        }
        return;
      }
      if (ev.key === "Enter" && active.hasAttribute("data-node-key")) {
        ev.preventDefault();
        recordModalOpener(active);
        const slot = Number(active.getAttribute("data-slot") ?? "0");
        const epoch = Number(active.getAttribute("data-epoch") ?? "0");
        const label = active.getAttribute("data-label") ?? `s${slot}`;
        store.openEditForNode(slot, epoch, label);
        return;
      }
    }

    if (inDialog || inFormTag || !st.shortcutsEnabled || ev.ctrlKey || ev.metaKey || ev.altKey) {
      return;
    }

    switch (ev.key) {
      case " ":
        ev.preventDefault();
        store.toggleAutoplay();
        break;
      case "m":
        ev.preventDefault();
        store.stepMutator(0);
        break;
      case "M":
        ev.preventDefault();
        store.stepMutator(1);
        break;
      case "c":
        ev.preventDefault();
        store.stepCollector();
        break;
      case "s":
        ev.preventDefault();
        store.stepScheduled();
        break;
      case "[":
        ev.preventDefault();
        store.scrubTo(Math.max(0, st.snapshot.step_index - 1), true);
        break;
      case "]":
        ev.preventDefault();
        store.scrubTo(Math.min(st.snapshot.total_steps, st.snapshot.step_index + 1), true);
        break;
      case "b":
        ev.preventDefault();
        store.cycleBarrierAndResimulate();
        break;
      case "p": {
        ev.preventDefault();
        const editableFiber = st.snapshot.fibers.find((f) => f.can_edit)?.fiber ?? 0;
        store.applyLegalEdit({ op: "PollSafepoint", fiber: editableFiber });
        break;
      }
      case "r":
        ev.preventDefault();
        store.resetCurrent();
        break;
    }
  });
}

async function start(): Promise<void> {
  const rootEl = document.getElementById("app");
  try {
    const engine = await WasmEngine.initFromUrl("./tricolor_wasm.wasm");
    const store = LabStore.bootstrap(engine);
    mountApp(store);
  } catch {
    if (rootEl) {
      rootEl.innerHTML =
        '<div class="diagnostic-banner" role="alert"><strong>[WasmInitError]</strong> Unable to initialize the WebAssembly simulation engine.</div>';
    }
  }
}

void start();
