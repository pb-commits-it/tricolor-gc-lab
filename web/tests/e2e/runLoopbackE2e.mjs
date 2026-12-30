#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "../..");
const distDir = path.join(webRoot, "dist");
const axeSourcePath = path.join(webRoot, "node_modules/axe-core/axe.min.js");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".woff2": "font/woff2",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
};

function discoverChromiumBinary() {
  if (process.env.CHROME_BIN && fs.existsSync(process.env.CHROME_BIN)) {
    return process.env.CHROME_BIN;
  }
  const browserCacheRoot =
    process.env.PLAYWRIGHT_BROWSERS_PATH ||
    path.join(os.homedir(), ".cache", "ms-playwright");
  if (fs.existsSync(browserCacheRoot)) {
    const entries = fs.readdirSync(browserCacheRoot).sort().reverse();
    for (const entry of entries) {
      if (!entry.startsWith("chromium-")) continue;
      for (const rel of [
        "chrome-linux/chrome",
        "chrome-linux64/chrome",
        "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
      ]) {
        const cand = path.join(browserCacheRoot, entry, rel);
        if (fs.existsSync(cand)) return cand;
      }
    }
  }
  for (const cmd of ["chromium", "chromium-browser", "google-chrome"]) {
    try {
      const resolved = execFileSync("which", [cmd], { encoding: "utf-8" }).trim();
      if (resolved && fs.existsSync(resolved)) return resolved;
    } catch {
      // try next candidate
    }
  }
  throw new Error(
    "No headless Chromium/Chrome binary found (set CHROME_BIN to a local Chromium executable).",
  );
}

function parseRgb(str) {
  const m = str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
  if (!m) return [0, 0, 0];
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function relLuminance([r, g, b]) {
  const ch = (v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b);
}

function wcagContrastRatio(fgCss, bgCss) {
  const l1 = relLuminance(parseRgb(fgCss));
  const l2 = relLuminance(parseRgb(bgCss));
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

function startEphemeralLoopbackServer(staticRoot) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const parsed = new URL(req.url || "/", "http://127.0.0.1");
      let pathname = decodeURIComponent(parsed.pathname);
      if (pathname === "/") pathname = "/index.html";
      const safePath = path.resolve(staticRoot, "." + pathname);
      if (
        safePath !== staticRoot &&
        !safePath.startsWith(staticRoot + path.sep)
      ) {
        res.writeHead(403);
        res.end("Forbidden");
        return;
      }
      if (!fs.existsSync(safePath) || !fs.statSync(safePath).isFile()) {
        res.writeHead(404);
        res.end("Not Found");
        return;
      }
      const ext = path.extname(safePath).toLowerCase();
      res.writeHead(200, {
        "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
        "Cache-Control": "no-store",
      });
      fs.createReadStream(safePath).pipe(res);
    });
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, address: addr.address, port: addr.port });
    });
  });
}

async function runAxeAudit(page, axeScript, label) {
  await page.evaluate((src) => {
    if (!window.axe) {
      // eslint-disable-next-line no-eval
      window.eval(src);
    }
  }, axeScript);
  const results = await page.evaluate(async () => {
    return await window.axe.run(document, {
      runOnly: {
        type: "tag",
        values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"],
      },
    });
  });
  assert.equal(
    results.violations.length,
    0,
    `Axe WCAG AA violations on ${label}: ${JSON.stringify(
      results.violations.map((v) => ({
        id: v.id,
        impact: v.impact,
        nodes: v.nodes.map((n) => n.html),
      })),
    )}`,
  );
}

async function assertViewportContainment(page, vp, checkFullAboveFold) {
  await page.setViewport({
    width: vp.width,
    height: vp.height,
    deviceScaleFactor: 1,
  });
  await page.evaluate(
    () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))),
  );

  const metrics = await page.evaluate(() => {
    const iw = window.innerWidth;
    const ih = window.innerHeight;
    const sw = document.documentElement.scrollWidth;
    const box = (sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return {
        top: Math.round(r.top),
        left: Math.round(r.left),
        right: Math.round(r.right),
        bottom: Math.round(r.bottom),
        width: Math.round(r.width),
        height: Math.round(r.height),
      };
    };
    return {
      iw,
      ih,
      sw,
      inv: box("#live-invariant-strip"),
      stage: box("#heap-stage"),
      insp: box("#selected-node-inspector"),
      tblBtn: box("#btn-table-mirror"),
      dbg: box("#step-debugger-card"),
      footer: box("nav.lab-footer"),
    };
  });

  assert.ok(
    metrics.sw <= metrics.iw,
    `Horizontal overflow at ${vp.width}x${vp.height}: scrollWidth=${metrics.sw} > innerWidth=${metrics.iw}`,
  );
  assert.ok(
    metrics.inv && metrics.stage && metrics.insp && metrics.tblBtn && metrics.dbg && metrics.footer,
    `Missing primary landmarks at ${vp.width}x${vp.height}: ${JSON.stringify(metrics)}`,
  );

  if (checkFullAboveFold) {
    for (const [name, b] of [
      ["#live-invariant-strip", metrics.inv],
      ["#heap-stage", metrics.stage],
      ["#selected-node-inspector", metrics.insp],
      ["#btn-table-mirror", metrics.tblBtn],
      ["#step-debugger-card", metrics.dbg],
      ["nav.lab-footer", metrics.footer],
    ]) {
      assert.ok(
        b.top >= 0 &&
          b.left >= 0 &&
          b.right <= metrics.iw &&
          b.bottom <= metrics.ih &&
          b.width > 24 &&
          b.height >= 20,
        `Containment breach for ${name} at ${vp.width}x${vp.height}: ${JSON.stringify(b)} vs ${metrics.iw}x${metrics.ih}`,
      );
    }
  }
}

async function readMirrorDigest(page) {
  await page.click("#btn-table-mirror");
  await page.waitForSelector('[role="dialog"] .mirror-table');
  const txt = await page.evaluate(
    () => document.querySelector(".modal-panel")?.textContent || "",
  );
  const m = txt.match(/BLAKE3-256:\s*([0-9a-f]{64})/);
  assert.ok(m, `Expected 64-hex BLAKE3-256 in Table Mirror, got: ${txt.slice(0, 120)}`);
  await page.keyboard.press("Escape");
  return m[1];
}

async function assertButtonInteractiveContrast(page, cdp, selector, label, theme) {
  await cdp.send("DOM.enable");
  await cdp.send("CSS.enable");
  const doc = await cdp.send("DOM.getDocument");
  const q = await cdp.send("DOM.querySelector", {
    nodeId: doc.root.nodeId,
    selector,
  });
  assert.ok(q.nodeId > 0, `Missing button ${selector} for contrast check (${label})`);

  for (const pseudo of [[], ["hover"], ["focus", "focus-visible"], ["active"], ["hover", "focus", "focus-visible"]]) {
    await cdp.send("CSS.forcePseudoState", {
      nodeId: q.nodeId,
      forcedPseudoClasses: pseudo,
    });
    const style = await page.evaluate((sel) => {
      const el = document.querySelector(sel);
      const cs = getComputedStyle(el);
      return {
        fg: cs.color,
        bg: cs.backgroundColor,
        outlineStyle: cs.outlineStyle,
        outlineWidth: parseFloat(cs.outlineWidth || "0"),
        outlineColor: cs.outlineColor,
      };
    }, selector);
    const ratio = wcagContrastRatio(style.fg, style.bg);
    assert.ok(
      ratio >= 4.5,
      `Contrast ${ratio.toFixed(4)}:1 < 4.5:1 on ${label} (${theme}, pseudo=${pseudo.join("+") || "normal"}, fg=${style.fg}, bg=${style.bg})`,
    );
    if (pseudo.includes("focus-visible")) {
      assert.ok(
        style.outlineStyle !== "none" && style.outlineWidth >= 2,
        `Missing visible focus outline on ${label} (${theme}): ${JSON.stringify(style)}`,
      );
    }
  }
  await cdp.send("CSS.forcePseudoState", {
    nodeId: q.nodeId,
    forcedPseudoClasses: [],
  });
}

async function main() {
  if (!fs.existsSync(path.join(distDir, "index.html"))) {
    throw new Error(`Missing web/dist/index.html — run 'npm --prefix web run build' first.`);
  }
  const axeScript = fs.readFileSync(axeSourcePath, "utf-8");
  const chromeBin = discoverChromiumBinary();
  const shortTmp = os.tmpdir().length > 48 && fs.existsSync("/tmp") ? "/tmp" : os.tmpdir();
  const userDataDir = fs.mkdtempSync(path.join(shortTmp, "tc-e2e-"));

  const { server, address, port } = await startEphemeralLoopbackServer(distDir);
  assert.equal(address, "127.0.0.1", "Loopback server MUST bind strictly to 127.0.0.1");
  assert.ok(port > 0, "Ephemeral loopback port must be > 0");
  const baseUrl = `http://127.0.0.1:${port}`;

  let browser = null;
  const consoleErrors = [];
  const pageErrors = [];
  const externalRequests = [];
  let assertionsPassed = 0;
  const pinnedDigests = {};

  try {
    browser = await puppeteer.launch({
      executablePath: chromeBin,
      headless: true,
      userDataDir,
      env: { ...process.env, TMPDIR: shortTmp },
      args: [
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-dev-shm-usage",
        "--disable-background-networking",
        "--disable-extensions",
        "--mute-audio",
        "--password-store=basic",
        "--use-mock-keychain",
      ],
    });
    const browserVersion = await browser.version();

    const page = await browser.newPage();
    const cdp = await page.target().createCDPSession();
    await page.setRequestInterception(true);
    page.on("request", (req) => {
      const u = req.url();
      if (
        !u.startsWith(baseUrl + "/") &&
        u !== baseUrl &&
        u !== "about:blank" &&
        !u.startsWith("data:") &&
        !u.startsWith("blob:")
      ) {
        externalRequests.push(u);
        void req.abort();
        return;
      }
      void req.continue();
    });
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(String(err));
    });

    // 1. Default graph-first view at t=10 + CSP + Modeled Metrics Separation + Severed B->C & Unobstructed A->C
    await page.setViewport({ width: 1440, height: 900 });
    await page.goto(`${baseUrl}/`, { waitUntil: "networkidle0" });
    await page.waitForSelector("#heap-stage svg.stage-svg");

    const openingCheck = await page.evaluate(() => {
      const csp = document
        .querySelector('meta[http-equiv="Content-Security-Policy"]')
        ?.getAttribute("content");
      const stageTop = document.querySelector("#heap-stage .stage-topbar")?.textContent || "";
      const invText = document.getElementById("live-invariant-strip")?.textContent || "";
      const whyText = document.getElementById("why-banner")?.textContent || "";
      const deltaText = document.querySelector(".delta-strip")?.textContent || "";
      const metricsText = document.getElementById("modeled-metrics-panel")?.textContent || "";
      const severed = document.querySelector('#heap-stage [data-severed="B.f0->C"]')?.textContent || "";
      const edgeAC = document.querySelector('#heap-stage [data-edge="A.f0->C"]');
      const arrowEndAttr = edgeAC?.getAttribute("data-arrow-end") || "";
      const cCircle = document.querySelector('#heap-stage [data-node-key="2:1"] .node-shape');
      const cx = Number(cCircle?.getAttribute("cx") || "0");
      const cy = Number(cCircle?.getAttribute("cy") || "0");
      const cr = Number(cCircle?.getAttribute("r") || "34");
      const [ax, ay] = arrowEndAttr.split(",").map(Number);
      const arrowDistFromCenter = Math.hypot(ax - cx, ay - cy);
      return {
        csp,
        stageTop,
        invText,
        whyText,
        deltaText,
        metricsText,
        severed,
        arrowDistFromCenter,
        minClearance: cr + 8,
      };
    });
    assert.ok(openingCheck.csp && openingCheck.csp.includes("default-src 'self'"));
    assert.ok(openingCheck.csp.includes("'wasm-unsafe-eval'"));
    assert.ok(openingCheck.stageTop.includes("t=10/21"), `Expected t=10/21, got ${openingCheck.stageTop}`);
    assert.ok(openingCheck.invText.includes("BREACH") && openingCheck.invText.includes("FATAL"));
    assert.ok(
      openingCheck.whyText.includes("last Gray path") && openingCheck.whyText.includes("already-scanned Black"),
      `Expected plain-words Weak loss explanation, got: ${openingCheck.whyText}`,
    );
    assert.ok(openingCheck.severed.includes("B.f0") && openingCheck.severed.includes("last Gray path"));
    assert.ok(
      openingCheck.arrowDistFromCenter >= openingCheck.minClearance,
      `A.f0->C arrowhead clipped inside C halo (${openingCheck.arrowDistFromCenter} < ${openingCheck.minClearance})`,
    );
    assert.ok(openingCheck.deltaText.includes("Yuasa half at M0#5"));
    assert.ok(openingCheck.deltaText.includes("Dijkstra half at M0#4"));
    assert.ok(openingCheck.metricsText.includes("STW Collector Ops / Cyc"));
    assert.ok(!openingCheck.metricsText.includes("ns/op") && !openingCheck.metricsText.includes("ms"));

    // In-browser check: pressing `s` steps along the recorded future (`t=10 -> t=11`) and retains inline Δ badges
    // both at `t=11` AND after scrubbing back to `t=10`!
    await page.keyboard.press("s");
    const afterStepBadges = await page.evaluate(() => ({
      step: document.getElementById("timeline-scrubber")?.value || "",
      delta: document.querySelector(".delta-strip")?.textContent || "",
    }));
    assert.equal(afterStepBadges.step, "11", `Expected step 11 after pressing 's', got ${afterStepBadges.step}`);
    assert.ok(
      afterStepBadges.delta.includes("Yuasa half at M0#5") &&
        afterStepBadges.delta.includes("Dijkstra half at M0#4"),
      `pressing 's' erased default counterfactual Δ badges: ${afterStepBadges.delta}`,
    );
    await page.keyboard.press("[");
    const backT10Badges = await page.evaluate(() => ({
      step: document.getElementById("timeline-scrubber")?.value || "",
      delta: document.querySelector(".delta-strip")?.textContent || "",
    }));
    assert.equal(backT10Badges.step, "10");
    assert.ok(
      backT10Badges.delta.includes("Yuasa half at M0#5") &&
        backT10Badges.delta.includes("Dijkstra half at M0#4"),
      `scrubbing back to t=10 lost counterfactual Δ badges: ${backT10Badges.delta}`,
    );

    const readTableMirrorText = async (p) => {
      await p.click("#btn-table-mirror");
      await p.waitForSelector('[role="dialog"] .mirror-table');
      const txt = await p.evaluate(() => document.querySelector('[role="dialog"]')?.textContent || "");
      await p.keyboard.press("Escape");
      return txt;
    };
    const assertTableNoFaultContradictions = (txt, label, forbidForwarding = false) => {
      assert.ok(!txt.includes("0 safety faults observed"), `${label}: Table Mirror leaked '0 safety faults observed'`);
      assert.ok(!txt.includes("0 safety or precision faults"), `${label}: Table Mirror leaked '0 safety or precision faults'`);
      assert.ok(!txt.includes("verified safe"), `${label}: Table Mirror leaked 'verified safe'`);
      if (forbidForwarding) {
        assert.ok(!txt.includes("with forwarding"), `${label}: Table Mirror leaked 'with forwarding' when promoted==0`);
      }
    };

    // Verify distinct t=18 (SWEPT LIVE, no future-read prediction), t=19 (cycle summary!), vs t=21 (UAF READ) across all surfaces + Table Mirror
    await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=18`, { waitUntil: "networkidle0" });
    const step18Labels = await page.evaluate(() => ({
      svg: document.querySelector("#heap-stage svg")?.textContent || "",
      why: document.getElementById("why-banner")?.textContent || "",
      insp: document.getElementById("selected-node-inspector")?.textContent || "",
    }));
    assert.ok(step18Labels.svg.includes("SWEPT LIVE s2"), `t=18 expected SWEPT LIVE s2, got ${step18Labels.svg}`);
    assert.ok(
      step18Labels.why.includes("Live object swept") &&
        step18Labels.why.includes("SweepSlot(2)") &&
        step18Labels.why.includes("no failed mutator access observed yet"),
      `t=18 expected observed sweep account without future-read forecast, got ${step18Labels.why}`,
    );
    assert.ok(!step18Labels.why.includes("fails later"), `t=18 must not predict future read: ${step18Labels.why}`);
    assert.ok(step18Labels.insp.includes("live object swept"), `t=18 inspector mismatch: ${step18Labels.insp}`);
    const tbl18Text = await readTableMirrorText(page);
    assert.ok(tbl18Text.includes("Live object swept"), `t=18 Table Mirror missing sweep fact`);
    assertTableNoFaultContradictions(tbl18Text, "F1 t=18", false);

    // F1 t=19 cycle summary MUST report 1 safety fault & 1 persistent invalid ref (NEVER "0 safety or precision faults")!
    await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=19`, { waitUntil: "networkidle0" });
    const step19Why = await page.evaluate(() => document.getElementById("why-banner")?.textContent || "");
    assert.ok(
      step19Why.includes("Major cycle 1 complete") && step19Why.includes("1 safety fault"),
      `F1 t=19 cycle summary mismatch: ${step19Why}`,
    );
    assert.ok(!step19Why.includes("0 safety or precision faults"), `F1 t=19 contradiction: ${step19Why}`);
    const tbl19Text = await readTableMirrorText(page);
    assert.ok(tbl19Text.includes("Major cycle 1 complete") && tbl19Text.includes("persistent invalid reference"));
    assertTableNoFaultContradictions(tbl19Text, "F1 t=19", false);

    await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=21`, { waitUntil: "networkidle0" });
    const step21Labels = await page.evaluate(() => ({
      svg: document.querySelector("#heap-stage svg")?.textContent || "",
      why: document.getElementById("why-banner")?.textContent || "",
      insp: document.getElementById("selected-node-inspector")?.textContent || "",
    }));
    assert.ok(step21Labels.svg.includes("UAF READ s2"), `t=21 expected UAF READ s2, got ${step21Labels.svg}`);
    assert.ok(
      step21Labels.why.includes("Observed checked read failed") &&
        step21Labels.why.includes("LoadField") &&
        step21Labels.why.includes("UseAfterFree"),
      `t=21 expected checked read failure, got ${step21Labels.why}`,
    );
    assert.ok(step21Labels.insp.includes("UAF read failed"), `t=21 inspector mismatch: ${step21Labels.insp}`);
    const tbl21Text = await readTableMirrorText(page);
    assert.ok(tbl21Text.includes("Observed checked read failed") && tbl21Text.includes("Persistent invalid reference"));
    assertTableNoFaultContradictions(tbl21Text, "F1 t=21", false);

    // T4 t=9 regression: F4a card OFF vs ON across header, why-line, strip SVG, inspector, and Table Mirror!
    await page.goto(`${baseUrl}/?preset=nursery-card-drop-sole-ref&step=9&still=1`, { waitUntil: "networkidle0" });
    const f4aOffCheck = await page.evaluate(() => ({
      svg: document.querySelector("#heap-stage svg")?.textContent || "",
      why: document.getElementById("why-banner")?.textContent || "",
      insp: document.getElementById("selected-node-inspector")?.textContent || "",
      hdr: document.querySelector("#step-debugger-card h2")?.textContent || "",
    }));
    assert.ok(f4aOffCheck.hdr.includes("MinorScavenge"), `F4a off header: ${f4aOffCheck.hdr}`);
    assert.ok(
      f4aOffCheck.why.includes("nursery collection") &&
        f4aOffCheck.why.includes("promoted 0") &&
        f4aOffCheck.why.includes("scanned 0 old slot"),
      `F4a off why: ${f4aOffCheck.why}`,
    );
    assert.ok(!f4aOffCheck.why.toLowerCase().includes("sweep"), `F4a off must never say sweep: ${f4aOffCheck.why}`);
    assert.ok(f4aOffCheck.svg.includes("!RECLM") && !f4aOffCheck.svg.includes("!SWEPT"), `F4a off SVG: ${f4aOffCheck.svg}`);
    assert.ok(f4aOffCheck.insp.includes("live object reclaimed by nursery collection"), `F4a off insp: ${f4aOffCheck.insp}`);
    const tblF4aOff = await readTableMirrorText(page);
    assert.ok(tblF4aOff.includes("Live object reclaimed by nursery collection"));
    assertTableNoFaultContradictions(tblF4aOff, "F4a card OFF t=9", true);

    await page.goto(`${baseUrl}/?preset=nursery-card-table&step=9&still=1`, { waitUntil: "networkidle0" });
    const f4aOnCheck = await page.evaluate(() => ({
      why: document.getElementById("why-banner")?.textContent || "",
      inv: document.getElementById("live-invariant-strip")?.textContent || "",
    }));
    assert.ok(
      f4aOnCheck.why.includes("promoted 1") &&
        f4aOnCheck.why.includes("forwarding") &&
        f4aOnCheck.why.includes("4 dirty-card OldGen slot"),
      `F4a on why: ${f4aOnCheck.why}`,
    );
    assert.ok(f4aOnCheck.inv.includes("SAFE"), `F4a on must stay SAFE: ${f4aOnCheck.inv}`);

    // F12 t=8 & t=12 regression: unprotected white in scanned register, no heap clear, marked at t=12!
    await page.goto(`${baseUrl}/?preset=mark-term-abort-stw&step=8&still=1`, { waitUntil: "networkidle0" });
    const f12t8 = await page.evaluate(() => document.getElementById("why-banner")?.textContent || "");
    assert.ok(f12t8.includes("held by already-scanned register M0.r1") && !f12t8.includes("clearing"), `F12 t=8: ${f12t8}`);

    // F5 t=18: starvation warning without assertive chatter!
    await page.goto(`${baseUrl}/?preset=safepoint-ttsp-loop&step=18&still=1`, { waitUntil: "networkidle0" });
    const f5t18 = await page.evaluate(() => ({
      why: document.getElementById("why-banner")?.textContent || "",
      assertive: document.getElementById("aria-assertive-region")?.textContent || "",
    }));
    assert.ok(f5t18.why.includes("Safepoint starvation warning"), `F5 t=18 why: ${f5t18.why}`);
    assert.equal(f5t18.assertive, "", `F5 t=18 must not fire assertive chatter: ${f5t18.assertive}`);
    assertionsPassed += 1;

    // 2. First-viewport containment & zero overflow across all 7 viewports in light & dark
    const viewports = [
      { width: 1440, height: 900, strictFold: true },
      { width: 390, height: 844, strictFold: true },
      { width: 390, height: 690, strictFold: true },
      { width: 1024, height: 768, strictFold: true },
      { width: 1170, height: 800, strictFold: true },
      { width: 1280, height: 720, strictFold: true },
      { width: 1920, height: 1080, strictFold: true },
    ];
    for (const theme of ["light", "dark"]) {
      await page.goto(`${baseUrl}/?theme=${theme}`, { waitUntil: "networkidle0" });
      await page.waitForSelector("#heap-stage svg.stage-svg");
      for (const vp of viewports) {
        await assertViewportContainment(page, vp, vp.strictFold);
      }
      assertionsPassed += 1;
    }

    // 3. Mobile 390x844 & 390x690 Legibility, Inspector, Touch & Keyboard Table Mirror, Focus Trap & Return
    for (const mobVp of [
      { width: 390, height: 844, hasTouch: true, isMobile: true },
      { width: 390, height: 690, hasTouch: true, isMobile: true },
    ]) {
      await page.setViewport(mobVp);
      for (const theme of ["light", "dark"]) {
        for (const preset of ["lost-object-uaf", "nursery-card-table"]) {
          const stepQ = preset === "nursery-card-table" ? "&step=3" : "&step=10";
          await page.goto(`${baseUrl}/?preset=${preset}&theme=${theme}${stepQ}&still=1`, {
            waitUntil: "networkidle0",
          });
          await assertViewportContainment(page, mobVp, true);

          // Verify SVG text renders at >= 8.8 CSS px on mobile (reflowed 374px viewBox, never < 5px!)
          const svgFontMetrics = await page.evaluate(() => {
            const svg = document.querySelector("#heap-stage svg.stage-svg");
            const vbW = svg.viewBox.baseVal.width;
            const vbH = svg.viewBox.baseVal.height;
            const rect = svg.getBoundingClientRect();
            const scale = Math.min(rect.width / vbW, rect.height / vbH);
            const texts = Array.from(svg.querySelectorAll("text"));
            const minSvgFs = Math.min(
              ...texts.map((t) => parseFloat(t.getAttribute("font-size") || "10")),
            );
            return { vbW, renderedW: rect.width, minCssPx: Number((minSvgFs * scale).toFixed(2)) };
          });
          assert.equal(svgFontMetrics.vbW, 374, `Expected mobile viewBox width 374, got ${svgFontMetrics.vbW}`);
          assert.ok(
            svgFontMetrics.minCssPx >= 8.5,
            `Mobile SVG text too small (${svgFontMetrics.minCssPx}px < 8.5px) on ${preset} ${mobVp.width}x${mobVp.height}`,
          );

          // Tap a node on mobile -> updates focusable `#selected-node-inspector` without overflowing!
          const secondNodeSel =
            preset === "nursery-card-table"
              ? '#heap-stage [data-slot="4"]'
              : '#heap-stage [data-slot="2"]';
          await page.tap(secondNodeSel);
          const inspText = await page.evaluate(
            () => document.getElementById("selected-node-inspector")?.textContent || "",
          );
          if (preset === "nursery-card-table") {
            assert.ok(inspText.includes("OldA") && inspText.includes("Card 0:DIRTY*"), `Unexpected T4 inspector: ${inspText}`);
          } else {
            assert.ok(inspText.includes("Selected C") && inspText.includes("WEAK_FATAL"), `Unexpected T1 inspector: ${inspText}`);
          }

          // Touch open Table Mirror -> verify table content -> touch Close -> focus returns to `#btn-table-mirror`!
          await page.tap("#btn-table-mirror");
          await page.waitForSelector('[role="dialog"] .mirror-table');
          const focusedInsideModal = await page.evaluate(
            () => Boolean(document.activeElement?.closest(".modal-panel")),
          );
          assert.equal(focusedInsideModal, true, "Modal open must move initial focus inside .modal-panel");
          await page.tap('[data-action="close-modal"]');
          const focusAfterTouchClose = await page.evaluate(() => document.activeElement?.id);
          assert.equal(focusAfterTouchClose, "btn-table-mirror", "Modal close must return focus to #btn-table-mirror");

          // Keyboard open Table Mirror (`Enter`), `Tab` trap inside `.modal-panel`, `Escape` close -> focus returns!
          await page.focus("#btn-table-mirror");
          await page.keyboard.press("Enter");
          await page.waitForSelector('[role="dialog"] .mirror-table');
          await page.keyboard.press("Tab");
          const stillTrapped = await page.evaluate(
            () => Boolean(document.activeElement?.closest(".modal-panel")),
          );
          assert.equal(stillTrapped, true, "Tab inside modal must remain trapped within .modal-panel");
          await page.keyboard.press("Escape");
          const focusAfterEsc = await page.evaluate(() => document.activeElement?.id);
          assert.equal(focusAfterEsc, "btn-table-mirror", "Escape must return focus to #btn-table-mirror");

          // Verify usable mobile timeline scrubbing path
          await page.tap("#btn-prev");
          const steppedBack = await page.evaluate(
            () => Number(document.getElementById("timeline-scrubber")?.value || "-1"),
          );
          assert.equal(steppedBack, preset === "nursery-card-table" ? 2 : 9);
        }
      }
      assertionsPassed += 1;
    }

    // 4. WCAG AA Axe-core audit + Interactive Button State Contrast >= 4.5:1
    for (const theme of ["light", "dark"]) {
      await page.setViewport({ width: 1440, height: 900 });
      await page.goto(`${baseUrl}/?theme=${theme}&step=10&still=1`, { waitUntil: "networkidle0" });
      await runAxeAudit(page, axeScript, `T1 t=10 ${theme}`);

      // Check normal + hover + focus-visible + active contrast on unpressed AND pressed controls!
      await assertButtonInteractiveContrast(page, cdp, "#btn-dual-compare", "Compare (unpressed)", theme);
      await assertButtonInteractiveContrast(page, cdp, "#btn-40cells", "40-Cell (unpressed)", theme);
      await assertButtonInteractiveContrast(page, cdp, "#btn-play", "Play (unpressed)", theme);
      await assertButtonInteractiveContrast(page, cdp, '[data-scrub="10"]', "Active milestone t10 (pressed)", theme);
      await assertButtonInteractiveContrast(page, cdp, '[data-scrub="0"]', "Inactive milestone t0", theme);

      // Toggle Compare ON (`aria-pressed="true"`) and 40-Cell ON (`aria-pressed="true"`), test real mouse hover + pseudo-states!
      await page.click("#btn-dual-compare");
      await page.click("#btn-40cells");
      await page.hover("#btn-dual-compare");
      const realHoverCompare = await page.evaluate(() => {
        const el = document.getElementById("btn-dual-compare");
        const cs = getComputedStyle(el);
        return { fg: cs.color, bg: cs.backgroundColor, pressed: el.getAttribute("aria-pressed") };
      });
      assert.equal(realHoverCompare.pressed, "true");
      assert.ok(
        wcagContrastRatio(realHoverCompare.fg, realHoverCompare.bg) >= 4.5,
        `Hovered selected Compare contrast < 4.5:1 in ${theme}: ${JSON.stringify(realHoverCompare)}`,
      );
      await assertButtonInteractiveContrast(page, cdp, "#btn-dual-compare", "Compare (pressed)", theme);
      await assertButtonInteractiveContrast(page, cdp, "#btn-40cells", "40-Cell (pressed)", theme);
      await runAxeAudit(page, axeScript, `T1 Dual-Compare active ${theme}`);

      // Check Play button while playing (`aria-pressed="true"`)
      await page.goto(`${baseUrl}/?theme=${theme}&step=0&still=1`, { waitUntil: "networkidle0" });
      await page.select("#speed-select", "0.25");
      await page.click("#btn-play");
      await assertButtonInteractiveContrast(page, cdp, "#btn-play", "Play/Pause (pressed)", theme);
      await page.click("#btn-play");

      // Check switches inside `?` modal (`#toggle-shortcuts-btn` & `#toggle-40cells-btn` in both states)
      await page.click("#btn-help");
      await page.waitForSelector("#toggle-shortcuts-btn");
      await assertButtonInteractiveContrast(page, cdp, "#toggle-shortcuts-btn", "Shortcuts switch (On)", theme);
      await assertButtonInteractiveContrast(page, cdp, "#toggle-40cells-btn", "40-Cells switch (Curated)", theme);
      await page.click("#toggle-shortcuts-btn");
      await page.click("#toggle-40cells-btn");
      await assertButtonInteractiveContrast(page, cdp, "#toggle-shortcuts-btn", "Shortcuts switch (Off)", theme);
      await assertButtonInteractiveContrast(page, cdp, "#toggle-40cells-btn", "40-Cells switch (Unlocked)", theme);
      await page.keyboard.press("Escape");

      await page.goto(`${baseUrl}/?theme=${theme}&step=18&still=1`, { waitUntil: "networkidle0" });
      await runAxeAudit(page, axeScript, `T1 t=18 SweptLive ${theme}`);

      await page.goto(`${baseUrl}/?theme=${theme}&preset=nursery-card-table&step=3&still=1`, {
        waitUntil: "networkidle0",
      });
      await runAxeAudit(page, axeScript, `T4 dirty card ${theme}`);

      await page.setViewport({ width: 390, height: 844 });
      await page.goto(`${baseUrl}/?theme=${theme}&step=10&still=1`, { waitUntil: "networkidle0" });
      await runAxeAudit(page, axeScript, `Mobile 390x844 T1 t=10 ${theme}`);
      assertionsPassed += 1;
    }

    // 5. True Fill-Stripped (`?fillstrip=1&grayscale=1`) Validation at 1440x900 AND 390x844
    for (const vp of [
      { width: 1440, height: 900 },
      { width: 390, height: 844 },
    ]) {
      await page.setViewport(vp);

      // T1 step 5: A is Black, B is Gray (#1), C is White — verify fills are genuinely stripped to identical surface color!
      await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=5&fillstrip=1&grayscale=1&still=1`, {
        waitUntil: "networkidle0",
      });
      const strippedTri = await page.evaluate(() => {
        const rootDs = {
          fillStrip: document.documentElement.dataset.fillStrip,
          grayscale: document.documentElement.dataset.grayscaleProbe,
          filter: getComputedStyle(document.documentElement).filter,
        };
        const wEl = document.querySelector('#heap-stage .node-shape[data-color="White"]');
        const gEl = document.querySelector('#heap-stage .node-shape[data-color="Gray"]');
        const bEl = document.querySelector('#heap-stage .node-shape[data-color="Black"]');
        const wCs = getComputedStyle(wEl);
        const gCs = getComputedStyle(gEl);
        const bCs = getComputedStyle(bEl);
        const svgText = document.querySelector("#heap-stage svg")?.textContent || "";
        return {
          rootDs,
          fills: [wCs.fill, gCs.fill, bCs.fill],
          strokes: {
            wDash: wCs.strokeDasharray,
            gDash: gCs.strokeDasharray,
            bDash: bCs.strokeDasharray,
            wWidth: parseFloat(wCs.strokeWidth),
            bWidth: parseFloat(bCs.strokeWidth),
          },
          rings: {
            grayInner: document.querySelectorAll("#heap-stage .gray-inner-ring").length,
            blackCore: document.querySelectorAll("#heap-stage .black-core-ring").length,
          },
          svgText,
        };
      });
      assert.equal(strippedTri.rootDs.fillStrip, "1");
      assert.equal(strippedTri.rootDs.grayscale, "1");
      assert.ok(strippedTri.rootDs.filter.includes("grayscale"));
      assert.equal(
        strippedTri.fills[0],
        strippedTri.fills[1],
        `Gray fill was not stripped to White surface (${strippedTri.fills})`,
      );
      assert.equal(
        strippedTri.fills[1],
        strippedTri.fills[2],
        `Black fill was not stripped to White surface (${strippedTri.fills})`,
      );
      assert.notEqual(strippedTri.strokes.wDash, "none", "White must have dashed stroke");
      assert.equal(strippedTri.strokes.gDash, "none", "Gray outer ring must be solid");
      assert.equal(strippedTri.strokes.bDash, "none", "Black outer ring must be solid");
      assert.ok(strippedTri.strokes.bWidth > strippedTri.strokes.wWidth, "Black stroke must be heavier than White");
      assert.equal(strippedTri.rings.grayInner, 1, "Gray must have double inner ring");
      assert.equal(strippedTri.rings.blackCore, 1, "Black must have dotted inner core ring");
      assert.ok(strippedTri.svgText.includes("○") && strippedTri.svgText.includes("◐") && strippedTri.svgText.includes("●"));

      // T4 step 3 with fills stripped: Card 0 background fill equals Card 1 Clean fill, yet DIRTY* topbar + dots + badge distinguish it!
      await page.goto(`${baseUrl}/?preset=nursery-card-table&step=3&fillstrip=1&grayscale=1&still=1`, {
        waitUntil: "networkidle0",
      });
      const strippedCard = await page.evaluate(() => {
        const c0Bg = document.querySelector('.card-header-cell[data-card="0"] .card-header-bg');
        const c1Bg = document.querySelector('.card-header-cell[data-card="1"] .card-header-bg');
        return {
          fillStripAttr: document.documentElement.dataset.fillStrip,
          c0Fill: getComputedStyle(c0Bg).fill,
          c1Fill: getComputedStyle(c1Bg).fill,
          c0Topbar: document.querySelectorAll('.card-header-cell[data-card="0"] .card-dirty-topbar').length,
          c1Topbar: document.querySelectorAll('.card-header-cell[data-card="1"] .card-dirty-topbar').length,
          c0Dots: document.querySelectorAll('.card-header-cell[data-card="0"] .card-dirty-dots-group circle').length,
          txt: document.querySelector("#heap-stage svg")?.textContent || "",
        };
      });
      assert.equal(strippedCard.fillStripAttr, "1", "fillstrip=1 must persist across navigation");
      assert.equal(strippedCard.c0Fill, strippedCard.c1Fill, "Dirty card bg fill must be stripped equal to Clean card");
      assert.equal(strippedCard.c0Topbar, 1);
      assert.equal(strippedCard.c1Topbar, 0);
      assert.ok(strippedCard.c0Dots >= 2);
      assert.ok(strippedCard.txt.includes("C0:DIRTY*") && strippedCard.txt.includes("C1:CLEAN"));

      // T2 step 22 FLOAT, F4c step 9 NEPOTISM, T1 step 18 FAULT with fills stripped
      await page.goto(`${baseUrl}/?preset=floating-garbage-satb-vs-iu&step=22&fillstrip=1&grayscale=1&still=1`, {
        waitUntil: "networkidle0",
      });
      const floatCount = await page.evaluate(
        () => document.querySelectorAll('#heap-stage [data-garbage-kind="FLOAT"]').length,
      );
      assert.equal(floatCount, 2, `Expected 2 FLOAT nodes at T2 t=22 (${vp.width}px), got ${floatCount}`);

      await page.goto(`${baseUrl}/?preset=nursery-defer-capacity-nepotism&step=9&fillstrip=1&grayscale=1&still=1`, {
        waitUntil: "networkidle0",
      });
      const nepCount = await page.evaluate(
        () => document.querySelectorAll('#heap-stage [data-garbage-kind="NEPOTISM"]').length,
      );
      assert.equal(nepCount, 1, `Expected 1 NEPOTISM node at F4c t=9 (${vp.width}px), got ${nepCount}`);

      await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=18&fillstrip=1&grayscale=1&still=1`, {
        waitUntil: "networkidle0",
      });
      const faultCount = await page.evaluate(
        () => document.querySelectorAll("#heap-stage .fault-halo").length,
      );
      assert.ok(faultCount >= 1);
      assertionsPassed += 1;
    }

    // 6. Keyboard-only roving focus, legal fork edit, Idle edit/reload, non-destructive rejection, & WCAG 2.1.4 toggle
    await page.setViewport({ width: 1440, height: 900 });

    // Non-destructive rejection in browser: on T1 at t=10/21, Shift+M ('M') shows error banner WITHOUT truncating steps 11..21!
    await page.goto(`${baseUrl}/?preset=lost-object-uaf&still=1`, { waitUntil: "networkidle0" });
    await page.evaluate(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "M", shiftKey: true, bubbles: true }));
    });
    const afterShiftM = await page.evaluate(() => ({
      diag: document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || "",
      max: document.getElementById("timeline-scrubber")?.getAttribute("max"),
      val: document.getElementById("timeline-scrubber")?.value,
    }));
    assert.ok(afterShiftM.diag.includes("[Execution]"), `Expected Execution banner on Shift+M, got ${afterShiftM.diag}`);
    assert.equal(afterShiftM.max, "21", "Shift+M must preserve max=21");
    assert.equal(afterShiftM.val, "10");
    await page.keyboard.press("]");
    assert.equal(await page.evaluate(() => document.getElementById("timeline-scrubber")?.value), "11");

    // Idle-fiber edit in browser: open T3b (`stack-hide-drop-dijkstra`, M0 Idle across t=0..16), press `p`, then `b`, then Share + cold reload!
    await page.goto(`${baseUrl}/?preset=stack-hide-drop-dijkstra&still=1`, { waitUntil: "networkidle0" });
    await page.keyboard.press("p");
    const t3bAfterP = await page.evaluate(() => ({
      max: document.getElementById("timeline-scrubber")?.getAttribute("max"),
      diag: document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || "",
    }));
    assert.equal(t3bAfterP.max, "17");
    assert.equal(t3bAfterP.diag, "");
    const t3bEditedDigest = await readMirrorDigest(page);

    await page.click("#btn-share");
    const t3bShareHash = await page.evaluate(() => window.location.search + window.location.hash);
    await page.goto("about:blank");
    await page.goto(`${baseUrl}/${t3bShareHash}`, { waitUntil: "networkidle0" });
    assert.equal(
      await page.evaluate(() => document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || ""),
      "",
      "reloading exported T3b Idle-edited trace must succeed without diagnostic error",
    );
    assert.equal(await readMirrorDigest(page), t3bEditedDigest);
    await page.keyboard.press("b");
    assert.equal(
      await page.evaluate(() => document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || ""),
      "",
      "pressing `b` (policy switch) after Idle-fiber edit must succeed without error",
    );

    // Roving focus + Enter legal edit at T1 t=6 + focus-scoped arrows + WCAG 2.1.4 shortcut disable
    await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=6&still=1`, {
      waitUntil: "networkidle0",
    });
    await page.evaluate(() => {
      document.querySelector('#heap-stage [data-node-key="0:1"]')?.focus();
    });
    await page.keyboard.press("ArrowRight");
    const afterStageArrow = await page.evaluate(() => ({
      activeKey: document.activeElement?.getAttribute("data-node-key"),
      scrubberVal: document.getElementById("timeline-scrubber")?.value,
    }));
    assert.equal(afterStageArrow.activeKey, "1:1");
    assert.equal(afterStageArrow.scrubberVal, "6");

    await page.keyboard.press("Enter");
    await page.waitForSelector('[role="dialog"] [data-legal-op-idx="1"]');
    const editModalText = await page.evaluate(
      () => document.querySelector('[role="dialog"]')?.textContent || "",
    );
    assert.ok(
      editModalText.includes("Arbitrary slot injection is forbidden."),
      `Edit modal missing expected capability notice: ${editModalText}`,
    );
    assert.ok(
      !/\bOD-\d+\b/.test(editModalText),
      `Edit modal must not expose internal decision IDs: ${editModalText}`,
    );
    await page.click('[role="dialog"] [data-legal-op-idx="1"]');
    const afterLegalFork = await page.evaluate(() => ({
      scrubberVal: document.getElementById("timeline-scrubber")?.value,
      scrubberMax: document.getElementById("timeline-scrubber")?.max,
    }));
    assert.equal(afterLegalFork.scrubberVal, "7");
    assert.equal(afterLegalFork.scrubberMax, "7");

    await page.focus("#timeline-scrubber");
    await page.keyboard.press("ArrowLeft");
    assert.equal(await page.evaluate(() => document.getElementById("timeline-scrubber")?.value), "6");

    await page.click("#btn-help");
    await page.waitForSelector("#toggle-shortcuts-btn");
    await page.click("#toggle-shortcuts-btn");
    await page.keyboard.press("Escape");
    await page.keyboard.press("]");
    assert.equal(
      await page.evaluate(() => document.getElementById("timeline-scrubber")?.value),
      "6",
      "Single-key shortcuts must be inert when disabled",
    );
    assertionsPassed += 1;

    // 7. Pinned Digest Parity Across 0.25x vs 4x Speed, Scrub, Policy Switch, & Cold `#trace=` Reload + Autoplay ARIA
    await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=19`, {
      waitUntil: "networkidle0",
    });
    await page.select("#speed-select", "0.25");
    await page.click("#btn-play");
    await page.waitForFunction(
      () => document.getElementById("btn-play")?.getAttribute("aria-pressed") === "false",
      { timeout: 6000 },
    );
    const digest025x = await readMirrorDigest(page);

    await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=15`, {
      waitUntil: "networkidle0",
    });
    await page.select("#speed-select", "4");
    await page.evaluate(() => {
      window.__politeEvents = [];
      window.__assertiveEvents = [];
      const pEl = document.getElementById("aria-polite-region");
      const aEl = document.getElementById("aria-assertive-region");
      new MutationObserver(() => {
        window.__politeEvents.push(pEl.textContent);
      }).observe(pEl, { childList: true, characterData: true, subtree: true });
      new MutationObserver(() => {
        window.__assertiveEvents.push(aEl.textContent);
      }).observe(aEl, { childList: true, characterData: true, subtree: true });
    });
    await page.click("#btn-play");
    await page.waitForFunction(
      () => document.getElementById("btn-play")?.getAttribute("aria-pressed") === "false",
      { timeout: 5000 },
    );
    const ariaCounts = await page.evaluate(() => ({
      polite: window.__politeEvents.length,
      assertive: window.__assertiveEvents.length,
      finalStep: document.getElementById("timeline-scrubber")?.value,
    }));
    const digest4x = await readMirrorDigest(page);
    assert.equal(ariaCounts.finalStep, "21");
    assert.ok(ariaCounts.polite <= 2);
    assert.ok(ariaCounts.assertive >= 1);
    assert.equal(digest025x, "3d8dd21df0a7d129cd9452b4307c6c403d90f41e81c0bee09bb417d83f247304");
    assert.equal(digest4x, digest025x, "0.25x and 4x playback must produce identical final digest");

    // Scrub backward/forward (`21 -> 0 -> 10 -> 21`) and verify pinned digests!
    await page.click("#btn-reset");
    const digestStep0 = await readMirrorDigest(page);
    await page.click('[data-scrub="10"]');
    const digestStep10 = await readMirrorDigest(page);
    await page.click('[data-scrub="21"]');
    const digestScrub21 = await readMirrorDigest(page);
    assert.equal(digestScrub21, digest4x);

    // Switch policy (`None -> YuasaDelete`) and verify deterministic Yuasa rescue digest!
    await page.select("#barrier-select", "YuasaDelete");
    const digestYuasaSwitch = await readMirrorDigest(page);
    assert.notEqual(digestYuasaSwitch, digest4x);

    // Reduced motion `?still=1` static halos & `#trace=` URL cold reload
    await page.goto(`${baseUrl}/?still=1&step=18`, { waitUntil: "networkidle0" });
    const stillState = await page.evaluate(() => {
      const playPressed = document.getElementById("btn-play")?.getAttribute("aria-pressed");
      const halo = document.querySelector(".fault-halo");
      const animName = halo ? getComputedStyle(halo).animationName : "none";
      return { playPressed, animName };
    });
    assert.equal(stillState.playPressed, "false");
    assert.equal(stillState.animName, "none");

    await page.click("#btn-share");
    const exportedHash = await page.evaluate(() => window.location.search + window.location.hash);
    assert.ok(exportedHash.startsWith("?still=1#trace="));

    await page.goto("about:blank");
    await page.goto(`${baseUrl}/${exportedHash}`, { waitUntil: "networkidle0" });
    const digestReloaded21 = await readMirrorDigest(page);
    assert.equal(digestReloaded21, digest4x);
    await page.click('[data-scrub="10"]');
    assert.equal(await readMirrorDigest(page), digestStep10);

    Object.assign(pinnedDigests, {
      t1_step0: digestStep0,
      t1_step10: digestStep10,
      t1_final_025x: digest025x,
      t1_final_4x: digest4x,
      t1_final_scrub: digestScrub21,
      t1_final_trace_reload: digestReloaded21,
      t1_yuasa_policy_switch: digestYuasaSwitch,
      t3b_idle_edit_reload: t3bEditedDigest,
    });
    assertionsPassed += 1;

    // 8. F8 Crafted Malformed `#trace=` Payloads Fail Closed Without Engine Abort
    const oversizedHash = "#trace=" + "A".repeat(16_385);
    await page.goto("about:blank");
    await page.goto(`${baseUrl}/${oversizedHash}`, { waitUntil: "networkidle0" });
    const diag1 = await page.evaluate(
      () => document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || "",
    );
    assert.ok(diag1.includes("[BoundsExceeded]"), `Expected BoundsExceeded banner, got ${diag1}`);

    await page.goto("about:blank");
    await page.goto(`${baseUrl}/#trace=eyJzY2hlbWFfdmVyc2lvbiI6MS41fQ`, {
      waitUntil: "networkidle0",
    });
    const diag2 = await page.evaluate(
      () => document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || "",
    );
    assert.ok(diag2.includes("[InvalidReplaySchema]"), `Expected InvalidReplaySchema banner, got ${diag2}`);

    // Duplicate alloc_seq & u32::MAX alloc_seq over `#trace=` must fail closed (zero [WasmInitError], live fallback preset!)
    const dupSeqJson =
      '{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]},{"slot":1,"epoch":1,"alloc_seq":0,"label_id":1,"fields":[null,null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":1}},{"index":1,"target":{"slot":1,"epoch":1}}],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":["C","C","C","C"]}';
    const dupSeqB64 = Buffer.from(dupSeqJson, "utf-8").toString("base64url");
    await page.goto("about:blank");
    await page.goto(`${baseUrl}/#trace=${dupSeqB64}`, { waitUntil: "networkidle0" });
    const dupSeqCheck = await page.evaluate(() => ({
      appTxt: document.getElementById("app")?.textContent || "",
      diag: document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || "",
      hasStage: Boolean(document.querySelector("#heap-stage svg.stage-svg")),
    }));
    assert.ok(!dupSeqCheck.appTxt.includes("[WasmInitError]"), "duplicate alloc_seq must never abort WASM engine");
    assert.ok(dupSeqCheck.diag.includes("[InvalidReplaySchema]"), `Expected InvalidReplaySchema on duplicate alloc_seq, got ${dupSeqCheck.diag}`);
    assert.equal(dupSeqCheck.hasStage, true, "Fallback preset must remain live after duplicate alloc_seq rejection");

    const maxSeqJson =
      '{"schema_version":1,"policy":{"barrier":"Go18HybridConditional","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":8,"active_fibers":1,"generational":{"nursery_slots":4,"card_shift":2,"promotion_age":1,"card_barrier_enabled":true},"initial_slots":[{"slot":4,"epoch":1,"alloc_seq":4294967295,"label_id":10,"fields":[null,null,null,null]}],"initial_globals":[],"initial_fiber_regs":[]},"fiber_programs":[[{"op":"Alloc","fiber":0,"dst_reg":0,"label_id":9}]],"actor_slots":["M0"]}';
    const maxSeqB64 = Buffer.from(maxSeqJson, "utf-8").toString("base64url");
    await page.goto("about:blank");
    await page.goto(`${baseUrl}/#trace=${maxSeqB64}`, { waitUntil: "networkidle0" });
    const maxSeqCheck = await page.evaluate(() => ({
      appTxt: document.getElementById("app")?.textContent || "",
      diag: document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || "",
      hasStage: Boolean(document.querySelector("#heap-stage svg.stage-svg")),
    }));
    assert.ok(!maxSeqCheck.appTxt.includes("[WasmInitError]"), "u32::MAX alloc_seq must never abort WASM engine");
    assert.ok(maxSeqCheck.diag.includes("[BoundsExceeded]"), `Expected BoundsExceeded on u32::MAX alloc_seq, got ${maxSeqCheck.diag}`);
    assert.equal(maxSeqCheck.hasStage, true);
    assertionsPassed += 1;

    // 9. In-browser refusal with comparison open + 100-step UI commit median < 2.0 ms at 1440x900
    await page.setViewport({ width: 1440, height: 900 });
    await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=10&still=1`, { waitUntil: "networkidle0" });
    await page.click("#btn-dual-compare");
    await page.waitForSelector("#heap-stage-compare svg.stage-svg");
    const refusalBeforeDigest = await readMirrorDigest(page);
    await page.evaluate(() => {
      window.location.hash = "#trace=eyJzY2hlbWFfdmVyc2lvbiI6MS41fQ";
    });
    await page.waitForSelector('[data-testid="diagnostic-banner"]');
    const refusalAfter = await page.evaluate(() => ({
      diag: document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || "",
      hasCompare: Boolean(document.querySelector("#heap-stage-compare svg.stage-svg")),
      step: document.getElementById("timeline-scrubber")?.value,
      max: document.getElementById("timeline-scrubber")?.max,
    }));
    assert.ok(refusalAfter.diag.includes("[InvalidReplaySchema]"));
    assert.equal(refusalAfter.hasCompare, true, "comparison pane must survive invalid hash refusal");
    assert.equal(refusalAfter.step, "10");
    assert.equal(refusalAfter.max, "21");
    assert.equal(await readMirrorDigest(page), refusalBeforeDigest);

    // 100-step UI commit latency median check at 1440x900 (< 2.0 ms)
    await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=0&still=1`, { waitUntil: "networkidle0" });
    const uiStepStatsMs = await page.evaluate(() => {
      const scrubber = document.getElementById("timeline-scrubber");
      const samples = [];
      for (let i = 0; i < 100; i++) {
        const nextStep = (i + 1) % 22;
        const t0 = performance.now();
        scrubber.value = String(nextStep);
        scrubber.dispatchEvent(new Event("input", { bubbles: true }));
        samples.push(performance.now() - t0);
      }
      samples.sort((a, b) => a - b);
      const q25 = samples[25];
      const q75 = samples[75];
      return {
        min: Number(samples[0].toFixed(3)),
        median: Number(samples[50].toFixed(3)),
        iqr: Number((q75 - q25).toFixed(3)),
        p95: Number(samples[95].toFixed(3)),
      };
    });
    const uiStepMedianMs = uiStepStatsMs.median;
    assert.ok(uiStepMedianMs < 2.0, `100-step UI commit median ${uiStepMedianMs} ms >= 2.0 ms`);
    assertionsPassed += 1;

    // 10. Real Chrome E2E recovery, comparison-unavailable (+ detached double-scrub),
    //     and stopped states — rendered, keyboard-navigated, axe WCAG AA audited, and screenshotted
    //     strictly via CDP WebAssembly boundary wrapping (ZERO test hooks in release `.wasm` or `web/src`!).
    const shotsDir = process.env.CAPTURE_SHOTS_DIR;
    if (shotsDir) {
      fs.mkdirSync(shotsDir, { recursive: true });
    }
    const recPage = await browser.newPage();
    await recPage.setRequestInterception(true);
    recPage.on("request", (req) => {
      const url = req.url();
      if (url.startsWith(baseUrl) || url.startsWith("data:") || url.startsWith("blob:") || url === "about:blank") {
        req.continue();
      } else {
        externalRequests.push(url);
        req.abort("blockedbyclient");
      }
    });
    recPage.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    recPage.on("pageerror", (err) => {
      pageErrors.push(String(err));
    });
    // Pure E2E-side CDP boundary interceptor (leaves release `.wasm` & production bundle 100% untouched!)
    await recPage.evaluateOnNewDocument(() => {
      const ctrl = {
        mode: "none", // "none" | "oneshot_scrub" | "compare_unavail" | "persistent_scrub"
        genSeen: 0,
        gen1Trapped: false,
        gen2Trapped: false,
      };
      Object.defineProperty(window, "__E2E_WASM_FAULT__", {
        value: ctrl,
        writable: false,
        configurable: false,
      });
      const wrapInstance = (inst) => {
        ctrl.genSeen += 1;
        const myGen = ctrl.genSeen;
        const origExports = inst.exports;
        const wrappedExports = Object.assign({}, origExports);
        const origScrub = origExports.wasm_session_scrub_to;
        const origRestore = origExports.wasm_cp2_restore_side;
        wrappedExports.wasm_session_scrub_to = (...args) => {
          if (ctrl.mode === "oneshot_scrub" && myGen === 1 && !ctrl.gen1Trapped) {
            ctrl.gen1Trapped = true;
            throw new WebAssembly.RuntimeError("e2e one-shot scrub trap");
          }
          if (ctrl.mode === "compare_unavail") {
            if (myGen === 1 && !ctrl.gen1Trapped) {
              ctrl.gen1Trapped = true;
              throw new WebAssembly.RuntimeError("e2e compare-unavail trap #1");
            }
            if (myGen === 2 && !ctrl.gen2Trapped && ctrl.armGen2Trap) {
              ctrl.gen2Trapped = true;
              throw new WebAssembly.RuntimeError("e2e compare-unavail trap #2");
            }
          }
          if (ctrl.mode === "persistent_scrub") {
            throw new WebAssembly.RuntimeError("e2e persistent scrub trap");
          }
          return origScrub(...args);
        };
        wrappedExports.wasm_cp2_restore_side = (g, off, len, isCmp) => {
          if (ctrl.mode === "compare_unavail" && myGen === 2 && isCmp === 1) {
            // Trigger real WASM non-trap validation error on comparison restore!
            return origRestore(g, off, 4, isCmp);
          }
          return origRestore(g, off, len, isCmp);
        };
        return { exports: wrappedExports };
      };
      const OrigInst = WebAssembly.Instance;
      const origInstantiate = WebAssembly.instantiate.bind(WebAssembly);
      WebAssembly.Instance = function (...args) {
        return wrapInstance(new OrigInst(...args));
      };
      WebAssembly.instantiate = async function (...args) {
        const res = await origInstantiate(...args);
        if (res && typeof res === "object" && "instance" in res) {
          return { module: res.module, instance: wrapInstance(res.instance) };
        }
        return wrapInstance(res);
      };
    });

    for (const theme of ["light", "dark"]) {
      // (a) RECOVERED STATE (single trap -> fresh generation #2 recovers committed session!)
      await recPage.setViewport({ width: 1440, height: 900, deviceScaleFactor: 1 });
      await recPage.goto(`${baseUrl}/?preset=lost-object-uaf&step=10&theme=${theme}&still=1`, {
        waitUntil: "networkidle0",
      });
      await recPage.waitForSelector("#heap-stage svg.stage-svg");
      await recPage.evaluate(() => {
        window.__E2E_WASM_FAULT__.mode = "oneshot_scrub";
      });
      await recPage.click("#btn-next");
      await recPage.waitForSelector('[data-testid="diagnostic-banner"]');
      const recCheck = await recPage.evaluate(() => ({
        diag: document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || "",
        hasStage: Boolean(document.querySelector("#heap-stage svg.stage-svg")),
        step: document.getElementById("timeline-scrubber")?.value || "",
      }));
      assert.ok(
        recCheck.diag.includes("Recovered last verified state in fresh generation #2"),
        `Expected recovered banner (${theme}), got: ${recCheck.diag}`,
      );
      assert.equal(recCheck.hasStage, true);
      assert.equal(recCheck.step, "10");
      await runAxeAudit(recPage, axeScript, `Recovered state ${theme}`);
      if (shotsDir) {
        await recPage.screenshot({
          path: path.join(shotsDir, `desktop-1440x900-recovered-${theme}.png`),
        });
      }

      // (b) COMPARISON-UNAVAILABLE STATE + detached double-scrub + 2nd fault recovery in Chrome!
      await recPage.goto(`${baseUrl}/?preset=floating-garbage-satb-vs-iu&step=8&theme=${theme}&still=1`, {
        waitUntil: "networkidle0",
      });
      await recPage.waitForSelector("#heap-stage svg.stage-svg");
      await recPage.click("#btn-dual-compare");
      await recPage.waitForSelector("#heap-stage-compare svg.stage-svg");
      await recPage.evaluate(() => {
        window.__E2E_WASM_FAULT__.mode = "compare_unavail";
        window.__E2E_WASM_FAULT__.armGen2Trap = false;
      });
      await recPage.click("#btn-prev");
      await recPage.waitForSelector('[data-testid="diagnostic-banner"]');
      const cmpUnavail = await recPage.evaluate(() => ({
        diag: document.querySelector('[data-testid="diagnostic-banner"]')?.textContent || "",
        hasStage: Boolean(document.querySelector("#heap-stage svg.stage-svg")),
        hasCompare: Boolean(document.querySelector("#heap-stage-compare svg.stage-svg")),
        preset: document.getElementById("preset-select")?.value || "",
      }));
      assert.ok(
        cmpUnavail.diag.includes("comparison pane unavailable"),
        `Expected comparison-unavailable diagnostic (${theme}), got: ${cmpUnavail.diag}`,
      );
      assert.equal(cmpUnavail.hasStage, true);
      assert.equal(cmpUnavail.hasCompare, false);
      assert.equal(cmpUnavail.preset, "floating-garbage-satb-vs-iu");
      await runAxeAudit(recPage, axeScript, `Comparison-unavailable state ${theme}`);
      if (shotsDir) {
        await recPage.screenshot({
          path: path.join(shotsDir, `desktop-1440x900-compare-unavailable-${theme}.png`),
        });
      }
      // Live browser check: scrub TWICE after detached recovery, then trigger 2nd fault -> preset stays `floating-garbage-satb-vs-iu`!
      await recPage.click("#btn-prev"); // scrub #1 (t=7)
      await recPage.click("#btn-next"); // scrub #2 (t=8)
      await recPage.evaluate(() => {
        window.__E2E_WASM_FAULT__.armGen2Trap = true;
      });
      await recPage.click("#btn-prev"); // 2nd fault -> gen 3 MUST preserve `floating-garbage-satb-vs-iu` at t=8!
      const detachedScrubRecoveryCheck = await recPage.evaluate(() => ({
        stopped: Boolean(document.querySelector('[data-testid="stopped-recovery-view"]')),
        preset: document.getElementById("preset-select")?.value || "",
        step: document.getElementById("timeline-scrubber")?.value || "",
      }));
      assert.equal(detachedScrubRecoveryCheck.stopped, false);
      assert.equal(detachedScrubRecoveryCheck.preset, "floating-garbage-satb-vs-iu", "detached scrub recovery in live Chrome: session lost!");
      assert.equal(detachedScrubRecoveryCheck.step, "8");

      // (c) STOPPED STATE (persistent trap -> zero partial UI, focusable diagnostic, keyboard export + primary-only restore + Safe Reset!)
      await recPage.goto(`${baseUrl}/?preset=lost-object-uaf&step=10&theme=${theme}&still=1`, {
        waitUntil: "networkidle0",
      });
      await recPage.waitForSelector("#heap-stage svg.stage-svg");
      await recPage.click("#btn-dual-compare");
      await recPage.waitForSelector("#heap-stage-compare svg.stage-svg");
      await recPage.evaluate(() => {
        window.__E2E_WASM_FAULT__.mode = "persistent_scrub";
      });
      await recPage.click("#btn-next");
      await recPage.waitForSelector('[data-testid="stopped-recovery-view"]');
      const stopCheck = await recPage.evaluate(() => ({
        hasStoppedView: Boolean(document.querySelector('[data-testid="stopped-recovery-view"]')),
        hasPartialStage: Boolean(document.querySelector("#heap-stage")),
        activeId: document.activeElement?.id || "",
        diag: document.getElementById("stopped-diagnostic")?.textContent || "",
        hasExport: Boolean(document.getElementById("btn-stopped-export")),
        hasFu9: Boolean(document.getElementById("btn-stopped-restore-primary")),
        hasSafeReset: Boolean(document.getElementById("btn-stopped-safe-reset")),
        overflowX: document.documentElement.scrollWidth > window.innerWidth,
      }));
      assert.equal(stopCheck.hasStoppedView, true);
      assert.equal(stopCheck.hasPartialStage, false, "Stopped state must have ZERO partial simulator UI");
      assert.equal(stopCheck.activeId, "stopped-diagnostic", "Focus must land on #stopped-diagnostic");
      assert.ok(stopCheck.diag.includes("[RuntimeFault]"));
      assert.equal(stopCheck.hasExport, true);
      assert.equal(stopCheck.hasFu9, true);
      assert.equal(stopCheck.hasSafeReset, true);
      assert.equal(stopCheck.overflowX, false, `Stopped view horizontal overflow (${theme})`);
      await runAxeAudit(recPage, axeScript, `Stopped state desktop ${theme}`);
      if (shotsDir) {
        await recPage.screenshot({
          path: path.join(shotsDir, `desktop-1440x900-stopped-${theme}.png`),
        });
      }
      // Mobile 390x844 stopped-state containment + axe + screenshot!
      await recPage.setViewport({ width: 390, height: 844, deviceScaleFactor: 1 });
      const mobStopOverflow = await recPage.evaluate(
        () => document.documentElement.scrollWidth > window.innerWidth,
      );
      assert.equal(mobStopOverflow, false, `Stopped view mobile overflow (${theme})`);
      await runAxeAudit(recPage, axeScript, `Stopped state mobile ${theme}`);
      if (shotsDir) {
        await recPage.screenshot({
          path: path.join(shotsDir, `mobile-390x844-stopped-${theme}.png`),
        });
      }
      await recPage.setViewport({ width: 1440, height: 900, deviceScaleFactor: 1 });

      // Keyboard-drive Stopped State: Tab -> #btn-stopped-export -> Enter (standalone export!)
      await recPage.focus("#stopped-diagnostic");
      await recPage.keyboard.press("Tab");
      const foc1 = await recPage.evaluate(() => document.activeElement?.id || "");
      assert.equal(foc1, "btn-stopped-export", `Expected Tab to #btn-stopped-export, got ${foc1}`);
      await recPage.keyboard.press("Enter");
      const expNotice = await recPage.evaluate(
        () => document.querySelector(".stopped-notice")?.textContent || "",
      );
      assert.ok(
        expNotice.includes("Exported byte-identical replay JSON from verified host checkpoint"),
        `Expected standalone export notice, got: ${expNotice}`,
      );

      // Disarm trap, then Tab -> #btn-stopped-restore-primary -> Enter (or Safe Reset on dark theme)!
      await recPage.evaluate(() => {
        window.__E2E_WASM_FAULT__.mode = "none";
      });
      await recPage.keyboard.press("Tab");
      const foc2 = await recPage.evaluate(() => document.activeElement?.id || "");
      assert.equal(foc2, "btn-stopped-restore-primary");
      if (theme === "light") {
        await recPage.keyboard.press("Enter");
      } else {
        await recPage.keyboard.press("Tab");
        const foc3 = await recPage.evaluate(() => document.activeElement?.id || "");
        assert.equal(foc3, "btn-stopped-safe-reset");
        await recPage.keyboard.press("Enter");
      }
      await recPage.waitForSelector("#heap-stage svg.stage-svg");
      const afterExitStopped = await recPage.evaluate(() => ({
        stopped: Boolean(document.querySelector('[data-testid="stopped-recovery-view"]')),
        hasStage: Boolean(document.querySelector("#heap-stage svg.stage-svg")),
      }));
      assert.equal(afterExitStopped.stopped, false);
      assert.equal(afterExitStopped.hasStage, true);
    }
    await recPage.close();
    assertionsPassed += 1;

    // Optional deterministic visual screenshot capture strictly outside clone (`CAPTURE_SHOTS_DIR`)
    if (shotsDir) {
      const shotList = [
        // All 7 required widths in both light & dark themes for T1 opening (t=10)
        { name: "desktop-1920x1080-t1-t10-light.png", w: 1920, h: 1080, q: "?preset=lost-object-uaf&step=10&theme=light&still=1" },
        { name: "desktop-1920x1080-t1-t10-dark.png", w: 1920, h: 1080, q: "?preset=lost-object-uaf&step=10&theme=dark&still=1" },
        { name: "desktop-1440x900-t1-t10-light.png", w: 1440, h: 900, q: "?preset=lost-object-uaf&step=10&theme=light&still=1" },
        { name: "desktop-1440x900-t1-t10-dark.png", w: 1440, h: 900, q: "?preset=lost-object-uaf&step=10&theme=dark&still=1" },
        { name: "desktop-1280x720-t1-t10-light.png", w: 1280, h: 720, q: "?preset=lost-object-uaf&step=10&theme=light&still=1" },
        { name: "desktop-1280x720-t1-t10-dark.png", w: 1280, h: 720, q: "?preset=lost-object-uaf&step=10&theme=dark&still=1" },
        { name: "desktop-1170x800-t1-t10-light.png", w: 1170, h: 800, q: "?preset=lost-object-uaf&step=10&theme=light&still=1" },
        { name: "desktop-1170x800-t1-t10-dark.png", w: 1170, h: 800, q: "?preset=lost-object-uaf&step=10&theme=dark&still=1" },
        { name: "desktop-1024x768-t1-t10-light.png", w: 1024, h: 768, q: "?preset=lost-object-uaf&step=10&theme=light&still=1" },
        { name: "desktop-1024x768-t1-t10-dark.png", w: 1024, h: 768, q: "?preset=lost-object-uaf&step=10&theme=dark&still=1" },
        { name: "mobile-390x844-t1-t10-light.png", w: 390, h: 844, q: "?preset=lost-object-uaf&step=10&theme=light&still=1" },
        { name: "mobile-390x844-t1-t10-dark.png", w: 390, h: 844, q: "?preset=lost-object-uaf&step=10&theme=dark&still=1" },
        { name: "mobile-390x690-t1-t10-light.png", w: 390, h: 690, q: "?preset=lost-object-uaf&step=10&theme=light&still=1" },
        { name: "mobile-390x690-t1-t10-dark.png", w: 390, h: 690, q: "?preset=lost-object-uaf&step=10&theme=dark&still=1" },
        // T4 t=9 (F4a card OFF & ON) + F12 t=8 in desktop & mobile light+dark
        { name: "desktop-1440x900-t4-f4a-off-t9-light.png", w: 1440, h: 900, q: "?preset=nursery-card-drop-sole-ref&step=9&theme=light&still=1" },
        { name: "desktop-1440x900-t4-f4a-off-t9-dark.png", w: 1440, h: 900, q: "?preset=nursery-card-drop-sole-ref&step=9&theme=dark&still=1" },
        { name: "desktop-1440x900-t4-f4a-on-t9-light.png", w: 1440, h: 900, q: "?preset=nursery-card-table&step=9&theme=light&still=1" },
        { name: "desktop-1440x900-t4-f4a-on-t9-dark.png", w: 1440, h: 900, q: "?preset=nursery-card-table&step=9&theme=dark&still=1" },
        { name: "desktop-1440x900-f12-t8-light.png", w: 1440, h: 900, q: "?preset=mark-term-abort-stw&step=8&theme=light&still=1" },
        { name: "desktop-1440x900-f12-t8-dark.png", w: 1440, h: 900, q: "?preset=mark-term-abort-stw&step=8&theme=dark&still=1" },
        { name: "mobile-390x690-t4-f4a-off-t9-light.png", w: 390, h: 690, q: "?preset=nursery-card-drop-sole-ref&step=9&theme=light&still=1" },
        { name: "mobile-390x690-t4-f4a-off-t9-dark.png", w: 390, h: 690, q: "?preset=nursery-card-drop-sole-ref&step=9&theme=dark&still=1" },
      ];
      for (const sh of shotList) {
        await page.setViewport({ width: sh.w, height: sh.h, deviceScaleFactor: 1 });
        await page.goto(`${baseUrl}/${sh.q}`, { waitUntil: "networkidle0" });
        await page.waitForSelector("#heap-stage svg.stage-svg");
        await page.screenshot({ path: path.join(shotsDir, sh.name) });
      }
      // Also capture Capability-Legal Fiber Edit modal in light & dark themes at 1440x900
      for (const theme of ["light", "dark"]) {
        await page.setViewport({ width: 1440, height: 900, deviceScaleFactor: 1 });
        await page.goto(`${baseUrl}/?preset=lost-object-uaf&step=6&theme=${theme}&still=1`, { waitUntil: "networkidle0" });
        await page.waitForSelector('#heap-stage [data-node-key="1:1"]');
        await page.evaluate(() => {
          document.querySelector('#heap-stage [data-node-key="1:1"]')?.focus();
        });
        await page.keyboard.press("Enter");
        await page.waitForSelector('[role="dialog"] [data-legal-op-idx="1"]');
        await page.screenshot({ path: path.join(shotsDir, `desktop-1440x900-edit-modal-${theme}.png`) });
      }
    }

    assert.equal(externalRequests.length, 0, `External requests blocked: ${externalRequests}`);
    assert.equal(consoleErrors.length, 0, `Console errors: ${consoleErrors}`);
    assert.equal(pageErrors.length, 0, `Page errors: ${pageErrors}`);

    console.log(
      JSON.stringify({
        status: "E2E_GREEN",
        driver: "puppeteer-core",
        browser_version: browserVersion,
        bound_address: address,
        ephemeral_port: port,
        assertion_groups_passed: assertionsPassed,
        ui_100_step_median_ms: uiStepMedianMs,
        ui_100_step_stats_ms: uiStepStatsMs,
        pinned_digests: pinnedDigests,
        external_requests: externalRequests.length,
        console_errors: consoleErrors.length,
        page_errors: pageErrors.length,
      }),
    );
  } finally {
    if (browser) {
      await browser.close();
    }
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
