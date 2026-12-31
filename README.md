# tricolor-gc-lab

Step-accurate simulator and verification suite for concurrent tri-color mark-sweep garbage collection, write barriers, generational card tables, incremental GC pacing, hash-chained trace replay, and cooperative safepoints.

`tricolor-gc-lab` models an explicit finite capability pointer machine in pure safe Rust (`#![forbid(unsafe_code)]` in `tricolor-core`), compiled natively to `tricolor-cli` (native MSRV `1.89.0`, zero external crates) and to 32-bit `wasm32-unknown-unknown` (stable toolchain) for an offline static browser visualizer served over `127.0.0.1` loopback. It never inspects or hooks into host JavaScript, WebAssembly, Rust, or OS allocators.

![tricolor-gc-lab v0.2.0 architecture](./docs/assets/tricolor-v02-architecture.svg)

---

## Why Concurrent Write Barriers Are Hard to Debug

Production tracing collectors (such as Go's concurrent non-moving mark-sweep collector, HotSpot's G1 SATB marker, and V8's incremental marker) rely on coupled contracts across heap write barriers, stack-root scanning, allocation birth color, and safepoints:

1. **Premature reclamation requires two simultaneous conditions (Wilson 1992):** a mutator creates a `Black -> White` edge (**Strong** tri-color breach) *and* destroys the last `Gray` or `GrayRoot` path to that `White` object (**Weak** tri-color loss) before mark termination.
2. **Unbarriered stack registers shift the burden onto root scanning:**
   - **Incremental-update (`DijkstraInsert`)** shades newly stored heap/global targets (`shade(new_target)`), preventing `Black -> White` heap edges, but requires stop-the-world (STW) terminal stack re-scanning (`rescan = true`) because fiber registers are unbarriered (`F3a`).
   - **Snapshot-at-the-beginning (`YuasaDelete`)** shades overwritten heap/global targets (`shade(old_target)`) and births mark-phase allocations `Black`, eliminating terminal stack re-scanning when stacks are snapshotted atomically at `MarkStart` — but fails under incremental per-fiber stack scanning even *with* terminal stack re-scanning (`F3b`, `F3c`) because terminal stack re-scans do not re-traverse `Black` heap objects.
   - **Go 1.8 hybrid (`Go18HybridConditional`, Clements & Hudson 2016)** combines Yuasa deletion shading with a fiber-state-conditional insertion shade (`if fiber.barrier_scan_state == Unscanned { shade(new_target) }`) and `Black` mark allocation, achieving soundness under incremental per-fiber stack scanning with zero STW stack snapshot and zero STW terminal stack re-scan.
3. **Generational card tables trade scan amplification and nepotism against root coverage:** omitting a card-marking write barrier on `OldGen` field stores causes either premature reclamation of a `Nursery` object (`SweptLiveObject`, `F4a`) or an unforwarded dangling `OldGen` pointer when another root promotes that object (`StaleUnforwardedRef`, `F4b`).

---

## Formal Pointer-Machine, Two-Oracle Runtime & `v0.2.0` Verification Modules

- **Bounded Slot/Epoch Arena (`crates/tricolor-core/src/arena.rs`):** Objects live in indexed slots (`<= 64` in visual mode; `<= 4,096` in headless CLI/fuzz mode). Every allocation receives a fat capability `ObjRef { slot: u16, epoch: u32 }` (with per-slot monotonic `next_epoch` catching ABA slot reuse in `F6`) plus a global monotonic `alloc_seq: u32`.
- **Capability-Legal Mutator Discipline:** `1..=2` cooperative fibers (`M0`, `M1`) execute unbarriered register ops (`LoadGlobal`, `LoadField`, `ClearReg`), barriered heap/global stores (`StoreField`, `StoreGlobal`), `Alloc`, `ComputeStep`, and explicit `PollSafepoint`. Arbitrary raw slot injection is impossible in both the UI and the fuzzer, guaranteeing non-resurrection of unreachable objects.
- **Type-Isolated Collector-Blind `SafetyOracle` (`oracle.rs`) vs Root-Aware `InvariantMonitor` (`monitor.rs`):**
  - `SafetyOracle::check_step_safety(&PureHeapView)` accepts a view that omits all collector colors, worklists, card bits, and forwarding tables by Rust type construction. It runs BFS reachability after **every** atomic micro-op `t`, paired with an observational `PureHeapView(t - 1)` pre-sweep cross-check (`F1`, `F9`).
  - Only *after* `SafetyOracle` flags a `BadReachableRef` does `FaultClassifier` (`classifier.rs`) inspect `SlotAuditLog` to label `SweptLiveObject` vs `StaleUnforwardedRef`.
  - `InvariantMonitor` separately evaluates root-aware Strong/Weak tri-color invariants (treating unscanned fibers and `rescan = true` pre-termination fibers as `GrayRoot` protectors), card-table coverage, and cycle-end floating-garbage admissibility (`PrecisionFault` check).
- **Comparative Write-Barrier Verifier & Single-Site Mutant Detector (`barrier_verifier.rs`):** Compares `DijkstraInsert`, `YuasaDelete`, `Go18HybridConditional`, `HybridUnconditional`, and generational card marking side by side, kills **6/6** safety-critical single-site barrier-omission mutants (`OmitHeapFieldInsert`, `OmitHeapFieldDelete`, `OmitGlobalInsert`, `OmitUnscannedFiberConditional`, `OmitBlackAllocDuringMark`, `OmitOldGenCardMark`) with untagged `TRICOLOR_STATE_V1` behavioral divergence steps preceding each fault, and probes `OmitGlobalDelete` across all 16 sound cells (safety-equivalent with 0 faults, yet observationally distinct).
- **Work-Conserving Generational Card-Marking & Incremental Pacer (`pacer.rs`):** Compares `StopTheWorldBatch`, `FixedStepInterleave`, and `ProportionalAssist` under deadlock-free work-conserving arbitration capped at `<= 4,096` steps (100% replayable via `run_raw_tape`) and quantifies `card_shift = 2` vs `card_shift = 3` scan amplification and false sharing over identical pacing schedules.
- **Canonical `TRICOLOR_TRACE_V2` Replay & Single-CPU MMU Analyzer (`trace_analyzer.rs`):** Exports bounded (`<= 4 MiB`), canonical, domain-separated `BLAKE3-256` hash-chained heap-graph traces (committing to the full embedded `(policy, tape)` header in `chain_0`), renders deterministic Graphviz DOT snapshots, and computes STW pause quantiles, transition-driven TTSP samples, and single-CPU step-interleaving MMU (excluding `parked_without_advancing` steps).
  - *Threat model:* Because the `BLAKE3-256` hash chain is unkeyed and re-derived from the trace's embedded `(policy, tape)`, `trace replay --in <path>` proves internal self-consistency and canonical byte exactness (rejecting any single-bit modification, whitespace change, or key-order drift). Anchoring against an out-of-band root digest requires `--expect-root <64-lowercase-hex>`.
- **Bounded Exhaustive + Sampled Runtime Invariant Verifier (`invariant_verifier.rs`):** Reports `"verification_scope": "bounded_exhaustive_and_sampled_runtime_certificate"` — combining **Layer A** (small-scope exhaustive BFS over 100% of enabled interleavings on a 3-slot, 2-fiber heap up to depth 20) and **Layer B** (sampled multi-cycle runtime verification across all 16 sound cells, generational schedules, and 24/24 unsound falsification) plus an imported-trace color/epoch monotonicity validator. This is a bounded runtime verification certificate, not an unbounded formal proof.
- **Weak References, Finalizer Resurrection & Cyclic Stress Suite (`weak_finalizer.rs`, `stress_fuzz.rs`):** Exercises a non-generational `WeakFinalizerVm` with `finalizer_queue` scanned as a `MarkStart` root, weak-upgrade read barriers active across `Marking | WaitingForMarkTerm`, barriered `RunNextFinalizer` resurrection, one-shot finalizer semantics, and 4 adversarial stress profiles + 3 non-vacuous negative controls.
  - *Documented order:* `ResurrectFinalizersStw` executes before `ClearDeadWeaksStw`, which is memory-safe and permits upgrading a weak reference to a `PendingResurrection` object during its resurrection cycle before clearing it atomically once `Finalized` and unreachable on the next cycle.
- **Cross-Target Determinism:** Canonical `TRICOLOR_STATE_V1` fixed-width little-endian `BLAKE3-256` state digests (zero `usize`, zero `HashMap`) and inline `SplitMix64` scheduling produce byte-identical digests across 64-bit native CLI and 32-bit WebAssembly.

---

## Analytical & Fuzzed 40-Cell Non-Generational Policy Matrix

Across all `5 × 2 × 2 × 2 = 40` combinations of `(HeapBarrierKind, RootScanMode, mark_term_rescan_stacks, alloc_color_during_mark)`, exactly **16 cells are sound** and **24 cells are unsound** (each backed by a deterministic legal witness fixture):

| `HeapBarrierKind` | `(Atomic, false, W)` | `(Atomic, false, B)` | `(Atomic, true, W)` | `(Atomic, true, B)` | `(Incr, false, W)` | `(Incr, false, B)` | `(Incr, true, W)` | `(Incr, true, B)` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`None`** | `F1` | `F1` | `F1` | `F1` | `F1` | `F1` | `F1` | `F1` |
| **`DijkstraInsert`** | `F3a` | `F3a` | **SOUND** | **SOUND** | `F3a` | `F3a` | **SOUND** | **SOUND** |
| **`YuasaDelete`** | `F10a` | **SOUND** | `F10a` | **SOUND** | `F10a` | `F3b` | `F10a` | `F3c` |
| **`HybridUnconditional`** | `F10b` | **SOUND** | **SOUND** | **SOUND** | `F10b` | **SOUND** | **SOUND** | **SOUND** |
| **`Go18HybridConditional`** | `F10a` | **SOUND** | `F10a` | **SOUND** | `F10a` | **SOUND** | `F10a` | **SOUND** |

![tricolor-gc-lab v0.2.0 barrier mutant kill matrix and pacing telemetry](./docs/assets/tricolor-v02-pause-and-barrier-matrix.svg)

---

## Reproducible Verification & Usage

### Toolchain & MSRV Scope
- **Native builds (`tricolor-core`, `tricolor-cli`, workspace check + release tests):** pinned to MSRV **`1.89`** (`rust-version = "1.89"`), verified offline on `rustc 1.89.0` and stable `rustc 1.100.1`.
- **WebAssembly build (`tricolor-wasm`, `wasm32-unknown-unknown`):** verified offline on the stable Rust toolchain.

### Full Offline Clean-Clone Verification (8 Stages)
Runs `cargo fmt --check`, strict `clippy -D warnings`, all unit/regression suites (`>= 16` nonzero Rust test binaries), `17/17` golden corpus verification, `10,000` completed non-generational fuzz schedules + `24/24` negative controls, `5,000` completed generational fuzz cycles, the full `v0.2.0` CLI verification suite (`verify-barriers`, `pace`, `trace export|replay|analyze`, `verify-invariants`, `stress`, `bench --suite v02`), fixed-span `wasm32` build (`960` initial / `1,024` max linear-memory pages = `60 MiB` usable / `64 MiB` max, `0` `memory.grow`, `4 × 8 MiB` fixed history banks = `32 MiB` history cap), TypeScript check, Vitest CLI-vs-WASM `BLAKE3-256` parity, Vite bundle, ephemeral `127.0.0.1:0` headless Chromium E2E (`puppeteer-core` + `axe-core` WCAG AA audit), SVG/lockfile hygiene, and binary path-leak scan (all Python stages executed via `python3 -I -B` with zero `ast.Assert` statements):

```bash
./scripts/verify.sh
TRICOLOR_STRICT_TREE=1 TRICOLOR_EXACT_WASM_README_MATCH=1 ./scripts/clean-clone-check.sh
```

*(Optional networked advisory check, never called by `verify.sh`: `./scripts/audit-online.sh`.)*

### Headless CLI (`tricolor-cli`)

```bash
# Run T1 under None vs Yuasa barrier with counterfactual (fiber, op_idx) diff
cargo run --release -p tricolor-cli --locked -- run \
  --preset lost-object-uaf --barrier none --compare-barrier yuasa --json

# Verify all 17 golden deterministic fixtures (53 policy runs, 5 counterfactuals, 24 unsound cells)
cargo run --release -p tricolor-cli --locked -- verify-corpus --fixtures-dir ./fixtures

# Comparative barrier verification & 6/6 single-site barrier-omission mutant detection
cargo run --release -p tricolor-cli --locked -- verify-barriers --json

# Work-conserving generational pacing & card-shift 2 vs 3 scan amplification comparison
cargo run --release -p tricolor-cli --locked -- pace --strategy compare --seed 0x5EED2026 --json

# Canonical TRICOLOR_TRACE_V2 export, out-of-band root-anchored replay, and single-CPU MMU analysis
cargo run --release -p tricolor-cli --locked -- trace export \
  --preset lost-object-uaf --barrier dijkstra --out /tmp/t1.trace.json --json
cargo run --release -p tricolor-cli --locked -- trace replay \
  --in /tmp/t1.trace.json --expect-root <64-lowercase-hex-root> --json
cargo run --release -p tricolor-cli --locked -- trace analyze \
  --preset lost-object-uaf --barrier dijkstra --windows 4,8,16,32 --json

# Bounded small-scope exhaustive BFS + sampled 40-cell/generational runtime invariant certificate
cargo run --release -p tricolor-cli --locked -- verify-invariants \
  --seed 0x5EED2026 --schedules-per-cell 32 --exhaustive-depth 20 --json

# Weak-reference, finalizer-resurrection, and cyclic adversarial stress suite + 3 negative controls
cargo run --release -p tricolor-cli --locked -- stress \
  --seed 0x5EED2026 --iterations 128 --negative-controls --json

# Seeded SplitMix64 schedule fuzzers (non-generational 40-cell + generational nursery/card-table)
cargo run --release -p tricolor-cli --locked -- fuzz \
  --seed 0x5EED2026 --completed-schedules 10000 --negative-controls --max-slots 32 --max-steps 512 --json
cargo run --release -p tricolor-cli --locked -- fuzz \
  --generational --seed 0x5EED2026 --completed-schedules 5000 --json

# Track B CLI-only host throughput & Track A v0.2 pacing/MMU benchmark matrix
cargo run --release -p tricolor-cli --locked -- bench \
  --suite v02 --batches 15 --steps-per-batch 2000 --warmup-steps 300 --json
```

### Local Loopback Web Visualizer (`127.0.0.1`)

```bash
./scripts/build-wasm.sh
npm --prefix web run build
npx --prefix web vite preview --host 127.0.0.1 --port 4173
```

---

## Measured Artifact & Simulator Numbers

1. **Track A — Deterministic Modeled VM Counts (shown in UI & CLI; target-independent):**
   - `T1` (`lost-object-uaf`): `None` breaches Strong at `t=8`, loses Weak at `t=10` while `C(2,1)` remains live, sweeps live `C(2,1)` at `t=18`, and raises checked `UseAfterFree` at `t=21` (`M0#9`); rescued by `DijkstraInsert` at `M0#4` (`t=9`) and `YuasaDelete` at `M0#5` (`t=10`).
   - `T2` (`floating-garbage-satb-vs-iu`): `DijkstraInsert` (`rescan=true`) uses `4` STW ops (`2` contiguous at `MarkStart`, `2` at `MarkTerm`) with `F(1) = ∅`; `YuasaDelete` (`rescan=false`) uses `3` STW ops (`1` at `MarkTerm`) with admissible `F(1) = {D, E}` reclaimed in quiescent Cycle 2 (`F(2) = ∅`).
   - `T4` (`nursery-card-table`): `card_shift = 2` (`4` slots/card) scans `4 / 8` `OldGen` slots with `(4 - 1) / 4` (`3/4`) slot false-sharing overhead.
   - `T5` (`safepoint-ttsp-loop`): unpolled loop hits starvation warning at `t=18` (`wait_ops = 17 > 16`) and parks at `t=22` (`TTSP = 20`); polling every `4` ops parks at `t=6` (`TTSP = 4`, poll density `5 / 25`).
   - `v0.2.0` **Barrier Mutant Kill Matrix (`verify-barriers`):** `6/6` safety-killable single-site mutants killed (`10,000 bps`), each exhibiting untagged `TRICOLOR_STATE_V1` divergence strictly before fault detection; `OmitGlobalDelete` probe records `0` safety faults across `16/16` sound cells with observational divergence at `t=9`.
   - `v0.2.0` **Work-Conserving Pacing & Card-Shift Comparison (`pace --strategy compare`, seed `0x5EED2026`, `32` slots / `8` nursery):** `assist` reduces max contiguous collector burst from `33` ops (`stw-batch`) and `31` ops (`fixed`) down to **`19` ops** (`-42%`) while lifting single-CPU `W=32` minimum MMU from `0.00%` (`stw-batch`) to **`9.37%`** (`937 bps`), with `0` safety/precision faults; `card_shift = 3` scans **`64`** OldGen slots (`98.43%` false sharing) vs **`32`** slots (`96.87%`) at `card_shift = 2` on the identical `434`-step schedule.
   - `v0.2.0` **Invariant & Weak/Finalizer Verification (`verify-invariants`, `stress`):** Exhaustive Layer A (depth `20`) explores `108–161` distinct states per sound family (`1` `MarkTermFinishStw`, `3` `SweepSlot` ops, and `1` completed GC cycle each; `0` violations) and falsifies `None` at shortest depth `9`; sampled Layer B verifies `16/16` sound cells (`512` schedules, `1,027` cycles, `0` violations), `16` generational runs (`0` violations), and `24/24` unsound cells; `stress --iterations 128 --negative-controls` completes `4` profiles (`1,684` cycles, `406` finalizers, `138` queued-across-cycle starts, `90` `Marking` + `74` `WaitingForMarkTerm` weak upgrades, `0` faults, `0` leaks, `3/3` negative controls caught).
2. **Track B — Host Simulator Performance (CLI/headless measurement only; excluded from UI):**
   - Recorded on one AMD Ryzen 7 9700X (`Linux 7.0.0-42-generic`, `performance` governor, `rustc 1.100.1`):
     - `lost-object-uaf` (`bench --suite v02`, `15 × 2,000` steps): median **`1,074.83 ns/step`** (`oracle = 53.40 ns/edge`)
     - `nursery-card-table` (`bench --suite v02`, `15 × 2,000` steps): median **`1,641.34 ns/step`** (`oracle = 63.38 ns/edge`)
     - `generational-paced-assist-32` (`bench --suite v02`, `15 × 2,000` steps): median **`6,462.17 ns/step`** (`oracle = 88.01 ns/edge`)
     - `wasm_gzip_bytes`: **`126,081` bytes** (`427,672` bytes uncompressed; `< 153,600`-byte target)
     - `ui_step_commit_ms` (`100` stepped SVG renders at `1440×900`): median **`0.50 ms`** (`min = 0.30 ms`, `IQR = 0.10 ms`, `p95 = 0.80 ms`; `< 2.0 ms` target verified by loopback headless Chromium E2E)

### Design Boundaries & Explicit Constraints
- **Immediate shading only:** Write barriers shade `White -> Gray` atomically on store (`mark_worklist` FIFO); deferred store-buffer queues (`wbBuf`) are omitted so tri-color invariants map 1:1 to heap/root edges.
- **Parked nursery scavenging only:** Major GC is strictly non-moving mark-sweep, and `MinorScavenge` (`promotion_age = 1`) defers while Major GC is in `Marking`, `MarkTerm`, or `Sweep`. This keeps the collector from moving objects while a major sweep is in progress.
- **Counterfactual badge caching:** Recomputing three counterfactual VM runs on every scrubber tick initially pushed stepped UI commits to `2.4 ms` median; caching `(tape, policy)` counterfactual badges in Bank page `121` of the fixed-span WASM engine (and on `SimSession` in native CLI/tests) while updating only the invariant/workspace regions during timeline scrubbing keeps interactive scrubbing well under `2.0 ms`.

## License

MIT — see [`LICENSE`](./LICENSE). Bundled font licenses are in [`web/public/fonts/OFL-LICENSES.txt`](./web/public/fonts/OFL-LICENSES.txt).
