# tricolor-gc-lab

Step-accurate simulator for concurrent tri-color mark-sweep garbage collection, write barriers, generational card tables, and cooperative safepoints.

`tricolor-gc-lab` models an explicit finite capability pointer machine in pure safe Rust (`#![forbid(unsafe_code)]` in `tricolor-core`), compiled natively to `tricolor-cli` and to 32-bit `wasm32-unknown-unknown` for an offline static browser visualizer served over `127.0.0.1` loopback. It never inspects or hooks into host JavaScript, WebAssembly, Rust, or OS allocators.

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

## Formal Pointer-Machine & Two-Oracle Architecture

- **Bounded Slot/Epoch Arena (`crates/tricolor-core/src/arena.rs`):** Objects live in indexed slots (`<= 64` in visual mode; `<= 4,096` in headless CLI/fuzz mode). Every allocation receives a fat capability `ObjRef { slot: u16, epoch: u32 }` (with per-slot monotonic `next_epoch` catching ABA slot reuse in `F6`) plus a global monotonic `alloc_seq: u32`.
- **Capability-Legal Mutator Discipline:** `1..=2` cooperative fibers (`M0`, `M1`) execute unbarriered register ops (`LoadGlobal`, `LoadField`, `ClearReg`), barriered heap/global stores (`StoreField`, `StoreGlobal`), `Alloc`, `ComputeStep`, and explicit `PollSafepoint`. Arbitrary raw slot injection is impossible in both the UI and the fuzzer, guaranteeing non-resurrection of unreachable objects.
- **Type-Isolated Collector-Blind `SafetyOracle` (`oracle.rs`) vs Root-Aware `InvariantMonitor` (`monitor.rs`):**
  - `SafetyOracle::check_step_safety(&PureHeapView)` accepts a view that omits all collector colors, worklists, card bits, and forwarding tables by Rust type construction. It runs BFS reachability after **every** atomic micro-op `t`, paired with an observational `PureHeapView(t - 1)` pre-sweep cross-check (`F1`, `F9`).
  - Only *after* `SafetyOracle` flags a `BadReachableRef` does `FaultClassifier` (`classifier.rs`) inspect `SlotAuditLog` to label `SweptLiveObject` vs `StaleUnforwardedRef`.
  - `InvariantMonitor` separately evaluates root-aware Strong/Weak tri-color invariants (treating unscanned fibers and `rescan = true` pre-termination fibers as `GrayRoot` protectors), card-table coverage, and cycle-end floating-garbage admissibility (`PrecisionFault` check).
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

---

## Reproducible Verification & Usage

### Full Offline Clean-Clone Verification
Runs `cargo fmt --check`, strict `clippy -D warnings`, all unit/regression suites, `17/17` golden corpus verification (`F1`–`F12`), `10,000` completed non-generational fuzz schedules + `24/24` negative controls, `5,000` completed generational fuzz cycles, fixed-span `wasm32` build (`960` initial / `1,024` max linear-memory pages = `60 MiB` usable / `64 MiB` max, `0` `memory.grow`, `4 × 8 MiB` fixed history banks = `32 MiB` history cap), TypeScript check, Vitest CLI-vs-WASM `BLAKE3-256` parity, Vite bundle, ephemeral `127.0.0.1:0` headless Chromium E2E (`puppeteer-core` + `axe-core` WCAG AA audit), and binary path-leak scan:

```bash
./scripts/verify.sh
./scripts/clean-clone-check.sh
```

*(Optional networked advisory check, never called by `verify.sh`: `./scripts/audit-online.sh`.)*

### Headless CLI (`tricolor-cli`)

```bash
# Run T1 under None vs Yuasa barrier with counterfactual (fiber, op_idx) diff
cargo run --release -p tricolor-cli --locked -- run \
  --preset lost-object-uaf --barrier none --compare-barrier yuasa --json

# Verify all 17 golden deterministic fixtures (53 policy runs, 5 counterfactuals, 24 unsound cells)
cargo run --release -p tricolor-cli --locked -- verify-corpus --fixtures-dir ./fixtures

# Seeded SplitMix64 schedule fuzzers (non-generational 40-cell + generational nursery/card-table)
cargo run --release -p tricolor-cli --locked -- fuzz \
  --seed 0x5EED2026 --completed-schedules 10000 --negative-controls --max-slots 32 --max-steps 512 --json
cargo run --release -p tricolor-cli --locked -- fuzz \
  --generational --seed 0x5EED2026 --completed-schedules 5000 --json

# Track B CLI-only host simulator throughput benchmark (N=30 batches x 5,000 steps after 500 warmup steps)
cargo run --release -p tricolor-cli --locked -- bench \
  --preset nursery-card-table --batches 30 --steps-per-batch 5000 --warmup-steps 500 --json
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
2. **Track B — Host Simulator Performance (CLI/headless measurement only; excluded from UI):**
   - Recorded on one AMD Ryzen 7 9700X (`Linux 7.0.0-42-generic`, `performance` governor, `rustc` version `1.100.1`, headless Chrome version `159.0.8154.58`, `N = 30` batches of `5,000` steps after `500` warmup steps):
     - `vm_step_ns_per_op`: median **`1,118.78 ns`** (`min = 1,068.26 ns`, `IQR = 32.19 ns`, `p95 = 1,154.82 ns`)
     - `oracle_ns_per_visited_edge`: median **`50.26 ns`** (`min = 46.37 ns`, `IQR = 2.79 ns`, `p95 = 55.20 ns`)
     - `wasm_gzip_bytes`: **`126,082` bytes** (`427,677` bytes uncompressed; `< 153,600`-byte target)
     - `ui_step_commit_ms` (`100` stepped SVG renders at `1440×900`): median **`0.70 ms`** (`min = 0.30 ms`, `IQR = 0.30 ms`, `p95 = 1.10 ms`; `< 2.0 ms` target)

### Design Boundaries & Explicit Constraints
- **Immediate shading only:** Write barriers shade `White -> Gray` atomically on store (`mark_worklist` FIFO); deferred store-buffer queues (`wbBuf`) are omitted so tri-color invariants map 1:1 to heap/root edges.
- **Parked nursery scavenging only:** Major GC is strictly non-moving mark-sweep, and `MinorScavenge` (`promotion_age = 1`) defers while Major GC is in `Marking`, `MarkTerm`, or `Sweep`. This keeps the collector from moving objects while a major sweep is in progress.
- **Counterfactual badge caching:** Recomputing three counterfactual VM runs on every scrubber tick initially pushed stepped UI commits to `2.4 ms` median; caching `(tape, policy)` counterfactual badges in Bank page `121` of the fixed-span WASM engine (and on `SimSession` in native CLI/tests) while updating only the invariant/workspace regions during timeline scrubbing reduced median commit latency to `0.70 ms`.

## License

MIT — see [`LICENSE`](./LICENSE). Bundled font licenses are in [`web/public/fonts/OFL-LICENSES.txt`](./web/public/fonts/OFL-LICENSES.txt).
