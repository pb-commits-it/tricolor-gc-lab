#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_AUTO_INSTALL=0

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -e "$REPO_ROOT/.github" ]; then
  echo "error: .github directory must not exist" >&2
  exit 1
fi

FIRST_CORE_LINE="$(head -n 1 "$REPO_ROOT/crates/tricolor-core/src/lib.rs")"
if [ "$FIRST_CORE_LINE" != "#![forbid(unsafe_code)]" ]; then
  echo "error: crates/tricolor-core/src/lib.rs must begin with #![forbid(unsafe_code)]" >&2
  exit 1
fi

VERIFY_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tricolor-verify.XXXXXX")"
cleanup() {
  rm -rf "$VERIFY_TMP_DIR"
}
trap cleanup EXIT

echo "[1/8] Checking formatting and Clippy lints..."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline --locked -- -D warnings

echo "[2/8] Running workspace unit and regression test suites..."
TEST_OUT="$VERIFY_TMP_DIR/cargo-test.out"
cargo test --workspace --offline --locked 2>&1 | tee "$TEST_OUT"

python3 -I -B - "$TEST_OUT" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
suites = [int(m.group(1)) for m in re.finditer(r"test result: ok\. (\d+) passed; 0 failed;", txt)]
nonzero = [c for c in suites if c > 0]
if len(nonzero) < 16 or sum(suites) == 0:
    raise SystemExit(f"expected >= 16 nonzero Rust test suites, got {len(nonzero)} ({suites})")
print(f"verified {sum(suites)} Rust tests across {len(nonzero)} nonzero test binaries")
PY

echo "[3/8] Building path-scrubbed release CLI and verifying corpus + fuzzers..."
CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"
TARGET_DIR_EFF="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
mkdir -p "$TARGET_DIR_EFF"
TARGET_DIR_EFF="$(cd "$TARGET_DIR_EFF" && pwd)"
export CARGO_TARGET_DIR="$TARGET_DIR_EFF"
export CARGO_NET_OFFLINE=true

RUSTFLAGS="--remap-path-prefix=$REPO_ROOT=. --remap-path-prefix=$TARGET_DIR_EFF=/target --remap-path-prefix=$CARGO_HOME_EFF=/cargo --remap-path-prefix=$HOME=/user" \
  cargo build --package tricolor-cli --release --offline --locked

CLI_BIN="$TARGET_DIR_EFF/release/tricolor-cli"
"$CLI_BIN" verify-corpus --fixtures-dir "$REPO_ROOT/fixtures"
"$CLI_BIN" fuzz --seed 0x5EED2026 --completed-schedules 10000 --negative-controls --max-slots 32 --max-steps 512
"$CLI_BIN" fuzz --generational --seed 0x5EED2026 --completed-schedules 5000

echo "[4/8] Running v0.2 barrier, pacer, trace replay/MMU, invariant, stress, and benchmark checks..."
"$CLI_BIN" verify-barriers --json > "$VERIFY_TMP_DIR/verify-barriers.json"
"$CLI_BIN" pace --strategy compare --seed 0x5EED2026 --json > "$VERIFY_TMP_DIR/pace-compare.json"
"$CLI_BIN" trace export --preset lost-object-uaf --barrier dijkstra --out "$VERIFY_TMP_DIR/t1.trace.json" --json > "$VERIFY_TMP_DIR/t1.export.json"

TRACE_ROOT="$(python3 -I -B - "$VERIFY_TMP_DIR/t1.export.json" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
root = data.get("trace_root_digest_hex")
if not isinstance(root, str) or len(root) != 64:
    raise SystemExit(f"invalid trace_root_digest_hex in export output: {root!r}")
print(root)
PY
)"

"$CLI_BIN" trace replay --in "$VERIFY_TMP_DIR/t1.trace.json" --expect-root "$TRACE_ROOT" --json > "$VERIFY_TMP_DIR/t1.replay.json"
"$CLI_BIN" trace analyze --preset lost-object-uaf --barrier dijkstra --windows 4,8,16,32 --json > "$VERIFY_TMP_DIR/t1.analyze.json"
"$CLI_BIN" verify-invariants --seed 0x5EED2026 --schedules-per-cell 32 --exhaustive-depth 20 --json > "$VERIFY_TMP_DIR/verify-invariants.json"
"$CLI_BIN" stress --seed 0x5EED2026 --iterations 128 --negative-controls --json > "$VERIFY_TMP_DIR/stress.json"
"$CLI_BIN" bench --suite v02 --batches 5 --steps-per-batch 500 --warmup-steps 100 --json > "$VERIFY_TMP_DIR/bench-v02.json"

python3 -I -B - "$VERIFY_TMP_DIR" <<'PY'
import json, pathlib, sys
tmp = pathlib.Path(sys.argv[1])
barriers = json.loads((tmp / "verify-barriers.json").read_text(encoding="utf-8"))
if not barriers.get("is_green") or barriers.get("mutants_killed") != 6:
    raise SystemExit(f"verify-barriers failed: {barriers}")
pace = json.loads((tmp / "pace-compare.json").read_text(encoding="utf-8"))
if not pace.get("is_green"):
    raise SystemExit(f"pace compare failed: {pace}")
replay = json.loads((tmp / "t1.replay.json").read_text(encoding="utf-8"))
if not replay.get("verified") or replay.get("expected_root_matched") is not True:
    raise SystemExit(f"trace replay failed: {replay}")
inv = json.loads((tmp / "verify-invariants.json").read_text(encoding="utf-8"))
if not inv.get("is_green"):
    raise SystemExit(f"verify-invariants failed: {inv}")
exh_fams = inv.get("exhaustive_layer", {}).get("sound_families", [])
if len(exh_fams) != 4:
    raise SystemExit(f"expected 4 exhaustive sound families, got {len(exh_fams)}")
for fam in exh_fams:
    if (
        fam.get("mark_term_finishes_observed", 0) < 1
        or fam.get("sweep_slots_observed", 0) < 1
        or fam.get("completed_cycles_observed", 0) < 1
    ):
        raise SystemExit(f"exhaustive layer family did not complete full GC cycle: {fam}")
stress = json.loads((tmp / "stress.json").read_text(encoding="utf-8"))
if not stress.get("is_green"):
    raise SystemExit(f"stress failed: {stress}")
bench = json.loads((tmp / "bench-v02.json").read_text(encoding="utf-8"))
if bench.get("suite") != "v02" or bench.get("all_sound") is not True:
    raise SystemExit(f"bench --suite v02 failed: {bench}")
print("v0.2 CLI suite PASS: barriers=6/6, pacer=green, trace_v2=verified, invariants=green, stress=green, bench_v02=sound")
PY

echo "[5/8] Building path-scrubbed WebAssembly module..."
"$REPO_ROOT/scripts/build-wasm.sh"

echo "[6/8] Running offline web install, typecheck, Vitest parity, and Vite bundle..."
if [ ! -d "$REPO_ROOT/web/node_modules" ]; then
  env -u NODE_ENV npm --prefix "$REPO_ROOT/web" ci --offline --include=dev --no-audit --no-fund
fi
npm --prefix "$REPO_ROOT/web" run typecheck
npm --prefix "$REPO_ROOT/web" test
npm --prefix "$REPO_ROOT/web" run build

echo "[7/8] Running ephemeral 127.0.0.1:0 loopback browser E2E suite..."
npm --prefix "$REPO_ROOT/web" run e2e

echo "[8/8] Auditing release artifacts, CSP, bundled fonts, SVG plates, lockfile, and host-path hygiene..."
python3 -I -B - "$REPO_ROOT" "$CLI_BIN" <<'PY'
import gzip, os, pathlib, re, socket, sys, xml.etree.ElementTree as ET

def fail(msg):
    raise SystemExit(msg)

repo = pathlib.Path(sys.argv[1]).resolve()
cli_bin = pathlib.Path(sys.argv[2]).resolve()
wasm_bin = repo / "web" / "public" / "tricolor_wasm.wasm"
dist_dir = repo / "web" / "dist"

# 1. Bundled fonts + OFL license text & inventory parity
ofl = dist_dir / "fonts" / "OFL-LICENSES.txt"
if not (ofl.is_file() and ofl.stat().st_size > 1000):
    fail("missing bundled OFL-LICENSES.txt in dist/fonts")
ofl_text = ofl.read_text(encoding="utf-8")
if "@fontsource/" in ofl_text:
    fail("OFL-LICENSES.txt must not contain @fontsource/ mismatch headers")
if ".ttf" in ofl_text:
    fail("OFL-LICENSES.txt must not reference unshipped .ttf files")
if "IBMPlexMono" in ofl_text or "IBM Corp" in ofl_text:
    fail("OFL-LICENSES.txt must not reference removed IBM Plex Mono")
woff2_files = sorted((dist_dir / "fonts").glob("*.woff2"))
if len(woff2_files) < 4:
    fail(f"expected >= 4 bundled .woff2 fonts, got {len(woff2_files)}")
for wf in woff2_files:
    if wf.name.startswith("IBMPlexMono"):
        fail(f"subsetted font must not be shipped: {wf.name}")
    if wf.name not in ofl_text:
        fail(f"OFL-LICENSES.txt does not list shipped font {wf.name}")

# 2. WASM size, fixed-span 960/1024 page layout + 0 memory.grow + absence of alloc/free/test hooks
wasm_bytes = wasm_bin.read_bytes()
cli_bytes = cli_bin.read_bytes()
wasm_gz = gzip.compress(wasm_bytes, compresslevel=9)
if len(wasm_gz) >= 153_600:
    fail(f"gzipped WASM {len(wasm_gz)} B exceeds 153600 B budget")
readme_text = (repo / "README.md").read_text(encoding="utf-8")
size_m = re.search(
    r"`wasm_gzip_bytes`:\s*\*\*`([0-9,]+)` bytes\*\*\s*\(`([0-9,]+)` bytes uncompressed",
    readme_text,
)
if size_m is None:
    fail("README.md must document wasm_gzip_bytes and uncompressed byte count")
doc_gz = int(size_m.group(1).replace(",", ""))
doc_raw = int(size_m.group(2).replace(",", ""))
if doc_gz >= 153_600:
    fail(f"README wasm_gzip_bytes {doc_gz} exceeds 153600 B budget")
gz_drift = abs(doc_gz - len(wasm_gz))
raw_drift = abs(doc_raw - len(wasm_bytes))
if os.environ.get("TRICOLOR_EXACT_WASM_README_MATCH") == "1":
    if gz_drift != 0:
        fail(f"README wasm_gzip_bytes {doc_gz} != actual {len(wasm_gz)} (drift {gz_drift} B)")
    if raw_drift != 0:
        fail(f"README uncompressed WASM {doc_raw} != actual {len(wasm_bytes)} (drift {raw_drift} B)")
else:
    if gz_drift / len(wasm_gz) > 0.02:
        fail(f"README wasm_gzip_bytes {doc_gz} drifted >2% from actual {len(wasm_gz)}")
    if raw_drift / len(wasm_bytes) > 0.02:
        fail(f"README uncompressed WASM {doc_raw} drifted >2% from actual {len(wasm_bytes)}")
for forbidden_hook in (b"fault_inject_test_only", b"bypass_write_barriers_test_only", b"wasm_alloc", b"wasm_free"):
    if forbidden_hook in wasm_bytes:
        fail(f"forbidden symbol {forbidden_hook!r} leaked into release WASM")
    if forbidden_hook in (b"fault_inject_test_only", b"bypass_write_barriers_test_only"):
        if forbidden_hook in cli_bytes:
            fail(f"test hook {forbidden_hook!r} leaked into release CLI")

# Fixed-span binary audit: memory=(960, 1024), __stack_pointer=4194304, zero memory.grow (0x40) opcodes
pos = 8
def uleb():
    global pos
    res, shift = 0, 0
    while True:
        b = wasm_bytes[pos]; pos += 1
        res |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return res
        shift += 7

def sleb():
    global pos
    res, shift = 0, 0
    while True:
        b = wasm_bytes[pos]; pos += 1
        res |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            if b & 0x40:
                res |= -(1 << shift)
            return res

init_pages, max_pages, stack_ptr, grow_ops = None, None, None, 0
while pos < len(wasm_bytes):
    sid = wasm_bytes[pos]; pos += 1
    slen = uleb()
    end = pos + slen
    if sid == 5:
        uleb(); fl = uleb(); init_pages = uleb()
        max_pages = uleb() if (fl & 1) else None
    elif sid == 6:
        cnt = uleb()
        for gi in range(cnt):
            pos += 2; op = wasm_bytes[pos]; pos += 1
            val = sleb() if op in (0x41, 0x42) else None
            pos += 1
            if gi == 0:
                stack_ptr = val
    elif sid == 10:
        cnt = uleb()
        for _ in range(cnt):
            blen = uleb(); bend = pos + blen
            lcnt = uleb()
            for _ in range(lcnt):
                uleb(); pos += 1
            while pos < bend:
                op = wasm_bytes[pos]; pos += 1
                if op == 0x40:
                    uleb(); grow_ops += 1
                elif op == 0x3F:
                    uleb()
                elif op in (0x02, 0x03, 0x04):
                    if wasm_bytes[pos] in (0x40, 0x7F, 0x7E, 0x7D, 0x7C, 0x7B, 0x70, 0x6F):
                        pos += 1
                    else:
                        sleb()
                elif op in (0x0C, 0x0D, 0x10, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0xD0, 0xD2):
                    uleb()
                elif op == 0x0E:
                    n = uleb()
                    for _ in range(n + 1):
                        uleb()
                elif op == 0x11:
                    uleb(); uleb()
                elif op == 0x1C:
                    pos += uleb()
                elif 0x28 <= op <= 0x3E:
                    uleb(); uleb()
                elif op in (0x41, 0x42):
                    sleb()
                elif op == 0x43:
                    pos += 4
                elif op == 0x44:
                    pos += 8
                elif op == 0xFC:
                    sub = uleb()
                    if sub in (8, 10, 12, 14):
                        uleb(); uleb()
                    elif sub in (9, 11, 13, 15, 16, 17):
                        uleb()
            pos = bend
    pos = end
if init_pages != 960 or max_pages != 1024:
    fail(f"fixed-span memory pages expected (960, 1024), got ({init_pages}, {max_pages})")
if stack_ptr != 4_194_304:
    fail(f"fixed-span __stack_pointer expected 4194304, got {stack_ptr}")
if grow_ops != 0:
    fail(f"fixed-span forbidden memory.grow opcodes found: {grow_ops}")

# 3. CSP meta tag & external URL scan on dist/
index_html = (dist_dir / "index.html").read_text(encoding="utf-8")
for req_csp in ("Content-Security-Policy", "default-src 'self'", "'wasm-unsafe-eval'", "connect-src 'self'", "object-src 'none'"):
    if req_csp not in index_html:
        fail(f"missing CSP directive {req_csp} in dist/index.html")

allowed_ns = {"http://www.w3.org/2000/svg", "http://www.w3.org/1999/xlink"}
url_re = re.compile(r"https?://[^\s\"')<>]+")
for p in sorted(dist_dir.rglob("*")):
    if not p.is_file() or p.name == "OFL-LICENSES.txt" or p.suffix in {".woff2", ".wasm"}:
        continue
    txt = p.read_text(encoding="utf-8", errors="ignore")
    for m in url_re.finditer(txt):
        u = m.group(0).rstrip(".,;:")
        if u not in allowed_ns:
            fail(f"forbidden external URL in {p.relative_to(repo)}: {u}")

# 4. Offline SVG plate XML & security hygiene audit
svg_dir = repo / "docs" / "assets"
expected_svgs = (
    "tricolor-v02-architecture.svg",
    "tricolor-v02-pause-and-barrier-matrix.svg",
)
for svg_name in expected_svgs:
    svg_path = svg_dir / svg_name
    if not svg_path.is_file():
        fail(f"missing SVG plate: docs/assets/{svg_name}")
    svg_txt = svg_path.read_text(encoding="utf-8")
    root_el = ET.fromstring(svg_txt)
    if not root_el.tag.endswith("svg"):
        fail(f"invalid root SVG element in {svg_name}: {root_el.tag}")
    low_svg = svg_txt.lower()
    if "<script" in low_svg or "<foreignobject" in low_svg:
        fail(f"forbidden script or foreignObject element in {svg_name}")
    for m in url_re.finditer(svg_txt):
        u = m.group(0).rstrip(".,;:")
        if u not in allowed_ns:
            fail(f"forbidden external URL in {svg_name}: {u}")

# 5. Cargo.lock zero external crate dependency audit
cargo_lock = (repo / "Cargo.lock").read_text(encoding="utf-8")
if "source =" in cargo_lock:
    fail("Cargo.lock must not contain external crate `source =` entries")

# 6. Binary & bundle host-path scrubbing check (runtime-derived paths/identities)
home_bytes = os.path.expanduser("~").encode("utf-8")
host_str = socket.gethostname().strip()
bad_tokens = [b"/home/", b"/Users/", home_bytes]
if host_str and host_str.lower() not in {"localhost", "linux"} and len(host_str) >= 4:
    bad_tokens.append(host_str.encode("utf-8"))

targets = [cli_bin, wasm_bin] + [p for p in dist_dir.rglob("*") if p.is_file()]
for t in targets:
    raw = t.read_bytes()
    for tok in bad_tokens:
        if tok and tok in raw:
            fail(f"host path token leaked in {t.name}")

print(f"artifact scan PASS: wasm_gzip_bytes={len(wasm_gz)}, fonts={len(woff2_files)}, svgs={len(expected_svgs)}, external_urls=0, path_leaks=0")
PY

if command -v gitleaks >/dev/null 2>&1; then
  gitleaks dir --redact --exit-code 1 --no-banner "$REPO_ROOT"
fi

echo "ALL PORTABLE OFFLINE VERIFICATION CHECKS PASSED."
