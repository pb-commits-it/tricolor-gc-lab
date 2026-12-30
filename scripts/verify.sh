#!/usr/bin/env bash
set -euo pipefail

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

echo "[1/7] Checking formatting and Clippy lints..."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline --locked -- -D warnings

echo "[2/7] Running workspace unit and regression test suites..."
TEST_OUT="$(mktemp "${TMPDIR:-/tmp}/tricolor-test-out.XXXXXX")"
trap 'rm -f "$TEST_OUT"' EXIT
cargo test --workspace --offline --locked 2>&1 | tee "$TEST_OUT"

python3 - "$TEST_OUT" <<'PY'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
suites = [int(m.group(1)) for m in re.finditer(r"test result: ok\. (\d+) passed; 0 failed;", txt)]
nonzero = [c for c in suites if c > 0]
if len(nonzero) < 9 or sum(suites) == 0:
    raise SystemExit(f"expected >= 9 nonzero Rust test suites, got {suites}")
print(f"verified {sum(suites)} Rust tests across {len(nonzero)} nonzero test binaries")
PY

echo "[3/7] Building path-scrubbed release CLI and verifying corpus + fuzzers..."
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

echo "[4/7] Building path-scrubbed WebAssembly module..."
"$REPO_ROOT/scripts/build-wasm.sh"

echo "[5/7] Running offline web install, typecheck, Vitest parity, and Vite bundle..."
if [ ! -d "$REPO_ROOT/web/node_modules" ]; then
  env -u NODE_ENV npm --prefix "$REPO_ROOT/web" ci --offline --include=dev --no-audit --no-fund
fi
npm --prefix "$REPO_ROOT/web" run typecheck
npm --prefix "$REPO_ROOT/web" test
npm --prefix "$REPO_ROOT/web" run build

echo "[6/7] Running ephemeral 127.0.0.1:0 loopback browser E2E suite..."
npm --prefix "$REPO_ROOT/web" run e2e

echo "[7/7] Auditing release artifacts, CSP, bundled fonts, and host-path hygiene..."
python3 - "$REPO_ROOT" "$CLI_BIN" <<'PY'
import gzip, os, pathlib, re, socket, sys

repo = pathlib.Path(sys.argv[1]).resolve()
cli_bin = pathlib.Path(sys.argv[2]).resolve()
wasm_bin = repo / "web" / "public" / "tricolor_wasm.wasm"
dist_dir = repo / "web" / "dist"

# 1. Bundled fonts + OFL license text & inventory parity
ofl = dist_dir / "fonts" / "OFL-LICENSES.txt"
assert ofl.is_file() and ofl.stat().st_size > 1000, "missing bundled OFL-LICENSES.txt in dist/fonts"
ofl_text = ofl.read_text(encoding="utf-8")
assert "@fontsource/" not in ofl_text, "OFL-LICENSES.txt must not contain @fontsource/ mismatch headers"
assert ".ttf" not in ofl_text, "OFL-LICENSES.txt must not reference unshipped .ttf files"
assert "IBMPlexMono" not in ofl_text and "IBM Corp" not in ofl_text, "OFL-LICENSES.txt must not reference removed IBM Plex Mono"
woff2_files = sorted((dist_dir / "fonts").glob("*.woff2"))
assert len(woff2_files) >= 4, f"expected >= 4 bundled .woff2 fonts, got {len(woff2_files)}"
for wf in woff2_files:
    assert not wf.name.startswith("IBMPlexMono"), f"subsetted font must not be shipped: {wf.name}"
    assert wf.name in ofl_text, f"OFL-LICENSES.txt does not list shipped font {wf.name}"

# 2. WASM size, fixed-span 960/1024 page layout + 0 memory.grow + absence of alloc/free/test hooks
wasm_bytes = wasm_bin.read_bytes()
cli_bytes = cli_bin.read_bytes()
wasm_gz = gzip.compress(wasm_bytes, compresslevel=9)
assert len(wasm_gz) < 153_600, f"gzipped WASM {len(wasm_gz)} B exceeds 153600 B budget"
readme_text = (repo / "README.md").read_text(encoding="utf-8")
size_m = re.search(
    r"`wasm_gzip_bytes`:\s*\*\*`([0-9,]+)` bytes\*\*\s*\(`([0-9,]+)` bytes uncompressed",
    readme_text,
)
assert size_m is not None, "README.md must document wasm_gzip_bytes and uncompressed byte count"
doc_gz = int(size_m.group(1).replace(",", ""))
doc_raw = int(size_m.group(2).replace(",", ""))
assert doc_gz < 153_600, f"README wasm_gzip_bytes {doc_gz} exceeds 153600 B budget"
gz_drift = abs(doc_gz - len(wasm_gz))
raw_drift = abs(doc_raw - len(wasm_bytes))
if os.environ.get("TRICOLOR_EXACT_WASM_README_MATCH") == "1":
    assert gz_drift == 0, f"README wasm_gzip_bytes {doc_gz} != actual {len(wasm_gz)} (drift {gz_drift} B)"
    assert raw_drift == 0, f"README uncompressed WASM {doc_raw} != actual {len(wasm_bytes)} (drift {raw_drift} B)"
else:
    assert gz_drift / len(wasm_gz) <= 0.02, f"README wasm_gzip_bytes {doc_gz} drifted >2% from actual {len(wasm_gz)}"
    assert raw_drift / len(wasm_bytes) <= 0.02, f"README uncompressed WASM {doc_raw} drifted >2% from actual {len(wasm_bytes)}"
for forbidden_hook in (b"fault_inject_test_only", b"bypass_write_barriers_test_only", b"wasm_alloc", b"wasm_free"):
    assert forbidden_hook not in wasm_bytes, f"forbidden symbol {forbidden_hook!r} leaked into release WASM"
    if forbidden_hook in (b"fault_inject_test_only", b"bypass_write_barriers_test_only"):
        assert forbidden_hook not in cli_bytes, f"test hook {forbidden_hook!r} leaked into release CLI"

# Fixed-span binary audit: memory=(960, 1024), __stack_pointer=4194304, zero memory.grow (0x40) opcodes
pos = 8
def uleb():
    global pos
    res, shift = 0, 0
    while True:
        b = wasm_bytes[pos]; pos += 1
        res |= (b & 0x7F) << shift
        if (b & 0x80) == 0: return res
        shift += 7
def sleb():
    global pos
    res, shift = 0, 0
    while True:
        b = wasm_bytes[pos]; pos += 1
        res |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            if b & 0x40: res |= -(1 << shift)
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
            if gi == 0: stack_ptr = val
    elif sid == 10:
        cnt = uleb()
        for _ in range(cnt):
            blen = uleb(); bend = pos + blen
            lcnt = uleb()
            for _ in range(lcnt): uleb(); pos += 1
            while pos < bend:
                op = wasm_bytes[pos]; pos += 1
                if op == 0x40: uleb(); grow_ops += 1
                elif op == 0x3F: uleb()
                elif op in (0x02, 0x03, 0x04):
                    if wasm_bytes[pos] in (0x40, 0x7F, 0x7E, 0x7D, 0x7C, 0x7B, 0x70, 0x6F): pos += 1
                    else: sleb()
                elif op in (0x0C, 0x0D, 0x10, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0xD0, 0xD2): uleb()
                elif op == 0x0E:
                    n = uleb()
                    for _ in range(n + 1): uleb()
                elif op == 0x11: uleb(); uleb()
                elif op == 0x1C: pos += uleb()
                elif 0x28 <= op <= 0x3E: uleb(); uleb()
                elif op in (0x41, 0x42): sleb()
                elif op == 0x43: pos += 4
                elif op == 0x44: pos += 8
                elif op == 0xFC:
                    sub = uleb()
                    if sub in (8, 10, 12, 14): uleb(); uleb()
                    elif sub in (9, 11, 13, 15, 16, 17): uleb()
            pos = bend
    pos = end
assert init_pages == 960 and max_pages == 1024, f"fixed-span memory pages expected (960, 1024), got ({init_pages}, {max_pages})"
assert stack_ptr == 4_194_304, f"fixed-span __stack_pointer expected 4194304, got {stack_ptr}"
assert grow_ops == 0, f"fixed-span forbidden memory.grow opcodes found: {grow_ops}"

# 3. CSP meta tag & external URL scan on dist/
index_html = (dist_dir / "index.html").read_text(encoding="utf-8")
for req_csp in ("Content-Security-Policy", "default-src 'self'", "'wasm-unsafe-eval'", "connect-src 'self'", "object-src 'none'"):
    assert req_csp in index_html, f"missing CSP directive {req_csp} in dist/index.html"

allowed_ns = {"http://www.w3.org/2000/svg", "http://www.w3.org/1999/xlink"}
url_re = re.compile(r"https?://[^\s\"')<>]+")
for p in sorted(dist_dir.rglob("*")):
    if not p.is_file() or p.name == "OFL-LICENSES.txt" or p.suffix in {".woff2", ".wasm"}:
        continue
    txt = p.read_text(encoding="utf-8", errors="ignore")
    for m in url_re.finditer(txt):
        u = m.group(0).rstrip(".,;:")
        if u not in allowed_ns:
            raise SystemExit(f"forbidden external URL in {p.relative_to(repo)}: {u}")

# 4. Binary & bundle host-path scrubbing check (runtime-derived paths/identities)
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
            raise SystemExit(f"host path token leaked in {t.name}")

print(f"artifact scan PASS: wasm_gzip_bytes={len(wasm_gz)}, fonts={len(woff2_files)}, external_urls=0, path_leaks=0")
PY

if command -v gitleaks >/dev/null 2>&1; then
  gitleaks dir --redact --exit-code 1 --no-banner "$REPO_ROOT"
fi

echo "ALL PORTABLE OFFLINE VERIFICATION CHECKS PASSED."
