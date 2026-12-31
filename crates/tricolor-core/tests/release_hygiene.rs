#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .expect("CARGO_MANIFEST_DIR must be set at test runtime");
    PathBuf::from(manifest_dir)
        .join("../..")
        .canonicalize()
        .expect("canonicalize repository root")
}

#[test]
fn no_github_dir_and_hardened_scripts() {
    let root = repo_root();
    assert!(
        !root.join(".github").exists(),
        ".github directory must not exist in repository"
    );

    let verify_sh = fs::read_to_string(root.join("scripts/verify.sh")).expect("read verify.sh");
    assert!(
        !verify_sh.contains(".github/workflows"),
        "scripts/verify.sh must forbid the entire .github directory, not only .github/workflows"
    );
    assert!(
        verify_sh.contains("\"$REPO_ROOT/.github\""),
        "scripts/verify.sh must check for $REPO_ROOT/.github"
    );
    assert!(
        verify_sh.contains("export CARGO_TARGET_DIR=\"$TARGET_DIR_EFF\""),
        "scripts/verify.sh must canonicalize and export CARGO_TARGET_DIR"
    );
    assert!(
        verify_sh.contains("export CARGO_NET_OFFLINE=true"),
        "scripts/verify.sh must export CARGO_NET_OFFLINE=true"
    );
    assert!(
        verify_sh.contains("--remap-path-prefix=$TARGET_DIR_EFF=/target"),
        "scripts/verify.sh must remap CARGO_TARGET_DIR in RUSTFLAGS"
    );

    let build_wasm_sh =
        fs::read_to_string(root.join("scripts/build-wasm.sh")).expect("read build-wasm.sh");
    assert!(
        build_wasm_sh.contains("export CARGO_TARGET_DIR=\"$TARGET_DIR_EFF\""),
        "scripts/build-wasm.sh must canonicalize and export CARGO_TARGET_DIR"
    );
    assert!(
        build_wasm_sh.contains("export CARGO_NET_OFFLINE=true"),
        "scripts/build-wasm.sh must export CARGO_NET_OFFLINE=true"
    );
    assert!(
        build_wasm_sh.contains("--remap-path-prefix=$TARGET_DIR_EFF=/target"),
        "scripts/build-wasm.sh must remap CARGO_TARGET_DIR in RUSTFLAGS"
    );
}

#[test]
fn ui_modal_copy_and_e2e_hardening() {
    let root = repo_root();

    let main_ts = fs::read_to_string(root.join("web/src/main.ts")).expect("read web/src/main.ts");
    assert!(
        main_ts.contains(
            "Arbitrary slot injection is forbidden. Select an instruction using references currently held in fiber registers or globals"
        ),
        "web/src/main.ts must display the clean capability-legal edit modal notice"
    );

    let e2e_mjs = fs::read_to_string(root.join("web/tests/e2e/runLoopbackE2e.mjs"))
        .expect("read runLoopbackE2e.mjs");
    assert!(
        e2e_mjs.contains("\"--password-store=basic\""),
        "runLoopbackE2e.mjs must pass --password-store=basic to headless Chrome"
    );
    assert!(
        e2e_mjs.contains("\"--use-mock-keychain\""),
        "runLoopbackE2e.mjs must pass --use-mock-keychain to headless Chrome"
    );
    assert!(
        e2e_mjs.contains("pinned_digests:"),
        "runLoopbackE2e.mjs must emit pinned_digests in its JSON summary"
    );
    assert!(
        e2e_mjs.contains("Arbitrary slot injection is forbidden."),
        "runLoopbackE2e.mjs must verify the capability-legal edit modal notice"
    );
}

#[test]
fn bundled_fonts_and_ofl_inventory_hygiene() {
    let root = repo_root();
    let fonts_dir = root.join("web/public/fonts");

    let mut woff2_names: Vec<String> = fs::read_dir(&fonts_dir)
        .expect("read web/public/fonts")
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            name.ends_with(".woff2").then_some(name)
        })
        .collect();
    woff2_names.sort();

    let expected_fonts = [
        "InstrumentSerif-Italic.woff2",
        "InstrumentSerif-Regular.woff2",
        "InterTight-Regular.woff2",
        "InterTight-SemiBold.woff2",
    ];
    assert_eq!(
        woff2_names.len(),
        4,
        "expected exactly 4 bundled .woff2 fonts, found {:?}",
        woff2_names
    );
    assert_eq!(woff2_names, expected_fonts);

    for name in &woff2_names {
        assert!(
            !name.to_ascii_lowercase().contains("mono"),
            "monospace font binary must not be bundled: {name}"
        );
    }

    let ofl_text =
        fs::read_to_string(fonts_dir.join("OFL-LICENSES.txt")).expect("read OFL-LICENSES.txt");
    assert!(
        ofl_text.len() > 1000,
        "OFL-LICENSES.txt must contain the complete license text"
    );
    assert!(
        !ofl_text.contains("@fontsource/"),
        "OFL-LICENSES.txt must not contain @fontsource/ mismatch lines"
    );
    assert!(
        !ofl_text.contains(".ttf"),
        "OFL-LICENSES.txt must not list unshipped .ttf filenames"
    );
    assert!(
        !ofl_text.to_ascii_lowercase().contains("mono"),
        "OFL-LICENSES.txt must not list unshipped monospace fonts"
    );
    for name in &woff2_names {
        assert!(
            ofl_text.contains(name),
            "OFL-LICENSES.txt must list shipped font {name}"
        );
    }

    let tokens_css =
        fs::read_to_string(root.join("web/src/styles/tokens.css")).expect("read tokens.css");
    assert!(
        tokens_css
            .contains("font-family: ui-monospace, \"SFMono-Regular\", Menlo, Consolas, monospace;"),
        "tokens.css must configure the system monospace font stack"
    );
}

#[test]
fn zero_external_deps_and_descriptive_test_suite_layout() {
    let root = repo_root();

    // 1. Cargo.lock contains only the 3 workspace crates and zero external crates.
    let cargo_lock = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    let mut locked_packages: Vec<String> = Vec::new();
    let mut in_package = false;
    for line in cargo_lock.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            in_package = true;
            continue;
        }
        if in_package {
            if let Some(rest) = trimmed.strip_prefix("name = \"") {
                if let Some(name) = rest.strip_suffix('"') {
                    locked_packages.push(name.to_string());
                    in_package = false;
                }
            }
        }
    }
    locked_packages.sort();
    assert_eq!(
        locked_packages,
        ["tricolor-cli", "tricolor-core", "tricolor-wasm"],
        "Cargo.lock must contain only the 3 workspace crates"
    );
    assert!(
        !cargo_lock.contains("source ="),
        "Cargo.lock must not depend on external registry or git crates"
    );

    // 2. web/package.json has zero runtime dependencies and MIT license metadata.
    let pkg_json =
        fs::read_to_string(root.join("web/package.json")).expect("read web/package.json");
    assert!(
        pkg_json.contains("\"license\": \"MIT\""),
        "web/package.json must declare MIT license"
    );
    if let Some(pos) = pkg_json.find("\"dependencies\"") {
        let tail = pkg_json[pos + "\"dependencies\"".len()..].trim_start();
        let after_colon = tail
            .strip_prefix(':')
            .expect("valid JSON colon after dependencies")
            .trim_start();
        let after_open = after_colon
            .strip_prefix('{')
            .expect("dependencies must be a JSON object")
            .trim_start();
        assert!(
            after_open.starts_with('}'),
            "web/package.json runtime dependencies must be empty"
        );
    }
    assert!(root.join("LICENSE").is_file(), "root LICENSE must exist");

    // 3. Descriptive domain-named Rust and Web test files exist (>= 9 Rust test targets total).
    let tests_dir = root.join("crates/tricolor-core/tests");
    let expected_integration_tests = [
        "adversarial_weak_finalizer_stress.rs",
        "barrier_mutant_verifier_regression.rs",
        "benchmark_and_packaging_regression.rs",
        "core_mark_sweep_regression.rs",
        "fixed_span_engine_acceptance.rs",
        "generational_nursery_regression.rs",
        "generational_pacer_regression.rs",
        "invariant_verifier_regression.rs",
        "release_hygiene.rs",
        "safepoint_and_fuzzer_regression.rs",
        "session_edit_and_bounds.rs",
        "trace_replay_and_latency_regression.rs",
        "ui_session_regression.rs",
    ];
    let mut actual_integration_tests: Vec<String> = fs::read_dir(&tests_dir)
        .expect("read crates/tricolor-core/tests")
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            name.ends_with(".rs").then_some(name)
        })
        .collect();
    actual_integration_tests.sort();
    assert_eq!(
        actual_integration_tests, expected_integration_tests,
        "integration test files must match the descriptive domain-named test suite"
    );
    for name in &actual_integration_tests {
        let body = fs::read_to_string(tests_dir.join(name)).expect("read integration test file");
        assert!(
            body.contains("#[test]"),
            "integration test file {name} must contain at least one #[test]"
        );
    }

    let unit_test_crates = [
        "crates/tricolor-core/src/lib.rs",
        "crates/tricolor-cli/src/main.rs",
        "crates/tricolor-wasm/src/lib.rs",
    ];
    for rel in unit_test_crates {
        assert!(root.join(rel).is_file(), "missing workspace crate {rel}");
    }
    assert!(
        actual_integration_tests.len() + unit_test_crates.len() >= 9,
        "workspace must maintain >= 9 nonzero Rust test targets"
    );

    assert!(
        root.join("web/tests/unit/fixedSpanEngineAcceptance.test.ts")
            .is_file(),
        "missing web/tests/unit/fixedSpanEngineAcceptance.test.ts"
    );
    assert!(
        root.join("web/tests/unit/wasmParity.test.ts").is_file(),
        "missing web/tests/unit/wasmParity.test.ts"
    );
}

#[test]
fn verify_sh_single_trap_and_zero_python_ast_asserts() {
    let root = repo_root();
    let verify_sh = fs::read_to_string(root.join("scripts/verify.sh")).expect("read verify.sh");

    assert!(
        verify_sh.contains("export PATH=\"$HOME/.cargo/bin:$PATH\""),
        "scripts/verify.sh must export ~/.cargo/bin on PATH"
    );
    assert!(
        verify_sh.contains("export RUSTUP_AUTO_INSTALL=0"),
        "scripts/verify.sh must export RUSTUP_AUTO_INSTALL=0"
    );

    let exit_traps: Vec<&str> = verify_sh
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("trap ") && l.contains("EXIT"))
        .collect();
    assert_eq!(
        exit_traps.len(),
        1,
        "scripts/verify.sh must register strictly one EXIT trap, found: {:?}",
        exit_traps
    );

    let audit_py = r##"
import ast, pathlib, re, sys

repo = pathlib.Path(sys.argv[1]).resolve()
checked_blocks = 0

for py_file in sorted(repo.rglob("*.py")):
    if ".git" in py_file.parts or "node_modules" in py_file.parts or "target" in py_file.parts:
        continue
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            raise SystemExit(f"ast.Assert found in {py_file.relative_to(repo)}:{node.lineno}")
    checked_blocks += 1

scripts_dir = repo / "scripts"
total_invocations = 0
total_heredocs = 0

for sh_file in sorted(scripts_dir.glob("*.sh")):
    txt = sh_file.read_text(encoding="utf-8")
    heredocs = list(re.finditer(r"<<'PY'\n(.*?)\nPY", txt, flags=re.DOTALL))
    # Strip heredoc bodies before counting shell-level python3 invocations
    shell_only = re.sub(r"<<'PY'\n.*?\nPY", "<<'PY'\nPY", txt, flags=re.DOTALL)
    invocations = []
    for lineno, line in enumerate(shell_only.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.search(r"\bpython3\b", stripped):
            invocations.append((lineno, stripped))
            if "python3 -I -B" not in stripped:
                raise SystemExit(f"{sh_file.name}:{lineno} must invoke python3 with -I -B: {stripped}")
            if "<<'PY'" not in stripped:
                raise SystemExit(f"{sh_file.name}:{lineno} must use <<'PY' heredoc: {stripped}")
    if len(invocations) != len(heredocs):
        raise SystemExit(
            f"{sh_file.name}: python3 invocation count ({len(invocations)}) != parsed heredoc count ({len(heredocs)})"
        )
    for idx, m in enumerate(heredocs, 1):
        tree = ast.parse(m.group(1), filename=f"{sh_file.name}#heredoc{idx}")
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                raise SystemExit(f"ast.Assert found in {sh_file.name} heredoc {idx} line {node.lineno}")
        checked_blocks += 1
    total_invocations += len(invocations)
    total_heredocs += len(heredocs)

if total_invocations == 0 or total_invocations != total_heredocs:
    raise SystemExit(f"unexpected python3 invocation/heredoc counts: {total_invocations} vs {total_heredocs}")
print(f"OK invocations={total_invocations} parsed_blocks={checked_blocks}")
"##;

    let out = Command::new("python3")
        .args(["-I", "-B", "-c", audit_py])
        .arg(&root)
        .output()
        .expect("invoke python3 AST zero-assert audit");
    assert!(
        out.status.success(),
        "AST zero-assert audit failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn verify_sh_stage8_rejects_negative_fixtures_under_python_double_o() {
    let root = repo_root();
    let verify_sh = fs::read_to_string(root.join("scripts/verify.sh")).expect("read verify.sh");

    // Extract the final <<'PY' ... PY heredoc (Stage [8/8] artifact audit script).
    let marker_start = "<<'PY'\n";
    let marker_end = "\nPY\n";
    let last_start = verify_sh
        .rfind(marker_start)
        .expect("stage 8 python heredoc start")
        + marker_start.len();
    let tail = &verify_sh[last_start..];
    let rel_end = tail.find(marker_end).expect("stage 8 python heredoc end");
    let stage8_script = &tail[..rel_end];

    // Ephemeral scratch workspace cleaned up before return.
    let scratch = std::env::temp_dir().join(format!(
        "tricolor-stage8-neg-fixtures-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&scratch);

    // Helper script to write a valid minimal fixed-span WASM binary + exact README gzip size,
    // verify the positive control passes under python3 -I -B -OO, and then verify each single-
    // property negative fixture fails with its specific error message under python3 -I -B -OO.
    let driver_py = r##"
import gzip, pathlib, shutil, subprocess, sys

real_repo = pathlib.Path(sys.argv[1]).resolve()
scratch = pathlib.Path(sys.argv[2]).resolve()
stage8_path = scratch / "stage8.py"

def build_minimal_wasm(include_memory_grow: bool) -> bytes:
    header = b"\x00asm\x01\x00\x00\x00"
    sec_type = bytes([0x01, 0x04, 0x01, 0x60, 0x00, 0x00])
    sec_func = bytes([0x03, 0x02, 0x01, 0x00])
    # Memory: count=1, flags=1 (has max), init=960 (0xc0 0x07), max=1024 (0x80 0x08)
    sec_mem = bytes([0x05, 0x06, 0x01, 0x01, 0xC0, 0x07, 0x80, 0x08])
    # Global 0: mutable i32 = 4194304 (sleb128: 0x80 0x80 0x80 0x02)
    sec_glob = bytes([0x06, 0x09, 0x01, 0x7F, 0x01, 0x41, 0x80, 0x80, 0x80, 0x02, 0x0B])
    if include_memory_grow:
        # 1 function body: 0 locals, i32.const 1, memory.grow 0 (0x40 0x00), drop (0x1a), end (0x0b)
        sec_code = bytes([0x0A, 0x09, 0x01, 0x07, 0x00, 0x41, 0x01, 0x40, 0x00, 0x1A, 0x0B])
    else:
        # 1 function body: 0 locals, end (0x0b)
        sec_code = bytes([0x0A, 0x04, 0x01, 0x02, 0x00, 0x0B])
    return header + sec_type + sec_func + sec_mem + sec_glob + sec_code

def readme_for_wasm(wasm_raw: bytes, gz_override=None) -> str:
    gz_len = len(gzip.compress(wasm_raw, compresslevel=9)) if gz_override is None else gz_override
    return f"- `wasm_gzip_bytes`: **`{gz_len:,}` bytes** (`{len(wasm_raw):,}` bytes uncompressed; `< 153,600`-byte target)\n"

def create_passing_fixture(base_dir: pathlib.Path, wasm_raw: bytes):
    (base_dir / "web" / "public").mkdir(parents=True, exist_ok=True)
    (base_dir / "web" / "dist" / "fonts").mkdir(parents=True, exist_ok=True)
    (base_dir / "docs" / "assets").mkdir(parents=True, exist_ok=True)
    for f in (real_repo / "web" / "public" / "fonts").iterdir():
        shutil.copy2(f, base_dir / "web" / "dist" / "fonts" / f.name)
    for f in (real_repo / "docs" / "assets").glob("*.svg"):
        shutil.copy2(f, base_dir / "docs" / "assets" / f.name)
    shutil.copy2(real_repo / "Cargo.lock", base_dir / "Cargo.lock")
    (base_dir / "web" / "public" / "tricolor_wasm.wasm").write_bytes(wasm_raw)
    (base_dir / "README.md").write_text(readme_for_wasm(wasm_raw), encoding="utf-8")
    (base_dir / "web" / "dist" / "index.html").write_text(
        "<!doctype html><meta http-equiv=\"Content-Security-Policy\" "
        "content=\"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; "
        "connect-src 'self'; object-src 'none'\"><title>ok</title>\n",
        encoding="utf-8",
    )
    cli_bin = base_dir / "dummy-cli"
    cli_bin.write_bytes(b"clean-dummy-cli-binary\n")
    return cli_bin

def run_stage8(base_dir: pathlib.Path, cli_bin: pathlib.Path):
    env = {"PATH": "/usr/bin:/bin"}
    return subprocess.run(
        ["python3", "-I", "-B", "-OO", str(stage8_path), str(base_dir), str(cli_bin)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

# Positive control: full artifact set MUST exit 0 under python3 -I -B -OO
clean_wasm = build_minimal_wasm(include_memory_grow=False)
pos_dir = scratch / "pos"
pos_cli = create_passing_fixture(pos_dir, clean_wasm)
pos_res = run_stage8(pos_dir, pos_cli)
if pos_res.returncode != 0:
    raise SystemExit(f"positive control failed under -OO: rc={pos_res.returncode}\n{pos_res.stderr}")

# Negative fixture 1: mutate ONLY WASM to include 1 memory.grow opcode (keeping README size matched)
grow_wasm = build_minimal_wasm(include_memory_grow=True)
neg1_dir = scratch / "neg_grow"
neg1_cli = create_passing_fixture(neg1_dir, grow_wasm)
neg1_res = run_stage8(neg1_dir, neg1_cli)
if neg1_res.returncode == 0 or "fixed-span forbidden memory.grow opcodes found: 1" not in neg1_res.stderr:
    raise SystemExit(f"neg_grow did not fail with expected message under -OO: rc={neg1_res.returncode}, stderr={neg1_res.stderr!r}")

# Negative fixture 2: mutate ONLY README.md wasm_gzip_bytes to drift >2%
neg2_dir = scratch / "neg_readme"
neg2_cli = create_passing_fixture(neg2_dir, clean_wasm)
(neg2_dir / "README.md").write_text(readme_for_wasm(clean_wasm, gz_override=100_000), encoding="utf-8")
neg2_res = run_stage8(neg2_dir, neg2_cli)
if neg2_res.returncode == 0 or "drifted >2%" not in neg2_res.stderr:
    raise SystemExit(f"neg_readme did not fail with expected message under -OO: rc={neg2_res.returncode}, stderr={neg2_res.stderr!r}")

# Negative fixture 3: mutate ONLY dist/index.html to add a forbidden external URL
neg3_dir = scratch / "neg_url"
neg3_cli = create_passing_fixture(neg3_dir, clean_wasm)
idx_path = neg3_dir / "web" / "dist" / "index.html"
idx_path.write_text(idx_path.read_text(encoding="utf-8") + "<script src=\"https://example.invalid/x.js\"></script>\n", encoding="utf-8")
neg3_res = run_stage8(neg3_dir, neg3_cli)
if neg3_res.returncode == 0 or "forbidden external URL" not in neg3_res.stderr:
    raise SystemExit(f"neg_url did not fail with expected message under -OO: rc={neg3_res.returncode}, stderr={neg3_res.stderr!r}")

print("OK: positive control + 3 single-mutation negative fixtures verified under python3 -I -B -OO")
"##;

    fs::create_dir_all(&scratch).expect("create scratch dir");
    fs::write(scratch.join("stage8.py"), stage8_script).expect("write extracted stage 8 script");

    let out = Command::new("python3")
        .args(["-I", "-B", "-c", driver_py])
        .arg(&root)
        .arg(&scratch)
        .env_remove("TRICOLOR_EXACT_WASM_README_MATCH")
        .output()
        .expect("run -OO negative fixture harness");

    let _ = fs::remove_dir_all(&scratch);

    assert!(
        out.status.success(),
        "stage 8 -OO negative-fixture verification failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn v02_version_msrv_svg_hygiene_and_optional_strict_tree_allowlist() {
    let root = repo_root();

    let root_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    assert!(
        root_toml.contains("version = \"0.2.0\""),
        "Cargo.toml workspace version must be 0.2.0"
    );
    assert!(
        root_toml.contains("rust-version = \"1.89\""),
        "Cargo.toml workspace must pin rust-version = \"1.89\""
    );
    for crate_toml in [
        "crates/tricolor-core/Cargo.toml",
        "crates/tricolor-cli/Cargo.toml",
        "crates/tricolor-wasm/Cargo.toml",
    ] {
        let body = fs::read_to_string(root.join(crate_toml)).expect("read crate Cargo.toml");
        assert!(
            body.contains("rust-version.workspace = true"),
            "{crate_toml} must inherit rust-version.workspace = true"
        );
    }

    let web_pkg = fs::read_to_string(root.join("web/package.json")).expect("read web/package.json");
    assert!(
        web_pkg.contains("\"version\": \"0.2.0\""),
        "web/package.json version must be 0.2.0"
    );
    assert!(
        web_pkg.contains("\"private\": true"),
        "web/package.json must remain private: true"
    );

    // Offline SVG plates hygiene
    let assets_dir = root.join("docs/assets");
    for svg_name in [
        "tricolor-v02-architecture.svg",
        "tricolor-v02-pause-and-barrier-matrix.svg",
    ] {
        let p = assets_dir.join(svg_name);
        assert!(p.is_file(), "missing SVG plate docs/assets/{svg_name}");
        let txt = fs::read_to_string(&p).expect("read SVG");
        let low = txt.to_ascii_lowercase();
        assert!(txt.contains("<svg"), "{svg_name} must contain <svg");
        assert!(
            !low.contains("<script"),
            "{svg_name} must not contain <script"
        );
        assert!(
            !low.contains("<foreignobject"),
            "{svg_name} must not contain <foreignObject"
        );
        assert!(
            !low.contains("https://"),
            "{svg_name} must not contain external https:// URLs"
        );
    }

    // Opt-in strict top-level tree allowlist (enabled in clean-clone verification).
    if std::env::var("TRICOLOR_STRICT_TREE").as_deref() == Ok("1") {
        let allowed_root = [
            ".cargo",
            ".gitignore",
            "Cargo.lock",
            "Cargo.toml",
            "LICENSE",
            "README.md",
            "crates",
            "docs",
            "fixtures",
            "scripts",
            "web",
        ];
        let mut actual_root: Vec<String> = fs::read_dir(&root)
            .expect("read repo root")
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                // Skip .git whether directory (clone) or file (worktree).
                (name != ".git").then_some(name)
            })
            .collect();
        actual_root.sort();
        assert_eq!(
            actual_root, allowed_root,
            "strict tree root entries drifted from allowlist"
        );

        let mut docs_entries: Vec<String> = fs::read_dir(root.join("docs"))
            .expect("read docs dir")
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .collect();
        docs_entries.sort();
        assert_eq!(
            docs_entries,
            ["assets"],
            "docs/ must contain only assets/ under strict tree verification"
        );
    }
}
