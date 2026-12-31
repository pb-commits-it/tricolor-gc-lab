#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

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
