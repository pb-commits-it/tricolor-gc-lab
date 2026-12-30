//! Pure `no_std` WebAssembly linear-memory FFI boundary.
//!
//! Fixed page-aligned disjoint layout inside one 64 MiB maximum (60 MiB usable) linear memory:
//! - `S`: pages   0..=127 (8 MiB = 4 MiB `--stack-first` stack + 4 MiB static `.rodata/.data/.bss`)
//! - `H`: pages 128..=639 (32 MiB = 4 × 8 MiB permanently reserved banks)
//! - `W`: pages 640..=895 (16 MiB = fixed decode/VM/oracle/alignment/view/recovery/tx scratch)
//! - `I`: pages 896..=959 (4 MiB = 1 MiB ingress + 1 MiB committed + 1 MiB pending + 960 KiB stream + 64 KiB error)
//! - `G`: pages 960..=1023 (4 MiB unmapped guard up to `--max-memory=67108864`)
//!
//! Zero global allocator, zero `memory.grow`, zero `wasm_alloc`/`wasm_free` trusting JS lengths.

#![cfg_attr(target_arch = "wasm32", no_std)]

use core::fmt::Write;

use tricolor_core::fixed::engine::{FixedEngine, DEFAULT_HISTORY_BYTE_BUDGET};
use tricolor_core::fixed::json_codec::WindowWriter;
use tricolor_core::fixed::layout::{
    FixedError, LinearSpans, G_PAGES, G_START_PAGE, H_PAGES, H_START_PAGE, I_BYTES,
    I_COMMITTED_RESP_LINEAR_OFFSET, I_ERROR_LINEAR_OFFSET, I_INGRESS_BYTES,
    I_INGRESS_LINEAR_OFFSET, I_PAGES, I_PENDING_RESP_LINEAR_OFFSET, I_START_PAGE, MANAGED_BYTES,
    PAGE_SIZE, S_PAGES, S_STACK_PAGES, S_START_PAGE, TOTAL_MAX_PAGES, USABLE_PAGES, W_PAGES,
    W_START_PAGE,
};

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn wasm_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(target_arch = "wasm32")]
mod runtime {
    use super::*;
    use core::cell::UnsafeCell;

    extern "C" {
        static __heap_base: u8;
    }

    struct SyncEngine(UnsafeCell<FixedEngine>);
    // SAFETY: `wasm32-unknown-unknown` without atomics is strictly single-threaded.
    unsafe impl Sync for SyncEngine {}

    static ENGINE: SyncEngine = SyncEngine(UnsafeCell::new(FixedEngine::new()));
    static REENTRANT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    pub fn heap_base_addr() -> usize {
        core::ptr::addr_of!(__heap_base) as usize
    }

    pub fn current_memory_pages() -> usize {
        core::arch::wasm32::memory_size(0)
    }

    pub fn ingress_base_ptr() -> *mut u8 {
        I_INGRESS_LINEAR_OFFSET as *mut u8
    }

    pub fn last_output_ptr() -> *const u8 {
        // SAFETY: Single-threaded WASM reads the fixed I/O linear offset.
        let eng = unsafe { &*ENGINE.0.get() };
        eng.last_output_linear_offset() as *const u8
    }

    pub fn last_output_len() -> usize {
        // SAFETY: Single-threaded WASM reads scalar length.
        let eng = unsafe { &*ENGINE.0.get() };
        eng.last_output_len
    }

    pub fn last_stream_total() -> usize {
        // SAFETY: Single-threaded WASM reads scalar length.
        let eng = unsafe { &*ENGINE.0.get() };
        eng.last_stream_total
    }

    pub fn with_engine<R>(f: impl FnOnce(&mut FixedEngine, &mut LinearSpans<'_>, &[u8]) -> R) -> R {
        if REENTRANT.swap(true, core::sync::atomic::Ordering::SeqCst) {
            core::arch::wasm32::unreachable();
        }
        // Prove disjoint S vs H boundary and exact 960-page usable linear memory!
        let hb = heap_base_addr();
        let h_base = H_START_PAGE * PAGE_SIZE;
        if hb > h_base || current_memory_pages() < USABLE_PAGES {
            REENTRANT.store(false, core::sync::atomic::Ordering::SeqCst);
            core::arch::wasm32::unreachable();
        }
        // SAFETY:
        // - Single-threaded WASM guarded against reentrancy by `REENTRANT`.
        // - `hb <= H_START_PAGE * PAGE_SIZE` guarantees `S` (stack + static) never overlaps `H || W || I`.
        // - `current_memory_pages() >= USABLE_PAGES` guarantees bytes `[h_base .. h_base + MANAGED_BYTES)`
        //   lie strictly within mapped linear memory pages `128..960`.
        let managed = unsafe { core::slice::from_raw_parts_mut(h_base as *mut u8, MANAGED_BYTES) };
        let (mut spans, ingress) = match LinearSpans::split_managed(managed) {
            Ok(v) => v,
            Err(_) => {
                REENTRANT.store(false, core::sync::atomic::Ordering::SeqCst);
                core::arch::wasm32::unreachable();
            }
        };
        let eng = unsafe { &mut *ENGINE.0.get() };
        let out = f(eng, &mut spans, ingress);
        REENTRANT.store(false, core::sync::atomic::Ordering::SeqCst);
        out
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod runtime {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    struct HostState {
        engine: FixedEngine,
        managed: Box<[u8]>,
    }

    static HOST: OnceLock<Mutex<HostState>> = OnceLock::new();

    fn lock_host() -> std::sync::MutexGuard<'static, HostState> {
        HOST.get_or_init(|| {
            Mutex::new(HostState {
                engine: FixedEngine::new(),
                managed: vec![0u8; MANAGED_BYTES].into_boxed_slice(),
            })
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    }

    pub fn heap_base_addr() -> usize {
        S_STACK_PAGES * PAGE_SIZE + 65_536
    }

    pub fn current_memory_pages() -> usize {
        USABLE_PAGES
    }

    pub fn ingress_base_ptr() -> *mut u8 {
        let mut guard = lock_host();
        let off = (I_START_PAGE - H_START_PAGE) * PAGE_SIZE;
        guard.managed[off..off + I_INGRESS_BYTES].as_mut_ptr()
    }

    pub fn last_output_ptr() -> *const u8 {
        let guard = lock_host();
        let lin_off = guard.engine.last_output_linear_offset();
        let rel = lin_off - H_START_PAGE * PAGE_SIZE;
        guard.managed[rel..].as_ptr()
    }

    pub fn last_output_len() -> usize {
        lock_host().engine.last_output_len
    }

    pub fn last_stream_total() -> usize {
        lock_host().engine.last_stream_total
    }

    pub fn with_engine<R>(f: impl FnOnce(&mut FixedEngine, &mut LinearSpans<'_>, &[u8]) -> R) -> R {
        let mut guard = lock_host();
        let HostState { engine, managed } = &mut *guard;
        let (mut spans, ingress) =
            LinearSpans::split_managed(managed).expect("host managed slice exact size");
        f(engine, &mut spans, ingress)
    }
}

fn slice_ingress(ingress: &[u8], off: u32, len: u32) -> Result<&[u8], FixedError> {
    let start = off as usize;
    let size = len as usize;
    let end = start
        .checked_add(size)
        .ok_or_else(|| FixedError::bounds("FFI ingress offset overflow"))?;
    if end > I_INGRESS_BYTES || end > ingress.len() {
        return Err(FixedError::bounds("FFI ingress slice exceeds 1 MiB cap"));
    }
    Ok(&ingress[start..end])
}

fn check_gen(eng: &FixedEngine, gen: u32) -> Result<(), FixedError> {
    if gen != eng.generation {
        return Err(FixedError::exec("stale generation call rejected"));
    }
    Ok(())
}

// ---------- Exported Module-Owned FFI Boundary (Zero `wasm_alloc`/`wasm_free`) ----------

#[no_mangle]
pub extern "C" fn wasm_history_byte_cap() -> u32 {
    DEFAULT_HISTORY_BYTE_BUDGET as u32
}

#[no_mangle]
pub extern "C" fn wasm_ingress_ptr() -> *mut u8 {
    runtime::ingress_base_ptr()
}

#[no_mangle]
pub extern "C" fn wasm_ingress_cap() -> u32 {
    I_INGRESS_BYTES as u32
}

#[no_mangle]
pub extern "C" fn wasm_last_output_ptr() -> *const u8 {
    runtime::last_output_ptr()
}

#[no_mangle]
pub extern "C" fn wasm_last_output_len() -> usize {
    runtime::last_output_len()
}

#[no_mangle]
pub extern "C" fn wasm_last_stream_total() -> usize {
    runtime::last_stream_total()
}

#[no_mangle]
pub extern "C" fn wasm_set_generation(gen: u32) -> u32 {
    runtime::with_engine(|eng, _spans, _ingress| {
        eng.set_generation(gen);
        eng.generation
    })
}

#[no_mangle]
pub extern "C" fn wasm_get_generation() -> u32 {
    runtime::with_engine(|eng, _spans, _ingress| eng.generation)
}

#[no_mangle]
pub extern "C" fn wasm_layout_audit() -> i32 {
    let hb = runtime::heap_base_addr();
    let mem_pages = runtime::current_memory_pages();
    runtime::with_engine(|eng, spans, _ingress| {
        let mut w = WindowWriter::new(spans.io.committed_resp, 0);
        let _ = write!(
            w,
            "{{\"ok\":true,\"memory_pages\":{mem_pages},\"usable_pages\":{USABLE_PAGES},\"max_pages\":{TOTAL_MAX_PAGES},\"heap_base\":{hb},\"stack_bytes\":{},\"s_pages\":[{S_START_PAGE},{S_PAGES}],\"h_pages\":[{H_START_PAGE},{H_PAGES}],\"w_pages\":[{W_START_PAGE},{W_PAGES}],\"i_pages\":[{I_START_PAGE},{I_PAGES}],\"g_pages\":[{G_START_PAGE},{G_PAGES}],\"i_ingress_off\":{I_INGRESS_LINEAR_OFFSET},\"i_committed_off\":{I_COMMITTED_RESP_LINEAR_OFFSET},\"i_pending_off\":{I_PENDING_RESP_LINEAR_OFFSET},\"i_error_off\":{I_ERROR_LINEAR_OFFSET},\"i_bytes\":{I_BYTES},\"disjoint_s_h\":{}}}",
            S_STACK_PAGES * PAGE_SIZE,
            hb <= H_START_PAGE * PAGE_SIZE
        );
        eng.last_output_is_error = false;
        eng.last_output_is_pending = false;
        eng.last_output_len = w.written();
        1
    })
}

#[no_mangle]
pub extern "C" fn wasm_bank_stats() -> i32 {
    runtime::with_engine(|eng, spans, _ingress| eng.render_stats_json(spans))
}

#[no_mangle]
pub extern "C" fn wasm_cells_catalog() -> i32 {
    runtime::with_engine(|eng, spans, _ingress| eng.cells_catalog(spans))
}

#[no_mangle]
pub extern "C" fn wasm_tx_begin(gen: u32, tx_token: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.tx_begin(spans, tx_token)
    })
}

#[no_mangle]
pub extern "C" fn wasm_tx_commit(gen: u32, tx_token: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.tx_commit(spans, tx_token)
    })
}

#[no_mangle]
pub extern "C" fn wasm_tx_abort(gen: u32, tx_token: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.tx_abort(spans, tx_token)
    })
}

#[no_mangle]
pub extern "C" fn wasm_tx_drop_compare(gen: u32, tx_token: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.tx_mark_drop_compare(tx_token)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_free(gen: u32, session_id: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if check_gen(eng, gen).is_err() {
            return 0;
        }
        eng.free_session(spans, session_id)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_load_preset(
    gen: u32,
    preset_off: u32,
    preset_len: u32,
    pol_off: u32,
    pol_len: u32,
    ui_mode: u32,
    is_compare: u32,
) -> i32 {
    runtime::with_engine(|eng, spans, ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        let preset_bytes = match slice_ingress(ingress, preset_off, preset_len) {
            Ok(s) => s,
            Err(e) => return eng.store_error(spans, e),
        };
        let pol_bytes = match slice_ingress(ingress, pol_off, pol_len) {
            Ok(s) => s,
            Err(e) => return eng.store_error(spans, e),
        };
        eng.load_preset(
            spans,
            preset_bytes,
            pol_bytes,
            ui_mode != 0,
            is_compare != 0,
        )
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_load_replay_json(
    gen: u32,
    off: u32,
    len: u32,
    is_compare: u32,
) -> i32 {
    runtime::with_engine(|eng, spans, ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        let raw = match slice_ingress(ingress, off, len) {
            Ok(s) => s,
            Err(e) => return eng.store_error(spans, e),
        };
        eng.load_replay_json(spans, raw, true, is_compare != 0)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_load_replay_b64(
    gen: u32,
    off: u32,
    len: u32,
    is_compare: u32,
) -> i32 {
    runtime::with_engine(|eng, spans, ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        let raw = match slice_ingress(ingress, off, len) {
            Ok(s) => s,
            Err(e) => return eng.store_error(spans, e),
        };
        eng.load_replay_b64(spans, raw, true, is_compare != 0)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_open_compare(
    gen: u32,
    src_session_id: u32,
    pol_off: u32,
    pol_len: u32,
) -> i32 {
    runtime::with_engine(|eng, spans, ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        let pol_bytes = match slice_ingress(ingress, pol_off, pol_len) {
            Ok(s) => s,
            Err(e) => return eng.store_error(spans, e),
        };
        eng.open_or_stage_compare(spans, src_session_id, pol_bytes)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_step_mutator(gen: u32, session_id: u32, fiber: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.step_mutator(spans, session_id, fiber)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_step_collector(gen: u32, session_id: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.step_collector(spans, session_id)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_step_scheduled(gen: u32, session_id: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.step_scheduled(spans, session_id)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_scrub_to(gen: u32, session_id: u32, step_index: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.scrub_to(spans, session_id, step_index)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_apply_edit(gen: u32, session_id: u32, off: u32, len: u32) -> i32 {
    runtime::with_engine(|eng, spans, ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        let raw = match slice_ingress(ingress, off, len) {
            Ok(s) => s,
            Err(e) => return eng.store_error(spans, e),
        };
        eng.apply_edit(spans, session_id, raw)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_change_policy(gen: u32, session_id: u32, off: u32, len: u32) -> i32 {
    runtime::with_engine(|eng, spans, ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        let raw = match slice_ingress(ingress, off, len) {
            Ok(s) => s,
            Err(e) => return eng.store_error(spans, e),
        };
        eng.change_policy(spans, session_id, raw)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_compare_counterfactual(
    gen: u32,
    session_id: u32,
    off: u32,
    len: u32,
) -> i32 {
    runtime::with_engine(|eng, spans, ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        let raw = match slice_ingress(ingress, off, len) {
            Ok(s) => s,
            Err(e) => return eng.store_error(spans, e),
        };
        eng.compare_counterfactual(spans, session_id, raw)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_witness_path(
    gen: u32,
    session_id: u32,
    step_index: u32,
    bad_edge_idx: u32,
) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.witness_path(spans, session_id, step_index, bad_edge_idx)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_export_json_chunk(
    gen: u32,
    session_id: u32,
    byte_offset: u32,
    max_chunk: u32,
) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.export_replay_json_chunk(spans, session_id, byte_offset as usize, max_chunk as usize)
    })
}

#[no_mangle]
pub extern "C" fn wasm_session_export_b64(gen: u32, session_id: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.export_replay_b64(spans, session_id)
    })
}

#[no_mangle]
pub extern "C" fn wasm_cp2_export_side(gen: u32, session_id: u32) -> i32 {
    runtime::with_engine(|eng, spans, _ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        eng.cp2_export_side(spans, session_id)
    })
}

#[no_mangle]
pub extern "C" fn wasm_cp2_restore_side(gen: u32, off: u32, len: u32, is_compare: u32) -> i32 {
    runtime::with_engine(|eng, spans, ingress| {
        if let Err(e) = check_gen(eng, gen) {
            return eng.store_error(spans, e);
        }
        let raw = match slice_ingress(ingress, off, len) {
            Ok(s) => s,
            Err(e) => return eng.store_error(spans, e),
        };
        eng.cp2_restore_side(spans, raw, is_compare != 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tricolor_core::json::parse_strict_json;

    fn write_ingress(bytes: &[u8]) -> (u32, u32) {
        let ptr = wasm_ingress_ptr();
        assert!(bytes.len() <= wasm_ingress_cap() as usize);
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        }
        (0, bytes.len() as u32)
    }

    fn read_out_str() -> String {
        let bytes =
            unsafe { core::slice::from_raw_parts(wasm_last_output_ptr(), wasm_last_output_len()) };
        String::from_utf8(bytes.to_vec()).expect("utf8")
    }

    #[test]
    fn wasm_fixed_span_ffi_roundtrip_and_stale_gen_rejection() {
        assert_eq!(wasm_history_byte_cap(), 33_554_432);
        assert_eq!(wasm_ingress_cap(), 1_048_576);
        let gen = wasm_set_generation(7);
        assert_eq!(gen, 7);

        assert_eq!(wasm_layout_audit(), 1);
        let audit = read_out_str();
        assert!(audit.contains("\"disjoint_s_h\":true"));
        assert!(audit.contains("\"usable_pages\":960"));

        let slug = b"lost-object-uaf";
        let (off, len) = write_ingress(slug);
        // Stale generation 6 must be rejected fail-closed!
        assert_eq!(wasm_session_load_preset(6, off, len, 0, 0, 1, 0), 0);

        // Current generation 7 succeeds!
        assert_eq!(wasm_session_load_preset(gen, off, len, 0, 0, 1, 0), 1);
        let parsed = parse_strict_json(&read_out_str()).expect("valid json");
        let sid = parsed
            .as_object()
            .expect("obj")
            .get("session_id")
            .expect("sid")
            .as_i64()
            .expect("i64") as u32;
        assert_eq!(wasm_session_scrub_to(gen, sid, 21), 1);
        assert_eq!(wasm_session_export_b64(gen, sid), 1);
        assert_eq!(wasm_session_export_json_chunk(gen, sid, 0, 1_048_576), 1);
        assert!(wasm_last_stream_total() > 100);
        assert_eq!(wasm_session_free(gen, sid), 1);

        // Duplicate alloc_seq fails closed without trapping; subsequent preset load succeeds!
        let bad = br#"{"schema_version":1,"policy":{"barrier":"None","root_scan":"AtomicAllStacksStw","rescan":false,"alloc_color_during_mark":"Black"},"arena":{"total_slots":2,"active_fibers":1,"initial_slots":[{"slot":0,"epoch":1,"alloc_seq":0,"label_id":0,"fields":[null,null,null,null]},{"slot":1,"epoch":1,"alloc_seq":0,"label_id":1,"fields":[null,null,null,null]}],"initial_globals":[{"index":0,"target":{"slot":0,"epoch":1}},{"index":1,"target":{"slot":1,"epoch":1}}],"initial_fiber_regs":[]},"fiber_programs":[[]],"actor_slots":["C","C","C","C"]}"#;
        let (bo, bl) = write_ingress(bad);
        assert_eq!(wasm_session_load_replay_json(gen, bo, bl, 0), 0);
        let (so, sl) = write_ingress(slug);
        assert_eq!(wasm_session_load_preset(gen, so, sl, 0, 0, 1, 0), 1);
        let parsed2 = parse_strict_json(&read_out_str()).expect("valid json");
        let sid2 = parsed2
            .as_object()
            .unwrap()
            .get("session_id")
            .unwrap()
            .as_i64()
            .unwrap() as u32;
        assert_eq!(wasm_session_free(gen, sid2), 1);
    }
}
