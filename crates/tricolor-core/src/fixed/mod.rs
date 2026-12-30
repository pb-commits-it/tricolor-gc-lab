//! Fixed-span 4-bank WASM linear memory engine (`#![forbid(unsafe_code)]`, `#![no_std]`-clean).
#![allow(clippy::needless_range_loop)]

pub mod bank;
pub mod engine;
pub mod json_codec;
pub mod layout;
pub mod presets_fixed;
pub mod view_render;
pub mod vm_lane;
