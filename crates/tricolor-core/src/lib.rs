#![forbid(unsafe_code)]
#![cfg_attr(target_arch = "wasm32", no_std)]

pub mod arena;
#[cfg(not(target_arch = "wasm32"))]
pub mod barrier_verifier;
#[cfg(not(target_arch = "wasm32"))]
pub mod bench;
pub mod blake3;
pub mod classifier;
pub mod counterfactual;
pub mod fixed;
#[cfg(not(target_arch = "wasm32"))]
pub mod fuzz;
#[cfg(not(target_arch = "wasm32"))]
pub mod invariant_verifier;
#[cfg(not(target_arch = "wasm32"))]
pub mod json;
pub mod monitor;
#[cfg(not(target_arch = "wasm32"))]
pub mod oracle;
#[cfg(not(target_arch = "wasm32"))]
pub mod pacer;
pub mod policy;
pub mod presets;
#[cfg(not(target_arch = "wasm32"))]
pub mod replay;
pub mod rng;
pub mod step_projection;
#[cfg(not(target_arch = "wasm32"))]
pub mod stress_fuzz;
#[cfg(not(target_arch = "wasm32"))]
pub mod trace_analyzer;
#[cfg(not(target_arch = "wasm32"))]
pub mod ui_view;
pub mod vm;
#[cfg(not(target_arch = "wasm32"))]
pub mod weak_finalizer;
