//! `hive-core`: memory-safe, zero-dependency core engine for the Bluetooth Connector Hive.
//!
//! Designed to compile once and run identically inside:
//! - Desktop agents (Windows / macOS / Linux native binaries)
//! - Android NDK / JNI via [`jni_bridge`] (with pure-Java fallback in `HiveCoreBridge.java`)

pub mod access;
pub mod hive_auth;
pub mod crypto;
pub mod discovery;
pub mod identity;
pub mod internet;
pub mod jni_bridge;
pub mod math;
pub mod photon;
pub mod policy;
pub mod protocol;
pub mod scheduler;
pub mod transfer;

/// C-ABI helper for native desktop FFI integration.
#[no_mangle]
pub extern "C" fn hive_core_optimal_window(
    throughput_bytes_per_sec: f64,
    rtt_ms: f64,
    chunk_bytes: usize,
    min_window: usize,
    max_window: usize,
) -> usize {
    math::optimal_inflight_window(throughput_bytes_per_sec, rtt_ms, chunk_bytes, min_window, max_window)
}
