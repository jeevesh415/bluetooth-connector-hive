//! Zero-dependency C-ABI JNI bridge exports for Android (`HiveCoreBridge`).
//!
//! All functions take primitive JVM types only and never dereference `JNIEnv*` or `jclass`,
//! so they compile cleanly on every target and require zero external `jni` crate dependencies.

use core::ffi::c_void;

use crate::math::{optimal_inflight_window, recommended_fec_parity};
use crate::photon::{fspl_db, photon_energy_ev, shannon_capacity_bps};

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_hive_HiveCoreBridge_nativeOptimalInflightWindow(
    _env: *mut c_void,
    _class: *mut c_void,
    throughput_bytes_per_sec: f64,
    rtt_ms: f64,
    chunk_bytes: i64,
    min_window: i32,
    max_window: i32,
) -> i32 {
    if chunk_bytes <= 0 {
        return min_window.max(1);
    }
    let min_w = min_window.max(1) as usize;
    let max_w = max_window.max(min_window.max(1)) as usize;
    let chunk = usize::try_from(chunk_bytes).unwrap_or(usize::MAX);
    optimal_inflight_window(throughput_bytes_per_sec, rtt_ms, chunk, min_w, max_w) as i32
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_hive_HiveCoreBridge_nativePhotonEnergyEv(
    _env: *mut c_void,
    _class: *mut c_void,
    freq_hz: f64,
) -> f64 {
    photon_energy_ev(freq_hz)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_hive_HiveCoreBridge_nativeFsplDb(
    _env: *mut c_void,
    _class: *mut c_void,
    distance_m: f64,
    freq_hz: f64,
) -> f64 {
    fspl_db(distance_m, freq_hz)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_hive_HiveCoreBridge_nativeShannonCapacityBps(
    _env: *mut c_void,
    _class: *mut c_void,
    bandwidth_hz: f64,
    snr_db: f64,
) -> f64 {
    shannon_capacity_bps(bandwidth_hz, snr_db)
}

#[no_mangle]
pub extern "system" fn Java_com_jeevesh415_blutoothconnector_hive_HiveCoreBridge_nativeFecParity(
    _env: *mut c_void,
    _class: *mut c_void,
    data_shards: i32,
    loss_rate: f64,
) -> i32 {
    if data_shards <= 0 {
        return 0;
    }
    recommended_fec_parity(data_shards as usize, loss_rate) as i32
}
