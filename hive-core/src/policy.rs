//! Zero-dependency, allocation-free recurrent neural coordinator (`TinyPolicy`)
//! wrapped in a hard deterministic [`SafetyShield`].
//!
//! Architecture:
//! - Input dimension `INPUT_DIM = 44`:
//!   - 4 heterogeneous Hive links (`bt_rfcomm`, `ble_l2cap`, `wifi_direct`, `wifi_aware`)
//!     × 9 features each:
//!     `[link_up, rtt_norm, jitter_norm, loss_norm, rate_norm, rssi_norm, queue_norm, fail_ewma, obs_mask]`
//!   - 8 global device/coordination features:
//!     `[screen_on, battery_norm, thermal_norm, video_active, bulk_backlog, control_urgency, missing_frac, clock_skew_norm]`
//! - Recurrent core: 1-layer GRU with `HIDDEN_DIM = 48` (compact temporal memory for
//!   missing/delayed/stale telemetry and impending black-hole detection).
//! - Policy head: 2-layer MLP `48 -> 48 (tanh) -> 12` (`OUTPUT_DIM = 12`).
//! - Total parameters: **16,332** (~65 KB FP32, **~16.3 KB INT8** quantized).
//!
//! Safety guarantee:
//! Raw neural outputs are NEVER applied directly. [`SafetyShield::apply`] enforces:
//! - Dead/disabled links get strictly zero bulk weight and cannot be selected for control.
//! - If all links report `down`, falls back deterministically to `bt_rfcomm` (index 0)
//!   with minimal window and aggressive re-probe.
//! - Window multiplier, FEC boost, bitrate scale, and probe rate are strictly finite-clamped.

pub const COORDINATOR_ABI_VERSION: u32 = 1;
pub const NUM_LINKS: usize = 4;
pub const LINK_FEATURES: usize = 9;
pub const GLOBAL_FEATURES: usize = 8;
pub const INPUT_DIM: usize = NUM_LINKS * LINK_FEATURES + GLOBAL_FEATURES; // 44
pub const HIDDEN_DIM: usize = 48;
pub const MLP_DIM: usize = 48;
pub const OUTPUT_DIM: usize = 12;

pub const PARAM_COUNT: usize =
    (3 * HIDDEN_DIM * INPUT_DIM)
    + (3 * HIDDEN_DIM * HIDDEN_DIM)
    + (3 * HIDDEN_DIM)
    + (MLP_DIM * HIDDEN_DIM + MLP_DIM)
    + (OUTPUT_DIM * MLP_DIM + OUTPUT_DIM); // 16,332

/// Partial, messy telemetry snapshot visible to the coordinator on one tick.
/// Missing observations MUST be encoded as `None` (never replaced silently with `0.0`).
#[derive(Debug, Clone, Copy)]
pub struct LinkObservation {
    pub reported_up: bool,
    pub rtt_ms: Option<f32>,
    pub jitter_ms: Option<f32>,
    pub loss_rate: Option<f32>,
    pub throughput_bps: Option<f32>,
    pub rssi_dbm: Option<f32>,
    pub queue_util: Option<f32>,
    pub failure_ewma: f32,
    pub time_since_ack_ms: f32,
}

impl LinkObservation {
    pub fn unknown(reported_up: bool) -> Self {
        Self {
            reported_up,
            rtt_ms: None,
            jitter_ms: None,
            loss_rate: None,
            throughput_bps: None,
            rssi_dbm: None,
            queue_util: None,
            failure_ewma: 0.0,
            time_since_ack_ms: 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct GlobalObservation {
    pub screen_on: bool,
    pub battery_frac: f32,
    pub thermal_level: f32, // 0.0 cool .. 1.0 severe throttle
    pub video_active: bool,
    pub bulk_backlog_norm: f32, // 0.0 empty .. 1.0 saturated
    pub control_urgency: f32,   // 0.0 idle .. 1.0 active touch/cmd burst
    pub missing_telemetry_frac: f32,
    pub clock_skew_ms: f32,
}

#[derive(Debug, Clone, Copy)]
pub struct TelemetryFrame {
    pub links: [LinkObservation; NUM_LINKS],
    pub global: GlobalObservation,
}

/// Safe, clamped coordination decision emitted after [`SafetyShield::apply`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoordinationAction {
    pub bulk_weights: [f32; NUM_LINKS],
    pub control_path: usize,
    pub control_probs: [f32; NUM_LINKS],
    pub window_multiplier: f32, // [0.5, 2.0]
    pub fec_boost: f32,         // [0.0, 0.35]
    pub video_bitrate_scale: f32, // [0.2, 1.0]
    pub probe_rate: f32,        // [0.0, 1.0]
    pub shield_intervened: bool,
}

#[inline]
fn sigmoid(x: f32) -> f32 {
    if !x.is_finite() {
        return 0.5;
    }
    let xc = x.clamp(-20.0, 20.0);
    1.0 / (1.0 + (-xc).exp())
}

#[inline]
fn safe_norm(val: Option<f32>, lo: f32, hi: f32, fallback: f32) -> (f32, bool) {
    match val {
        Some(v) if v.is_finite() => (((v - lo) / (hi - lo)).clamp(0.0, 1.0), true),
        _ => (fallback, false),
    }
}

/// Encode messy partial observations into a bounded `[0, 1]` feature vector with
/// explicit per-link observation completeness flags.
pub fn encode_features(frame: &TelemetryFrame) -> [f32; INPUT_DIM] {
    let mut x = [0.0f32; INPUT_DIM];
    for i in 0..NUM_LINKS {
        let obs = &frame.links[i];
        let base = i * LINK_FEATURES;
        let (rtt_n, ok_rtt) = safe_norm(obs.rtt_ms, 0.0, 500.0, 0.5);
        let (jit_n, ok_jit) = safe_norm(obs.jitter_ms, 0.0, 200.0, 0.5);
        let (loss_n, ok_loss) = safe_norm(obs.loss_rate, 0.0, 0.6, 0.2);
        let rate_log = obs.throughput_bps.filter(|v| v.is_finite() && *v > 0.0).map(|v| (v + 1.0).log10());
        let (rate_n, ok_rate) = safe_norm(rate_log, 4.0, 9.0, 0.2);
        let (rssi_n, ok_rssi) = safe_norm(obs.rssi_dbm, -100.0, -35.0, 0.5);
        let (q_n, ok_q) = safe_norm(obs.queue_util, 0.0, 1.0, 0.3);
        let fail_n = if obs.failure_ewma.is_finite() {
            obs.failure_ewma.clamp(0.0, 1.0)
        } else {
            0.5
        };
        let ack_staleness = if obs.time_since_ack_ms.is_finite() {
            (obs.time_since_ack_ms / 4000.0).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let present = (ok_rtt as u8 + ok_jit as u8 + ok_loss as u8 + ok_rate as u8 + ok_rssi as u8 + ok_q as u8) as f32 / 6.0;

        x[base] = if obs.reported_up { 1.0 } else { 0.0 };
        x[base + 1] = rtt_n;
        x[base + 2] = jit_n;
        x[base + 3] = loss_n;
        x[base + 4] = rate_n;
        x[base + 5] = rssi_n;
        x[base + 6] = q_n;
        // Blend explicit failure_ewma with heartbeat staleness to expose silent black holes.
        x[base + 7] = fail_n.max(ack_staleness * 0.9);
        x[base + 8] = present;
    }

    let g = &frame.global;
    let gb = NUM_LINKS * LINK_FEATURES;
    x[gb] = if g.screen_on { 1.0 } else { 0.0 };
    x[gb + 1] = if g.battery_frac.is_finite() { g.battery_frac.clamp(0.0, 1.0) } else { 0.5 };
    x[gb + 2] = if g.thermal_level.is_finite() { g.thermal_level.clamp(0.0, 1.0) } else { 0.0 };
    x[gb + 3] = if g.video_active { 1.0 } else { 0.0 };
    x[gb + 4] = if g.bulk_backlog_norm.is_finite() { g.bulk_backlog_norm.clamp(0.0, 1.0) } else { 0.0 };
    x[gb + 5] = if g.control_urgency.is_finite() { g.control_urgency.clamp(0.0, 1.0) } else { 0.5 };
    x[gb + 6] = if g.missing_telemetry_frac.is_finite() { g.missing_telemetry_frac.clamp(0.0, 1.0) } else { 0.0 };
    x[gb + 7] = if g.clock_skew_ms.is_finite() { (g.clock_skew_ms.abs() / 500.0).clamp(0.0, 1.0) } else { 0.0 };
    x
}

/// Flat trainable parameter vector for the GRU + MLP policy.
#[derive(Clone)]
pub struct PolicyWeights {
    pub w_z_x: [[f32; INPUT_DIM]; HIDDEN_DIM],
    pub w_r_x: [[f32; INPUT_DIM]; HIDDEN_DIM],
    pub w_n_x: [[f32; INPUT_DIM]; HIDDEN_DIM],
    pub w_z_h: [[f32; HIDDEN_DIM]; HIDDEN_DIM],
    pub w_r_h: [[f32; HIDDEN_DIM]; HIDDEN_DIM],
    pub w_n_h: [[f32; HIDDEN_DIM]; HIDDEN_DIM],
    pub b_z: [f32; HIDDEN_DIM],
    pub b_r: [f32; HIDDEN_DIM],
    pub b_n: [f32; HIDDEN_DIM],
    pub w_mlp1: [[f32; HIDDEN_DIM]; MLP_DIM],
    pub b_mlp1: [f32; MLP_DIM],
    pub w_out: [[f32; MLP_DIM]; OUTPUT_DIM],
    pub b_out: [f32; OUTPUT_DIM],
}

impl Default for PolicyWeights {
    fn default() -> Self {
        Self::zeros()
    }
}

impl PolicyWeights {
    pub fn zeros() -> Self {
        Self {
            w_z_x: [[0.0; INPUT_DIM]; HIDDEN_DIM],
            w_r_x: [[0.0; INPUT_DIM]; HIDDEN_DIM],
            w_n_x: [[0.0; INPUT_DIM]; HIDDEN_DIM],
            w_z_h: [[0.0; HIDDEN_DIM]; HIDDEN_DIM],
            w_r_h: [[0.0; HIDDEN_DIM]; HIDDEN_DIM],
            w_n_h: [[0.0; HIDDEN_DIM]; HIDDEN_DIM],
            b_z: [0.0; HIDDEN_DIM],
            b_r: [0.0; HIDDEN_DIM],
            b_n: [0.0; HIDDEN_DIM],
            w_mlp1: [[0.0; HIDDEN_DIM]; MLP_DIM],
            b_mlp1: [0.0; MLP_DIM],
            w_out: [[0.0; MLP_DIM]; OUTPUT_DIM],
            b_out: [0.0; OUTPUT_DIM],
        }
    }

    /// Pack all parameters into a flat `Vec<f32>` of length [`PARAM_COUNT`].
    pub fn to_flat(&self) -> Vec<f32> {
        let mut v = Vec::with_capacity(PARAM_COUNT);
        for row in &self.w_z_x { v.extend_from_slice(row); }
        for row in &self.w_r_x { v.extend_from_slice(row); }
        for row in &self.w_n_x { v.extend_from_slice(row); }
        for row in &self.w_z_h { v.extend_from_slice(row); }
        for row in &self.w_r_h { v.extend_from_slice(row); }
        for row in &self.w_n_h { v.extend_from_slice(row); }
        v.extend_from_slice(&self.b_z);
        v.extend_from_slice(&self.b_r);
        v.extend_from_slice(&self.b_n);
        for row in &self.w_mlp1 { v.extend_from_slice(row); }
        v.extend_from_slice(&self.b_mlp1);
        for row in &self.w_out { v.extend_from_slice(row); }
        v.extend_from_slice(&self.b_out);
        debug_assert_eq!(v.len(), PARAM_COUNT);
        v
    }

    /// Unpack a flat slice of length [`PARAM_COUNT`].
    pub fn from_flat(flat: &[f32]) -> Option<Self> {
        if flat.len() != PARAM_COUNT {
            return None;
        }
        let mut w = Self::zeros();
        let mut off = 0;
        let mut take = |dst: &mut [f32]| {
            dst.copy_from_slice(&flat[off..off + dst.len()]);
            off += dst.len();
        };
        for row in &mut w.w_z_x { take(row); }
        for row in &mut w.w_r_x { take(row); }
        for row in &mut w.w_n_x { take(row); }
        for row in &mut w.w_z_h { take(row); }
        for row in &mut w.w_r_h { take(row); }
        for row in &mut w.w_n_h { take(row); }
        take(&mut w.b_z);
        take(&mut w.b_r);
        take(&mut w.b_n);
        for row in &mut w.w_mlp1 { take(row); }
        take(&mut w.b_mlp1);
        for row in &mut w.w_out { take(row); }
        take(&mut w.b_out);
        Some(w)
    }

    /// Symmetric per-tensor INT8 quantization (16.3 KB footprint).
    pub fn quantize_i8(&self) -> (Vec<i8>, f32) {
        let flat = self.to_flat();
        let max_abs = flat.iter().fold(0.0f32, |m, &v| {
            if v.is_finite() { m.max(v.abs()) } else { m }
        });
        let scale = if max_abs > 1e-12 && max_abs.is_finite() { max_abs / 127.0 } else { 1.0 };
        let q = flat
            .iter()
            .map(|&v| {
                if v.is_finite() {
                    (v / scale).round().clamp(-127.0, 127.0) as i8
                } else {
                    0
                }
            })
            .collect();
        (q, scale)
    }

    /// Reconstruct FP32 weights from symmetric INT8 quantization.
    pub fn from_quantized_i8(q: &[i8], scale: f32) -> Option<Self> {
        if q.len() != PARAM_COUNT || !scale.is_finite() || scale <= 0.0 {
            return None;
        }
        let flat: Vec<f32> = q.iter().map(|&b| b as f32 * scale).collect();
        Self::from_flat(&flat)
    }
}

/// Forward pass cache for analytical BPTT training (used by `hive-sim`).
#[derive(Clone)]
pub struct StepCache {
    pub x: [f32; INPUT_DIM],
    pub h_prev: [f32; HIDDEN_DIM],
    pub z: [f32; HIDDEN_DIM],
    pub r: [f32; HIDDEN_DIM],
    pub n: [f32; HIDDEN_DIM],
    pub h_next: [f32; HIDDEN_DIM],
    pub mlp1: [f32; MLP_DIM],
    pub raw_out: [f32; OUTPUT_DIM],
}

/// Recurrent hidden state carried between ticks (192 bytes).
#[derive(Debug, Clone, Copy)]
pub struct PolicyState {
    pub h: [f32; HIDDEN_DIM],
}

impl Default for PolicyState {
    fn default() -> Self {
        Self { h: [0.0; HIDDEN_DIM] }
    }
}

impl PolicyState {
    pub fn reset(&mut self) {
        self.h = [0.0; HIDDEN_DIM];
    }
}

/// Hard deterministic safety shield wrapped around every neural action.
pub struct SafetyShield;

impl SafetyShield {
    pub fn apply(raw: &[f32; OUTPUT_DIM], frame: &TelemetryFrame) -> CoordinationAction {
        let mut live = [false; NUM_LINKS];
        let mut any_live = false;
        let mut intervened = false;
        for i in 0..NUM_LINKS {
            let obs = &frame.links[i];
            // Treat a link silent for >= 3.5s, >= 0.98 failure EWMA, or non-finite health timers as suspected black-hole.
            let suspected_dead = !obs.failure_ewma.is_finite()
                || obs.failure_ewma >= 0.98
                || !obs.time_since_ack_ms.is_finite()
                || obs.time_since_ack_ms >= 3500.0;
            live[i] = obs.reported_up && !suspected_dead;
            any_live |= live[i];
        }

        if !any_live {
            // Safe degraded mode: force BT Classic fallback + aggressive re-probe.
            return CoordinationAction {
                bulk_weights: [1.0, 0.0, 0.0, 0.0],
                control_path: 0,
                control_probs: [1.0, 0.0, 0.0, 0.0],
                window_multiplier: 0.5,
                fec_boost: 0.25,
                video_bitrate_scale: 0.2,
                probe_rate: 1.0,
                shield_intervened: true,
            };
        }

        // Masked softmax for bulk traffic allocation.
        let mut bulk_logits = [f32::NEG_INFINITY; NUM_LINKS];
        let mut ctrl_logits = [f32::NEG_INFINITY; NUM_LINKS];
        for i in 0..NUM_LINKS {
            if live[i] {
                bulk_logits[i] = if raw[i].is_finite() { raw[i].clamp(-12.0, 12.0) } else { intervened = true; 0.0 };
                ctrl_logits[i] = if raw[4 + i].is_finite() { raw[4 + i].clamp(-12.0, 12.0) } else { intervened = true; 0.0 };
            }
        }

        let bulk_weights = masked_softmax(&bulk_logits, &live);
        let control_probs = masked_softmax(&ctrl_logits, &live);

        let mut control_path = 0;
        let mut best_p = -1.0f32;
        for i in 0..NUM_LINKS {
            if live[i] && control_probs[i] > best_p {
                best_p = control_probs[i];
                control_path = i;
            }
        }

        if !raw[8].is_finite() || !raw[9].is_finite() || !raw[10].is_finite() || !raw[11].is_finite() {
            intervened = true;
        }
        let window_multiplier = 0.5 + 1.5 * sigmoid(raw[8]);
        let fec_boost = 0.35 * sigmoid(raw[9]);
        let video_bitrate_scale = 0.2 + 0.8 * sigmoid(raw[10]);
        let probe_rate = sigmoid(raw[11]);

        CoordinationAction {
            bulk_weights,
            control_path,
            control_probs,
            window_multiplier,
            fec_boost,
            video_bitrate_scale,
            probe_rate,
            shield_intervened: intervened,
        }
    }
}

fn masked_softmax(logits: &[f32; NUM_LINKS], mask: &[bool; NUM_LINKS]) -> [f32; NUM_LINKS] {
    let mut max_l = f32::NEG_INFINITY;
    let mut count = 0usize;
    for i in 0..NUM_LINKS {
        if mask[i] {
            max_l = max_l.max(logits[i]);
            count += 1;
        }
    }
    if count == 0 || !max_l.is_finite() {
        return [1.0, 0.0, 0.0, 0.0];
    }
    let mut exps = [0.0f32; NUM_LINKS];
    let mut sum = 0.0f32;
    for i in 0..NUM_LINKS {
        if mask[i] {
            let e = (logits[i] - max_l).exp();
            exps[i] = e;
            sum += e;
        }
    }
    if sum <= 0.0 || !sum.is_finite() {
        let mut out = [0.0f32; NUM_LINKS];
        for i in 0..NUM_LINKS {
            if mask[i] {
                out[i] = 1.0 / count as f32;
            }
        }
        return out;
    }
    for e in &mut exps {
        *e /= sum;
    }
    exps
}

/// Forward one tick of the GRU + MLP without heap allocation.
pub fn forward_raw(
    weights: &PolicyWeights,
    state: &mut PolicyState,
    x: &[f32; INPUT_DIM],
) -> [f32; OUTPUT_DIM] {
    let h_prev = state.h;
    let mut z = [0.0f32; HIDDEN_DIM];
    let mut r = [0.0f32; HIDDEN_DIM];
    for j in 0..HIDDEN_DIM {
        let mut sz = weights.b_z[j];
        let mut sr = weights.b_r[j];
        for i in 0..INPUT_DIM {
            sz += weights.w_z_x[j][i] * x[i];
            sr += weights.w_r_x[j][i] * x[i];
        }
        for i in 0..HIDDEN_DIM {
            sz += weights.w_z_h[j][i] * h_prev[i];
            sr += weights.w_r_h[j][i] * h_prev[i];
        }
        z[j] = sigmoid(sz);
        r[j] = sigmoid(sr);
    }

    let mut h_next = [0.0f32; HIDDEN_DIM];
    for j in 0..HIDDEN_DIM {
        let mut sn = weights.b_n[j];
        for i in 0..INPUT_DIM {
            sn += weights.w_n_x[j][i] * x[i];
        }
        for i in 0..HIDDEN_DIM {
            sn += weights.w_n_h[j][i] * (r[i] * h_prev[i]);
        }
        let n = if sn.is_finite() { sn.tanh() } else { 0.0 };
        let hn = (1.0 - z[j]) * n + z[j] * h_prev[j];
        h_next[j] = if hn.is_finite() { hn } else { 0.0 };
    }
    state.h = h_next;

    let mut mlp1 = [0.0f32; MLP_DIM];
    for j in 0..MLP_DIM {
        let mut s = weights.b_mlp1[j];
        for i in 0..HIDDEN_DIM {
            s += weights.w_mlp1[j][i] * h_next[i];
        }
        mlp1[j] = if s.is_finite() { s.tanh() } else { 0.0 };
    }

    let mut out = [0.0f32; OUTPUT_DIM];
    for j in 0..OUTPUT_DIM {
        let mut s = weights.b_out[j];
        for i in 0..MLP_DIM {
            s += weights.w_out[j][i] * mlp1[i];
        }
        out[j] = s;
    }
    out
}

/// Forward pass returning intermediate activations for exact BPTT training.
pub fn forward_cached(
    weights: &PolicyWeights,
    state: &mut PolicyState,
    x: &[f32; INPUT_DIM],
) -> StepCache {
    let h_prev = state.h;
    let mut z = [0.0f32; HIDDEN_DIM];
    let mut r = [0.0f32; HIDDEN_DIM];
    let mut n = [0.0f32; HIDDEN_DIM];
    let mut h_next = [0.0f32; HIDDEN_DIM];

    for j in 0..HIDDEN_DIM {
        let mut sz = weights.b_z[j];
        let mut sr = weights.b_r[j];
        for i in 0..INPUT_DIM {
            sz += weights.w_z_x[j][i] * x[i];
            sr += weights.w_r_x[j][i] * x[i];
        }
        for i in 0..HIDDEN_DIM {
            sz += weights.w_z_h[j][i] * h_prev[i];
            sr += weights.w_r_h[j][i] * h_prev[i];
        }
        z[j] = sigmoid(sz);
        r[j] = sigmoid(sr);
    }

    for j in 0..HIDDEN_DIM {
        let mut sn = weights.b_n[j];
        for i in 0..INPUT_DIM {
            sn += weights.w_n_x[j][i] * x[i];
        }
        for i in 0..HIDDEN_DIM {
            sn += weights.w_n_h[j][i] * (r[i] * h_prev[i]);
        }
        n[j] = if sn.is_finite() { sn.tanh() } else { 0.0 };
        let hn = (1.0 - z[j]) * n[j] + z[j] * h_prev[j];
        h_next[j] = if hn.is_finite() { hn } else { 0.0 };
    }
    state.h = h_next;

    let mut mlp1 = [0.0f32; MLP_DIM];
    for j in 0..MLP_DIM {
        let mut s = weights.b_mlp1[j];
        for i in 0..HIDDEN_DIM {
            s += weights.w_mlp1[j][i] * h_next[i];
        }
        mlp1[j] = s.tanh();
    }

    let mut raw_out = [0.0f32; OUTPUT_DIM];
    for j in 0..OUTPUT_DIM {
        let mut s = weights.b_out[j];
        for i in 0..MLP_DIM {
            s += weights.w_out[j][i] * mlp1[i];
        }
        raw_out[j] = s;
    }

    StepCache {
        x: *x,
        h_prev,
        z,
        r,
        n,
        h_next,
        mlp1,
        raw_out,
    }
}

/// Complete safe inference step: encode messy telemetry -> GRU forward -> SafetyShield.
pub fn step(
    weights: &PolicyWeights,
    state: &mut PolicyState,
    frame: &TelemetryFrame,
) -> CoordinationAction {
    let x = encode_features(frame);
    let raw = forward_raw(weights, state, &x);
    SafetyShield::apply(&raw, frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn param_count_and_quantization_roundtrip() {
        assert_eq!(PARAM_COUNT, 16_332);
        let mut flat = vec![0.0f32; PARAM_COUNT];
        for (i, v) in flat.iter_mut().enumerate() {
            *v = ((i % 251) as f32 - 125.0) / 100.0;
        }
        let w = PolicyWeights::from_flat(&flat).unwrap();
        let (q, scale) = w.quantize_i8();
        assert_eq!(q.len(), PARAM_COUNT);
        let w2 = PolicyWeights::from_quantized_i8(&q, scale).unwrap();
        let max_err = w
            .to_flat()
            .iter()
            .zip(w2.to_flat().iter())
            .fold(0.0f32, |m, (&a, &b)| m.max((a - b).abs()));
        assert!(max_err < 0.015, "max quantization error too high: {max_err}");
    }

    #[test]
    fn safety_shield_handles_nan_dead_links_and_total_blackout() {
        let mut frame = TelemetryFrame {
            links: [LinkObservation::unknown(false); NUM_LINKS],
            global: GlobalObservation {
                screen_on: true,
                battery_frac: 0.7,
                thermal_level: 0.1,
                video_active: true,
                bulk_backlog_norm: 0.5,
                control_urgency: 1.0,
                missing_telemetry_frac: 0.5,
                clock_skew_ms: 120.0,
            },
        };
        let insane_raw = [f32::NAN; OUTPUT_DIM];
        let act_all_dead = SafetyShield::apply(&insane_raw, &frame);
        assert!(act_all_dead.shield_intervened);
        assert_eq!(act_all_dead.control_path, 0);
        assert_eq!(act_all_dead.bulk_weights, [1.0, 0.0, 0.0, 0.0]);
        assert!((act_all_dead.probe_rate - 1.0).abs() < 1e-6);

        // Revive only link 2 (wifi_direct); dead links must get strictly 0 weight.
        frame.links[2].reported_up = true;
        frame.links[2].rtt_ms = Some(15.0);
        let act_one = SafetyShield::apply(&insane_raw, &frame);
        assert_eq!(act_one.control_path, 2);
        assert!((act_one.bulk_weights[2] - 1.0).abs() < 1e-6);
        assert_eq!(act_one.bulk_weights[0], 0.0);
        assert!(act_one.window_multiplier >= 0.5 && act_one.window_multiplier <= 2.0);
        assert!(act_one.fec_boost >= 0.0 && act_one.fec_boost <= 0.35);
        assert!(act_one.shield_intervened);
    }

    #[test]
    fn nan_health_timers_fail_closed_and_non_finite_scalars_flag_shield() {
        let mut frame = TelemetryFrame {
            links: [LinkObservation::unknown(true); NUM_LINKS],
            global: GlobalObservation {
                screen_on: true,
                battery_frac: 0.8,
                thermal_level: 0.2,
                video_active: false,
                bulk_backlog_norm: 0.5,
                control_urgency: 0.8,
                missing_telemetry_frac: 0.0,
                clock_skew_ms: 0.0,
            },
        };
        frame.links[2].failure_ewma = f32::NAN;
        frame.links[3].time_since_ack_ms = f32::INFINITY;
        let mut raw = [0.0f32; OUTPUT_DIM];
        raw[2] = 10.0;
        raw[6] = 10.0;
        raw[8] = f32::NAN;
        let act = SafetyShield::apply(&raw, &frame);
        assert_eq!(act.bulk_weights[2], 0.0);
        assert_eq!(act.bulk_weights[3], 0.0);
        assert!(act.control_path == 0 || act.control_path == 1);
        assert!(act.shield_intervened);
        assert!(act.window_multiplier.is_finite());

        // If every link reports NaN health timer, fail-closed to degraded fallback.
        for l in &mut frame.links {
            l.failure_ewma = f32::NAN;
        }
        let fallback = SafetyShield::apply(&[0.0; OUTPUT_DIM], &frame);
        assert!(fallback.shield_intervened);
        assert_eq!(fallback.control_path, 0);
        assert!((fallback.probe_rate - 1.0).abs() < 1e-6);
    }
}
