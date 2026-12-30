//! Mathematical primitives for adaptive wireless transport and precise remote control.
//!
//! - [`RttEstimator`]: Jacobson/Karels SRTT + RTTVAR + RTO (RFC 6298).
//! - [`OneEuroFilter`] / [`OneEuroFilter2D`]: Casiez et al. (CHI 2012) adaptive low-pass filter.
//! - [`KalmanMotion1D`]: 2-state constant-velocity Kalman predictor (Joseph-form symmetric update).
//! - [`ViewportMapper`]: Exact aspect-fit mapping from rendered frame pixels to normalized `[0, 1]`.
//! - [`spectral_high_freq_ratio`]: Hann-windowed DFT instability estimator (bounded, Nyquist-weighted).
//! - [`optimal_inflight_window`]: Little's Law / BDP pipelining window estimator.
//! - [`recommended_fec_parity`]: Normal tail-bound parity shards solved over `(k + m)`.

use std::f64::consts::PI;

const MAX_DFT_SAMPLES: usize = 256;

/// Jacobson/Karels RTT estimator (RFC 6298).
#[derive(Debug, Clone, Copy)]
pub struct RttEstimator {
    srtt_ms: Option<f64>,
    rttvar_ms: f64,
    rto_ms: f64,
    min_rto_ms: f64,
    max_rto_ms: f64,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new(50.0, 10_000.0)
    }
}

impl RttEstimator {
    pub fn new(min_rto_ms: f64, max_rto_ms: f64) -> Self {
        let min_rto = if min_rto_ms.is_finite() { min_rto_ms.max(1.0) } else { 50.0 };
        let max_rto = if max_rto_ms.is_finite() { max_rto_ms.max(min_rto) } else { 10_000.0_f64.max(min_rto) };
        Self {
            srtt_ms: None,
            rttvar_ms: 0.0,
            rto_ms: (1_000.0_f64).clamp(min_rto, max_rto),
            min_rto_ms: min_rto,
            max_rto_ms: max_rto,
        }
    }

    pub fn observe(&mut self, rtt_ms: f64) {
        if !rtt_ms.is_finite() || rtt_ms < 0.0 {
            return;
        }
        match self.srtt_ms {
            None => {
                self.srtt_ms = Some(rtt_ms);
                self.rttvar_ms = rtt_ms * 0.5;
            }
            Some(srtt) => {
                let err = (srtt - rtt_ms).abs();
                self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * err;
                self.srtt_ms = Some(0.875 * srtt + 0.125 * rtt_ms);
            }
        }
        let srtt = self.srtt_ms.unwrap_or(rtt_ms);
        let next_rto = srtt + (4.0 * self.rttvar_ms).max(1.0);
        self.rto_ms = if next_rto.is_finite() {
            next_rto.clamp(self.min_rto_ms, self.max_rto_ms)
        } else {
            self.max_rto_ms
        };
    }

    pub fn on_timeout(&mut self) {
        let next = self.rto_ms * 2.0;
        self.rto_ms = if next.is_finite() {
            next.clamp(self.min_rto_ms, self.max_rto_ms)
        } else {
            self.max_rto_ms
        };
    }

    pub fn srtt_ms(&self) -> f64 {
        self.srtt_ms.unwrap_or(50.0)
    }

    pub fn rttvar_ms(&self) -> f64 {
        self.rttvar_ms
    }

    pub fn rto_ms(&self) -> f64 {
        self.rto_ms
    }
}

/// 1€ (One-Euro) adaptive low-pass filter for noisy touch/sensor streams.
#[derive(Debug, Clone, Copy)]
pub struct OneEuroFilter {
    min_cutoff_hz: f64,
    beta: f64,
    d_cutoff_hz: f64,
    last_x: Option<f64>,
    last_dx: f64,
    last_t_sec: Option<f64>,
}

impl OneEuroFilter {
    pub fn new(min_cutoff_hz: f64, beta: f64, d_cutoff_hz: f64) -> Self {
        Self {
            min_cutoff_hz: if min_cutoff_hz.is_finite() { min_cutoff_hz.max(0.01) } else { 1.5 },
            beta: if beta.is_finite() { beta.max(0.0) } else { 1.5 },
            d_cutoff_hz: if d_cutoff_hz.is_finite() { d_cutoff_hz.max(0.01) } else { 1.0 },
            last_x: None,
            last_dx: 0.0,
            last_t_sec: None,
        }
    }

    fn smoothing_factor(dt_sec: f64, cutoff_hz: f64) -> f64 {
        let r = 2.0 * PI * cutoff_hz * dt_sec;
        if !r.is_finite() || r > 1e15 {
            1.0
        } else if r <= 0.0 {
            0.0
        } else {
            r / (r + 1.0)
        }
    }

    pub fn filter(&mut self, x: f64, t_sec: f64) -> f64 {
        if !x.is_finite() || !t_sec.is_finite() {
            return self.last_x.unwrap_or(0.0);
        }
        let (prev_x, prev_t) = match (self.last_x, self.last_t_sec) {
            (Some(px), Some(pt)) if t_sec > pt => (px, pt),
            (Some(px), Some(_)) => return px, // Ignore duplicate/out-of-order samples.
            _ => {
                self.last_x = Some(x);
                self.last_dx = 0.0;
                self.last_t_sec = Some(t_sec);
                return x;
            }
        };

        let dt = (t_sec - prev_t).max(1e-6);
        let dx = (x - prev_x) / dt;
        let dx = if dx.is_finite() { dx } else { 0.0 };
        let a_d = Self::smoothing_factor(dt, self.d_cutoff_hz);
        let edx = a_d * dx + (1.0 - a_d) * self.last_dx;
        let edx = if edx.is_finite() { edx } else { self.last_dx };

        let cutoff = self.min_cutoff_hz + self.beta * edx.abs();
        let a = Self::smoothing_factor(dt, if cutoff.is_finite() { cutoff } else { 1e9 });
        let filtered = a * x + (1.0 - a) * prev_x;
        let filtered = if filtered.is_finite() { filtered } else { prev_x };

        self.last_x = Some(filtered);
        self.last_dx = edx;
        self.last_t_sec = Some(t_sec);
        filtered
    }

    pub fn reset(&mut self) {
        self.last_x = None;
        self.last_dx = 0.0;
        self.last_t_sec = None;
    }
}

/// 2D One-Euro filter tuned for normalized `[0, 1]` remote touch coordinates.
#[derive(Debug, Clone, Copy)]
pub struct OneEuroFilter2D {
    x: OneEuroFilter,
    y: OneEuroFilter,
}

impl Default for OneEuroFilter2D {
    fn default() -> Self {
        Self::new(1.5, 1.5, 1.0)
    }
}

impl OneEuroFilter2D {
    pub fn new(min_cutoff_hz: f64, beta: f64, d_cutoff_hz: f64) -> Self {
        Self {
            x: OneEuroFilter::new(min_cutoff_hz, beta, d_cutoff_hz),
            y: OneEuroFilter::new(min_cutoff_hz, beta, d_cutoff_hz),
        }
    }

    pub fn filter(&mut self, x: f64, y: f64, t_sec: f64) -> (f64, f64) {
        (self.x.filter(x, t_sec), self.y.filter(y, t_sec))
    }

    pub fn reset(&mut self) {
        self.x.reset();
        self.y.reset();
    }
}

/// Exact aspect-fit mapping from a controller's viewport to normalized `[0, 1]`
/// and target device screen coordinates (compensating for letterboxing/pillarboxing).
#[derive(Debug, Clone, Copy)]
pub struct ViewportMapper {
    view_w: f64,
    view_h: f64,
    frame_w: f64,
    frame_h: f64,
}

impl ViewportMapper {
    pub fn new(view_w: f64, view_h: f64, frame_w: f64, frame_h: f64) -> Option<Self> {
        if !view_w.is_finite()
            || !view_h.is_finite()
            || !frame_w.is_finite()
            || !frame_h.is_finite()
            || view_w <= 0.0
            || view_h <= 0.0
            || frame_w <= 0.0
            || frame_h <= 0.0
        {
            return None;
        }
        Some(Self {
            view_w,
            view_h,
            frame_w,
            frame_h,
        })
    }

    pub fn view_to_normalized(&self, vx: f64, vy: f64) -> Option<(f64, f64)> {
        if !vx.is_finite() || !vy.is_finite() {
            return None;
        }
        let scale = (self.view_w / self.frame_w).min(self.view_h / self.frame_h);
        let draw_w = self.frame_w * scale;
        let draw_h = self.frame_h * scale;
        let offset_x = (self.view_w - draw_w) * 0.5;
        let offset_y = (self.view_h - draw_h) * 0.5;

        let nx = (vx - offset_x) / draw_w;
        let ny = (vy - offset_y) / draw_h;
        if !(0.0..=1.0).contains(&nx) || !(0.0..=1.0).contains(&ny) {
            return None;
        }
        Some((nx, ny))
    }

    pub fn view_to_target(
        &self,
        vx: f64,
        vy: f64,
        target_w: f64,
        target_h: f64,
    ) -> Option<(f64, f64)> {
        if !target_w.is_finite() || !target_h.is_finite() || target_w <= 0.0 || target_h <= 0.0 {
            return None;
        }
        let (nx, ny) = self.view_to_normalized(vx, vy)?;
        Some((
            (nx * target_w).clamp(0.0, target_w),
            (ny * target_h).clamp(0.0, target_h),
        ))
    }
}

/// Hann-windowed DFT high-frequency energy ratio in `[0.0, 1.0]`.
/// Caps input to the last `MAX_DFT_SAMPLES` values, rejects non-finite samples,
/// and applies 0.5 Nyquist weighting for even-length windows.
pub fn spectral_high_freq_ratio(samples: &[f64]) -> f64 {
    let slice = if samples.len() > MAX_DFT_SAMPLES {
        &samples[samples.len() - MAX_DFT_SAMPLES..]
    } else {
        samples
    };
    let n = slice.len();
    if n < 6 || slice.iter().any(|v| !v.is_finite()) {
        return 0.0;
    }

    let mean = slice.iter().copied().sum::<f64>() / n as f64;
    if !mean.is_finite() {
        return 0.0;
    }
    let max_abs = slice.iter().fold(0.0_f64, |acc, &v| acc.max((v - mean).abs()));
    if max_abs <= 1e-18 || !max_abs.is_finite() {
        return 0.0;
    }

    // Normalize by max_abs so very large magnitudes (e.g. 1e200) never overflow re*re.
    let denom = (n - 1) as f64;
    let mut windowed = Vec::with_capacity(n);
    for (t, &v) in slice.iter().enumerate() {
        let w = 0.5 * (1.0 - (2.0 * PI * t as f64 / denom).cos());
        windowed.push(((v - mean) / max_abs) * w);
    }

    let max_bin = n / 2;
    if max_bin <= 2 {
        return 0.0;
    }
    let high_start = (max_bin / 2) + 1;

    // Use Goertzel's exact recurrence per bin (1 cos() per bin instead of N cos/sin pairs).
    let inv_n2 = 1.0 / (n * n) as f64;
    let mut total_energy = 0.0;
    let mut high_energy = 0.0;

    for k in 1..=max_bin {
        let omega = 2.0 * PI * k as f64 / n as f64;
        let coeff = 2.0 * omega.cos();
        let mut s_prev = 0.0;
        let mut s_prev2 = 0.0;
        for &val in &windowed {
            let s = val + coeff * s_prev - s_prev2;
            s_prev2 = s_prev;
            s_prev = s;
        }
        let mag2 = s_prev * s_prev + s_prev2 * s_prev2 - coeff * s_prev * s_prev2;
        let nyquist_weight = if n % 2 == 0 && k == max_bin { 0.5 } else { 1.0 };
        let energy = (nyquist_weight * mag2.max(0.0)) * inv_n2;
        total_energy += energy;
        if k >= high_start {
            high_energy += energy;
        }
    }

    if total_energy <= 1e-18 || !total_energy.is_finite() {
        0.0
    } else {
        (high_energy / total_energy).clamp(0.0, 1.0)
    }
}

/// Optimal in-flight chunk window accepting `f64` chunk size so 32-bit targets (e.g. `armeabi-v7a`)
/// never truncate chunk sizes > 4 GiB and `max_window` near `usize::MAX` cannot wrap on cast.
pub fn optimal_inflight_window_f64(
    throughput_bytes_per_sec: f64,
    rtt_ms: f64,
    chunk_bytes: f64,
    min_window: usize,
    max_window: usize,
) -> usize {
    let min_w = min_window.max(1);
    let max_w = max_window.max(min_w);
    if !chunk_bytes.is_finite()
        || chunk_bytes <= 0.0
        || !throughput_bytes_per_sec.is_finite()
        || !rtt_ms.is_finite()
        || throughput_bytes_per_sec <= 0.0
        || rtt_ms <= 0.0
    {
        return min_w;
    }
    let bdp_bytes = throughput_bytes_per_sec * (rtt_ms / 1_000.0);
    if !bdp_bytes.is_finite() {
        return max_w;
    }
    let raw = (bdp_bytes / chunk_bytes).ceil();
    if !raw.is_finite() {
        return max_w;
    }
    if raw <= min_w as f64 {
        min_w
    } else if raw >= max_w as f64 {
        max_w
    } else {
        raw as usize
    }
}

/// Optimal in-flight chunk window using Little's Law / Bandwidth-Delay Product:
/// `W = ceil((throughput_Bps * rtt_sec) / chunk_bytes)`, clamped to `[min_w, max_w]`.
/// Overflow of finite positive inputs saturates to `max_w` (not `min_w`).
pub fn optimal_inflight_window(
    throughput_bytes_per_sec: f64,
    rtt_ms: f64,
    chunk_bytes: usize,
    min_window: usize,
    max_window: usize,
) -> usize {
    optimal_inflight_window_f64(
        throughput_bytes_per_sec,
        rtt_ms,
        chunk_bytes as f64,
        min_window,
        max_window,
    )
}

/// 2-state constant-velocity Kalman filter `(position, velocity)` using the
/// numerically stable Joseph-form covariance update and explicit symmetrization.
#[derive(Debug, Clone, Copy)]
pub struct KalmanMotion1D {
    pos: f64,
    vel: f64,
    p00: f64,
    p01: f64,
    p10: f64,
    p11: f64,
    accel_var: f64,
    meas_var: f64,
    last_t_sec: Option<f64>,
}

impl Default for KalmanMotion1D {
    fn default() -> Self {
        Self::new(4.0, 0.0005)
    }
}

impl KalmanMotion1D {
    pub fn new(accel_var: f64, meas_var: f64) -> Self {
        Self {
            pos: 0.0,
            vel: 0.0,
            p00: 1.0,
            p01: 0.0,
            p10: 0.0,
            p11: 1.0,
            accel_var: if accel_var.is_finite() { accel_var.max(1e-6) } else { 4.0 },
            meas_var: if meas_var.is_finite() { meas_var.max(1e-6) } else { 0.0005 },
            last_t_sec: None,
        }
    }

    pub fn update(&mut self, z: f64, t_sec: f64) -> (f64, f64) {
        if !z.is_finite() || !t_sec.is_finite() {
            return (self.pos, self.vel);
        }
        let prev_t = match self.last_t_sec {
            Some(pt) if t_sec > pt => pt,
            Some(_) => return (self.pos, self.vel), // Ignore duplicate/out-of-order samples.
            None => {
                self.pos = z;
                self.vel = 0.0;
                self.p00 = self.meas_var;
                self.p01 = 0.0;
                self.p10 = 0.0;
                self.p11 = 1.0;
                self.last_t_sec = Some(t_sec);
                return (self.pos, self.vel);
            }
        };

        let dt = (t_sec - prev_t).clamp(1e-4, 0.5);
        let dt2 = dt * dt;
        let dt3 = dt2 * dt;
        let dt4 = dt3 * dt;

        let pred_pos = self.pos + self.vel * dt;
        let pred_vel = self.vel;

        let q00 = 0.25 * dt4 * self.accel_var;
        let q01 = 0.5 * dt3 * self.accel_var;
        let q11 = dt2 * self.accel_var;

        let pp00 = self.p00 + dt * (self.p10 + self.p01) + dt2 * self.p11 + q00;
        let pp01 = self.p01 + dt * self.p11 + q01;
        let pp10 = self.p10 + dt * self.p11 + q01;
        let pp11 = self.p11 + q11;

        let s = pp00 + self.meas_var;
        if !s.is_finite() || s <= 0.0 {
            return (self.pos, self.vel);
        }
        let k0 = pp00 / s;
        let k1 = pp10 / s;
        let innov = z - pred_pos;

        let next_pos = pred_pos + k0 * innov;
        let next_vel = pred_vel + k1 * innov;
        if !next_pos.is_finite() || !next_vel.is_finite() {
            return (self.pos, self.vel);
        }

        // Joseph-form update: P = (I - KH) P_pred (I - KH)^T + K R K^T
        let c0 = 1.0 - k0;
        let r = self.meas_var;
        let np00 = (c0 * c0 * pp00 + k0 * k0 * r).max(0.0);
        let np01 = c0 * (pp01 - k1 * pp00) + k0 * k1 * r;
        let np10 = c0 * (pp10 - k1 * pp00) + k0 * k1 * r;
        let np11 = ((pp11 - k1 * (pp01 + pp10)) + k1 * k1 * pp00 + k1 * k1 * r).max(0.0);
        let sym_off = 0.5 * (np01 + np10);

        if np00.is_finite() && sym_off.is_finite() && np11.is_finite() {
            self.pos = next_pos;
            self.vel = next_vel;
            self.p00 = np00;
            self.p01 = sym_off;
            self.p10 = sym_off;
            self.p11 = np11;
            self.last_t_sec = Some(t_sec);
        }
        (self.pos, self.vel)
    }

    pub fn position(&self) -> f64 {
        self.pos
    }

    pub fn velocity(&self) -> f64 {
        self.vel
    }

    pub fn predict(&self, lookahead_sec: f64) -> f64 {
        if !lookahead_sec.is_finite() {
            return self.pos;
        }
        let dt = lookahead_sec.clamp(0.0, 0.12);
        let pred = self.pos + self.vel * dt;
        if pred.is_finite() { pred } else { self.pos }
    }
}

/// Adaptive FEC parity shard count solved over total block size `n = k + m`.
/// Finds the smallest `m` in `[1, data_shards]` satisfying
/// `m >= n * p + 2.33 * sqrt(n * p * (1 - p))` (~99% recovery under i.i.d. loss `p`).
/// Returns `0` when `data_shards == 0` or `loss_rate <= 0.0`.
pub fn recommended_fec_parity(data_shards: usize, loss_rate: f64) -> usize {
    if data_shards == 0 || !loss_rate.is_finite() || loss_rate <= 0.0 {
        return 0;
    }
    let p = loss_rate.clamp(0.0, 0.49);
    let z = 2.33;
    for m in 1..=data_shards {
        let n = (data_shards + m) as f64;
        let mu = n * p;
        let sigma = (n * p * (1.0 - p)).sqrt();
        if (m as f64) >= mu + z * sigma {
            return m;
        }
    }
    data_shards
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt_estimator_converges_and_backs_off() {
        let mut rtt = RttEstimator::default();
        for _ in 0..20 {
            rtt.observe(20.0);
        }
        assert!((rtt.srtt_ms() - 20.0).abs() < 1.0);
        let base_rto = rtt.rto_ms();
        rtt.on_timeout();
        assert!(rtt.rto_ms() >= base_rto * 1.9);
    }

    #[test]
    fn one_euro_filter_smooths_and_ignores_out_of_order_and_nan() {
        let mut filter = OneEuroFilter2D::default();
        let mut jittery = 0.0;
        let mut smoothed = 0.0;
        let mut last = (0.5, 0.5);
        for i in 0..40 {
            let t = i as f64 * 0.016;
            let raw = 0.5 + if i % 2 == 0 { 0.01 } else { -0.01 };
            let out = filter.filter(raw, 0.5, t);
            if i > 2 {
                jittery += (raw - 0.5).abs();
                smoothed += (out.0 - 0.5).abs();
            }
            last = out;
        }
        assert!(smoothed < jittery);
        assert_eq!(filter.filter(0.99, 0.5, 0.01), last); // Out-of-order ignored.
        assert_eq!(filter.filter(f64::NAN, 0.5, 1.0), last); // NaN ignored.
        let fast = filter.filter(0.95, 0.5, 40.0 * 0.016);
        assert!(fast.0 > last.0 + 0.1);
    }

    #[test]
    fn viewport_mapper_handles_letterboxing_and_nan() {
        assert!(ViewportMapper::new(f64::NAN, 100.0, 100.0, 100.0).is_none());
        let mapper = ViewportMapper::new(1000.0, 2000.0, 1000.0, 1000.0).unwrap();
        assert!(mapper.view_to_normalized(500.0, 100.0).is_none());
        let center = mapper.view_to_target(500.0, 1000.0, 1080.0, 1080.0).unwrap();
        assert!((center.0 - 540.0).abs() < 1e-6);
        assert!((center.1 - 540.0).abs() < 1e-6);
    }

    #[test]
    fn spectral_ratio_handles_smooth_noisy_and_huge_values() {
        let smooth: Vec<f64> = (0..32)
            .map(|i| (2.0 * PI * i as f64 / 32.0).sin() * 100.0 + 500.0)
            .collect();
        let noisy: Vec<f64> = (0..32)
            .map(|i| if i % 2 == 0 { 100.0 } else { -100.0 } + 500.0)
            .collect();
        let huge: Vec<f64> = (0..32)
            .map(|i| if i % 2 == 0 { 1e200 } else { -1e200 })
            .collect();
        assert!(spectral_high_freq_ratio(&smooth) < 0.15);
        assert!(spectral_high_freq_ratio(&noisy) > 0.70);
        assert!(spectral_high_freq_ratio(&huge).is_finite());
    }

    #[test]
    fn bdp_window_saturates_to_max_on_overflow() {
        assert_eq!(optimal_inflight_window(100_000_000.0, 20.0, 1_048_576, 1, 32), 2);
        assert_eq!(optimal_inflight_window(200_000.0, 50.0, 1_048_576, 1, 32), 1);
        assert_eq!(optimal_inflight_window(1e308, 1e10, 1_048_576, 1, 32), 32);
    }

    #[test]
    fn kalman_motion_tracks_velocity_and_guards_nan() {
        let mut kf = KalmanMotion1D::default();
        for i in 0..25 {
            let t = i as f64 * 0.02;
            kf.update(0.1 + 0.5 * t, t);
        }
        let now_x = kf.position();
        let pred_50ms = kf.predict(0.05);
        assert!(pred_50ms > now_x + 0.015 && pred_50ms < now_x + 0.035);
        assert_eq!(kf.predict(f64::NAN), now_x);
    }

    #[test]
    fn fec_parity_solves_over_total_shards() {
        assert_eq!(recommended_fec_parity(20, 0.0), 0);
        let m = recommended_fec_parity(20, 0.20);
        // Verify m >= (k+m)*p + 2.33 * sqrt((k+m)*p*(1-p))
        let n = (20 + m) as f64;
        assert!((m as f64) >= n * 0.20 + 2.33 * (n * 0.20 * 0.80).sqrt());
    }
}
