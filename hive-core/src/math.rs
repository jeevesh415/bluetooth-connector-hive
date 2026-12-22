//! Mathematical primitives for adaptive wireless transport and precise remote control.
//!
//! - [`RttEstimator`]: Jacobson/Karels SRTT + RTTVAR + RTO (RFC 6298).
//! - [`OneEuroFilter`] / [`OneEuroFilter2D`]: Casiez et al. (CHI 2012) adaptive low-pass filter
//!   for jitter-free, low-latency pointer and touch control.
//! - [`ViewportMapper`]: Exact aspect-fit homography mapping from rendered frame pixels
//!   (with letterboxing) to normalized `[0, 1] x [0, 1]` and target display coordinates.
//! - [`spectral_high_freq_ratio`]: Hann-windowed DFT instability estimator.
//! - [`optimal_inflight_window`]: Little's Law / BDP pipelining window estimator.

use std::f64::consts::PI;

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
        let min_rto = min_rto_ms.max(1.0);
        let max_rto = max_rto_ms.max(min_rto);
        Self {
            srtt_ms: None,
            rttvar_ms: 0.0,
            rto_ms: (1_000.0_f64).clamp(min_rto, max_rto),
            min_rto_ms: min_rto,
            max_rto_ms: max_rto,
        }
    }

    /// Record a new RTT measurement in milliseconds.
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
                // RFC 6298: beta = 1/4, alpha = 1/8.
                let err = (srtt - rtt_ms).abs();
                self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * err;
                self.srtt_ms = Some(0.875 * srtt + 0.125 * rtt_ms);
            }
        }
        let srtt = self.srtt_ms.unwrap_or(rtt_ms);
        self.rto_ms = (srtt + (4.0 * self.rttvar_ms).max(1.0))
            .clamp(self.min_rto_ms, self.max_rto_ms);
    }

    /// Exponential backoff on timeout, bounded by `max_rto_ms`.
    pub fn on_timeout(&mut self) {
        self.rto_ms = (self.rto_ms * 2.0).clamp(self.min_rto_ms, self.max_rto_ms);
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
///
/// Low cutoff when stationary eliminates jitter; higher cutoff during fast motion
/// eliminates perceptible lag.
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
            min_cutoff_hz: min_cutoff_hz.max(0.01),
            beta: beta.max(0.0),
            d_cutoff_hz: d_cutoff_hz.max(0.01),
            last_x: None,
            last_dx: 0.0,
            last_t_sec: None,
        }
    }

    fn smoothing_factor(dt_sec: f64, cutoff_hz: f64) -> f64 {
        let r = 2.0 * PI * cutoff_hz * dt_sec;
        r / (r + 1.0)
    }

    /// Filter value `x` sampled at timestamp `t_sec` (monotonic seconds).
    pub fn filter(&mut self, x: f64, t_sec: f64) -> f64 {
        if !x.is_finite() || !t_sec.is_finite() {
            return self.last_x.unwrap_or(0.0);
        }
        let (prev_x, prev_t) = match (self.last_x, self.last_t_sec) {
            (Some(px), Some(pt)) if t_sec > pt => (px, pt),
            _ => {
                self.last_x = Some(x);
                self.last_dx = 0.0;
                self.last_t_sec = Some(t_sec);
                return x;
            }
        };

        let dt = (t_sec - prev_t).max(1e-6);
        let dx = (x - prev_x) / dt;
        let a_d = Self::smoothing_factor(dt, self.d_cutoff_hz);
        let edx = a_d * dx + (1.0 - a_d) * self.last_dx;

        let cutoff = self.min_cutoff_hz + self.beta * edx.abs();
        let a = Self::smoothing_factor(dt, cutoff);
        let filtered = a * x + (1.0 - a) * prev_x;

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

/// 2D One-Euro filter for precise remote touch/pointer coordinates.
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
        if view_w <= 0.0 || view_h <= 0.0 || frame_w <= 0.0 || frame_h <= 0.0 {
            return None;
        }
        Some(Self {
            view_w,
            view_h,
            frame_w,
            frame_h,
        })
    }

    /// Map viewport pixel coordinates `(vx, vy)` to normalized `[0, 1] x [0, 1]`.
    /// Returns `None` if the touch landed strictly inside the letterbox/pillarbox margin.
    pub fn view_to_normalized(&self, vx: f64, vy: f64) -> Option<(f64, f64)> {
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

    /// Map viewport pixel coordinates directly to target device screen pixels.
    pub fn view_to_target(
        &self,
        vx: f64,
        vy: f64,
        target_w: f64,
        target_h: f64,
    ) -> Option<(f64, f64)> {
        if target_w <= 0.0 || target_h <= 0.0 {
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
///
/// A Hann window suppresses spectral leakage on short sample histories, avoiding
/// false instability spikes from step changes at window boundaries.
pub fn spectral_high_freq_ratio(samples: &[f64]) -> f64 {
    let n = samples.len();
    if n < 6 {
        return 0.0;
    }

    let mean = samples.iter().copied().sum::<f64>() / n as f64;
    let denom = (n - 1) as f64;
    let mut windowed = Vec::with_capacity(n);
    for (t, &v) in samples.iter().enumerate() {
        let w = 0.5 * (1.0 - (2.0 * PI * t as f64 / denom).cos());
        windowed.push((v - mean) * w);
    }

    let max_bin = n / 2;
    if max_bin <= 2 {
        return 0.0;
    }
    let high_start = (max_bin / 2).max(2);

    let mut total_energy = 0.0;
    let mut high_energy = 0.0;

    for k in 1..=max_bin {
        let mut re = 0.0;
        let mut im = 0.0;
        let step = 2.0 * PI * k as f64 / n as f64;
        for (t, &val) in windowed.iter().enumerate() {
            let angle = step * t as f64;
            re += val * angle.cos();
            im -= val * angle.sin();
        }
        let energy = (re * re + im * im) / (n * n) as f64;
        total_energy += energy;
        if k >= high_start {
            high_energy += energy;
        }
    }

    if total_energy <= 1e-18 {
        0.0
    } else {
        (high_energy / total_energy).clamp(0.0, 1.0)
    }
}

/// Optimal in-flight chunk window using Little's Law / Bandwidth-Delay Product:
/// `W = ceil((throughput_Bps * rtt_sec) / chunk_bytes)`, clamped to `[min_w, max_w]`.
pub fn optimal_inflight_window(
    throughput_bytes_per_sec: f64,
    rtt_ms: f64,
    chunk_bytes: usize,
    min_window: usize,
    max_window: usize,
) -> usize {
    let min_w = min_window.max(1);
    let max_w = max_window.max(min_w);
    if chunk_bytes == 0
        || !throughput_bytes_per_sec.is_finite()
        || !rtt_ms.is_finite()
        || throughput_bytes_per_sec <= 0.0
        || rtt_ms <= 0.0
    {
        return min_w;
    }
    let bdp_bytes = throughput_bytes_per_sec * (rtt_ms / 1_000.0);
    let raw = (bdp_bytes / chunk_bytes as f64).ceil();
    if !raw.is_finite() || raw < 1.0 {
        min_w
    } else {
        (raw as usize).clamp(min_w, max_w)
    }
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
    fn one_euro_filter_smooths_jitter_and_tracks_fast_motion() {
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
        assert!(smoothed < jittery, "expected jitter reduction");
        let fast = filter.filter(0.95, 0.5, 40.0 * 0.016);
        assert!(fast.0 > last.0 + 0.1, "expected fast response to large jump");
    }

    #[test]
    fn viewport_mapper_handles_letterboxing() {
        // 1000x2000 viewport showing a 1000x1000 frame -> 500px top/bottom letterbox.
        let mapper = ViewportMapper::new(1000.0, 2000.0, 1000.0, 1000.0).unwrap();
        assert!(mapper.view_to_normalized(500.0, 100.0).is_none());
        let center = mapper.view_to_target(500.0, 1000.0, 1080.0, 1080.0).unwrap();
        assert!((center.0 - 540.0).abs() < 1e-6);
        assert!((center.1 - 540.0).abs() < 1e-6);
    }

    #[test]
    fn spectral_ratio_distinguishes_smooth_vs_noisy_signal() {
        let smooth: Vec<f64> = (0..32)
            .map(|i| (2.0 * PI * i as f64 / 32.0).sin() * 100.0 + 500.0)
            .collect();
        let noisy: Vec<f64> = (0..32)
            .map(|i| if i % 2 == 0 { 100.0 } else { -100.0 } + 500.0)
            .collect();
        let s = spectral_high_freq_ratio(&smooth);
        let h = spectral_high_freq_ratio(&noisy);
        assert!(s < 0.15, "smooth signal ratio too high: {s}");
        assert!(h > 0.75, "noisy signal ratio too low: {h}");
    }

    #[test]
    fn bdp_window_scales_with_rate_and_rtt() {
        // 100 MB/s * 0.020 s = 2 MB BDP -> 2 chunks of 1 MiB.
        assert_eq!(optimal_inflight_window(100_000_000.0, 20.0, 1_048_576, 1, 32), 2);
        // Very slow Bluetooth link stays at min window.
        assert_eq!(optimal_inflight_window(200_000.0, 50.0, 1_048_576, 1, 32), 1);
    }

    #[test]
    fn kalman_motion_tracks_velocity_and_predicts_ahead() {
        let mut kf = KalmanMotion1D::default();
        // Constant velocity: 0.5 units/sec sampled every 20ms.
        for i in 0..25 {
            let t = i as f64 * 0.02;
            kf.update(0.1 + 0.5 * t, t);
        }
        let now_x = kf.position();
        let pred_50ms = kf.predict(0.05);
        assert!(pred_50ms > now_x + 0.015 && pred_50ms < now_x + 0.035,
            "unexpected prediction: now={now_x}, pred={pred_50ms}");
    }

    #[test]
    fn fec_parity_scales_with_loss_rate_and_bounds_cleanly() {
        assert_eq!(recommended_fec_parity(10, 0.0), 0);
        let low = recommended_fec_parity(20, 0.02);
        let high = recommended_fec_parity(20, 0.20);
        assert!(low >= 1 && low < high, "expected parity to increase with loss: low={low}, high={high}");
        assert!(high <= 20, "parity should stay bounded by data shards");
    }
}

/// 2-state constant-velocity Kalman filter `(position, velocity)` for low-latency
/// remote pointer/motion prediction across wireless links.
///
/// The prediction horizon is clamped to `[0.0, 0.12]` seconds so packet spikes never
/// cause wild cursor overshoot on the controlled device.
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
            accel_var: accel_var.max(1e-6),
            meas_var: meas_var.max(1e-6),
            last_t_sec: None,
        }
    }

    /// Assimilate position measurement `z` at monotonic timestamp `t_sec`.
    pub fn update(&mut self, z: f64, t_sec: f64) -> (f64, f64) {
        if !z.is_finite() || !t_sec.is_finite() {
            return (self.pos, self.vel);
        }
        let prev_t = match self.last_t_sec {
            Some(pt) if t_sec > pt => pt,
            _ => {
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

        // Predict step: F = [[1, dt], [0, 1]]
        let pred_pos = self.pos + self.vel * dt;
        let pred_vel = self.vel;

        let q00 = 0.25 * dt4 * self.accel_var;
        let q01 = 0.5 * dt3 * self.accel_var;
        let q11 = dt2 * self.accel_var;

        let p00 = self.p00 + dt * (self.p10 + self.p01) + dt2 * self.p11 + q00;
        let p01 = self.p01 + dt * self.p11 + q01;
        let p10 = self.p10 + dt * self.p11 + q01;
        let p11 = self.p11 + q11;

        // Update step: H = [1, 0]
        let s = p00 + self.meas_var;
        let k0 = p00 / s;
        let k1 = p10 / s;
        let innov = z - pred_pos;

        self.pos = pred_pos + k0 * innov;
        self.vel = pred_vel + k1 * innov;
        self.p00 = (1.0 - k0) * p00;
        self.p01 = (1.0 - k0) * p01;
        self.p10 = p10 - k1 * p00;
        self.p11 = p11 - k1 * p01;
        self.last_t_sec = Some(t_sec);

        (self.pos, self.vel)
    }

    pub fn position(&self) -> f64 {
        self.pos
    }

    pub fn velocity(&self) -> f64 {
        self.vel
    }

    /// Predict position `lookahead_sec` ahead (clamped to `[0.0, 0.12]` s for safety).
    pub fn predict(&self, lookahead_sec: f64) -> f64 {
        let dt = lookahead_sec.clamp(0.0, 0.12);
        self.pos + self.vel * dt
    }
}

/// Adaptive FEC parity shard recommendation for bursty wireless links.
///
/// Given `data_shards` (`k`) and observed packet loss rate `loss_rate` in `[0.0, 0.5]`,
/// computes the parity count `m` targeting ~99% block recovery via a normal tail bound
/// `ceil(E[losses] + 2.33 * std(losses))`, clamped to `[0, data_shards]`.
pub fn recommended_fec_parity(data_shards: usize, loss_rate: f64) -> usize {
    if data_shards == 0 || !loss_rate.is_finite() || loss_rate <= 0.0 {
        return 0;
    }
    let p = loss_rate.clamp(0.0, 0.5);
    let k = data_shards as f64;
    let mu = k * p;
    let sigma = (k * p * (1.0 - p)).sqrt();
    // Solve m such that expected losses in (k + m) shards fit with z = 2.33 (~99%).
    let raw = (mu + 2.33 * sigma).ceil() as usize;
    raw.max(1).min(data_shards)
}
